package integrations

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dop251/goja"
	"golang.org/x/crypto/ssh"

	"github.com/KrX3D/Homewarden/internal/conn"
	"github.com/KrX3D/Homewarden/internal/sshx"
	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
	"github.com/KrX3D/Homewarden/internal/wol"
)

// Host provides the services the sandbox may hand to scripts.
type Host struct {
	St    *store.Store
	Vault *vault.Vault
	Conn  *conn.Service
	// Exec, when set, answers ssh.exec instead of SSH or the agent (tests).
	Exec func(cmd string, sudo bool) (stdout string, code int)
	// Transport, when set, carries ctx.http.request and ctx.http.upload (tests: fake
	// devices and fake GitHub without a network).
	Transport http.RoundTripper
	// Sleep, when set, replaces the wait of ctx.sleep (tests).
	Sleep func(time.Duration)
}

// transport is the round tripper for script HTTP: Host.Transport or a real one. It is
// new for every caller, who must close its idle connections when done.
func (h *Host) transport(insecure bool) http.RoundTripper {
	if h != nil && h.Transport != nil {
		return h.Transport
	}
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, Proxy: http.ProxyFromEnvironment}
}

// GitHubSetting is the "github" setting: a token credential for GitHub API reads.
type GitHubSetting struct {
	CredentialID int64 `json:"credentialId"`
}

// GitHubToken returns the decrypted GitHub token from Settings, or "".
func (h *Host) GitHubToken(ctx context.Context) string {
	if h == nil || h.St == nil || h.Vault == nil {
		return ""
	}
	raw, _ := h.St.GetSetting(ctx, "github", "")
	var g GitHubSetting
	if raw == "" || json.Unmarshal([]byte(raw), &g) != nil || g.CredentialID == 0 {
		return ""
	}
	cred, err := h.St.Credential(ctx, g.CredentialID)
	if err != nil {
		return ""
	}
	tok, err := h.Vault.DecryptString(cred.Secret)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(tok)
}

// Settings returns the integration settings stored in a device's config.
func Settings(d store.Device) map[string]any {
	var cfg struct {
		Settings map[string]any `json:"settings"`
	}
	_ = json.Unmarshal(d.Config, &cfg)
	if cfg.Settings == nil {
		cfg.Settings = map[string]any{}
	}
	return cfg.Settings
}

// coreBackupBeforeUpdate reports whether the core makes a backup (Backups card, target
// set) inside every update job, so an integration can skip its own extra one.
func coreBackupBeforeUpdate(d store.Device) bool {
	var cfg struct {
		Backup struct {
			TargetID     int64 `json:"targetId"`
			BeforeUpdate bool  `json:"beforeUpdate"`
		} `json:"backup"`
	}
	_ = json.Unmarshal(d.Config, &cfg)
	return cfg.Backup.BeforeUpdate && cfg.Backup.TargetID > 0
}

// withManifestDefaults fills settings that neither the device nor the integration
// defaults set with the manifest's default, the last step of the lookup order.
func withManifestDefaults(in *Integration, d store.Device) store.Device {
	cfg := map[string]any{}
	if len(d.Config) > 0 && json.Unmarshal(d.Config, &cfg) != nil {
		return d
	}
	set, _ := cfg["settings"].(map[string]any)
	if set == nil {
		set = map[string]any{}
	}
	changed := false
	for _, s := range in.Settings {
		if s.Default == nil {
			continue
		}
		if v, ok := set[s.Key]; !ok || v == nil || v == "" {
			set[s.Key] = s.Default
			changed = true
		}
	}
	if !changed {
		return d
	}
	cfg["settings"] = set
	if b, err := json.Marshal(cfg); err == nil {
		d.Config = b
	}
	return d
}

// ScriptError is an error thrown by integration code (as opposed to a Go failure).
type ScriptError struct{ Msg string }

func (e *ScriptError) Error() string { return e.Msg }

// call is the state of one script invocation.
type call struct {
	ctx    context.Context
	host   *Host
	in     *Integration
	dev    store.Device
	logf   func(string)
	vm     *goja.Runtime
	sshMu  sync.Mutex
	client *ssh.Client
	set    conn.Settings
}

// Call runs fn(ctx, arg) of an integration against a device and returns the result
// as JSON. The script is interrupted when ctx ends.
func (h *Host) Call(ctx context.Context, in *Integration, dev store.Device, fn string, arg any, logf func(string)) (json.RawMessage, error) {
	if logf == nil {
		logf = func(string) {}
	}
	if h.St != nil {
		dev = h.St.WithDefaults(ctx, dev) // integration-wide settings and connection
	}
	dev = withManifestDefaults(in, dev)
	vm := goja.New()
	vm.SetFieldNameMapper(goja.TagFieldNameMapper("json", true))
	c := &call{ctx: ctx, host: h, in: in, dev: dev, logf: logf, vm: vm}
	defer func() {
		if c.client != nil {
			c.client.Close()
		}
	}()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			vm.Interrupt("cancelled: " + ctx.Err().Error())
		case <-stop:
		}
	}()

	if _, err := vm.RunProgram(in.prog); err != nil {
		return nil, scriptErr(err)
	}
	f, ok := goja.AssertFunction(vm.Get(fn))
	if !ok {
		return nil, fmt.Errorf("%s has no function %s", in.ID, fn)
	}
	res, err := f(goja.Undefined(), c.ctxObject(), vm.ToValue(arg))
	if err != nil {
		return nil, scriptErr(err)
	}
	if res == nil || goja.IsUndefined(res) || goja.IsNull(res) {
		return json.RawMessage("null"), nil
	}
	b, err := json.Marshal(res.Export())
	if err != nil {
		return nil, fmt.Errorf("%s.%s returned something that is not JSON: %w", in.ID, fn, err)
	}
	return b, nil
}

func scriptErr(err error) error {
	var ex *goja.Exception
	if errors.As(err, &ex) {
		// JS adds "Error: " to thrown errors and "GoError: " to ones raised from Go;
		// users only need the message.
		msg := ex.Value().String()
		for _, p := range []string{"GoError: ", "Error: "} {
			msg = strings.TrimPrefix(msg, p)
		}
		return &ScriptError{Msg: msg}
	}
	var intr *goja.InterruptedError
	if errors.As(err, &intr) {
		return &ScriptError{Msg: fmt.Sprint(intr.Value())}
	}
	return err
}

// throw raises a JS exception from Go.
func (c *call) throw(format string, args ...any) {
	panic(c.vm.NewGoError(fmt.Errorf(format, args...)))
}

func (c *call) ctxObject() *goja.Object {
	vm := c.vm
	o := vm.NewObject()
	o.Set("device", map[string]any{"id": c.dev.ID, "name": c.dev.Name, "host": c.dev.Host, "kind": c.dev.Kind,
		"backupBeforeUpdate": coreBackupBeforeUpdate(c.dev)})
	o.Set("settings", Settings(c.dev))
	o.Set("log", func(call goja.FunctionCall) goja.Value {
		parts := make([]string, len(call.Arguments))
		for i, a := range call.Arguments {
			if a.ExportType() != nil && a.ExportType().Kind().String() == "map" {
				b, _ := json.Marshal(a.Export())
				parts[i] = string(b)
			} else {
				parts[i] = a.String()
			}
		}
		c.logf(strings.Join(parts, " "))
		return goja.Undefined()
	})
	o.Set("sleep", func(ms int64) {
		if ms > 60000 {
			ms = 60000
		}
		if c.host.Sleep != nil {
			c.host.Sleep(time.Duration(ms) * time.Millisecond)
			return
		}
		select {
		case <-time.After(time.Duration(ms) * time.Millisecond):
		case <-c.ctx.Done():
		}
	})
	o.Set("now", func() int64 { return time.Now().Unix() })
	// Lets integrations recognise Homewarden's own container (Docker sets the
	// hostname to the short container id).
	hn, _ := os.Hostname()
	o.Set("self", map[string]any{"hostname": hn})
	o.Set("secret", c.secret)

	util := vm.NewObject()
	util.Set("compareVersions", CompareVersions)
	util.Set("opensslAES", func(plain, pass string) string { return OpenSSLAES(plain, pass) })
	o.Set("util", util)

	sshObj := vm.NewObject()
	sshObj.Set("exec", c.sshExec)
	o.Set("ssh", sshObj)

	httpObj := vm.NewObject()
	httpObj.Set("request", c.httpRequest)
	httpObj.Set("upload", c.httpUpload)
	o.Set("http", httpObj)

	dockerObj := vm.NewObject()
	dockerObj.Set("request", c.dockerRequest)
	o.Set("docker", dockerObj)

	netObj := vm.NewObject()
	netObj.Set("tcp", c.tcpProbe)
	o.Set("net", netObj)
	return o
}

// tcpProbe opens and closes a TCP connection (nothing is sent). Returns {ok, ms,
// error, dns}; dns = the name did not resolve here (e.g. a Docker-internal name).
func (c *call) tcpProbe(host string, port int, timeoutSec int) map[string]any {
	if !c.in.Permissions.TCPProbe {
		c.throw("this integration has no tcpProbe permission")
	}
	if host == "" || port < 1 || port > 65535 {
		c.throw("net.tcp: invalid address %q:%d", host, port)
	}
	if timeoutSec <= 0 || timeoutSec > 10 {
		timeoutSec = 3
	}
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	start := time.Now()
	var d net.Dialer
	cn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	ms := time.Since(start).Milliseconds()
	if err != nil {
		var dnsErr *net.DNSError
		out := map[string]any{"ok": false, "ms": ms, "error": err.Error(), "dns": errors.As(err, &dnsErr)}
		if known, sleeping := c.knownDevices(host); len(known) > 0 {
			out["devices"] = known
			out["sleeping"] = sleeping
		}
		return out
	}
	cn.Close()
	return map[string]any{"ok": true, "ms": ms}
}

// knownDevices finds the added devices at a probed address (same host field, or a
// name that resolves to it). sleeping = every match is expected to be off: offline
// in Homewarden's presence, or it has a planned wake-up (it sleeps in between).
func (c *call) knownDevices(host string) (known []map[string]any, sleeping bool) {
	if c.host == nil || c.host.St == nil {
		return nil, false
	}
	devs, err := c.host.St.Devices(c.ctx, store.StatusActive)
	if err != nil {
		return nil, false
	}
	addrs := map[string]bool{strings.ToLower(strings.TrimSpace(host)): true}
	if net.ParseIP(host) == nil {
		ctx, cancel := context.WithTimeout(c.ctx, 2*time.Second)
		ips, _ := net.DefaultResolver.LookupHost(ctx, host)
		cancel()
		for _, ip := range ips {
			addrs[ip] = true
		}
	}
	sleeping = true
	for _, d := range devs {
		if d.ID == c.dev.ID || d.Host == "" || !addrs[strings.ToLower(strings.TrimSpace(d.Host))] {
			continue
		}
		wake := strings.TrimSpace(wol.Of(d.Config).Schedule)
		asleep := d.State == store.StateOffline || wake != ""
		sleeping = sleeping && asleep
		e := map[string]any{"id": d.ID, "name": d.Name, "state": d.State, "sleeping": asleep}
		if d.LastSeen != nil {
			e["lastSeen"] = *d.LastSeen
		}
		if wake != "" {
			e["wakeSchedule"] = wake
		}
		known = append(known, e)
	}
	return known, sleeping && len(known) > 0
}

// secret returns the decrypted credential chosen in a credential setting.
func (c *call) secret(key string) map[string]any {
	var def *Setting
	for i := range c.in.Settings {
		if c.in.Settings[i].Key == key {
			def = &c.in.Settings[i]
		}
	}
	if def == nil || def.Type != "credential" {
		c.throw("secret(%q): not a credential setting of this integration", key)
	}
	raw, ok := Settings(c.dev)[key]
	if !ok || raw == nil {
		return nil
	}
	var id int64
	switch v := raw.(type) {
	case float64:
		id = int64(v)
	case string:
		fmt.Sscan(v, &id)
	}
	if id == 0 {
		return nil
	}
	cred, err := c.host.St.Credential(c.ctx, id)
	if err != nil {
		c.throw("credential %d: %v", id, err)
	}
	// The form only offers these types; a config written past it must not get others.
	// SSH keys are for connections and never reach a script unless the manifest says so.
	types := def.CredentialTypes
	if len(types) == 0 {
		types = []string{store.CredToken, store.CredPassword}
	}
	if !slices.Contains(types, cred.Type) {
		c.throw("credential %q has the wrong type for %q: %s", cred.Name, key, cred.Type)
	}
	sec, err := c.host.Vault.DecryptString(cred.Secret)
	if err != nil {
		c.throw("credential %d: %v", id, err)
	}
	return map[string]any{"username": cred.Username, "secret": sec, "type": cred.Type}
}

type execOpts struct {
	Sudo    bool   `json:"sudo"`
	Timeout int    `json:"timeout"` // seconds
	Stdin   string `json:"stdin"`
}

func (c *call) sshExec(cmd string, opts *execOpts) map[string]any {
	if !c.in.Permissions.SSH {
		c.throw("this integration has no SSH permission")
	}
	if opts == nil {
		opts = &execOpts{}
	}
	if c.host.Exec != nil {
		out, code := c.host.Exec(cmd, opts.Sudo)
		return map[string]any{"stdout": out, "stderr": "", "code": code}
	}
	if conn.UsesAgent(c.dev) {
		timeout := time.Duration(opts.Timeout) * time.Second
		if timeout <= 0 {
			timeout = 2 * time.Minute
		}
		res, err := c.host.Conn.AgentExec(c.ctx, c.dev, cmd, opts.Stdin, timeout)
		if err != nil && res.ExitCode == -1 || err != nil && res.Stdout == "" && res.Stderr == "" {
			c.throw("agent: %v", err)
		}
		return map[string]any{"stdout": res.Stdout, "stderr": res.Stderr, "code": res.ExitCode}
	}
	c.sshMu.Lock()
	if c.client == nil {
		if c.host.Conn == nil { // no connection service (tests, tools)
			c.sshMu.Unlock()
			c.throw("SSH is not set up for this device: pick a credential in its Connection card, or a shared connection in the integration setup")
		}
		cl, set, err := c.host.Conn.Dial(c.ctx, c.dev)
		if err != nil {
			c.sshMu.Unlock()
			if errors.Is(err, conn.ErrNotConfigured) {
				c.throw("SSH is not set up for this device: pick a credential in its Connection card, or a shared connection in the integration setup")
			}
			c.throw("SSH: %v", err)
		}
		c.client, c.set = cl, set
	}
	client, set := c.client, c.set
	c.sshMu.Unlock()
	if opts.Sudo && client.User() != "root" {
		if !set.Sudo {
			c.throw("this needs root: log in as root, or turn on \"Use sudo for updates\" in the Connection card")
		}
		// Prefix rather than wrap in sh -c: a sudoers rule that only allows the package
		// manager must be enough. Scripts pass one command, env vars in front
		// (needs SETENV in the sudoers rule); compound lines are rejected.
		var err error
		if cmd, err = conn.Sudo(cmd); err != nil {
			c.throw("ssh.exec: %v", err)
		}
	}
	timeout := time.Duration(opts.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(c.ctx, timeout)
	defer cancel()
	res, err := sshx.Run(ctx, client, cmd, opts.Stdin)
	if err != nil && res.ExitCode == -1 {
		c.throw("SSH command failed: %v", err)
	}
	return map[string]any{"stdout": res.Stdout, "stderr": res.Stderr, "code": res.ExitCode}
}

type httpOpts struct {
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers"`
	Body     any               `json:"body"`
	Timeout  int               `json:"timeout"`
	Insecure bool              `json:"insecure"`
	// NoRedirect returns a 3xx answer as is (its Set-Cookie included) instead of following it.
	NoRedirect bool `json:"noRedirect"`
}

// allowedHost checks a URL host against the manifest permissions.
func (c *call) allowedHost(host string) bool { return AllowedHost(c.in, c.dev, host) }

// AllowedHost reports whether an integration may reach host for this device. The core
// uses it too, e.g. before downloading a backup URL an integration returned.
func AllowedHost(in *Integration, dev store.Device, host string) bool {
	h := strings.ToLower(host)
	if in.Permissions.HTTPDevice && strings.EqualFold(h, dev.Host) {
		return true
	}
	hosts := in.Permissions.HTTPHosts
	if key := in.Permissions.HTTPHostsSetting; key != "" {
		if v, ok := Settings(dev)[key].(string); ok {
			for _, h := range strings.Split(v, ",") {
				if h = strings.TrimSpace(h); h != "" {
					hosts = append(hosts, h)
				}
			}
		}
	}
	for _, p := range hosts {
		p = strings.ToLower(p)
		if p == h || (strings.HasPrefix(p, "*.") && strings.HasSuffix(h, p[1:])) {
			return true
		}
	}
	return false
}

func (c *call) httpRequest(o httpOpts) map[string]any {
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		c.throw("http.request: invalid URL %q", o.URL)
	}
	if !c.allowedHost(u.Hostname()) {
		c.throw("http.request: %s is not in this integration's allowed hosts", u.Hostname())
	}
	if o.Method == "" {
		o.Method = "GET"
	}
	var body io.Reader
	isJSON := false
	switch b := o.Body.(type) {
	case nil:
	case string:
		body = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		body = bytes.NewReader(j)
		isJSON = true
	}
	timeout := time.Duration(o.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(c.ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, o.Method, u.String(), body)
	if err != nil {
		c.throw("http.request: %v", err)
	}
	for k, v := range o.Headers {
		req.Header.Set(k, v)
	}
	// Read-only GitHub lookups (release notes, latest versions) use the token from
	// Settings, GitHub token: 5000 instead of 60 requests an hour. Never for writes,
	// never when the integration brings its own Authorization.
	if u.Hostname() == "api.github.com" && (o.Method == "GET" || o.Method == "HEAD") && req.Header.Get("Authorization") == "" {
		if tok := c.host.GitHubToken(c.ctx); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	if isJSON && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{
		Transport: c.host.transport(o.Insecure),
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if o.NoRedirect {
				return http.ErrUseLastResponse
			}
			if len(via) > 5 || !c.allowedHost(r.URL.Hostname()) {
				return errors.New("redirect to a host that is not allowed")
			}
			return nil
		},
	}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		c.throw("http.request %s: %v", u.Host, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	headers := map[string]string{}
	for k := range resp.Header {
		headers[strings.ToLower(k)] = resp.Header.Get(k)
	}
	out := map[string]any{"status": resp.StatusCode, "headers": headers, "body": string(raw)}
	var j any
	if json.Unmarshal(raw, &j) == nil {
		out["json"] = j
	}
	return out
}

// DockerTransport returns the transport and base URL for a Docker endpoint: the local
// socket (unix://..., also when empty) or tcp://host:port. Monitors use it too.
func DockerTransport(ep string) (http.RoundTripper, string, error) {
	switch {
	case ep == "" || strings.HasPrefix(ep, "unix://"):
		sock := strings.TrimPrefix(ep, "unix://")
		if sock == "" {
			sock = "/var/run/docker.sock"
		}
		// The transport is new for every caller, so a kept-alive connection would never be
		// reused, only stay open.
		return &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}}, "http://docker", nil
	case strings.HasPrefix(ep, "tcp://"):
		return http.DefaultTransport, "http://" + strings.TrimPrefix(ep, "tcp://"), nil
	}
	return nil, "", errors.New("dockerEndpoint must start with unix:// or tcp://")
}

// dockerRequest talks to a Docker Engine API: the local socket or tcp://host:port
// from the device's dockerEndpoint setting.
func (c *call) dockerRequest(method, path string, body any, headers map[string]string) map[string]any {
	if !c.in.Permissions.Docker {
		c.throw("this integration has no Docker permission")
	}
	ep, _ := Settings(c.dev)["dockerEndpoint"].(string)
	transport, base, err := DockerTransport(ep)
	if err != nil {
		c.throw("%v", err)
	}
	if !strings.HasPrefix(path, "/") {
		c.throw("docker.request: path must start with /")
	}
	var rb io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rb = bytes.NewReader(j)
	}
	ctx, cancel := context.WithTimeout(c.ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, base+path, rb)
	if err != nil {
		c.throw("docker.request: %v", err)
	}
	if rb != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		c.throw("Docker API: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	out := map[string]any{"status": resp.StatusCode, "body": string(raw)}
	var j any
	if json.Unmarshal(raw, &j) == nil {
		out["json"] = j
	}
	return out
}
