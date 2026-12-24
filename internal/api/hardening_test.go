package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KrX3D/Homewarden/internal/auth"
	"github.com/KrX3D/Homewarden/internal/jobs"
	"github.com/KrX3D/Homewarden/internal/store"
)

// ---- reverse proxies

func proxyRequest(peer, xff string) *http.Request {
	r := httptest.NewRequest("GET", "http://internal:8080/", nil)
	r.RemoteAddr = peer
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "hw.example")
	return r
}

func TestForwardedHeadersNeedTrustedProxy(t *testing.T) {
	h := newHarness(t)
	s := h.api
	r := proxyRequest("10.0.0.9:1234", "1.2.3.4")
	if ip, u := s.clientIP(r), s.redirectURL(r); ip != "10.0.0.9" || s.isHTTPS(r) || !strings.HasPrefix(u, "http://internal:8080/") {
		t.Fatalf("headers of an unknown peer were used: %s %s", ip, u)
	}
	p, bad := parseProxies([]string{"10.0.0.9", " 172.16.0.0/12 ", "", "fd00::1"})
	if bad != "" || len(p) != 3 {
		t.Fatalf("parse: %v %q", p, bad)
	}
	s.proxies.Store(&p)
	for _, c := range []struct{ peer, xff, want string }{
		{"10.0.0.9:1", "1.2.3.4", "1.2.3.4"},
		{"[::ffff:10.0.0.9]:1", "1.2.3.4", "1.2.3.4"},
		{"10.0.0.9:1", "6.6.6.6, 1.2.3.4", "1.2.3.4"}, // the left entry came from the client
		{"10.0.0.9:1", "1.2.3.4, 172.17.0.1", "1.2.3.4"},
		{"10.0.0.9:1", "6.6.6.6, nonsense", "10.0.0.9"},
		{"10.0.0.9:1", "", "10.0.0.9"},
		{"10.0.0.8:1", "1.2.3.4", "10.0.0.8"},
		{"[fd00::1]:1", "2001:db8::5", "2001:db8::5"},
	} {
		if got := s.clientIP(proxyRequest(c.peer, c.xff)); got != c.want {
			t.Errorf("clientIP(%s, %q) = %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
	if u := s.redirectURL(r); u != "https://hw.example/api/auth/oidc/callback" {
		t.Errorf("redirect behind the proxy: %s", u)
	}
	for _, x := range []string{"0.0.0.0/0", "::/0", "proxy.lan", "10.0.0.300", "::ffff:0.0.0.0/96"} {
		if _, bad := parseProxies([]string{x}); bad == "" {
			t.Errorf("%s accepted", x)
		}
	}
}

func TestProxySetting(t *testing.T) {
	h, admin := newFullHarness(t)
	h.want(admin, "PUT", "/api/settings/proxies", map[string]any{"trusted": []string{"0.0.0.0/0"}}, 400, "invalid_proxy")
	out := h.want(admin, "PUT", "/api/settings/proxies", map[string]any{"trusted": []string{"192.168.90.203", "10.1.2.3/8"}}, 200, "")
	if got := fmt.Sprint(out["trusted"]); got != "[192.168.90.203 10.0.0.0/8]" || out["peer"] != "127.0.0.1" || out["viaProxy"] != false {
		t.Errorf("answer: %v", out)
	}
	// A fresh server reads it from the database.
	h.api.proxies.Store(nil)
	if ip := h.api.clientIP(proxyRequest("192.168.90.203:1", "1.2.3.4")); ip != "1.2.3.4" {
		t.Errorf("setting not loaded: %s", ip)
	}
	h.want(h.operator(), "GET", "/api/settings/proxies", nil, 403, "forbidden")
}

// signIn posts a login as if a proxy on 127.0.0.1 forwarded it for ip.
func (h *harness) signIn(ip, user, pw string) int {
	h.t.Helper()
	b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/auth/login", bytes.NewReader(b))
	req.Header.Set("X-Homewarden", "1")
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestLoginLockoutStaysWithTheClient(t *testing.T) {
	h, admin := newFullHarness(t)
	h.want(admin, "PUT", "/api/settings/proxies", map[string]any{"trusted": []string{"127.0.0.1"}}, 200, "")
	if c := h.signIn("10.0.0.1", "admin", "a-long-password"); c != 200 {
		t.Fatalf("first login: %d", c)
	}
	for i := range 6 {
		h.signIn("10.0.0.66", fmt.Sprintf("nobody%d", i), "x")
	}
	if c := h.signIn("10.0.0.66", "nobody", "x"); c != 429 {
		t.Errorf("attacker is not slowed down: %d", c)
	}
	if c := h.signIn("10.0.0.2", "admin", "a-long-password"); c != 200 {
		t.Errorf("another client behind the proxy is locked out: %d", c)
	}
	// Failing on the admin's own name from elsewhere: known addresses still get in, new
	// ones have to wait.
	for i := range 6 {
		h.signIn(fmt.Sprintf("10.0.1.%d", i), "admin", "wrong")
	}
	if c := h.signIn("10.0.0.9", "admin", "a-long-password"); c != 429 {
		t.Errorf("account limit gone: %d", c)
	}
	if c := h.signIn("10.0.0.1", "admin", "a-long-password"); c != 200 {
		t.Errorf("known address locked out: %d", c)
	}
}

// ---- API tokens

func (h *harness) bearer(method, path, token string, body any) (int, string) {
	h.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, h.srv.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out APIError
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out.Error
}

func TestTokensEndWithThePassword(t *testing.T) {
	h, admin := newFullHarness(t)
	viewer, _ := h.api.Store.RoleByName(context.Background(), "Viewer")
	c, id := h.login("bob", viewer.ID)
	create := func() string {
		tok, _ := h.want(c, "POST", "/api/me/tokens", map[string]any{"name": "x"}, 201, "")["token"].(string)
		return tok
	}
	alive := func(tok string) bool { code, _ := h.bearer("GET", "/api/me", tok, nil); return code == 200 }

	tok := create()
	if code, e := h.bearer("POST", "/api/me/tokens", tok, map[string]any{"name": "y"}); code != 403 || e != "session_required" {
		t.Errorf("token created a token: %d %s", code, e)
	}
	h.want(c, "PUT", "/api/me/password", map[string]any{"current": "another-password", "new": "next-password-1"}, 200, "")
	if !alive(tok) {
		t.Error("own change without the option revoked the token")
	}
	h.want(c, "PUT", "/api/me/password", map[string]any{"current": "next-password-1", "new": "next-password-2", "revokeTokens": true}, 200, "")
	if alive(tok) {
		t.Error("own change with the option kept the token")
	}
	tok = create()
	h.want(admin, "PUT", fmt.Sprintf("/api/users/%d", id), map[string]any{"username": "bob"}, 200, "")
	if !alive(tok) {
		t.Error("an edit without a password revoked the token")
	}
	h.want(admin, "PUT", fmt.Sprintf("/api/users/%d", id), map[string]any{"password": "admin-reset-it"}, 200, "")
	if alive(tok) {
		t.Error("token survived the admin reset")
	}
}

func TestTokenExpiry(t *testing.T) {
	h, admin := newFullHarness(t)
	h.want(admin, "POST", "/api/me/tokens", map[string]any{"name": "x", "expiresDays": -1}, 400, "invalid_expiry")
	out := h.want(admin, "POST", "/api/me/tokens", map[string]any{"name": "x", "expiresDays": 7}, 201, "")
	tok := out["token"].(string)
	exp := out["info"].(map[string]any)["expiresAt"].(float64)
	if d := time.Until(time.Unix(int64(exp), 0)); d < 6*24*time.Hour || d > 8*24*time.Hour {
		t.Errorf("expires in %s", d)
	}
	if code, _ := h.bearer("GET", "/api/me", tok, nil); code != 200 {
		t.Errorf("new token: %d", code)
	}
	h.api.Store.DB.Exec("UPDATE api_tokens SET expires_at = ?", time.Now().Unix()-1)
	if code, _ := h.bearer("GET", "/api/me", tok, nil); code != 401 {
		t.Errorf("expired token: %d", code)
	}
}

// ---- live events

// listen opens the event stream and returns its lines; the channel closes with it.
func (h *harness) listen(c *http.Client) <-chan string {
	h.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h.t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", h.srv.URL+"/api/events", nil)
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		h.t.Fatalf("events: %v %v", resp, err)
	}
	ch := make(chan string, 100)
	sc := bufio.NewScanner(resp.Body)
	sc.Scan() // "retry:" is sent once the stream is subscribed
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		for sc.Scan() {
			ch <- sc.Text()
		}
	}()
	return ch
}

// until collects lines up to the one that contains marker.
func until(t *testing.T, ch <-chan string, marker string) string {
	t.Helper()
	var all []string
	for {
		select {
		case l, ok := <-ch:
			if !ok {
				t.Fatal("stream closed")
			}
			all = append(all, l)
			if strings.Contains(l, marker) {
				return strings.Join(all, "\n")
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no %q in %q", marker, all)
		}
	}
}

func TestEventsRespectRoleAndGroups(t *testing.T) {
	h, admin := newFullHarness(t)
	ctx := context.Background()
	mk := func(name, group string) store.Device {
		d, err := h.api.Store.CreateDevice(ctx, store.Device{Name: name, Kind: "generic", GroupName: group, Status: "active"})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	a, b := mk("a", "A"), mk("b", "B")
	groupA, _ := h.login("ann", h.role("groupA", []string{"A"}, auth.PermDevicesView, auth.PermJobsView))
	noJobs, _ := h.login("nora", h.role("noJobs", nil, auth.PermDevicesView))
	streams := map[string]<-chan string{"admin": h.listen(admin), "groupA": h.listen(groupA), "noJobs": h.listen(noJobs)}

	br := h.api.dev.Events
	// A real job, so the runner's own log event is covered.
	run := jobs.New(h.api.Store, br)
	run.Handle("test", func(_ context.Context, r *jobs.Run) (string, any, error) {
		r.Log("secret-of-b")
		return store.JobSuccess, nil, nil
	})
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	run.Start(rctx, 1)
	watch := br.Subscribe()
	if _, err := run.Enqueue(ctx, store.Job{Type: "test", DeviceID: &b.ID, Params: json.RawMessage("{}")}); err != nil {
		t.Fatal(err)
	}
	for ev := range watch {
		if m, _ := ev.Data.(map[string]any); ev.Type == "job.status" && m["status"] == store.JobSuccess {
			break
		}
	}
	br.Unsubscribe(watch)
	br.Publish("device.state", map[string]any{"id": b.ID, "state": "state-of-b"})
	br.Publish("monitor.state", map[string]any{"id": 1, "name": "monitor-of-b", "deviceId": &b.ID})
	br.Publish("selfbackup.done", map[string]any{"path": "backup-path"})
	br.Publish("discovery.done", map[string]any{"x": "scan-result"})
	br.Publish("job.log", map[string]any{"id": 9, "text": "no-device-job", "deviceId": (*int64)(nil)})
	br.Publish("future.event", map[string]any{"x": "unknown-type"})
	br.Publish("job.log", map[string]any{"id": 10, "text": "log-of-a", "deviceId": &a.ID})
	br.Publish("device.changed", map[string]int64{"id": a.ID})

	ofB := []string{"secret-of-b", "state-of-b", "monitor-of-b"}
	rest := []string{"backup-path", "scan-result", "no-device-job", "unknown-type"}
	for name, hidden := range map[string][]string{
		"admin":  nil,
		"groupA": append(append([]string{}, ofB...), rest...),
		"noJobs": append([]string{"secret-of-b", "log-of-a"}, rest...),
	} {
		got := until(t, streams[name], "device.changed")
		for _, x := range append(append([]string{"log-of-a"}, ofB...), rest...) {
			want := true
			for _, y := range hidden {
				want = want && x != y
			}
			if strings.Contains(got, x) != want {
				t.Errorf("%s: %q visible = %v, want %v", name, x, !want, want)
			}
		}
	}
}

func TestEventStreamEndsWithTheSession(t *testing.T) {
	old := eventRecheck
	eventRecheck = 50 * time.Millisecond
	defer func() { eventRecheck = old }()
	h, admin := newFullHarness(t)
	viewer, _ := h.api.Store.RoleByName(context.Background(), "Viewer")
	c, id := h.login("bob", viewer.ID)
	ch := h.listen(c)
	until(t, ch, "keepalive")
	h.want(admin, "PUT", fmt.Sprintf("/api/users/%d", id), map[string]any{"disabled": true}, 200, "")
	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("stream of a disabled account stays open")
		}
	}
}

// ---- agent installer

func TestInstallerChecksums(t *testing.T) {
	old := AgentBinDir
	AgentBinDir = t.TempDir()
	defer func() { AgentBinDir = old }()
	h, admin := newFullHarness(t)
	h.api.AttachAgents(nil)
	bin := filepath.Join(AgentBinDir, "homewarden-agent-linux-amd64")
	os.WriteFile(bin, []byte("one"), 0o644)
	fetch := func(p string) string {
		resp, err := http.Get(h.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(resp.Body)
		return b.String()
	}
	d, _ := h.api.Store.CreateDevice(context.Background(), store.Device{Name: "pi", Kind: "generic", Status: "active"})
	sums := h.want(admin, "POST", fmt.Sprintf("/api/devices/%d/agent/enroll", d.ID), nil, 200, "")["sha256"].(map[string]any)
	sh, ps1 := fetch("/agent/install.sh"), fetch("/agent/install.ps1")
	if sums["sh"] != sha256Hex(sh) || sums["ps1"] != sha256Hex(ps1) {
		t.Error("the command's checksums do not match the served scripts")
	}
	if !strings.Contains(sh, `ARCH=amd64; SHA="`+sha256Hex("one")+`"`) || strings.Contains(sh+ps1, "@SHA_") {
		t.Error("binary checksum missing in the script")
	}
	os.WriteFile(bin, []byte("another build"), 0o644)
	if !strings.Contains(fetch("/agent/install.sh"), sha256Hex("another build")) {
		t.Error("checksum of a replaced binary is stale")
	}
	if out, err := exec.Command("sh", "-n", "-c", sh).CombinedOutput(); err != nil {
		t.Errorf("install.sh: %v %s", err, out)
	}
}

// ---- small ones

func TestDeviceConfigNull(t *testing.T) {
	h, admin := newFullHarness(t)
	d, _ := h.api.Store.CreateDevice(context.Background(), store.Device{Name: "x", Kind: "generic", Status: "active", Config: json.RawMessage("null")})
	h.want(admin, "PUT", fmt.Sprintf("/api/devices/%d/integration", d.ID), map[string]any{"kind": "generic", "settings": map[string]any{}}, 200, "")
	h.api.Store.DB.Exec("UPDATE devices SET config = 'null'")
	h.want(admin, "PUT", fmt.Sprintf("/api/devices/%d/guards", d.ID), []any{}, 200, "")
}
