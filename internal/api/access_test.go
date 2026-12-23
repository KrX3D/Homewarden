package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	builtin "github.com/KrX3D/Homewarden/integrations"
	"github.com/KrX3D/Homewarden/internal/auth"
	"github.com/KrX3D/Homewarden/internal/conn"
	"github.com/KrX3D/Homewarden/internal/discovery"
	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/integrations"
	"github.com/KrX3D/Homewarden/internal/jobs"
	"github.com/KrX3D/Homewarden/internal/monitor"
	"github.com/KrX3D/Homewarden/internal/presence"
	"github.com/KrX3D/Homewarden/internal/store"
)

// newFullHarness wires the routes the way main does and creates the admin.
func newFullHarness(t *testing.T) (*harness, *http.Client) {
	t.Helper()
	h := newHarness(t)
	s, st, ctx := h.api, h.api.Store, context.Background()
	br := events.New()
	s.AttachDevices(DeviceDeps{Events: br, Presence: presence.New(st, br), Scanner: discovery.New(ctx, st, br)})
	cs := &conn.Service{St: st, Vault: s.Vault}
	s.AttachCredentials(cs)
	reg := integrations.NewRegistry(t.TempDir(), st, builtin.FS)
	if err := reg.Load(ctx); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"home-assistant", "linux-apt", "docker"} {
		if _, err := reg.Install(ctx, integrations.BuiltinSource, id); err != nil {
			t.Fatal(err)
		}
	}
	run := jobs.New(st, br)
	s.AttachSoftware(SoftwareDeps{Registry: reg, Runner: run, Software: &jobs.Software{St: st, Reg: reg, Host: &integrations.Host{St: st, Vault: s.Vault, Conn: cs}, Runner: run, Events: br}})
	s.AttachBackups()
	mr := monitor.NewRunner(st, nil)
	mr.Creds = monitor.VaultCreds(st, s.Vault)
	s.AttachMonitors(mr)
	s.AttachAutomation(nil, nil)
	s.AttachMCP()
	admin := h.client()
	if code, out := h.do(admin, "POST", "/api/setup", map[string]string{"token": h.token, "username": "admin", "password": "a-long-password"}); code != 200 {
		t.Fatalf("setup: %d %v", code, out)
	}
	return h, admin
}

// login creates a user with the role and returns its client and id.
func (h *harness) login(name string, roleID int64) (*http.Client, int64) {
	h.t.Helper()
	hash, _ := auth.HashPassword("another-password")
	u, err := h.api.Store.CreateUser(context.Background(), name, hash, roleID)
	if err != nil {
		h.t.Fatal(err)
	}
	c := h.client()
	if code, out := h.do(c, "POST", "/api/auth/login", map[string]string{"username": name, "password": "another-password"}); code != 200 {
		h.t.Fatalf("login %s: %d %v", name, code, out)
	}
	return c, u.ID
}

func (h *harness) role(name string, groups []string, perms ...string) int64 {
	h.t.Helper()
	r, err := h.api.Store.CreateRole(context.Background(), name, perms, groups)
	if err != nil {
		h.t.Fatal(err)
	}
	return r.ID
}

func (h *harness) credential(name, typ, secret string) int64 {
	h.t.Helper()
	enc, _ := h.api.Vault.EncryptString(secret)
	c, err := h.api.Store.CreateCredential(context.Background(), store.Credential{Name: name, Type: typ, Username: "u", Secret: enc, Public: "ssh-ed25519 AAAA"})
	if err != nil {
		h.t.Fatal(err)
	}
	return c.ID
}

func (h *harness) want(c *http.Client, method, path string, body any, code int, errCode string) map[string]any {
	h.t.Helper()
	got, out := h.do(c, method, path, body)
	if e, _ := out["error"].(string); got != code || e != errCode {
		h.t.Errorf("%s %s %v: got %d %v, want %d %q", method, path, body, got, out, code, errCode)
	}
	return out
}

func (h *harness) operator() *http.Client {
	op, _ := h.api.Store.RoleByName(context.Background(), "Operator")
	c, _ := h.login("op", op.ID)
	return c
}

// sink accepts connections and returns everything that was sent to it.
func sink(t *testing.T) (port int, received func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(300 * time.Millisecond))
			b, _ := io.ReadAll(c)
			c.Close()
			ch <- string(b)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() string {
		select {
		case s := <-ch:
			return s
		case <-time.After(600 * time.Millisecond):
			return ""
		}
	}
}

func TestMonitorCannotLeakCredentials(t *testing.T) {
	h, admin := newFullHarness(t)
	op := h.operator()
	key := h.credential("key", store.CredSSHKey, "PRIVATE-KEY")
	pw := h.credential("db", store.CredPassword, "DB-PASSWORD")
	port, received := sink(t)
	mon := func(cred int64, port int) map[string]any {
		return map[string]any{"name": "r", "type": "redis", "interval": 60, "config": map[string]any{"host": "127.0.0.1", "port": port, "credentialId": cred, "timeout": 1}}
	}

	for _, path := range []string{"/api/monitors/test", "/api/monitors"} {
		h.want(op, "POST", path, mon(key, port), 400, "invalid_credential")
		h.want(admin, "POST", path, mon(key, port), 400, "invalid_credential")
		h.want(op, "POST", path, mon(pw, port), 403, "credential_permission")
	}
	if got := received(); got != "" {
		t.Fatalf("a refused request still sent %q", got)
	}
	// Written past the API (older versions): the runner refuses the type as well.
	res := h.api.monitors.Test(context.Background(), "redis", monitor.Config{Host: "127.0.0.1", Port: port, CredentialID: key, Timeout: 1}, nil)
	if res.OK || !strings.Contains(res.Msg, "ssh_key") || received() != "" {
		t.Fatalf("runner used an SSH key: %+v", res)
	}

	// The admin may; afterwards the operator can edit that monitor but not redirect it.
	h.want(admin, "POST", "/api/monitors/test", mon(pw, port), 200, "")
	if !strings.Contains(received(), "DB-PASSWORD") {
		t.Fatal("the admin's test did not log in")
	}
	id := itoa(int64(h.want(admin, "POST", "/api/monitors", mon(pw, port), 200, "")["id"].(float64)))
	renamed := mon(pw, port)
	renamed["name"] = "renamed"
	h.want(op, "PUT", "/api/monitors/"+id, renamed, 200, "")
	h.want(op, "PUT", "/api/monitors/"+id, mon(pw, port+1), 403, "credential_permission")
	h.want(op, "POST", "/api/monitors", mon(0, port), 200, "")
}

func TestDeviceCannotLeakCredentials(t *testing.T) {
	h, admin := newFullHarness(t)
	op := h.operator()
	tok := h.credential("ha", store.CredToken, "HA-TOKEN")
	pw := h.credential("ssh", store.CredPassword, "SSH-PASSWORD")
	presenceNone := map[string]any{"reach": map[string]any{"method": "none"}, "ready": map[string]any{"method": "none"}}
	dev := func(host, kind string, cfg map[string]any) map[string]any {
		b := map[string]any{"name": "d", "host": host, "kind": kind, "presence": presenceNone}
		if cfg != nil {
			b["config"] = cfg
		}
		return b
	}
	create := func(body map[string]any) string {
		return "/api/devices/" + itoa(int64(h.want(admin, "POST", "/api/devices", body, 201, "")["id"].(float64)))
	}

	// Credential in the device's settings.
	haCfg := map[string]any{"settings": map[string]any{"token": tok, "port": 8123}}
	ha := create(dev("10.0.0.1", "home-assistant", haCfg))
	h.want(op, "POST", "/api/devices", dev("10.6.6.6", "home-assistant", haCfg), 403, "credential_permission")
	h.want(op, "PUT", ha, dev("10.6.6.6", "home-assistant", haCfg), 403, "credential_permission")
	set := func(m map[string]any) map[string]any {
		return map[string]any{"kind": "home-assistant", "settings": m}
	}
	h.want(op, "PUT", ha+"/integration", set(map[string]any{"token": tok, "port": 8123, "url": "http://10.6.6.6"}), 403, "credential_permission")
	h.want(op, "PUT", ha+"/integration", set(map[string]any{"token": tok, "port": 1}), 403, "credential_permission")
	h.want(op, "PUT", ha+"/integration", set(map[string]any{"token": tok, "port": 8123, "batteryPercent": 15}), 200, "")
	d := dev("10.0.0.1", "home-assistant", nil)
	d["name"] = "renamed"
	h.want(op, "PUT", ha, d, 200, "")
	// Taking the credential away is fine, putting it back after a move is not.
	h.want(op, "PUT", ha+"/integration", set(map[string]any{}), 200, "")
	h.want(op, "PUT", ha, dev("10.6.6.6", "home-assistant", nil), 200, "")
	h.want(op, "PUT", ha+"/integration", set(map[string]any{"token": tok}), 403, "credential_permission")

	// SSH connection.
	box := create(dev("10.0.0.2", "generic", nil))
	sshConn := map[string]any{"method": "ssh", "port": 22, "credentialId": pw}
	h.want(op, "PUT", box+"/connection", sshConn, 403, "credential_permission")
	h.want(op, "POST", box+"/connection/install-key", map[string]any{"user": "x", "password": "y", "credentialId": h.credential("k", store.CredSSHKey, "K")}, 403, "credential_permission")
	h.want(admin, "PUT", box+"/connection", sshConn, 200, "")
	h.want(op, "PUT", box+"/connection", map[string]any{"method": "ssh", "port": 22, "credentialId": pw, "sudo": true}, 200, "")
	h.want(op, "PUT", box+"/connection", map[string]any{"method": "ssh", "port": 2222, "credentialId": pw}, 403, "credential_permission")
	h.want(op, "PUT", box, dev("10.6.6.6", "generic", nil), 403, "credential_permission")

	// Shared by the integration: any device switched to it would get the credential.
	plain := create(dev("10.6.6.6", "generic", nil))
	h.want(op, "PUT", plain+"/integration", map[string]any{"kind": "linux-apt", "settings": map[string]any{}}, 200, "")
	h.want(admin, "PUT", "/api/integrations/home-assistant/defaults", map[string]any{"settings": map[string]any{"token": tok}}, 200, "")
	h.want(op, "PUT", plain+"/integration", set(map[string]any{}), 403, "credential_permission")
	h.want(op, "POST", "/api/devices", dev("10.6.6.6", "home-assistant", nil), 403, "credential_permission")
	h.want(op, "POST", "/api/devices", dev("10.6.6.6", "generic", nil), 201, "")
}

// The other places that take a credential, for roles that may edit them.
func TestSettingsCredentialsNeedPermission(t *testing.T) {
	h, admin := newFullHarness(t)
	c, _ := h.login("cfg", h.role("cfg", nil, auth.PermBackupsManage, auth.PermIntegrationsManage, auth.PermSettingsManage))
	pw, tok := h.credential("p", store.CredPassword, "P"), h.credential("t", store.CredToken, "T")
	target := func(host string, cred int64) map[string]any {
		return map[string]any{"name": "nas", "type": "smb", "config": map[string]any{"host": host, "share": "b", "credentialId": cred}}
	}
	h.want(c, "POST", "/api/backup-targets/test", target("127.0.0.1", pw), 403, "credential_permission")
	h.want(c, "POST", "/api/backup-targets", target("127.0.0.1", pw), 403, "credential_permission")
	h.want(admin, "POST", "/api/backup-targets", target("127.0.0.1", tok), 400, "invalid_credential")
	id := itoa(int64(h.want(admin, "POST", "/api/backup-targets", target("127.0.0.1", pw), 200, "")["id"].(float64)))
	h.want(c, "PUT", "/api/backup-targets/"+id, target("127.0.0.1", pw), 200, "")
	h.want(c, "PUT", "/api/backup-targets/"+id, target("127.0.0.2", pw), 403, "credential_permission")
	h.want(c, "PUT", "/api/settings/mqtt", map[string]any{"broker": "tcp://127.0.0.1:1", "credentialId": pw}, 403, "credential_permission")
	h.want(c, "PUT", "/api/settings/github", map[string]any{"credentialId": tok}, 403, "credential_permission")
	h.want(c, "PUT", "/api/integrations/home-assistant/defaults", map[string]any{"settings": map[string]any{"token": tok}}, 403, "credential_permission")
	h.want(c, "PUT", "/api/integrations/home-assistant/defaults", map[string]any{"settings": map[string]any{"batteryPercent": 10}}, 200, "")
}

func TestDeviceGroupsCoverBackupsMonitorsAndJobs(t *testing.T) {
	h, admin := newFullHarness(t)
	ctx, st := context.Background(), h.api.Store
	c, _ := h.login("a", h.role("group a", []string{"A"}, auth.PermDevicesView, auth.PermDevicesManage, auth.PermBackupsRun, auth.PermUpdatesRun, auth.PermJobsView))
	folder := t.TempDir()
	os.WriteFile(filepath.Join(folder, "f"), []byte("config"), 0o600)
	cfg, _ := json.Marshal(map[string]string{"folder": folder})
	target, err := st.SaveBackupTarget(ctx, store.BackupTarget{Name: "t", Type: "local", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	h.api.sw.Runner.Handle("scan", func(context.Context, *jobs.Run) (string, any, error) { return "success", nil, nil })
	type rows struct{ dev, mon, backup, job, window string }
	add := func(group string) (r rows) {
		d, err := st.CreateDevice(ctx, store.Device{Name: group, GroupName: group, Kind: "generic"})
		if err != nil {
			t.Fatal(err)
		}
		m, _ := st.SaveMonitor(ctx, store.Monitor{Name: "mon-" + group, Type: "push", DeviceID: &d.ID, Interval: 60, PushToken: "push-" + group})
		if err := st.AddBackup(ctx, store.Backup{DeviceID: d.ID, TargetID: &target.ID, Name: "f", Path: "f"}); err != nil {
			t.Fatal(err)
		}
		b, _ := st.Backups(ctx, d.ID)
		j, err := h.api.sw.Runner.Enqueue(ctx, store.Job{Type: "scan", DeviceID: &d.ID, Title: "x"})
		if err != nil {
			t.Fatal(err)
		}
		st.AddMaintenance(ctx, store.Maintenance{Title: group, DeviceID: &d.ID, Starts: 1, Ends: time.Now().Unix() + 999})
		ws, _ := st.MaintenanceWindows(ctx)
		for _, w := range ws {
			if w.Title == group {
				r.window = itoa(w.ID)
			}
		}
		r.dev, r.mon, r.backup, r.job = itoa(d.ID), itoa(m.ID), itoa(b[0].ID), itoa(j.ID)
		return r
	}
	a, b := add("A"), add("B")
	n := func(s string) json.Number { return json.Number(s) }
	push := func(dev string) map[string]any {
		return map[string]any{"name": "x", "type": "push", "deviceId": n(dev)}
	}
	ping := func(dev string) map[string]any {
		return map[string]any{"name": "x", "type": "tcp", "deviceId": n(dev), "config": map[string]any{"host": "127.0.0.1", "port": 1, "timeout": 1}}
	}

	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/backups/" + b.backup + "/download", nil},
		{"POST", "/api/backups/" + b.backup + "/restore", map[string]any{}},
		{"POST", "/api/backups/" + b.backup + "/restore", map[string]any{"deviceId": n(a.dev)}},
		{"POST", "/api/backups/" + a.backup + "/restore", map[string]any{"deviceId": n(b.dev)}},
		{"GET", "/api/monitors/" + b.mon + "/results", nil},
		{"PUT", "/api/monitors/" + b.mon, push(a.dev)},
		{"PUT", "/api/monitors/" + a.mon, push(b.dev)},
		{"POST", "/api/monitors", push(b.dev)},
		{"POST", "/api/monitors/test", ping(b.dev)},
		{"DELETE", "/api/monitors/" + b.mon, nil},
		{"POST", "/api/jobs/" + b.job + "/cancel", nil},
		{"POST", "/api/maintenance", map[string]any{"title": "x", "deviceId": n(b.dev), "starts": 1, "ends": 2}},
		{"DELETE", "/api/maintenance/" + b.window, nil},
	} {
		h.want(c, tc.method, tc.path, tc.body, 404, "not_found")
	}

	text := func(c *http.Client, method, path, body string) string {
		req, _ := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
		req.Header.Set(csrfHeader, "1")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return string(raw)
	}
	has := func(name, body, in, out string) {
		t.Helper()
		if !strings.Contains(body, in) || out != "" && strings.Contains(body, out) {
			t.Errorf("%s: want %q and not %q in %s", name, in, out, body)
		}
	}
	has("monitors", text(c, "GET", "/api/monitors", ""), "push-A", "mon-B")
	has("backups", text(c, "GET", "/api/backups", ""), `"deviceId":`+a.dev, `"deviceId":`+b.dev)
	has("maintenance", text(c, "GET", "/api/maintenance", ""), `"A"`, `"B"`)
	has("admin monitors", text(admin, "GET", "/api/monitors", ""), "push-B", "")
	st.SetSetting(ctx, "mcp.enabled", "1")
	has("mcp", text(c, "POST", "/api/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"monitors"}}`), "mon-A", "mon-B")
	viewer, _ := st.RoleByName(ctx, "Viewer")
	v, _ := h.login("viewer", viewer.ID)
	has("viewer monitors", text(v, "GET", "/api/monitors", ""), "mon-B", "push-B")

	// Own group keeps working.
	if got := text(c, "GET", "/api/backups/"+a.backup+"/download", ""); got != "config" {
		t.Errorf("own backup: %q", got)
	}
	h.want(c, "POST", "/api/jobs/"+a.job+"/cancel", nil, 200, "")
	h.want(c, "PUT", "/api/monitors/"+a.mon, push(a.dev), 200, "")
	h.want(c, "DELETE", "/api/maintenance/"+a.window, nil, 200, "")
	h.want(c, "DELETE", "/api/monitors/"+a.mon, nil, 200, "")
	h.want(admin, "DELETE", "/api/monitors/"+b.mon, nil, 200, "")
}

func TestUserManagerCannotEscalate(t *testing.T) {
	h, admin := newFullHarness(t)
	ctx, st := context.Background(), h.api.Store
	own := h.role("helpdesk", []string{"A"}, auth.PermUsersManage, auth.PermDevicesView, auth.PermJobsView)
	c, me := h.login("helpdesk", own)
	adminRole, _ := st.RoleByName(ctx, "Admin")
	viewer, _ := st.RoleByName(ctx, "Viewer") // sees every device, this user only group A
	guest := h.role("guest", []string{"a"}, auth.PermDevicesView)
	boss, _ := st.UserByName(ctx, "admin")
	role := func(id int64) map[string]any { return map[string]any{"roleId": id} }
	user := func(name string, id int64) map[string]any {
		return map[string]any{"username": name, "password": "another-password", "roleId": id}
	}
	const denied = "role_too_high"
	mine, his := "/api/users/"+itoa(me), "/api/users/"+itoa(boss.ID)

	h.want(c, "PUT", mine, role(adminRole.ID), 403, denied)
	h.want(c, "PUT", mine, role(viewer.ID), 403, denied)
	h.want(c, "POST", "/api/users", user("evil", adminRole.ID), 403, denied)
	h.want(c, "PUT", his, map[string]any{"password": "taken-over-now"}, 403, denied)
	h.want(c, "POST", his+"/reset-totp", nil, 403, denied)
	h.want(c, "DELETE", his, nil, 403, denied)
	h.want(c, "POST", "/api/roles", map[string]any{"name": "x", "permissions": []string{auth.PermCredentialsManage}, "groups": []string{"A"}}, 403, denied)
	h.want(c, "PUT", "/api/roles/"+itoa(own), map[string]any{"name": "helpdesk", "permissions": []string{auth.PermUsersManage, auth.PermSettingsManage}, "groups": []string{"A"}}, 403, denied)
	h.want(c, "PUT", "/api/roles/"+itoa(own), map[string]any{"name": "helpdesk", "permissions": []string{auth.PermUsersManage}, "groups": []string{}}, 403, denied)
	h.want(c, "DELETE", "/api/roles/"+itoa(h.role("strong", nil, auth.PermSettingsManage)), nil, 403, denied)

	out := h.want(c, "POST", "/api/users", user("kid", guest), 201, "")
	kid := "/api/users/" + itoa(int64(out["id"].(float64)))
	h.want(c, "PUT", kid, map[string]any{"password": "a-new-password"}, 200, "")
	h.want(c, "POST", kid+"/reset-totp", nil, 200, "")
	h.want(c, "DELETE", kid, nil, 200, "")
	h.want(c, "PUT", mine, map[string]any{"username": "desk", "roleId": own}, 200, "")
	h.want(admin, "PUT", mine, role(adminRole.ID), 200, "")
}
