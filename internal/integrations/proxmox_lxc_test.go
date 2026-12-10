package integrations

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakePVE serves a node with one running LXC 103; snapshots fail unless snapOK.
func fakePVE(t *testing.T, snapOK bool) *httptest.Server {
	routes := map[string]any{
		"/api2/json/nodes":                      []map[string]any{{"node": "pve"}},
		"/api2/json/version":                    map[string]any{"version": "8.3.0"},
		"/api2/json/nodes/pve/apt/update":       []map[string]any{},
		"/api2/json/nodes/pve/status":           map[string]any{},
		"/api2/json/nodes/pve/lxc":              []map[string]any{{"vmid": 103, "name": "adguard", "status": "running"}},
		"/api2/json/nodes/pve/qemu":             []map[string]any{},
		"/api2/json/nodes/pve/lxc/103/snapshot": []map[string]any{},
	}
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/snapshot") && !snapOK {
			w.WriteHeader(500)
			w.Write([]byte(`{"message":"snapshot feature is not available"}`))
			return
		}
		if r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/snapshot") {
			json.NewEncoder(w).Encode(map[string]any{"data": "UPID:pve:1"})
			return
		}
		if strings.Contains(r.URL.Path, "/tasks/") {
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"status": "stopped", "exitstatus": "OK"}})
			return
		}
		data, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
}

type fakeShell struct {
	mu   sync.Mutex
	cmds []string
}

func (f *fakeShell) exec(cmd string, sudo bool) (string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, cmd)
	if strings.Contains(cmd, "apt-get -s") {
		return "Inst libssl3 [3.0.11] (3.0.13 Debian-Security:12/stable-security [amd64])\n", 0
	}
	return "", 0
}

// index of the first command containing all parts, -1 if none.
func (f *fakeShell) find(parts ...string) int {
	for i, c := range f.cmds {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(c, p)
		}
		if all {
			return i
		}
	}
	return -1
}

// LXCs have no daily list refresh like the host: detect must refresh before simulating.
func TestProxmoxLXCListsRefreshed(t *testing.T) {
	srv := fakePVE(t, true)
	defer srv.Close()
	sh := &fakeShell{}
	if _, err := runFnExec(t, "proxmox", srv, map[string]any{"insecure": true}, sh.exec, "detect"); err != nil {
		t.Fatal(err)
	}
	up, sim := sh.find("pct exec 103", "apt-get update"), sh.find("pct exec 103", "apt-get -s")
	if up < 0 || sim < 0 || up > sim {
		t.Fatalf("want apt-get update before apt-get -s in LXC 103, got %q", sh.cmds)
	}
}

// A storage without snapshot support must not cancel the LXC update (unless required).
func TestProxmoxLXCUpdateWithoutSnapshot(t *testing.T) {
	srv := fakePVE(t, false)
	defer srv.Close()
	sh := &fakeShell{}
	if _, err := runFnExec(t, "proxmox", srv, map[string]any{"insecure": true}, sh.exec, "update", []string{"lxc:103"}); err != nil {
		t.Fatal(err)
	}
	up, dist := sh.find("pct exec 103", "apt-get update"), sh.find("pct exec 103", "dist-upgrade")
	if dist < 0 || up < 0 || up > dist {
		t.Fatalf("want refresh then dist-upgrade in LXC 103, got %q", sh.cmds)
	}

	sh = &fakeShell{}
	_, err := runFnExec(t, "proxmox", srv, map[string]any{"insecure": true, "requireSnapshot": true}, sh.exec, "update", []string{"lxc:103"})
	if err == nil || sh.find("dist-upgrade") >= 0 {
		t.Fatalf("requireSnapshot: want failure and no upgrade, got err=%v cmds=%q", err, sh.cmds)
	}
}
