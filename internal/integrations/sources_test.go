package integrations

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KrX3D/Homewarden/internal/store"
)

// The test credential is user "root@pam!hw", secret "secret-uuid" (see runFn).

func TestAdGuard(t *testing.T) {
	var updated bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "root@pam!hw" || p != "secret-uuid" {
			w.WriteHeader(401)
			return
		}
		var data any
		switch r.URL.Path {
		case "/control/status":
			data = map[string]any{"version": "v0.107.52", "protection_enabled": false, "running": true}
		case "/control/stats":
			data = map[string]any{"num_dns_queries": 45280, "num_blocked_filtering": 14027, "avg_processing_time": 0.0042, "time_units": "hours", "dns_queries": []int{1, 2, 3}}
		case "/control/filtering/status":
			data = map[string]any{"filters": []map[string]any{{"url": "https://a", "enabled": true, "rules_count": 100}, {"url": "https://b", "enabled": false, "rules_count": 50}},
				"user_rules": []string{"! comment", "||ads.example^", ""}}
		case "/control/version.json":
			data = map[string]any{"new_version": "v0.107.55", "can_autoupdate": true}
		case "/control/rewrite/list":
			data = []map[string]any{{"domain": "*.krx3d.de", "answer": "192.168.90.203"}}
		case "/control/dns_info":
			data = map[string]any{"upstream_dns": []string{"# comment", "https://dns.quad9.net/dns-query", ""}}
		case "/control/update":
			updated = true
			data = map[string]any{}
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(data)
	}))
	defer srv.Close()
	res := runDetect(t, "adguard", srv, map[string]any{"login": 1})
	f := res["facts"].(map[string]any)
	if f["queries"] != float64(45280) || f["blockedPct"] != float64(31) || f["protection"] != false || f["rules"] != float64(100) || f["customRules"] != float64(1) || f["avgMs"] != 4.2 {
		t.Fatalf("facts: %v", f)
	}
	parts, _ := f["syncParts"].(map[string]any)
	if len(parts) != 4 || f["rewrites"] != float64(1) || len(f["upstreams"].([]any)) != 1 {
		t.Fatalf("sync parts: %v rewrites %v upstreams %v", parts, f["rewrites"], f["upstreams"])
	}
	if w, _ := json.Marshal(f["warnings"]); string(w) != `["adguard_protection_off"]` {
		t.Fatalf("warnings: %s", w)
	}
	c := res["components"].([]any)[0].(map[string]any)
	if c["installed"] != "0.107.52" || c["available"] != "0.107.55" || c["updatable"] != true {
		t.Fatalf("component: %v", c)
	}
	if _, err := runFn(t, "adguard", srv, map[string]any{"login": 1}, "update", []string{"*"}); err != nil || !updated {
		t.Fatalf("update: %v %v", err, updated)
	}
}

func TestNginxProxyManager(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any
		switch {
		case r.URL.Path == "/api/":
			data = map[string]any{"status": "OK", "version": map[string]any{"major": 2, "minor": 12, "revision": 1}}
		case r.URL.Path == "/api/tokens" && r.Method == "POST":
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			if in["identity"] != "root@pam!hw" || in["secret"] != "secret-uuid" {
				w.WriteHeader(401)
				return
			}
			data = map[string]any{"token": "jwt", "expires": "2030-01-01"}
		case r.Header.Get("Authorization") != "Bearer jwt":
			w.WriteHeader(401)
			return
		case r.URL.Path == "/api/nginx/proxy-hosts":
			data = []map[string]any{{"id": 1, "domain_names": []string{"ha.krx3d.de"}, "enabled": true, "meta": map[string]any{"nginx_online": true}},
				{"id": 2, "domain_names": []string{"old.krx3d.de"}, "enabled": true, "meta": map[string]any{"nginx_online": false}},
				{"id": 3, "domain_names": []string{"off.krx3d.de"}, "enabled": false}}
		case r.URL.Path == "/api/nginx/certificates":
			data = []map[string]any{{"nice_name": "*.krx3d.de", "domain_names": []string{"*.krx3d.de"}, "expires_on": "2020-01-31 10:00:00", "provider": "letsencrypt"}}
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(data)
	}))
	defer srv.Close()
	res := runDetect(t, "nginx-proxy-manager", srv, map[string]any{"login": 1, "releaseCheck": false})
	f := res["facts"].(map[string]any)
	if f["version"] != "2.12.1" || f["enabledHosts"] != float64(2) || f["offlineHosts"] != float64(1) {
		t.Fatalf("facts: %v", f)
	}
	certs, _ := json.Marshal(f["certs"])
	if !strings.Contains(string(certs), `"expires":1580464800`) {
		t.Fatalf("certs: %s", certs)
	}
	if w, _ := json.Marshal(f["warnings"]); string(w) != `["npm_host_offline","npm_cert_expiring"]` {
		t.Fatalf("warnings: %s", w)
	}
}

// TestNPMUpstreams: an enabled host whose forward port is closed gets npm_upstream_down
// with its name in warningDetails; unresolvable names and ignored hosts do not count.
func TestNPMUpstreams(t *testing.T) {
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	openPort := open.Addr().(*net.TCPAddr).Port
	host := func(id int, domain, fh string, fp int, enabled bool) map[string]any {
		return map[string]any{"id": id, "domain_names": []string{domain}, "enabled": enabled, "forward_host": fh, "forward_port": fp, "meta": map[string]any{"nginx_online": true}}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any
		switch r.URL.Path {
		case "/api/":
			data = map[string]any{"version": map[string]any{"major": 2, "minor": 12, "revision": 1}}
		case "/api/tokens":
			data = map[string]any{"token": "jwt"}
		case "/api/nginx/proxy-hosts":
			data = []map[string]any{
				host(1, "ha.krx3d.de", "127.0.0.1", openPort, true),
				host(2, "ha2.krx3d.de", "127.0.0.1", openPort, true),
				host(3, "homematic.krx3d.de", "127.0.0.1", closedPort, true),
				host(4, "octopi.krx3d.de", "127.0.0.2", closedPort, true),
				host(5, "app.krx3d.de", "app-container.invalid", 8080, true),
				host(6, "off.krx3d.de", "127.0.0.1", closedPort+1, false),
			}
		case "/api/nginx/certificates":
			data = []any{}
		}
		json.NewEncoder(w).Encode(data)
	}))
	defer srv.Close()
	res := runDetect(t, "nginx-proxy-manager", srv, map[string]any{"login": 1, "releaseCheck": false, "upstreamIgnore": " Octopi.krx3d.de "})
	f := res["facts"].(map[string]any)
	if w, _ := json.Marshal(f["warnings"]); string(w) != `["npm_upstream_down"]` {
		t.Fatalf("warnings: %s", w)
	}
	want := fmt.Sprintf("homematic.krx3d.de -> 127.0.0.1:%d", closedPort)
	if d := f["warningDetails"].(map[string]any)["npm_upstream_down"]; d != want {
		t.Fatalf("details: %v, want %s", d, want)
	}
	// 127.0.0.1:open (two hosts, one probe), closed, the unresolvable name.
	if f["upstreamsChecked"] != float64(3) {
		t.Fatalf("checked: %v", f["upstreamsChecked"])
	}
	if u, _ := json.Marshal(f["upstreamUnresolved"]); !strings.Contains(string(u), "app-container.invalid:8080") {
		t.Fatalf("unresolved: %s", u)
	}

	// Switched off: no probes, no warning.
	res = runDetect(t, "nginx-proxy-manager", srv, map[string]any{"login": 1, "releaseCheck": false, "upstreamCheck": false})
	if f := res["facts"].(map[string]any); f["warnings"] != nil || f["upstreamsChecked"] != nil {
		t.Fatalf("upstreamCheck off: %v", f)
	}
}

// TestNPMUpstreamsSleeping: a closed upstream at the address of a device Homewarden
// knows as offline, or one with a planned wake-up, is sleeping, not down. A device
// that is online without a wake schedule still counts as down.
func TestNPMUpstreamsSleeping(t *testing.T) {
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	port := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	host := func(id int, domain, fh string) map[string]any {
		return map[string]any{"id": id, "domain_names": []string{domain}, "enabled": true, "forward_host": fh, "forward_port": port, "meta": map[string]any{"nginx_online": true}}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any
		switch r.URL.Path {
		case "/api/":
			data = map[string]any{"version": map[string]any{"major": 2, "minor": 12, "revision": 1}}
		case "/api/tokens":
			data = map[string]any{"token": "jwt"}
		case "/api/nginx/proxy-hosts":
			data = []map[string]any{
				host(1, "printer.krx3d.de", "127.0.0.3"),
				host(2, "pbs.krx3d.de", "127.0.0.4"),
				host(3, "nas.krx3d.de", "127.0.0.5"),
				host(4, "shared.krx3d.de", "127.0.0.6"),
			}
		case "/api/nginx/certificates":
			data = []any{}
		}
		json.NewEncoder(w).Encode(data)
	}))
	defer srv.Close()
	setup := func(st *store.Store) {
		ctx := context.Background()
		add := func(name, ip, state, config string) {
			d, err := st.CreateDevice(ctx, store.Device{Name: name, Host: ip, Config: json.RawMessage(config)})
			if err != nil {
				t.Fatal(err)
			}
			if state != "" {
				st.SetDeviceState(ctx, d.ID, state, 1)
			}
		}
		add("npm itself", "127.0.0.2", "", "{}") // id 1 = the device the script runs for
		add("Printer", "127.0.0.3", store.StateOffline, "{}")
		add("PBS", "127.0.0.4", store.StateReady, `{"wake":{"schedule":"0 2 * * *"}}`)
		add("NAS", "127.0.0.5", store.StateReady, "{}")
		add("Shared off", "127.0.0.6", store.StateOffline, "{}")
		add("Shared on", "127.0.0.6", store.StateReady, "{}")
	}
	out, err := runFnSetup(t, "nginx-proxy-manager", srv, map[string]any{"login": 1, "releaseCheck": false}, nil, setup, "detect")
	if err != nil {
		t.Fatal(err)
	}
	var res map[string]any
	json.Unmarshal(out, &res)
	f := res["facts"].(map[string]any)
	sl, _ := json.Marshal(f["upstreamSleeping"])
	for _, want := range []string{`"devices":"Printer"`, `"devices":"PBS"`} {
		if !strings.Contains(string(sl), want) {
			t.Fatalf("sleeping %s: missing %s", sl, want)
		}
	}
	if strings.Contains(string(sl), "nas.") || strings.Contains(string(sl), "shared.") {
		t.Fatalf("online devices must not sleep: %s", sl)
	}
	d := f["warningDetails"].(map[string]any)["npm_upstream_down"].(string)
	if !strings.Contains(d, "nas.krx3d.de") || !strings.Contains(d, "shared.krx3d.de") || strings.Contains(d, "printer") || strings.Contains(d, "pbs") {
		t.Fatalf("down: %s", d)
	}
}

func TestGiteaPullRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token secret-uuid" {
			w.WriteHeader(401)
			return
		}
		var data any
		switch r.URL.Path {
		case "/api/v1/version":
			data = map[string]any{"version": "1.22.3"}
		case "/api/v1/repos/issues/search":
			data = []map[string]any{
				{"number": 4, "title": "Update dependency go to v1.27", "user": map[string]any{"login": "renovate-bot"}, "repository": map[string]any{"full_name": "KrX/HomeClaude"}, "html_url": "http://g/1", "created_at": "2026-11-10T10:00:00Z"},
				{"number": 9, "title": "Fix login", "user": map[string]any{"login": "KrX"}, "repository": map[string]any{"full_name": "KrX/MediaWatch"}, "html_url": "http://g/2", "created_at": "2026-11-11T10:00:00Z"},
			}
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(data)
	}))
	defer srv.Close()
	res := runDetect(t, "gitea", srv, map[string]any{"releaseCheck": false})
	f := res["facts"].(map[string]any)
	prs := f["pullRequests"].([]any)
	if f["openPRs"] != float64(2) || f["botPRs"] != float64(1) || prs[0].(map[string]any)["repo"] != "KrX/MediaWatch" {
		t.Fatalf("facts: %v", f)
	}
}

// Gitea Actions: a non-admin token falls back to the user's runners and runs; the
// newest finished run per workflow and branch counts, PR runs are left out.
func TestGiteaActions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any
		switch r.URL.Path {
		case "/api/v1/version":
			data = map[string]any{"version": "1.25.2"}
		case "/api/v1/repos/issues/search":
			data = []any{}
		case "/api/v1/admin/actions/runners", "/api/v1/admin/actions/runs":
			w.WriteHeader(403)
			return
		case "/api/v1/user/actions/runners":
			data = map[string]any{"runners": []any{
				map[string]any{"id": 1, "name": "nas-runner", "status": "idle"},
				map[string]any{"id": 2, "name": "pi-runner", "status": "offline"},
				map[string]any{"id": 3, "name": "old", "status": "offline", "disabled": true},
			}}
		case "/api/v1/user/actions/runs":
			repo := map[string]any{"full_name": "KrX/HomeClaude"}
			data = map[string]any{"workflow_runs": []any{
				map[string]any{"id": 9, "event": "pull_request", "status": "completed", "conclusion": "failure", "path": "docker.yml@refs/pull/4/head", "head_branch": "renovate/go", "repository": repo},
				map[string]any{"id": 8, "event": "push", "status": "in_progress", "path": "docker.yml@refs/heads/main", "head_branch": "main", "repository": repo},
				map[string]any{"id": 7, "event": "push", "status": "completed", "conclusion": "failure", "path": ".gitea/workflows/docker.yml@refs/heads/main", "head_branch": "main", "repository": repo, "html_url": "http://g/run/7"},
				map[string]any{"id": 6, "event": "push", "status": "completed", "conclusion": "success", "path": ".gitea/workflows/docker.yml@refs/heads/main", "head_branch": "main", "repository": repo},
				map[string]any{"id": 5, "event": "push", "status": "completed", "conclusion": "success", "path": "test.yml@refs/heads/main", "head_branch": "main", "repository": repo},
				map[string]any{"id": 4, "event": "push", "status": "completed", "conclusion": "failure", "path": "test.yml@refs/heads/main", "head_branch": "main", "repository": repo},
			}}
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(data)
	}))
	defer srv.Close()
	res := runDetect(t, "gitea", srv, map[string]any{"releaseCheck": false})
	f := res["facts"].(map[string]any)
	w, _ := json.Marshal(f["warnings"])
	d, _ := json.Marshal(f["warningDetails"])
	if string(w) != `["gitea_runner_offline","gitea_actions_failed"]` || f["runners"] != float64(3) ||
		string(d) != `{"gitea_actions_failed":"KrX/HomeClaude docker.yml (main)","gitea_runner_offline":"pi-runner"}` {
		t.Fatalf("facts: %v", f)
	}
}
