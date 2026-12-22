package integrations

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	builtin "github.com/KrX3D/Homewarden/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

// Fake-based tests for the device integrations: every ctx.http request (the device and
// GitHub, Synology, SMLIGHT, bitShake) goes to an in-process handler through
// Host.Transport, so scripts run unchanged against canned answers, without a network.

// fakeHost is the device address the fakes answer for.
const fakeHost = "dev.lan"

// handlerTransport serves requests with a handler in-process. r.URL keeps the full
// URL, so handlers switch on r.URL.Hostname() and r.URL.Path.
type handlerTransport struct{ h http.Handler }

func (ht handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	in := r.Clone(r.Context())
	in.RequestURI = r.URL.RequestURI()
	in.Host = r.URL.Host
	if in.Body == nil {
		in.Body = http.NoBody
	}
	rec := httptest.NewRecorder()
	ht.h.ServeHTTP(rec, in)
	if r.Body != nil {
		r.Body.Close()
	}
	res := rec.Result()
	res.Request = r
	return res, nil
}

// fakeCred in settings becomes a stored credential (its id replaces it).
type fakeCred struct{ typ, user, secret string }

// runFake installs the built-in integration and calls fn for a device at fakeHost
// with h answering all HTTP. ctx.sleep returns at once. Log lines are returned too.
func runFake(t *testing.T, id string, settings map[string]any, h http.HandlerFunc, fn string, arg any) (json.RawMessage, string, error) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, _ := vault.Load(dir)
	for k, val := range settings {
		fc, ok := val.(fakeCred)
		if !ok {
			continue
		}
		sec, _ := v.EncryptString(fc.secret)
		c, err := st.CreateCredential(ctx, store.Credential{Name: k, Type: fc.typ, Username: fc.user, Secret: sec})
		if err != nil {
			t.Fatal(err)
		}
		settings[k] = c.ID
	}
	in, err := NewRegistry(dir, st, builtin.FS).Install(ctx, BuiltinSource, id)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]any{"settings": settings})
	host := &Host{St: st, Vault: v, Transport: handlerTransport{h}, Sleep: func(time.Duration) {}}
	var logs []string
	out, err := host.Call(ctx, in, store.Device{ID: 1, Name: "dev", Host: fakeHost, Config: cfg}, fn, arg, func(l string) {
		logs = append(logs, l)
		t.Log(l)
	})
	return out, strings.Join(logs, "\n"), err
}

// detectResult is the decoded answer of detect().
type detectResult struct {
	Facts      map[string]any   `json:"facts"`
	Components []map[string]any `json:"components"`
}

func mustDetect(t *testing.T, id string, settings map[string]any, h http.HandlerFunc) detectResult {
	t.Helper()
	out, _, err := runFake(t, id, settings, h, "detect", map[string]any{"fresh": true})
	if err != nil {
		t.Fatalf("%s detect: %v", id, err)
	}
	var res detectResult
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("%s detect: %v in %s", id, err, out)
	}
	return res
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func meta(c map[string]any) map[string]any {
	m, _ := c["meta"].(map[string]any)
	return m
}

func hasWarning(facts map[string]any, code string) bool {
	ws, _ := facts["warnings"].([]any)
	for _, w := range ws {
		if w == code {
			return true
		}
	}
	return false
}

func wantErr(t *testing.T, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Fatalf("error %v, want it to contain %q", err, part)
	}
}

// ---- WLED ----------------------------------------------------------------------

type fakeWLED struct {
	t        *testing.T
	ver      string
	release  string
	uploaded []byte
	filename string
	answer   string // body of the /update answer
}

func (f *fakeWLED) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Hostname() + r.URL.Path {
	case fakeHost + "/json/info":
		writeJSON(w, map[string]any{"ver": f.ver, "release": f.release, "arch": "esp32", "repo": "wled/WLED", "name": "Desk",
			"leds": map[string]any{"count": 30}, "wifi": map[string]any{"signal": 20}, "mac": "aabbccddeeff"})
	case fakeHost + "/json/state":
		writeJSON(w, map[string]any{"on": true, "pl": 3, "ps": 2})
	case fakeHost + "/update":
		file, h, err := r.FormFile("update")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.uploaded, _ = io.ReadAll(file)
		f.filename = h.Filename
		if f.answer != "" {
			io.WriteString(w, f.answer)
			return
		}
		io.WriteString(w, "Update successful! Rebooting...")
		f.ver = "0.15.1"
	case "api.github.com/repos/wled/WLED/releases/latest":
		writeJSON(w, map[string]any{"tag_name": "v0.15.1", "html_url": "https://github.com/wled/WLED/releases/tag/v0.15.1",
			"published_at": "2026-12-01T10:00:00Z", "assets": []any{
				map[string]any{"name": "WLED_0.15.1_ESP32.bin", "size": 4, "browser_download_url": "https://github.com/wled/WLED/releases/download/v0.15.1/WLED_0.15.1_ESP32.bin"},
				map[string]any{"name": "WLED_0.15.1_ESP8266.bin", "size": 4, "browser_download_url": "https://github.com/wled/WLED/releases/download/v0.15.1/WLED_0.15.1_ESP8266.bin"},
			}})
	case "github.com/wled/WLED/releases/download/v0.15.1/WLED_0.15.1_ESP32.bin":
		w.Write([]byte{0xe9, 1, 2, 3})
	default:
		f.t.Errorf("wled: unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(404)
	}
}

func TestWLEDDetectFake(t *testing.T) {
	f := &fakeWLED{t: t, ver: "0.15.0", release: "ESP32"}
	res := mustDetect(t, "wled", map[string]any{}, f.serve)
	c := res.Components[0]
	if c["available"] != "0.15.1" || c["updateAvailable"] != true || c["updatable"] != true {
		t.Fatalf("firmware: %v", c)
	}
	if m := meta(c); m["releasedAt"] != float64(1796119200) || !strings.Contains(m["note"].(string), "WLED_0.15.1_ESP32.bin") {
		t.Fatalf("meta: %v", m)
	}
	if !hasWarning(res.Facts, "weak_wifi") || res.Facts["leds"] != float64(30) || res.Facts["build"] != "ESP32" {
		t.Fatalf("facts: %v", res.Facts)
	}
	// A build without its own .bin in the release stays notify only.
	f = &fakeWLED{t: t, ver: "0.15.0", release: "ESP32_custom"}
	c = mustDetect(t, "wled", map[string]any{}, f.serve).Components[0]
	if c["updateAvailable"] != true || c["updatable"] != false || !strings.Contains(meta(c)["note"].(string), "No WLED_0.15.1_ESP32_custom.bin") {
		t.Fatalf("custom build: %v", c)
	}
}

// The OTA update uploads exactly the release's .bin for this build to /update and
// waits until WLED reports the new version.
func TestWLEDUpdateOTAFake(t *testing.T) {
	f := &fakeWLED{t: t, ver: "0.15.0", release: "ESP32"}
	out, _, err := runFake(t, "wled", map[string]any{}, f.serve, "update", []string{"firmware"})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"updated":1}` || string(f.uploaded) != "\xe9\x01\x02\x03" || f.filename != "WLED_0.15.1_ESP32.bin" {
		t.Fatalf("out %s uploaded % x as %q", out, f.uploaded, f.filename)
	}

	f = &fakeWLED{t: t, ver: "0.15.0", release: "ESP32", answer: "Update failed! OTA lock active"}
	_, _, err = runFake(t, "wled", map[string]any{}, f.serve, "update", []string{"*"})
	wantErr(t, err, "OTA lock is on")

	f = &fakeWLED{t: t, ver: "0.15.0", release: "ESP32_custom"}
	_, _, err = runFake(t, "wled", map[string]any{}, f.serve, "update", []string{"*"})
	wantErr(t, err, "No WLED_0.15.1_ESP32_custom.bin")
	if f.uploaded != nil {
		t.Fatal("uploaded without a matching .bin")
	}

	_, _, err = runFake(t, "wled", map[string]any{"ota": false}, f.serve, "update", []string{"*"})
	wantErr(t, err, "OTA updates are off")

	out, _, err = runFake(t, "wled", map[string]any{}, f.serve, "update", []string{"other"})
	if err != nil || string(out) != `{"updated":0}` {
		t.Fatalf("other id: %s %v", out, err)
	}
}

func TestWLEDBusyFake(t *testing.T) {
	f := &fakeWLED{t: t, ver: "0.15.0"}
	out, _, err := runFake(t, "wled", map[string]any{"busyCheck": true}, f.serve, "busy", nil)
	if err != nil || !strings.Contains(string(out), `"busy":true`) || !strings.Contains(string(out), "playlist 3") {
		t.Fatalf("busy: %s %v", out, err)
	}
	out, _, _ = runFake(t, "wled", map[string]any{}, f.serve, "busy", nil)
	if !strings.Contains(string(out), `"busy":false`) {
		t.Fatalf("busyCheck off: %s", out)
	}
}

// ---- Synology ------------------------------------------------------------------

type fakeSynology struct {
	t      *testing.T
	logins int
	center []string // product/major/minor asked
}

func (f *fakeSynology) serve(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if r.URL.Hostname() == "www.synology.com" && r.URL.Path == "/api/support/findDownloadInfo" {
		f.center = append(f.center, q.Get("product")+" "+q.Get("major")+"."+q.Get("minor"))
		switch q.Get("major") + "." + q.Get("minor") {
		case "7.1":
			writeJSON(w, map[string]any{"success": true, "info": map[string]any{
				"pubVers": []any{map[string]any{"major": 7, "minor": 2}, map[string]any{"major": 7, "minor": 1}},
				"packages": map[string]any{"detail": []any{map[string]any{"items": []any{
					map[string]any{"package": "HyperBackup", "version": "4.1.2-3456", "dname": "Hyper Backup", "notes": []any{map[string]any{"label": "release_notes", "url": "/releaseNote/HyperBackup"}}},
				}}}},
				"system": map[string]any{"detail": []any{map[string]any{"items": []any{map[string]any{"type": "DSM", "build_ver": "7.1.1", "build_num": "42962", "latest_nano": 9}}}}},
			}})
		case "7.2":
			writeJSON(w, map[string]any{"success": true, "info": map[string]any{
				"system": map[string]any{"detail": []any{map[string]any{"items": []any{map[string]any{
					"type": "DSM", "build_ver": "7.2.2", "build_num": "72806", "latest_nano": 3, "required_ver": "7.1.1", "required_num": "42962",
					"files": []any{map[string]any{"url": "https://global.synologydownload.com/DSM_DS418j_72806.pat"}},
					"notes": []any{map[string]any{"label": "release_notes", "url": "/releaseNote/DSM?model=DS418j#7_2"}},
				}}}}},
			}})
		default:
			w.WriteHeader(404)
		}
		return
	}
	if r.URL.Host != fakeHost+":5000" || r.URL.Path != "/webapi/entry.cgi" {
		f.t.Errorf("synology: unexpected %s", r.URL)
		w.WriteHeader(404)
		return
	}
	api := q.Get("api") + "." + q.Get("method")
	if api == "SYNO.API.Auth.login" {
		if q.Get("account") != "hw" || q.Get("passwd") != "p&ss w" {
			writeJSON(w, map[string]any{"success": false, "error": map[string]any{"code": 400}})
			return
		}
		f.logins++
		writeJSON(w, map[string]any{"success": true, "data": map[string]any{"sid": "S1"}})
		return
	}
	if q.Get("_sid") != "S1" {
		writeJSON(w, map[string]any{"success": false, "error": map[string]any{"code": 119}})
		return
	}
	var data any
	switch api {
	case "SYNO.DSM.Info.getinfo":
		data = map[string]any{"model": "DS418j", "version_string": "DSM 7.1.1-42962 Update 9", "serial": "S123", "temperature": 41, "uptime": 1000}
	case "SYNO.Core.Package.list":
		data = map[string]any{"packages": []any{
			map[string]any{"id": "HyperBackup", "name": "Hyper Backup", "version": "4.1.0-1000"},
			map[string]any{"id": "Local", "name": "Local thing", "version": "1.0"},
		}}
	case "SYNO.Storage.CGI.Storage.load_info":
		data = map[string]any{
			"volumes": []any{map[string]any{"vol_path": "/volume1", "status": "normal", "size": map[string]any{"total": "4000000000000", "used": "1000000000000"}}},
			"disks": []any{
				map[string]any{"name": "Drive 1", "model": "WD40EFRX", "status": "normal", "smart_status": "normal", "temp": 34},
				map[string]any{"name": "Drive 2", "model": "WD40EFRX", "status": "normal", "smart_status": "normal", "temp": 35, "exceed_bad_sector_thr": true},
			}}
	case "SYNO.Core.Hardware.PowerRecovery.get":
		data = map[string]any{"rc_power_config": false}
	default:
		f.t.Errorf("synology: unexpected api %s", api)
		writeJSON(w, map[string]any{"success": false, "error": map[string]any{"code": 102}})
		return
	}
	writeJSON(w, map[string]any{"success": true, "data": data})
}

var synoLogin = fakeCred{store.CredPassword, "hw", "p&ss w"}

func TestSynologyDetectFake(t *testing.T) {
	f := &fakeSynology{t: t}
	res := mustDetect(t, "synology", map[string]any{"login": synoLogin}, f.serve)
	if f.logins != 1 {
		t.Fatalf("logins %d, want one session for the whole scan", f.logins)
	}
	if strings.Join(f.center, ",") != "DS418j 7.1,DS418j 7.2" {
		t.Fatalf("download center asked for %v", f.center)
	}
	dsm := res.Components[0]
	if dsm["installed"] != "7.1.1-42962 Update 9" || dsm["available"] != "7.2.2-72806 Update 3" || dsm["updateAvailable"] != true || dsm["updatable"] != false {
		t.Fatalf("dsm: %v", dsm)
	}
	if m := meta(dsm); !strings.Contains(m["note"].(string), "DSM_DS418j_72806.pat") || m["changelog"] != "https://www.synology.com/en-global/releaseNote/DSM?model=DS418j#7_2" {
		t.Fatalf("dsm meta: %v", m)
	}
	if len(res.Components) != 3 {
		t.Fatalf("components: %v", res.Components)
	}
	hb, local := res.Components[1], res.Components[2]
	if hb["id"] != "pkg:HyperBackup" || hb["available"] != "4.1.2-3456" || hb["updateAvailable"] != true || local["updateAvailable"] != false {
		t.Fatalf("packages: %v / %v", hb, local)
	}
	if !hasWarning(res.Facts, "syno_disk_problems") || !hasWarning(res.Facts, "syno_power_recovery_off") || res.Facts["restorePower"] != false {
		t.Fatalf("facts: %v", res.Facts)
	}
	if d := res.Facts["warningDetails"].(map[string]any)["syno_disk_problems"]; d != "Drive 2: bad sectors" {
		t.Fatalf("details: %v", d)
	}
}

func TestSynologyLoginAndMetricsFake(t *testing.T) {
	f := &fakeSynology{t: t}
	_, _, err := runFake(t, "synology", map[string]any{"login": fakeCred{store.CredPassword, "hw", "wrong"}}, f.serve, "detect", nil)
	wantErr(t, err, "wrong user name or password")
	_, _, err = runFake(t, "synology", map[string]any{}, f.serve, "detect", nil)
	wantErr(t, err, "needs a DSM user")

	out, _, err := runFake(t, "synology", map[string]any{"login": synoLogin}, f.serve, "metrics", map[string]any{"smart": true})
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Disks []map[string]any
		Smart []map[string]any
		Temps []map[string]any
	}
	json.Unmarshal(out, &m)
	if len(m.Disks) != 1 || m.Disks[0]["usedPct"] != float64(25) || len(m.Smart) != 2 || m.Smart[1]["healthy"] != false ||
		len(m.Temps) != 1 || m.Temps[0]["c"] != float64(41) {
		t.Fatalf("metrics: %s", out)
	}
}

// ---- Gitea ---------------------------------------------------------------------

type fakeGitea struct {
	t       *testing.T
	version string
	ghCalls int
	actions int
}

func (f *fakeGitea) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Hostname() == "api.github.com" {
		f.ghCalls++
		switch r.URL.Path {
		case "/repos/go-gitea/gitea/releases/latest":
			writeJSON(w, map[string]any{"tag_name": "v1.25.3", "html_url": "https://github.com/go-gitea/gitea/releases/tag/v1.25.3"})
		case "/repos/KrX3D/Homewarden/pulls":
			if r.Header.Get("Authorization") != "Bearer ghp_x" {
				f.t.Errorf("github pulls without the token: %q", r.Header.Get("Authorization"))
			}
			writeJSON(w, []any{map[string]any{"number": 7, "title": "Bump x", "html_url": "https://github.com/KrX3D/Homewarden/pull/7",
				"created_at": "2026-12-20T10:00:00Z", "user": map[string]any{"login": "dependabot[bot]", "type": "Bot"}}})
		default:
			w.WriteHeader(404)
		}
		return
	}
	if r.URL.Host != fakeHost+":3000" {
		f.t.Errorf("gitea: unexpected host %s", r.URL)
	}
	if r.Header.Get("Authorization") != "token gt_secret" {
		w.WriteHeader(401)
		return
	}
	switch r.URL.Path {
	case "/api/v1/version":
		writeJSON(w, map[string]any{"version": f.version})
	case "/api/v1/repos/issues/search":
		n := 50
		if r.URL.Query().Get("page") == "2" {
			n = 2
		}
		list := []any{}
		for i := 0; i < n; i++ {
			user := "krx"
			if i == 0 && r.URL.Query().Get("page") == "1" {
				user = "renovate"
			}
			list = append(list, map[string]any{"number": i + 1, "title": "PR", "html_url": "http://gitea/pr", "created_at": "2026-12-01T10:00:00Z",
				"user": map[string]any{"login": user}, "repository": map[string]any{"full_name": "KrX/repo"}})
		}
		writeJSON(w, list)
	case "/api/v1/admin/actions/runners", "/api/v1/admin/actions/runs":
		f.actions++
		w.WriteHeader(403) // token without read:admin
	case "/api/v1/user/actions/runners":
		writeJSON(w, map[string]any{"runners": []any{
			map[string]any{"id": 1, "name": "r1", "status": "online"},
			map[string]any{"id": 2, "name": "r2", "status": "offline"},
			map[string]any{"id": 3, "name": "r3", "status": "offline", "disabled": true},
		}})
	case "/api/v1/user/actions/runs":
		run := func(conclusion, branch, event, at string) map[string]any {
			return map[string]any{"status": "completed", "conclusion": conclusion, "event": event, "head_branch": branch, "path": "ci.yml@refs/heads/" + branch,
				"repository": map[string]any{"full_name": "KrX/app"}, "completed_at": at, "html_url": "http://gitea/run"}
		}
		writeJSON(w, map[string]any{"workflow_runs": []any{
			run("failure", "pr-branch", "pull_request", "2026-12-21T10:00:00Z"), // PR runs do not count
			run("failure", "main", "push", "2026-12-20T10:00:00Z"),              // newest on main: failed
			run("success", "main", "push", "2026-12-19T10:00:00Z"),
			run("failure", "dev", "push", "2026-12-18T10:00:00Z"),
			run("success", "dev", "push", "2026-12-17T10:00:00Z"),
		}})
	default:
		f.t.Errorf("gitea: unexpected %s", r.URL)
		w.WriteHeader(404)
	}
}

func TestGiteaDetectFake(t *testing.T) {
	f := &fakeGitea{t: t, version: "1.25.1"}
	res := mustDetect(t, "gitea", map[string]any{"token": fakeCred{store.CredToken, "", "gt_secret"},
		"githubToken": fakeCred{store.CredToken, "", "ghp_x"}, "githubRepos": "KrX3D/Homewarden, not a repo"}, f.serve)
	if res.Facts["openPRs"] != float64(53) || res.Facts["botPRs"] != float64(2) {
		t.Fatalf("PRs: open %v bots %v", res.Facts["openPRs"], res.Facts["botPRs"])
	}
	if first := res.Facts["pullRequests"].([]any)[0].(map[string]any); first["forge"] != "github" || first["bot"] != true {
		t.Fatalf("newest PR first: %v", first)
	}
	app := res.Components[0]
	if app["name"] != "Gitea" || app["installed"] != "1.25.1" || app["available"] != "1.25.3" || app["updateAvailable"] != true {
		t.Fatalf("app: %v", app)
	}
	if res.Facts["runners"] != float64(3) || res.Facts["offlineRunners"] != float64(1) || f.actions != 2 {
		t.Fatalf("runners: %v (admin endpoints asked %d)", res.Facts, f.actions)
	}
	det := res.Facts["warningDetails"].(map[string]any)
	if !hasWarning(res.Facts, "gitea_runner_offline") || det["gitea_runner_offline"] != "r2" {
		t.Fatalf("runner warning: %v", res.Facts)
	}
	// Newest run per repo + workflow + branch counts (the list is newest first).
	if !hasWarning(res.Facts, "gitea_actions_failed") || det["gitea_actions_failed"] != "KrX/app ci.yml (main), KrX/app ci.yml (dev)" {
		t.Fatalf("actions warning: %v", det)
	}
}

// Forgejo: no GitHub release lookup and no Actions endpoints (they differ there).
func TestGiteaForgejoAndBadTokenFake(t *testing.T) {
	f := &fakeGitea{t: t, version: "11.0.1+gitea-1.22.0"}
	res := mustDetect(t, "gitea", map[string]any{"token": fakeCred{store.CredToken, "", "gt_secret"}}, f.serve)
	if res.Components[0]["name"] != "Forgejo" || res.Components[0]["installed"] != "11.0.1" || f.ghCalls != 0 || f.actions != 0 {
		t.Fatalf("forgejo: %v, github calls %d, actions %d", res.Components[0], f.ghCalls, f.actions)
	}
	_, _, err := runFake(t, "gitea", map[string]any{"token": fakeCred{store.CredToken, "", "wrong"}}, f.serve, "detect", nil)
	wantErr(t, err, "Gitea refused the token")
}

// ---- AdGuard Home --------------------------------------------------------------

type fakeAdGuard struct {
	t        *testing.T
	filters  []any
	rewrites []any
	updated  bool
}

func (f *fakeAdGuard) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host != fakeHost+":80" {
		f.t.Errorf("adguard: unexpected host %s", r.URL)
	}
	if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "pässwört" {
		w.WriteHeader(401)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /control/status":
		writeJSON(w, map[string]any{"version": "v0.107.55", "protection_enabled": false, "running": true})
	case "GET /control/stats":
		series := make([]int, 30)
		writeJSON(w, map[string]any{"num_dns_queries": 1000, "num_blocked_filtering": 125, "avg_processing_time": 0.0123,
			"time_units": "hours", "dns_queries": series, "blocked_filtering": series})
	case "GET /control/filtering/status":
		writeJSON(w, map[string]any{"filters": f.filters, "user_rules": []any{"||ads.example^", "! comment", "  "}})
	case "GET /control/rewrite/list":
		writeJSON(w, f.rewrites)
	case "GET /control/dns_info":
		writeJSON(w, map[string]any{"upstream_dns": []any{"# commented", "1.1.1.1", " 9.9.9.9 "}})
	case "POST /control/version.json":
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		if b["recheck_now"] != false {
			f.t.Errorf("version.json body %v", b)
		}
		writeJSON(w, map[string]any{"new_version": "v0.107.56", "can_autoupdate": true})
	case "POST /control/update":
		f.updated = true
	default:
		f.t.Errorf("adguard: unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(404)
	}
}

func newFakeAdGuard(t *testing.T) *fakeAdGuard {
	return &fakeAdGuard{t: t,
		filters: []any{
			map[string]any{"url": "https://b", "enabled": true, "rules_count": 10},
			map[string]any{"url": "https://a", "enabled": true, "rules_count": 5},
			map[string]any{"url": "https://off", "enabled": false, "rules_count": 99},
		},
		rewrites: []any{map[string]any{"domain": "nas.lan", "answer": "192.168.1.10"}}}
}

var aghLogin = fakeCred{store.CredPassword, "admin", "pässwört"}

func TestAdGuardDetectFake(t *testing.T) {
	f := newFakeAdGuard(t)
	res := mustDetect(t, "adguard", map[string]any{"login": aghLogin}, f.serve)
	fa := res.Facts
	if fa["version"] != "0.107.55" || fa["blockedPct"] != 12.5 || fa["avgMs"] != 12.3 || fa["rules"] != float64(15) ||
		fa["customRules"] != float64(1) || fa["filterLists"] != float64(2) || fa["rewrites"] != float64(1) || fa["statsHours"] != float64(30) {
		t.Fatalf("facts: %v", fa)
	}
	if ups := fa["upstreams"].([]any); len(ups) != 2 || ups[1] != "9.9.9.9" {
		t.Fatalf("upstreams: %v", ups)
	}
	if !hasWarning(fa, "adguard_protection_off") {
		t.Fatalf("protection warning missing: %v", fa)
	}
	if c := res.Components[0]; c["available"] != "0.107.56" || c["updatable"] != true {
		t.Fatalf("app: %v", c)
	}

	// Same lists in another order = same sync key; another rewrite = only that part differs.
	f2 := newFakeAdGuard(t)
	f2.filters[0], f2.filters[1] = f2.filters[1], f2.filters[0]
	if k := mustDetect(t, "adguard", map[string]any{"login": aghLogin}, f2.serve).Facts["syncKey"]; k != fa["syncKey"] {
		t.Fatalf("order changed the sync key: %v vs %v", k, fa["syncKey"])
	}
	f3 := newFakeAdGuard(t)
	f3.rewrites = []any{map[string]any{"domain": "nas.lan", "answer": "192.168.1.11"}}
	other := mustDetect(t, "adguard", map[string]any{"login": aghLogin}, f3.serve).Facts
	p1, p3 := fa["syncParts"].(map[string]any), other["syncParts"].(map[string]any)
	if other["syncKey"] == fa["syncKey"] || p1["rewrites"] == p3["rewrites"] || p1["filters"] != p3["filters"] || p1["upstreams"] != p3["upstreams"] {
		t.Fatalf("parts %v vs %v", p1, p3)
	}
}

func TestAdGuardUpdateAndLoginFake(t *testing.T) {
	f := newFakeAdGuard(t)
	if _, _, err := runFake(t, "adguard", map[string]any{"login": aghLogin}, f.serve, "update", []string{"app"}); err != nil || !f.updated {
		t.Fatalf("update: %v, sent %v", err, f.updated)
	}
	_, _, err := runFake(t, "adguard", map[string]any{"login": fakeCred{store.CredPassword, "admin", "nope"}}, f.serve, "detect", nil)
	wantErr(t, err, "refused the login")
}

// ---- Nginx Proxy Manager -------------------------------------------------------

func TestNPMDetectFake(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler()) // a reachable upstream
	defer up.Close()
	closed := httptest.NewServer(http.NotFoundHandler())
	closedPort := closed.Listener.Addr().(*net.TCPAddr).Port
	closed.Close() // nothing listens there now
	upPort := up.Listener.Addr().(*net.TCPAddr).Port

	logins, expired := 0, true
	soon := time.Now().Add(5 * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	later := time.Now().Add(80 * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	srv := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Hostname() == "api.github.com" {
			writeJSON(w, map[string]any{"tag_name": "v2.12.3"})
			return
		}
		if r.URL.Host != fakeHost+":81" {
			t.Errorf("npm: unexpected host %s", r.URL)
		}
		switch r.URL.Path {
		case "/api/":
			writeJSON(w, map[string]any{"status": "OK", "version": map[string]any{"major": 2, "minor": 12, "revision": 1}})
			return
		case "/api/tokens":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			if b["identity"] != "admin@example.com" || b["secret"] != "npm-pw" {
				w.WriteHeader(401)
				return
			}
			logins++
			writeJSON(w, map[string]any{"token": "T1"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer T1" || expired {
			expired = false // the first token "expired": the script logs in again
			w.WriteHeader(401)
			return
		}
		host := func(id int, name string, enabled bool, fh string, fp int, online bool) map[string]any {
			return map[string]any{"id": id, "domain_names": []any{name}, "enabled": enabled, "forward_host": fh, "forward_port": fp,
				"meta": map[string]any{"nginx_online": online}}
		}
		switch r.URL.Path {
		case "/api/nginx/proxy-hosts":
			writeJSON(w, []any{
				host(1, "up.lan", true, "127.0.0.1", upPort, true),
				host(2, "down.lan", true, "127.0.0.1", closedPort, false),
				host(3, "sleepy.lan", true, "127.0.0.1", closedPort, true), // ignored by name
				host(4, "internal.lan", true, "npm-internal.invalid", 80, true),
				host(5, "old.lan", false, "127.0.0.1", closedPort, false), // disabled
			})
		case "/api/nginx/certificates":
			writeJSON(w, []any{
				map[string]any{"nice_name": "later", "domain_names": []any{"b.lan"}, "expires_on": later, "provider": "letsencrypt"},
				map[string]any{"nice_name": "soon", "domain_names": []any{"a.lan"}, "expires_on": soon, "provider": "letsencrypt"},
			})
		default:
			t.Errorf("npm: unexpected %s", r.URL)
			w.WriteHeader(404)
		}
	}
	res := mustDetect(t, "nginx-proxy-manager", map[string]any{"login": fakeCred{store.CredPassword, "admin@example.com", "npm-pw"},
		"upstreamIgnore": "sleepy.lan", "upstreamTimeout": 2}, srv)
	fa := res.Facts
	if logins != 2 {
		t.Fatalf("logins %d, want a second one after the 401", logins)
	}
	if fa["version"] != "2.12.1" || fa["proxyHosts"] != float64(5) || fa["enabledHosts"] != float64(4) || fa["offlineHosts"] != float64(1) {
		t.Fatalf("facts: %v", fa)
	}
	if certs := fa["certs"].([]any); certs[0].(map[string]any)["name"] != "soon" {
		t.Fatalf("certs not sorted by expiry: %v", certs)
	}
	for _, w := range []string{"npm_host_offline", "npm_cert_expiring", "npm_upstream_down"} {
		if !hasWarning(fa, w) {
			t.Fatalf("warning %s missing: %v", w, fa["warnings"])
		}
	}
	want := "down.lan -> 127.0.0.1:" + strconv.Itoa(closedPort)
	if d := fa["warningDetails"].(map[string]any)["npm_upstream_down"]; d != want {
		t.Fatalf("upstream down %v, want %s", d, want)
	}
	if fa["upstreamsChecked"] != float64(3) || len(fa["upstreamUnresolved"].([]any)) != 1 {
		t.Fatalf("checked %v unresolved %v", fa["upstreamsChecked"], fa["upstreamUnresolved"])
	}
	if c := res.Components[0]; c["available"] != "2.12.3" || c["updateAvailable"] != true {
		t.Fatalf("app: %v", c)
	}
}

// ---- Tasmota -------------------------------------------------------------------

type fakeTasmota struct {
	t        *testing.T
	version  string
	upgraded bool
	polls    int
}

func (f *fakeTasmota) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Hostname() + r.URL.Path {
	case "api.github.com/repos/arendst/Tasmota/releases/latest":
		writeJSON(w, map[string]any{"tag_name": "v14.4.1", "html_url": "https://github.com/arendst/Tasmota/releases/tag/v14.4.1", "published_at": "2026-12-01T00:00:00Z"})
		return
	case "smr-ota.bitshake.de/ota/prod/manifest.json":
		writeJSON(w, map[string]any{"version": "v1.6.0"})
		return
	case fakeHost + "/bitshake":
		io.WriteString(w, `<html><script>window.SMR_VERSION = "1.5.5";</script></html>`)
		return
	case fakeHost + "/cm":
	default:
		f.t.Errorf("tasmota: unexpected %s", r.URL)
		w.WriteHeader(404)
		return
	}
	q := r.URL.Query()
	if q.Get("user") != "admin" || q.Get("password") != "t&p" {
		writeJSON(w, map[string]any{"WARNING": "Need user=<username>&password=<password>"})
		return
	}
	switch q.Get("cmnd") {
	case "Status 0":
		writeJSON(w, map[string]any{"Status": map[string]any{"DeviceName": "Plug"},
			"StatusFWR": map[string]any{"Version": f.version, "Hardware": "ESP8266EX"},
			"StatusPRM": map[string]any{"OtaUrl": "http://ota.tasmota.com/tasmota/release/tasmota.bin.gz", "Uptime": "1T02:00:00"},
			"StatusNET": map[string]any{"Mac": "AA:BB:CC:DD:EE:FF"}, "StatusSTS": map[string]any{"Wifi": map[string]any{"Signal": -60}}})
	case "Upgrade 1":
		f.upgraded = true
		writeJSON(w, map[string]any{"Upgrade": "Version 14.4.1 from http://ota.tasmota.com/tasmota/release/tasmota.bin.gz"})
	case "Status 2":
		f.polls++
		if f.polls == 1 {
			w.WriteHeader(503) // still restarting
			return
		}
		writeJSON(w, map[string]any{"StatusFWR": map[string]any{"Version": "14.4.1(tasmota)"}})
	default:
		f.t.Errorf("tasmota: unexpected command %q", q.Get("cmnd"))
	}
}

var tasmotaPw = fakeCred{store.CredPassword, "", "t&p"}

func TestTasmotaFake(t *testing.T) {
	f := &fakeTasmota{t: t, version: "14.3.0(tasmota)"}
	res := mustDetect(t, "tasmota", map[string]any{"password": tasmotaPw}, f.serve)
	c := res.Components[0]
	if len(res.Components) != 1 || c["installed"] != "14.3.0" || c["available"] != "14.4.1" || c["updatable"] != true {
		t.Fatalf("firmware: %v", res.Components)
	}
	if res.Facts["mac"] != "aa:bb:cc:dd:ee:ff" || res.Facts["name"] != "Plug" {
		t.Fatalf("facts: %v", res.Facts)
	}
	out, _, err := runFake(t, "tasmota", map[string]any{"password": tasmotaPw}, f.serve, "update", []string{"firmware"})
	if err != nil || !f.upgraded || string(out) != `{"version":"14.4.1"}` {
		t.Fatalf("update: %s %v (upgrade sent %v)", out, err, f.upgraded)
	}
	_, _, err = runFake(t, "tasmota", map[string]any{}, f.serve, "detect", nil)
	wantErr(t, err, "needs the web password")
}

// bitShake SMR builds: an extra row for the add-on, and Upgrade 1 is never sent.
func TestTasmotaBitshakeFake(t *testing.T) {
	f := &fakeTasmota{t: t, version: "15.3.0(bitShake)"}
	res := mustDetect(t, "tasmota", map[string]any{"password": tasmotaPw, "releaseCheck": false}, f.serve)
	if len(res.Components) != 2 || res.Components[0]["updatable"] != false {
		t.Fatalf("components: %v", res.Components)
	}
	if smr := res.Components[1]; smr["id"] != "bitshake" || smr["installed"] != "1.5.5" || smr["available"] != "1.6.0" || smr["updateAvailable"] != true {
		t.Fatalf("bitshake: %v", smr)
	}
	_, _, err := runFake(t, "tasmota", map[string]any{"password": tasmotaPw}, f.serve, "update", []string{"*"})
	wantErr(t, err, "bitShake build")
	if f.upgraded {
		t.Fatal("Upgrade 1 sent to a bitShake build")
	}
}

// ---- NanoKVM -------------------------------------------------------------------

// openSSLDecrypt reverses OpenSSLAES (openssl enc -aes-256-cbc -md md5 format).
func openSSLDecrypt(t *testing.T, b64, pass string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < 32 || string(raw[:8]) != "Salted__" {
		t.Fatalf("not openssl format: %q", b64)
	}
	salt, data := raw[8:16], raw[16:]
	var d, prev []byte
	for len(d) < 48 {
		h := md5.Sum(append(append(append([]byte{}, prev...), pass...), salt...))
		prev = h[:]
		d = append(d, prev...)
	}
	block, _ := aes.NewCipher(d[:32])
	out := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, d[32:48]).CryptBlocks(out, data)
	return string(out[:len(out)-int(out[len(out)-1])])
}

type fakeNanoKVM struct {
	t       *testing.T
	key     string
	current string
	logins  int
	updated bool
}

func (f *fakeNanoKVM) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host != fakeHost {
		f.t.Errorf("nanokvm: unexpected host %s", r.URL)
	}
	if r.URL.Path == "/api/auth/login" {
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		enc, _ := url.QueryUnescape(b["password"])
		if b["username"] != "admin" || openSSLDecrypt(f.t, enc, f.key) != "kvm-pass" {
			writeJSON(w, map[string]any{"code": -2, "msg": "invalid"})
			return
		}
		f.logins++
		http.SetCookie(w, &http.Cookie{Name: "nano-kvm-token", Value: "abc", Path: "/"})
		writeJSON(w, map[string]any{"code": 0, "data": map[string]any{"token": "abc"}})
		return
	}
	if c, err := r.Cookie("nano-kvm-token"); err != nil || c.Value != "abc" {
		w.WriteHeader(401)
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/application/version":
		writeJSON(w, map[string]any{"code": 0, "data": map[string]any{"current": f.current, "latest": "2.3.0"}})
	case "GET /api/vm/info":
		writeJSON(w, map[string]any{"code": 0, "data": map[string]any{"ip": "192.168.1.50", "mac": "aa:bb", "image": "v1.4.0", "deviceKey": "do-not-copy"}})
	case "POST /api/application/update":
		f.updated = true
		f.current = "2.3.0"
		writeJSON(w, map[string]any{"code": 0})
	default:
		f.t.Errorf("nanokvm: unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(404)
	}
}

func nanoKVMKey(t *testing.T) string {
	src, err := fs.ReadFile(builtin.FS, "nanokvm/main.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`var UI_KEY = '([^']+)'`).FindSubmatch(src)
	if m == nil {
		t.Fatal("UI_KEY not found in nanokvm/main.js")
	}
	return string(m[1])
}

func TestNanoKVMFake(t *testing.T) {
	login := fakeCred{store.CredPassword, "admin", "kvm-pass"}
	f := &fakeNanoKVM{t: t, key: nanoKVMKey(t), current: "2.2.6"}
	res := mustDetect(t, "nanokvm", map[string]any{"login": login}, f.serve)
	if f.logins != 1 {
		t.Fatalf("logins %d", f.logins)
	}
	if c := res.Components[0]; c["installed"] != "2.2.6" || c["available"] != "2.3.0" || c["updatable"] != true {
		t.Fatalf("app: %v", c)
	}
	if res.Facts["ip"] != "192.168.1.50" || res.Facts["deviceKey"] != nil {
		t.Fatalf("facts: %v", res.Facts)
	}
	out, _, err := runFake(t, "nanokvm", map[string]any{"login": login}, f.serve, "update", []string{"application"})
	if err != nil || !f.updated || string(out) != `{"version":"2.3.0"}` {
		t.Fatalf("update: %s %v", out, err)
	}
	_, _, err = runFake(t, "nanokvm", map[string]any{"login": fakeCred{store.CredPassword, "admin", "wrong"}}, f.serve, "detect", nil)
	wantErr(t, err, "wrong user name or password")
}

// ---- SLZB ----------------------------------------------------------------------

func TestSLZBFake(t *testing.T) {
	info := map[string]any{"sw_version": "v2.9.8", "model": "SLZB-06", "fw_channel": "release", "zb_hw": "CC2652P", "zb_version": 20240710,
		"MAC": "AA:BB", "hostname": "slzb-06", "coord_mode": 0}
	srv := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Hostname() + r.URL.Path {
		case fakeHost + "/ha_info":
			writeJSON(w, map[string]any{"Info": info})
		case "smlight.tech/flasher/firmware/bin/slzb06x/ota.php":
			if r.URL.Query().Get("type") != "ESP" {
				t.Errorf("type %q", r.URL.Query().Get("type"))
			}
			w.Header().Set("Content-Type", "text/html") // the real list is not served as JSON
			io.WriteString(w, `{"fw":[{"ver":"v2.10.1","notes":"<h3>Fixes</h3><ul><li>a</li></ul>"},{"ver":"v3.0.0","dev":true},{"ver":"v2.9.8"}]}`)
		default:
			t.Errorf("slzb: unexpected %s", r.URL)
			w.WriteHeader(404)
		}
	}
	res := mustDetect(t, "slzb", map[string]any{}, srv)
	core, zb := res.Components[0], res.Components[1]
	if core["installed"] != "2.9.8" || core["available"] != "2.10.1" || core["updateAvailable"] != true || core["updatable"] != false {
		t.Fatalf("core: %v", core)
	}
	if zb["id"] != "zigbee" || zb["installed"] != "20240710" || res.Facts["mode"] != "coordinator" || res.Facts["mac"] != "aa:bb" {
		t.Fatalf("zigbee %v facts %v", zb, res.Facts)
	}
	out, _, err := runFake(t, "slzb", map[string]any{}, srv, "changelog", "core")
	if err != nil || !strings.Contains(string(out), `"text":"## v2.10.1\n\nFixes\n- a"`) {
		t.Fatalf("changelog: %s %v", out, err)
	}

	// Two radios (SLZB-MR): one row each.
	info["radios"] = []any{map[string]any{"zb_hw": "EFR32", "zb_version": "7.4"}, map[string]any{"zb_hw": "CC2674", "zb_version": "2025"}}
	res = mustDetect(t, "slzb", map[string]any{"releaseCheck": false}, srv)
	if len(res.Components) != 3 || res.Components[2]["id"] != "zigbee1" || res.Components[2]["installed"] != "2025" {
		t.Fatalf("radios: %v", res.Components)
	}
}

// ---- HB-RF-ETH -----------------------------------------------------------------

type fakeHBRF struct {
	t        *testing.T
	current  string
	noAPI    bool
	failWith string // update state error message during install
	calls    []string
	sysFails int
}

func (f *fakeHBRF) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host != fakeHost {
		f.t.Errorf("hb-rf-eth: unexpected host %s", r.URL)
	}
	if r.URL.Path == "/sysinfo.json" {
		if f.sysFails > 0 {
			f.sysFails--
			w.WriteHeader(503)
			return
		}
		writeJSON(w, map[string]any{"sysInfo": map[string]any{"currentVersion": f.current, "latestVersion": "1.4.3", "serial": "ABC",
			"rawUartRemoteAddress": "0.0.0.0", "ccuRestartRequired": true, "memoryUsage": 41.6}})
		return
	}
	if r.URL.Path == "/login.json" {
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		writeJSON(w, map[string]any{"isAuthenticated": b["password"] == "hb-pw", "token": "T"})
		return
	}
	if r.Header.Get("Authorization") != "Token T" {
		w.WriteHeader(401)
		return
	}
	if f.noAPI {
		w.WriteHeader(404)
		return
	}
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	up := map[string]any{"state": "available", "repo": "KrX3D/HB-RF-ETH", "latestVersion": "1.4.3", "installable": true}
	switch r.Method + " " + r.URL.Path {
	case "GET /api/update":
		if f.failWith != "" && f.current == "1.4.2" && len(f.calls) > 3 {
			up = map[string]any{"state": "error", "error": f.failWith}
		}
	case "POST /api/update/check":
		up = map[string]any{"state": "checking"}
	case "POST /api/update/install":
		up["state"] = "installing"
		if f.failWith == "" {
			f.current = "1.4.3"
			f.sysFails = 1 // restarting
		}
	default:
		f.t.Errorf("hb-rf-eth: unexpected %s %s", r.Method, r.URL)
	}
	writeJSON(w, map[string]any{"update": up})
}

func TestHBRFETHDetectFake(t *testing.T) {
	pw := fakeCred{store.CredPassword, "", "hb-pw"}
	f := &fakeHBRF{t: t, current: "1.4.2"}
	res := mustDetect(t, "hb-rf-eth", map[string]any{"password": pw}, f.serve)
	c := res.Components[0]
	if c["available"] != "1.4.3" || c["updatable"] != true || meta(c)["changelog"] != "https://github.com/KrX3D/HB-RF-ETH/releases/tag/v1.4.3" {
		t.Fatalf("firmware: %v", c)
	}
	if !hasWarning(res.Facts, "ccu_restart_required") || !hasWarning(res.Facts, "ccu_not_connected") || res.Facts["memoryUsage"] != float64(42) {
		t.Fatalf("facts: %v", res.Facts)
	}
	// Wrong password: still a result, notify only.
	c = mustDetect(t, "hb-rf-eth", map[string]any{"password": fakeCred{store.CredPassword, "", "nope"}}, f.serve).Components[0]
	if c["updatable"] != false || c["updateAvailable"] != true {
		t.Fatalf("wrong password: %v", c)
	}
	// Original firmware without the update API.
	f = &fakeHBRF{t: t, current: "1.4.2", noAPI: true}
	c = mustDetect(t, "hb-rf-eth", map[string]any{"password": pw}, f.serve).Components[0]
	if c["updatable"] != false || !strings.Contains(meta(c)["note"].(string), "no update API") {
		t.Fatalf("no API: %v", c)
	}
	_, _, err := runFake(t, "hb-rf-eth", map[string]any{"password": pw}, f.serve, "update", []string{"firmware"})
	wantErr(t, err, "no update API")
}

func TestHBRFETHUpdateFake(t *testing.T) {
	pw := fakeCred{store.CredPassword, "", "hb-pw"}
	f := &fakeHBRF{t: t, current: "1.4.2"}
	out, _, err := runFake(t, "hb-rf-eth", map[string]any{"password": pw}, f.serve, "update", []string{"firmware"})
	if err != nil || string(out) != `{"version":"1.4.3"}` {
		t.Fatalf("update: %s %v", out, err)
	}
	if want := "POST /api/update/check,GET /api/update,POST /api/update/install"; strings.Join(f.calls, ",") != want {
		t.Fatalf("calls %v, want %s", f.calls, want)
	}

	f = &fakeHBRF{t: t, current: "1.4.2", failWith: "download failed"}
	_, _, err = runFake(t, "hb-rf-eth", map[string]any{"password": pw}, f.serve, "update", []string{"firmware"})
	wantErr(t, err, "Update failed: download failed")

	_, _, err = runFake(t, "hb-rf-eth", map[string]any{}, f.serve, "update", []string{"firmware"})
	wantErr(t, err, "No admin password")
}

// ---- DeployDeck ----------------------------------------------------------------

type fakeDeployDeck struct {
	t       *testing.T
	logins  int
	expired bool
	posts   []string
}

func (f *fakeDeployDeck) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host != fakeHost+":8080" {
		f.t.Errorf("deploydeck: unexpected host %s", r.URL)
	}
	if r.URL.Path == "/api/login" {
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		if b["username"] != "hw" || b["password"] != "dd-pw" {
			w.WriteHeader(401)
			return
		}
		f.logins++
		http.SetCookie(w, &http.Cookie{Name: "dd_session", Value: "S" + strconv.Itoa(f.logins), Path: "/", HttpOnly: true})
		writeJSON(w, map[string]any{"ok": true})
		return
	}
	c, err := r.Cookie("dd_session")
	if err != nil || c.Value != "S"+strconv.Itoa(f.logins) || f.expired {
		f.expired = false
		w.WriteHeader(401)
		return
	}
	switch r.Method + " " + r.URL.RequestURI() {
	case "GET /api/hosts":
		writeJSON(w, map[string]any{"hosts": []any{"PC1", "PC2"}, "programs": []any{
			map[string]any{"program": "7-Zip", "script": "7zip/update.ps1", "localVersion": "24.08", "onlineVersion": "24.09",
				"installed": map[string]any{"PC1": "24.07", "PC2": "24.08"}, "installScriptId": 12},
			map[string]any{"program": "Notepad++", "script": "npp/update.ps1", "localVersion": "8.7", "onlineVersion": "8.7",
				"installed": map[string]any{"PC1": "8.6"}},
			map[string]any{"program": "Loose", "script": "loose/update.ps1", "localVersion": "1.0", "onlineVersion": "2.0"},
		}})
	case "GET /api/scripts?kind=script&status=accepted":
		writeJSON(w, []any{map[string]any{"id": 5, "relPath": "7zip/update.ps1"}, map[string]any{"id": 6, "relPath": "npp/update.ps1"}})
	case "POST /api/scripts/5/run", "POST /api/scripts/12/install":
		b, _ := io.ReadAll(r.Body)
		f.posts = append(f.posts, r.URL.Path+" "+string(b))
		writeJSON(w, map[string]any{"jobId": 1})
	default:
		f.t.Errorf("deploydeck: unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(404)
	}
}

var ddLogin = fakeCred{store.CredPassword, "hw", "dd-pw"}

func TestDeployDeckDetectFake(t *testing.T) {
	f := &fakeDeployDeck{t: t, expired: true}
	res := mustDetect(t, "deploydeck", map[string]any{"login": ddLogin}, f.serve)
	if f.logins != 2 {
		t.Fatalf("logins %d, want a new session after the 401", f.logins)
	}
	byID := map[string]map[string]any{}
	for _, c := range res.Components {
		byID[c["id"].(string)] = c
	}
	if len(res.Components) != 5 {
		t.Fatalf("components: %v", res.Components)
	}
	if c := byID["prog:5"]; c["available"] != "24.09" || c["updatable"] != true {
		t.Fatalf("7-Zip share: %v", c)
	}
	if c := byID["pc:PC1:12"]; c["installed"] != "24.07" || c["available"] != "24.08" || c["updatable"] != true {
		t.Fatalf("7-Zip on PC1: %v", c)
	}
	if c := byID["pc:PC1:0"]; c["updatable"] != false || meta(c)["note"] != "no accepted install script in DeployDeck" {
		t.Fatalf("Notepad++ on PC1: %v", c)
	}
	if c := byID["prog:loose/update.ps1"]; c["updateAvailable"] != true || c["updatable"] != false {
		t.Fatalf("script not accepted: %v", c)
	}
	if res.Facts["pcInstallsBehind"] != float64(2) || res.Facts["pcs"] != float64(2) {
		t.Fatalf("facts: %v", res.Facts)
	}
}

// Update all starts the share script before the PC install, and skips what DeployDeck
// cannot run.
func TestDeployDeckUpdateFake(t *testing.T) {
	f := &fakeDeployDeck{t: t}
	out, _, err := runFake(t, "deploydeck", map[string]any{"login": ddLogin}, f.serve, "update", []string{"*"})
	if err != nil || string(out) != `{"started":2}` {
		t.Fatalf("update: %s %v", out, err)
	}
	want := []string{`/api/scripts/5/run {"readOnly":false}`, `/api/scripts/12/install {"computer":"PC1"}`}
	if strings.Join(f.posts, "|") != strings.Join(want, "|") {
		t.Fatalf("posts %v, want %v", f.posts, want)
	}
	f = &fakeDeployDeck{t: t}
	out, _, _ = runFake(t, "deploydeck", map[string]any{"login": ddLogin}, f.serve, "update", []string{"pc:PC1:12"})
	if string(out) != `{"started":1}` || len(f.posts) != 1 || !strings.HasPrefix(f.posts[0], "/api/scripts/12/install") {
		t.Fatalf("one id: %s %v", out, f.posts)
	}
	out, _, err = runFake(t, "deploydeck", map[string]any{"login": ddLogin}, f.serve, "discover", nil)
	var found []map[string]any
	json.Unmarshal(out, &found)
	if err != nil || len(found) != 2 || found[1]["externalId"] != "pc:PC2" {
		t.Fatalf("discover: %s %v", out, err)
	}
	_, _, err = runFake(t, "deploydeck", map[string]any{"login": fakeCred{store.CredPassword, "hw", "x"}}, f.serve, "detect", nil)
	wantErr(t, err, "refused the login")
}
