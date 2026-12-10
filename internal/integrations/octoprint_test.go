package integrations

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeOctoPrint: after POST update the check reports busy twice, then idle. ok decides
// whether the plugin is current afterwards.
type fakeOctoPrint struct {
	mu      sync.Mutex
	ok      bool
	updated bool
	busy    int
	forced  []string
}

func (f *fakeOctoPrint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-Api-Key") != "secret-uuid" {
		w.WriteHeader(403)
		return
	}
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case "/api/version":
		send(map[string]any{"server": "1.10.3", "api": "0.1"})
	case "/api/job":
		send(map[string]any{"state": "Operational"})
	case "/plugin/softwareupdate/check":
		if r.URL.Query().Get("force") == "true" {
			f.forced = append(f.forced, r.URL.RawQuery)
		}
		if f.busy > 0 {
			f.busy--
			send(map[string]any{"busy": true, "information": map[string]any{}})
			return
		}
		outdated := !(f.updated && f.ok)
		send(map[string]any{"busy": false, "information": map[string]any{
			"bedlevel": map[string]any{"displayName": "Bed Level", "updateAvailable": outdated, "updatePossible": true,
				"information": map[string]any{"local": map[string]any{"value": "1.0"}, "remote": map[string]any{"value": "1.1"}}},
		}})
	case "/plugin/softwareupdate/update":
		f.updated = true
		f.busy = 2
		send(map[string]any{"order": []string{"bedlevel"}})
	default:
		w.WriteHeader(404)
	}
}

func TestOctoPrintUpdateWaitsUntilFinished(t *testing.T) {
	f := &fakeOctoPrint{ok: true}
	srv := httptest.NewServer(f)
	defer srv.Close()
	set := map[string]any{"url": srv.URL, "backupBeforeUpdate": false}
	if _, err := runFn(t, "octoprint", srv, set, "update", []string{"ou:bedlevel"}); err != nil {
		t.Fatal(err)
	}
	if f.busy != 0 {
		t.Fatalf("update returned while OctoPrint was still busy (%d busy answers left)", f.busy)
	}
}

func TestOctoPrintUpdateReportsStillOutdated(t *testing.T) {
	f := &fakeOctoPrint{ok: false}
	srv := httptest.NewServer(f)
	defer srv.Close()
	_, err := runFn(t, "octoprint", srv, map[string]any{"url": srv.URL, "backupBeforeUpdate": false}, "update", []string{"ou:bedlevel"})
	if err == nil || !strings.Contains(err.Error(), "still outdated: bedlevel") {
		t.Fatalf("want a still-outdated error, got %v", err)
	}
}

// Automatic scans use OctoPrint's cached check; only fresh ones force it.
func TestOctoPrintDetectForcesOnlyWhenFresh(t *testing.T) {
	f := &fakeOctoPrint{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, err := runFn(t, "octoprint", srv, map[string]any{"url": srv.URL}, "detect", map[string]any{"fresh": false}); err != nil {
		t.Fatal(err)
	}
	if len(f.forced) != 0 {
		t.Fatalf("automatic scan forced the check: %v", f.forced)
	}
	if _, err := runFn(t, "octoprint", srv, map[string]any{"url": srv.URL}, "detect", map[string]any{"fresh": true}); err != nil {
		t.Fatal(err)
	}
	if len(f.forced) != 1 {
		t.Fatalf("fresh scan did not force the check: %v", f.forced)
	}
}
