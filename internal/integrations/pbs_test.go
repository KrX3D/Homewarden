package integrations

import (
	"strings"
	"testing"
)

// PBS in Docker has no SSH: packages are listed but notify-only with a hint, and
// update fails early instead of trying apt over a connection that is not there.
func TestPBSWithoutSSHIsNotifyOnly(t *testing.T) {
	srv := fakeAPI(t, "PBSAPIToken", map[string]any{
		"/api2/json/version":                    map[string]any{"version": "3.3", "release": "1"},
		"/api2/json/nodes/localhost/apt/update": []map[string]any{{"Package": "proxmox-backup-server", "OldVersion": "3.3.1", "Version": "3.3.2", "Origin": "Proxmox"}},
		"/api2/json/status/datastore-usage":     []map[string]any{},
		"/api2/json/nodes/localhost/tasks":      []map[string]any{},
	})
	defer srv.Close()
	res := runDetect(t, "proxmox-backup", srv, map[string]any{"insecure": true})
	for _, c := range res["components"].([]any) {
		m := c.(map[string]any)
		if m["updatable"] != false {
			t.Fatalf("%v must be notify-only without SSH", m["id"])
		}
	}
	pkg := res["components"].([]any)[1].(map[string]any)
	if note, _ := pkg["meta"].(map[string]any)["note"].(string); !strings.Contains(note, "SSH") {
		t.Fatalf("want an SSH hint, got %v", pkg["meta"])
	}
	_, err := runFn(t, "proxmox-backup", srv, map[string]any{"insecure": true}, "update", []string{"*"})
	if err == nil || !strings.Contains(err.Error(), "needs SSH") {
		t.Fatalf("update without SSH: %v", err)
	}
}
