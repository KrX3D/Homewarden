package jobs

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"
	"testing/fstest"

	_ "modernc.org/sqlite"

	"github.com/KrX3D/Homewarden/internal/conntest"
	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

func TestHTTPGuardClosesConnections(t *testing.T) {
	srv, noneOpen := conntest.Server(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("state: printing"))
	})
	for range 3 {
		hit, err := (&Software{}).evalGuard(context.Background(), store.Device{}, Guard{Type: "http", URL: srv.URL, Contains: "printing"})
		if err != nil || !hit {
			t.Fatalf("hit %v, %v", hit, err)
		}
	}
	noneOpen()
}

// TestBackupAndRestoreCloseConnections downloads a backup from a device and uploads it
// again; each transfer has its own server, so one cannot hide the other.
func TestBackupAndRestoreCloseConnections(t *testing.T) {
	ctx := context.Background()
	down, downNoneOpen := conntest.Server(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("backup data"))
	})
	var got string
	up, upNoneOpen := conntest.Server(t, func(w http.ResponseWriter, r *http.Request) {
		f, _, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(f)
		got = string(b)
		_, _ = w.Write([]byte("ok"))
	})

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "homewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, _ := vault.New(make([]byte, 32))
	reg := integrations.NewRegistry(dir, st, fstest.MapFS{
		"index.json": {Data: []byte(`{"integrations":[{"id":"fake","version":"1.0.0","path":"fake"}]}`)},
		"fake/manifest.json": {Data: []byte(`{"id":"fake","version":"1.0.0","name":{"en":"Fake"},"connection":"http",
			"permissions":{"httpDevice":true},"capabilities":["backup","restore"],"entry":"main.js","files":["main.js"]}`)},
		"fake/main.js": {Data: []byte(`
function backup(ctx) { return { name: 'b.zip', download: { url: '` + down.URL + `' } }; }
function restore(ctx) { return { upload: { url: '` + up.URL + `' } }; }`)},
	})
	if _, err := reg.Install(ctx, integrations.BuiltinSource, "fake"); err != nil {
		t.Fatal(err)
	}
	tcfg, _ := json.Marshal(map[string]string{"folder": t.TempDir()})
	tgt, err := st.SaveBackupTarget(ctx, store.BackupTarget{Name: "local", Type: "local", Config: tcfg})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(down.URL)
	dcfg, _ := json.Marshal(map[string]any{"backup": BackupSettings{TargetID: tgt.ID, Keep: 5}})
	d, err := st.CreateDevice(ctx, store.Device{Name: "dev", Kind: "fake", Host: u.Hostname(), Config: dcfg})
	if err != nil {
		t.Fatal(err)
	}
	br := events.New()
	sw := &Software{St: st, Reg: reg, Host: &integrations.Host{St: st, Vault: v}, Runner: New(st, br), Events: br}
	newRun := func(typ string, params any) *Run {
		p, _ := json.Marshal(params)
		j, err := st.CreateJob(ctx, store.Job{Type: typ, DeviceID: &d.ID, Title: "t", Params: p})
		if err != nil {
			t.Fatal(err)
		}
		return &Run{Job: j, runner: sw.Runner}
	}

	if _, err := sw.runBackup(ctx, newRun("backup", nil), d); err != nil {
		t.Fatal(err)
	}
	downNoneOpen()

	all, err := st.Backups(ctx, d.ID)
	if err != nil || len(all) != 1 {
		t.Fatalf("backups %v, %v", all, err)
	}
	if status, _, err := sw.restoreJob(ctx, newRun("restore", RestoreParams{BackupID: all[0].ID})); err != nil || status != store.JobSuccess {
		t.Fatalf("restore %s, %v", status, err)
	}
	upNoneOpen()
	if got != "backup data" {
		t.Fatalf("restored %q", got)
	}
}
