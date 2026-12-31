package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

// TestBadBackupKeepsOldOnes stores one good backup with keep = 1, then runs a second
// one: a bad download must fail and leave the good one alone.
func TestBadBackupKeepsOldOnes(t *testing.T) {
	const good = "good backup"
	for _, tc := range []struct {
		name    string
		size    int // reported by the integration, 0 = unknown
		body    string
		wantErr string // empty = the new backup replaces the old one
	}{
		{"same size", len(good), "next backup", ""},
		{"unknown size", 0, "any length will do", ""},
		{"empty", len(good), "", "empty"},
		{"empty, unknown size", 0, "", "empty"},
		{"too small", len(good), "good", "has 4 bytes, expected 11"},
		{"too large", len(good), "<html>please log in</html>", "larger than the expected 11"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			body := good
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush() // chunked: no Content-Length to rely on
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			dir, folder := t.TempDir(), t.TempDir()
			st, err := store.Open(filepath.Join(dir, "homewarden.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			v, _ := vault.New(make([]byte, 32))
			reg := integrations.NewRegistry(dir, st, fstest.MapFS{
				"index.json": {Data: []byte(`{"integrations":[{"id":"fake","version":"1.0.0","path":"fake"}]}`)},
				"fake/manifest.json": {Data: []byte(`{"id":"fake","version":"1.0.0","name":{"en":"Fake"},"connection":"http",
					"permissions":{"httpDevice":true},"capabilities":["backup"],"entry":"main.js","files":["main.js"]}`)},
				"fake/main.js": {Data: fmt.Appendf(nil,
					`function backup(ctx) { return { name: 'b.zip', size: %d, download: { url: '%s' } }; }`, tc.size, srv.URL)},
			})
			if _, err := reg.Install(ctx, integrations.BuiltinSource, "fake"); err != nil {
				t.Fatal(err)
			}
			tcfg, _ := json.Marshal(map[string]string{"folder": folder})
			tgt, err := st.SaveBackupTarget(ctx, store.BackupTarget{Name: "local", Type: "local", Config: tcfg})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(srv.URL)
			dcfg, _ := json.Marshal(map[string]any{"backup": BackupSettings{TargetID: tgt.ID, Keep: 1}})
			d, err := st.CreateDevice(ctx, store.Device{Name: "dev", Kind: "fake", Host: u.Hostname(), Config: dcfg})
			if err != nil {
				t.Fatal(err)
			}
			br := events.New()
			sw := &Software{St: st, Reg: reg, Host: &integrations.Host{St: st, Vault: v}, Runner: New(st, br), Events: br}
			backUp := func() error {
				j, err := st.CreateJob(ctx, store.Job{Type: "backup", DeviceID: &d.ID, Title: "t"})
				if err != nil {
					t.Fatal(err)
				}
				_, err = sw.runBackup(ctx, &Run{Job: j, runner: sw.Runner}, d)
				return err
			}

			if err := backUp(); err != nil {
				t.Fatal(err)
			}
			// File names carry the time in seconds: rename the first one so the second
			// cannot land on the same path.
			first, err := st.Backups(ctx, d.ID)
			if err != nil || len(first) != 1 {
				t.Fatalf("backups %v, %v", first, err)
			}
			old := "dev/2000-01-01_000000_b.zip"
			if err := os.Rename(filepath.Join(folder, first[0].Path), filepath.Join(folder, old)); err != nil {
				t.Fatal(err)
			}
			if err := st.DeleteBackup(ctx, first[0].ID); err != nil {
				t.Fatal(err)
			}
			first[0].Path = old
			if err := st.AddBackup(ctx, first[0]); err != nil {
				t.Fatal(err)
			}

			body = tc.body
			err = backUp()
			want := tc.body
			if tc.wantErr != "" {
				want = good
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error %v, want %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Errorf("good backup refused: %v", err)
			}
			rows, _ := st.Backups(ctx, d.ID)
			files, _ := os.ReadDir(filepath.Join(folder, "dev"))
			if len(rows) != 1 || len(files) != 1 {
				t.Fatalf("%d rows, files %v; want one of each", len(rows), files)
			}
			if got, _ := os.ReadFile(filepath.Join(folder, rows[0].Path)); string(got) != want {
				t.Errorf("kept %q, want %q", got, want)
			}
		})
	}
}
