package jobs

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

func TestSelfBackupPrune(t *testing.T) {
	names := []string{
		"2026-12-20_033000_homewarden.db.gz",
		"2026-12-22_033000_homewarden.db.gz",
		"notes.txt",
		"2026-12-21_033000_homewarden.db.gz",
		"2026-12-19_033000_homewarden.db.gz.part",
	}
	got := selfBackupPrune(names, 2)
	if want := []string{"2026-12-20_033000_homewarden.db.gz"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("prune = %v, want %v", got, want)
	}
	if got := selfBackupPrune(names, 3); got != nil {
		t.Fatalf("nothing to prune, got %v", got)
	}
}

// TestSelfBackupJob runs the job against a local target: the copy is a readable
// gzipped SQLite file with the data, and retention removes only its own old files.
func TestSelfBackupJob(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "homewarden.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, _ := vault.New(make([]byte, 32))
	if err := st.SetSetting(ctx, "marker", "kept"); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	folder := filepath.Join(root, SelfBackupFolder)
	_ = os.MkdirAll(folder, 0o755)
	for _, n := range []string{"2020-01-01_000000_homewarden.db.gz", "2020-01-02_000000_homewarden.db.gz", "readme.txt"} {
		_ = os.WriteFile(filepath.Join(folder, n), []byte("old"), 0o644)
	}
	cfg, _ := json.Marshal(map[string]string{"folder": root})
	tgt, err := st.SaveBackupTarget(ctx, store.BackupTarget{Name: "local", Type: "local", Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	sb, _ := json.Marshal(SelfBackup{TargetID: tgt.ID, Keep: 2})
	_ = st.SetSetting(ctx, "selfbackup", string(sb))

	br := events.New()
	sw := &Software{St: st, Host: &integrations.Host{St: st, Vault: v}, Runner: New(st, br), Events: br}
	sw.RegisterSelfBackup()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sw.Runner.Start(runCtx, 1)
	j, err := sw.EnqueueSelfBackup(ctx, "test")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		j, _ = st.Job(ctx, j.ID)
		if j.Status == store.JobSuccess || j.Status == store.JobFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if j.Status != store.JobSuccess {
		t.Fatalf("job %s: %s", j.Status, j.Log)
	}

	entries, _ := os.ReadDir(folder)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 3 || names[0] != "2020-01-02_000000_homewarden.db.gz" || names[2] != "readme.txt" {
		t.Fatalf("files after retention: %v", names)
	}
	if !strings.HasSuffix(names[1], "_homewarden.db.gz") || names[1] < "2026" {
		t.Fatalf("new copy missing: %v", names)
	}

	// Unpack and open the copy like a restore would.
	f, _ := os.Open(filepath.Join(folder, names[1]))
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored.db")
	out, _ := os.Create(restored)
	if _, err := out.ReadFrom(zr); err != nil {
		t.Fatal(err)
	}
	out.Close()
	db, err := sql.Open("sqlite", restored)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var val string
	if err := db.QueryRow("SELECT value FROM settings WHERE key = 'marker'").Scan(&val); err != nil || val != "kept" {
		t.Fatalf("restored marker = %q, %v", val, err)
	}
	// No temp folder left next to the database.
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(st.Path), ".selfbackup-*"))
	if len(left) != 0 {
		t.Fatalf("temp folder left: %v", left)
	}
}
