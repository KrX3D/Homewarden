package jobs

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/KrX3D/Homewarden/internal/backup"
	"github.com/KrX3D/Homewarden/internal/store"
)

// SelfBackupFolder is the folder inside the target that holds Homewarden's own
// database copies.
const SelfBackupFolder = "homewarden-self"

// SelfBackup is the setting `selfbackup`: copy Homewarden's database to a target.
type SelfBackup struct {
	TargetID int64  `json:"targetId"`
	Schedule string `json:"schedule"`
	Keep     int    `json:"keep"`
}

// LoadSelfBackup reads the setting with defaults (daily 03:30, keep 14).
func LoadSelfBackup(ctx context.Context, st *store.Store) SelfBackup {
	sb := SelfBackup{Schedule: "30 3 * * *", Keep: 14}
	if raw, _ := st.GetSetting(ctx, "selfbackup", ""); raw != "" {
		_ = json.Unmarshal([]byte(raw), &sb)
	}
	if sb.Keep < 1 {
		sb.Keep = 14
	}
	return sb
}

// RegisterSelfBackup adds the "selfbackup" job handler.
func (s *Software) RegisterSelfBackup() { s.Runner.Handle("selfbackup", s.selfBackupJob) }

// EnqueueSelfBackup queues a copy of Homewarden's own database.
func (s *Software) EnqueueSelfBackup(ctx context.Context, by string) (store.Job, error) {
	return s.Runner.Enqueue(ctx, store.Job{Type: "selfbackup", Title: "Backup Homewarden database", CreatedBy: by})
}

var selfBackupName = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_\d{6}_homewarden\.db\.gz$`)

// selfBackupPrune returns the self-backup files to delete so the newest keep stay.
// Other files in the folder are never touched. Names sort by their timestamp.
func selfBackupPrune(names []string, keep int) []string {
	own := []string{}
	for _, n := range names {
		if selfBackupName.MatchString(n) {
			own = append(own, n)
		}
	}
	if len(own) <= keep {
		return nil
	}
	sort.Sort(sort.Reverse(sort.StringSlice(own)))
	return own[keep:]
}

func (s *Software) selfBackupJob(ctx context.Context, run *Run) (string, any, error) {
	sb := LoadSelfBackup(ctx, s.St)
	if sb.TargetID == 0 {
		return store.JobFailed, nil, errors.New("no target set for the Homewarden backup (Backups page)")
	}
	tgtRow, err := s.St.BackupTarget(ctx, sb.TargetID)
	if err != nil {
		return store.JobFailed, nil, fmt.Errorf("backup target: %w", err)
	}

	// VACUUM INTO needs a file that does not exist yet; a private folder next to the
	// database keeps it on the same disk (not the container's /tmp) and away from others.
	dir, err := os.MkdirTemp(filepath.Dir(s.St.Path), ".selfbackup-")
	if err != nil {
		return store.JobFailed, nil, err
	}
	defer os.RemoveAll(dir)
	snap := filepath.Join(dir, "homewarden.db")
	run.Log("Taking a consistent copy of the database.")
	if err := s.St.Snapshot(ctx, snap); err != nil {
		return store.JobFailed, nil, fmt.Errorf("snapshot: %w", err)
	}
	f, err := os.Open(snap)
	if err != nil {
		return store.JobFailed, nil, err
	}
	defer f.Close()
	fi, _ := f.Stat()

	tgt, err := backup.Open(ctx, s.St, s.Host.Vault, tgtRow)
	if err != nil {
		return store.JobFailed, nil, fmt.Errorf("open target %s: %w", tgtRow.Name, err)
	}
	defer tgt.Close()

	rel := SelfBackupFolder + "/" + time.Now().Format("2006-01-02_150405") + "_homewarden.db.gz"
	run.Log("Writing %s to %s (%d MB uncompressed).", rel, tgtRow.Name, fi.Size()>>20)
	pr, pw := io.Pipe()
	go func() {
		zw := gzip.NewWriter(pw)
		_, err := io.Copy(zw, f)
		if cerr := zw.Close(); err == nil {
			err = cerr
		}
		pw.CloseWithError(err)
	}()
	n, err := tgt.Put(ctx, rel, pr)
	pr.Close()
	if err != nil {
		return store.JobFailed, nil, fmt.Errorf("write to %s: %w", tgtRow.Name, err)
	}
	run.Log("Stored %d KB.", n>>10)

	names, err := tgt.List(ctx, SelfBackupFolder)
	if err != nil {
		run.Log("Could not list old copies: %v", err)
	}
	for _, old := range selfBackupPrune(names, sb.Keep) {
		if err := tgt.Remove(ctx, SelfBackupFolder+"/"+old); err != nil {
			run.Log("Could not remove %s: %v", old, err)
			continue
		}
		run.Log("Removed old copy %s (keeping %d).", old, sb.Keep)
	}
	run.Log("The master key is not part of this copy; keep it somewhere else.")
	s.Events.Publish("selfbackup.done", map[string]any{"path": rel})
	return store.JobSuccess, map[string]any{"path": rel, "size": n, "target": tgtRow.Name}, nil
}
