package api

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/KrX3D/Homewarden/internal/auth"
	"github.com/KrX3D/Homewarden/internal/automation"
	"github.com/KrX3D/Homewarden/internal/backup"
	"github.com/KrX3D/Homewarden/internal/jobs"
	"github.com/KrX3D/Homewarden/internal/store"
)

// AttachBackups registers backup targets, device backup settings, guards and backups.
func (s *Server) AttachBackups() {
	m := s.mux
	m.Handle("GET /api/backup-targets", s.authed(auth.PermDevicesView, s.listTargets))
	m.Handle("POST /api/backup-targets", s.authed(auth.PermBackupsManage, s.saveTarget))
	m.Handle("PUT /api/backup-targets/{id}", s.authed(auth.PermBackupsManage, s.saveTarget))
	m.Handle("DELETE /api/backup-targets/{id}", s.authed(auth.PermBackupsManage, s.deleteTarget))
	m.Handle("POST /api/backup-targets/test", s.authed(auth.PermBackupsManage, s.testTarget))

	m.Handle("GET /api/backups", s.authed(auth.PermDevicesView, s.listBackups))
	m.Handle("GET /api/backups/{id}/download", s.authed(auth.PermBackupsRun, s.downloadBackup))
	m.Handle("POST /api/devices/{id}/backup", s.authed(auth.PermBackupsRun, s.backupDevice))
	m.Handle("POST /api/backups/{id}/restore", s.authed(auth.PermBackupsRun, s.restoreBackup))
	m.Handle("PUT /api/devices/{id}/backup-settings", s.authed(auth.PermBackupsManage, s.setBackupSettings))
	m.Handle("PUT /api/devices/{id}/guards", s.authed(auth.PermDevicesManage, s.setGuards))

	m.Handle("GET /api/selfbackup", s.authed(auth.PermDevicesView, s.getSelfBackup))
	m.Handle("PUT /api/selfbackup", s.authed(auth.PermBackupsManage, s.putSelfBackup))
	m.Handle("POST /api/selfbackup/run", s.authed(auth.PermBackupsRun, s.runSelfBackup))
	m.Handle("POST /api/selfbackup/key-stored", s.authed(auth.PermBackupsManage, s.keyStored))
}

// selfBackupStatus is Homewarden's own backup: settings, the newest job and the
// master key reminder (the key itself is never sent).
type selfBackupStatus struct {
	Settings jobs.SelfBackup `json:"settings"`
	Last     *store.Job      `json:"last"`
	Key      struct {
		Source      string `json:"source"` // env | file
		Fingerprint string `json:"fingerprint"`
		Stored      bool   `json:"stored"` // user confirmed a copy of this key is kept elsewhere
	} `json:"key"`
}

func (s *Server) selfBackupStatus(ctx context.Context) selfBackupStatus {
	var st selfBackupStatus
	st.Settings = jobs.LoadSelfBackup(ctx, s.Store)
	if j, err := s.Store.LastJobOfType(ctx, "selfbackup"); err == nil {
		st.Last = &j
	}
	st.Key.Source, st.Key.Fingerprint = s.Vault.Source, s.Vault.Fingerprint
	stored, _ := s.Store.GetSetting(ctx, "masterkey.stored", "")
	st.Key.Stored = stored != "" && stored == s.Vault.Fingerprint
	return st
}

func (s *Server) getSelfBackup(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.selfBackupStatus(r.Context()))
}

func (s *Server) putSelfBackup(w http.ResponseWriter, r *http.Request) {
	var in jobs.SelfBackup
	if !readJSON(w, r, &in) {
		return
	}
	if in.Keep < 1 || in.Keep > 365 {
		in.Keep = 14
	}
	in.Schedule = strings.TrimSpace(in.Schedule)
	if in.Schedule != "" && !automation.ValidCron(in.Schedule) {
		fail(w, http.StatusBadRequest, "invalid_cron")
		return
	}
	if in.TargetID != 0 {
		if _, err := s.Store.BackupTarget(r.Context(), in.TargetID); err != nil {
			fail(w, http.StatusBadRequest, "invalid_target")
			return
		}
	}
	b, _ := json.Marshal(in)
	if err := s.Store.SetSetting(r.Context(), "selfbackup", string(b)); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.selfBackupStatus(r.Context()))
}

func (s *Server) runSelfBackup(w http.ResponseWriter, r *http.Request) {
	if jobs.LoadSelfBackup(r.Context(), s.Store).TargetID == 0 {
		fail(w, http.StatusBadRequest, "invalid_target")
		return
	}
	j, err := s.sw.Software.EnqueueSelfBackup(r.Context(), PrincipalFrom(r).User.Username)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

// keyStored records that the user keeps a copy of the current master key elsewhere.
// It is tied to the key's fingerprint, so a new key brings the reminder back.
func (s *Server) keyStored(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.SetSetting(r.Context(), "masterkey.stored", s.Vault.Fingerprint); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.selfBackupStatus(r.Context()))
}

func (s *Server) listTargets(w http.ResponseWriter, r *http.Request) {
	t, err := s.Store.BackupTargets(r.Context())
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

type targetInput struct {
	Name   string        `json:"name"`
	Type   string        `json:"type"`
	Config backup.Config `json:"config"`
}

func (in *targetInput) toTarget() (store.BackupTarget, string) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 128 {
		return store.BackupTarget{}, "invalid_name"
	}
	switch in.Type {
	case "smb":
		if in.Config.Host == "" || in.Config.Share == "" {
			return store.BackupTarget{}, "target_incomplete"
		}
	case "local":
		if !strings.HasPrefix(in.Config.Folder, "/") {
			return store.BackupTarget{}, "target_incomplete"
		}
	default:
		return store.BackupTarget{}, "bad_request"
	}
	b, _ := json.Marshal(in.Config)
	return store.BackupTarget{Name: in.Name, Type: in.Type, Config: b}, ""
}

// denyTargetSecret checks the login of an SMB target: a password credential, and
// credentials.manage unless a stored target already sends it to the same host.
func (s *Server) denyTargetSecret(w http.ResponseWriter, r *http.Request, in targetInput) bool {
	if in.Type != "smb" || in.Config.CredentialID == 0 {
		return false
	}
	if !s.credentialIs(r, in.Config.CredentialID, store.CredPassword) {
		fail(w, http.StatusBadRequest, "invalid_credential")
		return true
	}
	stored, err := s.Store.BackupTargets(r.Context())
	if err != nil {
		internal(w, err)
		return true
	}
	for _, t := range stored {
		var c backup.Config
		if json.Unmarshal(t.Config, &c) == nil && t.Type == in.Type && c.CredentialID == in.Config.CredentialID && c.Host == in.Config.Host {
			return false
		}
	}
	return denyCredential(w, r)
}

func (s *Server) saveTarget(w http.ResponseWriter, r *http.Request) {
	var in targetInput
	if !readJSON(w, r, &in) {
		return
	}
	t, code := in.toTarget()
	if code != "" {
		fail(w, http.StatusBadRequest, code)
		return
	}
	if r.Method == http.MethodPut {
		id, err := PathID(r)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad_request")
			return
		}
		t.ID = id
	}
	if s.denyTargetSecret(w, r, in) {
		return
	}
	out, err := s.Store.SaveBackupTarget(r.Context(), t)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			fail(w, http.StatusConflict, "target_name_taken")
			return
		}
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) deleteTarget(w http.ResponseWriter, r *http.Request) {
	id, err := PathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if jobs.LoadSelfBackup(r.Context(), s.Store).TargetID == id {
		fail(w, http.StatusConflict, "target_in_use")
		return
	}
	if err := s.Store.DeleteBackupTarget(r.Context(), id); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) testTarget(w http.ResponseWriter, r *http.Request) {
	var in targetInput
	if !readJSON(w, r, &in) {
		return
	}
	t, code := in.toTarget()
	if code != "" {
		fail(w, http.StatusBadRequest, code)
		return
	}
	if s.denyTargetSecret(w, r, in) {
		return
	}
	tgt, err := backup.Open(r.Context(), s.Store, s.Vault, t)
	if err == nil {
		err = backup.Test(r.Context(), tgt)
		tgt.Close()
	}
	if err != nil {
		FailMsg(w, http.StatusBadGateway, "target_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	var dev int64
	if v := r.URL.Query().Get("device"); v != "" {
		r.SetPathValue("id", v)
		dev, _ = PathID(r)
	}
	b, err := s.Store.Backups(r.Context(), dev)
	if err != nil {
		internal(w, err)
		return
	}
	if ids := s.visibleDeviceIDs(r); ids != nil {
		b = slices.DeleteFunc(b, func(x store.Backup) bool { return !ids[x.DeviceID] })
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadBackup(w, r)
	if !ok {
		return
	}
	if b.TargetID == nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	t, err := s.Store.BackupTarget(r.Context(), *b.TargetID)
	if err != nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	tgt, err := backup.Open(r.Context(), s.Store, s.Vault, t)
	if err != nil {
		FailMsg(w, http.StatusBadGateway, "target_failed", err.Error())
		return
	}
	defer tgt.Close()
	rc, err := tgt.Open(r.Context(), b.Path)
	if err != nil {
		FailMsg(w, http.StatusBadGateway, "target_failed", err.Error())
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(b.Path)}))
	io.Copy(w, rc)
}

func (s *Server) backupDevice(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	in, ok := s.sw.Registry.Get(d.Kind)
	if !ok || !in.Has("backup") {
		fail(w, http.StatusBadRequest, "no_backup_support")
		return
	}
	j, err := s.sw.Software.EnqueueBackup(r.Context(), d, PrincipalFrom(r).User.Username)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

// setConfigKey replaces one top-level key of a device config.
func (s *Server) setConfigKey(w http.ResponseWriter, r *http.Request, d store.Device, key string, v any) {
	cfg := map[string]json.RawMessage{}
	_ = json.Unmarshal(d.Config, &cfg)
	if cfg == nil { // config stored as JSON null
		cfg = map[string]json.RawMessage{}
	}
	b, _ := json.Marshal(v)
	cfg[key] = b
	d.Config, _ = json.Marshal(cfg)
	if err := s.Store.UpdateDevice(r.Context(), d); err != nil {
		internal(w, err)
		return
	}
	s.dev.Events.Publish("device.changed", map[string]int64{"id": d.ID})
	out, _ := s.Store.Device(r.Context(), d.ID)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) setBackupSettings(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var in jobs.BackupSettings
	if !readJSON(w, r, &in) {
		return
	}
	if in.Keep < 1 || in.Keep > 100 {
		in.Keep = 5
	}
	in.Schedule = strings.TrimSpace(in.Schedule)
	if in.Schedule != "" && !automation.ValidCron(in.Schedule) {
		fail(w, http.StatusBadRequest, "invalid_cron")
		return
	}
	if in.TargetID != 0 {
		if _, err := s.Store.BackupTarget(r.Context(), in.TargetID); err != nil {
			fail(w, http.StatusBadRequest, "invalid_target")
			return
		}
	}
	s.setConfigKey(w, r, d, "backup", in)
}

func (s *Server) setGuards(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var in []jobs.Guard
	if !readJSON(w, r, &in) {
		return
	}
	for i := range in {
		g := &in[i]
		g.Name = strings.TrimSpace(g.Name)
		if g.Mode != "warn" {
			g.Mode = "block"
		}
		switch g.Type {
		case "ssh":
			if strings.TrimSpace(g.Command) == "" {
				fail(w, http.StatusBadRequest, "guard_incomplete")
				return
			}
		case "http":
			if !strings.HasPrefix(g.URL, "http://") && !strings.HasPrefix(g.URL, "https://") {
				fail(w, http.StatusBadRequest, "guard_incomplete")
				return
			}
		default:
			fail(w, http.StatusBadRequest, "guard_incomplete")
			return
		}
	}
	s.setConfigKey(w, r, d, "guards", in)
}

// restoreBackup puts a stored backup back onto a device: the one it came from, or a
// replacement ({"deviceId": n}).
func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	b, ok := s.loadBackup(w, r)
	if !ok {
		return
	}
	var in struct {
		DeviceID int64 `json:"deviceId"`
		Force    bool  `json:"force"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.DeviceID == 0 {
		in.DeviceID = b.DeviceID
	}
	d, err := s.Store.Device(r.Context(), in.DeviceID)
	if err != nil || !PrincipalFrom(r).SeesDevice(d) {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	integ, ok := s.sw.Registry.Get(d.Kind)
	if !ok || !integ.Has("restore") {
		fail(w, http.StatusBadRequest, "no_restore_support")
		return
	}
	j, err := s.sw.Software.EnqueueRestore(r.Context(), d, b.ID, in.Force, PrincipalFrom(r).User.Username)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}
