package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KrX3D/Homewarden/internal/auth"
	"github.com/KrX3D/Homewarden/internal/conn"
	"github.com/KrX3D/Homewarden/internal/integrations"
	"github.com/KrX3D/Homewarden/internal/jobs"
	"github.com/KrX3D/Homewarden/internal/store"
)

// SoftwareDeps are the integration and job services.
type SoftwareDeps struct {
	Registry *integrations.Registry
	Runner   *jobs.Runner
	Software *jobs.Software
}

// AttachSoftware registers integration, scan/update and job routes.
func (s *Server) AttachSoftware(d SoftwareDeps) {
	s.sw = d
	s.Store.CredentialKeys = func() []string {
		seen := map[string]bool{}
		out := []string{}
		for _, in := range d.Registry.All() {
			for _, st := range in.Settings {
				if st.Type == "credential" && !seen[st.Key] {
					seen[st.Key] = true
					out = append(out, st.Key)
				}
			}
		}
		return out
	}
	m := s.mux
	m.Handle("GET /api/integrations", s.authed(auth.PermDevicesView, s.listIntegrations))
	m.Handle("GET /api/integrations/catalog", s.authed(auth.PermIntegrationsManage, s.integrationCatalog))
	m.Handle("GET /api/integrations/updates", s.authed(auth.PermIntegrationsManage, s.integrationUpdates))
	m.Handle("GET /api/integrations/review", s.authed(auth.PermIntegrationsManage, s.integrationReview))
	m.Handle("POST /api/integrations/install", s.authed(auth.PermIntegrationsManage, s.installIntegration))
	m.Handle("DELETE /api/integrations/{iid}", s.authed(auth.PermIntegrationsManage, s.uninstallIntegration))
	m.Handle("GET /api/integrations/{iid}/defaults", s.authed(auth.PermDevicesManage, s.getIntegrationDefaults))
	m.Handle("PUT /api/integrations/{iid}/defaults", s.authed(auth.PermIntegrationsManage, s.putIntegrationDefaults))
	m.Handle("GET /api/settings/catalog-sources", s.authed(auth.PermIntegrationsManage, s.getSources))
	m.Handle("PUT /api/settings/catalog-sources", s.authed(auth.PermIntegrationsManage, s.putSources))
	m.Handle("GET /api/settings/github", s.authed(auth.PermIntegrationsManage, s.getGitHub))
	m.Handle("PUT /api/settings/github", s.authed(auth.PermIntegrationsManage, s.putGitHub))

	m.Handle("PUT /api/devices/{id}/integration", s.authed(auth.PermDevicesManage, s.setDeviceIntegration))
	m.Handle("GET /api/devices/{id}/software", s.authed(auth.PermDevicesView, s.deviceSoftware))
	m.Handle("GET /api/devices/{id}/network", s.authed(auth.PermDevicesView, s.deviceNetwork))
	m.Handle("POST /api/devices/{id}/scan", s.authed(auth.PermDevicesView, s.scanDevice))
	m.Handle("POST /api/devices/{id}/update", s.authed(auth.PermUpdatesRun, s.updateDevice2))
	m.Handle("PUT /api/devices/{id}/hold", s.authed(auth.PermUpdatesRun, s.putHold))
	m.Handle("GET /api/updates", s.authed(auth.PermDevicesView, s.pendingUpdates))
	m.Handle("GET /api/devices/{id}/metrics", s.authed(auth.PermDevicesView, s.deviceMetrics))
	m.Handle("GET /api/devices/{id}/changelog", s.authed(auth.PermDevicesView, s.componentChangelog))
	m.Handle("GET /api/devices/{id}/choices", s.authed(auth.PermUpdatesRun, s.componentChoices))
	m.Handle("POST /api/devices/{id}/metrics", s.authed(auth.PermDevicesView, s.sampleMetrics))

	m.Handle("GET /api/jobs", s.authed(auth.PermJobsView, s.listJobs))
	m.Handle("GET /api/jobs/{id}", s.authed(auth.PermJobsView, s.getJob))
	m.Handle("POST /api/jobs/{id}/cancel", s.authed(auth.PermUpdatesRun, s.cancelJob))
}

func (s *Server) listIntegrations(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.sw.Registry.All())
}

func (s *Server) sources(r *http.Request) []string { return s.sourcesCtx(r.Context()) }

func (s *Server) sourcesCtx(ctx context.Context) []string {
	raw, _ := s.Store.GetSetting(ctx, "catalog.sources", "")
	if raw == "" {
		return []string{integrations.DefaultSource}
	}
	var out []string
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (s *Server) getGitHub(w http.ResponseWriter, r *http.Request) {
	var g integrations.GitHubSetting
	if raw, _ := s.Store.GetSetting(r.Context(), "github", ""); raw != "" {
		_ = json.Unmarshal([]byte(raw), &g)
	}
	writeJSON(w, http.StatusOK, g)
}

// putGitHub picks the token credential used for GitHub API reads (0 = none).
func (s *Server) putGitHub(w http.ResponseWriter, r *http.Request) {
	var g integrations.GitHubSetting
	if !readJSON(w, r, &g) {
		return
	}
	if g.CredentialID != 0 {
		c, err := s.Store.Credential(r.Context(), g.CredentialID)
		if err != nil || c.Type != "token" {
			fail(w, http.StatusBadRequest, "invalid_credential")
			return
		}
		if denyCredential(w, r) {
			return
		}
	}
	b, _ := json.Marshal(g)
	if err := s.Store.SetSetting(r.Context(), "github", string(b)); err != nil {
		internal(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getSources(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"sources": s.sources(r), "default": integrations.DefaultSource})
}

func (s *Server) putSources(w http.ResponseWriter, r *http.Request) {
	var in struct{ Sources []string }
	if !readJSON(w, r, &in) {
		return
	}
	clean := []string{}
	for _, src := range in.Sources {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		if !strings.HasPrefix(src, "https://") && !strings.HasPrefix(src, "http://") {
			fail(w, http.StatusBadRequest, "invalid_source")
			return
		}
		clean = append(clean, src)
	}
	b, _ := json.Marshal(clean)
	if err := s.Store.SetSetting(r.Context(), "catalog.sources", string(b)); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": clean})
}

// catalogCache keeps the last catalog check. The server checks at start and every
// 6 hours (CatalogLoop), so the Integrations page and the sidebar badge show updates
// without fetching GitHub/Gitea on every page load.
type catalogCache struct {
	mu      sync.Mutex
	at      time.Time
	entries []integrations.CatalogEntry
	errs    []integrations.SourceError
	updates int
}

// CatalogInterval is how often the catalog is checked in the background.
const CatalogInterval = 6 * time.Hour

// refreshCatalog fetches the catalog from all sources and announces a changed number
// of available integration updates.
func (s *Server) refreshCatalog(ctx context.Context) {
	entries, errs := s.sw.Registry.Catalog(ctx, s.sourcesCtx(ctx))
	n := len(s.integrationUpdatesFrom(entries))
	s.catalog.mu.Lock()
	changed := n != s.catalog.updates || s.catalog.at.IsZero()
	s.catalog.at, s.catalog.entries, s.catalog.errs, s.catalog.updates = time.Now(), entries, errs, n
	s.catalog.mu.Unlock()
	if changed {
		s.dev.Events.Publish("integrations.updates", map[string]int{"count": n})
	}
}

// CatalogLoop checks the catalog now and then every CatalogInterval until ctx ends.
func (s *Server) CatalogLoop(ctx context.Context) {
	t := time.NewTicker(CatalogInterval)
	defer t.Stop()
	for {
		s.refreshCatalog(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) cachedCatalog(ctx context.Context, refresh bool) ([]integrations.CatalogEntry, []integrations.SourceError, time.Time) {
	s.catalog.mu.Lock()
	empty := s.catalog.at.IsZero()
	s.catalog.mu.Unlock()
	if refresh || empty {
		s.refreshCatalog(ctx)
	}
	s.catalog.mu.Lock()
	defer s.catalog.mu.Unlock()
	return s.catalog.entries, s.catalog.errs, s.catalog.at
}

// integrationCatalog returns the last catalog check; ?refresh=1 checks again first.
func (s *Server) integrationCatalog(w http.ResponseWriter, r *http.Request) {
	entries, errs, at := s.cachedCatalog(r.Context(), r.URL.Query().Get("refresh") == "1")
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "errors": errs, "checkedAt": at.Unix()})
}

type integrationUpdate struct {
	ID        string `json:"id"`
	Installed string `json:"installed"`
	Available string `json:"available"`
}

func (s *Server) integrationUpdatesFrom(entries []integrations.CatalogEntry) []integrationUpdate {
	newest := map[string]string{}
	for _, e := range entries {
		if cur, ok := newest[e.ID]; !ok || integrations.CompareVersions(e.Version, cur) > 0 {
			newest[e.ID] = e.Version
		}
	}
	out := []integrationUpdate{}
	for _, in := range s.sw.Registry.All() {
		if v, ok := newest[in.ID]; ok && integrations.CompareVersions(v, in.Version) > 0 {
			out = append(out, integrationUpdate{in.ID, in.Version, v})
		}
	}
	return out
}

// integrationUpdates lists installed integrations with a newer catalog version, from
// the last background check.
func (s *Server) integrationUpdates(w http.ResponseWriter, r *http.Request) {
	entries, _, at := s.cachedCatalog(r.Context(), false)
	writeJSON(w, http.StatusOK, map[string]any{"updates": s.integrationUpdatesFrom(entries), "checkedAt": at.Unix()})
}

// integrationReview returns the installed and the offered script so the user can see
// what changes before installing or updating.
func (s *Server) integrationReview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cand, _, err := s.sw.Registry.Candidate(r.Context(), q.Get("source"), q.Get("id"))
	if err != nil {
		FailMsg(w, http.StatusBadGateway, "catalog_unreachable", err.Error())
		return
	}
	out := map[string]any{"candidate": map[string]any{"version": cand.Version, "script": cand.Script(), "permissions": cand.Permissions, "manifest": cand.Manifest}}
	if cur, ok := s.sw.Registry.Get(cand.ID); ok {
		out["current"] = map[string]any{"version": cur.Version, "script": cur.Script(), "permissions": cur.Permissions, "source": cur.Source}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) installIntegration(w http.ResponseWriter, r *http.Request) {
	var in struct{ Source, ID string }
	if !readJSON(w, r, &in) {
		return
	}
	if in.Source != integrations.BuiltinSource {
		allowed := false
		for _, src := range s.sources(r) {
			if src == in.Source {
				allowed = true
			}
		}
		if !allowed {
			fail(w, http.StatusBadRequest, "invalid_source")
			return
		}
	}
	got, err := s.sw.Registry.Install(r.Context(), in.Source, in.ID)
	if err != nil {
		FailMsg(w, http.StatusBadGateway, "install_failed", err.Error())
		return
	}
	s.dev.Events.Publish("integrations.changed", map[string]string{"id": got.ID})
	writeJSON(w, http.StatusOK, got)
}

func (s *Server) uninstallIntegration(w http.ResponseWriter, r *http.Request) {
	err := s.sw.Registry.Uninstall(r.Context(), r.PathValue("iid"))
	if errors.Is(err, integrations.ErrInUse) {
		fail(w, http.StatusConflict, "integration_in_use")
		return
	}
	if err != nil {
		internal(w, err)
		return
	}
	s.dev.Events.Publish("integrations.changed", map[string]string{"id": r.PathValue("iid")})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// getIntegrationDefaults returns the settings shared by all devices of an integration
// and the devices using it.
func (s *Server) getIntegrationDefaults(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("iid")
	if _, ok := s.sw.Registry.Get(id); !ok {
		fail(w, http.StatusNotFound, "unknown_integration")
		return
	}
	def, err := s.Store.IntegrationDefaults(r.Context(), id)
	if err != nil {
		internal(w, err)
		return
	}
	devs, err := s.Store.Devices(r.Context(), "")
	if err != nil {
		internal(w, err)
		return
	}
	type use struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
		// Own lists the setting keys the device sets itself; OwnConnection is true when
		// it has its own credential (or uses the agent).
		Own           []string `json:"own"`
		OwnConnection bool     `json:"ownConnection"`
	}
	used := []use{}
	for _, d := range s.visibleDevices(r, devs) {
		if d.Kind != id || d.Status != store.StatusActive {
			continue
		}
		u := use{ID: d.ID, Name: d.Name, Own: []string{}}
		for k, v := range integrations.Settings(d) {
			if v != nil && v != "" {
				u.Own = append(u.Own, k)
			}
		}
		sort.Strings(u.Own)
		c := conn.FromDevice(d)
		u.OwnConnection = c.Method == "agent" || c.CredentialID != 0
		used = append(used, u)
	}
	if def.Connection == nil {
		def.Connection = map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": def.Settings, "connection": def.Connection, "devices": used})
}

// putIntegrationDefaults stores the shared settings. Only keys the manifest defines
// are kept.
func (s *Server) putIntegrationDefaults(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("iid")
	in, ok := s.sw.Registry.Get(id)
	if !ok {
		fail(w, http.StatusNotFound, "unknown_integration")
		return
	}
	var body store.IntegrationDefaults
	if !readJSON(w, r, &body) {
		return
	}
	out := store.IntegrationDefaults{Settings: map[string]any{}}
	for _, st := range in.Settings {
		if st.Scope == "device" {
			continue
		}
		if v, ok := body.Settings[st.Key]; ok && v != nil && v != "" {
			out.Settings[st.Key] = v
		}
	}
	if in.Connection == "ssh" || in.Permissions.SSH {
		if cid, _ := body.Connection["credentialId"].(float64); cid != 0 {
			if _, err := s.Store.Credential(r.Context(), int64(cid)); err != nil {
				fail(w, http.StatusBadRequest, "unknown_credential")
				return
			}
			out.Connection = map[string]any{"credentialId": cid}
			if u, _ := body.Connection["user"].(string); strings.TrimSpace(u) != "" {
				out.Connection["user"] = strings.TrimSpace(u)
			}
			port, _ := body.Connection["port"].(float64)
			if port < 1 || port > 65535 {
				port = 22
			}
			out.Connection["port"] = port
			sudo, _ := body.Connection["sudo"].(bool)
			out.Connection["sudo"] = sudo
		}
	}
	cur, err := s.Store.IntegrationDefaults(r.Context(), id)
	if err != nil {
		internal(w, err)
		return
	}
	if s.secretsMove(defaultsDevice(id, cur), defaultsDevice(id, out)) && denyCredential(w, r) {
		return
	}
	if err := s.Store.SetIntegrationDefaults(r.Context(), id, out); err != nil {
		internal(w, err)
		return
	}
	s.dev.Events.Publish("integrations.changed", map[string]string{"id": id})
	writeJSON(w, http.StatusOK, out)
}

// setDeviceIntegration picks the integration (kind) and stores its settings.
func (s *Server) setDeviceIntegration(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var in struct {
		Kind     string         `json:"kind"`
		Settings map[string]any `json:"settings"`
		// ApplyPresence also takes over the integration's online detection, used when
		// a device is added from the inbox straight as this integration.
		ApplyPresence bool `json:"applyPresence"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Kind != "generic" {
		integ, ok := s.sw.Registry.Get(in.Kind)
		if !ok {
			fail(w, http.StatusBadRequest, "unknown_integration")
			return
		}
		if in.ApplyPresence && integ.Presence != nil {
			d.Presence = *integ.Presence
		}
	}
	old := d
	cfg := map[string]json.RawMessage{}
	_ = json.Unmarshal(d.Config, &cfg)
	if cfg == nil { // config stored as JSON null
		cfg = map[string]json.RawMessage{}
	}
	sb, _ := json.Marshal(in.Settings)
	cfg["settings"] = sb
	b, _ := json.Marshal(cfg)
	d.Kind, d.Config = in.Kind, b
	if s.denyDeviceSecrets(w, r, old, d) {
		return
	}
	if err := s.Store.UpdateDevice(r.Context(), d); err != nil {
		internal(w, err)
		return
	}
	s.dev.Events.Publish("device.changed", map[string]int64{"id": d.ID})
	out, _ := s.Store.Device(r.Context(), d.ID)
	writeJSON(w, http.StatusOK, out)
}

// deviceNetwork returns what other devices (a UniFi console) report about this one.
func (s *Server) deviceNetwork(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	out, err := s.Store.NetworkInfoFor(r.Context(), d.ID)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) deviceSoftware(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	comps, err := s.Store.Components(r.Context(), d.ID)
	if err != nil {
		internal(w, err)
		return
	}
	facts, _ := s.Store.DeviceFacts(r.Context(), d.ID)
	hist, _ := s.Store.VersionHistory(r.Context(), d.ID, 50)
	recent, _ := s.Store.Jobs(r.Context(), d.ID, 10)
	writeJSON(w, http.StatusOK, map[string]any{"components": comps, "facts": facts, "history": hist, "jobs": recent})
}

// putHold ignores ("ignore"), skips the offered version ("skip"), snoozes ("snooze",
// days) or releases ("clear") one component's update.
func (s *Server) putHold(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var p struct {
		Component string `json:"component"`
		Mode      string `json:"mode"`
		Days      int    `json:"days"`
	}
	if !readJSON(w, r, &p) {
		return
	}
	if p.Component == "" {
		fail(w, http.StatusBadRequest, "nothing_selected")
		return
	}
	var h store.Hold
	switch p.Mode {
	case "clear":
		if err := s.Store.ClearHold(r.Context(), d.ID, p.Component); err != nil {
			internal(w, err)
			return
		}
		s.sw.Software.Events.Publish("device.software", map[string]int64{"id": d.ID})
		w.WriteHeader(http.StatusNoContent)
		return
	case "ignore":
	case "skip":
		comps, err := s.Store.Components(r.Context(), d.ID)
		if err != nil {
			internal(w, err)
			return
		}
		for _, c := range comps {
			if c.ID == p.Component {
				h.Version = c.Available
			}
		}
		if h.Version == "" {
			fail(w, http.StatusBadRequest, "no_update")
			return
		}
	case "snooze":
		if p.Days < 1 || p.Days > 365 {
			fail(w, http.StatusBadRequest, "invalid_days")
			return
		}
		h.Until = time.Now().Add(time.Duration(p.Days) * 24 * time.Hour).Unix()
	default:
		fail(w, http.StatusBadRequest, "invalid_mode")
		return
	}
	if err := s.Store.SetHold(r.Context(), d.ID, p.Component, h); err != nil {
		internal(w, err)
		return
	}
	s.sw.Software.Events.Publish("device.software", map[string]int64{"id": d.ID})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) scanDevice(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	if _, ok := s.sw.Registry.Get(d.Kind); !ok {
		fail(w, http.StatusBadRequest, "no_integration")
		return
	}
	j, err := s.sw.Software.EnqueueFreshScan(r.Context(), d, PrincipalFrom(r).User.Username)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

func (s *Server) updateDevice2(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var p jobs.UpdateParams
	if !readJSON(w, r, &p) {
		return
	}
	if len(p.Components) == 0 {
		fail(w, http.StatusBadRequest, "nothing_selected")
		return
	}
	if _, ok := s.sw.Registry.Get(d.Kind); !ok {
		fail(w, http.StatusBadRequest, "no_integration")
		return
	}
	b, _ := json.Marshal(p)
	title := "Update " + d.Name
	if len(p.Components) == 1 && p.Components[0] != "*" {
		title += ": " + strings.TrimPrefix(p.Components[0], "pkg:")
	} else if p.Components[0] == "*" {
		title += ": everything"
	} else {
		title += ": " + strconv.Itoa(len(p.Components)) + " components"
	}
	id := d.ID
	j, err := s.sw.Runner.Enqueue(r.Context(), store.Job{Type: "update", DeviceID: &id, DeviceName: d.Name, Title: title, Params: b, CreatedBy: PrincipalFrom(r).User.Username})
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

func (s *Server) pendingUpdates(w http.ResponseWriter, r *http.Request) {
	comps, err := s.Store.PendingUpdates(r.Context())
	if err != nil {
		internal(w, err)
		return
	}
	devs, err := s.Store.Devices(r.Context(), store.StatusActive)
	if err != nil {
		internal(w, err)
		return
	}
	if ids := s.visibleDeviceIDs(r); ids != nil {
		keep := comps[:0]
		for _, c := range comps {
			if ids[c.DeviceID] {
				keep = append(keep, c)
			}
		}
		comps = keep
	}
	writeJSON(w, http.StatusOK, map[string]any{"components": comps, "devices": s.visibleDevices(r, devs)})
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dev, _ := strconv.ParseInt(q.Get("device"), 10, 64)
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	js, err := s.Store.JobsBefore(r.Context(), dev, before, limit)
	if err != nil {
		internal(w, err)
		return
	}
	if ids := s.visibleDeviceIDs(r); ids != nil {
		keep := js[:0]
		for _, j := range js {
			if j.DeviceID != nil && ids[*j.DeviceID] {
				keep = append(keep, j)
			}
		}
		js = keep
	}
	writeJSON(w, http.StatusOK, js)
}

// loadJob loads the job of the path, 404 when its device is hidden. Jobs without a
// device are only for roles that see all devices.
func (s *Server) loadJob(w http.ResponseWriter, r *http.Request) (store.Job, bool) {
	id, err := PathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return store.Job{}, false
	}
	j, err := s.Store.Job(r.Context(), id)
	if ids := s.visibleDeviceIDs(r); err == nil && ids != nil && (j.DeviceID == nil || !ids[*j.DeviceID]) {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, "not_found")
		return j, false
	}
	if err != nil {
		internal(w, err)
		return j, false
	}
	return j, true
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	if j, ok := s.loadJob(w, r); ok {
		writeJSON(w, http.StatusOK, j)
	}
}

func (s *Server) cancelJob(w http.ResponseWriter, r *http.Request) {
	if j, ok := s.loadJob(w, r); ok {
		writeJSON(w, http.StatusOK, map[string]bool{"cancelled": s.sw.Runner.Cancel(j.ID)})
	}
}

func (s *Server) deviceMetrics(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 || hours > 24*30 {
		hours = 24
	}
	pts, err := s.Store.Metrics(r.Context(), d.ID, time.Now().Add(-time.Duration(hours)*time.Hour).Unix())
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, pts)
}

// sampleMetrics takes a sample now, including SMART.
func (s *Server) sampleMetrics(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	if err := s.sw.Software.SampleDevice(r.Context(), d, true); err != nil {
		FailMsg(w, http.StatusBadGateway, "metrics_failed", err.Error())
		return
	}
	p, _ := s.Store.LatestMetrics(r.Context(), d.ID)
	writeJSON(w, http.StatusOK, p)
}

// callComponent runs an integration function that takes a component id.
func (s *Server) callComponent(w http.ResponseWriter, r *http.Request, capability, fn string) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	in, ok := s.sw.Registry.Get(d.Kind)
	if !ok || !in.Has(capability) {
		fail(w, http.StatusBadRequest, "not_supported")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	raw, err := s.sw.Software.Host.Call(ctx, in, d, fn, r.URL.Query().Get("component"), nil)
	if err != nil {
		FailMsg(w, http.StatusBadGateway, "integration_failed", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

// componentChangelog returns {text, url} for one component: from the integration's
// changelog(), else from the component's meta.changelog link (release notes text when
// it is a GitHub release page, the bare link otherwise).
func (s *Server) componentChangelog(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	if in, ok := s.sw.Registry.Get(d.Kind); ok && in.Has("changelog") {
		s.callComponent(w, r, "changelog", "changelog")
		return
	}
	comps, err := s.Store.Components(r.Context(), d.ID)
	if err != nil {
		internal(w, err)
		return
	}
	link := ""
	for _, c := range comps {
		if c.ID == r.URL.Query().Get("component") {
			var m struct {
				Changelog string `json:"changelog"`
			}
			_ = json.Unmarshal(c.Meta, &m)
			link = m.Changelog
		}
	}
	if link == "" {
		fail(w, http.StatusBadRequest, "not_supported")
		return
	}
	text := ""
	if api := githubReleasesAPI(link); api != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		text, err = githubReleaseNotes(ctx, api)
		if err != nil {
			text = "" // the link still works; the modal shows it
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"text": text, "url": link})
}

var githubReleaseRe = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/releases(?:/tag/([^/?#]+))?/?$`)

// githubReleasesAPI maps a GitHub releases page (or one release) to its API URL.
func githubReleasesAPI(link string) string {
	m := githubReleaseRe.FindStringSubmatch(link)
	if m == nil {
		return ""
	}
	base := "https://api.github.com/repos/" + m[1] + "/" + m[2] + "/releases"
	if m[3] != "" {
		return base + "/tags/" + m[3]
	}
	return base + "?per_page=3"
}

// githubReleaseNotes formats one release or a list of releases as Markdown.
func githubReleaseNotes(ctx context.Context, api string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, api, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("github: HTTP %d", resp.StatusCode)
	}
	type release struct {
		Name string `json:"name"`
		Tag  string `json:"tag_name"`
		Body string `json:"body"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	var list []release
	if json.Unmarshal(raw, &list) != nil {
		var one release
		if err := json.Unmarshal(raw, &one); err != nil {
			return "", err
		}
		list = []release{one}
	}
	parts := []string{}
	for _, rel := range list {
		title := rel.Name
		if title == "" {
			title = rel.Tag
		}
		parts = append(parts, "## "+title+"\n\n"+strings.TrimSpace(rel.Body))
	}
	text := strings.Join(parts, "\n\n")
	if len(text) > 20000 {
		text = text[:20000] + "\n…"
	}
	return text, nil
}

// componentChoices returns the versions a component can be switched to (rollback or
// another tag). Pick one by updating "<component>@<choice>".
func (s *Server) componentChoices(w http.ResponseWriter, r *http.Request) {
	s.callComponent(w, r, "choose", "choices")
}
