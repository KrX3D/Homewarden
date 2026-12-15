package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/KrX3D/Homewarden/internal/discovery"
	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
)

// Software wires integrations into jobs: scans, updates and discovery of child
// devices (e.g. containers on a Docker host).
type Software struct {
	St     *store.Store
	Reg    *integrations.Registry
	Host   *integrations.Host
	Runner *Runner
	Events *events.Broker
}

// Register adds the scan and update job types.
func (s *Software) Register() {
	s.Runner.Handle("scan", s.scan)
	s.Runner.Handle("update", s.update)
}

// detectResult is what an integration's detect() returns.
type detectResult struct {
	Facts      json.RawMessage `json:"facts"`
	Components []struct {
		ID              string          `json:"id"`
		Name            string          `json:"name"`
		Group           string          `json:"group"`
		Installed       string          `json:"installed"`
		Available       string          `json:"available"`
		UpdateAvailable *bool           `json:"updateAvailable"`
		Security        bool            `json:"security"`
		Updatable       *bool           `json:"updatable"`
		Meta            json.RawMessage `json:"meta"`
	} `json:"components"`
}

// discovered is one child device returned by discover().
type discovered struct {
	ExternalID string                `json:"externalId"`
	Name       string                `json:"name"`
	MAC        string                `json:"mac"`
	Host       string                `json:"host"`
	Kind       string                `json:"kind"`
	State      string                `json:"state"` // running | stopped
	Group      string                `json:"group"`
	Presence   *store.PresenceConfig `json:"presence"`
	// Network is how the parent sees this device on the network (UniFi: switch port,
	// access point, signal). Stored for the matching device, shown in its Network card.
	Network json.RawMessage `json:"network,omitempty"`
	// EnrichOnly entries never create devices; they only add Network (and MAC/name)
	// to devices Homewarden already has.
	EnrichOnly bool `json:"enrichOnly,omitempty"`
}

func (s *Software) integration(d store.Device) (*integrations.Integration, error) {
	in, ok := s.Reg.Get(d.Kind)
	if !ok {
		return nil, fmt.Errorf("no installed integration %q for this device", d.Kind)
	}
	return in, nil
}

// ScanParams are the parameters of a scan job.
type ScanParams struct {
	// ThenUpdate starts an update after a successful scan: "security" or "all".
	ThenUpdate string `json:"thenUpdate,omitempty"`
	// Fresh asks detect() to skip caches (a user started the scan and waits for it).
	Fresh bool `json:"fresh,omitempty"`
}

// EnqueueScan queues a scan unless one is already queued or running for the device.
func (s *Software) EnqueueScan(ctx context.Context, d store.Device, by string) (store.Job, error) {
	return s.EnqueueScanThen(ctx, d, by, "")
}

// EnqueueScanThen queues a scan that is followed by an update of the given scope.
func (s *Software) EnqueueScanThen(ctx context.Context, d store.Device, by, thenUpdate string) (store.Job, error) {
	return s.enqueueScan(ctx, d, by, ScanParams{ThenUpdate: thenUpdate})
}

// EnqueueFreshScan queues a scan a user started: detect() gets {fresh: true} and may
// skip caches (e.g. OctoPrint asks GitHub again instead of using its cached check).
func (s *Software) EnqueueFreshScan(ctx context.Context, d store.Device, by string) (store.Job, error) {
	return s.enqueueScan(ctx, d, by, ScanParams{Fresh: true})
}

func (s *Software) enqueueScan(ctx context.Context, d store.Device, by string, p ScanParams) (store.Job, error) {
	thenUpdate := p.ThenUpdate
	if last, err := s.St.LastJob(ctx, d.ID, "scan"); err == nil && (last.Status == store.JobQueued || last.Status == store.JobRunning) && thenUpdate == "" {
		return last, nil
	}
	id := d.ID
	b, _ := json.Marshal(p)
	return s.Runner.Enqueue(ctx, store.Job{Type: "scan", DeviceID: &id, DeviceName: d.Name, Title: "Scan " + d.Name, CreatedBy: by, Params: b})
}

// EnqueueUpdate queues an update of the given component ids.
func (s *Software) EnqueueUpdate(ctx context.Context, d store.Device, by string, ids []string, force bool) (store.Job, error) {
	b, _ := json.Marshal(UpdateParams{Components: ids, Force: force})
	title := "Update " + d.Name
	if len(ids) == 1 && ids[0] == "*" {
		title += ": everything"
	} else {
		title += fmt.Sprintf(": %d components", len(ids))
	}
	id := d.ID
	return s.Runner.Enqueue(ctx, store.Job{Type: "update", DeviceID: &id, DeviceName: d.Name, Title: title, Params: b, CreatedBy: by})
}

// policyUpdate starts the update a policy or a "scan then update" asked for.
func (s *Software) policyUpdate(ctx context.Context, run *Run, d store.Device, scope string) {
	comps, err := s.St.Components(ctx, d.ID)
	if err != nil {
		return
	}
	ids, skipped := PolicySelect(comps, scope, DevicePolicy(d), time.Now())
	for _, why := range skipped {
		run.Log("Update policy: %s", why)
	}
	if len(ids) == 0 {
		run.Log("Update policy (%s): nothing to update.", scope)
		return
	}
	if j, err := s.EnqueueUpdate(ctx, d, "policy", ids, false); err == nil {
		run.Log("Update policy (%s): started job %d.", scope, j.ID)
	}
}

// PolicySelect picks the components an automatic update installs and explains
// every update it holds back (ignored/snoozed, too new, major jump). Scope "all"
// becomes "*" only when nothing was held back.
func PolicySelect(comps []store.Component, scope string, p Policy, at time.Time) ([]string, []string) {
	ids, skipped := []string{}, []string{}
	for _, c := range comps {
		// "os" rows summarise everything (selecting one upgrades all packages), so a
		// security-only run must pick the individual packages instead.
		if !c.UpdateAvailable || !c.Updatable || c.Group == "action" || c.Group == "os" {
			continue
		}
		if scope == "security" && !c.Security {
			continue
		}
		label := c.Name + " " + c.Available
		if c.Held() {
			skipped = append(skipped, label+": on hold")
			continue
		}
		if p.MinAgeDays > 0 {
			since := releasedAt(c)
			if age := at.Sub(time.Unix(since, 0)); since > 0 && age < time.Duration(p.MinAgeDays)*24*time.Hour {
				skipped = append(skipped, fmt.Sprintf("%s: available for %d of %d days", label, int(age.Hours()/24), p.MinAgeDays))
				continue
			}
		}
		if p.SkipMajor && MajorJump(c.Installed, c.Available) {
			skipped = append(skipped, label+": major version jump, update it by hand")
			continue
		}
		ids = append(ids, c.ID)
	}
	if scope == "all" && len(ids) > 0 && len(skipped) == 0 {
		ids = []string{"*"}
	}
	return ids, skipped
}

// releasedAt is the release time an integration reported (meta.releasedAt, unix
// seconds), else when Homewarden first saw the version.
func releasedAt(c store.Component) int64 {
	var m struct {
		ReleasedAt int64 `json:"releasedAt"`
	}
	_ = json.Unmarshal(c.Meta, &m)
	if m.ReleasedAt > 0 {
		return m.ReleasedAt
	}
	return c.AvailableSince
}

var majorRe = regexp.MustCompile(`\d+`)

// MajorJump reports whether the first number of the version grows (1.9 -> 2.0,
// v3.4.7 -> v4.0.0). Date-like majors (2026.11 -> 2026.12, 20251204) never count.
func MajorJump(installed, available string) bool {
	a, b := majorRe.FindString(installed), majorRe.FindString(available)
	if a == "" || b == "" || len(a) >= 4 || len(b) >= 4 {
		return false
	}
	x, _ := strconv.Atoi(a)
	y, _ := strconv.Atoi(b)
	return y > x
}

func (s *Software) scan(ctx context.Context, run *Run) (string, any, error) {
	d, err := s.St.Device(ctx, *run.Job.DeviceID)
	if err != nil {
		return store.JobFailed, nil, err
	}
	in, err := s.integration(d)
	if err != nil {
		return store.JobFailed, nil, err
	}
	run.Log("Scanning %s with %s %s", d.Name, in.ID, in.Version)
	var sp ScanParams
	_ = run.Params(&sp)
	res, err := s.detect(ctx, run, in, d, sp.Fresh)
	s.stateFromScan(ctx, d, err == nil)
	if err != nil {
		_ = s.St.SetFacts(ctx, d.ID, nil, err.Error())
		s.Events.Publish("device.software", map[string]int64{"id": d.ID})
		return store.JobFailed, nil, err
	}
	scope := sp.ThenUpdate
	if scope == "" && run.Job.CreatedBy != "policy" {
		if p := DevicePolicy(d); p.Mode == "auto" {
			scope = p.Scope
		}
	}
	if scope != "" {
		s.policyUpdate(ctx, run, d, scope)
	}
	if in.Has("discover") {
		if n, err := s.discover(ctx, run, in, d); err != nil {
			run.Log("Discovery failed: %v", err)
		} else if n > 0 {
			run.Log("%d new devices are waiting in the inbox.", n)
		}
	}
	return store.JobSuccess, res, nil
}

// detect runs detect() and stores components and facts. Returns a summary.
// fresh is passed to detect() as {fresh}: skip caches because someone waits for it.
func (s *Software) detect(ctx context.Context, run *Run, in *integrations.Integration, d store.Device, fresh bool) (map[string]int, error) {
	raw, err := s.Host.Call(ctx, in, d, "detect", map[string]any{"fresh": fresh}, func(l string) { run.Log("%s", l) })
	if err != nil {
		return nil, err
	}
	var res detectResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("detect() returned an unexpected shape: %w", err)
	}
	comps := make([]store.Component, 0, len(res.Components))
	seen := map[string]bool{}
	updates, security := 0, 0
	for _, c := range res.Components {
		if c.ID == "" || seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		upd := c.Available != "" && c.Available != c.Installed
		if c.UpdateAvailable != nil {
			upd = *c.UpdateAvailable
		}
		updatable := true
		if c.Updatable != nil {
			updatable = *c.Updatable
		}
		if upd {
			updates++
			if c.Security {
				security++
			}
		}
		name := c.Name
		if name == "" {
			name = c.ID
		}
		comps = append(comps, store.Component{ID: c.ID, Name: name, Group: c.Group, Installed: c.Installed, Available: c.Available,
			UpdateAvailable: upd, Security: c.Security, Updatable: updatable, Meta: c.Meta})
	}
	changed, err := s.St.ReplaceComponents(ctx, d.ID, comps)
	if err != nil {
		return nil, err
	}
	if err := s.St.SetFacts(ctx, d.ID, res.Facts, ""); err != nil {
		return nil, err
	}
	run.Log("Found %d components, %d with updates (%d security).", len(comps), updates, security)
	if changed > 0 {
		run.Log("%d components changed version since the last scan.", changed)
	}
	s.Events.Publish("device.software", map[string]int64{"id": d.ID})
	return map[string]int{"components": len(comps), "updates": updates, "security": security, "changed": changed}, nil
}

func (s *Software) discover(ctx context.Context, run *Run, in *integrations.Integration, parent store.Device) (int, error) {
	raw, err := s.Host.Call(ctx, in, parent, "discover", nil, func(l string) { run.Log("%s", l) })
	if err != nil {
		return 0, err
	}
	var found []discovered
	if err := json.Unmarshal(raw, &found); err != nil {
		return 0, err
	}
	source := fmt.Sprintf("%s:%d", in.ID, parent.ID)
	created := 0
	network := func(id int64, f discovered) {
		if len(f.Network) > 0 && string(f.Network) != "null" && id != parent.ID {
			_ = s.St.SetNetworkInfo(ctx, id, parent.ID, f.Network)
		}
	}
	for _, f := range found {
		if f.ExternalID == "" {
			continue
		}
		state := store.StateOffline
		if f.State == "running" {
			state = store.StateReady
		}
		existing, err := s.St.DeviceByExternal(ctx, source, f.ExternalID)
		if errors.Is(err, store.ErrNotFound) {
			// Already known from another source (network scan, another integration)?
			// Then enrich that device instead of creating a second one.
			if same, err := s.St.DeviceByMACOrHost(ctx, f.MAC, f.Host); err == nil {
				if same.ID != parent.ID { // the parent itself (the UDM in its own list) is no new device
					s.mergeDiscovered(ctx, same, f)
					network(same.ID, f)
					// A network-scan entry is the same machine seen from outside: let this
					// integration own it, so it gets the parent link and is found by id next time.
					if same.Source == "scan" && !f.EnrichOnly {
						s.adopt(ctx, same, parent, source, f)
					}
				}
				continue
			}
			if f.EnrichOnly {
				continue
			}
			pid := parent.ID
			pres := store.PresenceConfig{Reach: store.ProbeConfig{Method: "none"}, Ready: store.ProbeConfig{Method: "none"}, IntervalSeconds: 60}
			if f.Presence != nil {
				pres = *f.Presence
			}
			kind := f.Kind
			if kind == "" {
				kind = "generic"
			}
			nd, err := s.St.CreateDevice(ctx, store.Device{Name: f.Name, Kind: kind, Host: f.Host, MAC: f.MAC, ParentID: &pid, GroupName: firstNonEmpty(f.Group, parent.GroupName),
				Status: store.StatusDiscovered, Source: source, ExternalID: f.ExternalID, Presence: pres})
			if err != nil {
				return created, err
			}
			_ = s.St.SetDeviceState(ctx, nd.ID, state, time.Now().Unix())
			created++
			continue
		}
		if err != nil {
			return created, err
		}
		network(existing.ID, f)
		existing = s.combine(ctx, existing, parent, source, f)
		// Keep name and state of known children current; their presence comes from here.
		if existing.Presence.Reach.Method == "none" && existing.State != state {
			_ = s.St.SetDeviceState(ctx, existing.ID, state, time.Now().Unix())
			s.Events.Publish("device.state", map[string]any{"id": existing.ID, "state": state, "since": time.Now().Unix(), "previous": existing.State})
		}
		if state == store.StateReady {
			_ = s.St.RecordSeen(ctx, existing.ID, time.Now().Unix(), nil)
		}
	}
	if created > 0 {
		s.Events.Publish("device.changed", map[string]int64{"id": parent.ID})
	}
	return created, nil
}

// adopt makes d a child of parent owned by this discovery source.
func (s *Software) adopt(ctx context.Context, d, parent store.Device, source string, f discovered) {
	if err := s.St.SetDeviceSource(ctx, d.ID, source, f.ExternalID); err != nil {
		return
	}
	if fresh, err := s.St.Device(ctx, d.ID); err == nil {
		d = fresh // mergeDiscovered may just have renamed it
	}
	if d.ParentID == nil {
		pid := parent.ID
		d.ParentID = &pid
		if d.GroupName == "" {
			d.GroupName = firstNonEmpty(f.Group, parent.GroupName)
		}
		_ = s.St.UpdateDevice(ctx, d)
	}
	s.Events.Publish("device.changed", map[string]int64{"id": d.ID})
}

// combine handles a known child that turns out to be a machine Homewarden already has
// under another entry (same MAC or address, e.g. from a network scan before the
// integration reported the MAC). The entry the user has not worked with yet goes:
// an untouched scan result is removed; a child still in the inbox gives way to the
// added device, which takes over its identity. Two added devices are left alone.
// Returns the device that represents the child now.
func (s *Software) combine(ctx context.Context, child, parent store.Device, source string, f discovered) store.Device {
	if f.MAC != "" && child.MAC == "" || f.Host != "" && child.Host == "" {
		s.mergeDiscovered(ctx, child, f)
		if d, err := s.St.Device(ctx, child.ID); err == nil {
			child = d
		}
	}
	if f.MAC == "" && f.Host == "" {
		return child
	}
	other, err := s.St.DeviceByMACOrHostExcept(ctx, f.MAC, f.Host, child.ID, parent.ID)
	if err != nil {
		return child
	}
	switch {
	case child.Status == store.StatusDiscovered && other.Status == store.StatusDiscovered && other.Source != source &&
		other.Source != "scan" && other.Source != "manual" && other.ParentID != nil && *other.ParentID != parent.ID:
		// Both in the inbox, found by two integrations: a guest list (Proxmox, Docker)
		// and a client list (UniFi). The guest entry stays, it knows the real host; the
		// client list only observes (it reports network details). A name someone chose
		// in the client list (a UniFi alias) is kept.
		keep, drop := other, child
		if len(f.Network) == 0 {
			keep, drop = child, other
		}
		if !discovery.LooksGenerated(drop.Name) && drop.Name != drop.Host && drop.Name != keep.Name {
			keep.Name = drop.Name
			_ = s.St.UpdateDevice(ctx, keep)
		}
		_ = s.St.DeleteDevice(ctx, drop.ID)
		s.Events.Publish("device.changed", map[string]int64{"id": drop.ID})
		if keep.ID != child.ID && len(f.Network) > 0 {
			_ = s.St.SetNetworkInfo(ctx, keep.ID, parent.ID, f.Network)
		}
		return keep
	case other.Status == store.StatusDiscovered && other.Source == "scan":
		_ = s.St.DeleteDevice(ctx, other.ID)
		s.Events.Publish("device.changed", map[string]int64{"id": other.ID})
		return child
	case child.Status == store.StatusDiscovered && len(f.Network) > 0 && other.Status == store.StatusActive && other.Source != source &&
		other.ParentID != nil && *other.ParentID != parent.ID && sameMachine(f.MAC, other):
		// A client-list entry (UniFi) for a guest the user already added from its host
		// (Docker, Proxmox): the guest stays as it is and gets the network details.
		_ = s.St.DeleteDevice(ctx, child.ID)
		s.Events.Publish("device.changed", map[string]int64{"id": child.ID})
		_ = s.St.SetNetworkInfo(ctx, other.ID, parent.ID, f.Network)
		return other
	case child.Status == store.StatusDiscovered && other.Status == store.StatusActive && (other.Source == "scan" || other.Source == "manual"):
		_ = s.St.DeleteDevice(ctx, child.ID)
		s.mergeDiscovered(ctx, other, f)
		if d, err := s.St.Device(ctx, other.ID); err == nil {
			other = d
		}
		s.adopt(ctx, other, parent, source, f)
		return other
	}
	return child
}

// sameMachine reports whether a client seen with mac is the device d found by address:
// no MAC to compare, the same MAC, or the MAC Docker derives from d's address
// (02:42 + the four IPv4 bytes) that a container had before it was recreated.
func sameMachine(mac string, d store.Device) bool {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" || d.MAC == "" || mac == strings.ToLower(d.MAC) {
		return true
	}
	ip := net.ParseIP(d.Host).To4()
	return ip != nil && mac == fmt.Sprintf("02:42:%02x:%02x:%02x:%02x", ip[0], ip[1], ip[2], ip[3])
}

// mergeDiscovered adds what a discovery knows to an existing device: the MAC when it
// had none, and the name when the current one was never chosen by anyone (an IP, a
// container id, or a device still untouched in the inbox from a network scan).
func (s *Software) mergeDiscovered(ctx context.Context, d store.Device, f discovered) {
	changed := false
	if d.MAC == "" && f.MAC != "" {
		d.MAC, changed = f.MAC, true
	}
	untouched := d.Status == store.StatusDiscovered && d.Source == "scan"
	if f.Name != "" && !discovery.LooksGenerated(f.Name) && f.Name != d.Name && (discovery.LooksGenerated(d.Name) || d.Name == d.Host || untouched) {
		d.Name, changed = f.Name, true
	}
	if d.Host == "" && f.Host != "" {
		d.Host, changed = f.Host, true
	}
	if changed {
		if err := s.St.UpdateDevice(ctx, d); err == nil {
			s.Events.Publish("device.changed", map[string]int64{"id": d.ID})
		}
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// stateFromScan gives devices without their own network check (e.g. a Docker host
// reached through its API) a state: reachable by the integration = online.
func (s *Software) stateFromScan(ctx context.Context, d store.Device, ok bool) {
	if d.Presence.Reach.Method != "none" || d.ParentID != nil {
		return
	}
	state := store.StateOffline
	at := time.Now().Unix()
	if ok {
		state = store.StateReady
		_ = s.St.RecordSeen(ctx, d.ID, at, nil)
	}
	if state != d.State {
		_ = s.St.SetDeviceState(ctx, d.ID, state, at)
		s.Events.Publish("device.state", map[string]any{"id": d.ID, "state": state, "since": at, "previous": d.State})
	}
}

// UpdateList names the components an update works on, one per line with versions
// ("- Name: 1.0 -> 1.1"), instead of ids like wu:<guid>.
func UpdateList(comps []store.Component, ids []string) string {
	byID := map[string]store.Component{}
	for _, c := range comps {
		byID[c.ID] = c
	}
	lines := []string{}
	for _, id := range ids {
		if id == "*" {
			lines = append(lines, "- everything that has an update")
			continue
		}
		base, pick, _ := strings.Cut(id, "@")
		c, ok := byID[base]
		if !ok {
			lines = append(lines, "- "+id)
			continue
		}
		to := c.Available
		if pick != "" {
			to = pick
		}
		line := "- " + c.Name
		switch {
		case c.Installed != "" && to != "":
			line += ": " + c.Installed + " -> " + to
		case to != "" && !strings.Contains(c.Name, to):
			line += " (" + to + ")"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// UpdateParams are the parameters of an update job.
type UpdateParams struct {
	Components []string `json:"components"` // ids, or ["*"] for everything
	Force      bool     `json:"force"`      // run even when a busy guard says no
}

func (s *Software) update(ctx context.Context, run *Run) (string, any, error) {
	d, err := s.St.Device(ctx, *run.Job.DeviceID)
	if err != nil {
		return store.JobFailed, nil, err
	}
	in, err := s.integration(d)
	if err != nil {
		return store.JobFailed, nil, err
	}
	var p UpdateParams
	if err := run.Params(&p); err != nil || len(p.Components) == 0 {
		return store.JobFailed, nil, errors.New("no components selected")
	}
	if !in.Has("update") {
		return store.JobFailed, nil, errors.New("this integration cannot run updates")
	}
	if reason := s.checkGuards(ctx, run, d); reason != "" {
		if !p.Force {
			run.Log("Not updating: %s", reason)
			return store.JobBlocked, map[string]string{"reason": reason}, nil
		}
		run.Log("%s, updating anyway because it was forced.", reason)
	}
	if in.Has("busy") {
		raw, err := s.Host.Call(ctx, in, d, "busy", nil, func(l string) { run.Log("%s", l) })
		if err != nil {
			run.Log("Could not check whether the device is busy: %v", err)
			if !p.Force {
				return store.JobBlocked, map[string]string{"reason": "busy check failed: " + err.Error()}, nil
			}
		} else {
			var b struct {
				Busy   bool   `json:"busy"`
				Reason string `json:"reason"`
			}
			_ = json.Unmarshal(raw, &b)
			if b.Busy && !p.Force {
				run.Log("Not updating: %s", b.Reason)
				return store.JobBlocked, map[string]string{"reason": b.Reason}, nil
			}
			if b.Busy {
				run.Log("Device is busy (%s), updating anyway because it was forced.", b.Reason)
			}
		}
	}
	if ex := extras(d); ex.Backup.BeforeUpdate && ex.Backup.TargetID != 0 && in.Has("backup") {
		run.Log("Backing up before the update.")
		if _, err := s.runBackup(ctx, run, d); err != nil {
			if !p.Force {
				return store.JobFailed, nil, fmt.Errorf("backup before update failed, update not started: %w", err)
			}
			run.Log("Backup failed (%v), updating anyway because it was forced.", err)
		}
	}
	before, _ := s.St.Components(ctx, d.ID)
	run.Log("Updating on %s:\n%s", d.Name, UpdateList(before, p.Components))
	raw, err := s.Host.Call(ctx, in, d, "update", p.Components, func(l string) { run.Log("%s", l) })
	if err != nil {
		run.Log("Update failed. Scanning again to show the current state.")
		_, _ = s.detect(ctx, run, in, d, true)
		return store.JobFailed, nil, err
	}
	run.Log("Update finished. Scanning again.")
	summary, err := s.detect(ctx, run, in, d, true)
	if err != nil {
		run.Log("Rescan failed: %v", err)
	} else {
		s.recordUpdated(ctx, run, d.ID, before, p.Components)
	}
	var result any
	_ = json.Unmarshal(raw, &result)
	return store.JobSuccess, map[string]any{"update": result, "scan": summary}, nil
}

// recordUpdated writes version history for components that had an update before and
// no longer do. Scans often stop listing a component once it is current (apt only
// lists upgradable packages), so the scan itself cannot see these changes.
func (s *Software) recordUpdated(ctx context.Context, run *Run, deviceID int64, before []store.Component, selected []string) {
	all := len(selected) == 1 && selected[0] == "*"
	sel := map[string]bool{}
	for _, id := range selected {
		sel[id] = true
	}
	after, err := s.St.Components(ctx, deviceID)
	if err != nil {
		return
	}
	now := map[string]store.Component{}
	for _, c := range after {
		now[c.ID] = c
	}
	n := 0
	for _, b := range before {
		if !b.UpdateAvailable || b.Available == "" || (!all && !sel[b.ID]) || b.Group == "os" || b.Group == "action" {
			continue
		}
		a, still := now[b.ID]
		if still && a.UpdateAvailable && a.Installed == b.Installed {
			continue // not updated
		}
		newV := b.Available
		if still && a.Installed != "" {
			newV = a.Installed
		}
		if still && a.Installed != b.Installed {
			continue // the scan already recorded this change
		}
		if s.St.AddVersionChange(ctx, deviceID, store.VersionChange{ComponentID: b.ID, Name: b.Name, OldVersion: b.Installed, NewVersion: newV}) == nil {
			n++
		}
	}
	if n > 0 {
		run.Log("%d components updated.", n)
	}
}

// AutoScan queues scans for devices that became ready, and rescans ready devices
// every few hours.
func (s *Software) AutoScan(ctx context.Context) {
	t := time.NewTicker(15 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = s.St.PruneHistory(ctx, time.Now().AddDate(-1, 0, 0).Unix())
			devs, err := s.St.Devices(ctx, store.StatusActive)
			if err != nil {
				continue
			}
			for _, d := range devs {
				if !AutoScanDue(d) {
					continue
				}
				if _, ok := s.Reg.Get(d.Kind); !ok {
					continue
				}
				if last, err := s.St.LastJob(ctx, d.ID, "scan"); err == nil && time.Since(time.Unix(last.CreatedAt, 0)) < 6*time.Hour {
					continue
				}
				if _, err := s.EnqueueScan(ctx, d, "schedule"); err != nil {
					log.Printf("autoscan %s: %v", d.Name, err)
				}
			}
		}
	}
}

// AutoScanDue reports whether the periodic rescan covers a device: ready devices,
// and devices without a presence check (reach "none") whose state nobody sets, e.g. a
// Docker host below an Unraid server. Those stay "unknown" forever and were never
// rescanned, so their update list went stale.
func AutoScanDue(d store.Device) bool {
	return d.State == store.StateReady || (d.Presence.Reach.Method == "none" && d.State == store.StateUnknown)
}

// OnReady is hooked to presence: a device that just finished booting gets scanned,
// unless it was scanned in the last 10 minutes.
func (s *Software) OnReady(ctx context.Context, d store.Device) {
	if d.Status != store.StatusActive {
		return
	}
	if _, ok := s.Reg.Get(d.Kind); !ok {
		return
	}
	if last, err := s.St.LastJob(ctx, d.ID, "scan"); err == nil && time.Since(time.Unix(last.CreatedAt, 0)) < 10*time.Minute {
		return
	}
	if _, err := s.EnqueueScan(ctx, d, "presence"); err != nil {
		log.Printf("scan on ready %s: %v", d.Name, err)
	}
}
