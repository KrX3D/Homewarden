package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/KrX3D/Homewarden/internal/auth"
	"github.com/KrX3D/Homewarden/internal/conn"
	"github.com/KrX3D/Homewarden/internal/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
)

// Checks that go beyond a route's permission: who may decide where a stored secret is
// sent, which roles somebody may hand out, and which rows a device group hides.

// ---- credentials

// denyCredential answers 403 unless the principal may decide where secrets go. Call it
// only when a request would send a credential somewhere it is not already used.
func denyCredential(w http.ResponseWriter, r *http.Request) bool {
	if PrincipalFrom(r).Can(auth.PermCredentialsManage) {
		return false
	}
	fail(w, http.StatusForbidden, "credential_permission")
	return true
}

// denyDeviceSecrets answers 403 when saving next in place of old would send a stored
// secret to another place and the principal lacks credentials.manage. Integration-wide
// credentials count too: switching a device to an integration makes it use them.
func (s *Server) denyDeviceSecrets(w http.ResponseWriter, r *http.Request, old, next store.Device) bool {
	ctx := r.Context()
	return s.secretsMove(s.Store.WithDefaults(ctx, old), s.Store.WithDefaults(ctx, next)) && denyCredential(w, r)
}

// secretsMove reports whether next uses a credential that old did not use the same way:
// another credential, or another place it is sent to. Both have their defaults merged.
func (s *Server) secretsMove(old, next store.Device) bool {
	oc, nc := conn.FromDevice(old), conn.FromDevice(next)
	viaSSH := nc.CredentialID != 0 && nc.Method != "agent"
	defs, inSettings := s.secretSettings(next)
	if !viaSSH && !inSettings {
		return false
	}
	if old.Host != next.Host || old.Kind != next.Kind {
		return true
	}
	if viaSSH && (oc.CredentialID != nc.CredentialID || oc.Port != nc.Port || oc.Method != nc.Method) {
		return true
	}
	if !inSettings {
		return false
	}
	a, b := integrations.Settings(old), integrations.Settings(next)
	for k := range b {
		if !sameSetting(a[k], b[k]) && !harmless(defs[k]) {
			return true
		}
	}
	for k := range a {
		if _, ok := b[k]; !ok && !sameSetting(a[k], nil) && !harmless(defs[k]) {
			return true
		}
	}
	return false
}

// secretSettings returns the setting definitions of a device's integration and whether
// one of its credential settings is filled. An integration that is not installed counts
// as filled when there are settings: they would come alive once it is installed.
func (s *Server) secretSettings(d store.Device) (map[string]integrations.Setting, bool) {
	defs := map[string]integrations.Setting{}
	if d.Kind == "" || d.Kind == "generic" {
		return defs, false
	}
	set := integrations.Settings(d)
	if s.sw.Registry == nil {
		return defs, len(set) > 0
	}
	in, ok := s.sw.Registry.Get(d.Kind)
	if !ok {
		return defs, len(set) > 0
	}
	filled := false
	for _, st := range in.Settings {
		defs[st.Key] = st
		if st.Type == "credential" && !sameSetting(set[st.Key], nil) {
			filled = true
		}
	}
	return defs, filled
}

// harmless reports settings that cannot change where a secret goes: switches, choices
// and numbers other than the port and the TLS options.
func harmless(st integrations.Setting) bool {
	switch st.Key {
	case "port", "https", "insecure":
		return false
	}
	return st.Type == "bool" || st.Type == "select" || st.Type == "number"
}

// sameSetting compares two setting values; nil, "" and 0 all mean "not set".
func sameSetting(a, b any) bool {
	norm := func(v any) any {
		switch x := v.(type) {
		case string:
			if x == "" {
				return nil
			}
		case float64:
			if x == 0 {
				return nil
			}
		}
		return v
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// credentialIs reports whether a credential exists and has the type.
func (s *Server) credentialIs(r *http.Request, id int64, typ string) bool {
	c, err := s.Store.Credential(r.Context(), id)
	return err == nil && c.Type == typ
}

// defaultsDevice wraps integration defaults as a device, to compare them like one.
func defaultsDevice(kind string, d store.IntegrationDefaults) store.Device {
	b, _ := json.Marshal(map[string]any{"settings": d.Settings, "connection": d.Connection})
	return store.Device{Kind: kind, Config: b}
}

// ---- roles

// canGrant reports whether the principal has everything a role gives, so handing the
// role out (or controlling an account that has it) gains nothing.
func (p Principal) canGrant(role store.Role) bool {
	if p.Can(auth.PermAll) {
		return true
	}
	for _, perm := range role.Permissions {
		if !p.Can(perm) {
			return false
		}
	}
	if len(p.Role.Groups) == 0 {
		return true
	}
	for _, g := range role.Groups {
		if !slices.ContainsFunc(p.Role.Groups, func(own string) bool { return strings.EqualFold(own, g) }) {
			return false
		}
	}
	return len(role.Groups) > 0 // no groups = all devices
}

// denyRole answers 403 when the role gives more than the principal has.
func denyRole(w http.ResponseWriter, r *http.Request, role store.Role) bool {
	if PrincipalFrom(r).canGrant(role) {
		return false
	}
	fail(w, http.StatusForbidden, "role_too_high")
	return true
}

// loadManagedUser loads the user of the path and checks that the principal may manage
// it: taking over an account with more rights would be the same as granting them.
func (s *Server) loadManagedUser(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	id, err := PathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return store.User{}, false
	}
	u, err := s.Store.User(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusNotFound, "not_found")
		return u, false
	}
	if err != nil {
		internal(w, err)
		return u, false
	}
	role, err := s.Store.Role(r.Context(), u.RoleID)
	if err != nil {
		internal(w, fmt.Errorf("role of user %d: %w", u.ID, err))
		return u, false
	}
	return u, !denyRole(w, r, role)
}

// ---- device groups

// seesDeviceID reports whether the principal may see the device behind a row. Rows
// without a device (nil) belong to nobody's group and are visible to all.
func (s *Server) seesDeviceID(r *http.Request, id *int64) bool {
	if id == nil {
		return true
	}
	d, err := s.Store.Device(r.Context(), *id)
	return err == nil && PrincipalFrom(r).SeesDevice(d)
}

// loadMonitor loads the monitor of the path, 404 when its device is hidden.
func (s *Server) loadMonitor(w http.ResponseWriter, r *http.Request) (store.Monitor, bool) {
	id, err := PathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return store.Monitor{}, false
	}
	m, err := s.Store.Monitor(r.Context(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internal(w, err)
		return m, false
	}
	if err != nil || !s.seesDeviceID(r, m.DeviceID) {
		fail(w, http.StatusNotFound, "not_found")
		return m, false
	}
	return m, true
}

// visibleMonitors lists the monitors whose device the principal may see.
func (s *Server) visibleMonitors(r *http.Request) ([]store.Monitor, error) {
	mons, err := s.Store.Monitors(r.Context())
	if err != nil {
		return nil, err
	}
	if ids := s.visibleDeviceIDs(r); ids != nil {
		mons = slices.DeleteFunc(mons, func(m store.Monitor) bool { return m.DeviceID != nil && !ids[*m.DeviceID] })
	}
	return mons, nil
}

// loadBackup loads the backup of the path, 404 when its device is hidden.
func (s *Server) loadBackup(w http.ResponseWriter, r *http.Request) (store.Backup, bool) {
	id, err := PathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return store.Backup{}, false
	}
	b, err := s.Store.Backup(r.Context(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internal(w, err)
		return b, false
	}
	if err != nil || !s.seesDeviceID(r, &b.DeviceID) {
		fail(w, http.StatusNotFound, "not_found")
		return b, false
	}
	return b, true
}
