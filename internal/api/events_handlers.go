package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/KrX3D/Homewarden/internal/auth"
	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/store"
)

// eventRecheck is how often an open stream checks that its login is still valid.
var eventRecheck = 25 * time.Second

// streamEvents is the live event stream of the web interface. It applies the same
// permission and device group rules as the pages the events belong to.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	p := PrincipalFrom(r)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	// Tells nginx not to buffer the stream.
	w.Header().Set("X-Accel-Buffering", "no")
	ch := s.dev.Events.Subscribe()
	defer s.dev.Events.Unsubscribe(ch)
	fmt.Fprint(w, "retry: 3000\n\n")
	flusher.Flush()
	keep := time.NewTicker(eventRecheck)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keep.C:
			// A stream lives for days: notice a sign-out, a disabled account or a new role.
			var err error
			if p, _, err = s.principal(r); err != nil {
				return
			}
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case ev := <-ch:
			data, _ := json.Marshal(ev.Data)
			if !s.maySeeEvent(r, p, ev, data) {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
			flusher.Flush()
		}
	}
}

// maySeeEvent decides whether an event goes to a principal. Types without a rule only
// reach admins, so a new event cannot leak by being forgotten here.
func (s *Server) maySeeEvent(r *http.Request, p Principal, ev events.Event, data []byte) bool {
	if p.Can(auth.PermAll) {
		return true
	}
	var d struct {
		ID       int64  `json:"id"`
		DeviceID *int64 `json:"deviceId"`
	}
	area, _, _ := strings.Cut(ev.Type, ".")
	switch area {
	case "device":
		_ = json.Unmarshal(data, &d)
		return p.Can(auth.PermDevicesView) && s.seesEventDevice(r, p, d.ID, ev.Type == "device.changed")
	case "monitor":
		_ = json.Unmarshal(data, &d)
		return p.Can(auth.PermDevicesView) && (d.DeviceID == nil || s.seesEventDevice(r, p, *d.DeviceID, false))
	case "job":
		_ = json.Unmarshal(data, &d)
		if !p.Can(auth.PermJobsView) {
			return false
		}
		// Like the job list: jobs without a device are hidden from limited roles.
		if d.DeviceID == nil {
			return len(p.Role.Groups) == 0
		}
		return s.seesEventDevice(r, p, *d.DeviceID, false)
	case "discovery":
		return p.Can(auth.PermDevicesManage)
	case "integrations":
		return p.Can(auth.PermDevicesView)
	case "selfbackup":
		return p.Can(auth.PermBackupsManage)
	}
	return false
}

// seesEventDevice is SeesDevice by id. gone also lets a deleted device through: that
// event only carries the id and tells open lists to reload.
func (s *Server) seesEventDevice(r *http.Request, p Principal, id int64, gone bool) bool {
	if len(p.Role.Groups) == 0 {
		return true
	}
	d, err := s.Store.Device(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		return gone
	}
	return err == nil && p.SeesDevice(d)
}
