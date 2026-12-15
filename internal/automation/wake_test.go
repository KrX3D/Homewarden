package automation

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/KrX3D/Homewarden/internal/events"
	"github.com/KrX3D/Homewarden/internal/store"
)

// Planned wake: the magic packet goes out at the scheduled minute, and a device still
// offline grace minutes later raises device.wakeMissed.
func TestPlannedWake(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d, err := st.CreateDevice(ctx, store.Device{Name: "ds418j", Kind: "synology", Host: "192.168.90.40", MAC: "00:11:32:aa:bb:cc", Status: store.StatusActive,
		Config: json.RawMessage(`{"wake":{"schedule":"55 11 * * *","send":true,"graceMinutes":20}}`)})
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetDeviceState(ctx, d.ID, store.StateOffline, time.Now().Unix())
	broker := events.New()
	ch := broker.Subscribe()
	var sent []string
	a := &Service{St: st, Events: broker, SendWake: func(_ context.Context, mac string, targets []string) error {
		sent = append(sent, mac)
		return nil
	}}
	day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.Local)
	a.tick(ctx, day.Add(11*time.Hour+54*time.Minute))
	a.tick(ctx, day.Add(11*time.Hour+55*time.Minute))
	if len(sent) != 1 {
		t.Fatalf("packets: %v", sent)
	}
	a.tick(ctx, day.Add(12*time.Hour+15*time.Minute))
	select {
	case ev := <-ch:
		if ev.Type != "device.wakeMissed" {
			t.Fatalf("event %s", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("no wakeMissed event")
	}
	// Online by then: no event.
	_ = st.SetDeviceState(ctx, d.ID, store.StateReady, time.Now().Unix())
	a.tick(ctx, day.Add(24*time.Hour+12*time.Hour+15*time.Minute))
	select {
	case ev := <-ch:
		t.Fatalf("unexpected %s", ev.Type)
	case <-time.After(100 * time.Millisecond):
	}
}
