package jobs

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/KrX3D/Homewarden/internal/store"
)

func TestMajorJump(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"1.9.3", "2.0.0", true},
		{"v3.4.7", "v4.0.0", true},
		{"1.9.3", "1.10.0", false},
		{"2026.11.1", "2027.1.0", false}, // CalVer
		{"20251204", "20261204", false},
		{"", "2.0", false},
		{"15.3.0(bitShake)", "16.0.0", true},
	} {
		if got := MajorJump(c.a, c.b); got != c.want {
			t.Errorf("MajorJump(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestPolicySelect(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	day := int64(24 * 3600)
	comps := []store.Component{
		{ID: "a", Name: "a", Installed: "1.0", Available: "1.1", UpdateAvailable: true, Updatable: true, AvailableSince: now.Unix() - 10*day},
		{ID: "new", Name: "new", Installed: "1.0", Available: "1.1", UpdateAvailable: true, Updatable: true, AvailableSince: now.Unix() - day},
		{ID: "rel", Name: "rel", Installed: "1.0", Available: "1.1", UpdateAvailable: true, Updatable: true, AvailableSince: now.Unix(),
			Meta: json.RawMessage(`{"releasedAt": 1799000000}`)},
		{ID: "major", Name: "major", Installed: "1.0", Available: "2.0", UpdateAvailable: true, Updatable: true, AvailableSince: now.Unix() - 30*day},
		{ID: "held", Name: "held", Installed: "1.0", Available: "1.1", UpdateAvailable: true, Updatable: true, Hold: &store.Hold{}},
		{ID: "os", Name: "os", Group: "os", UpdateAvailable: true, Updatable: true},
		{ID: "ro", Name: "ro", UpdateAvailable: true},
	}
	ids, skipped := PolicySelect(comps, "all", Policy{MinAgeDays: 7, SkipMajor: true}, now)
	if !reflect.DeepEqual(ids, []string{"a", "rel"}) || len(skipped) != 3 {
		t.Fatalf("ids %v skipped %v", ids, skipped)
	}
	// Nothing held back: "all" installs everything at once.
	ids, _ = PolicySelect(comps[:1], "all", Policy{}, now)
	if !reflect.DeepEqual(ids, []string{"*"}) {
		t.Fatalf("ids %v", ids)
	}
}

func TestHoldsAndAvailableSince(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	d, _ := st.CreateDevice(ctx, store.Device{Name: "pi", Kind: "linux-apt"})
	scan := func(avail string) {
		if _, err := st.ReplaceComponents(ctx, d.ID, []store.Component{
			{ID: "pkg:x", Name: "x", Installed: "1", Available: avail, UpdateAvailable: true, Updatable: true},
			{ID: "pkg:y", Name: "y", Installed: "1", Available: "2", UpdateAvailable: true, Updatable: true},
		}); err != nil {
			t.Fatal(err)
		}
	}
	get := func() map[string]store.Component {
		cs, err := st.Components(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]store.Component{}
		for _, c := range cs {
			m[c.ID] = c
		}
		return m
	}
	scan("2")
	first := get()["pkg:x"].AvailableSince
	if first == 0 {
		t.Fatal("availableSince not set")
	}
	// Skip version 2 of x: held and not counted.
	if err := st.SetHold(ctx, d.ID, "pkg:x", store.Hold{Version: "2"}); err != nil {
		t.Fatal(err)
	}
	if !get()["pkg:x"].Held() || get()["pkg:y"].Held() {
		t.Fatal("hold not applied")
	}
	counts, _ := st.UpdateCounts(ctx)
	if counts[d.ID][0] != 1 {
		t.Fatalf("counts %v", counts)
	}
	// Same version again keeps its first-seen time; a newer version lifts the skip.
	scan("2")
	if get()["pkg:x"].AvailableSince != first {
		t.Fatal("availableSince changed for the same version")
	}
	scan("3")
	if get()["pkg:x"].Held() {
		t.Fatal("skip should not cover a newer version")
	}
	// Expired snooze does not apply.
	_ = st.SetHold(ctx, d.ID, "pkg:y", store.Hold{Until: time.Now().Add(-time.Hour).Unix()})
	if get()["pkg:y"].Held() {
		t.Fatal("expired snooze applied")
	}
	_ = st.SetHold(ctx, d.ID, "pkg:y", store.Hold{})
	pend, _ := st.PendingUpdates(ctx)
	if len(pend) != 2 || !pend[1].Held() && !pend[0].Held() {
		t.Fatalf("pending %+v", pend)
	}
	_ = st.ClearHold(ctx, d.ID, "pkg:y")
	if get()["pkg:y"].Held() {
		t.Fatal("hold not cleared")
	}
}

func TestAutoScanDue(t *testing.T) {
	none := store.PresenceConfig{Reach: store.ProbeConfig{Method: "none"}}
	ping := store.PresenceConfig{Reach: store.ProbeConfig{Method: "ping"}}
	for _, c := range []struct {
		d    store.Device
		want bool
	}{
		{store.Device{State: store.StateReady, Presence: ping}, true},
		{store.Device{State: store.StateUnknown, Presence: ping}, false},
		{store.Device{State: store.StateUnknown, Presence: none}, true},  // Docker host below Unraid
		{store.Device{State: store.StateOffline, Presence: none}, false}, // stopped container
	} {
		if got := AutoScanDue(c.d); got != c.want {
			t.Errorf("%+v: got %v", c.d, got)
		}
	}
}

func TestUpdateList(t *testing.T) {
	comps := []store.Component{
		{ID: "wu:e498", Name: "2026-12 Cumulative Update (KB5143583)", Available: "KB5143583"},
		{ID: "ctr:x", Name: "x", Installed: "1.0", Available: "1.1"},
	}
	got := UpdateList(comps, []string{"wu:e498", "ctr:x@2.0", "gone"})
	want := "- 2026-12 Cumulative Update (KB5143583)\n- x: 1.0 -> 2.0\n- gone"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
}
