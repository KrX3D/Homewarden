package notify

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/KrX3D/Homewarden/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
	"github.com/KrX3D/Homewarden/internal/vault"
)

// The ways the integration scripts report a warning code: warnings.push('x'),
// warnings = [... 'x' ...], and add('x', ...) in Unraid's driftFindings.
var (
	reWarnings = regexp.MustCompile(`\bwarnings(?:\.push\([^)]*\)|\s*=[^=;][^;]*;)`)
	reAdd      = regexp.MustCompile(`\badd\('[a-z0-9_]+'`)
	reCode     = regexp.MustCompile(`'([a-z0-9_]+)'`)
)

// Every warning code an integration reports needs a readable text in both languages.
func TestIntegrationWarningsHaveText(t *testing.T) {
	files, err := fs.Glob(integrations.FS, "*/main.js")
	if err != nil || len(files) == 0 {
		t.Fatal("no integrations found", err)
	}
	codes := map[string]string{"eol": "core", "disk_full": "core", "hot": "core", "smart_failing": "core"}
	for _, f := range files {
		b, err := fs.ReadFile(integrations.FS, f)
		if err != nil {
			t.Fatal(err)
		}
		src, found := string(b), 0
		for _, stmt := range append(reWarnings.FindAllString(src, -1), reAdd.FindAllString(src, -1)...) {
			for _, m := range reCode.FindAllStringSubmatch(stmt, -1) {
				codes[m[1]] = f
				found++
			}
		}
		if found == 0 && strings.Contains(src, "facts.warnings") {
			t.Errorf("%s reports warnings, but this test finds no codes in it: extend its patterns", f)
		}
	}
	// One per notation, so a pattern that stops matching is noticed.
	for _, c := range []string{"wan_down", "ssh_needed", "adguard_protection_off", "public_flash"} {
		if codes[c] == "" {
			t.Errorf("code %s not found in the integrations", c)
		}
	}
	for c, f := range codes {
		for _, lang := range []string{"en", "de"} {
			if warningText(lang, c) == c {
				t.Errorf("%s (%s) has no %s text in warningText", c, f, lang)
			}
		}
	}
}

// A warning is sent once while it lasts, and again when it comes back, also for codes
// this version does not know (integrations are updated on their own).
func TestWarningSentAgainAfterRecovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	v, err := vault.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	bodies := make(chan string, 20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
	}))
	defer srv.Close()
	cfg, _ := json.Marshal(Config{URL: srv.URL})
	enc, _ := v.EncryptString(string(cfg))
	if _, err := st.SaveNotifyChannel(ctx, store.NotifyChannel{Name: "hook", Type: "webhook", Config: enc, Events: []string{EvWarnings}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, name := range []string{"UDM", "Other"} {
		d, err := st.CreateDevice(ctx, store.Device{Name: name, Status: store.StatusActive})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, d.ID)
	}
	s := &Service{St: st, Vault: v}
	scan := func(id int64, codes ...string) []string {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"warnings": codes})
		if err := st.SetFacts(ctx, id, b, ""); err != nil {
			t.Fatal(err)
		}
		s.onSoftware(ctx, id)
		var got []string
		for len(bodies) > 0 {
			got = append(got, <-bodies)
		}
		return got
	}
	metrics := func(codes ...string) int {
		s.onMetricWarnings(ctx, ids[0], codes)
		n := len(bodies)
		for len(bodies) > 0 {
			<-bodies
		}
		return n
	}
	if got := scan(ids[1], "wan_down"); len(got) != 1 {
		t.Fatalf("other device: %v", got)
	}
	if n := metrics("disk_full"); n != 1 {
		t.Fatalf("metric warning: %d", n)
	}
	for _, code := range []string{"wan_down", "backup_verify_failed", "ssh_needed", "adguard_protection_off", "from_a_newer_integration"} {
		if got := scan(ids[0], code, "unifi_offline"); len(got) == 0 || !strings.Contains(got[0], warningText("en", code)) {
			t.Fatalf("%s: first time: %v", code, got)
		}
		if got := scan(ids[0], code, "unifi_offline"); len(got) != 0 {
			t.Fatalf("%s: repeated while present: %v", code, got)
		}
		if got := scan(ids[0], "unifi_offline"); len(got) != 0 {
			t.Fatalf("%s: after recovery: %v", code, got)
		}
		if got := scan(ids[0], code, "unifi_offline"); len(got) != 1 {
			t.Fatalf("%s: second time: %v", code, got)
		}
	}
	// A failed scan is not a recovery.
	if err := st.SetFacts(ctx, ids[0], nil, "timeout"); err != nil {
		t.Fatal(err)
	}
	s.onSoftware(ctx, ids[0])
	if got := scan(ids[0], "from_a_newer_integration", "unifi_offline"); len(got) != 0 {
		t.Fatalf("sent again after a failed scan: %v", got)
	}
	// Neither the other device nor the resource warnings were forgotten on the way.
	if got := scan(ids[1], "wan_down"); len(got) != 0 {
		t.Fatalf("other device sent again: %v", got)
	}
	if n := metrics("disk_full"); n != 0 {
		t.Fatalf("metric warning sent again: %d", n)
	}
	metrics()
	if n := metrics("disk_full"); n != 1 {
		t.Fatalf("metric warning after recovery: %d", n)
	}
}
