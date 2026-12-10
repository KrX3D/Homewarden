package integrations

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	builtin "github.com/KrX3D/Homewarden/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
)

func runPure(t *testing.T, id, fn string, arg any) map[string]any {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	in, err := NewRegistry(dir, st, builtin.FS).Install(context.Background(), BuiltinSource, id)
	if err != nil {
		t.Fatal(err)
	}
	out, err := (&Host{St: st}).Call(context.Background(), in, store.Device{ID: 1, Name: "x", Config: json.RawMessage(`{}`)}, fn, arg, func(l string) { t.Log(l) })
	if err != nil {
		t.Fatal(err)
	}
	var res map[string]any
	json.Unmarshal(out, &res)
	return res
}

// A newer kernel of the same flavour in /lib/modules than the running one = reboot
// needed. Other flavours (Pi 5 kernel on a Pi 4) do not count.
func TestLinuxAptKernelReboot(t *testing.T) {
	cases := []struct {
		running, modules string
		want             any
	}{
		{"6.6.51+rpt-rpi-v8", "6.6.51+rpt-rpi-2712 6.6.51+rpt-rpi-v8 6.6.62+rpt-rpi-2712", ""},
		{"6.6.51+rpt-rpi-v8", "6.6.51+rpt-rpi-v8 6.6.62+rpt-rpi-v8 6.6.62+rpt-rpi-2712", "6.6.62+rpt-rpi-v8"},
		{"6.1.0-27-amd64", "6.1.0-26-amd64 6.1.0-27-amd64 6.1.0-28-amd64", "6.1.0-28-amd64"},
		{"6.1.0-28-amd64", "6.1.0-27-amd64 6.1.0-28-amd64", ""},
		{"6.1.21-v8+", "6.1.21+ 6.1.21-v7+ 6.1.21-v7l+ 6.1.21-v8+", ""},
	}
	for _, c := range cases {
		got := runPure(t, "linux-apt", "kernelReboot", map[string]any{"running": c.running, "modules": strings.Fields(c.modules)})["newer"]
		if got != c.want {
			t.Errorf("%s with %s: newer=%v, want %v", c.running, c.modules, got, c.want)
		}
	}
}
