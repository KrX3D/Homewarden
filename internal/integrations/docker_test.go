package integrations

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	builtin "github.com/KrX3D/Homewarden/integrations"
	"github.com/KrX3D/Homewarden/internal/store"
)

// fakeDocker is a minimal Docker Engine API with one container on a macvlan network
// (Unraid's br0), enough for the docker integration's recreate.
type fakeDocker struct {
	mu      sync.Mutex
	created map[string]any
	driver  string
	removed []string // images deleted
	volumes []string // volumes deleted
	pruned  bool     // build cache pruned
}

func (f *fakeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := r.URL.Path
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	switch {
	case r.Method == "GET" && p == "/containers/wled-backup/json":
		send(map[string]any{
			"Id": "aaaaaaaaaaaaaaaa", "Image": "sha256:old", "State": map[string]any{"Running": true},
			"Config":     map[string]any{"Image": "ghcr.io/x/wled-backup:latest", "Hostname": "aaaaaaaaaaaa"},
			"HostConfig": map[string]any{"NetworkMode": "br0"},
			"NetworkSettings": map[string]any{"Networks": map[string]any{
				"br0": map[string]any{"IPAMConfig": map[string]any{"IPv4Address": "192.168.90.76"}, "MacAddress": "02:42:c0:a8:5a:4c", "Aliases": []string{"aaaaaaaaaaaa"}},
			}},
		})
	case r.Method == "GET" && p == "/containers/json":
		send([]any{
			map[string]any{"Id": "aaaaaaaaaaaaaaaa", "Names": []string{"/wled-backup"}, "State": "running", "NetworkSettings": map[string]any{"Networks": map[string]any{
				"br0": map[string]any{"IPAddress": "192.168.90.76", "MacAddress": "02:42:C0:A8:5A:4C"}}}},
			map[string]any{"Id": "cccccccccccccccc", "Names": []string{"/redis"}, "State": "exited", "NetworkSettings": map[string]any{"Networks": map[string]any{
				"bridge": map[string]any{"IPAddress": "172.17.0.5", "MacAddress": "02:42:ac:11:00:05"}}}},
		})
	case r.Method == "GET" && p == "/networks":
		send([]any{map[string]any{"Name": "br0", "Driver": f.driver}, map[string]any{"Name": "bridge", "Driver": "bridge"}})
	case r.Method == "POST" && p == "/images/create":
		send(map[string]any{"status": "Downloaded newer image"})
	case r.Method == "GET" && p == "/images/ghcr.io/x/wled-backup:latest/json":
		send(map[string]any{"Id": "sha256:new"})
	case r.Method == "GET" && p == "/networks/br0":
		send(map[string]any{"Name": "br0", "Driver": f.driver})
	case r.Method == "POST" && p == "/containers/create":
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		f.created = body
		send(map[string]any{"Id": "bbbbbbbbbbbbbbbb"})
	case r.Method == "GET" && p == "/containers/bbbbbbbbbbbbbbbb/json":
		send(map[string]any{"State": map[string]any{"Running": true}})
	case r.Method == "GET" && p == "/volumes":
		send(map[string]any{"Volumes": []any{map[string]any{"Name": "old-data"}, map[string]any{"Name": "busy"}}})
	case r.Method == "DELETE" && p == "/volumes/busy":
		w.WriteHeader(409)
		send(map[string]any{"message": "volume is in use"})
	case r.Method == "DELETE" && strings.HasPrefix(p, "/volumes/"):
		f.volumes = append(f.volumes, strings.TrimPrefix(p, "/volumes/"))
		w.WriteHeader(204)
	case r.Method == "POST" && p == "/build/prune":
		f.pruned = true
		send(map[string]any{"CachesDeleted": []string{"a", "b"}, "SpaceReclaimed": 3 << 20})
	case r.Method == "DELETE" && strings.HasPrefix(p, "/images/"):
		f.removed = append(f.removed, strings.TrimPrefix(p, "/images/"))
		send([]any{map[string]any{"Deleted": strings.TrimPrefix(p, "/images/")}})
	case r.Method == "POST" || r.Method == "DELETE":
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
		send(map[string]any{"message": "no route " + r.Method + " " + p})
	}
}

func runDocker(t *testing.T, srv *httptest.Server, fn string, arg any) (json.RawMessage, error) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	in, err := NewRegistry(dir, st, builtin.FS).Install(context.Background(), BuiltinSource, "docker")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]any{"settings": map[string]any{"dockerEndpoint": "tcp://" + strings.TrimPrefix(srv.URL, "http://")}})
	h := &Host{St: st}
	return h.Call(context.Background(), in, store.Device{ID: 1, Name: "nas", Config: cfg}, fn, arg, func(l string) { t.Log(l) })
}

func createdMAC(f *fakeDocker) any {
	nc, _ := f.created["NetworkingConfig"].(map[string]any)
	ec, _ := nc["EndpointsConfig"].(map[string]any)
	br0, _ := ec["br0"].(map[string]any)
	return br0["MacAddress"]
}

// A container on a macvlan network (br0) must keep its MAC across an update, or
// DHCP reservations and UniFi names keyed on it break.
func TestDockerRecreateKeepsMacvlanMAC(t *testing.T) {
	f := &fakeDocker{driver: "macvlan"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, err := runDocker(t, srv, "update", []string{"ctr:wled-backup"}); err != nil {
		t.Fatal(err)
	}
	if got := createdMAC(f); got != "02:42:c0:a8:5a:4c" {
		t.Fatalf("endpoint MacAddress = %v, want the old MAC", got)
	}
}

// On a plain bridge the MAC is Docker's choice; pinning it could collide later.
func TestDockerRecreateBridgeMACNotPinned(t *testing.T) {
	f := &fakeDocker{driver: "bridge"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, err := runDocker(t, srv, "update", []string{"ctr:wled-backup"}); err != nil {
		t.Fatal(err)
	}
	if got := createdMAC(f); got != nil {
		t.Fatalf("endpoint MacAddress = %v, want none on a bridge network", got)
	}
}

// Containers on br0 report their LAN address (and MAC on macvlan) so they combine with
// the UniFi client of the same container; bridge addresses stay internal.
func TestDockerDiscoverLANAddress(t *testing.T) {
	for _, tc := range []struct{ driver, want string }{
		{"macvlan", `[{"externalId":"wled-backup","host":"192.168.90.76","kind":"generic","mac":"02:42:c0:a8:5a:4c","name":"wled-backup","state":"running"},{"externalId":"redis","host":"","kind":"generic","name":"redis","state":"stopped"}]`},
		{"ipvlan", `[{"externalId":"wled-backup","host":"192.168.90.76","kind":"generic","name":"wled-backup","state":"running"},{"externalId":"redis","host":"","kind":"generic","name":"redis","state":"stopped"}]`},
	} {
		srv := httptest.NewServer(&fakeDocker{driver: tc.driver})
		out, err := runDocker(t, srv, "discover", nil)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		var got []map[string]any
		json.Unmarshal(out, &got)
		norm, _ := json.Marshal(got)
		if string(norm) != tc.want {
			t.Fatalf("%s: %s", tc.driver, norm)
		}
	}
}

// After an update the previous (now untagged) image is deleted, like Unraid does.
func TestDockerUpdateRemovesPreviousImage(t *testing.T) {
	f := &fakeDocker{driver: "macvlan"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, err := runDocker(t, srv, "update", []string{"ctr:wled-backup"}); err != nil {
		t.Fatal(err)
	}
	if len(f.removed) != 1 || f.removed[0] != "sha256:old" {
		t.Fatalf("removed images: %v", f.removed)
	}
}

// Build cache and volume rows: only what /build/prune removes counts (not
// in use, shared or frontend entries); volumes carry deletes-data.
func TestDockerDiskUsage(t *testing.T) {
	res := runPure(t, "docker", "diskUsage", map[string]any{"df": map[string]any{
		"BuildCache": []any{map[string]any{"InUse": false, "Size": 5 << 20}, map[string]any{"InUse": true, "Size": 9 << 20},
			map[string]any{"Shared": true, "Type": "regular", "Size": 30 << 20}, map[string]any{"Type": "frontend", "Size": 4 << 20}},
		"Volumes": []any{
			map[string]any{"Name": "old-data", "UsageData": map[string]any{"RefCount": 0, "Size": 2 << 20}},
			map[string]any{"Name": "appdata", "UsageData": map[string]any{"RefCount": 1, "Size": 7 << 20}},
		}}})
	comps, _ := res["components"].([]any)
	if len(comps) != 2 || res["unusedVolumes"] != float64(1) || res["buildCacheMB"] != float64(5) {
		t.Fatalf("got %v", res)
	}
	vol := comps[1].(map[string]any)
	meta := vol["meta"].(map[string]any)
	if vol["id"] != "volumes" || meta["warning"] != "deletes-data" || meta["note"] != "old-data" || vol["available"] != "2 MB" {
		t.Fatalf("volume row %v", vol)
	}
	off := runPure(t, "docker", "diskUsage", map[string]any{"volumes": false, "df": map[string]any{
		"Volumes": []any{map[string]any{"Name": "x", "UsageData": map[string]any{"RefCount": 0, "Size": -1}}}}})
	if c, _ := off["components"].([]any); len(c) != 0 || off["unusedVolumes"] != float64(1) {
		t.Fatalf("volumeCleanup off: %v", off)
	}
}

func TestDockerNextTagsPath(t *testing.T) {
	for link, want := range map[string]string{
		`</v2/library/nginx/tags/list?last=1.25&n=1000>; rel="next"`:  "/tags/list?last=1.25&n=1000",
		`<https://ghcr.io/v2/x/y/tags/list?n=1000&last=v2>; rel=next`: "/tags/list?n=1000&last=v2",
		"": "",
	} {
		if got := runPure(t, "docker", "nextTagsPath", map[string]any{"link": link})["path"]; got != want {
			t.Fatalf("%q: got %v want %q", link, got, want)
		}
	}
}

// The cleanup actions: build cache via /build/prune, volumes one by one (a volume that
// got a container in between is kept, not an error).
func TestDockerCleanupActions(t *testing.T) {
	f := &fakeDocker{driver: "bridge"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	if _, err := runDocker(t, srv, "update", []string{"buildcache", "volumes"}); err != nil {
		t.Fatal(err)
	}
	if !f.pruned || len(f.volumes) != 1 || f.volumes[0] != "old-data" {
		t.Fatalf("pruned=%v volumes=%v", f.pruned, f.volumes)
	}
}
