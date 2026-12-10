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
