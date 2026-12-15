package integrations

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
)

// UniFi firmware updates go one device at a time, from the edge inwards (an AP behind
// a switch, then the switch, the gateway last), each waiting until it is back.
func TestUniFiRollingUpgrade(t *testing.T) {
	var mu sync.Mutex
	devs := []map[string]any{
		{"mac": "gw", "name": "UDM", "type": "udm", "version": "4.0.1", "upgradable": true, "upgrade_to_firmware": "4.1.0", "state": 1},
		{"mac": "sw", "name": "Switch", "type": "usw", "version": "7.0.50", "upgradable": true, "upgrade_to_firmware": "7.1.0", "state": 1, "uplink": map[string]any{"uplink_mac": "gw"}},
		{"mac": "ap", "name": "AP", "type": "uap", "version": "6.6.55", "upgradable": true, "upgrade_to_firmware": "6.6.77", "state": 1, "uplink": map[string]any{"uplink_mac": "sw"}},
		{"mac": "off", "name": "AP Garage", "type": "uap", "version": "6.6.55", "upgradable": true, "state": 0},
	}
	var order []string
	pending := map[string]bool{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var data any = []any{}
		switch r.URL.Path {
		case "/proxy/network/api/s/default/stat/device":
			// A device reports its new firmware one poll after the command.
			for _, d := range devs {
				if pending[d["mac"].(string)] {
					d["version"], d["upgradable"] = d["upgrade_to_firmware"], false
					delete(pending, d["mac"].(string))
				}
			}
			data = devs
		case "/proxy/network/api/s/default/cmd/devmgr":
			var b map[string]string
			json.NewDecoder(r.Body).Decode(&b)
			if len(pending) > 0 {
				t.Errorf("upgrade of %s sent while another device is still upgrading", b["mac"])
			}
			order = append(order, b["mac"])
			pending[b["mac"]] = true
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"rc": "ok"}, "data": data})
	}))
	defer srv.Close()
	if _, err := runFn(t, "unifi", srv, map[string]any{"insecure": true, "releaseCheck": "off"}, "update", []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"ap", "sw", "gw"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("upgrade order %v, want %v", order, want)
	}
}

func TestUniFiPickNetworkRelease(t *testing.T) {
	items := []map[string]any{
		{"id": "a", "title": "UniFi iOS", "version": "11.9.0", "stage": "GA", "slug": "x"},
		{"id": "b", "title": "UniFi Network Application", "version": "11.1.65", "stage": "RC", "slug": "y"},
		{"id": "c", "title": "UniFi Network Application", "version": "11.1.61", "stage": "GA", "slug": "z"},
		{"id": "d", "title": "UniFi Network Application", "version": "10.6.109", "stage": "GA", "slug": "w"},
	}
	ga := runPure(t, "unifi", "pickNetworkRelease", map[string]any{"channel": "GA", "items": items})["release"].(map[string]any)
	rc := runPure(t, "unifi", "pickNetworkRelease", map[string]any{"channel": "RC", "items": items})["release"].(map[string]any)
	if ga["version"] != "11.1.61" || rc["version"] != "11.1.65" {
		t.Fatalf("ga %v rc %v", ga, rc)
	}
}

func TestUniFiMatchFirmwareRelease(t *testing.T) {
	items := []map[string]any{
		{"id": "a", "title": "UniFi Access Point for U6-LR, U6-Lite & more", "version": "6.7.63"},
		{"id": "b", "title": "UniFi Access Point for U7 Pro", "version": "6.7.63"},
		{"id": "c", "title": "UniFi Switch", "version": "6.7.6"},
	}
	r := runPure(t, "unifi", "matchFirmwareRelease", map[string]any{"version": "6.7.63.17512", "model": "U7 Pro", "items": items})["release"].(map[string]any)
	if r["id"] != "b" {
		t.Fatalf("got %v", r)
	}
	if res := runPure(t, "unifi", "matchFirmwareRelease", map[string]any{"version": "7.0.1", "items": items}); res["release"] != nil {
		t.Fatalf("no match expected: %v", res)
	}
}

// Known clients older than N days are counted; clients without last_seen are not.
func TestUniFiStaleClients(t *testing.T) {
	now := 1_800_000_000
	res := runPure(t, "unifi", "staleClients", map[string]any{"now": now, "days": 30, "users": []any{
		map[string]any{"mac": "a", "last_seen": now - 40*86400, "name": "old printer"},
		map[string]any{"mac": "b", "last_seen": now - 31*86400},
		map[string]any{"mac": "c", "last_seen": now - 2*86400, "name": "phone"},
		map[string]any{"mac": "d"},
	}})
	if res["total"] != float64(4) || res["stale"] != float64(2) || res["named"] != float64(1) {
		t.Fatalf("got %v", res)
	}
}
