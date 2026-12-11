package integrations

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestESPHomeDetect(t *testing.T) {
	logins := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			r.ParseForm()
			if r.PostForm.Get("username") != "root@pam!hw" || r.PostForm.Get("password") != "secret-uuid" {
				w.Write([]byte("<html>login</html>"))
				return
			}
			logins++
			http.SetCookie(w, &http.Cookie{Name: "authenticated", Value: "2|abc", Path: "/"})
			http.Redirect(w, r, "./", http.StatusFound)
		case "/devices":
			if c, err := r.Cookie("authenticated"); err != nil || c.Value != "2|abc" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"configured": []map[string]any{
				{"name": "plug", "friendly_name": "Plug", "configuration": "plug.yaml", "deployed_version": "2026.10.2", "current_version": "2026.11.3", "target_platform": "ESP32", "address": "plug.local"},
				{"name": "sensor", "configuration": "sensor.yaml", "deployed_version": "2026.11.3", "current_version": "2026.11.3"},
				{"name": "new", "configuration": "new.yaml", "deployed_version": "", "current_version": "2026.11.3"},
			}, "importable": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	out, err := runFn(t, "esphome", srv, map[string]any{"login": true, "releaseCheck": false}, "detect")
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Facts      map[string]any   `json:"facts"`
		Components []map[string]any `json:"components"`
	}
	json.Unmarshal(out, &res)
	if logins != 1 || len(res.Components) != 3 || res.Facts["nodes"] != float64(3) {
		t.Fatalf("logins %d, detect %s", logins, out)
	}
	if c := res.Components[0]; c["id"] != "dashboard" || c["installed"] != "2026.11.3" {
		t.Fatalf("dashboard row: %v", c)
	}
	plug := res.Components[1]
	if plug["id"] != "node:plug" || plug["updateAvailable"] != true || plug["available"] != "2026.11.3" ||
		plug["meta"].(map[string]any)["changelog"] != "https://github.com/esphome/esphome/releases/tag/2026.11.3" {
		t.Fatalf("plug: %v", plug)
	}
	if res.Components[2]["updateAvailable"] != false {
		t.Fatalf("sensor: %v", res.Components[2])
	}
}
