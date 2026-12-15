package integrations

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dop251/goja"

	"github.com/KrX3D/Homewarden/internal/store"
)

// ctx.http.upload downloads from an allowed host and posts the bytes as multipart;
// hosts that are not allowed are refused before anything is fetched.
func TestHTTPUpload(t *testing.T) {
	var got []byte
	var field, name string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fw.bin":
			w.Write([]byte{0xe9, 0x00, 0xff, 0x10})
		case "/update":
			f, h, err := r.FormFile("update")
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			got, _ = io.ReadAll(f)
			field, name = "update", h.Filename
			io.WriteString(w, "Update successful! Rebooting...")
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	script := `function up(ctx, a) { return ctx.http.upload({ from: { url: a.from }, url: a.to, field: 'update', filename: 'WLED_1_ESP32.bin' }); }`
	prog, err := goja.Compile("main.js", script, false)
	if err != nil {
		t.Fatal(err)
	}
	in := &Integration{Manifest: Manifest{ID: "t", Entry: "main.js", Permissions: Permissions{HTTPDevice: true}}, files: map[string]string{"main.js": script}, prog: prog}
	dev := store.Device{ID: 1, Name: "wled", Host: u.Hostname(), Config: json.RawMessage(`{}`)}
	out, err := (&Host{}).Call(context.Background(), in, dev, "up", map[string]any{"from": srv.URL + "/fw.bin", "to": srv.URL + "/update"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		Status int
		Body   string
		Size   int
	}
	json.Unmarshal(out, &res)
	if res.Status != 200 || res.Size != 4 || string(got) != "\xe9\x00\xff\x10" || field != "update" || name != "WLED_1_ESP32.bin" {
		t.Fatalf("res %+v got % x name %q", res, got, name)
	}
	_, err = (&Host{}).Call(context.Background(), in, dev, "up", map[string]any{"from": "https://evil.example/x.bin", "to": srv.URL + "/update"}, nil)
	if err == nil || !strings.Contains(err.Error(), "not in this integration's allowed hosts") {
		t.Fatalf("foreign host: %v", err)
	}
}
