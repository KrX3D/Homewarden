package integrations

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/dop251/goja"

	"github.com/KrX3D/Homewarden/internal/conntest"
	"github.com/KrX3D/Homewarden/internal/store"
)

// Every script request has its own transport, so its connections must be closed when the
// call ends, also when the script fails.
func TestScriptHTTPClosesConnections(t *testing.T) {
	script := `
function req(ctx, url) { return ctx.http.request({ url: url }).status; }
function up(ctx, url) { return ctx.http.upload({ from: { url: url + '/fw.bin' }, url: url + '/update' }).status; }`
	prog, err := goja.Compile("main.js", script, false)
	if err != nil {
		t.Fatal(err)
	}
	in := &Integration{Manifest: Manifest{ID: "t", Entry: "main.js", Permissions: Permissions{HTTPDevice: true}}, files: map[string]string{"main.js": script}, prog: prog}

	for _, tc := range []struct {
		name, fn, path string
		fails          bool
	}{
		{name: "request", fn: "req"},
		{name: "redirect", fn: "req", path: "/moved"},
		{name: "refused redirect", fn: "req", path: "/foreign", fails: true},
		{name: "upload", fn: "up"},
		{name: "failed download", fn: "up", path: "/none", fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, noneOpen := conntest.Server(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				switch r.URL.Path {
				case "/moved":
					http.Redirect(w, r, "/", http.StatusFound)
				case "/foreign":
					http.Redirect(w, r, "http://foreign.invalid/", http.StatusFound)
				case "/none/fw.bin":
					http.NotFound(w, r)
				default:
					_, _ = w.Write([]byte("ok"))
				}
			})
			u, _ := url.Parse(srv.URL)
			dev := store.Device{ID: 1, Name: "dev", Host: u.Hostname(), Config: json.RawMessage(`{}`)}
			for range 3 {
				out, err := (&Host{}).Call(context.Background(), in, dev, tc.fn, srv.URL+tc.path, nil)
				if (err != nil) != tc.fails || (err == nil && string(out) != "200") {
					t.Fatalf("got %s, %v", out, err)
				}
			}
			noneOpen()
		})
	}
}
