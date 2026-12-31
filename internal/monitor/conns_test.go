package monitor

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// connServer starts a server that keeps idle connections open (Go's default) and returns
// a check that fails when any connection is still open. l is nil for a TCP listener.
func connServer(t *testing.T, l net.Listener, h http.HandlerFunc) (*httptest.Server, func()) {
	t.Helper()
	var mu sync.Mutex
	open, total := map[net.Conn]bool{}, 0
	srv := httptest.NewUnstartedServer(h)
	if l != nil {
		srv.Listener.Close()
		srv.Listener = l
	}
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch s {
		case http.StateNew:
			open[c] = true
			total++
		case http.StateClosed, http.StateHijacked:
			delete(open, c)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, func() {
		t.Helper()
		var n, all int
		// The server notices the close a moment after the check returns.
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			n, all = len(open), total
			mu.Unlock()
			if n == 0 && all > 0 {
				return
			}
		}
		t.Errorf("%d of %d connections still open after the checks", n, all)
	}
}

func TestHTTPCheckClosesConnections(t *testing.T) {
	srv, noneOpen := connServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		w.Write([]byte("ok"))
	})
	for range 3 {
		for _, c := range []Config{{URL: srv.URL}, {URL: srv.URL + "/moved"}, {URL: srv.URL, Method: http.MethodHead}} {
			if r := Check(context.Background(), "http", c); !r.OK {
				t.Fatalf("%+v: %s", c, r.Msg)
			}
		}
	}
	noneOpen()
}

func TestContainerCheckClosesConnections(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_, noneOpen := connServer(t, l, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"State":{"Status":"running"}}`))
	})
	for range 3 {
		if r := Check(context.Background(), "container", Config{Endpoint: "unix://" + sock, Container: "web"}); !r.OK {
			t.Fatal(r.Msg)
		}
	}
	noneOpen()
}
