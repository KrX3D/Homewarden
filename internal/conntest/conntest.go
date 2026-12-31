// Package conntest helps tests check that code closes its HTTP connections.
package conntest

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Server starts a server that keeps idle connections open (Go's default) and returns a
// check that fails when any connection is still open, or when none was ever made.
func Server(t *testing.T, h http.HandlerFunc) (*httptest.Server, func()) {
	t.Helper()
	var mu sync.Mutex
	open, total := map[net.Conn]bool{}, 0
	srv := httptest.NewUnstartedServer(h)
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
		// The server notices the close a moment after the client is done.
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			n, all = len(open), total
			mu.Unlock()
			if n == 0 && all > 0 {
				return
			}
		}
		t.Errorf("%d of %d connections still open", n, all)
	}
}
