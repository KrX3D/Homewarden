package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Reverse proxies: X-Forwarded-* headers can be set by anyone who reaches the port, so
// they only count when the connection comes from an address in setting "proxies.trusted".

const maxTrustedProxies = 32

// parseProxies reads addresses and CIDR ranges; it returns the first invalid entry.
func parseProxies(list []string) (out []netip.Prefix, invalid string) {
	for _, x := range list {
		x = strings.TrimSpace(x)
		if x == "" {
			continue
		}
		p, err := netip.ParsePrefix(x)
		if err != nil {
			a, aerr := netip.ParseAddr(x)
			if aerr != nil || a.Zone() != "" {
				return nil, x
			}
			a = a.Unmap()
			p = netip.PrefixFrom(a, a.BitLen())
		}
		// "Everybody is a proxy" would let any client choose its own address.
		if p.Bits() == 0 || p.Addr().Is4In6() {
			return nil, x
		}
		out = append(out, p.Masked())
	}
	return out, ""
}

func (s *Server) loadProxies(r *http.Request) error {
	raw, err := s.Store.GetSetting(r.Context(), "proxies.trusted", "[]")
	if err != nil {
		return err
	}
	var list []string
	_ = json.Unmarshal([]byte(raw), &list)
	p, _ := parseProxies(list)
	s.proxies.Store(&p)
	return nil
}

func (s *Server) trusted(r *http.Request, a netip.Addr) bool {
	p := s.proxies.Load()
	if p == nil {
		if s.loadProxies(r) != nil {
			return false
		}
		p = s.proxies.Load()
	}
	for _, x := range *p {
		if x.Contains(a) {
			return true
		}
	}
	return false
}

// peerAddr is the address at the other end of the TCP connection.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	return a.Unmap().WithZone(""), err == nil
}

// viaProxy reports whether the request came through a trusted proxy.
func (s *Server) viaProxy(r *http.Request) bool {
	a, ok := peerAddr(r)
	return ok && s.trusted(r, a)
}

// clientIP is the address of the client. Behind trusted proxies it is the last
// X-Forwarded-For entry that is not a trusted proxy itself: entries further left were
// sent by the client and can be invented.
func (s *Server) clientIP(r *http.Request) string {
	peer, ok := peerAddr(r)
	if !ok {
		return r.RemoteAddr
	}
	if !s.trusted(r, peer) {
		return peer.String()
	}
	client := peer
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		client = a.Unmap().WithZone("")
		if !s.trusted(r, client) {
			break
		}
	}
	return client.String()
}

// isHTTPS reports whether the browser talks HTTPS, to Homewarden or to a trusted proxy.
func (s *Server) isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") && s.viaProxy(r)
}

// publicHost is the host name the browser uses.
func (s *Server) publicHost(r *http.Request) string {
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" && s.viaProxy(r) {
		return fh
	}
	return r.Host
}

// proxyInfo is the setting plus what this very request looks like, so the interface can
// offer the proxy's address instead of asking for it.
func (s *Server) proxyInfo(r *http.Request, list []string) map[string]any {
	peer, _ := peerAddr(r)
	return map[string]any{
		"trusted":   list,
		"peer":      peer.String(),
		"client":    s.clientIP(r),
		"forwarded": r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Forwarded-Proto") != "",
		"viaProxy":  s.viaProxy(r),
	}
}

func (s *Server) getProxies(w http.ResponseWriter, r *http.Request) {
	raw, err := s.Store.GetSetting(r.Context(), "proxies.trusted", "[]")
	if err != nil {
		internal(w, err)
		return
	}
	list := []string{}
	_ = json.Unmarshal([]byte(raw), &list)
	writeJSON(w, http.StatusOK, s.proxyInfo(r, list))
}

func (s *Server) putProxies(w http.ResponseWriter, r *http.Request) {
	var in struct{ Trusted []string }
	if !readJSON(w, r, &in) {
		return
	}
	p, invalid := parseProxies(in.Trusted)
	if invalid != "" || len(p) > maxTrustedProxies {
		writeJSON(w, http.StatusBadRequest, APIError{Error: "invalid_proxy", Detail: map[string]string{"value": invalid}})
		return
	}
	list := []string{}
	for _, x := range p {
		if x.IsSingleIP() {
			list = append(list, x.Addr().String())
		} else {
			list = append(list, x.String())
		}
	}
	b, _ := json.Marshal(list)
	if err := s.Store.SetSetting(r.Context(), "proxies.trusted", string(b)); err != nil {
		internal(w, err)
		return
	}
	s.proxies.Store(&p)
	writeJSON(w, http.StatusOK, s.proxyInfo(r, list))
}
