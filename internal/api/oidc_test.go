package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/KrX3D/Homewarden/internal/auth"
)

// fakeIdP is an OpenID Connect provider that signs in whoever sub/name/groups say.
type fakeIdP struct {
	*httptest.Server
	sub, name string
	groups    []string
	nonce     string
}

func newIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{}
	mux := http.NewServeMux()
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	answer := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		}
	}
	mux.HandleFunc("/.well-known/openid-configuration", answer(map[string]any{"issuer": f.URL, "authorization_endpoint": f.URL + "/auth",
		"token_endpoint": f.URL + "/token", "jwks_uri": f.URL + "/keys", "userinfo_endpoint": f.URL + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256"}}))
	mux.HandleFunc("/keys", answer(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}}))
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		answer(map[string]any{"sub": f.sub, "groups": f.groups})(w, r)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(map[string]any{"iss": f.URL, "sub": f.sub, "aud": "hw", "nonce": f.nonce, "preferred_username": f.name,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
		sig, _ := signer.Sign(b)
		raw, _ := sig.CompactSerialize()
		answer(map[string]any{"access_token": "a", "token_type": "Bearer", "id_token": raw})(w, r)
	})
	return f
}

// noFollow keeps the client's cookies but stops at redirects.
func noFollow(c *http.Client) *http.Client {
	return &http.Client{Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (h *harness) location(c *http.Client, u string) string {
	h.t.Helper()
	resp, err := noFollow(c).Get(u)
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Location")
}

// finish plays the provider: it takes the authorization address and returns where the
// callback sends the browser.
func (h *harness) finish(c *http.Client, f *fakeIdP, authURL string) string {
	h.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, f.URL) {
		h.t.Fatalf("not sent to the provider: %q", authURL)
	}
	f.nonce = u.Query().Get("nonce")
	return h.location(c, h.srv.URL+"/api/auth/oidc/callback?code=x&state="+url.QueryEscape(u.Query().Get("state")))
}

func (h *harness) sso(c *http.Client, f *fakeIdP) string {
	h.t.Helper()
	return h.finish(c, f, h.location(c, h.srv.URL+"/api/auth/oidc/start"))
}

func (h *harness) whoami(c *http.Client) (user, role string) {
	_, out := h.do(c, "GET", "/api/me", nil)
	if u, ok := out["user"].(map[string]any); ok {
		return u["username"].(string), out["role"].(map[string]any)["name"].(string)
	}
	return "", ""
}

func (h *harness) roleID(name string) int64 {
	h.t.Helper()
	r, err := h.api.Store.RoleByName(context.Background(), name)
	if err != nil {
		h.t.Fatal(err)
	}
	return r.ID
}

func TestSSONeverTakesOverByName(t *testing.T) {
	h, admin := newFullHarness(t)
	f := newIdP(t)
	set := map[string]any{"enabled": true, "issuer": f.URL, "clientId": "hw", "autoCreate": true, "defaultRoleId": h.roleID("Viewer")}
	h.want(admin, "PUT", "/api/settings/oidc", set, 200, "")

	// Somebody at the provider calls themselves "admin".
	f.sub, f.name = "evil", "admin"
	c := h.client()
	if loc := h.sso(c, f); !strings.Contains(loc, "sso_error=") {
		t.Errorf("signed in as admin by name: %s", loc)
	}
	if u, _ := h.whoami(c); u != "" {
		t.Fatalf("has a session as %s", u)
	}

	// First sign-in creates an account; a rename at the provider keeps it.
	f.sub, f.name = "s1", "carol"
	if loc := h.sso(c, f); loc != "/" {
		t.Fatalf("auto create: %s", loc)
	}
	f.name = "admin"
	c = h.client()
	h.sso(c, f)
	if u, r := h.whoami(c); u != "carol" || r != "Viewer" {
		t.Errorf("after the rename: %s %s", u, r)
	}

	// The admin links their own account, with the password.
	h.want(admin, "POST", "/api/me/sso/link", map[string]string{"password": "wrong"}, 400, "wrong_password")
	f.sub = "s1"
	link := h.want(admin, "POST", "/api/me/sso/link", map[string]string{"password": "a-long-password"}, 200, "")["url"].(string)
	if loc := h.finish(admin, f, link); !strings.Contains(loc, "/settings/account?sso_error=") {
		t.Errorf("linked carol's provider account to admin: %s", loc)
	}
	f.sub = "s2"
	link = h.want(admin, "POST", "/api/me/sso/link", map[string]string{"password": "a-long-password"}, 200, "")["url"].(string)
	if loc := h.finish(admin, f, link); loc != "/settings/account" {
		t.Errorf("link: %s", loc)
	}
	c = h.client()
	h.sso(c, f)
	if u, r := h.whoami(c); u != "admin" || r != "Admin" {
		t.Errorf("linked sign-in: %s %s", u, r)
	}
	h.want(admin, "POST", "/api/me/sso/unlink", map[string]string{"password": "a-long-password"}, 200, "")
	c = h.client()
	if loc := h.sso(c, f); !strings.Contains(loc, "sso_error=") {
		t.Errorf("unlinked account still signs in: %s", loc)
	}
}

func TestSSOStateBelongsToTheBrowser(t *testing.T) {
	h, admin := newFullHarness(t)
	f := newIdP(t)
	h.want(admin, "PUT", "/api/settings/oidc", map[string]any{"enabled": true, "issuer": f.URL, "clientId": "hw", "autoCreate": true, "defaultRoleId": h.roleID("Viewer")}, 200, "")
	f.sub, f.name = "s1", "mallory"
	attacker, victim := h.client(), h.client()
	started := h.location(attacker, h.srv.URL+"/api/auth/oidc/start")
	if loc := h.finish(victim, f, started); !strings.Contains(loc, "sso_error=") {
		t.Errorf("finished in another browser: %s", loc)
	}
	if u, _ := h.whoami(victim); u != "" {
		t.Errorf("victim is signed in as %s", u)
	}
	// A link started by one user cannot be finished after somebody else signed in.
	link := h.want(admin, "POST", "/api/me/sso/link", map[string]string{"password": "a-long-password"}, 200, "")["url"].(string)
	h.want(admin, "POST", "/api/auth/logout", nil, 200, "")
	if loc := h.finish(admin, f, link); !strings.Contains(loc, "sso_error=") {
		t.Errorf("linked without a session: %s", loc)
	}
}

func TestSSORoles(t *testing.T) {
	h, admin := newFullHarness(t)
	f := newIdP(t)
	viewer, op := h.roleID("Viewer"), h.roleID("Operator")
	set := map[string]any{"enabled": true, "issuer": f.URL, "clientId": "hw", "autoCreate": true, "defaultRoleId": viewer,
		"roleMap": []map[string]any{{"group": "guests", "roleId": viewer}, {"group": "ops", "roleId": op}}}
	h.want(admin, "PUT", "/api/settings/oidc", set, 200, "")
	f.sub, f.name = "s1", "carol"
	for _, c := range []struct {
		groups []string
		want   string
	}{
		{[]string{"ops", "guests"}, "Viewer"}, // the first mapping wins, also when it equals the default
		{[]string{"OPS"}, "Operator"},
		{nil, "Viewer"},
	} {
		f.groups = c.groups
		b := h.client()
		h.sso(b, f)
		if _, r := h.whoami(b); r != c.want {
			t.Errorf("%v: role %q, want %s", c.groups, r, c.want)
		}
	}
	// "Refuse sign-in" also applies to accounts that lost their group.
	set["defaultRoleId"] = 0
	h.want(admin, "PUT", "/api/settings/oidc", set, 200, "")
	if loc := h.sso(h.client(), f); !strings.Contains(loc, "sso_error=") {
		t.Errorf("no group, still signed in: %s", loc)
	}
}

func TestSSOSettingsCannotRaiseRights(t *testing.T) {
	h, admin := newFullHarness(t)
	f := newIdP(t)
	adminRole, viewer := h.roleID("Admin"), h.roleID("Viewer")
	c, _ := h.login("sam", h.role("settings", nil, auth.PermSettingsManage, auth.PermDevicesView, auth.PermJobsView))
	base := func(def int64, mapped ...int64) map[string]any {
		m := []map[string]any{}
		for i, id := range mapped {
			m = append(m, map[string]any{"group": fmt.Sprint("g", i), "roleId": id})
		}
		return map[string]any{"enabled": true, "issuer": f.URL, "clientId": "hw", "autoCreate": true, "defaultRoleId": def, "roleMap": m}
	}
	h.want(c, "PUT", "/api/settings/oidc", base(adminRole), 403, "role_too_high")
	h.want(c, "PUT", "/api/settings/oidc", base(viewer, adminRole), 403, "role_too_high")
	h.want(c, "PUT", "/api/settings/oidc", base(viewer), 200, "")
	h.want(admin, "PUT", "/api/settings/oidc", base(viewer, 9999), 400, "invalid_role")
	h.want(admin, "PUT", "/api/settings/oidc", base(viewer, adminRole), 200, "")
}
