package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/KrX3D/Homewarden/internal/auth"
	"github.com/KrX3D/Homewarden/internal/store"
)

// OIDCSettings configure single sign-on (Authentik, Authelia, Keycloak, ...).
type OIDCSettings struct {
	Enabled       bool   `json:"enabled"`
	Issuer        string `json:"issuer"`
	ClientID      string `json:"clientId"`
	ClientSecret  string `json:"clientSecret,omitempty"` // vault-encrypted when stored
	Label         string `json:"label"`
	UsernameClaim string `json:"usernameClaim"`
	GroupsClaim   string `json:"groupsClaim"`
	// RoleMap maps an IdP group to a role id; the first match wins.
	RoleMap []struct {
		Group  string `json:"group"`
		RoleID int64  `json:"roleId"`
	} `json:"roleMap"`
	// DefaultRoleID is used when no group matches; 0 refuses such users.
	DefaultRoleID int64 `json:"defaultRoleId"`
	AutoCreate    bool  `json:"autoCreate"`
}

// oidcCookie ties a sign-in to the browser that started it, so nobody can make another
// browser finish theirs (login CSRF).
const oidcCookie = "hw_oidc"

const oidcTTL = 10 * time.Minute

type oidcPending struct {
	verifier string
	nonce    string
	expires  time.Time
	// linkUser is the signed-in user who wants to link their account, 0 for a sign-in.
	linkUser int64
}

type oidcState struct {
	mu      sync.Mutex
	pending map[string]oidcPending
}

func (s *Server) loadOIDC(ctx context.Context) OIDCSettings {
	raw, _ := s.Store.GetSetting(ctx, "oidc", "")
	var o OIDCSettings
	_ = json.Unmarshal([]byte(raw), &o)
	if o.UsernameClaim == "" {
		o.UsernameClaim = "preferred_username"
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	if o.Label == "" {
		o.Label = "SSO"
	}
	return o
}

// redirectURL is where the IdP sends the browser back; it must be registered there.
func (s *Server) redirectURL(r *http.Request) string {
	scheme := "http"
	if s.isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + s.publicHost(r) + "/api/auth/oidc/callback"
}

func (s *Server) oidcConfig(ctx context.Context, r *http.Request) (*oidc.Provider, *oauth2.Config, OIDCSettings, error) {
	o := s.loadOIDC(ctx)
	if !o.Enabled || o.Issuer == "" || o.ClientID == "" {
		return nil, nil, o, errors.New("single sign-on is not set up")
	}
	secret := ""
	if o.ClientSecret != "" {
		plain, err := s.Vault.DecryptString(o.ClientSecret)
		if err != nil {
			return nil, nil, o, err
		}
		secret = plain
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(pctx, strings.TrimRight(o.Issuer, "/"))
	if err != nil {
		return nil, nil, o, fmt.Errorf("discovery: %w", err)
	}
	cfg := &oauth2.Config{ClientID: o.ClientID, ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: s.redirectURL(r),
		Scopes: []string{oidc.ScopeOpenID, "profile", "email", "groups"}}
	return p, cfg, o, nil
}

func randomString() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// beginOIDC prepares a sign-in at the provider and returns the address to send the
// browser to.
func (s *Server) beginOIDC(w http.ResponseWriter, r *http.Request, linkUser int64) (string, error) {
	_, cfg, _, err := s.oidcConfig(r.Context(), r)
	if err != nil {
		return "", err
	}
	// PKCE verifiers must be 43-128 characters (RFC 7636); the library makes a valid one.
	state, verifier, nonce := randomString(), oauth2.GenerateVerifier(), randomString()
	s.oidc.mu.Lock()
	for k, v := range s.oidc.pending {
		if time.Now().After(v.expires) {
			delete(s.oidc.pending, k)
		}
	}
	s.oidc.pending[state] = oidcPending{verifier: verifier, nonce: nonce, expires: time.Now().Add(oidcTTL), linkUser: linkUser}
	s.oidc.mu.Unlock()
	s.setOIDCCookie(w, r, state, int(oidcTTL.Seconds()))
	return cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// setOIDCCookie is SameSite=Lax, not Strict: the provider's redirect back is cross-site.
func (s *Server) setOIDCCookie(w http.ResponseWriter, r *http.Request, state string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: state, Path: "/api/auth/oidc/", MaxAge: maxAge, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: s.isHTTPS(r)})
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	url, err := s.beginOIDC(w, r, 0)
	if err != nil {
		url = "/?sso_error=" + urlQuery(err.Error())
	}
	http.Redirect(w, r, url, http.StatusFound)
}

// ssoLink starts linking the signed-in user to their account at the provider. It is a
// POST with the password: a link is another way in, so neither a foreign page nor an
// unattended browser may create one.
func (s *Server) ssoLink(w http.ResponseWriter, r *http.Request) {
	p := PrincipalFrom(r)
	var in struct{ Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if !auth.CheckPassword(p.User.PasswordHash, in.Password) {
		fail(w, http.StatusBadRequest, "wrong_password")
		return
	}
	url, err := s.beginOIDC(w, r, p.User.ID)
	if err != nil {
		FailMsg(w, http.StatusBadGateway, "oidc_discovery", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": url})
}

// ssoUnlink removes the link. The password proves there is still another way to sign in.
func (s *Server) ssoUnlink(w http.ResponseWriter, r *http.Request) {
	p := PrincipalFrom(r)
	var in struct{ Password string }
	if !readJSON(w, r, &in) {
		return
	}
	if !auth.CheckPassword(p.User.PasswordHash, in.Password) {
		fail(w, http.StatusBadRequest, "wrong_password")
		return
	}
	if err := s.Store.UnlinkIdentity(r.Context(), p.User.ID); err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// roleFor returns the role of the first mapping whose group the user has, else the
// default (0 = refuse).
func (o OIDCSettings) roleFor(groups []string) int64 {
	for _, m := range o.RoleMap {
		if slices.ContainsFunc(groups, func(g string) bool { return strings.EqualFold(g, m.Group) }) {
			return m.RoleID
		}
	}
	return o.DefaultRoleID
}

func urlQuery(s string) string {
	return strings.NewReplacer(" ", "+", "&", "%26", "#", "%23", "?", "%3F").Replace(s)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	back := "/"
	fail := func(msg string) {
		log.Printf("sso: %s", msg)
		http.Redirect(w, r, back+"?sso_error="+urlQuery(msg), http.StatusFound)
	}
	state := r.URL.Query().Get("state")
	s.oidc.mu.Lock()
	pend, ok := s.oidc.pending[state]
	delete(s.oidc.pending, state)
	s.oidc.mu.Unlock()
	c, cerr := r.Cookie(oidcCookie)
	s.setOIDCCookie(w, r, "", -1)
	if !ok || time.Now().After(pend.expires) || cerr != nil || !auth.EqualToken(c.Value, state) {
		fail("the sign-in took too long or was started elsewhere; try again")
		return
	}
	if pend.linkUser != 0 {
		back = "/settings/account"
	}
	if e := r.URL.Query().Get("error"); e != "" {
		fail("the identity provider said: " + e)
		return
	}
	p, cfg, o, err := s.oidcConfig(r.Context(), r)
	if err != nil {
		fail(err.Error())
		return
	}
	tok, err := cfg.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(pend.verifier))
	if err != nil {
		fail("code exchange failed: " + err.Error())
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: o.ClientID}).Verify(r.Context(), rawID)
	if err != nil || idt.Nonce != pend.nonce {
		fail("the ID token could not be verified")
		return
	}
	if pend.linkUser != 0 {
		// Still the same person in this browser as when linking started.
		if p, _, err := s.principal(r); err != nil || p.SessionHash == "" || p.User.ID != pend.linkUser {
			fail("sign in to Homewarden again and repeat the linking")
			return
		}
		if err := s.Store.LinkIdentity(r.Context(), pend.linkUser, idt.Issuer, idt.Subject); err != nil {
			fail(err.Error())
			return
		}
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	claims := map[string]any{}
	_ = idt.Claims(&claims)
	// Authelia and others put groups only in userinfo; merge it in.
	if ui, err := p.UserInfo(r.Context(), oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == idt.Subject {
		var extra map[string]any
		if ui.Claims(&extra) == nil {
			for k, v := range extra {
				if _, ok := claims[k]; !ok {
					claims[k] = v
				}
			}
		}
	}
	groups := []string{}
	if g, ok := claims[o.GroupsClaim].([]any); ok {
		for _, x := range g {
			if s, ok := x.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	roleID := o.roleFor(groups)
	u, err := s.Store.UserByIdentity(r.Context(), idt.Issuer, idt.Subject)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if u, err = s.createSSOUser(r.Context(), o, claims, roleID); err != nil {
			fail(err.Error())
			return
		}
		if err := s.Store.LinkIdentity(r.Context(), u.ID, idt.Issuer, idt.Subject); err != nil {
			fail(err.Error())
			return
		}
	case err != nil:
		fail("database error")
		return
	default:
		if u.Disabled {
			fail("this account is disabled")
			return
		}
		// Group mapping is applied on every login so IdP changes take effect, including
		// losing the last mapped group.
		if len(o.RoleMap) > 0 && roleID != u.RoleID {
			if roleID == 0 {
				fail("none of your groups may sign in")
				return
			}
			last, _ := s.wouldRemoveLastAdmin(r, u, roleID, false)
			if !last {
				u.RoleID = roleID
				_ = s.Store.UpdateUser(r.Context(), u)
			}
		}
	}
	if err := s.startSession(w, r, u); err != nil {
		fail("could not start the session")
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// createSSOUser makes an account for somebody who signs in for the first time. The name
// comes from the provider, where people may be able to choose it, so an existing account
// with that name is never taken over: its owner has to link it while signed in.
func (s *Server) createSSOUser(ctx context.Context, o OIDCSettings, claims map[string]any, roleID int64) (store.User, error) {
	username, _ := claims[o.UsernameClaim].(string)
	if username == "" {
		username, _ = claims["email"].(string)
	}
	username = strings.TrimSpace(username)
	if !validUsername(username) {
		return store.User{}, errors.New("the identity provider sent no usable user name (claim " + o.UsernameClaim + ")")
	}
	switch _, err := s.Store.UserByName(ctx, username); {
	case err == nil:
		return store.User{}, errors.New("the account " + username + " exists but is not linked; sign in with its password and link it under Settings, Account")
	case !errors.Is(err, store.ErrNotFound):
		return store.User{}, errors.New("database error")
	}
	if !o.AutoCreate || roleID == 0 {
		return store.User{}, errors.New("no Homewarden account for " + username)
	}
	hash, _ := auth.HashPassword(randomString())
	u, err := s.Store.CreateUser(ctx, username, hash, roleID)
	if err != nil {
		return u, errors.New("could not create the account")
	}
	log.Printf("sso: created user %q", username)
	return u, nil
}

func (s *Server) getOIDC(w http.ResponseWriter, r *http.Request) {
	o := s.loadOIDC(r.Context())
	hasSecret := o.ClientSecret != ""
	o.ClientSecret = ""
	writeJSON(w, http.StatusOK, map[string]any{"settings": o, "hasSecret": hasSecret, "redirectUrl": s.redirectURL(r)})
}

func (s *Server) putOIDC(w http.ResponseWriter, r *http.Request) {
	var in OIDCSettings
	if !readJSON(w, r, &in) {
		return
	}
	// The provider decides who gets these roles, so choosing the provider is as good as
	// handing them out.
	ids := []int64{in.DefaultRoleID}
	for _, m := range in.RoleMap {
		ids = append(ids, m.RoleID)
	}
	for _, id := range ids {
		if id == 0 {
			continue
		}
		role, err := s.Store.Role(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			fail(w, http.StatusBadRequest, "invalid_role")
			return
		}
		if err != nil {
			internal(w, err)
			return
		}
		if denyRole(w, r, role) {
			return
		}
	}
	old := s.loadOIDC(r.Context())
	if in.ClientSecret == "" {
		in.ClientSecret = old.ClientSecret
	} else {
		enc, err := s.Vault.EncryptString(in.ClientSecret)
		if err != nil {
			internal(w, err)
			return
		}
		in.ClientSecret = enc
	}
	in.Issuer = strings.TrimSpace(in.Issuer)
	if in.Enabled && (!strings.HasPrefix(in.Issuer, "https://") && !strings.HasPrefix(in.Issuer, "http://") || in.ClientID == "") {
		fail(w, http.StatusBadRequest, "oidc_incomplete")
		return
	}
	b, _ := json.Marshal(in)
	if err := s.Store.SetSetting(r.Context(), "oidc", string(b)); err != nil {
		internal(w, err)
		return
	}
	if in.Enabled {
		if _, _, _, err := s.oidcConfig(r.Context(), r); err != nil {
			FailMsg(w, http.StatusBadGateway, "oidc_discovery", err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
