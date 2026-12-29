package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/auth"
	"filebrowser/internal/store"
)

// session logs u in directly, as an OIDC login created age ago.
func (h *harness) session(u *store.User, age time.Duration) *client {
	h.t.Helper()
	return h.sessionBy(u, age, "oidc")
}

// sessionBy is session for a login by method ("password", "oidc", ...).
func (h *harness) sessionBy(u *store.User, age time.Duration, method string) *client {
	h.t.Helper()
	token := auth.NewToken(32)
	now := time.Now()
	err := h.store.CreateSession(context.Background(), &store.Session{IDHash: h.srv.keys.HashToken(token), UserID: u.ID,
		CreatedAt: now.Add(-age), AuthAt: now.Add(-age), LastSeenAt: now, ExpiresAt: now.Add(time.Hour), AuthMethod: method, MFA: true})
	if err != nil {
		h.t.Fatal(err)
	}
	c := h.app()
	c.cookies["fb_session"] = &http.Cookie{Name: "fb_session", Value: token}
	return c
}

// Signed links die with the session that made them.
func TestSignedLinkRevokedByLogout(t *testing.T) {
	h := newHarness(t)
	h.user("gus", "admin")
	write(t, h.root, "doc.pdf", "%PDF-1.4")
	a := h.login("gus")
	link := decode[map[string]string](t, a.do("POST", "/api/files/preview-url", map[string]string{"path": "doc.pdf"}))["url"]
	path := strings.TrimPrefix(link, shareOrigin)
	expect(t, h.share().do("GET", path, nil), 200)
	expect(t, a.do("POST", "/api/auth/logout", struct{}{}), 200)
	expect(t, h.share().do("GET", path, nil), 404)
}

// A signed link stops with its session's idle timeout, not only when the
// expired row is finally swept.
func TestSignedLinkHonoursIdleTimeout(t *testing.T) {
	h := newHarness(t)
	u := h.user("kim", "admin")
	write(t, h.root, "doc.pdf", "%PDF-1.4")
	a := h.session(u, 0)
	link := decode[map[string]string](t, a.do("POST", "/api/files/preview-url", map[string]string{"path": "doc.pdf"}))["url"]
	path := strings.TrimPrefix(link, shareOrigin)
	expect(t, h.share().do("GET", path, nil), 200)
	hash := h.srv.keys.HashToken(a.cookies["fb_session"].Value)
	idle := h.srv.cfg.Session.IdleTimeout.Duration
	if err := h.store.TouchSession(context.Background(), hash, time.Now().Add(-idle-time.Minute)); err != nil {
		t.Fatal(err)
	}
	expect(t, h.share().do("GET", path, nil), 404)
}

// After a login provider, the pending login awaiting a second factor is in
// a cookie, not in the address.
func TestPendingLoginFromCookie(t *testing.T) {
	h := newHarness(t)
	u := h.user("nia", "user", store.Grant{Path: "nia", Permission: "read"})
	if err := h.store.EnableTOTP(context.Background(), u.ID, []byte("enc"), 0); err != nil {
		t.Fatal(err)
	}
	c := h.app()
	body := map[string]string{"token": "", "code": "000000"}
	if rec := c.do("POST", "/api/auth/login/totp", body); !strings.Contains(rec.Body.String(), "login_expired") {
		t.Fatalf("without a pending login: %d %s", rec.Code, rec.Body.String())
	}
	c.cookies["fb_pending"] = &http.Cookie{Name: "fb_pending", Value: h.srv.pending.add(u, "oidc")}
	rec := c.do("POST", "/api/auth/login/totp", body)
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "login_expired") {
		t.Fatalf("pending login from the cookie: %d %s", rec.Code, rec.Body.String())
	}
}

// A session is bound to the browser and network it was started from.
func TestSessionBinding(t *testing.T) {
	for _, tc := range []struct {
		ua, ip, toUA, toIP, want string
	}{
		{"Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36", "203.0.113.5", "Mozilla/5.0 Chrome/132.0.0.0 Safari/537.36", "203.0.113.77", ""}, // an update, a new lease
		{"Mozilla/5.0 Chrome/131.0.0.0", "203.0.113.5", "curl/8.5.0", "203.0.113.5", "browser"},
		{"Mozilla/5.0 Chrome/131.0.0.0", "203.0.113.5", "Mozilla/5.0 Chrome/131.0.0.0", "198.51.100.5", "network"},
		{"Mozilla/5.0 Chrome/131.0.0.0", "203.0.113.5", "Mozilla/5.0 Chrome/131.0.0.0", "203.0.200.5", ""}, // same /16
		{"UA", "2001:db8:1::1", "UA", "2001:db8:ffff::2", ""},
		{"UA", "2001:db8:1::1", "UA", "2001:db9::1", "network"},
		{"UA", "", "UA", "198.51.100.5", ""}, // not known at login
	} {
		if got := sessionMoved(&store.Session{UserAgent: tc.ua, IP: tc.ip}, tc.toUA, tc.toIP); got != tc.want {
			t.Errorf("sessionMoved(%q %s -> %q %s) = %q, want %q", tc.ua, tc.ip, tc.toUA, tc.toIP, got, tc.want)
		}
	}

	h := newHarness(t)
	h.user("vic", "user", store.Grant{Path: "vic", Permission: "read"})
	c := h.login("vic") // from 192.0.2.1
	expect(t, c.do("GET", "/api/me", nil), 200)
	// The cookie used from another network ends the session, for the first holder too.
	thief := h.app()
	thief.cookies, thief.ip = c.cookies, "198.51.100.9"
	expect(t, thief.do("GET", "/api/me", nil), 401)
	c2 := h.app()
	c2.cookies = c.cookies
	expect(t, c2.do("GET", "/api/me", nil), 401)

	// A user can turn it off for their account (from a fresh login).
	c = h.login("vic")
	expect(t, c.do("POST", "/api/me/session-binding", map[string]bool{"enabled": false}), 200)
	if me := decode[map[string]any](t, c.do("GET", "/api/me", nil)); me["session_binding"] != false {
		t.Fatalf("me = %v", me["session_binding"])
	}
	c.ip = "198.51.100.9"
	expect(t, c.do("GET", "/api/me", nil), 200)
}
