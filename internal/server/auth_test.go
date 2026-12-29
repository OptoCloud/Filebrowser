package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/auth"
	"filebrowser/internal/store"
)

// F4: failures from one IP must not lock the account owner out for long.
func TestNoAccountLockout(t *testing.T) {
	h := newHarness(t)
	h.user("victim", "user")
	attacker := h.app()
	attacker.ip = "203.0.113.9"
	for i := range 30 {
		attacker.do("POST", "/api/auth/login", map[string]string{"username": "victim", "password": "wrong password " + strconv.Itoa(i)})
	}
	owner := h.app()
	owner.ip = "198.51.100.7"
	rec := owner.do("POST", "/api/auth/login", map[string]string{"username": "victim", "password": testPassword})
	if rec.Code == http.StatusTooManyRequests {
		if ra, _ := strconv.Atoi(rec.Header().Get("Retry-After")); ra > 31 {
			t.Fatalf("owner locked out for %ds", ra)
		}
	} else {
		expect(t, rec, 200)
	}
	// The attacking IP stays throttled.
	expect(t, attacker.do("POST", "/api/auth/login", map[string]string{"username": "victim", "password": testPassword}), 429)
}

// F14: a first password needs a fresh login (or TOTP), not just a session.
func TestFirstPasswordNeedsReauth(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u, err := h.store.CreateUser(ctx, "oidconly", "", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	rec := h.session(u, time.Hour).do("POST", "/api/me/password", map[string]string{"new": testPassword})
	expect(t, rec, 401)
	if decode[map[string]string](t, rec)["code"] != "reauth_required" {
		t.Fatalf("body %s", rec.Body.String())
	}
	expect(t, h.session(u, time.Minute).do("POST", "/api/me/password", map[string]string{"new": testPassword}), 200)
}

// A stolen session cookie must not be turned into a lasting credential:
// adding TOTP or a passkey needs a recent login.
func TestNewCredentialNeedsFreshLogin(t *testing.T) {
	h := newHarness(t)
	u := h.user("reader", "user")
	for _, ep := range []string{"/api/auth/totp/setup", "/api/me/webauthn/register/begin"} {
		rec := h.sessionBy(u, time.Hour, "password").do("POST", ep, map[string]string{})
		expect(t, rec, 401)
		if decode[map[string]string](t, rec)["code"] != "reauth_required" {
			t.Fatalf("%s: body %s", ep, rec.Body.String())
		}
		expect(t, h.sessionBy(u, time.Minute, "password").do("POST", ep, map[string]string{}), 200)
	}
}

// An account without a password cannot unlink its last login provider.
func TestOIDCUnlinkKeepsALoginMethod(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u, err := h.store.CreateUser(ctx, "oidconly", "", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"a", "b"} {
		if err := h.store.LinkOIDC(ctx, u.ID, "https://idp", sub); err != nil {
			t.Fatal(err)
		}
	}
	c := h.session(u, time.Minute)
	expect(t, c.do("POST", "/api/me/oidc/unlink", map[string]string{"issuer": "https://idp", "subject": "a"}), 200)
	rec := c.do("POST", "/api/me/oidc/unlink", map[string]string{"issuer": "https://idp", "subject": "b"})
	expect(t, rec, 409)
	if ids, _ := h.store.OIDCIdentities(ctx, u.ID); len(ids) != 1 {
		t.Fatalf("identities left: %v", ids)
	}
	expect(t, c.do("POST", "/api/me/password", map[string]string{"new": testPassword}), 200)
	c = h.login("oidconly")
	expect(t, c.do("POST", "/api/me/oidc/unlink", map[string]string{"issuer": "https://idp", "subject": "b"}), 200)
}

// Disabling TOTP is throttled like any other password or code check.
func TestTOTPDisableIsThrottled(t *testing.T) {
	h := newHarness(t)
	h.user("reader", "user", store.Grant{Path: "pub", Permission: "read"})
	c := h.login("reader")
	setup := decode[map[string]string](t, c.do("POST", "/api/auth/totp/setup", struct{}{}))
	secret, err := base32Decode(setup["secret"])
	if err != nil {
		t.Fatal(err)
	}
	expect(t, c.do("POST", "/api/auth/totp/enable", map[string]string{"code": auth.TOTPCode(secret, time.Now())}), 200)
	var last int
	for i := range 8 {
		last = c.do("POST", "/api/auth/totp/disable", map[string]string{"password": "wrong password " + strconv.Itoa(i), "code": "000000"}).Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("status after repeated failures = %d, want 429", last)
	}
}

// Fixes from the CVE review (2026-10).

// Admins can exempt selected non-admin users from the two-factor requirement.
func TestMFAExemption(t *testing.T) {
	h := newHarness(t)
	h.user("root", "admin")
	admin := h.login("root")
	u := h.user("lou", "user", store.Grant{Path: "lou", Permission: "write"})
	write(t, h.root, "lou/a.txt", "a")
	restricted := func(c *client) any { return decode[map[string]any](t, c.do("GET", "/api/me", nil))["restricted"] }

	c := h.app()
	expect(t, c.do("POST", "/api/auth/login", map[string]string{"username": "lou", "password": testPassword}), 200)
	if restricted(c) != true {
		t.Fatal("a writer without a second factor should be restricted")
	}
	id := strconv.FormatInt(u.ID, 10)
	expect(t, admin.do("PATCH", "/api/admin/users/"+id, map[string]any{"mfa_exempt": true}), 200)
	if restricted(c) != false {
		t.Fatal("exemption did not lift the restriction")
	}
	expect(t, c.do("GET", "/api/files?path=lou", nil), 200)
	expect(t, admin.do("PATCH", "/api/admin/users/"+id, map[string]any{"mfa_exempt": false}), 200)
	if restricted(c) != true {
		t.Fatal("removing the exemption did not restore the requirement")
	}

	// Admins cannot be exempted, and promoting an exempt user ends the exemption.
	expect(t, admin.do("PATCH", "/api/admin/users/"+id, map[string]any{"mfa_exempt": true, "role": "admin"}), 400)
	expect(t, admin.do("PATCH", "/api/admin/users/"+id, map[string]any{"mfa_exempt": true}), 200)
	expect(t, admin.do("PATCH", "/api/admin/users/"+id, map[string]any{"role": "admin"}), 200)
	if got, _ := h.store.UserByID(context.Background(), u.ID); got.MFAExempt {
		t.Fatal("promotion to admin kept the exemption")
	}
	expect(t, admin.do("POST", "/api/admin/invites", map[string]any{"role": "admin", "mfa_exempt": true}), 400)

	// An invite can carry the exemption to the account it creates.
	inv := decode[map[string]any](t, admin.do("POST", "/api/admin/invites",
		map[string]any{"role": "user", "grant_path": "shared", "grant_perm": "write", "mfa_exempt": true}))
	token := inv["url"].(string)[strings.LastIndex(inv["url"].(string), "/")+1:]
	n := h.app()
	expect(t, n.do("POST", "/api/auth/invite/accept", map[string]string{"token": token, "username": "newbie", "password": testPassword}), 200)
	if restricted(n) != false {
		t.Fatal("exempt invite still requires a second factor")
	}
}

// Linking a single sign-on identity adds a sign-in method: it needs a fresh
// login, and the session that asked for it must still stand at the callback.
func TestOIDCLinkNeedsFreshLiveSession(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("jan", "user", store.Grant{Path: "jan", Permission: "read"})
	link := map[string]string{"provider": "x"}
	rec := h.session(u, time.Hour).do("POST", "/api/me/oidc/link", link)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "reauth_required") {
		t.Fatalf("old session could start a link: %d %s", rec.Code, rec.Body.String())
	}
	// A fresh session gets as far as the (unconfigured) provider.
	expect(t, h.session(u, time.Minute).do("POST", "/api/me/oidc/link", link), 400)
	// Starting a link is not something a followed link can do.
	if rec := h.session(u, time.Minute).do("GET", "/api/auth/oidc/start?provider=x&link=1", nil); rec.Code != 400 || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("GET start with link=1: %d %q", rec.Code, rec.Header().Get("Set-Cookie"))
	}

	hash := h.srv.keys.HashToken("link-session")
	now := time.Now()
	if err := h.store.CreateSession(ctx, &store.Session{IDHash: hash, UserID: u.ID, CreatedAt: now, AuthAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), AuthMethod: "password"}); err != nil {
		t.Fatal(err)
	}
	ident := &auth.OIDCIdentity{LinkUserID: u.ID, LinkSession: hash}
	if !h.srv.linkSessionValid(ctx, ident) {
		t.Fatal("live session refused")
	}
	if h.srv.linkSessionValid(ctx, &auth.OIDCIdentity{LinkUserID: u.ID}) {
		t.Fatal("link without a session accepted")
	}
	if h.srv.linkSessionValid(ctx, &auth.OIDCIdentity{LinkUserID: u.ID + 1, LinkSession: hash}) {
		t.Fatal("link for another user accepted")
	}
	if err := h.store.DeleteSession(ctx, hash); err != nil {
		t.Fatal(err)
	}
	if h.srv.linkSessionValid(ctx, ident) {
		t.Fatal("link completed after the session was revoked")
	}
}

// Removing the last second factor is decided under one lock with the other
// way of removing one, and a session stops vouching for a factor that is gone.
func TestLastFactorRemoval(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("mia", "user", store.Grant{Path: "mia", Permission: "write"})
	if err := h.store.EnableTOTP(ctx, u.ID, []byte("enc"), 0); err != nil {
		t.Fatal(err)
	}
	c := h.session(u, 0) // a session that presented a second factor
	if me := decode[map[string]any](t, c.do("GET", "/api/me", nil)); me["restricted"] != false {
		t.Fatalf("me = %v", me)
	}
	other := h.session(u, 0) // the same user somewhere else
	mine := h.srv.keys.HashToken(c.cookies["fb_session"].Value)
	// TOTP is the only factor of an account that needs one: it stays.
	if err := h.store.DisableTOTP(ctx, u.ID, true, mine); !errors.Is(err, store.ErrLastLogin) {
		t.Fatalf("DisableTOTP(keepOne) = %v", err)
	}
	expect(t, other.do("GET", "/api/me", nil), 200)
	// Where none is required, the session that asked is no longer one that
	// presented a factor, and the account being easier to get into now, the
	// user's other sessions end.
	if err := h.store.DisableTOTP(ctx, u.ID, false, mine); err != nil {
		t.Fatal(err)
	}
	if me := decode[map[string]any](t, c.do("GET", "/api/me", nil)); me["restricted"] != true {
		t.Fatalf("after the last factor went: %v", me)
	}
	expect(t, other.do("GET", "/api/me", nil), 401)
}

// An account whose password an administrator chose can do nothing but
// replace it.
func TestMustChangePassword(t *testing.T) {
	h := newHarness(t)
	admin := h.user("root", "admin")
	os.MkdirAll(filepath.Join(h.root, "tess"), 0o755)
	a := h.session(admin, time.Minute)
	rec := a.do("POST", "/api/admin/users", map[string]any{"username": "tess", "password": "first-password-from-admin", "role": "user",
		"grants": []map[string]string{{"path": "tess", "permission": "read"}}})
	expect(t, rec, 200)
	c := h.app()
	expect(t, c.do("POST", "/api/auth/login", map[string]string{"username": "tess", "password": "first-password-from-admin"}), 200)
	if me := decode[map[string]any](t, c.do("GET", "/api/me", nil)); me["must_change_password"] != true {
		t.Fatalf("me = %v", me)
	}
	for _, p := range []string{"/api/files?path=tess", "/api/shares", "/api/me/sessions", "/api/me/tokens"} {
		if rec := c.do("GET", p, nil); rec.Code != 403 || !strings.Contains(rec.Body.String(), "password_change_required") {
			t.Errorf("GET %s: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	expect(t, c.do("POST", "/api/me/password", map[string]string{"current": "first-password-from-admin", "new": "a password of my own choosing"}), 200)
	if me := decode[map[string]any](t, c.do("GET", "/api/me", nil)); me["must_change_password"] != false {
		t.Fatalf("after the change: %v", me)
	}
	expect(t, c.do("GET", "/api/files?path=tess", nil), 200)
	// An invited user chose their own password: nothing to change.
	u := h.user("uma", "user", store.Grant{Path: "uma", Permission: "read"})
	if u.MustChangePassword {
		t.Fatal("a user made without an administrator's password must change it")
	}
}
