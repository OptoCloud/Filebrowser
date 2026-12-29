package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

// Account recovery: what an intruder may have left on an account goes when
// the account is taken back, and a session that may be a copy cannot make
// anything that outlives it.

// tokenClient is a script using an API token: no browser, no Origin.
func (h *harness) tokenClient(tok string) *client {
	c := h.app()
	c.origin = ""
	c.headers["Authorization"] = "Bearer " + tok
	return c
}

// mintToken makes a read token for everything the user of c can reach.
func mintToken(t *testing.T, c *client) string {
	t.Helper()
	rec := c.do("POST", "/api/me/tokens", map[string]any{"name": "script", "paths": []string{""}, "caps": []string{"read"}})
	expect(t, rec, 200)
	return decode[map[string]any](t, rec)["token"].(string)
}

// enrollTOTP sets up an authenticator app in c's session and returns its secret.
func enrollTOTP(t *testing.T, c *client) []byte {
	t.Helper()
	rec := c.do("POST", "/api/auth/totp/setup", struct{}{})
	expect(t, rec, 200)
	secret, err := base32Decode(decode[map[string]string](t, rec)["secret"])
	if err != nil {
		t.Fatal(err)
	}
	expect(t, c.do("POST", "/api/auth/totp/enable", map[string]string{"code": auth.TOTPCode(secret, time.Now())}), 200)
	return secret
}

func expectCode(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	expect(t, rec, status)
	if got := decode[map[string]any](t, rec)["code"]; got != code {
		t.Fatalf("code = %v, want %s; body: %s", got, code, rec.Body.String())
	}
}

// revoked is the count of what a recovery action says it took away.
func revoked(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	expect(t, rec, 200)
	rev, _ := decode[map[string]any](t, rec)["revoked"].(map[string]any)
	if rev == nil {
		t.Fatalf("no counts in %s", rec.Body.String())
	}
	return rev
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// lastAudit returns the details of the newest audit entry for action.
func (h *harness) lastAudit(action string) map[string]any {
	h.t.Helper()
	list, err := h.store.Audit(context.Background(), store.AuditQuery{Action: action, Limit: 1})
	if err != nil || len(list) == 0 {
		h.t.Fatalf("no audit entry for %s: %v", action, err)
	}
	var d map[string]any
	if err := json.Unmarshal(list[0].Details, &d); err != nil {
		h.t.Fatalf("audit details %s: %v", list[0].Details, err)
	}
	return d
}

func (h *harness) identities(u *store.User) int {
	h.t.Helper()
	ids, err := h.store.OIDCIdentities(context.Background(), u.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return len(ids)
}

// Finding 2: a linked login-provider identity does not survive a reset of
// the second factors, and the reset says what it removed.
func TestResetTOTPUnlinksOIDCAndRevokesAccess(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	admin := h.user("root", "admin")
	u := h.user("vera", "user", store.Grant{Path: "vera", Permission: "read"})
	write(t, h.root, "vera/a.txt", "a")
	c := h.login("vera")
	enrollTOTP(t, c)
	tok := mintToken(t, c)
	if err := h.store.LinkOIDC(ctx, u.ID, "https://idp", "intruder"); err != nil {
		t.Fatal(err)
	}
	expect(t, h.tokenClient(tok).do("GET", "/api/files?path=vera", nil), 200)

	// Removing someone's sign-in methods is not for an old session.
	id := itoa(u.ID)
	expectCode(t, h.sessionBy(admin, time.Hour, "password").do("POST", "/api/admin/users/"+id+"/reset-totp", struct{}{}), 401, "reauth_required")
	a := h.sessionBy(admin, time.Minute, "password")
	rev := revoked(t, a.do("POST", "/api/admin/users/"+id+"/reset-totp", struct{}{}))
	if rev["oidc_identities"] != float64(1) || rev["tokens"] != float64(1) || rev["sessions"] != float64(1) || rev["totp"] != true {
		t.Fatalf("revoked = %v", rev)
	}
	if got := h.lastAudit("admin.reset_totp")["revoked"].(map[string]any); got["oidc_identities"] != float64(1) || got["tokens"] != float64(1) {
		t.Fatalf("audit = %v", got)
	}
	if h.identities(u) != 0 {
		t.Fatal("the linked identity survived the reset")
	}
	if _, err := h.store.UserByOIDC(ctx, "https://idp", "intruder"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the identity still logs in: %v", err)
	}
	expect(t, c.do("GET", "/api/me", nil), 401)
	expectCode(t, h.tokenClient(tok).do("GET", "/api/files?path=vera", nil), 401, "invalid_token")
	if got, _ := h.store.UserByID(ctx, u.ID); got.TOTPEnabled() {
		t.Fatal("TOTP survived the reset")
	}
}

// Finding 2: the user's own recovery actions unlink identities when asked,
// say what is left when not, and never unlink the only way to log in.
func TestSelfRecoveryAndOIDC(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("wim", "user", store.Grant{Path: "wim", Permission: "read"})
	link := func() {
		t.Helper()
		if err := h.store.LinkOIDC(ctx, u.ID, "https://idp", "x"); err != nil {
			t.Fatal(err)
		}
	}
	link()
	c := h.login("wim")
	rec := c.do("POST", "/api/me/password", map[string]any{"current": testPassword, "new": "another long password"})
	if rev := revoked(t, rec); rev["oidc_identities"] != float64(0) || rev["oidc_identities_left"] != float64(1) {
		t.Fatalf("revoked = %v", rev)
	}
	rec = c.do("POST", "/api/me/password", map[string]any{"current": "another long password", "new": testPassword, "unlink_oidc": true})
	if rev := revoked(t, rec); rev["oidc_identities"] != float64(1) || h.identities(u) != 0 {
		t.Fatalf("revoked = %v, identities = %d", rev, h.identities(u))
	}
	if got := h.lastAudit("auth.password_changed")["revoked"].(map[string]any); got["oidc_identities"] != float64(1) {
		t.Fatalf("audit = %v", got)
	}

	link()
	expect(t, c.do("POST", "/api/auth/logout-all", map[string]any{"unlink_oidc": true}), 200)
	if h.identities(u) != 0 {
		t.Fatal("log out everywhere left the identity")
	}
	expect(t, c.do("GET", "/api/me", nil), 401)

	// An account without a password keeps the identities it logs in with.
	p, err := h.store.CreateUser(ctx, "oidconly", "", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.LinkOIDC(ctx, p.ID, "https://idp", "p"); err != nil {
		t.Fatal(err)
	}
	pc := h.session(p, time.Minute)
	expectCode(t, pc.do("POST", "/api/auth/logout-all", map[string]any{"unlink_oidc": true}), 409, "last_login_method")
	expect(t, pc.do("GET", "/api/me", nil), 200)
	// A bare "log out everywhere" still works, with or without a body.
	expect(t, pc.do("POST", "/api/auth/logout-all", nil), 200)
	expect(t, pc.do("GET", "/api/me", nil), 401)
	if h.identities(p) != 1 {
		t.Fatal("the only login method was unlinked")
	}
}

// Finding 2: an administrator can see and unlink the identities of a user.
func TestAdminOIDCIdentities(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	admin := h.user("root", "admin")
	u := h.user("xan", "user", store.Grant{Path: "xan", Permission: "read"})
	for _, sub := range []string{"a", "b", "c"} {
		if err := h.store.LinkOIDC(ctx, u.ID, "https://idp", sub); err != nil {
			t.Fatal(err)
		}
	}
	viaOIDC, viaPassword := h.session(u, time.Minute), h.sessionBy(u, time.Minute, "password")
	base := "/api/admin/users/" + itoa(u.ID) + "/oidc"
	a := h.sessionBy(admin, time.Minute, "password")
	if ids := decode[[]map[string]any](t, a.do("GET", base, nil)); len(ids) != 3 || ids[0]["issuer"] != "https://idp" {
		t.Fatalf("identities = %v", ids)
	}
	expect(t, h.login("xan").do("GET", base, nil), 403)
	one := map[string]any{"issuer": "https://idp", "subject": "a"}
	expectCode(t, h.sessionBy(admin, time.Hour, "password").do("POST", base+"/unlink", one), 401, "reauth_required")
	expect(t, a.do("POST", base+"/unlink", map[string]any{}), 400)
	expect(t, a.do("POST", base+"/unlink", map[string]any{"issuer": "https://idp", "subject": "a", "all": true}), 400)
	expect(t, a.do("POST", base+"/unlink", map[string]any{"issuer": "https://idp", "subject": "nobody"}), 404)
	rec := a.do("POST", base+"/unlink", one)
	expect(t, rec, 200)
	if got := decode[map[string]any](t, rec); got["oidc_identities_left"] != float64(2) || got["sessions"] != float64(1) {
		t.Fatalf("unlink = %v", got)
	}
	// Which identity a session came from is not recorded: those from a login
	// provider end, the others stay.
	expect(t, viaOIDC.do("GET", "/api/me", nil), 401)
	expect(t, viaPassword.do("GET", "/api/me", nil), 200)
	if got := h.lastAudit("admin.oidc_unlink"); got["subject"] != "a" || got["oidc_identities_left"] != float64(2) {
		t.Fatalf("audit = %v", got)
	}
	rec = a.do("POST", base+"/unlink", map[string]any{"all": true})
	expect(t, rec, 200)
	if got := decode[map[string]any](t, rec); got["oidc_identities"] != float64(2) || got["oidc_identities_left"] != float64(0) || got["no_login"] != false {
		t.Fatalf("unlink all = %v", got)
	}
	if h.identities(u) != 0 {
		t.Fatal("identities left")
	}
	expect(t, viaPassword.do("GET", "/api/me", nil), 401)
}

// Finding 2: a login through a provider alone does not give an account that
// has a password its first second factor.
func TestFirstFactorNeedsPasswordLogin(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("yara", "user", store.Grant{Path: "yara", Permission: "write"})
	for _, ep := range []string{"/api/auth/totp/setup", "/api/me/webauthn/register/begin"} {
		expectCode(t, h.session(u, time.Minute).do("POST", ep, struct{}{}), 403, "password_login_required")
		expect(t, h.sessionBy(u, time.Minute, "password").do("POST", ep, struct{}{}), 200)
	}
	// A secret left pending by another session is not confirmed that way either.
	if err := h.store.SetTOTPPending(ctx, u.ID, []byte("enc")); err != nil {
		t.Fatal(err)
	}
	expectCode(t, h.session(u, time.Minute).do("POST", "/api/auth/totp/enable", map[string]string{"code": "000000"}), 403, "password_login_required")
	// With a factor on the account the login had to present it: more can be added.
	if err := h.store.EnableTOTP(ctx, u.ID, []byte("enc"), 0); err != nil {
		t.Fatal(err)
	}
	expect(t, h.session(u, time.Minute).do("POST", "/api/me/webauthn/register/begin", struct{}{}), 200)
	// An account without a password has only its login provider.
	p, err := h.store.CreateUser(ctx, "oidconly", "", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, h.session(p, time.Minute).do("POST", "/api/auth/totp/setup", struct{}{}), 200)
}

// Finding 3: API tokens end with the user's own recovery actions, and a
// token is refused while the account's password has to be replaced.
func TestRecoveryRevokesTokens(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("zoe", "user", store.Grant{Path: "zoe", Permission: "read"})
	write(t, h.root, "zoe/a.txt", "a")
	list := func(tok string) *httptest.ResponseRecorder {
		return h.tokenClient(tok).do("GET", "/api/files?path=zoe", nil)
	}

	c := h.login("zoe")
	tok := mintToken(t, c)
	expect(t, list(tok), 200)
	rec := c.do("POST", "/api/me/password", map[string]any{"current": testPassword, "new": "another long password"})
	if rev := revoked(t, rec); rev["tokens"] != float64(1) {
		t.Fatalf("revoked = %v", rev)
	}
	expectCode(t, list(tok), 401, "invalid_token")

	c = h.app()
	expect(t, c.do("POST", "/api/auth/login", map[string]string{"username": "zoe", "password": "another long password"}), 200)
	tok = mintToken(t, c)
	// Both sessions end: the one the password change left and this one.
	rec = c.do("POST", "/api/auth/logout-all", struct{}{})
	if rev := revoked(t, rec); rev["tokens"] != float64(1) || rev["sessions"] != float64(2) {
		t.Fatalf("revoked = %v", rev)
	}
	if got := h.lastAudit("auth.logout_all")["revoked"].(map[string]any); got["tokens"] != float64(1) {
		t.Fatalf("audit = %v", got)
	}
	expectCode(t, list(tok), 401, "invalid_token")
	if toks, _ := h.store.APITokens(ctx, u.ID); len(toks) != 2 || toks[0].RevokedAt == nil || toks[1].RevokedAt == nil {
		t.Fatalf("tokens = %v", toks)
	}

	// A token made before the password was set for the user (kept here by
	// setting the flag alone) does not get round the lock on the account.
	c = h.app()
	expect(t, c.do("POST", "/api/auth/login", map[string]string{"username": "zoe", "password": "another long password"}), 200)
	tok = mintToken(t, c)
	hash, err := auth.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetPassword(ctx, u.ID, hash, true); err != nil {
		t.Fatal(err)
	}
	expectCode(t, list(tok), 403, "password_change_required")
	if err := h.store.SetPassword(ctx, u.ID, hash, false); err != nil {
		t.Fatal(err)
	}
	expect(t, list(tok), 200)
}

// The links made with an API token go with the token when the account is
// taken back: they are said to have ended, not to be left in place, are
// listed as revoked, and their names are their owner's to use again.
func TestRecoveryRevokesTokenShares(t *testing.T) {
	h := newHarness(t)
	u := h.user("kit", "user", store.Grant{Path: "kit", Permission: "write"})
	write(t, h.root, "kit/a.txt", "a")
	c := h.sessionBy(u, time.Minute, "password")
	raw, tk := h.apiToken(u, 0, []string{"kit"}, capShare)
	named := map[string]any{"path": "kit/a.txt", "slug": "press-kit"}
	link := shareLink(t, h.bearer(raw).do("POST", "/api/shares", named))
	own := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "kit/a.txt"}))
	for _, l := range []string{link, own} {
		expect(t, h.share().do("GET", l+"/api/info", nil), 200)
	}
	// The name is on a link that works.
	expect(t, c.do("POST", "/api/shares", named), 400)

	rev := revoked(t, c.do("POST", "/api/me/password", map[string]any{"current": testPassword, "new": "another long password"}))
	if rev["tokens"] != float64(1) || rev["shares"] != float64(1) || rev["shares_left"] != float64(1) {
		t.Fatalf("revoked = %v, want the token and its link, and the session's link left", rev)
	}
	if got := h.lastAudit("auth.password_changed")["revoked"].(map[string]any); got["shares"] != float64(1) || got["shares_left"] != float64(1) {
		t.Fatalf("audit = %v", got)
	}
	expect(t, h.share().do("GET", link+"/api/info", nil), 404)
	expect(t, h.share().do("GET", own+"/api/info", nil), 200)
	for _, sh := range decode[[]map[string]any](t, c.do("GET", "/api/shares", nil)) {
		if byToken := sh["token_id"] == float64(tk.ID); byToken != (sh["revoked_at"] != nil) {
			t.Errorf("share made with the token: %v, revoked: %v", byToken, sh["revoked_at"])
		}
	}
	// The name is free for its owner at once, without the dead link having
	// to be found and revoked by hand.
	expect(t, h.share().do("GET", shareLink(t, c.do("POST", "/api/shares", named))+"/api/info", nil), 200)

	// "Log out everywhere" does the same.
	raw, _ = h.apiToken(u, 0, []string{"kit"}, capShare)
	again := map[string]any{"path": "kit/a.txt", "slug": "press-kit-2"}
	expect(t, h.bearer(raw).do("POST", "/api/shares", again), 200)
	rev = revoked(t, c.do("POST", "/api/auth/logout-all", struct{}{}))
	if rev["tokens"] != float64(1) || rev["shares"] != float64(1) || rev["shares_left"] != float64(2) {
		t.Fatalf("revoked = %v, want the token and its link, and the two of the sessions left", rev)
	}
	expect(t, h.sessionBy(u, time.Minute, "password").do("POST", "/api/shares", again), 200)
}

// under serves a request with handler as one that was let in as id and is
// only now being served: what happened to the account since is not in id.
func (h *harness) under(id *httpx.Identity, handler http.HandlerFunc, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		h.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler(rec, req.WithContext(httpx.WithIdentity(req.Context(), id)))
	return rec
}

// identityOf is what the gate makes of the session of c: the session and its
// user as they are now.
func (h *harness) identityOf(c *client) *httpx.Identity {
	h.t.Helper()
	ctx := context.Background()
	sess, err := h.store.SessionByHash(ctx, h.srv.keys.HashToken(c.cookies["fb_session"].Value))
	if err != nil {
		h.t.Fatal(err)
	}
	u, err := h.store.UserByID(ctx, sess.UserID)
	if err != nil {
		h.t.Fatal(err)
	}
	access, err := files.AccessFor(ctx, h.store, u)
	if err != nil {
		h.t.Fatal(err)
	}
	return &httpx.Identity{User: u, Session: sess, Access: access}
}

// A request that was let in before the account was taken back, and gets to
// storing what it was asked for only afterwards, stores nothing: no API
// token, invite, second factor or password is left on the account by a
// session that the recovery ended. (The store is tried at the moment itself
// in store.TestSessionWriteBehindRecoveryIsRefused.)
func TestRequestUnderWayDuringRecoveryLeavesNothing(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("lou", "admin")
	c := h.sessionBy(u, time.Minute, "password")
	setup := c.do("POST", "/api/auth/totp/setup", struct{}{})
	expect(t, setup, 200)
	secret, err := base32Decode(decode[map[string]string](t, setup)["secret"])
	if err != nil {
		t.Fatal(err)
	}
	id := h.identityOf(c)
	if len(id.User.TOTPPending) == 0 {
		t.Fatal("no secret is pending")
	}
	calls := []struct {
		name    string
		handler http.HandlerFunc
		body    any
	}{
		{"API token", h.srv.handleCreateToken, map[string]any{"name": "script", "paths": []string{""}, "caps": []string{"read"}}},
		{"invite", h.srv.handleAdminCreateInvite, map[string]any{"role": "admin"}},
		{"authenticator app", h.srv.handleTOTPEnable, map[string]string{"code": auth.TOTPCode(secret, time.Now())}},
		// With the password the request was let in under, which it knows.
		{"password", h.srv.handleChangePassword, map[string]string{"current": testPassword, "new": "chosen by the intruder"}},
		{"log out everywhere", h.srv.handleLogoutAll, map[string]bool{"unlink_oidc": false}},
	}

	// Elsewhere: a new password, here from the command line.
	hash := mustHash(t, "set by the owner")
	if _, err := h.store.Recover(ctx, u.ID, store.Recovery{Password: &hash, Revoke: store.RevokeAccess}, time.Now()); err != nil {
		t.Fatal(err)
	}
	owner := h.sessionBy(u, time.Minute, "password")
	for _, call := range calls {
		// Answered as the next request on that session will be.
		expectCode(t, h.under(id, call.handler, call.body), 401, "unauthenticated")
	}
	if toks, err := h.store.APITokens(ctx, u.ID); err != nil || len(toks) != 0 {
		t.Fatalf("API tokens made after the recovery: %v %v", toks, err)
	}
	if invs, err := h.store.Invites(ctx); err != nil || len(invs) != 0 {
		t.Fatalf("invites made after the recovery: %v %v", invs, err)
	}
	got, err := h.store.UserByID(ctx, u.ID)
	if err != nil || got.TOTPEnabled() {
		t.Fatalf("a second factor from before the recovery was enabled after it: %v", err)
	}
	if !auth.VerifyPassword(got.PasswordHash, "set by the owner") {
		t.Fatal("the password set by the recovery was replaced by a request from before it")
	}
	// The session started after the recovery was not ended from before it.
	expect(t, owner.do("GET", "/api/me", nil), 200)
	for _, action := range []string{"token.created", "admin.invite_create", "auth.totp_enabled", "auth.password_changed", "auth.logout_all"} {
		if list, err := h.store.Audit(ctx, store.AuditQuery{Action: action, Limit: 1}); err != nil || len(list) != 0 {
			t.Fatalf("%s was recorded for what was not stored: %v", action, err)
		}
	}

	// A session that stands is served as before.
	c = h.sessionBy(u, time.Minute, "password")
	id = h.identityOf(c)
	for _, call := range calls[:2] {
		expect(t, h.under(id, call.handler, call.body), 200)
	}
}

// Finding 3: a login that got as far as the second factor with the old
// password cannot be completed after a recovery, wherever that was done from.
func TestRecoveryVoidsPendingLogins(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("abe", "user", store.Grant{Path: "abe", Permission: "read"})
	secret := enrollTOTP(t, h.login("abe"))
	next := func() string { return auth.TOTPCode(secret, time.Now().Add(30*time.Second)) }
	pending := func() (*client, string) {
		t.Helper()
		c := h.app()
		resp := decode[map[string]any](t, c.do("POST", "/api/auth/login", map[string]string{"username": "abe", "password": testPassword}))
		tok, _ := resp["token"].(string)
		if resp["mfa_required"] != true || tok == "" {
			t.Fatalf("login = %v", resp)
		}
		return c, tok
	}

	// The command line resets the password in another process: only the
	// database tells this one.
	c, tok := pending()
	hash, err := auth.HashPassword("set from the command line")
	if err != nil {
		t.Fatal(err)
	}
	rv := store.RevokeAccess
	rv.OIDC = true
	if _, err := h.store.Recover(ctx, u.ID, store.Recovery{Password: &hash, Revoke: rv}, time.Now()); err != nil {
		t.Fatal(err)
	}
	expectCode(t, c.do("POST", "/api/auth/login/webauthn/begin", map[string]string{"token": tok}), 401, "login_expired")
	expectCode(t, c.do("POST", "/api/auth/login/totp", map[string]string{"token": tok, "code": next()}), 401, "login_expired")
	expect(t, c.do("GET", "/api/me", nil), 401)

	// A pending login that is not interfered with still completes.
	if err := h.store.SetPassword(ctx, u.ID, mustHash(t, testPassword), false); err != nil {
		t.Fatal(err)
	}
	c, tok = pending()
	expect(t, c.do("POST", "/api/auth/login/totp", map[string]string{"token": tok, "code": next()}), 200)
	expect(t, c.do("GET", "/api/me", nil), 200)
}

// Finding 3: a login that had read the account and was still checking the
// old password while the account was taken back comes out without a session.
func TestLoginUnderWayDuringRecoveryGetsNoSession(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("gil", "user", store.Grant{Path: "gil", Permission: "read"})
	start := func(as *store.User) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.srv.startSession(rec, httptest.NewRequest("POST", "/api/auth/login", nil), as, "password", false)
		return rec
	}
	sessions := func() int {
		t.Helper()
		list, err := h.store.UserSessions(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	// The account as the login saw it, before the password was changed elsewhere.
	hash := mustHash(t, "another long password")
	if _, err := h.store.Recover(ctx, u.ID, store.Recovery{Password: &hash, Revoke: store.RevokeAccess}, time.Now()); err != nil {
		t.Fatal(err)
	}
	expectCode(t, start(u), 401, "login_expired")
	if n := sessions(); n != 0 {
		t.Fatalf("%d sessions after a login with the old password", n)
	}
	// A login that begins afterwards gets its session.
	now, err := h.store.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec := start(now); rec.Code != 200 || sessions() != 1 {
		t.Fatalf("login after the change: %d %s, %d sessions", rec.Code, rec.Body.String(), sessions())
	}
	// Unlinking an identity voids a login through it in the same way, and a
	// disabled account gets no session whatever the login saw.
	if err := h.store.LinkOIDC(ctx, u.ID, "https://idp", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.UnlinkOIDC(ctx, u.ID, "https://idp", "x", true, nil); err != nil {
		t.Fatal(err)
	}
	expectCode(t, start(now), 401, "login_expired")
	if now, err = h.store.UserByID(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	disabled := true
	if err := h.store.UpdateUser(ctx, u.ID, store.UserUpdate{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	expectCode(t, start(now), 401, "login_expired")
}

func mustHash(t *testing.T, pw string) string {
	t.Helper()
	hash, err := auth.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

// Finding 4: a password change replaces the session but is not a new login:
// what needs a recent one still does, and the session lives no longer.
func TestPasswordChangeIsNotAFreshLogin(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("bea", "user", store.Grant{Path: "bea", Permission: "read"})
	c := h.sessionBy(u, time.Hour, "password") // a copied session; the password is known too
	before, err := h.store.SessionByHash(ctx, h.srv.keys.HashToken(c.cookies["fb_session"].Value))
	if err != nil {
		t.Fatal(err)
	}
	old := c.cookies["fb_session"].Value
	expect(t, c.do("POST", "/api/me/password", map[string]any{"current": testPassword, "new": "another long password"}), 200)
	if c.cookies["fb_session"].Value == old {
		t.Fatal("session not rotated")
	}
	after, err := h.store.SessionByHash(ctx, h.srv.keys.HashToken(c.cookies["fb_session"].Value))
	if err != nil {
		t.Fatal(err)
	}
	if !after.AuthAt.Equal(before.AuthAt) || !after.ExpiresAt.Equal(before.ExpiresAt) || after.AuthMethod != "password" {
		t.Fatalf("renewed session: auth_at %v (was %v), expires %v (was %v), method %s",
			after.AuthAt, before.AuthAt, after.ExpiresAt, before.ExpiresAt, after.AuthMethod)
	}
	token := map[string]any{"name": "x", "paths": []string{""}, "caps": []string{"read"}}
	expectCode(t, c.do("POST", "/api/me/tokens", token), 401, "reauth_required")
	expectCode(t, c.do("POST", "/api/auth/totp/setup", struct{}{}), 401, "reauth_required")
	expectCode(t, c.do("POST", "/api/me/webauthn/register/begin", struct{}{}), 401, "reauth_required")
	expectCode(t, c.do("POST", "/api/me/oidc/link", map[string]string{"provider": "x"}), 401, "reauth_required")
	expectCode(t, c.do("POST", "/api/me/session-binding", map[string]bool{"enabled": false}), 401, "reauth_required")

	// Enrolling a second factor replaces the session too, and is no new login either.
	n := h.sessionBy(u, 14*time.Minute, "password")
	enrollTOTP(t, n)
	s2, err := h.store.SessionByHash(ctx, h.srv.keys.HashToken(n.cookies["fb_session"].Value))
	if err != nil {
		t.Fatal(err)
	}
	if age := time.Since(s2.AuthAt); age < 14*time.Minute || !s2.MFA {
		t.Fatalf("session after enrolling: login %v ago, mfa %v", age, s2.MFA)
	}
}

// Finding 4: only a login makes a session recent. One that does not say when
// its user logged in (stored before sessions recorded that, or by an earlier
// version of the server) is not, however new it is.
func TestSessionWithoutLoginTimeIsNotFresh(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("bix", "user", store.Grant{Path: "bix", Permission: "read"})
	token := auth.NewToken(32)
	now := time.Now()
	if err := h.store.CreateSession(ctx, &store.Session{IDHash: h.srv.keys.HashToken(token), UserID: u.ID,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), AuthMethod: "password"}); err != nil {
		t.Fatal(err)
	}
	c := h.app()
	c.cookies["fb_session"] = &http.Cookie{Name: "fb_session", Value: token}
	expect(t, c.do("GET", "/api/me", nil), 200)
	expectCode(t, c.do("POST", "/api/me/tokens", map[string]any{"name": "x", "paths": []string{""}, "caps": []string{"read"}}), 401, "reauth_required")
	expectCode(t, c.do("POST", "/api/auth/totp/setup", struct{}{}), 401, "reauth_required")
	// A login does.
	expect(t, h.login("bix").do("POST", "/api/auth/totp/setup", struct{}{}), 200)
}

// Finding 4: on an account with a second factor the old password alone does
// not change the password; it takes the factor, at a recent login or now.
func TestPasswordChangeNeedsSecondFactor(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("cas", "user", store.Grant{Path: "cas", Permission: "read"})
	secret := enrollTOTP(t, h.login("cas"))
	change := map[string]any{"current": testPassword, "new": "another long password"}

	stale := h.sessionBy(u, time.Hour, "password")
	expectCode(t, stale.do("POST", "/api/me/password", change), 401, "totp_required")
	change["code"] = "000000"
	expect(t, stale.do("POST", "/api/me/password", change), 401)
	if got, _ := h.store.UserByID(ctx, u.ID); !auth.VerifyPassword(got.PasswordHash, testPassword) {
		t.Fatal("the password changed without the second factor")
	}
	change["code"] = auth.TOTPCode(secret, time.Now().Add(30*time.Second))
	expect(t, stale.do("POST", "/api/me/password", change), 200)

	// A recent login presented the factor already.
	fresh := h.sessionBy(u, time.Minute, "password")
	expect(t, fresh.do("POST", "/api/me/password", map[string]any{"current": "another long password", "new": testPassword}), 200)

	// With keys only there is no code to give: log in again.
	k := h.user("dov", "user", store.Grant{Path: "dov", Permission: "read"})
	if err := h.store.AddWebAuthnCredential(ctx, &store.WebAuthnCredential{ID: []byte("key-1"), UserID: k.ID, Name: "key", Credential: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	change = map[string]any{"current": testPassword, "new": "another long password"}
	expectCode(t, h.sessionBy(k, time.Hour, "password").do("POST", "/api/me/password", change), 401, "reauth_required")
	expect(t, h.sessionBy(k, time.Minute, "password").do("POST", "/api/me/password", change), 200)
}

// Finding 5: taking a sign-in method away needs a recent login, like adding one.
func TestRemovingSignInMethodNeedsFreshLogin(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("eli", "user", store.Grant{Path: "eli", Permission: "read"})
	for _, id := range []string{"key-1", "key-2"} {
		if err := h.store.AddWebAuthnCredential(ctx, &store.WebAuthnCredential{ID: []byte(id), UserID: u.ID, Name: id, Credential: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.store.LinkOIDC(ctx, u.ID, "https://idp", "x"); err != nil {
		t.Fatal(err)
	}
	keyURL := func(id string) string { return "/api/me/webauthn/" + b64url(id) }
	unlink := map[string]string{"issuer": "https://idp", "subject": "x"}

	stale := h.sessionBy(u, time.Hour, "password")
	expectCode(t, stale.do("DELETE", keyURL("key-1"), nil), 401, "reauth_required")
	expectCode(t, stale.do("POST", "/api/me/oidc/unlink", unlink), 401, "reauth_required")
	if keys, _ := h.store.WebAuthnCredentials(ctx, u.ID); len(keys) != 2 || h.identities(u) != 1 {
		t.Fatalf("an old session removed a sign-in method: %d keys, %d identities", len(keys), h.identities(u))
	}

	fresh := h.sessionBy(u, time.Minute, "password")
	viaOIDC := h.session(u, time.Minute)
	expect(t, fresh.do("POST", "/api/me/oidc/unlink", unlink), 200)
	// Sessions that came from a login provider end with the identity.
	expect(t, viaOIDC.do("GET", "/api/me", nil), 401)
	expect(t, stale.do("GET", "/api/me", nil), 200)
	expect(t, fresh.do("DELETE", keyURL("key-1"), nil), 200)
	expect(t, stale.do("GET", "/api/me", nil), 200) // a factor is left
	// With the last factor gone the account is easier to get into: the
	// user's other sessions end.
	expect(t, fresh.do("DELETE", keyURL("key-2"), nil), 200)
	expect(t, stale.do("GET", "/api/me", nil), 401)
	expect(t, fresh.do("GET", "/api/me", nil), 200)
}

// Finding 5: "log out everywhere" is for a session of any age, but not its
// option to unlink the single sign-on accounts, which takes sign-in methods
// away like the unlinking of one.
func TestLogoutAllUnlinkNeedsFreshLogin(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("flo", "user", store.Grant{Path: "flo", Permission: "read"})
	if err := h.store.LinkOIDC(ctx, u.ID, "https://idp", "x"); err != nil {
		t.Fatal(err)
	}
	stale := h.sessionBy(u, time.Hour, "password")
	expectCode(t, stale.do("POST", "/api/auth/logout-all", map[string]any{"unlink_oidc": true}), 401, "reauth_required")
	if h.identities(u) != 1 {
		t.Fatal("an old session unlinked the single sign-on account")
	}
	// Nothing else happened either: the session and its user's others stand.
	other := h.sessionBy(u, time.Minute, "password")
	expect(t, stale.do("GET", "/api/me", nil), 200)
	expect(t, other.do("GET", "/api/me", nil), 200)

	// Without the option it logs out everywhere and leaves the identity.
	expect(t, stale.do("POST", "/api/auth/logout-all", map[string]any{"unlink_oidc": false}), 200)
	expect(t, stale.do("GET", "/api/me", nil), 401)
	expect(t, other.do("GET", "/api/me", nil), 401)
	if h.identities(u) != 1 {
		t.Fatal("a bare log out everywhere unlinked the single sign-on account")
	}
	// A recent login may unlink.
	fresh := h.sessionBy(u, time.Minute, "password")
	if rev := revoked(t, fresh.do("POST", "/api/auth/logout-all", map[string]any{"unlink_oidc": true})); rev["oidc_identities"] != float64(1) || h.identities(u) != 0 {
		t.Fatalf("revoked = %v, identities = %d", rev, h.identities(u))
	}
}

// Finding 6: an administrator's session of any age must not leave behind an
// administrator, an account with a known password or an invite; nor an
// existing account made into as much, by enabling it, exempting it from the
// second factor or giving it more access.
func TestAdminCredentialsNeedFreshLogin(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	admin := h.user("root", "admin")
	u := h.user("fay", "user", store.Grant{Path: "fay", Permission: "read"})
	// w is an account whose password someone else may know, and idle one
	// that was disabled for that reason.
	w := h.user("wes", "user", store.Grant{Path: "wes", Permission: "read"})
	idle := h.user("idle", "user", store.Grant{Path: "idle", Permission: "read"})
	off, err := h.store.CreateUser(ctx, "gone", mustHash(t, testPassword), "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	disabled := true
	for _, id := range []int64{off.ID, idle.ID} {
		if err := h.store.UpdateUser(ctx, id, store.UserUpdate{Disabled: &disabled}); err != nil {
			t.Fatal(err)
		}
	}
	type call struct {
		method, path string
		body         any
	}
	grant := func(path, perm string) map[string]string { return map[string]string{"path": path, "permission": perm} }
	grants := "/api/admin/users/" + itoa(w.ID) + "/grants"
	calls := []call{
		{"POST", "/api/admin/invites", map[string]any{"role": "admin"}},
		{"POST", "/api/admin/invites", map[string]any{"role": "user", "grant_path": "/", "grant_perm": "write"}},
		{"POST", "/api/admin/users", map[string]any{"username": "newadmin", "role": "admin"}},
		{"POST", "/api/admin/users", map[string]any{"username": "newuser", "password": "chosen by the admin", "role": "user"}},
		{"PATCH", "/api/admin/users/" + itoa(u.ID), map[string]any{"role": "admin"}},
		{"PATCH", "/api/admin/users/" + itoa(off.ID), map[string]any{"disabled": false}},
		// An account that is not an administrator, made to give as much.
		{"PATCH", "/api/admin/users/" + itoa(idle.ID), map[string]any{"disabled": false}},
		{"PATCH", "/api/admin/users/" + itoa(w.ID), map[string]any{"mfa_exempt": true}},
		{"PUT", grants, []map[string]string{grant("wes", "write")}},                          // read raised to write
		{"PUT", grants, []map[string]string{grant("wes", "write"), grant("shared", "read")}}, // one more path
		{"PUT", grants, []map[string]string{grant("/", "write")}},                            // everything
	}
	stale := h.sessionBy(admin, time.Hour, "password")
	for _, c := range calls {
		rec := stale.do(c.method, c.path, c.body)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "reauth_required") {
			t.Errorf("%s %s %v from an old session: %d %s", c.method, c.path, c.body, rec.Code, rec.Body.String())
		}
	}
	if invs, _ := h.store.Invites(ctx); len(invs) != 0 {
		t.Fatalf("invites made: %d", len(invs))
	}
	if n, _ := h.store.CountAdmins(ctx); n != 1 {
		t.Fatalf("admins = %d", n)
	}
	wGrants := func() []store.Grant {
		t.Helper()
		gs, err := h.store.Grants(ctx, w.ID)
		if err != nil {
			t.Fatal(err)
		}
		return gs
	}
	if gs := wGrants(); len(gs) != 1 || gs[0] != (store.Grant{Path: "wes", Permission: "read"}) {
		t.Fatalf("grants changed from an old session: %v", gs)
	}
	if got, _ := h.store.UserByID(ctx, w.ID); got.MFAExempt {
		t.Fatal("exempted from an old session")
	}
	if got, _ := h.store.UserByID(ctx, idle.ID); !got.Disabled {
		t.Fatal("enabled from an old session")
	}
	// What makes no credential and no administrator is not held back.
	expect(t, stale.do("POST", "/api/admin/users", map[string]any{"username": "nologin", "role": "user"}), 200)
	expect(t, stale.do("PATCH", "/api/admin/users/"+itoa(u.ID), map[string]any{"role": "user", "quota_bytes": 5, "disabled": false}), 200)
	expect(t, stale.do("PATCH", "/api/admin/users/"+itoa(admin.ID), map[string]any{"role": "admin", "quota_bytes": 0, "disabled": false}), 200)
	// Nor are grants that stay as they are, or what leaves an account as it is.
	expect(t, stale.do("PUT", grants, []map[string]string{grant("wes", "read")}), 200)
	expect(t, stale.do("PATCH", "/api/admin/users/"+itoa(w.ID), map[string]any{"mfa_exempt": false, "disabled": false}), 200)

	fresh := h.sessionBy(admin, time.Minute, "password")
	for _, c := range calls {
		expect(t, fresh.do(c.method, c.path, c.body), 200)
	}
	if got, _ := h.store.UserByID(ctx, w.ID); !got.MFAExempt {
		t.Fatal("a recent login did not exempt the account")
	}

	// Taking away is for any session: narrower grants, less than write, no
	// exemption, a disabled account.
	for _, to := range [][]map[string]string{
		{grant("wes", "write"), grant("shared/docs", "read")},
		{grant("wes/sub", "read")},
		{},
	} {
		expect(t, stale.do("PUT", grants, to), 200)
		if gs := wGrants(); len(gs) != len(to) {
			t.Fatalf("grants = %v, want %v", gs, to)
		}
	}
	expect(t, stale.do("PATCH", "/api/admin/users/"+itoa(w.ID), map[string]any{"mfa_exempt": false}), 200)
	expect(t, stale.do("PATCH", "/api/admin/users/"+itoa(idle.ID), map[string]any{"disabled": true}), 200)
	// And giving back what was taken is giving again.
	expectCode(t, stale.do("PUT", grants, []map[string]string{grant("wes/sub", "read")}), 401, "reauth_required")
}

func TestGrantsWiden(t *testing.T) {
	g := func(path, perm string) store.Grant { return store.Grant{Path: path, Permission: perm} }
	for _, c := range []struct {
		name          string
		before, after []store.Grant
		want          bool
	}{
		{"the same", []store.Grant{g("a", "read")}, []store.Grant{g("a", "read")}, false},
		{"none left", []store.Grant{g("a", "write")}, nil, false},
		{"a folder of it", []store.Grant{g("a", "write")}, []store.Grant{g("a/b", "write"), g("a/c", "read")}, false},
		{"write to read", []store.Grant{g("a", "write")}, []store.Grant{g("a", "read")}, false},
		{"within everything", []store.Grant{g("", "read")}, []store.Grant{g("a", "read")}, false},
		{"covered by another grant", []store.Grant{g("a", "read"), g("", "write")}, []store.Grant{g("a", "write")}, false},
		{"the first grant", nil, []store.Grant{g("a", "read")}, true},
		{"read to write", []store.Grant{g("a", "read")}, []store.Grant{g("a", "write")}, true},
		{"write below read", []store.Grant{g("a", "read")}, []store.Grant{g("a/b", "write")}, true},
		{"another path", []store.Grant{g("a", "write")}, []store.Grant{g("a", "write"), g("b", "read")}, true},
		{"the folder above", []store.Grant{g("a/b", "write")}, []store.Grant{g("a", "read")}, true},
		{"a name it starts with", []store.Grant{g("a", "write")}, []store.Grant{g("ab", "read")}, true},
		{"everything", []store.Grant{g("a", "write")}, []store.Grant{g("", "write")}, true},
	} {
		if got := grantsWiden(c.before, c.after); got != c.want {
			t.Errorf("%s: grantsWiden(%v, %v) = %v", c.name, c.before, c.after, got)
		}
	}
}

// Finding 7: an invite stands on the administrator who made it.
func TestInvitesEndWithTheirCreator(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	root := h.user("root", "admin")
	a := h.sessionBy(root, time.Minute, "password")
	accept := func(token, name string) *httptest.ResponseRecorder {
		return h.app().do("POST", "/api/auth/invite/accept", map[string]string{"token": token, "username": name, "password": testPassword})
	}
	// rogue is an administrator who leaves an admin invite behind.
	rogue := func(name string) (*store.User, string) {
		t.Helper()
		u := h.user(name, "admin")
		rec := h.sessionBy(u, time.Minute, "password").do("POST", "/api/admin/invites", map[string]any{"role": "admin"})
		expect(t, rec, 200)
		url := decode[map[string]any](t, rec)["url"].(string)
		return u, url[strings.LastIndex(url, "/")+1:]
	}
	pending := func() int {
		t.Helper()
		invs, err := h.store.Invites(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(invs)
	}

	for name, end := range map[string]func(u *store.User) *httptest.ResponseRecorder{
		"demoted": func(u *store.User) *httptest.ResponseRecorder {
			return a.do("PATCH", "/api/admin/users/"+itoa(u.ID), map[string]any{"role": "user"})
		},
		"disabled": func(u *store.User) *httptest.ResponseRecorder {
			return a.do("PATCH", "/api/admin/users/"+itoa(u.ID), map[string]any{"disabled": true})
		},
		"deleted": func(u *store.User) *httptest.ResponseRecorder {
			return a.do("DELETE", "/api/admin/users/"+itoa(u.ID), nil)
		},
	} {
		u, token := rogue(name)
		expect(t, h.app().do("GET", "/api/auth/invite?token="+token, nil), 200)
		expect(t, end(u), 200)
		if n := pending(); n != 0 {
			t.Errorf("%s: %d invites left", name, n)
		}
		expect(t, h.app().do("GET", "/api/auth/invite?token="+token, nil), 404)
		expect(t, accept(token, "planted-"+name), 404)
		if _, err := h.store.UserByName(ctx, "planted-"+name); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: the invite made an account: %v", name, err)
		}
	}
	if got := h.lastAudit("admin.user_update")["revoked"].(map[string]any); got["invites"] != float64(1) {
		t.Fatalf("audit = %v", got)
	}
	if got := h.lastAudit("admin.user_delete"); got["invites"] != float64(1) {
		t.Fatalf("audit of the deletion = %v", got)
	}

	// An invite that is still there when its creator no longer may invite
	// (changed past the handlers, or left by an older version) is refused
	// when it is redeemed.
	u, token := rogue("left")
	role := "user"
	if err := h.store.UpdateUser(ctx, u.ID, store.UserUpdate{Role: &role}); err != nil {
		t.Fatal(err)
	}
	inv, err := h.store.Invites(ctx)
	if err != nil || len(inv) != 1 {
		t.Fatalf("invites = %v, %v", inv, err)
	}
	expect(t, accept(token, "planted-left"), 404)
	if _, err := h.store.AcceptInvite(ctx, inv[0].ID, "planted-left", mustHash(t, testPassword), time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("AcceptInvite after the creator was demoted = %v", err)
	}
	// One whose creator stands is redeemed as before.
	_, token = rogue("stays")
	expect(t, accept(token, "invited"), 200)
}

// Disabling an account ends what would work again when it is enabled.
func TestDisableRevokesTokens(t *testing.T) {
	h := newHarness(t)
	admin := h.user("root", "admin")
	u := h.user("hal", "user", store.Grant{Path: "hal", Permission: "read"})
	write(t, h.root, "hal/a.txt", "a")
	tok := mintToken(t, h.login("hal"))
	a := h.sessionBy(admin, time.Hour, "password")
	rec := a.do("PATCH", "/api/admin/users/"+itoa(u.ID), map[string]any{"disabled": true})
	if rev := revoked(t, rec); rev["tokens"] != float64(1) || rev["sessions"] != float64(1) {
		t.Fatalf("revoked = %v", rev)
	}
	// Enabling takes a recent login, which disabling does not.
	a = h.sessionBy(admin, time.Minute, "password")
	expect(t, a.do("PATCH", "/api/admin/users/"+itoa(u.ID), map[string]any{"disabled": false}), 200)
	expectCode(t, h.tokenClient(tok).do("GET", "/api/files?path=hal", nil), 401, "invalid_token")
}

// Share links and webhooks are counted by a recovery, and ended when asked.
func TestRecoveryCountsSharesAndWebhooks(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("ida", "user", store.Grant{Path: "ida", Permission: "write"})
	now := time.Now()
	for i, exp := range []time.Time{now.Add(time.Hour), now.Add(-time.Hour)} {
		if err := h.store.CreateShare(ctx, &store.Share{TokenHash: []byte{byte(i)}, OwnerID: u.ID, Path: "ida", IsDir: true,
			Kind: "download", ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.store.CreateWebhook(ctx, &store.Webhook{UserID: u.ID, Name: "hook", URL: "https://example.test/h",
		Secret: []byte("s"), Events: []string{"file.uploaded"}}); err != nil {
		t.Fatal(err)
	}
	rev, err := h.store.Recover(ctx, u.ID, store.Recovery{Revoke: store.RevokeAccess}, now)
	if err != nil {
		t.Fatal(err)
	}
	if rev.SharesLeft != 1 || rev.WebhooksLeft != 1 || rev.Shares != 0 || rev.Webhooks != 0 || rev.NoLogin {
		t.Fatalf("revoked = %+v", rev)
	}
	rv := store.RevokeAccess
	rv.Shares, rv.Webhooks = true, true
	if rev, err = h.store.Recover(ctx, u.ID, store.Recovery{Revoke: rv}, now); err != nil {
		t.Fatal(err)
	}
	if rev.Shares != 1 || rev.Webhooks != 1 || rev.SharesLeft != 0 || rev.WebhooksLeft != 0 {
		t.Fatalf("revoked = %+v", rev)
	}
	if hooks, _ := h.store.WebhooksFor(ctx, u.ID, "file.uploaded"); len(hooks) != 0 {
		t.Fatalf("webhooks still enabled: %d", len(hooks))
	}
	if _, err := h.store.Recover(ctx, u.ID+1000, store.Recovery{Revoke: store.RevokeAccess}, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Recover for nobody = %v", err)
	}
}
