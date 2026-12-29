package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func ValidUsername(u string) bool { return usernameRe.MatchString(u) }

// handleHealth reports whether the server can reach its database. It is used
// by the updater after a restart and reveals nothing else.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		httpx.JSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAuthConfig(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, http.StatusOK, map[string]any{
		"oidc":         s.oidc.Providers(),
		"share_origin": s.cfg.ShareOrigin,
	})
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(d.Seconds())+1))
	httpx.ErrorCode(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, try again later")
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	now := time.Now()
	// Checked before the name becomes a rate-limit key: the keys are kept for
	// an hour, so megabyte-long names would otherwise pin memory.
	if len(req.Username) > 64 {
		req.Username = "" // no such user; the attempt still counts against the IP
	}
	// Hard backoff per IP and per IP+account. The account-wide limit is soft
	// (short cap) so that failures from elsewhere cannot lock the owner out.
	ip := s.loginBackoff.Slot("ip:" + httpx.LimitKey(ctx))
	pair := s.loginBackoff.Slot("ipuser:" + httpx.LimitKey(ctx) + "|" + strings.ToLower(req.Username))
	account := s.accountBackoff.Slot("user:" + strings.ToLower(req.Username))
	if d := auth.Reserve(now, ip, pair, account); d > 0 {
		retryAfter(w, d)
		return
	}
	if len(req.Password) > auth.MaxPasswordLen {
		httpx.Error(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	user, err := s.store.UserByName(ctx, req.Username)
	ok := false
	switch {
	case err == nil && !user.Disabled:
		ok = auth.VerifyPassword(user.PasswordHash, req.Password)
	case err == nil || errors.Is(err, store.ErrNotFound):
		auth.VerifyDummy(req.Password) // equalize timing for unknown/disabled users
	default:
		ip.Refund()
		pair.Refund()
		account.Refund()
		httpx.InternalError(w, r, err)
		return
	}
	if !ok {
		n := account.Failures()
		s.audit.LogUser(ctx, nil, audit.LoginFailed, req.Username, nil)
		if n%10 == 0 {
			slog.WarnContext(ctx, "login failure burst", "username", req.Username, "failures", n, "ip", httpx.IP(ctx))
			s.audit.LogUser(ctx, nil, audit.LoginBurst, req.Username, map[string]any{"failures": n})
		}
		httpx.Error(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	ip.Refund()
	account.Refund()
	pair.Reset()
	totp, keys, err := s.secondFactors(ctx, user)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	if totp || keys > 0 {
		httpx.JSON(w, http.StatusOK, map[string]any{"mfa_required": true, "token": s.pending.add(user, "password"),
			"totp": totp, "webauthn": keys > 0})
		return
	}
	if s.startSession(w, r, user, "password", false) {
		s.audit.LogUser(ctx, &user.ID, audit.LoginOK, user.Username, map[string]any{"method": "password"})
		httpx.OK(w)
	}
}

// startSession creates a session (replacing any presented in r) for user,
// who has just logged in, writing the response on failure. user must be as
// it was read before the password, identity or key was checked: the login
// stands on the account as it was then (see sessionStarted).
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user *store.User, method string, mfa bool) bool {
	return s.startSessionAt(w, r, user.ID, user.AuthEpoch, method, mfa)
}

// startSessionAt is startSession for a login that began at epoch, the user's
// AuthEpoch then.
func (s *Server) startSessionAt(w http.ResponseWriter, r *http.Request, userID, epoch int64, method string, mfa bool) bool {
	_, err := s.sessions.Create(r.Context(), w, r, userID, epoch, method, mfa, httpx.IP(r.Context()))
	return sessionStarted(w, r, err)
}

// sessionStarted writes the response for a session that could not be
// started. A login that was under way while access to the account was taken
// back (the password changed, a reset, "log out everywhere") gets no
// session: it is told to start again, with what is valid now.
func sessionStarted(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, auth.ErrLoginExpired):
		httpx.ErrorCode(w, http.StatusUnauthorized, "login_expired", "login expired, start again")
	case err != nil:
		httpx.InternalError(w, r, err)
	default:
		return true
	}
	return false
}

// sessionEnded reports whether err says that the session of a request ended
// while the request was being served (store.ErrSessionEnded), and answers the
// request if so: as the next one on that session will be answered. What the
// request was going to leave behind has not been stored. The cookie stays:
// it may hold the session that replaced this one.
func sessionEnded(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, store.ErrSessionEnded) {
		return false
	}
	httpx.ErrorCode(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
	return true
}

// rotateSessions ends all of the user's sessions and starts a new one for
// this client, after a change in privilege or credentials.
func (s *Server) rotateSessions(w http.ResponseWriter, r *http.Request, id *httpx.Identity, mfa bool) bool {
	if _, err := s.store.DeleteUserSessions(r.Context(), id.User.ID, nil); err != nil {
		httpx.InternalError(w, r, err)
		return false
	}
	return s.renewSession(w, r, id, id.User.AuthEpoch, mfa)
}

// renewSession starts the session that replaces id's, which has ended. It
// stands on the same login (see auth.Sessions.Renew): a password change or
// an enrollment is not a new one. epoch is the user's AuthEpoch that the
// request acted under; had access been taken back meanwhile, there is no
// new session.
func (s *Server) renewSession(w http.ResponseWriter, r *http.Request, id *httpx.Identity, epoch int64, mfa bool) bool {
	_, err := s.sessions.Renew(r.Context(), w, r, id.Session, epoch, mfa, httpx.IP(r.Context()))
	return sessionStarted(w, r, err)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.sessions.Destroy(r.Context(), w, r)
	s.audit.Log(r.Context(), audit.Logout, "", nil)
	httpx.OK(w)
}

// selfRecovery is what a user's own recovery actions (a new password, "log
// out everywhere") take away: everything that stands on a login, and the
// linked login-provider identities if the user asks. Those are sign-in
// methods of their own, which someone who signs in through one may not want
// to lose with every password change; what is left is reported.
func selfRecovery(unlinkOIDC bool) store.Revoke {
	rv := store.RevokeAccess
	rv.OIDC = unlinkOIDC
	return rv
}

// handleLogoutAll is "log out everywhere": the way to throw out whoever else
// may be using the account. Ending the sessions alone would not do that, so
// API tokens, invites and logins in progress end with them.
func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UnlinkOIDC bool `json:"unlink_oidc"`
	}
	// The body is optional: the action is also a bare POST.
	if r.ContentLength != 0 && !httpx.Decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	id := httpx.IdentityFrom(ctx)
	// Logging out everywhere is for any session. Unlinking takes sign-in
	// methods away, which is not for one that may be a copy (as in
	// handleOIDCUnlink): its user may sign in through nothing else.
	if req.UnlinkOIDC && !requireFreshLoginTo(w, id, "remove a sign-in method") {
		return
	}
	if req.UnlinkOIDC && id.User.PasswordHash == "" {
		httpx.ErrorCode(w, http.StatusConflict, "last_login_method", "set a password before unlinking your only login provider")
		return
	}
	// A session that has ended meanwhile has nothing left to end, and takes
	// nothing from the account that was taken back from it.
	rev, err := s.store.Recover(ctx, id.User.ID, store.Recovery{Revoke: selfRecovery(req.UnlinkOIDC),
		BySession: id.Session.IDHash}, time.Now())
	if sessionEnded(w, err) {
		return
	} else if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	s.sessions.ClearCookie(w)
	s.audit.Log(ctx, audit.LogoutAll, "", map[string]any{"revoked": rev})
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": rev})
}

// freshLogin is how recent a login must be to change how the account is
// signed in to, or to make something that outlives the session.
const freshLogin = 15 * time.Minute

// freshSession reports a session whose user logged in within freshLogin.
// What counts is the login (AuthAt), not the session's age: a session that
// replaced another after a password change is new, the login is not.
func freshSession(sess *store.Session) bool {
	return time.Since(sess.AuthAt) <= freshLogin
}

// requireFreshLogin refuses to add a long-lived credential (TOTP, a passkey or
// security key) on an older login: a stolen session cookie must not be
// turned into a second factor or passkey that outlives it.
func requireFreshLogin(w http.ResponseWriter, id *httpx.Identity) bool {
	return requireFreshLoginTo(w, id, "add a sign-in method")
}

// requireFreshLoginTo is requireFreshLogin for what else a stolen session
// must not do: remove a sign-in method, or make an account, an administrator
// or an invite.
func requireFreshLoginTo(w http.ResponseWriter, id *httpx.Identity, what string) bool {
	if freshSession(id.Session) {
		return true
	}
	httpx.ErrorCode(w, http.StatusUnauthorized, "reauth_required",
		"for your security, log out and log in again to "+what)
	return false
}

// mayEnrollFirstFactor refuses to give an account that has a password its
// first second factor in a session that was started through a login provider
// alone. After the factors were reset, or before any was set up, whoever
// holds a linked identity could otherwise enroll their own and lock the
// owner out; the password has to be shown as well. (An account without a
// password has only its login provider to go by.)
func (s *Server) mayEnrollFirstFactor(w http.ResponseWriter, r *http.Request, id *httpx.Identity) bool {
	if id.Session.AuthMethod != "oidc" || id.User.PasswordHash == "" {
		return true
	}
	totp, keys, err := s.secondFactors(r.Context(), id.User)
	if err != nil {
		httpx.InternalError(w, r, err)
		return false
	}
	if totp || keys > 0 {
		return true
	}
	httpx.ErrorCode(w, http.StatusForbidden, "password_login_required",
		"log out and log in with your password to set up two-factor authentication")
	return false
}

// OIDC

// Invites
