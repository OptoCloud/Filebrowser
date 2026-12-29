package server

import (
	"bytes"
	"net/http"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	id := httpx.IdentityFrom(r.Context())
	idents, err := s.store.OIDCIdentities(r.Context(), id.User.ID)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	keys, err := s.store.WebAuthnCredentials(r.Context(), id.User.ID)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	resp := map[string]any{
		"user":           id.User,
		"grants":         id.Access.Grants,
		"can_write":      id.Access.CanWrite(),
		"totp_enabled":   id.User.TOTPEnabled(),
		"webauthn_count": len(keys),
		"mfa_enabled":    id.User.TOTPEnabled() || len(keys) > 0,
		"totp_required":  requiresTOTP(id),
		"restricted":     s.isRestricted(id),
		// The password was chosen by someone else: nothing else works until it is replaced.
		"must_change_password": id.User.MustChangePassword,
		"session_binding":      s.cfg.Session.Binding && id.User.SessionBinding,
		"session_binding_off":  !s.cfg.Session.Binding, // turned off for everyone
		"has_password":         id.User.PasswordHash != "",
		"oidc":                 idents,
		"providers":            s.oidc.Providers(),
		"share_origin":         s.cfg.ShareOrigin,
	}
	// Whether earlier versions of files can be asked for.
	resp["snapshots"] = len(s.snapshots()) > 0
	if s.r2 != nil {
		// Files from this size go through the upload bucket.
		resp["r2_threshold"], resp["r2_max_bytes"] = s.cfg.R2.Threshold, s.r2.MaxBytes(id)
	}
	if id.User.QuotaBytes > 0 {
		if used, err := s.files.Usage(r.Context(), id.User); err == nil {
			resp["usage_bytes"] = used
		}
	}
	httpx.JSON(w, http.StatusOK, resp)
}

// handleSessionBinding turns the binding of the user's sessions to their
// browser and network on or off.
func (s *Server) handleSessionBinding(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	id := httpx.IdentityFrom(r.Context())
	// Turning a protection off is not for a session that may be a copy.
	if !req.Enabled && !requireFreshLogin(w, id) {
		return
	}
	if err := s.store.SetSessionBinding(r.Context(), id.User.ID, req.Enabled); err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	s.audit.Log(r.Context(), audit.SessionMoved, id.User.Username, map[string]any{"binding": req.Enabled})
	httpx.OK(w)
}

// handleChangePassword sets a new password. It is also how a user takes the
// account back from someone who knows the old one, so it ends what that
// person may hold: every session (this client gets a new one), API tokens,
// invites, logins in progress and, if asked, linked login-provider identities.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		Code    string `json:"code"`
		New     string `json:"new"`
		// UnlinkOIDC also unlinks the login-provider identities.
		UnlinkOIDC bool `json:"unlink_oidc"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	id := httpx.IdentityFrom(ctx)
	totp, keys, err := s.secondFactors(ctx, id.User)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	guess := s.loginBackoff.Slot(userKey("pw", id.User.ID))
	if d := auth.Reserve(time.Now(), guess); d > 0 {
		retryAfter(w, d)
		return
	}
	first := id.User.PasswordHash == ""
	if !first && !auth.VerifyPassword(id.User.PasswordHash, req.Current) {
		httpx.Error(w, http.StatusUnauthorized, "current password is wrong")
		return
	}
	// The password is one factor of two. On an account with a second factor
	// the old password alone does not replace it, or a copied session and a
	// known password would be enough to take the account from its owner: it
	// takes the second factor as well, shown at a recent login or as a code
	// now. A first password (OIDC-only account) is a new long-lived
	// credential: it takes a code, or a recent login where there is none.
	recent := freshSession(id.Session) && id.Session.MFA
	reauth := func(what string) {
		guess.Refund() // nothing was guessed
		httpx.ErrorCode(w, http.StatusUnauthorized, "reauth_required", "for your security, log out and log in again to "+what)
	}
	switch {
	case totp && (first || !recent):
		if req.Code == "" {
			guess.Refund()
			httpx.ErrorCode(w, http.StatusUnauthorized, "totp_required", "enter the code from your authenticator app")
			return
		}
		if !s.verifyTOTP(r, id.User, req.Code) {
			httpx.Error(w, http.StatusUnauthorized, "invalid authenticator code")
			return
		}
	case first && time.Since(id.Session.AuthAt) > 10*time.Minute:
		reauth("set a password")
		return
	case !first && keys > 0 && !recent:
		reauth("change your password")
		return
	}
	guess.Refund()
	if err := s.passwords.Check(ctx, req.New, id.User.Username); err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	// Only if this session still stands: the account may have been taken
	// back since the request was let in (the checks above take a while), and
	// then the password that was set there is not replaced by this one.
	rev, err := s.store.Recover(ctx, id.User.ID, store.Recovery{Password: &hash, Revoke: selfRecovery(req.UnlinkOIDC),
		BySession: id.Session.IDHash}, time.Now())
	if sessionEnded(w, err) {
		return
	} else if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	if !s.renewSession(w, r, id, rev.AuthEpoch, id.Session.MFA) {
		return
	}
	s.audit.Log(ctx, audit.PasswordChanged, id.User.Username, map[string]any{"revoked": rev})
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": rev})
}

type sessionView struct {
	ID string `json:"id"`
	*store.Session
	Current  bool   `json:"current"`
	Username string `json:"username,omitempty"`
}

func (s *Server) handleMySessions(w http.ResponseWriter, r *http.Request) {
	id := httpx.IdentityFrom(r.Context())
	list, err := s.store.UserSessions(r.Context(), id.User.ID)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	out := make([]sessionView, 0, len(list))
	for _, sess := range list {
		out = append(out, sessionView{ID: auth.PublicID(sess.IDHash), Session: sess,
			Current: bytes.Equal(sess.IDHash, id.Session.IDHash)})
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteMySession(w http.ResponseWriter, r *http.Request) {
	id := httpx.IdentityFrom(r.Context())
	hash, err := auth.ParsePublicID(r.PathValue("id"))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	if err := s.store.DeleteUserSession(r.Context(), id.User.ID, hash); err != nil {
		httpx.FileError(w, r, err)
		return
	}
	httpx.OK(w)
}
