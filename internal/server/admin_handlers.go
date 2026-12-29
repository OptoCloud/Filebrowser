package server

import (
	"bytes"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

type userView struct {
	*store.User
	TOTPEnabled   bool          `json:"totp_enabled"`
	WebAuthnCount int           `json:"webauthn_count"`
	HasPassword   bool          `json:"has_password"`
	Grants        []store.Grant `json:"grants"`
}

// targetUser loads the user named by the {id} path value.
func (s *Server) targetUser(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	uid, ok := parseID(w, r)
	if !ok {
		return nil, false
	}
	u, err := s.store.UserByID(r.Context(), uid)
	if err != nil {
		httpx.FileError(w, r, err)
		return nil, false
	}
	return u, true
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	keys, err := s.store.CountWebAuthn(ctx)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		g, err := s.store.Grants(ctx, u.ID)
		if err != nil {
			httpx.InternalError(w, r, err)
			return
		}
		out = append(out, userView{User: u, TOTPEnabled: u.TOTPEnabled(), WebAuthnCount: keys[u.ID],
			HasPassword: u.PasswordHash != "", Grants: g})
	}
	httpx.JSON(w, http.StatusOK, out)
}

const errAdminExempt = "admins always need two-factor authentication; only other users can be exempted"

// What an administrator's session can leave behind that outlives it: an
// account with a password the maker knows, an administrator, an invite. An
// account that exists already comes to the same when it is enabled again,
// let in without a second factor or given more access: whoever knows its
// password then has what a new account would give them. Like a user's own
// sign-in methods, these are not for a session that may be a copy, so they
// take a recent login (see requireFreshLogin). Taking away (disabling,
// demoting, narrowing grants, ending an exemption) is for any session.
const (
	freshToMakeAccount = "create an account that can log in"
	freshToMakeAdmin   = "make an administrator"
	freshToInvite      = "create an invite"
	freshToReset       = "remove a user's sign-in methods"
	freshToEnable      = "enable an account"
	freshToExempt      = "exempt an account from two-factor authentication"
	freshToGrant       = "give an account more access"
	freshToRelease     = "release a link name"
)

func validRole(r string) bool { return r == "admin" || r == "user" }

func cleanGrants(in []store.Grant) ([]store.Grant, bool) {
	out := make([]store.Grant, 0, len(in))
	for _, g := range in {
		p, ok := validGrantPath(g.Path)
		if !ok || (g.Permission != "read" && g.Permission != "write") {
			return nil, false
		}
		out = append(out, store.Grant{Path: p, Permission: g.Permission})
	}
	return out, true
}

// grantsWiden reports whether the grants after give access that those before
// do not: a path that none of them covers, or write where there was read.
func grantsWiden(before, after []store.Grant) bool {
	return slices.ContainsFunc(after, func(g store.Grant) bool {
		return !slices.ContainsFunc(before, func(b store.Grant) bool {
			return files.Within(g.Path, b.Path) && (b.Permission == "write" || g.Permission == "read")
		})
	})
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username   string        `json:"username"`
		Password   string        `json:"password"`
		Role       string        `json:"role"`
		QuotaBytes int64         `json:"quota_bytes"`
		Grants     []store.Grant `json:"grants"`
		MFAExempt  bool          `json:"mfa_exempt"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	if !ValidUsername(req.Username) {
		httpx.Error(w, http.StatusBadRequest, "invalid username")
		return
	}
	if req.Role == "" {
		req.Role = "user"
	}
	if !validRole(req.Role) || req.QuotaBytes < 0 {
		httpx.Error(w, http.StatusBadRequest, "invalid role or quota")
		return
	}
	if req.MFAExempt && req.Role == "admin" {
		httpx.Error(w, http.StatusBadRequest, errAdminExempt)
		return
	}
	grants, ok := cleanGrants(req.Grants)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "invalid grants")
		return
	}
	me := httpx.IdentityFrom(r.Context())
	if req.Role == "admin" && !requireFreshLoginTo(w, me, freshToMakeAdmin) ||
		req.Role != "admin" && req.Password != "" && !requireFreshLoginTo(w, me, freshToMakeAccount) {
		return
	}
	hash, mustChange := "", false
	if req.Password != "" {
		if err := s.passwords.Check(r.Context(), req.Password, req.Username); err != nil {
			httpx.Error(w, http.StatusBadRequest, err.Error())
			return
		}
		var err error
		if hash, err = auth.HashPassword(req.Password); err != nil {
			httpx.InternalError(w, r, err)
			return
		}
		mustChange = true // the administrator knows this password
	}
	ctx := r.Context()
	u, err := s.store.CreateUser(ctx, req.Username, hash, req.Role, req.QuotaBytes)
	if errors.Is(err, store.ErrConflict) {
		httpx.Error(w, http.StatusConflict, "username is taken")
		return
	} else if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	if err := s.store.SetGrants(ctx, u.ID, grants); err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	if mustChange {
		if err := s.store.SetPassword(ctx, u.ID, hash, true); err != nil {
			httpx.InternalError(w, r, err)
			return
		}
		u.MustChangePassword = true
	}
	if req.MFAExempt {
		if err := s.store.UpdateUser(ctx, u.ID, store.UserUpdate{MFAExempt: &req.MFAExempt}); err != nil {
			httpx.InternalError(w, r, err)
			return
		}
		u.MFAExempt = true
	}
	s.audit.Log(ctx, audit.AdminUserCreate, u.Username, map[string]any{"role": u.Role, "grants": grants, "mfa_exempt": u.MFAExempt})
	httpx.JSON(w, http.StatusOK, userView{User: u, Grants: grants, HasPassword: hash != ""})
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role       *string `json:"role"`
		QuotaBytes *int64  `json:"quota_bytes"`
		Disabled   *bool   `json:"disabled"`
		MFAExempt  *bool   `json:"mfa_exempt"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	target, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	uid := target.ID
	ctx := r.Context()
	me := httpx.IdentityFrom(ctx)
	if (req.Role != nil && !validRole(*req.Role)) || (req.QuotaBytes != nil && *req.QuotaBytes < 0) {
		httpx.Error(w, http.StatusBadRequest, "invalid role or quota")
		return
	}
	// Admins always need a second factor; promoting an exempt user ends the exemption.
	willBeAdmin := target.IsAdmin() && (req.Role == nil || *req.Role == "admin") || req.Role != nil && *req.Role == "admin"
	if req.MFAExempt != nil && *req.MFAExempt && willBeAdmin {
		httpx.Error(w, http.StatusBadRequest, errAdminExempt)
		return
	}
	if willBeAdmin && target.MFAExempt && req.MFAExempt == nil {
		off := false
		req.MFAExempt = &off
	}
	demote := req.Role != nil && *req.Role != "admin" && target.IsAdmin()
	disable := req.Disabled != nil && *req.Disabled && !target.Disabled
	if (demote || disable) && target.IsAdmin() {
		if uid == me.User.ID {
			httpx.Error(w, http.StatusBadRequest, "you cannot demote or disable yourself")
			return
		}
		if n, err := s.store.CountAdmins(ctx); err != nil || n <= 1 {
			httpx.Error(w, http.StatusBadRequest, "cannot remove the last admin")
			return
		}
	}
	// One more administrator who can log in (a promotion, or a disabled
	// administrator enabled again), one more account that can (any other
	// that is enabled again), or one that no longer needs a second factor to.
	promote := willBeAdmin && !target.IsAdmin()
	enable := req.Disabled != nil && !*req.Disabled && target.Disabled
	exempt := req.MFAExempt != nil && *req.MFAExempt && !target.MFAExempt
	fresh := ""
	switch {
	case promote || enable && willBeAdmin:
		fresh = freshToMakeAdmin
	case enable:
		fresh = freshToEnable
	case exempt:
		fresh = freshToExempt
	}
	if fresh != "" && !requireFreshLoginTo(w, me, fresh) {
		return
	}
	// Privilege changes end existing sessions. A user who is disabled, or no
	// longer an administrator, also loses what they made that would let
	// them, or someone they gave it to, back in: the invites nobody has
	// redeemed and, when disabled, the API tokens (which would otherwise
	// work again the moment the account is enabled).
	rec := store.Recovery{Update: &store.UserUpdate{Role: req.Role, QuotaBytes: req.QuotaBytes, Disabled: req.Disabled, MFAExempt: req.MFAExempt}}
	rec.Sessions = (req.Role != nil && *req.Role != target.Role) || disable
	rec.Invites = demote || disable
	rec.Tokens = disable
	rev, err := s.store.Recover(ctx, uid, rec, time.Now())
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	s.files.InvalidateUsage(uid)
	s.audit.Log(ctx, audit.AdminUserUpdate, target.Username, map[string]any{"role": req.Role, "quota_bytes": req.QuotaBytes,
		"disabled": req.Disabled, "mfa_exempt": req.MFAExempt, "revoked": rev})
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": rev})
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	target, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	uid := target.ID
	ctx := r.Context()
	me := httpx.IdentityFrom(ctx)
	if uid == me.User.ID {
		httpx.Error(w, http.StatusBadRequest, "you cannot delete yourself")
		return
	}
	if target.IsAdmin() {
		if n, err := s.store.CountAdmins(ctx); err != nil || n <= 1 {
			httpx.Error(w, http.StatusBadRequest, "cannot remove the last admin")
			return
		}
	}
	// Purge the user's trash first; its DB rows cascade with the user.
	if err := s.files.PurgeAll(ctx, uid); err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	// The invites the user made go with them (see store.DeleteUser).
	invites, err := s.store.DeleteUser(ctx, uid)
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	s.audit.Log(ctx, audit.AdminUserDelete, target.Username, map[string]any{"invites": invites})
	httpx.OK(w)
}

func (s *Server) handleAdminSetGrants(w http.ResponseWriter, r *http.Request) {
	var req []store.Grant
	if !httpx.Decode(w, r, &req) {
		return
	}
	target, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	uid := target.ID
	grants, ok := cleanGrants(req)
	if !ok {
		httpx.Error(w, http.StatusBadRequest, "invalid grants")
		return
	}
	ctx := r.Context()
	before, err := s.store.Grants(ctx, uid)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	if grantsWiden(before, grants) && !requireFreshLoginTo(w, httpx.IdentityFrom(ctx), freshToGrant) {
		return
	}
	if err := s.store.SetGrants(ctx, uid, grants); err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	// Gaining write access raises the TOTP requirement: rotate sessions.
	hadWrite, hasWrite := false, false
	for _, g := range before {
		hadWrite = hadWrite || g.Permission == "write"
	}
	for _, g := range grants {
		hasWrite = hasWrite || g.Permission == "write"
	}
	totp, keys, err := s.secondFactors(ctx, target)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	if hasWrite && !hadWrite && !totp && keys == 0 {
		if _, err := s.store.DeleteUserSessions(ctx, uid, nil); err != nil {
			httpx.InternalError(w, r, err)
			return
		}
	}
	s.files.InvalidateUsage(uid)
	s.audit.Log(ctx, audit.AdminGrants, target.Username, map[string]any{"before": before, "after": grants})
	httpx.OK(w)
}

// handleAdminResetTOTP is the administrator's recovery of an account whose
// second factor is lost or no longer trusted. It removes TOTP and every key,
// and with them every other way in that does not take the password: sessions,
// API tokens, linked login-provider identities, invites and logins in
// progress. Otherwise a linked identity would log straight in to the account
// that now has no second factor. Share links and webhooks stay unless asked.
func (s *Server) handleAdminResetTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RevokeShares    bool `json:"revoke_shares"`
		DisableWebhooks bool `json:"disable_webhooks"`
	}
	if r.ContentLength != 0 && !httpx.Decode(w, r, &req) {
		return
	}
	target, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if !requireFreshLoginTo(w, httpx.IdentityFrom(ctx), freshToReset) {
		return
	}
	rv := store.RevokeAccess
	rv.SecondFactors, rv.OIDC, rv.Shares, rv.Webhooks = true, true, req.RevokeShares, req.DisableWebhooks
	rev, err := s.store.Recover(ctx, target.ID, store.Recovery{Revoke: rv}, time.Now())
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	if req.DisableWebhooks {
		s.hooks.ForgetUser(target.ID) // what still waits for the disabled hooks is not sent
	}
	s.audit.Log(ctx, audit.AdminResetTOTP, target.Username, map[string]any{"revoked": rev})
	httpx.JSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": rev})
}

// handleAdminUserOIDC lists the login-provider identities linked to a user.
// Only the user sees them otherwise, and an identity someone else linked to
// the account is a way in that no password change removes.
func (s *Server) handleAdminUserOIDC(w http.ResponseWriter, r *http.Request) {
	target, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	idents, err := s.store.OIDCIdentities(r.Context(), target.ID)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	if idents == nil {
		idents = []store.OIDCIdentity{}
	}
	httpx.JSON(w, http.StatusOK, idents)
}

// handleAdminUnlinkOIDC unlinks one identity of a user, or all of them. An
// administrator may leave an account with no way to log in (the user's own
// unlinking may not); the answer says when that happened.
func (s *Server) handleAdminUnlinkOIDC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
		All     bool   `json:"all"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	target, ok := s.targetUser(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if !requireFreshLoginTo(w, httpx.IdentityFrom(ctx), freshToReset) {
		return
	}
	if req.All == (req.Issuer != "" || req.Subject != "") {
		httpx.Error(w, http.StatusBadRequest, "name an issuer and subject, or all")
		return
	}
	details := map[string]any{}
	if req.All {
		// Which sessions came from which identity is not recorded: they all end.
		rev, err := s.store.Recover(ctx, target.ID, store.Recovery{Revoke: store.Revoke{Sessions: true, OIDC: true}}, time.Now())
		if err != nil {
			httpx.FileError(w, r, err)
			return
		}
		details["oidc_identities"], details["sessions"] = rev.OIDC, rev.Sessions
	} else {
		ended, err := s.store.UnlinkOIDC(ctx, target.ID, req.Issuer, req.Subject, false, nil)
		if err != nil {
			httpx.FileError(w, r, err)
			return
		}
		details["issuer"], details["subject"] = req.Issuer, req.Subject
		details["oidc_identities"], details["sessions"] = 1, ended
	}
	left, err := s.store.OIDCIdentities(ctx, target.ID)
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	details["oidc_identities_left"] = len(left)
	details["no_login"] = len(left) == 0 && target.PasswordHash == ""
	s.audit.Log(ctx, audit.AdminOIDCUnlink, target.Username, details)
	details["ok"] = true
	httpx.JSON(w, http.StatusOK, details)
}

func (s *Server) handleAdminSessions(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.AllSessions(r.Context())
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	me := httpx.IdentityFrom(r.Context())
	out := make([]sessionView, 0, len(list))
	for _, x := range list {
		sess := x.Session
		out = append(out, sessionView{ID: auth.PublicID(sess.IDHash), Session: &sess, Username: x.Username,
			Current: bytes.Equal(sess.IDHash, me.Session.IDHash)})
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (s *Server) handleAdminDeleteSession(w http.ResponseWriter, r *http.Request) {
	hash, err := auth.ParsePublicID(r.PathValue("id"))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "not found")
		return
	}
	if err := s.store.DeleteSession(r.Context(), hash); err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	s.audit.Log(r.Context(), audit.AdminSessionKill, r.PathValue("id")[:12], nil)
	httpx.OK(w)
}

func (s *Server) handleAdminInvites(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Invites(r.Context())
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, list)
}

func (s *Server) handleAdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role      string  `json:"role"`
		GrantPath *string `json:"grant_path"`
		GrantPerm *string `json:"grant_perm"`
		ExpiresIn int64   `json:"expires_in"`
		MFAExempt bool    `json:"mfa_exempt"`
	}
	if !httpx.Decode(w, r, &req) {
		return
	}
	if req.Role == "" {
		req.Role = "user"
	}
	if !validRole(req.Role) {
		httpx.Error(w, http.StatusBadRequest, "invalid role")
		return
	}
	if req.MFAExempt && req.Role == "admin" {
		httpx.Error(w, http.StatusBadRequest, errAdminExempt)
		return
	}
	if (req.GrantPath == nil) != (req.GrantPerm == nil) {
		httpx.Error(w, http.StatusBadRequest, "grant_path and grant_perm go together")
		return
	}
	if req.GrantPath != nil {
		p, ok := validGrantPath(*req.GrantPath)
		if !ok || (*req.GrantPerm != "read" && *req.GrantPerm != "write") {
			httpx.Error(w, http.StatusBadRequest, "invalid grant")
			return
		}
		req.GrantPath = &p
	}
	exp := time.Duration(req.ExpiresIn) * time.Second
	if exp <= 0 || exp > 30*24*time.Hour {
		exp = 7 * 24 * time.Hour
	}
	ctx := r.Context()
	me := httpx.IdentityFrom(ctx)
	// An invite makes an account for whoever holds it, for up to 30 days.
	if !requireFreshLoginTo(w, me, freshToInvite) {
		return
	}
	token := auth.NewToken(24)
	inv := &store.Invite{TokenHash: s.keys.HashToken(token), Role: req.Role, GrantPath: req.GrantPath,
		GrantPerm: req.GrantPerm, ExpiresAt: time.Now().Add(exp).UTC(), MFAExempt: req.MFAExempt}
	// Stored only if this session still stands: an administrator who was
	// demoted or disabled meanwhile lost their invites, this one included.
	if err := s.store.CreateInviteBy(ctx, me.User.ID, me.Session.IDHash, inv); sessionEnded(w, err) {
		return
	} else if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	s.audit.Log(ctx, audit.AdminInvite, strconv.FormatInt(inv.ID, 10), map[string]any{"role": inv.Role, "grant_path": inv.GrantPath, "mfa_exempt": inv.MFAExempt})
	httpx.JSON(w, http.StatusOK, map[string]any{"invite": inv, "url": s.cfg.AppOrigin + "/invite/" + token})
}

func (s *Server) handleAdminDeleteInvite(w http.ResponseWriter, r *http.Request) {
	iid, ok := parseID(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteInvite(r.Context(), iid); err != nil {
		httpx.FileError(w, r, err)
		return
	}
	s.audit.Log(r.Context(), audit.AdminInviteDel, strconv.FormatInt(iid, 10), nil)
	httpx.OK(w)
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	uid, _ := strconv.ParseInt(q.Get("user_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if !auditActionRe.MatchString(q.Get("action")) {
		httpx.Error(w, http.StatusBadRequest, "invalid action filter")
		return
	}
	list, err := s.store.Audit(r.Context(), store.AuditQuery{BeforeID: before, Action: q.Get("action"), UserID: uid, Limit: limit})
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, list)
}

// auditActionRe matches action prefixes like "auth."
var auditActionRe = regexp.MustCompile(`^[a-z0-9_.]{0,64}$`)
