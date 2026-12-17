package server

import (
	"errors"
	"net/http"
	"net/netip"
	"regexp"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

func (s *Server) guard(spec routeSpec, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !spec.noBodyLimit {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		if spec.level == Public {
			h.ServeHTTP(w, r)
			return
		}
		// A request that carries an API token is that token's and nothing
		// else: a session cookie beside it is not looked at.
		if raw, ok := bearer(r); ok {
			if id, ok := s.authenticateToken(w, r, raw, spec); ok {
				h.ServeHTTP(w, r.WithContext(httpx.WithIdentity(r.Context(), id)))
			}
			return
		}
		id, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		if id.User.MustChangePassword && !spec.allowRestricted && !spec.passwordChange {
			httpx.ErrorCode(w, http.StatusForbidden, "password_change_required", "choose a new password first")
			return
		}
		if s.isRestricted(id) && !spec.allowRestricted {
			httpx.ErrorCode(w, http.StatusForbidden, "totp_enrollment_required", "two-factor authentication must be set up first")
			return
		}
		if spec.level == Admin && !id.User.IsAdmin() {
			httpx.Error(w, http.StatusForbidden, "forbidden")
			return
		}
		h.ServeHTTP(w, r.WithContext(httpx.WithIdentity(r.Context(), id)))
	})
}

// authenticate resolves the session; it writes 401 and returns false if none.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*httpx.Identity, bool) {
	sess, user, err := s.sessions.Lookup(r.Context(), r)
	if err != nil {
		if !errors.Is(err, auth.ErrNoSession) {
			httpx.InternalError(w, r, err)
			return nil, false
		}
		httpx.ErrorCode(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return nil, false
	}
	if s.cfg.Session.Binding && user.SessionBinding {
		if why := sessionMoved(sess, r.UserAgent(), httpx.IP(r.Context())); why != "" {
			// A session cookie in another browser or on another network is
			// most likely a copied one: it ends here.
			_ = s.store.DeleteSession(r.Context(), sess.IDHash)
			s.sessions.ClearCookie(w)
			s.audit.LogUser(r.Context(), &user.ID, audit.SessionMoved, user.Username, map[string]any{"reason": why, "from": sess.IP})
			httpx.ErrorCode(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
			return nil, false
		}
	}
	access, err := files.AccessFor(r.Context(), s.store, user)
	if err != nil {
		httpx.InternalError(w, r, err)
		return nil, false
	}
	return &httpx.Identity{User: user, Session: sess, Access: access}, true
}

// sessionMoved says why a session is being used from somewhere other than
// where it was started ("" if it is not): another browser, or another
// network. A browser is told apart by its User-Agent without the version
// numbers, so an update does not end the session; a network is the /16 of an
// IPv4 address or the /32 of an IPv6 one, so a changed address at the same
// provider usually does not either.
func sessionMoved(sess *store.Session, userAgent, ip string) string {
	if len(userAgent) > 256 {
		userAgent = userAgent[:256]
	}
	if sess.UserAgent != "" && versionless(sess.UserAgent) != versionless(userAgent) {
		return "browser"
	}
	from, err1 := netip.ParseAddr(sess.IP)
	now, err2 := netip.ParseAddr(ip)
	if err1 != nil || err2 != nil {
		return "" // not known at login, or not now
	}
	from, now = from.Unmap(), now.Unmap()
	bits := 16
	if from.Is6() {
		bits = 32
	}
	if p, err := from.Prefix(bits); err != nil || !p.Contains(now) {
		return "network"
	}
	return ""
}

var versionNumbers = regexp.MustCompile(`[0-9]+([._][0-9]+)*`)

func versionless(ua string) string { return versionNumbers.ReplaceAllString(ua, "") }

// requiresTOTP: a second factor is required for admins, and for anyone who
// can upload or create shares unless an admin exempted them.
func requiresTOTP(id *httpx.Identity) bool {
	return id.User.IsAdmin() || id.Access.CanWrite() && !id.User.MFAExempt
}

// isRestricted reports a session that may only enroll TOTP: the user needs
// a second factor but this session has not presented one.
func (s *Server) isRestricted(id *httpx.Identity) bool {
	return requiresTOTP(id) && !id.Session.MFA
}
