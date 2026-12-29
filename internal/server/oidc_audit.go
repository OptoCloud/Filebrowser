package server

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/httpx"
)

// maxAuditTarget bounds an identity (issuer and subject) in a denial's row.
const maxAuditTarget = 300

// oidcCallbackFailed records a provider callback that Callback refused. The
// address is public and its query is the client's to write, so what is kept
// is bounded: nothing for a request that carries no login this server
// started, which costs a stranger nothing to send; otherwise fixed words in
// place of the client's or the provider's text, and few rows per client.
func (s *Server) oidcCallbackFailed(ctx context.Context, err error) {
	f := auth.OIDCFailureOf(err)
	if f.Reason == auth.OIDCNoState {
		return
	}
	details := map[string]any{"error": f.Reason}
	if f.Code != "" {
		details["code"] = f.Code
	}
	if f.Provider != "" {
		details["provider"] = f.Provider
	}
	if !s.oidcDenied(ctx, nil, "", details) {
		return
	}
	// The whole error is for whoever runs the server; it may quote the provider.
	text := err.Error()
	if len(text) > 500 {
		text = strings.ToValidUTF8(text[:500], "")
	}
	slog.WarnContext(ctx, "oidc login failed", "reason", f.Reason, "provider", f.Provider, "err", text, "ip", httpx.IP(ctx))
}

// oidcDenied writes the audit row of a refused provider login, unless the
// client has had its share of them: a row is written for every refusal a
// client can cause, at no more cost to it than a request (or, for an
// identity that is not linked, a login at the provider). It reports whether
// the row was written.
func (s *Server) oidcDenied(ctx context.Context, userID *int64, target string, details map[string]any) bool {
	if !s.oidcDenyLimit.Allow(httpx.LimitKey(ctx), time.Now()) {
		return false
	}
	if len(target) > maxAuditTarget {
		// Cut on a whole character: the database takes no other text.
		target = strings.ToValidUTF8(target[:maxAuditTarget], "")
	}
	s.audit.LogUser(ctx, userID, audit.OIDCDenied, target, details)
	return true
}
