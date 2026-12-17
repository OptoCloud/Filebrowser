package server

import (
	"slices"
	"strings"
	"testing"

	"filebrowser/internal/uploads"
)

func TestRoutePolicy(t *testing.T) {
	h := newHarness(t)
	restrictedRoutes := []string{
		"GET /api/me",
		"POST /api/auth/logout",
		"POST /api/auth/totp/setup",
		"POST /api/auth/totp/enable",
		"GET /api/me/webauthn",
		"POST /api/me/webauthn/register/begin",
		"POST /api/me/webauthn/register/finish",
	}
	publicRoutes := []string{
		"GET /api/health",
		"GET /api/auth/config",
		"POST /api/auth/login",
		"POST /api/auth/login/totp",
		"POST /api/auth/login/webauthn/begin",
		"POST /api/auth/login/webauthn/finish",
		"POST /api/auth/passkey/begin",
		"POST /api/auth/passkey/finish",
		"GET /api/auth/oidc/start",
		"GET /api/auth/oidc/callback",
		"GET /api/auth/invite",
		"POST /api/auth/invite/accept",
	}
	for _, r := range h.srv.Routes {
		t.Run(r.Pattern, func(t *testing.T) {
			if (r.level == Public) != slices.Contains(publicRoutes, r.Pattern) {
				t.Error("unexpected public route")
			}
			if strings.Contains(r.Pattern, "/api/admin/") != (r.level == Admin) {
				t.Error("unexpected admin policy")
			}
			if r.tokenCap != "" && (r.level != Authed || !slices.Contains(tokenCaps, r.tokenCap) || r.allowRestricted || r.passwordChange) {
				t.Error("incompatible token policy")
			}
			upload := r.Pattern == uploads.AppPrefix || r.Pattern == "PUT /api/v1/files/{path...}" || r.Pattern == "POST /api/v1/upload"
			if r.noBodyLimit != upload || upload && r.tokenCap != capUpload {
				t.Error("unexpected streaming policy")
			}
			if r.passwordChange != (r.Pattern == "POST /api/me/password") {
				t.Error("unexpected password policy")
			}
			if r.allowRestricted != slices.Contains(restrictedRoutes, r.Pattern) {
				t.Error("unexpected enrollment policy")
			}
		})
	}
}
