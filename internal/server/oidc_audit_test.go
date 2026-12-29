package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"filebrowser/internal/audit"
	"filebrowser/internal/config"
	"filebrowser/internal/store"
)

// The provider callback is public and its query is the client's to write:
// requesting it leaves no audit rows unless it carries a login that was
// started here, and then few, with none of the client's text in them.
func TestOIDCCallbackAuditIsBounded(t *testing.T) {
	// A provider that can be found, which is all starting a login needs.
	var idp *httptest.Server
	idp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": idp.URL, "authorization_endpoint": idp.URL + "/auth", "token_endpoint": idp.URL + "/token",
			"jwks_uri": idp.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	defer idp.Close()
	h := newHarnessWith(t, func(c *config.Config) {
		c.OIDC = []config.OIDC{{ID: "idp", Issuer: idp.URL, ClientID: "files", ClientSecret: "secret"}}
	})
	denied := func() []*store.AuditEntry {
		t.Helper()
		rows, err := h.store.Audit(context.Background(), store.AuditQuery{Action: audit.OIDCDenied, Limit: 500})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	junk := strings.Repeat("attacker-chosen ", 200)
	callback := func(c *client, query url.Values) {
		t.Helper()
		rec := c.do("GET", "/api/auth/oidc/callback?"+query.Encode(), nil)
		if rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("Location"), "/login?error=") {
			t.Fatalf("callback: %d %s", rec.Code, rec.Header().Get("Location"))
		}
	}

	// A stranger's requests, with no cookie or one that is not the server's.
	c := h.app()
	for range 30 {
		callback(c, url.Values{"error": {junk}})
		c.cookies["fb_oidc"] = &http.Cookie{Name: "fb_oidc", Value: "AAAA"}
		callback(c, url.Values{"error": {junk}, "state": {junk}})
		delete(c.cookies, "fb_oidc")
	}
	if rows := denied(); len(rows) != 0 {
		t.Fatalf("%d audit rows for requests that carry no login", len(rows))
	}

	// A login that was started, and its state cookie used again and again.
	expect(t, c.do("GET", "/api/auth/oidc/start?provider=idp", nil), 302)
	state := c.cookies["fb_oidc"]
	if state == nil {
		t.Fatal("no state cookie")
	}
	for range 3 * oidcDenials.burst {
		c.cookies["fb_oidc"] = state
		callback(c, url.Values{"error": {junk}})
	}
	rows := denied()
	if len(rows) != oidcDenials.burst {
		t.Fatalf("%d audit rows, want %d", len(rows), oidcDenials.burst)
	}
	for _, row := range rows {
		var d map[string]string
		if err := json.Unmarshal(row.Details, &d); err != nil || d["error"] != "provider_error" || d["provider"] != "idp" || d["code"] != "" ||
			len(row.Details) > 200 || row.Target != "" {
			t.Fatalf("audit row %q %s", row.Target, row.Details)
		}
	}

	// From elsewhere, with an error the specification names: that is kept.
	c.ip = "198.51.100.9"
	c.cookies["fb_oidc"] = state
	callback(c, url.Values{"error": {"access_denied"}, "error_description": {junk}})
	c.cookies["fb_oidc"] = state
	callback(c, url.Values{"state": {junk}, "code": {junk}})
	rows = denied()
	if len(rows) != oidcDenials.burst+2 {
		t.Fatalf("%d audit rows", len(rows))
	}
	for i, want := range []map[string]string{ // newest first
		{"error": "state_mismatch", "provider": "idp"},
		{"error": "provider_error", "code": "access_denied", "provider": "idp"},
	} {
		var d map[string]string
		if err := json.Unmarshal(rows[i].Details, &d); err != nil || !maps.Equal(d, want) {
			t.Errorf("audit row %s, want %v", rows[i].Details, want)
		}
	}
}
