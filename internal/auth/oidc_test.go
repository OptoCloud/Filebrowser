package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/config"
)

// A refused callback says why in fixed words: whatever the request's query
// holds, none of it is in what may be recorded, and a request that carries
// no login this server started is told apart.
func TestOIDCCallbackFailure(t *testing.T) {
	keys, err := NewKeys(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	o := NewOIDC([]config.OIDC{{ID: "idp", Issuer: "https://idp.invalid"}}, "https://files.test", keys, false)
	state := func(st oidcState) *http.Cookie {
		raw, _ := json.Marshal(st)
		ct, err := keys.Encrypt(raw, []byte("oidc-state"))
		if err != nil {
			t.Fatal(err)
		}
		return &http.Cookie{Name: o.cookieName(), Value: base64.RawURLEncoding.EncodeToString(ct)}
	}
	live := oidcState{Provider: "idp", State: "st", Nonce: "n", Expires: time.Now().Add(time.Minute).Unix()}
	old := live
	old.Expires = time.Now().Add(-time.Minute).Unix()
	junk := strings.Repeat("attacker-chosen ", 500)
	for _, c := range []struct {
		name         string
		cookie       *http.Cookie
		query        url.Values
		reason, code string
	}{
		{"no cookie", nil, url.Values{"error": {junk}}, OIDCNoState, ""},
		{"not a cookie of ours", &http.Cookie{Name: o.cookieName(), Value: "AAAA"}, url.Values{"error": {junk}}, OIDCNoState, ""},
		{"not base64", &http.Cookie{Name: o.cookieName(), Value: "%%%"}, nil, OIDCNoState, ""},
		{"expired", state(old), url.Values{"error": {junk}}, OIDCStateExpired, ""},
		{"error of the client's own", state(live), url.Values{"error": {junk}}, OIDCProviderError, ""},
		{"error the specification names", state(live), url.Values{"error": {"access_denied"}, "error_description": {junk}}, OIDCProviderError, "access_denied"},
		{"another login's state", state(live), url.Values{"state": {junk}, "code": {junk}}, OIDCStateMismatch, ""},
		{"no state", state(live), url.Values{"code": {junk}}, OIDCStateMismatch, ""},
	} {
		r := httptest.NewRequest("GET", "/api/auth/oidc/callback?"+c.query.Encode(), nil)
		if c.cookie != nil {
			r.AddCookie(c.cookie)
		}
		_, err := o.Callback(r.Context(), httptest.NewRecorder(), r)
		if err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
		f := OIDCFailureOf(err)
		if f.Reason != c.reason || f.Code != c.code {
			t.Errorf("%s: reason %q code %q, want %q %q", c.name, f.Reason, f.Code, c.reason, c.code)
		}
		if (f.Provider != "") != (c.reason != OIDCNoState && c.reason != OIDCStateExpired) {
			t.Errorf("%s: provider %q", c.name, f.Provider)
		}
		// Not even the error's own text repeats what the client sent.
		if text := f.Reason + f.Code + f.Provider + err.Error(); strings.Contains(text, "attacker") || len(text) > 200 {
			t.Errorf("%s: the failure holds the client's text: %.80q", c.name, text)
		}
	}
	if f := OIDCFailureOf(ErrOIDCDenied); f.Reason == "" || f.Reason == OIDCNoState {
		t.Errorf("an error that is no failure: %+v", f)
	}
}
