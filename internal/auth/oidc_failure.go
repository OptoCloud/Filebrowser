package auth

import (
	"errors"
	"slices"
)

// OIDCFailure is why a provider callback was refused. Anyone can request the
// callback address with any query, and a provider answers in its own words,
// so the error text is for the server's log only: what may be kept (the
// audit log) is Reason and Code, which are fixed words.
type OIDCFailure struct {
	// Reason is one of the OIDC* reasons below.
	Reason string
	// Code is the provider's error code, when Reason is OIDCProviderError
	// and the code is one the specifications name.
	Code string
	// Provider is the configured provider the login was started with, when
	// the request carried a login this server started.
	Provider string
	err      error
}

func (f *OIDCFailure) Error() string { return f.err.Error() }
func (f *OIDCFailure) Unwrap() error { return f.err }

// Reasons a callback is refused for.
const (
	// OIDCNoState: the request does not carry a login this server started
	// (no state cookie, or not one of ours). Nothing made it: it is what a
	// stranger requesting the address gets, and is not worth recording.
	OIDCNoState       = "no_state"
	OIDCStateExpired  = "state_expired"
	OIDCStateMismatch = "state_mismatch"
	OIDCProviderError = "provider_error"
	OIDCUnavailable   = "provider_unavailable"
	OIDCExchange      = "code_exchange_failed"
	OIDCBadToken      = "id_token_invalid"
	OIDCNotAllowed    = "identity_not_allowed"
	oidcOther         = "failed"
)

func oidcFail(reason string, err error) *OIDCFailure { return &OIDCFailure{Reason: reason, err: err} }

// providerErrors are the error codes of RFC 6749 (4.1.2.1) and OpenID
// Connect Core (3.1.2.6). The callback's "error" parameter is whatever the
// client put in the address, so it is recorded only when it is one of these.
var providerErrors = []string{
	"invalid_request", "unauthorized_client", "access_denied", "unsupported_response_type", "invalid_scope",
	"server_error", "temporarily_unavailable", "interaction_required", "login_required",
	"account_selection_required", "consent_required", "invalid_request_uri", "invalid_request_object",
	"request_not_supported", "request_uri_not_supported", "registration_not_supported",
}

// oidcProviderError is the failure for a callback that carries an error
// from the provider (or from whoever wrote the address).
func oidcProviderError(code string) *OIDCFailure {
	f := oidcFail(OIDCProviderError, errors.New("provider error"))
	if slices.Contains(providerErrors, code) {
		f.Code = code
		f.err = errors.New("provider error: " + code)
	}
	return f
}

// OIDCFailureOf is the failure in an error Callback returned.
func OIDCFailureOf(err error) *OIDCFailure {
	var f *OIDCFailure
	if errors.As(err, &f) {
		return f
	}
	return oidcFail(oidcOther, err)
}
