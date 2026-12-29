package httpx

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"filebrowser/internal/files"
	"filebrowser/internal/store"
)

type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

func Error(w http.ResponseWriter, status int, msg string) {
	JSON(w, status, errorBody{Error: msg})
}

func ErrorCode(w http.ResponseWriter, status int, code, msg string) {
	JSON(w, status, errorBody{Error: msg, Code: code})
}

// FileError maps files/store errors to HTTP responses.
func FileError(w http.ResponseWriter, r *http.Request, err error) {
	// A request that was turned away when asked again (see Identity.Current)
	// gets the answer that turned it away.
	if ref, ok := errors.AsType[*Refusal](err); ok {
		ref.Write(w)
		return
	}
	switch {
	case r.Context().Err() != nil && errors.Is(err, r.Context().Err()):
		// The client went away; nothing went wrong on this side.
		Error(w, http.StatusServiceUnavailable, "request cancelled")
	case errors.Is(err, files.ErrNotFound), errors.Is(err, store.ErrNotFound):
		Error(w, http.StatusNotFound, "not found")
	case errors.Is(err, files.ErrForbidden):
		Error(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, files.ErrBadPath):
		Error(w, http.StatusBadRequest, "invalid path or name")
	case errors.Is(err, files.ErrExists), errors.Is(err, store.ErrConflict):
		Error(w, http.StatusConflict, "already exists")
	case errors.Is(err, files.ErrIsDir):
		Error(w, http.StatusBadRequest, "is a directory")
	case errors.Is(err, files.ErrNotDir):
		Error(w, http.StatusBadRequest, "not a directory")
	default:
		InternalError(w, r, err)
	}
}

// Bearer tokens in URL paths (share links, signed links, invites): at the
// start of a path, and anywhere in a text that is not known to be one.
var (
	tokenInPath = regexp.MustCompile(`^/(s|x|invite)/[^/]+`)
	tokenInText = regexp.MustCompile(`(?i)(?:/|%2f)(s|x|invite)(?:/|%2f)[^/?#\s"'<>\\]+`)
)

// RedactPath hides bearer tokens in a URL path before it is logged.
func RedactPath(p string) string {
	// The token is looked for where the request ends up: a path that is not
	// clean is answered with a redirect to the one it cleans to, so
	// "//s/<token>", "/./s/<token>", "/s/./<token>" and "/s/a/../<token>" all
	// name the token, and only the last two look like a token path as they
	// are (with "." or "a" in the token's place). Such a path is logged as
	// what it cleans to.
	if clean := path.Clean("/" + p); tokenInPath.MatchString(clean) {
		if strings.HasSuffix(p, "/") {
			clean += "/"
		}
		return tokenInPath.ReplaceAllString(clean, "/$1/***")
	}
	// What cleans to something else ("/s/<token>/../..") or is no token path
	// is logged as it came, without what stands where a token would.
	return tokenInPath.ReplaceAllString(p, "/$1/***")
}

// RedactURL makes an address that came from outside (a browser's report)
// fit to log: its scheme, host and path, with bearer tokens hidden. The
// query and fragment are left out, which may hold secrets of their own, and
// so is the content of a data: or blob: address. What cannot be taken apart
// is not logged at all: no page is served at such an address, so no browser
// reports one, and where its path begins would be a guess.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "(not an address)"
	case u.Opaque != "":
		return u.Scheme + ":"
	case u.Host != "" && u.Scheme != "":
		return u.Scheme + "://" + u.Host + RedactPath(u.Path)
	case u.Host != "":
		return "//" + u.Host + RedactPath(u.Path)
	case u.Scheme != "":
		return u.Scheme + ":" + RedactPath(u.Path)
	}
	// No address at all (a keyword such as "inline"), or a path alone.
	return RedactText(RedactPath(u.Path))
}

// RedactText hides bearer tokens in paths that appear anywhere in s, for
// text that only may hold an address. It errs towards hiding too much: a
// path is matched in any case and with its slashes written as %2F.
func RedactText(s string) string {
	return tokenInText.ReplaceAllString(s, "/$1/***")
}

func InternalError(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "internal error", "method", r.Method, "path", RedactPath(r.URL.Path), "err", err)
	Error(w, http.StatusInternalServerError, "internal error")
}
