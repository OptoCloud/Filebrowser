package httpx

import (
	"errors"
	"log/slog"
	"net/http"
	"regexp"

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

// Bearer tokens in URL paths (share links, signed links, invites).
var tokenInPath = regexp.MustCompile(`^/(s|x|invite)/[^/]+`)

// RedactPath hides bearer tokens in a URL path before it is logged.
func RedactPath(path string) string {
	return tokenInPath.ReplaceAllString(path, "/$1/***")
}

func InternalError(w http.ResponseWriter, r *http.Request, err error) {
	slog.ErrorContext(r.Context(), "internal error", "method", r.Method, "path", RedactPath(r.URL.Path), "err", err)
	Error(w, http.StatusInternalServerError, "internal error")
}
