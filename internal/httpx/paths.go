package httpx

import (
	"net/http"

	"filebrowser/internal/files"
)

// CleanPath cleans a client-supplied path, writing the error response if it
// is invalid.
func CleanPath(w http.ResponseWriter, r *http.Request, raw string) (string, bool) {
	p, err := files.Clean(raw)
	if err != nil {
		FileError(w, r, err)
		return "", false
	}
	return p, true
}

// QueryPath reads and cleans a path query parameter.
func QueryPath(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	return CleanPath(w, r, r.URL.Query().Get(name))
}

// CleanPaths cleans a list of client paths, rejecting empty lists.
func CleanPaths(w http.ResponseWriter, r *http.Request, in []string) ([]string, bool) {
	if len(in) == 0 || len(in) > 10000 {
		Error(w, http.StatusBadRequest, "no paths given")
		return nil, false
	}
	out := make([]string, len(in))
	for i, p := range in {
		c, err := files.Clean(p)
		if err != nil {
			FileError(w, r, err)
			return nil, false
		}
		out[i] = c
	}
	return out, true
}
