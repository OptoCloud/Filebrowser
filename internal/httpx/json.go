package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

// OK writes the {"ok": true} body used by actions with nothing else to return.
func OK(w http.ResponseWriter) { JSON(w, http.StatusOK, map[string]any{"ok": true}) }

// bodyReadTimeout is how long reading a JSON request body may take.
const bodyReadTimeout = 30 * time.Second

// Decode reads a JSON body into v, rejecting unknown fields, trailing data
// and NUL characters (PostgreSQL text cannot hold them and no field needs one).
func Decode(w http.ResponseWriter, r *http.Request, v any) bool {
	// The server has no overall ReadTimeout (uploads and streams are long),
	// so bound the read of small JSON bodies here: a client dripping one
	// byte at a time must not hold the handler open. Cleared afterwards, or
	// the connection's background read would hit it and cancel the request.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)) // unsupported in tests
	body, err := io.ReadAll(r.Body)
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			Error(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			Error(w, http.StatusBadRequest, "invalid JSON body")
		}
		return false
	}
	if bytes.Contains(body, []byte(`\u0000`)) {
		Error(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		Error(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	if dec.More() {
		Error(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}
