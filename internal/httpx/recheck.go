package httpx

import (
	"net/http"
	"strconv"
)

// Current is who the request acts as now. An Identity is made when a
// request's headers arrive, and a body can take as long as its sender likes:
// by the time it is all here the session may be logged out, the account
// disabled, the token revoked or a grant removed. So what takes long to
// arrive or to answer (an upload, a zip) asks again before it acts, and gets
// the identity a new request would get, or the *Refusal one would get.
//
// An Identity that was not made for a request has nothing to ask and stays
// as it is.
func (id *Identity) Current() (*Identity, error) {
	if id.Recheck == nil {
		return id, nil
	}
	return id.Recheck()
}

// Refusal is the answer to a request that may not, or may no longer, act as
// the identity it came with: the response that turned it away.
type Refusal struct {
	Status int
	Header http.Header
	Body   []byte
}

func (e *Refusal) Error() string { return "request refused: " + strconv.Itoa(e.Status) }

// Write answers with the refusal.
func (e *Refusal) Write(w http.ResponseWriter) {
	for k, v := range e.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(e.Status)
	_, _ = w.Write(e.Body) // #nosec G705 -- the JSON answer of the server's own request gate, with its headers
}
