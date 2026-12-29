package server

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// deadlines is a response whose connection deadlines can be watched, as
// http.ResponseController sets them.
type deadlines struct {
	*httptest.ResponseRecorder
	read, write []time.Time
}

func (d *deadlines) SetReadDeadline(t time.Time) error  { d.read = append(d.read, t); return nil }
func (d *deadlines) SetWriteDeadline(t time.Time) error { d.write = append(d.write, t); return nil }

func newDeadlines() *deadlines { return &deadlines{ResponseRecorder: httptest.NewRecorder()} }

// about reports whether t is d from now, give or take.
func about(t time.Time, d time.Duration) bool {
	off := time.Until(t) - d
	return off > -5*time.Second && off < 5*time.Second
}

// failingBody fails as a connection does whose read deadline has passed.
type failingBody struct{ err error }

func (b failingBody) Read([]byte) (int, error) { return 0, b.err }
func (failingBody) Close() error               { return nil }

// A body that is not an upload is read first, and has bodyReadTimeout to arrive.
func TestReadBody(t *testing.T) {
	w := newDeadlines()
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"a":1}`))
	if !readBody(w, r) {
		t.Fatalf("refused: %d %s", w.Code, w.Body)
	}
	if got, _ := io.ReadAll(r.Body); string(got) != `{"a":1}` {
		t.Fatalf("body is now %q", got)
	}
	if len(w.read) != 2 || !about(w.read[0], bodyReadTimeout) || !w.read[1].IsZero() {
		t.Fatalf("read deadlines: %v", w.read)
	}

	// One that does not arrive in time is answered, and nothing waits for
	// the rest of it: the deadline stays and the connection is closed.
	w = newDeadlines()
	r = httptest.NewRequest("POST", "/", failingBody{os.ErrDeadlineExceeded})
	if readBody(w, r) || w.Code != http.StatusRequestTimeout {
		t.Fatalf("stalled body: %d %s", w.Code, w.Body)
	}
	if len(w.read) != 1 || w.Header().Get("Connection") != "close" {
		t.Fatalf("stalled body: deadlines %v, Connection %q", w.read, w.Header().Get("Connection"))
	}

	w = newDeadlines()
	r = httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", maxBody+1)))
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if readBody(w, r) || w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body: %d %s", w.Code, w.Body)
	}

	w = newDeadlines()
	r = httptest.NewRequest("POST", "/", failingBody{errors.New("connection reset")})
	if readBody(w, r) || w.Code != http.StatusBadRequest {
		t.Fatalf("broken body: %d %s", w.Code, w.Body)
	}
}

// bodyFirst hands on a request only once its body is here.
func TestBodyFirst(t *testing.T) {
	var seen string
	h := bodyFirst(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = string(b)
	}))
	h.ServeHTTP(newDeadlines(), httptest.NewRequest("POST", "/", strings.NewReader("hello")))
	if seen != "hello" {
		t.Fatalf("saw %q", seen)
	}
	reached := false
	h = bodyFirst(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	w := newDeadlines()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/", failingBody{os.ErrDeadlineExceeded}))
	if reached || w.Code != http.StatusRequestTimeout {
		t.Fatalf("stalled body reached the handler: %v, %d", reached, w.Code)
	}
	w = newDeadlines()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", maxBody+1))))
	if reached || w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body reached the handler: %v, %d", reached, w.Code)
	}
	// Without a body there is nothing to wait for, and no deadline to leave.
	w = newDeadlines()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if !reached || len(w.read) != 0 {
		t.Fatalf("no body: reached %v, deadlines %v", reached, w.read)
	}
}

// An upload may take as long as it needs, but not stand still.
func TestStallReader(t *testing.T) {
	w := newDeadlines()
	b := &stallReader{ReadCloser: io.NopCloser(strings.NewReader("abcdef")), rc: http.NewResponseController(w), stall: bodyStallTimeout}
	buf := make([]byte, 4)
	for range 2 {
		if _, err := b.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.read) != 2 || !about(w.read[0], bodyStallTimeout) || !about(w.read[1], bodyStallTimeout) {
		t.Fatalf("deadlines while reading: %v", w.read)
	}
	// At the end the deadline is taken away, and not set again by a read
	// after it: it would end the request under a handler that is still busy.
	if _, err := b.Read(buf); err != io.EOF {
		t.Fatalf("err = %v", err)
	}
	if _, err := b.Read(buf); err != io.EOF {
		t.Fatalf("err = %v", err)
	}
	if len(w.read) != 5 || !w.read[3].IsZero() || !w.read[4].IsZero() {
		t.Fatalf("deadlines at the end: %v", w.read)
	}

	// A read that fails leaves its deadline, so nothing waits for the rest.
	w = newDeadlines()
	b = &stallReader{ReadCloser: failingBody{os.ErrDeadlineExceeded}, rc: http.NewResponseController(w), stall: bodyStallTimeout}
	for range 2 {
		if _, err := b.Read(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("err = %v", err)
		}
	}
	if len(w.read) != 1 || !about(w.read[0], bodyStallTimeout) {
		t.Fatalf("deadlines after a failed read: %v", w.read)
	}
}

// A zip may take as long as it needs, but its reader may not stand still.
func TestStallWriter(t *testing.T) {
	w := newDeadlines()
	out := stallWriter{w: w, rc: http.NewResponseController(w), stall: zipStallTimeout}
	for range 3 {
		if _, err := out.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.write) != 3 || !about(w.write[2], zipStallTimeout) || w.Body.String() != "datadatadata" {
		t.Fatalf("write deadlines %v, body %q", w.write, w.Body)
	}
}

func TestEvery(t *testing.T) {
	gone := errors.New("gone")
	n := 0
	check := func() error { n++; return gone }
	// Within the interval the last answer holds, and at first that is yes.
	often := every(time.Hour, check)
	for range 100 {
		if err := often(); err != nil {
			t.Fatal(err)
		}
	}
	if n != 0 {
		t.Fatalf("asked %d times within the interval", n)
	}
	if err := every(0, check)(); err != gone || n != 1 {
		t.Fatalf("err = %v after %d checks", err, n)
	}
	short := every(20*time.Millisecond, check)
	time.Sleep(40 * time.Millisecond)
	if err := short(); err != gone {
		t.Fatalf("after the interval: %v", err)
	}
}

// The server's read timeout is for the request, and ends with its body: a
// response may take as long as it needs, also after a body was read.
func TestReadTimeoutEndsWithTheBody(t *testing.T) {
	hs := (&Server{}).HTTPServer("")
	if hs.ReadTimeout != bodyReadTimeout || hs.ReadHeaderTimeout != headerTimeout || hs.WriteTimeout != 0 {
		t.Fatalf("timeouts: header %v, read %v, write %v", hs.ReadHeaderTimeout, hs.ReadTimeout, hs.WriteTimeout)
	}
	hs.ReadTimeout = 100 * time.Millisecond
	hs.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
			http.Error(w, "cancelled", http.StatusInternalServerError)
		case <-time.After(5 * hs.ReadTimeout):
			_, _ = io.WriteString(w, "ok")
		}
	})
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = hs
	ts.Start()
	defer ts.Close()
	for _, body := range []string{"", "a body"} {
		req, _ := http.NewRequest("POST", ts.URL, strings.NewReader(body))
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(got) != "ok" {
			t.Errorf("body %q: a slow handler was answered with %d %q", body, res.StatusCode, got)
		}
	}
}
