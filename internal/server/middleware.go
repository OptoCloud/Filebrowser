package server

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"filebrowser/internal/httpx"
)

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		origin := "app"
		if strings.EqualFold(r.Host, s.cfg.ShareHost()) {
			origin = "share"
		}
		s.Metrics.Add(1, "filebrowser_http_requests_total", "origin", origin, "status", strconv.Itoa(sw.status/100)+"xx")
		s.Metrics.Add(sw.bytes, "filebrowser_http_response_bytes_total", "origin", origin)
		slog.Info("request", "method", r.Method, "host", r.Host, "path", httpx.RedactPath(r.URL.Path),
			"status", sw.status, "bytes", sw.bytes, "ms", time.Since(start).Milliseconds(), "ip", httpx.IP(r.Context()))
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				slog.Error("panic", "err", v, "path", httpx.RedactPath(r.URL.Path), "stack", string(debug.Stack()))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.TrustedIPHeader == "" && !s.cfg.Dev {
			s.warnIfProxied(r)
		}
		ip := httpx.ClientIP(r, s.cfg.TrustedIPHeader, *s.proxies.Load())
		next.ServeHTTP(w, r.WithContext(httpx.WithIP(r.Context(), ip)))
	})
}

// securityHeaders sets defaults; handlers may override CSP and framing.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if !s.cfg.Dev {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// csrf rejects state-changing requests that do not come from origin.
// SameSite=Strict cookies already block most CSRF; this is defense in depth.
func (s *Server) csrf(origin string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		// A browser's own report of a policy violation changes nothing and
		// comes without an Origin.
		if r.URL.Path == cspReportPath {
			next.ServeHTTP(w, r)
			return
		}
		// An API token is not sent by a browser on a page's behalf the way
		// a cookie is, so there is no request to forge; guard then acts on
		// the token alone.
		if _, ok := bearer(r); ok {
			next.ServeHTTP(w, r)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if o != origin {
				httpx.Error(w, http.StatusForbidden, "cross-origin request rejected")
				return
			}
		} else if r.Header.Get("Sec-Fetch-Site") != "same-origin" {
			httpx.Error(w, http.StatusForbidden, "cross-origin request rejected")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// How long a request may take to arrive. The headers have headerTimeout.
// Then a body has bodyReadTimeout in all, unless it is an upload, which may
// take as long as it needs while it keeps coming: it may only not stand
// still for longer than bodyStallTimeout (tus uploads get the same from
// tusd). The server sets bodyReadTimeout on every request (see HTTPServer),
// so a handler that reads a body without thinking of time is bounded too.
const (
	headerTimeout    = 10 * time.Second
	bodyReadTimeout  = 30 * time.Second
	bodyStallTimeout = 60 * time.Second
)

// readBody reads the body of r (limited in size already) into memory, from
// where r.Body then gives it: what follows deals with a request that has
// arrived in full, and decides nothing on what was true while it had not. It
// answers and returns false if the body is too large or does not arrive in
// time.
func readBody(w http.ResponseWriter, r *http.Request) bool {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)) // unsupported in tests
	body, err := io.ReadAll(r.Body)
	if err != nil {
		// The deadline stays, so that nothing waits for the rest either.
		w.Header().Set("Connection", "close")
		switch _, tooLarge := errors.AsType[*http.MaxBytesError](err); {
		case tooLarge:
			httpx.Error(w, http.StatusRequestEntityTooLarge, "request body too large")
		case errors.Is(err, os.ErrDeadlineExceeded):
			httpx.Error(w, http.StatusRequestTimeout, "request body timed out")
		default:
			httpx.Error(w, http.StatusBadRequest, "invalid request body")
		}
		return false
	}
	_ = rc.SetReadDeadline(time.Time{})
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}

// bodyFirst reads a request's body, of at most maxBody, before next sees the
// request (see readBody): for handlers that decide who or what a request is
// for before they read it.
func bodyFirst(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			if !readBody(w, r) {
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// stallReader is the body of an upload: it may take as long as it needs, but
// a read that waits longer than stall (bodyStallTimeout) fails, and with it
// the request. So a connection cannot be held open on a body that does not
// come.
type stallReader struct {
	io.ReadCloser
	rc    *http.ResponseController
	stall time.Duration
	done  bool
}

func (b *stallReader) Read(p []byte) (int, error) {
	if !b.done {
		_ = b.rc.SetReadDeadline(time.Now().Add(b.stall)) // unsupported in tests
	}
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.done = true
	}
	if err == io.EOF {
		// From the end of the body the server watches the connection itself,
		// and a deadline left behind would end the request under the handler.
		_ = b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

// refusalRecorder takes the answer of a gate that is asked again while the
// request is under way: the request's own response is not its to write.
type refusalRecorder struct {
	header http.Header
	status int
	body   []byte
}

func (r *refusalRecorder) Header() http.Header {
	if r.header == nil {
		r.header = http.Header{}
	}
	return r.header
}

func (r *refusalRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *refusalRecorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	r.body = append(r.body, b...)
	return len(b), nil
}

// refusal is what the gate answered. A gate that let nobody through and said
// nothing has refused all the same.
func (r *refusalRecorder) refusal() *httpx.Refusal {
	if r.status == 0 {
		return &httpx.Refusal{Status: http.StatusInternalServerError}
	}
	return &httpx.Refusal{Status: r.status, Header: r.header, Body: r.body}
}

// warnIfProxied warns once when requests arrive from a private or loopback
// address without trusted_ip_header: behind a reverse proxy or tunnel every
// client then shares the proxy's address and its rate limits, so a few failed
// logins from anyone would throttle everyone.
func (s *Server) warnIfProxied(r *http.Request) {
	peer, err := netip.ParseAddr(httpx.PeerAddr(r))
	if err != nil || !(peer.IsLoopback() || peer.IsPrivate()) {
		return
	}
	s.proxyWarning.Do(func() {
		slog.Warn("requests come from a proxy but trusted_ip_header is not set; all clients share one address "+
			"for rate limiting and audit logs. Set trusted_ip_header (and trusted_proxies) for your proxy or tunnel.",
			"peer", peer.String())
	})
}
