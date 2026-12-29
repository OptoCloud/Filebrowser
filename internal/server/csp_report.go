package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"filebrowser/internal/httpx"
)

// handleCSPReport logs a browser's report that a page did something its
// Content-Security-Policy forbids (or, for the report-only policy, would
// forbid): a sign of a bug in a page, of an extension, or of an injection
// that the policy stopped. Anyone can send one, so they are few per client,
// small, and only ever logged.
func (s *Server) handleCSPReport(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
	if !s.reportLimiter.Allow(httpx.LimitKey(r.Context()), time.Now()) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<10))
	if err != nil {
		return
	}
	var body struct {
		Report map[string]any `json:"csp-report"`
	}
	if json.Unmarshal(raw, &body) != nil || body.Report == nil {
		return
	}
	// The report is about a page whose address may be a share link or an
	// invite, so every field is logged without the tokens such addresses
	// carry: the addresses taken apart, and the rest, where a browser puts
	// no address but the sender may, as text. A field is cut after its
	// tokens were hidden, so that the cut cannot leave half of one.
	field := func(k string, redact func(string) string) string {
		v, _ := body.Report[k].(string)
		v = redact(v)
		if len(v) > 300 {
			v = strings.ToValidUTF8(v[:300], "")
		}
		return v
	}
	slog.Warn("content security policy violation", "host", r.Host, "ip", httpx.IP(r.Context()),
		"directive", field("effective-directive", httpx.RedactText), "violated", field("violated-directive", httpx.RedactText),
		"blocked", field("blocked-uri", httpx.RedactURL), "document", field("document-uri", httpx.RedactURL),
		"source", field("source-file", httpx.RedactURL), "sample", field("script-sample", httpx.RedactText),
		"disposition", field("disposition", httpx.RedactText))
}
