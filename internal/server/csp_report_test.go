package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"filebrowser/internal/httpx"
)

// A browser reports the whole address of the page, which for a share or an
// invite holds its token: none of the logged fields may.
func TestCSPReportLogsNoTokens(t *testing.T) {
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(old)

	s := &Server{reportLimiter: policyReports.limiter()}
	report := func(fields map[string]string) string {
		out.Reset()
		raw, _ := json.Marshal(map[string]any{"csp-report": fields})
		r := httptest.NewRequest("POST", cspReportPath, bytes.NewReader(raw))
		r = r.WithContext(httpx.WithIP(r.Context(), "192.0.2.1"))
		rec := httptest.NewRecorder()
		s.handleCSPReport(rec, r)
		if rec.Code != 204 {
			t.Fatalf("status %d", rec.Code)
		}
		return out.String()
	}
	line := report(map[string]string{
		"effective-directive": "script-src-elem",
		"document-uri":        "https://share.test/s/TOKEN-document/file?password=TOKEN-query#TOKEN-fragment",
		"blocked-uri":         "https://share.test/x/TOKEN-blocked/photo.jpg",
		"source-file":         "https://files.test/invite/TOKEN-source",
		"script-sample":       `Element innerHTML|<a href="/s/TOKEN-sample">`,
		"referrer":            "https://share.test/s/TOKEN-referrer",
		// Where a browser puts no address, but whoever sends the report may.
		"violated-directive": "script-src https://share.test/s/TOKEN-violated",
		"disposition":        "/invite/TOKEN-disposition",
	})
	if strings.Contains(line, "TOKEN") {
		t.Errorf("a token was logged: %s", line)
	}
	for _, want := range []string{"https://share.test/s/***/file", "https://share.test/x/***/photo.jpg", "https://files.test/invite/***", "script-src-elem"} {
		if !strings.Contains(line, want) {
			t.Errorf("%q is not in the log line: %s", want, line)
		}
	}
	// What a browser sends for a violation that has no address stays readable.
	if line = report(map[string]string{"blocked-uri": "inline", "document-uri": "https://files.test/files/docs"}); !strings.Contains(line, "blocked=inline") ||
		!strings.Contains(line, "document=https://files.test/files/docs") {
		t.Errorf("log line: %s", line)
	}
	// An address that cannot be taken apart is not logged.
	if line = report(map[string]string{"document-uri": "https://share.test/s%2FTOKEN-bad%zz", "blocked-uri": "ht tp://share.test/x/TOKEN-bad/f"}); strings.Contains(line, "TOKEN") {
		t.Errorf("a token was logged: %s", line)
	}
	// A long address is cut after its token was hidden, not before.
	line = report(map[string]string{"document-uri": "https://share.test//s/TOKEN-long/" + strings.Repeat("d/", 200)})
	if strings.Contains(line, "TOKEN") || !strings.Contains(line, "document=https://share.test/s/***/d/d/") {
		t.Errorf("log line: %s", line)
	}
}
