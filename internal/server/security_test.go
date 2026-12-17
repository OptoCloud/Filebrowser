package server

import (
	"encoding/json"
	"strings"
	"testing"

	"filebrowser/internal/config"
)

// F16: malformed audit filters are rejected, not passed to the database.
func TestAuditFilterValidation(t *testing.T) {
	h := newHarness(t)
	h.user("adm", "admin")
	a := h.login("adm")
	expect(t, a.do("GET", "/api/admin/audit?action=%00", nil), 400)
	expect(t, a.do("GET", "/api/admin/audit?action=%25", nil), 400)
	expect(t, a.do("GET", "/api/admin/audit?action=auth.", nil), 200)
}

// NUL characters in JSON are a client error, not a database error.
func TestJSONRejectsNUL(t *testing.T) {
	h := newHarness(t)
	h.user("ivy", "admin")
	a := h.login("ivy")
	expect(t, a.do("POST", "/api/trash/restore", json.RawMessage(`{"ids":["a\u0000b"]}`)), 400)
	expect(t, h.app().do("POST", "/api/auth/login", json.RawMessage(`{"username":"ivy\u0000","password":"x"}`)), 400)
}

// What renders inline is decided by content: a page named like an image is
// served as a download, and the info endpoint reports what the file is.
func TestTypeComesFromContentNotName(t *testing.T) {
	h := newHarness(t)
	h.user("kai", "admin")
	write(t, h.root, "evil.jpg", "<script>alert(1)</script>")
	write(t, h.root, "real.png", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	write(t, h.root, "noext", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	c := h.login("kai")
	rec := c.do("GET", "/api/files/download?inline=1&path=evil.jpg", nil)
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" ||
		!strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("script named .jpg served inline: %s %s", ct, rec.Header().Get("Content-Disposition"))
	}
	rec = c.do("GET", "/api/files/download?inline=1&path=noext", nil)
	if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
		t.Fatalf("extensionless png served as %s", ct)
	}
	for range 2 { // the second answer comes from the cache
		info := decode[map[string]any](t, c.do("GET", "/api/files/info?path=evil.jpg", nil))
		if info["mime"] != "text/html" || info["mismatch"] != true || info["ext_mime"] != "image/jpeg" {
			t.Fatalf("info: %v", info)
		}
	}
	// Replaced content is sniffed again.
	write(t, h.root, "evil.jpg", "\xff\xd8\xff\xe0 now a real jpeg header")
	if info := decode[map[string]any](t, c.do("GET", "/api/files/info?path=evil.jpg", nil)); info["mime"] != "image/jpeg" || info["mismatch"] == true {
		t.Fatalf("info after replacing: %v", info)
	}
	list := decode[map[string]any](t, c.do("GET", "/api/files?path=", nil))
	for _, e := range list["entries"].([]any) {
		if e := e.(map[string]any); e["name"] == "noext" && e["mime"] != "image/png" {
			t.Fatalf("extensionless file listed as %v", e["mime"])
		}
	}
	expect(t, c.do("GET", "/api/files/archive?path=real.png", nil), 422)
}

func TestSecurityTxtAndPolicyReports(t *testing.T) {
	h := newHarness(t)
	expect(t, h.app().do("GET", "/.well-known/security.txt", nil), 404)
	h = newHarnessWith(t, func(c *config.Config) { c.SecurityContact = "mailto:security@example.com" })
	for _, c := range []*client{h.app(), h.share()} {
		rec := c.do("GET", "/.well-known/security.txt", nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Contact: mailto:security@example.com\n") ||
			!strings.Contains(rec.Body.String(), "Expires: ") {
			t.Fatalf("security.txt: %d %q", rec.Code, rec.Body.String())
		}
		// A browser's report comes with no Origin and no session.
		c.origin = ""
		expect(t, c.do("POST", "/_csp-report", []byte(`{"csp-report":{"effective-directive":"script-src","blocked-uri":"inline"}}`)), 204)
		expect(t, c.do("POST", "/_csp-report", []byte(`not json`)), 204)
	}
	page := h.app().do("GET", "/login", nil)
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "report-uri /_csp-report") {
		t.Errorf("CSP = %q", csp)
	}
	if ro := page.Header().Get("Content-Security-Policy-Report-Only"); !strings.Contains(ro, "require-trusted-types-for 'script'") {
		t.Errorf("report-only CSP = %q", ro)
	}
}
