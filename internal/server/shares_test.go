package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/store"
)

// F3: Range requests must not bypass share download limits.
func TestShareLimitRangeBypass(t *testing.T) {
	h := newHarness(t)
	h.user("lim", "user", store.Grant{Path: "lim", Permission: "write"})
	write(t, h.root, "lim/f.bin", "0123456789")
	c := h.login("lim")
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "lim/f.bin", "max_downloads": 1}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	first := h.share()
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 200)
	first.headers["Range"] = "bytes=5-"
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 206) // the same browser may resume
	for _, rng := range []string{"bytes=1-", "bytes=-100", "bytes=0-"} {
		other := h.share()
		other.headers["Range"] = rng
		if rec := other.do("GET", "/s/"+token+"/file", nil); rec.Code != http.StatusGone {
			t.Errorf("Range %s from a new browser: %d", rng, rec.Code)
		}
	}
}

// F13/F15: signed links are never cached and carry CORP.
func TestSignedLinkHeaders(t *testing.T) {
	h := newHarness(t)
	h.user("adm", "admin")
	write(t, h.root, "doc.pdf", "%PDF-1.4")
	a := h.login("adm")
	link := decode[map[string]string](t, a.do("POST", "/api/files/preview-url", map[string]string{"path": "doc.pdf"}))["url"]
	rec := h.share().do("GET", strings.TrimPrefix(link, shareOrigin), nil)
	expect(t, rec, 200)
	if rec.Header().Get("Cache-Control") != "private, no-store" || rec.Header().Get("Cross-Origin-Resource-Policy") == "" {
		t.Errorf("headers %v", rec.Header())
	}
}

// A locked share reveals nothing; weak passwords are refused; guessing is
// limited per share as well as per client.
func TestShareLockAndPasswordRules(t *testing.T) {
	h := newHarness(t)
	h.user("eve", "user", store.Grant{Path: "eve", Permission: "write"})
	write(t, h.root, "eve/secret-plans.pdf", "%PDF")
	c := h.login("eve")
	rec := c.do("POST", "/api/shares", map[string]any{"path": "eve/secret-plans.pdf", "password": "1234"})
	expect(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "10 to 256 characters") {
		t.Errorf("weak password error: %s", rec.Body.String())
	}
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "eve/secret-plans.pdf", "password": "long enough pw"}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	info := h.share().do("GET", "/s/"+token+"/api/info", nil)
	if strings.Contains(info.Body.String(), "secret-plans") || strings.Contains(info.Body.String(), "expires") {
		t.Errorf("locked share info leaks metadata: %s", info.Body.String())
	}
	// Guesses from many clients hit the per-share limit.
	var last int
	for i := range 14 {
		s := h.share()
		s.ip = "198.51.100." + strconv.Itoa(i+1)
		last = s.do("POST", "/s/"+token+"/api/unlock", map[string]string{"password": "guess " + strconv.Itoa(i)}).Code
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("distributed guessing not limited per share: last status %d", last)
	}
}

// A share stops working when its file is replaced by another one at the same path.
func TestShareBoundToFileIdentity(t *testing.T) {
	h := newHarness(t)
	h.user("fay", "user", store.Grant{Path: "fay", Permission: "write"})
	write(t, h.root, "fay/report.txt", "original")
	c := h.login("fay")
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "fay/report.txt"}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	expect(t, h.share().do("GET", "/s/"+token+"/api/info", nil), 200)
	expect(t, c.do("POST", "/api/files/delete", map[string]any{"paths": []string{"fay/report.txt"}}), 200)
	write(t, h.root, "fay/report.txt", "something else entirely")
	rec := h.share().do("GET", "/s/"+token+"/file", nil)
	if rec.Code == 200 || strings.Contains(rec.Body.String(), "something else") {
		t.Fatalf("share served the replacement file: %d %q", rec.Code, rec.Body.String())
	}
}

// A signed link is for the file it was made for, not a later one at its path.
func TestSignedLinkBoundToFileIdentity(t *testing.T) {
	h := newHarness(t)
	h.user("ivy", "admin")
	write(t, h.root, "doc.pdf", "%PDF-1.4 original")
	a := h.login("ivy")
	link := decode[map[string]string](t, a.do("POST", "/api/files/preview-url", map[string]string{"path": "doc.pdf"}))["url"]
	path := strings.TrimPrefix(link, shareOrigin)
	expect(t, h.share().do("GET", path, nil), 200)
	// Replaced as an upload does it: a new file renamed over the path.
	write(t, h.root, "new.pdf", "%PDF-1.4 replacement")
	if err := os.Rename(filepath.Join(h.root, "new.pdf"), filepath.Join(h.root, "doc.pdf")); err != nil {
		t.Fatal(err)
	}
	rec := h.share().do("GET", path, nil)
	if rec.Code != 404 || strings.Contains(rec.Body.String(), "replacement") {
		t.Fatalf("signed link served the replacement file: %d %q", rec.Code, rec.Body.String())
	}
}

// The cookie that lets a browser go on using a download it was counted for
// runs out, so a copy of it is not a pass for as long as the link lasts.
func TestShareCountedCookieExpires(t *testing.T) {
	h := newHarness(t)
	h.user("lea", "admin")
	write(t, h.root, "one.txt", "once")
	a := h.login("lea")
	created := decode[map[string]any](t, a.do("POST", "/api/shares", map[string]any{"path": "one.txt", "max_downloads": 1}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	first := h.share()
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 200)
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 200) // the same browser, again
	expect(t, h.share().do("GET", "/s/"+token+"/file", nil), 410)
	var counted *http.Cookie
	for _, c := range first.cookies {
		counted = c
	}
	if counted == nil || time.Until(counted.Expires) > 25*time.Hour {
		t.Fatalf("counted cookie = %+v", counted)
	}
	// A cookie in the old form (no expiry) no longer counts.
	old := h.share()
	sh, _ := h.store.Shares(context.Background(), 0)
	sig := h.srv.keys.Sign("share-counted", []byte(strconv.FormatInt(sh[0].ID, 10)))
	old.cookies[counted.Name] = &http.Cookie{Name: counted.Name, Value: base64.RawURLEncoding.EncodeToString(sig)}
	expect(t, old.do("GET", "/s/"+token+"/file", nil), 410)
}
