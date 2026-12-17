package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/files"
	"filebrowser/internal/store"
	"filebrowser/internal/uploads"
)

func TestQuotaRequiresCompleteUsage(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	u.QuotaBytes = 100
	write(t, h.root, "pia/old.bin", strings.Repeat("x", 90))
	svc := h.srv.files
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if svc.Reserve(ctx, "unavailable", u, 11) {
		t.Fatal("admitted without a complete usage scan")
	}
	if svc.Reserve(t.Context(), "too-large", u, 11) {
		t.Fatal("cached incomplete usage")
	}
	if !svc.Reserve(t.Context(), "first", u, 10) {
		t.Fatal("refused remaining space")
	}
	svc.AddUsage(u.ID, 10)
	svc.Release("first")
	if svc.Reserve(t.Context(), "second", u, 1) {
		t.Fatal("reused space after completion")
	}
}

// Trashed files count towards the quota until purged.
func TestTrashCountsTowardsQuota(t *testing.T) {
	h := newHarness(t)
	u := h.user("hal", "user", store.Grant{Path: "hal", Permission: "read"})
	q := int64(100)
	if err := h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{QuotaBytes: &q}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetGrants(context.Background(), u.ID, []store.Grant{{Path: "hal", Permission: "write"}}); err != nil {
		t.Fatal(err)
	}
	write(t, h.root, "hal/big.bin", strings.Repeat("x", 80))
	c := h.login("hal")
	expect(t, c.do("POST", "/api/files/delete", map[string]any{"paths": []string{"hal/big.bin"}}), 200)
	rec, _ := c.tusUpload("/api/uploads/", "hal", "again.bin", strings.Repeat("y", 50))
	expect(t, rec, http.StatusRequestEntityTooLarge)
	expect(t, c.do("POST", "/api/trash/purge", map[string]any{"all": true}), 200)
	rec, _ = c.tusUpload("/api/uploads/", "hal", "again.bin", strings.Repeat("y", 50))
	if rec.Code >= 300 {
		t.Fatalf("upload after purging trash: %d %s", rec.Code, rec.Body.String())
	}
}

// An upload in progress holds its quota for as long as it exists: across a
// restart and however old it is, until it is finished or cleaned up.
func TestUploadReservationOutlivesRestart(t *testing.T) {
	h := newHarness(t)
	u := h.user("jon", "user", store.Grant{Path: "jon", Permission: "write"})
	q := int64(100)
	if err := h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{QuotaBytes: &q}); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(h.root, "jon"), 0o755)
	c := h.login("jon")
	start := func(n int) int {
		c.headers["Tus-Resumable"] = "1.0.0"
		c.headers["Upload-Length"] = strconv.Itoa(n)
		c.headers["Upload-Metadata"] = tusMeta("filename", "big.bin", "dir", "jon")
		defer delete(c.headers, "Upload-Length")
		defer delete(c.headers, "Upload-Metadata")
		return c.do("POST", "/api/uploads/", []byte{}).Code
	}
	if code := start(80); code != 201 {
		t.Fatalf("first upload: %d", code)
	}
	// A new process finds the upload on disk and reserves its bytes again.
	fsvc := files.NewService(h.srv.files.FS, h.store)
	if _, err := uploads.New(fsvc, h.srv.shares, h.srv.audit, appOrigin, shareOrigin, 1<<30, nil, nil); err != nil {
		t.Fatal(err)
	}
	u.QuotaBytes = q
	if fsvc.Reserve(context.Background(), "second", u, 80) {
		t.Fatal("the upload in progress was not reserved after a restart")
	}
	// Cleaning up uploads that are not stale releases nothing.
	h.srv.uploads.Cleanup(time.Hour)
	if code := start(80); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("second upload while the first is in progress: %d", code)
	}
	// Once the first is cleaned up as stale, its quota is free again.
	h.srv.uploads.Cleanup(-time.Second)
	if code := start(80); code != 201 {
		t.Fatalf("upload after cleanup: %d", code)
	}
}

// Files can be uploaded in one request, by PUT or as a multipart form.
func TestOneRequestUploads(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"}, store.Grant{Path: "ro", Permission: "read"})
	os.MkdirAll(filepath.Join(h.root, "pia"), 0o755)
	os.MkdirAll(filepath.Join(h.root, "ro"), 0o755)
	c := h.session(u, time.Minute)
	token := func(caps ...string) *client {
		rec := c.do("POST", "/api/me/tokens", map[string]any{"name": "t", "paths": []string{"pia"}, "caps": caps})
		expect(t, rec, 200)
		a := h.app()
		a.origin = ""
		a.headers["Authorization"] = "Bearer " + decode[map[string]any](t, rec)["token"].(string)
		return a
	}
	up := token("upload")

	rec := up.do("PUT", "/api/v1/files/pia/new/dir/report.txt", []byte("report"))
	expect(t, rec, 201)
	if got := decode[map[string]any](t, rec); got["path"] != "pia/new/dir/report.txt" || got["size"] != float64(6) {
		t.Fatalf("PUT answered %v", got)
	}
	// Never overwritten: the second gets the next free name.
	rec = up.do("PUT", "/api/v1/files/pia/new/dir/report.txt", []byte("again"))
	if got := decode[map[string]any](t, rec); got["name"] != "report (1).txt" {
		t.Fatalf("second PUT answered %v", got)
	}
	if got, _ := os.ReadFile(filepath.Join(h.root, "pia/new/dir/report.txt")); string(got) != "report" {
		t.Fatalf("first file is now %q", got)
	}
	for _, p := range []string{"ro/x.txt", "elsewhere/x.txt", "pia/..%2f..%2fx.txt", "pia/a:b.txt", "pia/.filebrowser/x", ""} {
		if rec := up.do("PUT", "/api/v1/files/"+p, []byte("x")); rec.Code < 400 {
			t.Errorf("PUT %q: %d", p, rec.Code)
		}
	}
	// Nothing is left in staging.
	left, _ := filepath.Glob(filepath.Join(h.root, ".filebrowser", "uploads", "put-*"))
	if len(left) != 0 {
		t.Errorf("staged files left: %v", left)
	}

	// The quota holds.
	q := int64(40)
	if err := h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{QuotaBytes: &q}); err != nil {
		t.Fatal(err)
	}
	expect(t, up.do("PUT", "/api/v1/files/pia/big.bin", []byte(strings.Repeat("x", 60))), http.StatusRequestEntityTooLarge)
	q = 0
	h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{QuotaBytes: &q})

	// A multipart form, as ShareX and HTML forms send.
	form := func(a *client, target string, fields ...string) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for i := 0; i < len(fields); i += 2 {
			if name, ok := strings.CutPrefix(fields[i], "file:"); ok {
				fw, _ := mw.CreateFormFile("file", name)
				fw.Write([]byte(fields[i+1]))
			} else {
				mw.WriteField(fields[i], fields[i+1])
			}
		}
		mw.Close()
		a.headers["Content-Type"] = mw.FormDataContentType()
		defer delete(a.headers, "Content-Type")
		return a.do("POST", target, body.Bytes())
	}
	rec = form(up, "/api/v1/upload?dir=pia/shots", "file:one.png", "1", "file:two.png", "22")
	expect(t, rec, 201)
	if got := decode[map[string][]map[string]any](t, rec)["files"]; len(got) != 2 || got[1]["path"] != "pia/shots/two.png" {
		t.Fatalf("form answered %v", got)
	}
	expect(t, form(up, "/api/v1/upload", "dir", "pia/field", "file:f.txt", "f"), 201)
	if _, err := os.Stat(filepath.Join(h.root, "pia/field/f.txt")); err != nil {
		t.Fatal(err)
	}
	expect(t, form(up, "/api/v1/upload?dir=ro", "file:x.txt", "x"), 404) // outside the token
	expect(t, form(up, "/api/v1/upload?dir=pia", "note", "no file"), 400)
	// A link to the upload needs the right to share.
	expect(t, form(up, "/api/v1/upload?dir=pia&share=1", "file:s.png", "s"), 403)
	rec = form(token("upload", "share"), "/api/v1/upload?dir=pia&share=1", "file:s.png", "shot")
	expect(t, rec, 201)
	link, _ := decode[map[string]any](t, rec)["url"].(string)
	if rec := h.share().do("GET", strings.TrimPrefix(link, shareOrigin)+"/file", nil); rec.Code != 200 || rec.Body.String() != "shot" {
		t.Fatalf("shared upload: %d %q (%s)", rec.Code, rec.Body.String(), link)
	}
}
