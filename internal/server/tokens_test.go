package server

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/files"
	"filebrowser/internal/store"
)

// An API token acts within the part of its user's access it was made for,
// on the routes that take tokens, and nowhere else.
func TestAPITokens(t *testing.T) {
	h := newHarness(t)
	u := h.user("omar", "user", store.Grant{Path: "omar", Permission: "write"}, store.Grant{Path: "lib", Permission: "read"})
	write(t, h.root, "omar/in/a.txt", "a")
	write(t, h.root, "omar/private/p.txt", "p")
	write(t, h.root, "lib/book.txt", "b")
	write(t, h.root, "other/x.txt", "x")

	// Made from a fresh session only, within what the user has.
	mk := map[string]any{"name": "scanner", "paths": []string{"omar/in"}, "caps": []string{"upload"}}
	expect(t, h.session(u, time.Hour).do("POST", "/api/me/tokens", mk), 401)
	c := h.session(u, time.Minute)
	for _, bad := range []map[string]any{
		{"name": "x", "paths": []string{"other"}, "caps": []string{"read"}},
		{"name": "x", "paths": []string{"lib"}, "caps": []string{"upload"}}, // read-only grant
		{"name": "x", "paths": []string{"omar"}, "caps": []string{"admin"}},
		{"name": "x", "paths": []string{"omar"}, "caps": []string{}},
		{"name": "", "paths": []string{"omar"}, "caps": []string{"read"}},
		{"name": "x", "paths": []string{"omar"}, "caps": []string{"read"}, "allowed_ips": []string{"nonsense"}},
	} {
		if rec := c.do("POST", "/api/me/tokens", bad); rec.Code < 400 {
			t.Errorf("token %v: %d", bad, rec.Code)
		}
	}
	created := decode[map[string]any](t, c.do("POST", "/api/me/tokens", mk))
	upload, _ := created["token"].(string)
	if !strings.HasPrefix(upload, "fbt_") {
		t.Fatalf("created = %v", created)
	}
	mk = map[string]any{"name": "reader", "paths": []string{""}, "caps": []string{"read"}, "allowed_ips": []string{"192.0.2.0/24"}}
	reader, _ := decode[map[string]any](t, c.do("POST", "/api/me/tokens", mk))["token"].(string)

	api := func(tok string) *client {
		a := h.app()
		a.origin = "" // a script: no browser, no Origin
		a.headers["Authorization"] = "Bearer " + tok
		return a
	}
	// The upload token uploads into its folder, and does nothing else.
	up := api(upload)
	rec, _ := up.tusUpload("/api/uploads/", "omar/in", "scan.txt", "scanned")
	expect(t, rec, 204)
	rec, _ = up.tusUpload("/api/uploads/", "omar/private", "scan.txt", "x")
	expect(t, rec, 403)
	expect(t, up.do("POST", "/api/files/mkdir", map[string]string{"path": "omar/in", "name": "2026"}), 200)
	expect(t, up.do("GET", "/api/files?path=omar/in", nil), 403)                                           // no read
	expect(t, up.do("POST", "/api/files/delete", map[string]any{"paths": []string{"omar/in/a.txt"}}), 403) // no modify
	// No token reaches the account, the admin pages or a session.
	for _, p := range []string{"/api/me", "/api/me/tokens", "/api/me/sessions", "/api/admin/users", "/api/trash"} {
		if rec := up.do("GET", p, nil); rec.Code != 403 || !strings.Contains(rec.Body.String(), "token_not_accepted") {
			t.Errorf("GET %s with a token: %d %s", p, rec.Code, rec.Body.String())
		}
	}
	expect(t, up.do("POST", "/api/me/password", map[string]string{"current": "x", "new": "y"}), 403)

	// The read token reads all its user can, from its addresses, read-only.
	rd := api(reader)
	expect(t, rd.do("GET", "/api/files/download?path=omar/private/p.txt", nil), 200)
	expect(t, rd.do("GET", "/api/files/download?path=lib/book.txt", nil), 200)
	expect(t, rd.do("GET", "/api/files/download?path=other/x.txt", nil), 404) // as for its user: not there
	rec, _ = rd.tusUpload("/api/uploads/", "omar/in", "nope.txt", "x")
	expect(t, rec, 403)
	rd.ip = "198.51.100.7"
	expect(t, rd.do("GET", "/api/files?path=omar", nil), 403)
	rd.ip = ""
	// It follows its user's grants as they change.
	if err := h.store.SetGrants(context.Background(), u.ID, []store.Grant{{Path: "omar", Permission: "write"}}); err != nil {
		t.Fatal(err)
	}
	expect(t, rd.do("GET", "/api/files/download?path=lib/book.txt", nil), 404)

	// A cookie beside a token is not looked at; a bad token is refused.
	both := h.session(u, time.Minute)
	both.headers["Authorization"] = "Bearer " + upload
	expect(t, both.do("GET", "/api/me", nil), 403)
	expect(t, api("fbt_"+strings.Repeat("A", 43)).do("GET", "/api/files?path=omar", nil), 401)

	// Revoked, it is gone.
	list := decode[[]map[string]any](t, c.do("GET", "/api/me/tokens", nil))
	if len(list) != 2 || list[0]["hint"] == "" || list[0]["token_hash"] != nil {
		t.Fatalf("tokens = %v", list)
	}
	for _, tk := range list {
		expect(t, c.do("DELETE", "/api/me/tokens/"+itoa(int64(tk["id"].(float64))), nil), 200)
	}
	expect(t, rd.do("GET", "/api/files?path=omar", nil), 401)
	rec, _ = up.tusUpload("/api/uploads/", "omar/in", "late.txt", "x")
	expect(t, rec, 401)
}

func TestAccessNarrow(t *testing.T) {
	owner := &files.Access{Grants: []store.Grant{{Path: "a", Permission: "write"}, {Path: "b/c", Permission: "read"}}}
	for _, tc := range []struct {
		paths []string
		write bool
		p     string
		want  files.Perm
	}{
		{[]string{""}, true, "a/x", files.PermWrite},
		{[]string{""}, true, "b/c/x", files.PermRead}, // never more than the owner
		{[]string{""}, false, "a/x", files.PermRead},
		{[]string{"a/sub"}, true, "a/sub/x", files.PermWrite},
		{[]string{"a/sub"}, true, "a/other", files.PermNone},
		{[]string{"b"}, true, "b/c/x", files.PermRead},
		{[]string{"b"}, true, "b/d", files.PermNone},
		{[]string{"z"}, true, "z", files.PermNone},
	} {
		if got := owner.Narrow(tc.paths, tc.write).Perm(tc.p); got != tc.want {
			t.Errorf("Narrow(%v, %v).Perm(%q) = %v, want %v", tc.paths, tc.write, tc.p, got, tc.want)
		}
	}
	admin := &files.Access{Admin: true}
	if n := admin.Narrow([]string{"x"}, true); n.Admin || n.Perm("x/y") != files.PermWrite || n.Perm("y") != files.PermNone {
		t.Errorf("admin narrowed = %+v", n)
	}
}

// A token narrowed to one folder still counts all its user stores against
// the quota, and cannot touch its user's uploads to other folders.
func TestTokenScopeQuotaAndUploads(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	q := int64(100)
	if err := h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{QuotaBytes: &q}); err != nil {
		t.Fatal(err)
	}
	write(t, h.root, "pia/private/big.bin", strings.Repeat("x", 90))
	os.MkdirAll(filepath.Join(h.root, "pia", "in"), 0o755)
	c := h.session(u, time.Minute)
	mk := map[string]any{"name": "scanner", "paths": []string{"pia/in"}, "caps": []string{"upload"}}
	tok, _ := decode[map[string]any](t, c.do("POST", "/api/me/tokens", mk))["token"].(string)
	api := h.app()
	api.origin = ""
	api.headers["Authorization"] = "Bearer " + tok

	// What lies outside the token's folder is counted.
	rec, _ := api.tusUpload("/api/uploads/", "pia/in", "a.bin", strings.Repeat("y", 20))
	expect(t, rec, http.StatusRequestEntityTooLarge)
	// A one-request upload is refused before its body is stored.
	expect(t, api.do("PUT", "/api/v1/files/pia/in/b.bin", []byte(strings.Repeat("y", 20))), http.StatusRequestEntityTooLarge)
	expect(t, api.do("PUT", "/api/v1/files/pia/in/c.bin", []byte("small")), http.StatusCreated)

	// An upload of the user's to another folder is not the token's.
	sess := h.login("pia")
	sess.headers["Tus-Resumable"] = "1.0.0"
	sess.headers["Upload-Length"] = "3"
	sess.headers["Upload-Metadata"] = tusMeta("filename", "p.bin", "dir", "pia/private")
	rec = sess.do("POST", "/api/uploads/", []byte{})
	expect(t, rec, 201)
	loc, _ := url.Parse(rec.Header().Get("Location"))
	api.headers["Tus-Resumable"] = "1.0.0"
	expect(t, api.do("HEAD", loc.Path, nil), 404)
	api.headers["Content-Type"] = "application/offset+octet-stream"
	api.headers["Upload-Offset"] = "0"
	expect(t, api.do("PATCH", loc.Path, []byte("abc")), 404)
	expect(t, api.do("DELETE", loc.Path, nil), 404)
	expect(t, sess.do("HEAD", loc.Path, nil), 200)
}
