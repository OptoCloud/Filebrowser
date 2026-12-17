package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/store"
)

// F1: a relative symlink that stays inside files_root must not carry a user
// (or a share) across grant boundaries.
func TestInRootSymlinkDoesNotCrossGrants(t *testing.T) {
	h := newHarness(t)
	write(t, h.root, "private/secret.txt", "TOP SECRET")
	write(t, h.root, "pub/ok.txt", "ok")
	if err := os.Symlink(filepath.Join("..", "private"), filepath.Join(h.root, "pub", "link")); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	if err := os.Symlink(filepath.Join("..", "private", "secret.txt"), filepath.Join(h.root, "pub", "file-link.txt")); err != nil {
		t.Fatal(err)
	}
	h.user("sym", "user", store.Grant{Path: "pub", Permission: "write"})
	c := h.login("sym")
	for _, u := range []string{
		"/api/files/download?path=pub/link/secret.txt", "/api/files/download?path=pub/file-link.txt",
		"/api/files?path=pub/link", "/api/thumb?path=pub/file-link.txt",
	} {
		if rec := c.do("GET", u, nil); rec.Code == 200 {
			t.Errorf("%s: 200 %q", u, rec.Body.String())
		}
	}
	list := c.do("GET", "/api/files?path=pub", nil)
	if strings.Contains(list.Body.String(), "link") {
		t.Errorf("listing shows links to other grants: %s", list.Body.String())
	}
	rec := c.do("GET", "/api/files/zip?paths=pub", nil)
	if strings.Contains(rec.Body.String(), "TOP SECRET") {
		t.Error("zip followed a link out of the grant")
	}
	if rec := c.do("POST", "/api/shares", map[string]any{"path": "pub/link"}); rec.Code == 200 {
		t.Error("shared a symlinked path outside the grant")
	}
	if rec := c.do("POST", "/api/files/mkdir", map[string]string{"path": "pub/link", "name": "x"}); rec.Code == 200 {
		t.Error("created a folder through a link outside the grant")
	}

	// A share of pub must not serve the target of an in-share symlink.
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "pub"}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	s := h.share()
	for _, u := range []string{"/s/" + token + "/file?path=file-link.txt", "/s/" + token + "/file?path=link/secret.txt", "/s/" + token + "/api/list?path=link"} {
		if rec := s.do("GET", u, nil); rec.Code == 200 {
			t.Errorf("share %s: 200", u)
		}
	}
	if rec := s.do("GET", "/s/"+token+"/zip", nil); strings.Contains(rec.Body.String(), "TOP SECRET") {
		t.Error("share zip followed a link out of the share")
	}
}

// F2: subtitle sidecars must be authorized on their own path.
func TestSubtitleSidecarOutsideGrant(t *testing.T) {
	h := newHarness(t)
	write(t, h.root, "vault/pub/movie.mkv", "x")
	write(t, h.root, "vault/secret.srt", "1\n00:00:00,000 --> 00:00:01,000\nCANARY\n")
	h.user("subs", "user", store.Grant{Path: "vault/pub", Permission: "read"})
	c := h.login("subs")
	for _, u := range []string{
		"/api/media/subtitle?path=vault/pub&sidecar=secret.srt",
		"/api/media/subtitle?path=vault/pub/movie.mkv&sidecar=..%2Fsecret.srt",
	} {
		rec := c.do("GET", u, nil)
		if rec.Code == 200 || strings.Contains(rec.Body.String(), "CANARY") {
			t.Errorf("%s: %d %q", u, rec.Code, rec.Body.String())
		}
	}
}

func TestFolderSizes(t *testing.T) {
	h := newHarness(t)
	h.user("wes", "user", store.Grant{Path: "wes", Permission: "read"}, store.Grant{Path: "deep/inner", Permission: "read"})
	write(t, h.root, "wes/a/1.bin", strings.Repeat("x", 100))
	write(t, h.root, "wes/a/sub/2.bin", strings.Repeat("x", 50))
	write(t, h.root, "wes/b/3.bin", "xyz")
	write(t, h.root, "wes/file.txt", "not a folder")
	write(t, h.root, "deep/inner/x.bin", "12345")
	write(t, h.root, "deep/secret/y.bin", strings.Repeat("s", 999))
	c := h.login("wes")
	got := decode[map[string]any](t, c.do("GET", "/api/files/sizes?path=wes", nil))
	sizes := got["sizes"].(map[string]any)
	if sizes["a"] != float64(150) || sizes["b"] != float64(3) || len(sizes) != 2 || got["partial"] != false {
		t.Fatalf("sizes = %v", got)
	}
	// A folder that only leads to a grant is not added up: it holds what the user may not see.
	if got := decode[map[string]any](t, c.do("GET", "/api/files/sizes?path=", nil)); got["sizes"].(map[string]any)["deep"] != nil {
		t.Fatalf("root sizes = %v", got)
	}
	if got := decode[map[string]any](t, c.do("GET", "/api/files/sizes?path=deep", nil)); got["sizes"].(map[string]any)["inner"] != float64(5) ||
		got["sizes"].(map[string]any)["secret"] != nil {
		t.Fatalf("deep sizes = %v", got)
	}
	expect(t, c.do("GET", "/api/files/sizes?path=deep/secret", nil), 404)
}

// Snapshots of files_root offer the earlier versions of a file.
func TestEarlierVersions(t *testing.T) {
	h := newHarnessWith(t, func(c *config.Config) { c.SnapshotsDir = "snaps" })
	h.user("xia", "user", store.Grant{Path: "xia", Permission: "read"})
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snap := func(name, rel, content string, at time.Time) {
		write(t, h.root, "snaps/"+name+"/"+rel, content)
		os.Chtimes(filepath.Join(h.root, "snaps", name, filepath.FromSlash(rel)), at, at)
	}
	write(t, h.root, "xia/doc.txt", "version three")
	snap("2026-01-01", "xia/doc.txt", "version one", old)
	snap("2026-01-02", "xia/doc.txt", "version one", old) // unchanged that day
	snap("2026-01-03", "xia/doc.txt", "version two!", old.Add(48*time.Hour))
	snap("2026-01-03", "xia/gone.txt", "deleted since", old)
	snap("2026-01-03", "other/secret.txt", "not hers", old)
	os.Symlink(filepath.Join(h.root, "snaps/2026-01-03/other/secret.txt"), filepath.Join(h.root, "snaps/2026-01-03/xia/link.txt"))
	c := h.login("xia")
	if me := decode[map[string]any](t, c.do("GET", "/api/me", nil)); me["snapshots"] != true {
		t.Fatalf("me.snapshots = %v", me["snapshots"])
	}
	type versions struct {
		Versions []struct {
			Snapshot string
			Size     int64
		}
	}
	v := decode[versions](t, c.do("GET", "/api/files/versions?path=xia/doc.txt", nil)).Versions
	if len(v) != 2 || v[0].Snapshot != "2026-01-03" || v[1].Snapshot != "2026-01-02" || v[1].Size != 11 {
		t.Fatalf("versions = %+v", v)
	}
	rec := c.do("GET", "/api/files/version?path=xia/doc.txt&snapshot=2026-01-02", nil)
	if rec.Code != 200 || rec.Body.String() != "version one" || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("version: %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Disposition"))
	}
	// A file deleted since is still to be had where the user may read.
	if v := decode[versions](t, c.do("GET", "/api/files/versions?path=xia/gone.txt", nil)).Versions; len(v) != 1 {
		t.Fatalf("versions of a deleted file = %+v", v)
	}
	// Not outside the user's access, by path, by snapshot name or through a link in the snapshot.
	for _, q := range []string{"path=other/secret.txt&snapshot=2026-01-03", "path=xia/doc.txt&snapshot=../snaps/2026-01-03",
		"path=xia/doc.txt&snapshot=..", "path=xia/link.txt&snapshot=2026-01-03", "path=xia/doc.txt&snapshot=nope"} {
		if rec := c.do("GET", "/api/files/version?"+q, nil); rec.Code < 400 {
			t.Errorf("GET version?%s: %d %q", q, rec.Code, rec.Body.String())
		}
	}
	expect(t, c.do("GET", "/api/files/versions?path=other/secret.txt", nil), 404)
}

// Without snapshots_dir there are no versions, and a snapshot name is never
// taken for a folder of live files.
func TestVersionsWithoutSnapshots(t *testing.T) {
	h := newHarness(t)
	h.user("yan", "user", store.Grant{Path: "yan", Permission: "read"})
	write(t, h.root, "yan/report.txt", "mine")
	write(t, h.root, "private/yan/report.txt", "not mine")
	c := h.login("yan")
	expect(t, c.do("GET", "/api/files/version?path=yan/report.txt&snapshot=private", nil), 404)
}
