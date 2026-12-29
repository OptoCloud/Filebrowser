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

// Snapshots are for the versions handlers alone. A grant or a share link at
// the top of a dataset does not browse them, where everything the folder ever
// held is kept, and nothing is created or renamed in them.
func TestSnapshotDirectoriesAreNotBrowsed(t *testing.T) {
	h := newHarnessWith(t, func(c *config.Config) { c.SnapshotsDir = "snaps/daily" })
	h.user("boss", "admin")
	h.user("zoe", "user", store.Grant{Path: "ds", Permission: "write"})
	write(t, h.root, "ds/live.txt", "live")
	write(t, h.root, "ds/.zfs/snapshot/monday/old.txt", "DELETED SINCE")
	write(t, h.root, "ds/snaps/old.txt", "DELETED SINCE")
	write(t, h.root, "snaps/daily/monday/ds/live.txt", "an earlier version")
	dirs := []string{"ds/.zfs", "ds/.zfs/snapshot", "ds/.zfs/snapshot/monday", "ds/.ZFS/snapshot/monday", "ds/.zfs./snapshot/monday",
		"ds/.zf%C5%BF/snapshot/monday", "ds/snaps", "snaps", "snaps/daily/monday/ds"}
	clients := map[string]*client{}
	for _, name := range []string{"boss", "zoe"} {
		c := h.login(name)
		clients[name] = c
		for _, dir := range dirs {
			for _, u := range []string{"/api/files?path=" + dir, "/api/files/download?path=" + dir + "/old.txt", "/api/files/zip?paths=" + dir,
				"/api/thumb?path=" + dir + "/old.txt", "/api/files/sizes?path=" + dir} {
				if rec := c.do("GET", u, nil); rec.Code < 400 || strings.Contains(rec.Body.String(), "DELETED SINCE") {
					t.Errorf("%s: GET %s: %d %q", name, u, rec.Code, rec.Body.String())
				}
			}
			if rec := c.do("POST", "/api/files/mkdir", map[string]string{"path": dir, "name": "mine"}); rec.Code < 400 {
				t.Errorf("%s: mkdir in %s: %d", name, dir, rec.Code)
			}
			if rec := c.do("POST", "/api/files/rename", map[string]string{"path": dir, "name": "renamed"}); rec.Code < 400 {
				t.Errorf("%s: rename of %s: %d", name, dir, rec.Code)
			}
			if rec := c.do("POST", "/api/files/move", map[string]any{"paths": []string{"ds/live.txt"}, "dest": dir}); rec.Code < 400 {
				t.Errorf("%s: move into %s: %d", name, dir, rec.Code)
			}
			if rec := c.do("POST", "/api/files/delete", map[string]any{"paths": []string{dir}}); rec.Code < 400 {
				t.Errorf("%s: delete of %s: %d", name, dir, rec.Code)
			}
			if rec := c.do("POST", "/api/shares", map[string]any{"path": dir}); rec.Code < 400 {
				t.Errorf("%s: share of %s: %d", name, dir, rec.Code)
			}
		}
		for _, bad := range []string{".zfs", ".ZFS", "snaps", "Snaps."} {
			if rec := c.do("POST", "/api/files/mkdir", map[string]string{"path": "ds", "name": bad}); rec.Code < 400 {
				t.Errorf("%s: mkdir %q: %d", name, bad, rec.Code)
			}
			if rec := c.do("POST", "/api/files/rename", map[string]string{"path": "ds/live.txt", "name": bad}); rec.Code < 400 {
				t.Errorf("%s: rename to %q: %d", name, bad, rec.Code)
			}
		}
		list := c.do("GET", "/api/files?path=ds", nil)
		if list.Code != 200 || !strings.Contains(list.Body.String(), "live.txt") || strings.Contains(list.Body.String(), "zfs") ||
			strings.Contains(list.Body.String(), "snaps") {
			t.Errorf("%s: listing: %d %s", name, list.Code, list.Body.String())
		}
		if rec := c.do("GET", "/api/files/zip?paths=ds", nil); rec.Code != 200 || strings.Contains(rec.Body.String(), "DELETED SINCE") {
			t.Errorf("%s: zip holds snapshots (%d)", name, rec.Code)
		}
		if rec := c.do("GET", "/api/search?q=old&path=ds", nil); strings.Contains(rec.Body.String(), "old.txt") {
			t.Errorf("%s: search finds snapshots: %s", name, rec.Body.String())
		}
		// The versions of a file the user may read are still to be had.
		if rec := c.do("GET", "/api/files/version?path=ds/live.txt&snapshot=monday", nil); rec.Code != 200 || rec.Body.String() != "an earlier version" {
			t.Errorf("%s: version: %d %q", name, rec.Code, rec.Body.String())
		}
	}
	for _, p := range []string{"ds/.zfs/snapshot/mine", "ds/.zfs/snapshot/renamed", "ds/renamed", "ds/.zfs/snapshot/live.txt", "ds/snaps/mine", "snaps/mine"} {
		if _, err := os.Lstat(filepath.Join(h.root, filepath.FromSlash(p))); err == nil {
			t.Errorf("%s was created", p)
		}
	}
	if _, err := os.Stat(filepath.Join(h.root, "ds", ".zfs", "snapshot", "monday", "old.txt")); err != nil {
		t.Errorf("the snapshot was touched: %v", err)
	}

	// A link to the dataset's folder serves the folder as it is now.
	created := decode[map[string]any](t, clients["zoe"].do("POST", "/api/shares", map[string]any{"path": "ds"}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	s := h.share()
	for _, u := range []string{"/api/list?path=.zfs", "/api/list?path=.zfs/snapshot/monday", "/api/list?path=.ZFS/snapshot/monday", "/api/list?path=snaps",
		"/file?path=.zfs/snapshot/monday/old.txt", "/file?path=.zfs%20/snapshot/monday/old.txt", "/file?path=snaps/old.txt",
		"/thumb?path=.zfs/snapshot/monday/old.txt"} {
		if rec := s.do("GET", "/s/"+token+u, nil); rec.Code < 400 || strings.Contains(rec.Body.String(), "DELETED SINCE") {
			t.Errorf("share %s: %d %q", u, rec.Code, rec.Body.String())
		}
	}
	if rec := s.do("GET", "/s/"+token+"/api/list", nil); rec.Code != 200 || strings.Contains(rec.Body.String(), "zfs") || strings.Contains(rec.Body.String(), "snaps") {
		t.Errorf("share listing: %d %s", rec.Code, rec.Body.String())
	}
	if rec := s.do("GET", "/s/"+token+"/zip", nil); rec.Code != 200 || strings.Contains(rec.Body.String(), "DELETED SINCE") {
		t.Errorf("share zip holds snapshots (%d)", rec.Code)
	}
	expect(t, s.do("GET", "/s/"+token+"/file?path=live.txt", nil), 200)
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
