package media

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A path read back from the database is used only if it names a cache file
// of its kind, and then only below the cache directory.
func TestStoredPathsAreConfined(t *testing.T) {
	base := t.TempDir()
	s := &Service{cacheDir: filepath.Join(base, "cache")}
	key := strings.Repeat("ab", 16)
	name := cacheName("thumbs", key, ".jpg")
	thumb := filepath.Join(s.cacheDir, "thumbs", "ab", key+".jpg")
	variant := filepath.Join(s.cacheDir, "media", "ab", key+".mp4")
	secret := filepath.Join(base, "secret.key")
	write := func(p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{thumb, variant, secret} {
		write(p)
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }

	for _, p := range []string{
		secret, "../secret.key", filepath.Join(s.cacheDir, "..", "secret.key"), "thumbs/../../secret.key",
		"thumbs/ab/../../../secret.key", "/etc/passwd", `C:\Windows\win.ini`, `\\host\share\x.jpg`,
		variant, "media/ab/" + key + ".mp4", // a cache file, of another kind
		"thumbs/ab/" + key + ".jpg.tmp", "thumbs/ab/" + key, "thumbs/cd/" + key + ".jpg",
		"thumbs/ab/" + strings.ToUpper(key) + ".jpg", "thumbs/ab/" + key[:30] + "/../" + key + ".jpg",
		"thumbs/ab/" + key + ".jpg/", "thumbs//" + key + ".jpg", "thumbs", "",
	} {
		if got := s.storedName(p, "thumbs", ".jpg"); got != "" {
			t.Errorf("storedName(%q) = %q", p, got)
		}
		s.removeStored(p, "thumbs", ".jpg", "")
	}
	for _, p := range []string{thumb, variant, secret} {
		if !exists(p) {
			t.Fatalf("%s was deleted", p)
		}
	}

	// What this server stores now, and what older versions stored.
	for _, p := range []string{name, thumb} {
		if got := s.storedName(p, "thumbs", ".jpg"); got != name {
			t.Errorf("storedName(%q) = %q, want %q", p, got, name)
		}
	}
	// The entry just written is not deleted as its own predecessor.
	s.removeStored(thumb, "thumbs", ".jpg", name)
	if !exists(thumb) {
		t.Fatal("deleted the file that was to be kept")
	}
	s.removeStored(thumb, "thumbs", ".jpg", "")
	if exists(thumb) {
		t.Fatal("a replaced cache file was not deleted")
	}
}

func TestOpenCacheStaysInside(t *testing.T) {
	base := t.TempDir()
	s := &Service{cacheDir: filepath.Join(base, "cache")}
	key := strings.Repeat("cd", 16)
	name := cacheName("thumbs", key, ".jpg")
	dir := filepath.Join(s.cacheDir, "thumbs", "cd")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(base, "secret.key")
	for p, content := range map[string]string{filepath.Join(dir, key+".jpg"): "thumbnail", secret: "SECRET"} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	longAgo := time.Now().Add(-48 * time.Hour)
	os.Chtimes(filepath.Join(dir, key+".jpg"), longAgo, longAgo)

	f, err := s.openCache(name, true)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 16)
	n, _ := f.Read(b)
	f.Close()
	if string(b[:n]) != "thumbnail" {
		t.Fatalf("read %q", b[:n])
	}
	if fi, err := os.Stat(filepath.Join(dir, key+".jpg")); err != nil || time.Since(fi.ModTime()) > time.Hour {
		t.Error("a used cache file was not marked as used")
	}

	outside := []string{secret, "../secret.key", "thumbs/../../secret.key", "thumbs", "thumbs/cd"}
	// A link out of the cache is not followed (where links can be made).
	if os.Symlink(secret, filepath.Join(dir, "link.jpg")) == nil {
		outside = append(outside, "thumbs/cd/link.jpg")
	}
	for _, p := range outside {
		if f, err := s.openCache(p, true); err == nil {
			f.Close()
			t.Errorf("opened %q", p)
		}
	}
	if fi, err := os.Stat(secret); err != nil || time.Since(fi.ModTime()) > time.Hour {
		t.Fatal(err)
	}
}

func TestStaleCacheEviction(t *testing.T) {
	dir := t.TempDir()
	s := &Service{cacheDir: dir}
	old, fresh, used := filepath.Join(dir, "thumbs", "ab", "old.jpg"), filepath.Join(dir, "subs", "cd", "fresh.vtt"),
		filepath.Join(dir, "thumbs", "ef", "used.jpg")
	longAgo := time.Now().Add(-staleAfter - time.Hour)
	for _, p := range []string{old, fresh, used} {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	os.Chtimes(old, longAgo, longAgo)
	os.Chtimes(used, longAgo, longAgo)
	if !cached(used) {
		t.Fatal("cached(existing) = false")
	}
	if cached(filepath.Join(dir, "thumbs", "missing.jpg")) {
		t.Fatal("cached(missing) = true")
	}
	s.evictStale()
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("stale file kept")
	}
	for _, p := range []string{fresh, used} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s evicted: %v", filepath.Base(p), err)
		}
	}
	// At most one sweep a day.
	os.WriteFile(old, []byte("x"), 0o644)
	os.Chtimes(old, longAgo, longAgo)
	s.evictStale()
	if _, err := os.Stat(old); err != nil {
		t.Error("second sweep ran within a day")
	}
}

func TestFailuresAreRemembered(t *testing.T) {
	var f failures
	if f.has("a") {
		t.Fatal("empty set has a")
	}
	f.add("a")
	if !f.has("a") || f.has("b") {
		t.Fatal("a failure is not remembered by its key")
	}
	f.at["a"] = f.at["a"].Add(-2 * failureTTL)
	if f.has("a") {
		t.Fatal("a failure is remembered past its time")
	}
	for i := range failureMax + 5 {
		f.add(strconv.Itoa(i))
	}
	if len(f.at) > failureMax {
		t.Fatalf("%d failures kept", len(f.at))
	}
}
