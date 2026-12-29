package media

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/jpeg"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

// newCacheService builds a Service that needs no ffmpeg; it skips without a
// database.
func newCacheService(t *testing.T, cfg config.Media) (*Service, *store.Store, string) {
	t.Helper()
	st := storetest.New(t)
	root := t.TempDir()
	fsys, err := files.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fsys.Close() })
	s, err := NewService(cfg, st, fsys, root, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s, st, root
}

// secretFile is a file outside both files_root and the cache, such as
// data_dir/secret.key, that rows in the database are made to point at.
func secretFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(p, []byte("TOP SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func checkSecret(t *testing.T, p string) {
	t.Helper()
	if b, err := os.ReadFile(p); err != nil || string(b) != "TOP SECRET" {
		t.Fatalf("the file outside the cache is now %q, %v", b, err)
	}
}

// A thumbnails row pointing elsewhere gets neither that file served nor,
// when the row is replaced, deleted.
func TestThumbnailIgnoresStoredPath(t *testing.T) {
	s, st, root := newCacheService(t, config.Default().Media)
	ctx := context.Background()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 64, 32)), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "photo.jpg"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := s.fs.Stat("photo.jpg")
	if err != nil {
		t.Fatal(err)
	}
	size, mtime := fi.Size(), fi.ModTime().UnixNano()
	secret := secretFile(t)
	if _, err := st.PutThumbnail(ctx, "photo.jpg", size, mtime, secret); err != nil {
		t.Fatal(err)
	}

	f, err := s.Thumbnail(ctx, "photo.jpg")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if bytes.Contains(b, []byte("TOP SECRET")) {
		t.Fatal("served the file that the database row points at")
	}
	if cfg, err := jpeg.DecodeConfig(bytes.NewReader(b)); err != nil || cfg.Width != 64 || cfg.Height != 32 {
		t.Fatalf("not the thumbnail: %v, %+v", err, cfg)
	}
	checkSecret(t, secret)
	// The row now names the cache file, relative to the cache directory.
	name := cacheName("thumbs", cacheKey("photo.jpg", fi, "thumb"), ".jpg")
	if got, err := st.Thumbnail(ctx, "photo.jpg", size, mtime); err != nil || got != name {
		t.Fatalf("stored %q, %v; want %q", got, err, name)
	}
	if f, err = s.Thumbnail(ctx, "photo.jpg"); err != nil {
		t.Fatal(err)
	}
	checkJPEG(t, f, 64, 32)

	// A row of an older version, with the absolute path, still finds its file
	// and gives it up when the source changes.
	old := filepath.Join(s.cacheDir, filepath.FromSlash(name))
	if _, err := st.PutThumbnail(ctx, "photo.jpg", size, mtime, old); err != nil {
		t.Fatal(err)
	}
	if f, err = s.Thumbnail(ctx, "photo.jpg"); err != nil {
		t.Fatal(err)
	}
	checkJPEG(t, f, 64, 32)
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(root, "photo.jpg"), later, later); err != nil {
		t.Fatal(err)
	}
	if f, err = s.Thumbnail(ctx, "photo.jpg"); err != nil {
		t.Fatal(err)
	}
	checkJPEG(t, f, 64, 32)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("the replaced thumbnail was kept: %v", err)
	}
}

// A media_cache row pointing elsewhere gets that file neither streamed nor
// deleted, by a failed open or by eviction.
func TestVariantIgnoresStoredPath(t *testing.T) {
	cfg := config.Default().Media
	cfg.CacheMaxBytes = 1000
	s, st, root := newCacheService(t, cfg)
	ctx := context.Background()
	const variant = "remux-a1"
	if err := os.WriteFile(filepath.Join(root, "movie.mkv"), []byte("not really a movie"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := s.fs.Stat("movie.mkv")
	if err != nil {
		t.Fatal(err)
	}
	secret := secretFile(t)
	put := func(cachePath string, bytes int64) {
		t.Helper()
		if _, err := st.PutMediaCache(ctx, &store.MediaCacheEntry{SourcePath: "movie.mkv", SourceSize: fi.Size(),
			SourceMtime: fi.ModTime().UnixNano(), Variant: variant, CachePath: cachePath, Bytes: bytes, LastUsedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	row := func() error {
		_, err := st.MediaCache(ctx, "movie.mkv", fi.Size(), fi.ModTime().UnixNano(), variant)
		return err
	}

	put(secret, 10)
	if f, err := s.OpenVariant(ctx, "movie.mkv", variant); !errors.Is(err, files.ErrNotFound) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("opened the file that the database row points at: %v", err)
	}
	checkSecret(t, secret)
	if !errors.Is(row(), store.ErrNotFound) {
		t.Fatal("the row without a cache file was kept")
	}

	// Over the size cap, the row goes and the file it points at stays.
	put(secret, 5000)
	s.Evict(ctx)
	checkSecret(t, secret)
	if !errors.Is(row(), store.ErrNotFound) {
		t.Fatal("the row was not evicted")
	}

	// A row of an older version (absolute path) opens and is evicted as before.
	out, err := s.cachePath("media", cacheKey("movie.mkv", fi, variant), ".mp4")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, []byte("remuxed"), 0o600); err != nil {
		t.Fatal(err)
	}
	put(out, 10)
	f, err := s.OpenVariant(ctx, "movie.mkv", variant)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "remuxed" {
		t.Fatalf("variant is %q", b)
	}
	put(out, 5000)
	s.Evict(ctx)
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("the evicted variant was kept: %v", err)
	}
}
