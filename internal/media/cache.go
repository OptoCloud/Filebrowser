package media

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Cache files are found by their cache key, never by a path read back from
// the database. thumbnails.thumb_path and media_cache.cache_path are written
// by this server, but whoever can write to PostgreSQL could put any path
// there, and must not get the server to open or delete that file. So a cache
// file is opened under the name its key gives it, and a stored path is used
// only to delete the file it names, once it has the form of a cache file of
// its kind. Both go through an os.Root on the cache directory.

// cacheName is the name of a cache file below the cache directory,
// slash-separated: 256 subdirectories per kind spread the files.
func cacheName(kind, key, ext string) string {
	return kind + "/" + key[:2] + "/" + key + ext
}

// validCacheName reports whether name is what cacheName makes for some key.
func validCacheName(name, kind, ext string) bool {
	rest, ok := strings.CutPrefix(name, kind+"/")
	if !ok {
		return false
	}
	shard, file, ok := strings.Cut(rest, "/")
	if !ok {
		return false
	}
	key, ok := strings.CutSuffix(file, ext)
	if !ok || len(key) != 32 || shard != key[:2] {
		return false
	}
	for _, c := range []byte(key) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// storedName is the cache name a path stored in the database stands for, or
// "" if it is not a cache file of this kind. Rows written by older versions
// hold absolute paths.
func (s *Service) storedName(p, kind, ext string) string {
	if filepath.IsAbs(p) {
		rel, err := filepath.Rel(s.cacheDir, p)
		if err != nil {
			return ""
		}
		p = rel
	}
	if name := filepath.ToSlash(p); validCacheName(name, kind, ext) {
		return name
	}
	return ""
}

// openCache opens the cache file called name. used marks it as used, for the
// kinds that evictStale sweeps.
func (s *Service) openCache(name string, used bool) (*os.File, error) {
	root, err := os.OpenRoot(s.cacheDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fs.ErrNotExist
	}
	if now := time.Now(); used && now.Sub(fi.ModTime()) > 24*time.Hour {
		_ = root.Chtimes(name, now, now)
	}
	return f, nil
}

// inCache reports whether the cache file called name is there.
func (s *Service) inCache(name string) bool {
	f, err := s.openCache(name, false)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// removeStored deletes the cache file that a stored path names, unless it is
// the file called keep (the same entry, written anew).
func (s *Service) removeStored(p, kind, ext, keep string) {
	if p == "" {
		return
	}
	name := s.storedName(p, kind, ext)
	if name == "" {
		// A cache directory that has moved since, or a row nobody here wrote.
		slog.Warn("media cache: stored path is not a cache file, left alone", "kind", kind, "path", p)
		return
	}
	if name == keep {
		return
	}
	root, err := os.OpenRoot(s.cacheDir)
	if err != nil {
		return
	}
	defer root.Close()
	_ = root.Remove(name)
}

// Thumbnails, subtitles and keyframe lists are small and not tracked by size like remuxed
// variants. Using one refreshes its modification time (at most daily), and
// files unused for staleAfter are deleted; they are regenerated on demand.
const staleAfter = 60 * 24 * time.Hour

// cached reports whether the cache file p exists, marking it as used.
func cached(p string) bool {
	fi, err := os.Stat(p)
	if err != nil {
		return false
	}
	if now := time.Now(); now.Sub(fi.ModTime()) > 24*time.Hour {
		_ = os.Chtimes(p, now, now)
	}
	return true
}

// evictStale deletes thumbnails, subtitles and keyframe lists unused for staleAfter. It walks
// the cache at most once a day.
func (s *Service) evictStale() {
	s.jobsMu.Lock()
	due := time.Since(s.lastStaleEvict) > 24*time.Hour
	if due {
		s.lastStaleEvict = time.Now()
	}
	s.jobsMu.Unlock()
	if !due {
		return
	}
	root, err := os.OpenRoot(s.cacheDir)
	if err != nil {
		return
	}
	defer root.Close()
	cutoff := time.Now().Add(-staleAfter)
	for _, kind := range []string{"thumbs", "subs", "keyframes"} {
		_ = fs.WalkDir(root.FS(), kind, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if fi, err := d.Info(); err == nil && fi.ModTime().Before(cutoff) {
				_ = root.Remove(p)
			}
			return nil
		})
	}
}
