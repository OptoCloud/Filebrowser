package media

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/sandbox"
	"filebrowser/internal/store"
)

type Service struct {
	cfg       config.Media
	store     *store.Store
	fs        *files.FS
	filesRoot string
	cacheDir  string
	runner    *Runner

	probes flights[*Probe]
	thumbs flights[string]
	subs   flights[string]
	// noThumb holds the files a thumbnail could not be made for.
	noThumb failures
	// thumbSem bounds pure-Go image decoding (memory heavy).
	thumbSem *turns

	jobsMu         sync.Mutex
	jobs           map[string]*Job
	lastStaleEvict time.Time

	hlsMu    sync.Mutex
	hls      map[string]*hlsSession
	hlsBytes int64 // segments on disk, all sessions
	hlsPlans flights[*hlsSession]
	// hlsPlanning and hlsLists bound the sessions being planned for a user
	// and the playlists being written to them.
	hlsPlanning, hlsLists userLimit
	// noHLS holds the files that cannot be planned as live HLS.
	noHLS failures
}

func NewService(cfg config.Media, st *store.Store, fsys *files.FS, filesRoot, cacheDir string) (*Service, error) {
	abs, err := filepath.Abs(filesRoot)
	if err != nil {
		return nil, err
	}
	cacheAbs, err := filepath.Abs(cacheDir)
	if err != nil {
		return nil, err
	}
	// Leftovers of interrupted jobs and live streams.
	_ = os.RemoveAll(filepath.Join(cacheAbs, ".jobs"))
	_ = os.RemoveAll(filepath.Join(cacheAbs, "hls"))
	for _, d := range []string{"thumbs", "media", "subs", ".jobs", "hls"} {
		if err := os.MkdirAll(filepath.Join(cacheAbs, d), 0o750); err != nil {
			return nil, err
		}
	}
	// What the operator turned off is said once, where it will be seen.
	if cfg.Sandbox == "bwrap" && !cfg.Seccomp {
		slog.Warn("media.seccomp = false: ffmpeg runs in bubblewrap without the system call filter")
	}
	if cfg.MemoryLimitMB <= 0 {
		slog.Warn("media.memory_limit_mb = 0: ffmpeg runs without a memory limit of its own")
	}
	return &Service{
		cfg: cfg, store: st, fs: fsys, filesRoot: abs, cacheDir: cacheAbs,
		runner:   NewRunner(cfg),
		thumbSem: newTurns(2), // up to 80 MP each, about 320 MB decoded
		jobs:     map[string]*Job{},
		hls:      map[string]*hlsSession{},
	}, nil
}

// SelfTest runs ffmpeg through the configured sandbox once, so a sandbox that
// cannot start (for example bubblewrap in an LXC container without nesting),
// one that would lack its system call filter, or an ffmpeg without the fd:
// protocol (older than 6.0) fails at startup instead of on every request.
func (s *Service) SelfTest(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := run(s.runner.Command(ctx, "ffmpeg", nil, "", func(string) []string {
		return []string{"-hide_banner", "-protocols"}
	}))
	if err != nil {
		return fmt.Errorf("media self-test (sandbox %q): %w", s.cfg.Sandbox, err)
	}
	if runtime.GOOS == "linux" && !hasInputProtocol(string(out), "fd") {
		return errors.New("media self-test: ffmpeg lacks the fd: protocol; ffmpeg 6.0 or newer is required")
	}
	return nil
}

func hasInputProtocol(list, name string) bool {
	in := false
	for line := range strings.SplitSeq(list, "\n") {
		switch line = strings.TrimSpace(line); line {
		case "Input:":
			in = true
		case "Output:":
			in = false
		case name:
			if in {
				return true
			}
		}
	}
	return false
}

// open opens a regular file through the confined root.
func (s *Service) open(path string) (*Input, fs.FileInfo, error) {
	f, fi, err := s.fs.OpenFile(path)
	if err != nil {
		return nil, nil, err
	}
	return &Input{File: f, Path: filepath.Join(s.filesRoot, filepath.FromSlash(path))}, fi, nil
}

func cacheKey(path string, fi fs.FileInfo, extra string) string {
	h := sha256.Sum256([]byte(path + "\x00" + strconv.FormatInt(fi.Size(), 10) + "\x00" +
		strconv.FormatInt(fi.ModTime().UnixNano(), 10) + "\x00" + extra))
	return hex.EncodeToString(h[:16])
}

// cachePath is the path at which to write the cache file of kind for key
// (see cacheName), with its directory made.
func (s *Service) cachePath(kind, key, ext string) (string, error) {
	p := filepath.Join(s.cacheDir, filepath.FromSlash(cacheName(kind, key, ext)))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return "", err
	}
	return p, nil
}

// streamArgs maps the video stream (copied, or none) and the variant's audio
// stream (copied, or transcoded to AAC with at most maxChannels channels).
func streamArgs(probe *Probe, video *Stream, spec variantSpec, maxChannels int) []string {
	var args []string
	if video != nil {
		args = append(args, "-map", "0:"+strconv.Itoa(video.Index), "-c:v", "copy")
		if video.Codec == "hevc" {
			args = append(args, "-tag:v", "hvc1") // required by Safari
		}
	} else {
		args = append(args, "-vn")
	}
	if spec.audio >= 0 {
		args = append(args, "-map", "0:"+strconv.Itoa(spec.audio))
		if spec.transcodeAudio {
			ch := 2
			for _, st := range probe.Streams {
				if st.Index == spec.audio && st.Channels > 2 {
					ch = min(st.Channels, maxChannels)
				}
			}
			args = append(args, "-c:a", "aac", "-ac", strconv.Itoa(ch), "-b:a", strconv.Itoa(96*ch)+"k")
		} else {
			args = append(args, "-c:a", "copy")
		}
	}
	return args
}

// OpenVariant opens a cached variant for streaming.
func (s *Service) OpenVariant(ctx context.Context, path, variant string) (*os.File, error) {
	if _, err := parseVariant(variant); err != nil {
		return nil, files.ErrBadPath
	}
	fi, err := s.fs.Stat(path)
	if err != nil {
		return nil, err
	}
	e, err := s.store.MediaCache(ctx, path, fi.Size(), fi.ModTime().UnixNano(), variant)
	if errors.Is(err, store.ErrNotFound) {
		return nil, files.ErrNotFound
	} else if err != nil {
		return nil, err
	}
	// The row says that the variant was made; where it is follows from the key.
	f, err := s.openCache(cacheName("media", cacheKey(path, fi, variant), ".mp4"), false)
	if err != nil {
		_ = s.store.DeleteMediaCache(ctx, path, variant)
		return nil, files.ErrNotFound
	}
	if time.Since(e.LastUsedAt) > time.Minute {
		_ = s.store.TouchMediaCache(ctx, path, variant, time.Now())
	}
	return f, nil
}

// Evict deletes least recently used variants until the cache fits its cap,
// stale thumbnails and subtitles, and forgets finished job records.
func (s *Service) Evict(ctx context.Context) {
	s.evictStale()
	s.evictHLS()
	s.jobsMu.Lock()
	for k, j := range s.jobs {
		if !j.finished.IsZero() && time.Since(j.finished) > 10*time.Minute {
			delete(s.jobs, k)
		}
	}
	s.jobsMu.Unlock()
	if s.cfg.CacheMaxBytes <= 0 {
		return
	}
	total, err := s.store.MediaCacheTotal(ctx)
	if err != nil {
		return
	}
	for total > s.cfg.CacheMaxBytes {
		lru, err := s.store.MediaCacheLRU(ctx, 50)
		if err != nil || len(lru) == 0 {
			return
		}
		for _, e := range lru {
			if total <= s.cfg.CacheMaxBytes {
				return
			}
			s.removeStored(e.CachePath, "media", ".mp4", "")
			if err := s.store.DeleteMediaCache(ctx, e.SourcePath, e.Variant); err != nil {
				return
			}
			total -= e.Bytes
		}
	}
}

// jobDir creates a private scratch directory for one ffmpeg run. Only this
// directory is writable inside the sandbox; results are validated and moved
// into the shared cache by publish, so a compromised ffmpeg cannot read or
// overwrite other cache entries.
func (s *Service) jobDir() (string, func(), error) {
	dir, err := os.MkdirTemp(filepath.Join(s.cacheDir, ".jobs"), "job")
	if err != nil {
		return "", nil, err
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// publish checks a job output and moves it into the cache. The process that
// wrote it has exited by now. What it could do to the file besides writing
// it must not come along: a moved file keeps the access list it had in the
// job directory, with the sandbox's entry and any the process added itself.
//
// Two calls may publish the same cache file at the same time (see
// byRequester): both made it from the same file under the same key.
func publish(tmp, out string, check func(*os.File) error) error {
	fi, err := os.Lstat(tmp)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || fi.Size() == 0 {
		return fmt.Errorf("%w: invalid output", ErrConvert)
	}
	if check != nil {
		f, err := os.Open(tmp) // #nosec G304 -- path inside the server's job dir
		if err != nil {
			return err
		}
		err = check(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrConvert, err)
		}
	}
	if err := place(tmp, out); err != nil {
		return err
	}
	if err := sandbox.ResetACL(out); err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("publish %s: %w", filepath.Base(out), err)
	}
	return nil
}

// place moves tmp to the cache file out, replacing it. Where a file that is
// open cannot be replaced (Windows, while the one already there is being
// served), the cache file that is there stands: it has the same key, so it
// was made from the same file.
func place(tmp, out string) error {
	err := os.Rename(tmp, out)
	if err == nil || runtime.GOOS != "windows" || errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if fi, serr := os.Lstat(out); serr != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return err
	}
	_ = os.Remove(tmp)
	return nil
}
