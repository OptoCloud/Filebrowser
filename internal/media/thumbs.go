package media

import (
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "golang.org/x/image/bmp"
	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"

	"filebrowser/internal/files"
	"filebrowser/internal/store"
)

const (
	thumbSize      = 400
	maxImagePixels = 80_000_000
	maxImageBytes  = 200 << 20
)

var ErrNoThumbnail = errors.New("no thumbnail for this file")

// errThumbMade ends the making of a thumbnail that is there already.
var errThumbMade = errors.New("thumbnail made meanwhile")

var pureGoImages = map[string]bool{"image/jpeg": true, "image/png": true, "image/gif": true, "image/webp": true, "image/bmp": true}

// CanThumbnail reports whether a thumbnail can be attempted for a MIME type.
func CanThumbnail(mime string) bool {
	return pureGoImages[mime] || strings.HasPrefix(mime, "video/") || strings.HasPrefix(mime, "audio/") ||
		mime == "image/heic" || mime == "image/heif" || mime == "image/avif" || mime == "image/tiff"
}

// Thumbnail opens the cached JPEG thumbnail of a file, generating it lazily.
func (s *Service) Thumbnail(ctx context.Context, path string) (*os.File, error) {
	mime := files.MimeType(path)
	if !CanThumbnail(mime) {
		return nil, ErrNoThumbnail
	}
	fi, err := s.fs.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, ErrNoThumbnail
	}
	size, mtime := fi.Size(), fi.ModTime().UnixNano()
	key := cacheKey(path, fi, "thumb")
	name := cacheName("thumbs", key, ".jpg")
	// The row says that the thumbnail was made; where it is follows from the
	// key, not from the path stored with it.
	if _, err := s.store.Thumbnail(ctx, path, size, mtime); err == nil {
		if f, err := s.openCache(name, true); err == nil {
			return f, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if s.noThumb.has(key) {
		return nil, ErrNoThumbnail
	}
	_, err = s.thumbs.do(ctx, byRequester(ctx, key), func(ctx context.Context) (string, error) {
		out, err := s.cachePath("thumbs", key, ".jpg")
		if err != nil {
			return "", err
		}
		// Asked once the slot is held: another requester's call may have
		// made the thumbnail, or found that there is none, while this one
		// waited (see byRequester).
		settled := func() error {
			if s.noThumb.has(key) {
				return ErrNoThumbnail
			}
			if _, err := s.store.Thumbnail(ctx, path, size, mtime); err == nil && s.inCache(name) {
				return errThumbMade
			}
			return nil
		}
		if pureGoImages[mime] {
			err = s.thumbImage(ctx, path, out, settled)
		} else {
			err = s.thumbFFmpeg(ctx, path, out, strings.HasPrefix(mime, "video/"), settled)
		}
		if errors.Is(err, errThumbMade) {
			return name, nil
		}
		if err != nil {
			return "", err
		}
		old, err := s.store.PutThumbnail(context.WithoutCancel(ctx), path, size, mtime, name)
		s.removeStored(old, "thumbs", ".jpg", name)
		return name, err
	})
	// A file that cannot be thumbnailed is not tried again for a while, or
	// every listing of its folder would decode it or run ffmpeg on it anew.
	// (Not when the request was given up: ffmpeg was then stopped, not defeated.)
	if errors.Is(err, ErrNoThumbnail) && ctx.Err() == nil {
		s.noThumb.add(key)
	}
	if err != nil {
		return nil, err
	}
	f, err := s.openCache(name, false)
	if err != nil {
		return nil, files.ErrNotFound
	}
	return f, nil
}

// failures remembers, for a time, the files (by cache key: path, size and
// modification time) that something could not be made for.
type failures struct {
	mu sync.Mutex
	at map[string]time.Time
}

const (
	failureTTL = time.Hour
	failureMax = 10000
)

func (f *failures) has(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.at[key]
	if ok && time.Since(t) > failureTTL {
		delete(f.at, key)
		return false
	}
	return ok
}

func (f *failures) add(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.at == nil {
		f.at = map[string]time.Time{}
	}
	if len(f.at) >= failureMax {
		for k, t := range f.at {
			if time.Since(t) > failureTTL {
				delete(f.at, k)
			}
		}
		if len(f.at) >= failureMax {
			clear(f.at) // all recent: start over rather than grow
		}
	}
	f.at[key] = time.Now()
}

// thumbImage decodes the image at path and writes its thumbnail to out.
// settled is asked once the task has its slot; its error ends the task.
func (s *Service) thumbImage(ctx context.Context, path, out string, settled func() error) error {
	// In turn among those asking: one user's folder of large images must not
	// keep everyone else's thumbnails waiting behind all of it.
	release, err := s.thumbSem.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	if err := settled(); err != nil {
		return err
	}
	f, fi, err := s.fs.OpenFile(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi.Size() > maxImageBytes {
		return ErrNoThumbnail
	}
	// Reject decompression bombs before allocating.
	cfg, _, err := image.DecodeConfig(f)
	if err != nil {
		return ErrNoThumbnail
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > maxImagePixels {
		return ErrNoThumbnail
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	orientation := 1
	if files.MimeType(path) == "image/jpeg" {
		orientation = jpegOrientation(f)
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	img, _, err := image.Decode(f)
	if err != nil {
		return ErrNoThumbnail
	}
	b := img.Bounds()
	w, h := fit(b.Dx(), b.Dy(), thumbSize)
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.ApproxBiLinear.Scale(dst, dst.Bounds(), img, b, draw.Src, nil)
	return writeJPEG(out, orient(dst, orientation))
}

func fit(w, h, box int) (int, int) {
	if w <= box && h <= box {
		return w, h
	}
	if w >= h {
		return box, max(1, h*box/w)
	}
	return max(1, w*box/h), box
}

// writeJPEG writes img to the cache file out. Two calls may write the same
// thumbnail at the same time (see byRequester), so each writes a file of its
// own beside out before it is moved there.
func writeJPEG(out string, img image.Image) error {
	f, err := os.CreateTemp(filepath.Dir(out), filepath.Base(out)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := jpeg.Encode(f, img, &jpeg.Options{Quality: 80}); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := place(tmp, out); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// thumbFFmpeg has ffmpeg write the thumbnail of the file at path to out.
// settled is asked once the task has its slot; its error ends the task.
func (s *Service) thumbFFmpeg(ctx context.Context, path, out string, video bool, settled func() error) error {
	seek := 0.0
	if video {
		seek = 5
		if p, err := s.Probe(ctx, path); err == nil && p.Duration > 0 {
			seek = p.Duration * 0.1
		}
	}
	release, err := s.runner.AcquireLight(ctx)
	if err != nil {
		return err
	}
	defer release()
	if err := settled(); err != nil {
		return err
	}
	jobDir, done, err := s.jobDir()
	if err != nil {
		return err
	}
	defer done()
	tmp := filepath.Join(jobDir, "thumb.jpg")
	attempt := func(seek float64) error {
		in, _, err := s.open(path)
		if err != nil {
			return err
		}
		defer in.File.Close()
		tctx, cancel := context.WithTimeout(ctx, s.cfg.ProbeTimeout.Duration)
		defer cancel()
		cmd := s.runner.Command(tctx, "ffmpeg", in, jobDir, func(input string) []string {
			var pre []string
			if seek > 0 {
				pre = []string{"-ss", strconv.FormatFloat(seek, 'f', 2, 64)}
			}
			return append(ffmpegArgs(input, pre...), "-map", "0:v:0", "-frames:v", "1",
				// Fit within the box without upscaling.
				"-vf", fmt.Sprintf("scale='min(%d,iw)':'min(%d,ih)':force_original_aspect_ratio=decrease", thumbSize, thumbSize),
				"-f", "image2", "-c:v", "mjpeg", "-q:v", "4", tmp)
		})
		_, err = run(cmd)
		return err
	}
	if err := attempt(seek); err != nil {
		if seek == 0 {
			return ErrNoThumbnail
		}
		if err := attempt(0); err != nil {
			return ErrNoThumbnail
		}
	}
	err = publish(tmp, out, func(f *os.File) error {
		cfg, err := jpeg.DecodeConfig(f)
		if err != nil || cfg.Width > thumbSize || cfg.Height > thumbSize {
			return errors.New("invalid thumbnail")
		}
		return nil
	})
	if errors.Is(err, ErrConvert) || errors.Is(err, os.ErrNotExist) {
		return ErrNoThumbnail
	}
	return err
}
