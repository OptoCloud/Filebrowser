package server

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/shares"
)

// authorized cleans a client path and checks that the caller has want on it,
// writing the error response otherwise. It returns the real path.
func (s *Server) authorized(w http.ResponseWriter, r *http.Request, raw string, want files.Perm) (string, bool) {
	p, ok := httpx.CleanPath(w, r, raw)
	if !ok {
		return "", false
	}
	real, err := s.files.FS.Authorize(httpx.IdentityFrom(r.Context()).Access, p, want)
	if err != nil {
		httpx.FileError(w, r, err)
		return "", false
	}
	return real, true
}

// readableFile is authorized for reading a file that is not a directory.
func (s *Server) readableFile(w http.ResponseWriter, r *http.Request, raw string) (string, fs.FileInfo, bool) {
	p, ok := s.authorized(w, r, raw, files.PermRead)
	if !ok {
		return "", nil, false
	}
	fi, err := s.files.FS.Stat(p)
	if err == nil && fi.IsDir() {
		err = files.ErrIsDir
	}
	if err != nil {
		httpx.FileError(w, r, err)
		return "", nil, false
	}
	return p, fi, true
}

// fileOpts controls how serveFile presents user content.
type fileOpts struct {
	inline bool
	// allowPDF permits inline PDF (only on the share origin, which holds no session).
	allowPDF bool
	// frameAncestors, if set, may frame an inline PDF (the preview iframe).
	frameAncestors string
}

// serveFile serves a regular file with range support and safe headers.
func serveFile(w http.ResponseWriter, r *http.Request, fsys *files.FS, p string, o fileOpts) {
	f, fi, err := fsys.OpenFile(p)
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	defer f.Close()
	// What may render in a browser is decided by the content, never the name:
	// a script named photo.jpg is not an image.
	t, err := files.VerifyFile(fi.Name(), f, fi.Size())
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	ct := t.Mime
	inline := o.inline && files.InlineSafe(ct, o.allowPDF)
	httpx.UserContentHeaders(w, ct, inline, fi.Name())
	if inline && ct == "application/pdf" && o.frameAncestors != "" {
		w.Header().Del("X-Frame-Options")
		w.Header().Set("Content-Security-Policy", w.Header().Get("Content-Security-Policy")+"; frame-ancestors "+o.frameAncestors)
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "private, no-cache")
	}
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

// serveOpened serves (and closes) a file the server opened itself, such as a
// cache entry. Headers must already be set.
func serveOpened(w http.ResponseWriter, r *http.Request, f *os.File) {
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		httpx.InternalError(w, r, err)
		return
	}
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

const (
	// Recheck authorization during streaming. A definite refusal ends the
	// download immediately. Abort on the third consecutive lookup failure.
	zipRecheck      = 5 * time.Second
	zipRecheckTries = 3
	// Limit how long a stopped reader holds the connection and open file.
	// Allow long pauses because a broken zip download must restart.
	zipStallTimeout = 15 * time.Minute
)

// serveZip streams a zip of the (authorized, real) paths. allow is consulted
// for the targets of symlinks found inside them.
//
// valid refreshes the permissions used by allow. After a blocked write,
// the next chunk triggers a check if the interval elapsed during the pause.
func (s *Server) serveZip(w http.ResponseWriter, r *http.Request, paths []string, allow func(real string) bool, valid func() error) {
	httpx.UserContentHeaders(w, "application/zip", false, zipName(paths))
	w.Header().Set("Cache-Control", "no-store")
	out := stallWriter{w: w, rc: http.NewResponseController(w), stall: s.zipStall}
	still := every(s.zipRecheck, zipAuthorization(valid, zipRecheckTries))
	if err := s.files.FS.WriteZip(r.Context(), out, paths, allow, still); err != nil {
		// Headers are already sent; abort the connection so the client sees a failure.
		panic(http.ErrAbortHandler)
	}
}

// every is check, asked at most once per interval and taken to hold in
// between (and at first: the request was authorized just now).
func every(interval time.Duration, check func() error) func() error {
	last := time.Now()
	return func() error {
		if time.Since(last) < interval {
			return nil
		}
		err := check()
		last = time.Now()
		return err
	}
}

// Keep the last successful authorization across transient lookup errors.
// A successful recheck resets the consecutive failure count.
func zipAuthorization(check func() error, tries int) func() error {
	failed := 0
	return func() error {
		err := check()
		switch {
		case err == nil:
			failed = 0
			return nil
		case zipRefused(err):
			return err
		}
		if failed++; failed >= tries {
			return err
		}
		slog.Warn("zip authorization recheck failed", "err", err, "failures", failed)
		return nil
	}
}

// Gate refusals below 500, invalid shares and lost grants are definitive.
func zipRefused(err error) bool {
	if no, ok := errors.AsType[*httpx.Refusal](err); ok {
		return no.Status < http.StatusInternalServerError
	}
	return errors.Is(err, shares.ErrInvalid) || errors.Is(err, files.ErrForbidden)
}

// stallWriter writes a response that may take as long as it needs, but not
// stand still: each write must be done within stall. The deadline of the last
// write also bounds the end of the response; the server clears it afterwards.
type stallWriter struct {
	w     http.ResponseWriter
	rc    *http.ResponseController
	stall time.Duration
}

func (s stallWriter) Write(p []byte) (int, error) {
	_ = s.rc.SetWriteDeadline(time.Now().Add(s.stall)) // unsupported in tests
	return s.w.Write(p)
}

func zipName(paths []string) string {
	if len(paths) == 1 && paths[0] != "" {
		return files.Base(paths[0]) + ".zip"
	}
	return "download.zip"
}

func parseID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		httpx.Error(w, http.StatusNotFound, "not found")
		return 0, false
	}
	return n, true
}

// userKey is a rate-limit key scoped to one user.
func userKey(prefix string, userID int64) string { return prefix + ":" + strconv.FormatInt(userID, 10) }
