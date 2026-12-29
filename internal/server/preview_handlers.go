package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

// fileInfo is what a client needs to choose a viewer: the type verified from
// the file's content and, for archives, whether a password is needed.
type fileInfo struct {
	files.Type
	// ExtMime is what the name claims, for telling the user about a mismatch.
	ExtMime string         `json:"ext_mime"`
	Archive *files.Archive `json:"archive,omitempty"`
}

// maxArchiveEntries bounds an archive index sent to a client.
const maxArchiveEntries = 5000

// inspect returns, for the user userID, the verified type of the file at the
// real path p, cached while its size and modification time are unchanged.
func (s *Server) inspect(ctx context.Context, userID int64, p string) (*fileInfo, error) {
	f, fi, err := s.files.FS.OpenFile(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	size, mtime := fi.Size(), fi.ModTime().UnixNano()
	if raw, err := s.store.FileType(ctx, p, size, mtime); err == nil {
		var info fileInfo
		if json.Unmarshal(raw, &info) == nil {
			return &info, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	t, err := files.VerifyFile(fi.Name(), f, fi.Size())
	if err != nil {
		return nil, err
	}
	info := &fileInfo{Type: t, ExtMime: files.MimeType(fi.Name())}
	if files.IsArchive(t.Mime) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		// Summary only (limit 0); a compressed file that is no archive has none.
		var aerr error
		info.Archive, aerr = files.InspectArchive(ctx, userID, f, size, t.Mime, 0)
		cancel()
		if errors.Is(aerr, context.DeadlineExceeded) || errors.Is(aerr, context.Canceled) || errors.Is(aerr, files.ErrArchiveBusy) {
			return info, nil // too busy to look: answer without it, and do not cache that
		}
	}
	if raw, err := json.Marshal(info); err == nil {
		if err := s.store.PutFileType(context.WithoutCancel(ctx), p, size, mtime, raw); err != nil {
			slog.Warn("cache file type", "err", err)
		}
	}
	return info, nil
}

func (s *Server) handleFileInfo(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authorized(w, r, r.URL.Query().Get("path"), files.PermRead)
	if !ok {
		return
	}
	info, err := s.inspect(r.Context(), httpx.IdentityFrom(r.Context()).User.ID, p)
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, info)
}

// handleArchiveIndex lists what an archive holds, without extracting it.
func (s *Server) handleArchiveIndex(w http.ResponseWriter, r *http.Request) {
	p, ok := s.authorized(w, r, r.URL.Query().Get("path"), files.PermRead)
	if !ok {
		return
	}
	f, fi, err := s.files.FS.OpenFile(p)
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	defer f.Close()
	t, err := files.VerifyFile(fi.Name(), f, fi.Size())
	if err != nil {
		httpx.FileError(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	a, err := files.InspectArchive(ctx, httpx.IdentityFrom(ctx).User.ID, f, fi.Size(), t.Mime, maxArchiveEntries)
	switch {
	case errors.Is(err, files.ErrArchiveBusy):
		// The user's own share of the readers is taken: said at once, so
		// that their requests do not wait in front of everyone else's.
		w.Header().Set("Retry-After", "5")
		httpx.ErrorCode(w, http.StatusTooManyRequests, "busy", "too many archives are being read, try again shortly")
		return
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		// No reader came free in time; the file was not looked at.
		w.Header().Set("Retry-After", "10")
		httpx.ErrorCode(w, http.StatusServiceUnavailable, "busy", "too many archives are being read, try again shortly")
		return
	case err != nil:
		httpx.Error(w, http.StatusUnprocessableEntity, "not a readable archive")
		return
	}
	httpx.JSON(w, http.StatusOK, a)
}
