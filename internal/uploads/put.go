package uploads

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"syscall"

	tushandler "github.com/tus/tusd/v2/pkg/handler"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
)

// ErrTooLarge and ErrQuota are why Put refused a file.
var (
	ErrTooLarge = errors.New("file too large")
	ErrQuota    = errors.New("quota exceeded")
)

// Put stores body as dir/name for id in one request, for the clients that
// cannot speak tus (curl, ShareX, a camera). Like a tus upload it is staged
// on the destination's filesystem, counted against the quota and never
// overwrites. Only a completed body whose final authorization check
// failed transiently can be resumed via tus. A request body is as
// large as the proxy in front allows (100 MB behind Cloudflare). size is the
// body's length if it is known, else -1.
func (u *Uploads) Put(ctx context.Context, id *httpx.Identity, dir, name string, body io.Reader, size int64) (string, int64, error) {
	if err := files.ValidName(name); err != nil {
		return "", 0, err
	}
	// (A folder that does not exist yet resolves as far as it does, and is made.)
	dir, err := u.files.FS.Authorize(id.Access, dir, files.PermWrite)
	if errors.Is(err, syscall.ENOTDIR) {
		return "", 0, files.ErrNotDir // (what Unix answers of a path that goes on below a file)
	} else if err != nil {
		return "", 0, err
	}
	// What exists of it must be folders, and the folders it makes are held
	// to the rules for new names, as in a tus upload.
	if dir, err = u.reach(dir, -1); err != nil {
		return "", 0, err
	}
	if size > u.maxSize {
		return "", 0, ErrTooLarge
	}
	stage, _ := u.files.FS.ReservedDir(dir, "uploads")
	uploadID := "put-" + auth.NewToken(16)
	staged := stage + "/" + uploadID
	// The quota is taken before anything is written, so the staged file is
	// bounded by it: what the size is not known of may have what is left.
	least, most := size, size
	if size < 0 {
		least, most = 0, u.maxSize
	}
	room, ok := u.files.ReserveUpTo(ctx, staged, id.User, least, most)
	if !ok {
		return "", 0, ErrQuota
	}
	defer u.files.Release(staged)
	root := u.files.FS.Root()
	f, err := root.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return "", 0, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = root.Remove(staged)
		}
	}()
	n, err := io.Copy(f, io.LimitReader(body, room+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	if n > room {
		if room >= u.maxSize {
			return "", 0, ErrTooLarge
		}
		return "", 0, ErrQuota
	}
	if size >= 0 && n != size {
		return "", 0, io.ErrUnexpectedEOF
	}
	// The body took as long as its sender made it take. Who the request acts
	// as, and whether that may write here, is asked again now that it is in:
	// a request held open must not store a file for a session that has ended,
	// a token that is revoked or a grant that is gone.
	fresh, err := current(id)
	if err != nil {
		if n > 0 && !definiteRefusal(err) {
			// Transfer the file to the tus store before releasing the PUT reservation.
			info := tushandler.FileInfo{ID: uploadID, Size: n, MetaData: tushandler.MetaData{"filename": name},
				Storage: map[string]string{storageDir: stage, storageOwner: userOwner(id.User.ID),
					storageUser: strconv.FormatInt(id.User.ID, 10), storageDest: dir, storageName: name}}
			up := rootUpload{root: root, info: info}
			u.files.RestoreReservation(uploadID, id.User.ID, n)
			if saveErr := up.writeInfo(); saveErr != nil {
				u.files.Release(uploadID)
				slog.Error("save upload for retry", "err", saveErr)
				return "", 0, err
			}
			keep = true // the tus store now owns the staged file
			return "", 0, resumableError(err, uploadID)
		}
		return "", 0, err
	}
	id = fresh
	if dir, err = u.files.FS.Authorize(id.Access, dir, files.PermWrite); err != nil {
		return "", 0, err
	}
	final, err := u.moveIn(staged, dir, name)
	if err != nil {
		return "", 0, err
	}
	keep = true
	u.files.AddUsage(id.User.ID, n)
	u.audit.Log(ctx, audit.FileUpload, final, map[string]any{"size": n})
	return final, n, nil
}

// Keep the original response and tell the caller where to resume.
func resumableError(err error, uploadID string) error {
	ref := httpx.Refusal{Status: http.StatusInternalServerError, Body: []byte(`{"error":"internal error"}`),
		Header: http.Header{"Content-Type": {"application/json"}}}
	if original, ok := errors.AsType[*httpx.Refusal](err); ok {
		ref = *original
		ref.Header = original.Header.Clone()
	}
	if ref.Header == nil {
		ref.Header = make(http.Header)
	}
	ref.Header.Set("Upload-Location", AppPrefix+uploadID)
	return &ref
}
