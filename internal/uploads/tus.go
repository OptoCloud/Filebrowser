package uploads

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"syscall"

	tushandler "github.com/tus/tusd/v2/pkg/handler"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
)

func reject(status int, msg string) tushandler.Error {
	return tushandler.NewError("ERR_FB_REJECTED", msg, status)
}

// refused is the rejection for an identity that did not hold when it was
// asked for again (see httpx.Identity.Current).
func refused(err error) tushandler.Error {
	if ref, ok := errors.AsType[*httpx.Refusal](err); ok && ref.Status < http.StatusInternalServerError {
		if ref.Status == http.StatusUnauthorized {
			return reject(ref.Status, "unauthorized")
		}
		return reject(ref.Status, "forbidden")
	}
	return reject(http.StatusInternalServerError, "internal error")
}

// target validates upload metadata and returns the destination directory
// (relative to files_root) and file name. relativePath supports folder uploads.
//
// dir may name folders that exist under names nobody could give them here
// (made over SMB, say), so by itself it is only cleaned: reach then holds
// what an upload would newly make of it to the rules for new names. With
// strict, for a drop link, every folder named must pass those rules and the
// whole is no deeper than a relative path may be, whether it exists or not:
// the answer must not tell the uploader which folders do.
func target(base string, meta tushandler.MetaData, strict bool) (dir, name string, err error) {
	name = meta["filename"]
	if files.ValidName(name) != nil {
		return "", "", reject(http.StatusBadRequest, `invalid file name (names cannot contain < > : " | ? * or end in a dot or space)`)
	}
	sub, err := files.Clean(meta["dir"])
	if err != nil {
		return "", "", reject(http.StatusBadRequest, "invalid directory")
	}
	if strict && sub != "" {
		for c := range strings.SplitSeq(sub, "/") {
			if files.ValidName(c) != nil {
				return "", "", reject(http.StatusBadRequest, "invalid directory")
			}
		}
	}
	dir = files.Join(base, sub)
	if rp := meta["relativePath"]; rp != "" && rp != name {
		parts := strings.Split(rp, "/")
		if len(parts) > maxDirs || parts[len(parts)-1] != name {
			return "", "", reject(http.StatusBadRequest, "invalid relative path")
		}
		for _, p := range parts[:len(parts)-1] {
			if files.ValidName(p) != nil {
				return "", "", reject(http.StatusBadRequest, "invalid relative path")
			}
			dir = files.Join(dir, p)
		}
	}
	// (One less than a relative path's, for the folder that a drop link may
	// put before these for the uploader's name.)
	if strict && depth(dir)-depth(base) >= maxDirs {
		return "", "", reject(http.StatusBadRequest, "invalid directory")
	}
	if _, err := files.Clean(dir); err != nil {
		return "", "", reject(http.StatusBadRequest, "invalid directory")
	}
	return dir, name, nil
}

// userTarget is target for a user's own upload: where it would go, with
// the user's access to it checked and the path made sure of (see reach).
// Errors are rejections.
func (u *Uploads) userTarget(a *files.Access, meta tushandler.MetaData) (dir, name string, err error) {
	if dir, name, err = target("", meta, false); err != nil {
		return "", "", err
	}
	if dir, err = u.files.FS.Authorize(a, dir, files.PermWrite); errors.Is(err, syscall.ENOTDIR) {
		// (What Unix answers of a path that goes on below a file.)
		return "", "", refuseDir(files.ErrNotDir)
	} else if err != nil {
		return "", "", reject(http.StatusForbidden, "forbidden")
	}
	if dir, err = u.reach(dir, -1); err != nil {
		return "", "", refuseDir(err)
	}
	return dir, name, nil
}

// reserve checks the quota and reserves the upload's bytes under a new upload
// ID, so concurrent uploads cannot together exceed the quota.
func (u *Uploads) reserve(ev tushandler.HookEvent, user *store.User) (string, error) {
	if ev.Upload.SizeIsDeferred {
		return "", reject(http.StatusBadRequest, "upload length required")
	}
	id := auth.NewToken(16)
	if !u.files.Reserve(ev.Context, id, user, ev.Upload.Size) {
		return "", reject(http.StatusRequestEntityTooLarge, "quota exceeded")
	}
	return id, nil
}

func (u *Uploads) appCreate(ev tushandler.HookEvent) (tushandler.HTTPResponse, tushandler.FileInfoChanges, error) {
	id := httpx.IdentityFrom(ev.Context)
	if id == nil {
		return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{}, reject(http.StatusUnauthorized, "unauthorized")
	}
	dir, name, err := u.userTarget(id.Access, ev.Upload.MetaData)
	if err != nil {
		return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{}, err
	}
	uploadID, err := u.reserve(ev, id.User)
	if err != nil {
		return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{}, err
	}
	return tushandler.HTTPResponse{}, u.changes(uploadID, userOwner(id.User.ID), id.User.ID, dir, name), nil
}

func (u *Uploads) appFinish(ev tushandler.HookEvent) (tushandler.HTTPResponse, error) {
	id := httpx.IdentityFrom(ev.Context)
	if id == nil {
		return tushandler.HTTPResponse{}, reject(http.StatusUnauthorized, "unauthorized")
	}
	// The identity is from before the body was read, which took as long as
	// its sender made it take: place as who the request acts as now.
	id, err := id.Current()
	if err != nil {
		no := refused(err)
		if no.HTTPResponse.StatusCode < http.StatusInternalServerError {
			// It cannot be finished any more: nothing of it is kept.
			u.discard(ev.Context, ev.Upload)
		}
		return tushandler.HTTPResponse{}, no
	}
	final, err := u.place(ev, id.Access, "")
	if err != nil {
		return tushandler.HTTPResponse{}, err
	}
	u.files.AddUsage(id.User.ID, ev.Upload.Size)
	u.audit.Log(ev.Context, audit.FileUpload, final, map[string]any{"size": ev.Upload.Size})
	return tushandler.HTTPResponse{Header: tushandler.HTTPHeader{"X-Fb-Path": final}}, nil
}

func (u *Uploads) shareCreate(ev tushandler.HookEvent) (tushandler.HTTPResponse, tushandler.FileInfoChanges, error) {
	none := tushandler.FileInfoChanges{}
	res, _ := ev.Context.Value(shareCtxKey{}).(*shares.Resolved)
	if res == nil || res.Share.Kind != "upload" {
		return tushandler.HTTPResponse{}, none, reject(http.StatusForbidden, "forbidden")
	}
	dir, name, lim, err := u.dropPlan(res, ev.Upload.MetaData, ev.Upload.Size)
	if err != nil {
		return tushandler.HTTPResponse{}, none, err
	}
	uploadID, err := u.reserve(ev, res.Owner)
	if err != nil {
		return tushandler.HTTPResponse{}, none, err
	}
	if err := u.reserveDrop(ev.Context, res.Share.ID, ev.Upload.Size, lim); err != nil {
		u.files.Release(uploadID)
		return tushandler.HTTPResponse{}, none, err
	}
	return tushandler.HTTPResponse{}, u.changes(uploadID, shareOwner(res.Share.ID), res.Owner.ID, dir, name), nil
}

// release gives back what an upload that will not be finished had reserved:
// its owner's quota and, through a drop link, the link's allowance. It is
// called when the upload's staged data has been removed (see
// rootUpload.Terminate), not before: what is on disk stays counted.
func (u *Uploads) release(ctx context.Context, info tushandler.FileInfo) {
	u.files.Release(info.ID)
	u.releaseDrop(ctx, fact(info, storageOwner, legacyOwner), info.Size)
}

// changes records the upload's owner and destination, and stages its data on
// the destination's filesystem so that place can rename it into position.
func (u *Uploads) changes(uploadID, owner string, quotaUser int64, dir, name string) tushandler.FileInfoChanges {
	stage, _ := u.files.FS.ReservedDir(dir, "uploads")
	return tushandler.FileInfoChanges{
		ID:       uploadID,
		MetaData: tushandler.MetaData{"filename": name},
		Storage: map[string]string{storageDir: stage, storageOwner: owner,
			storageUser: strconv.FormatInt(quotaUser, 10), storageDest: dir, storageName: name},
	}
}

func (u *Uploads) shareFinish(ev tushandler.HookEvent) (tushandler.HTTPResponse, error) {
	res, _ := ev.Context.Value(shareCtxKey{}).(*shares.Resolved)
	if res == nil {
		return tushandler.HTTPResponse{}, reject(http.StatusForbidden, "forbidden")
	}
	// The link was resolved before the body was read, which took as long as
	// its sender made it take: it must still stand now (not revoked or
	// expired, its owner still able to write there).
	res, err := u.shares.Refresh(ev.Context, res)
	if errors.Is(err, shares.ErrInvalid) {
		// It cannot be finished any more: nothing of it is kept.
		u.discard(ev.Context, ev.Upload)
		return tushandler.HTTPResponse{}, reject(http.StatusNotFound, "share not found")
	} else if err != nil {
		slog.Error("resolve share again", "upload", ev.Upload.ID, "err", err)
		return tushandler.HTTPResponse{}, reject(http.StatusInternalServerError, "internal error")
	}
	// What the file is, by its content: the name is the uploader's word.
	if lim := u.shares.Limits(res.Share); len(lim.Types) > 0 {
		t, err := u.verify(ev.Upload)
		if err != nil || !lim.Allows(t.Mime) {
			// (finished discards what is refused.)
			return tushandler.HTTPResponse{}, reject(http.StatusUnsupportedMediaType, "this link does not accept this kind of file")
		}
	}
	final, err := u.place(ev, res.Access, res.Root)
	if err != nil {
		return tushandler.HTTPResponse{}, err
	}
	u.files.AddUsage(res.Owner.ID, ev.Upload.Size)
	u.audit.LogUser(ev.Context, &res.Owner.ID, audit.ShareUpload, final,
		map[string]any{"share_id": res.Share.ID, "size": ev.Upload.Size})
	// Uploaders to a drop link learn nothing of what the folder holds: not
	// the path, and not the name the file was stored under either, which is
	// another one ("name (1)") exactly when the name was taken. They are told
	// the name they gave.
	return tushandler.HTTPResponse{Header: tushandler.HTTPHeader{"X-Fb-Name": fact(ev.Upload, storageName, legacyName)}}, nil
}

// verify types a received upload by its content.
func (u *Uploads) verify(info tushandler.FileInfo) (files.Type, error) {
	f, err := u.files.FS.Root().Open(binPath(info))
	if err != nil {
		return files.Type{}, err
	}
	defer f.Close()
	return files.VerifyFile(fact(info, storageName, legacyName), f, info.Size)
}

// discard removes a received upload that is refused or cannot be placed,
// with its reservations. If the data cannot be removed, the upload stays as
// it is, still counted, for Cleanup to try again.
func (u *Uploads) discard(ctx context.Context, info tushandler.FileInfo) {
	up := &rootUpload{root: u.files.FS.Root(), info: info, ended: u.store.ended}
	if err := up.Terminate(ctx); err != nil {
		slog.Error("discard upload", "upload", info.ID, "err", err)
	}
}

// place moves a completed upload to its destination, re-checking permissions.
// within (if not "") confines the destination for share uploads.
func (u *Uploads) place(ev tushandler.HookEvent, a *files.Access, within string) (string, error) {
	dir, name := fact(ev.Upload, storageDest, legacyDir), fact(ev.Upload, storageName, legacyName)
	dir, err := u.files.FS.Authorize(a, dir, files.PermWrite)
	if err != nil || (within != "" && !files.Within(dir, within)) {
		return "", reject(http.StatusForbidden, "forbidden")
	}
	final, err := u.moveIn(binPath(ev.Upload), dir, name)
	if err != nil {
		// tusd sends the error text to the client, and file errors name the
		// real path, which a drop-link uploader must not learn.
		slog.Error("place upload", "upload", ev.Upload.ID, "err", err)
		return "", reject(http.StatusConflict, "cannot store the file under this name")
	}
	_ = u.files.FS.Root().Remove(infoPath(ev.Upload.ID))
	return final, nil
}

// fact reads a server-side upload fact. Uploads started before these moved
// from MetaData to Storage still carry them under the legacy MetaData key.
func fact(info tushandler.FileInfo, key, legacy string) string {
	if v, ok := info.Storage[key]; ok {
		return v
	}
	return info.MetaData[legacy]
}

// guard ensures that only the creator of an upload can resume or cancel it,
// and only with access to where it goes: a token of the user's that may
// write only to one folder cannot touch the user's uploads to another.
func (u *Uploads) guard(next http.Handler, owner func(*http.Request) (string, *files.Access)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want, access := owner(r)
		if want == "" {
			httpx.Error(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		id := strings.Trim(r.URL.Path, "/")
		if id != "" {
			if strings.ContainsAny(id, "/\\.") {
				httpx.Error(w, http.StatusNotFound, "not found")
				return
			}
			up, err := u.store.GetUpload(r.Context(), id)
			if err != nil {
				httpx.Error(w, http.StatusNotFound, "not found")
				return
			}
			info, err := up.GetInfo(r.Context())
			if err != nil || fact(info, storageOwner, legacyOwner) != want {
				httpx.Error(w, http.StatusNotFound, "not found")
				return
			}
			if _, err := u.files.FS.Authorize(access, fact(info, storageDest, legacyDir), files.PermWrite); err != nil {
				httpx.Error(w, http.StatusNotFound, "not found")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (u *Uploads) appOwner(r *http.Request) (string, *files.Access) {
	if id := httpx.IdentityFrom(r.Context()); id != nil {
		return userOwner(id.User.ID), id.Access
	}
	return "", nil
}

func (u *Uploads) shareOwner(r *http.Request) (string, *files.Access) {
	if res, _ := r.Context().Value(shareCtxKey{}).(*shares.Resolved); res != nil {
		return shareOwner(res.Share.ID), res.Access
	}
	return "", nil
}

// withShare resolves the share from the token header and checks the password cookie.
func (u *Uploads) withShare(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := u.shares.Resolve(r.Context(), r.Header.Get(ShareHeader))
		if errors.Is(err, shares.ErrInvalid) || (err == nil && res.Share.Kind != "upload") {
			if u.failedLookup != nil && !u.failedLookup(httpx.LimitKey(r.Context())) {
				w.Header().Set("Retry-After", "60")
				httpx.Error(w, http.StatusTooManyRequests, "too many attempts, try again later")
				return
			}
			httpx.Error(w, http.StatusNotFound, "share not found")
			return
		} else if err != nil {
			httpx.InternalError(w, r, err)
			return
		}
		if !u.shares.Unlocked(r, res.Share) {
			httpx.Error(w, http.StatusUnauthorized, "password required")
			return
		}
		if ok, err := u.shares.Session(r.Context(), nil, r, res.Share); err != nil {
			httpx.InternalError(w, r, err)
			return
		} else if !ok {
			httpx.ErrorCode(w, http.StatusForbidden, "in_use", "this link is in use in another browser")
			return
		}
		if r.Method == http.MethodPost && u.allowDrop != nil && !u.allowDrop(httpx.LimitKey(r.Context())) {
			w.Header().Set("Retry-After", "60")
			httpx.Error(w, http.StatusTooManyRequests, "too many uploads, try again later")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), shareCtxKey{}, res)))
	})
}
