package uploads

import (
	"context" // #nosec G501 -- the bucket's part checksums are MD5; this checks transport, not authenticity
	"log/slog"
	"net/http"
	"sync"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/r2"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
)

// Uploads through an R2 bucket.
//
// A reverse proxy or tunnel in front of the server limits how much a request
// may carry (100 MB with Cloudflare), and every byte of a tus upload passes
// through it. With a bucket configured, a large file instead goes from the
// browser straight to the bucket, in parts, and the server pulls it from
// there afterwards: only small requests reach the server.
//
// The browser never holds the bucket's credentials. It asks the server for
// each part's address, which the server signs for that upload, that part
// number and that exact size, valid for a few minutes; the server itself
// starts and completes the upload in the bucket. So what is accepted is
// decided before any of it is sent, exactly as for a tus upload: the
// destination, the quota, and a drop link's limits. When the browser reports
// the last part, the server checks with the bucket that every part is there
// at its size, completes the object, pulls it into staging on the
// destination's filesystem (checking each part against the checksum the
// bucket holds), places it like any upload, and deletes it from the bucket.

const (
	r2PresignTTL = 15 * time.Minute
	// r2MaxParts is the most parts S3 allows in an upload.
	r2MaxParts = 10000
)

// R2 is the bucket side of Uploads; nil without a bucket.
type R2 struct {
	u      *Uploads
	client *r2.Client
	cfg    config.R2
	store  *store.Store
	wake   chan struct{}

	// opening is the bytes of uploads being begun that are not yet recorded
	// as pending, so that uploads begun together cannot all take the same
	// room in the bucket.
	roomMu  sync.Mutex
	opening int64

	// App and Share are the handlers for the app origin (the caller's
	// identity in the context) and the share origin (X-Share-Token).
	App, Share http.Handler
}

// EnableR2 routes large uploads through the bucket of client.
func (u *Uploads) EnableR2(client *r2.Client, cfg config.R2) *R2 {
	r := &R2{u: u, client: client, cfg: cfg, store: u.shares.Store, wake: make(chan struct{}, 1)}
	r.App = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		id := httpx.IdentityFrom(req.Context())
		if id == nil {
			httpx.Error(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		r.serve(w, req, &r2Actor{owner: userOwner(id.User.ID), user: id.User, access: id.Access, identity: id})
	})
	r.Share = u.withShare(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		res, _ := req.Context().Value(shareCtxKey{}).(*shares.Resolved)
		if res == nil || res.Share.Kind != "upload" {
			httpx.Error(w, http.StatusForbidden, "forbidden")
			return
		}
		r.serve(w, req, &r2Actor{owner: shareOwner(res.Share.ID), user: res.Owner, access: res.Access, share: res})
	}))
	r.restoreReservations()
	u.r2 = r
	return r
}

// r2Actor is who an upload is for: a user (or a token of theirs), or the
// uploader on a drop link, whose owner's quota and access then count.
type r2Actor struct {
	owner    string
	user     *store.User
	access   *files.Access
	identity *httpx.Identity
	share    *shares.Resolved
}

// Begin stores the resolved path. Never follow a replacement symlink to
// another destination, even if the owner can write there too.
func (r *R2) canWriteDestination(access *files.Access, share *shares.Resolved, dest string) bool {
	dir, err := r.u.files.FS.Authorize(access, dest, files.PermWrite)
	return err == nil && dir == dest && (share == nil || files.Within(dir, share.Root))
}

// release gives back the quota and, for a drop link, the allowance of up.
func (r *R2) release(ctx context.Context, up *store.R2Upload) {
	r.u.files.Release(up.ID)
	r.u.releaseDrop(ctx, up.Owner, up.Size)
}

// expire ends an upload that is still being sent: its parts are discarded.
func (r *R2) expire(ctx context.Context, up *store.R2Upload, why string) {
	if ok, err := r.store.MoveR2Upload(ctx, up.ID, store.R2Uploading, store.R2Expired); err != nil || !ok {
		return
	}
	if err := r.client.AbortMultipartUpload(ctx, up.ObjectKey, up.UploadID); err != nil {
		slog.Warn("r2 abort", "upload", up.ID, "err", err)
	}
	_ = r.store.FinishR2Upload(ctx, up.ID, store.R2Expired, "", why)
	r.release(ctx, up)
}

// fail ends an upload whose object exists (or may): the object is deleted.
func (r *R2) fail(ctx context.Context, up *store.R2Upload, why string) {
	if err := r.store.FinishR2Upload(ctx, up.ID, store.R2Failed, "", why); err != nil {
		slog.Error("r2 failure not recorded", "upload", up.ID, "err", err)
		return
	}
	if err := r.client.Delete(ctx, up.ObjectKey); err != nil {
		slog.Warn("r2 delete", "upload", up.ID, "err", err)
	}
	_ = r.client.AbortMultipartUpload(ctx, up.ObjectKey, up.UploadID)
	r.release(ctx, up)
}

// restoreReservations reserves the quota of the uploads in progress when
// the server last stopped, and puts interrupted pulls back in line.
func (r *R2) restoreReservations() {
	ctx := context.Background()
	pending, err := r.store.R2UploadsPending(ctx)
	if err != nil {
		slog.Error("r2 uploads", "err", err)
		return
	}
	for _, up := range pending {
		r.u.files.RestoreReservation(up.ID, up.UserID, up.Size)
		if up.State == store.R2Pulling {
			_, _ = r.store.MoveR2Upload(ctx, up.ID, store.R2Pulling, store.R2Uploaded)
		}
	}
}
