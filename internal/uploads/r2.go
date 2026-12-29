package uploads

import (
	"context"
	"errors"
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
//
// An upload holds room in the bucket, its owner's quota and a drop link's
// allowance from the moment it is begun, on the size it announced. None of
// that may be had for nothing or kept for ever, so:
//   - what keeps an upload that is being sent alive is what the bucket has
//     received of it (see sweep), never what its client asks of the server;
//   - one user can hold only a share of the room, and that user's drop
//     links only a part of that share (see claimRoom); a file that the
//     bucket has no room for is sent to the server itself instead;
//   - the object is made in a state of its own (completing) that an upload
//     enters only from being sent, and cannot be cancelled or expired in;
//   - a pull that fails is not tried for ever (see pullSpent).
//
// Every way an upload ends gives back what it held exactly once: by the
// state it leaves being a condition of the step (see store.FinishR2Upload).

const (
	r2PresignTTL = 15 * time.Minute
	// r2MaxParts is the most parts S3 allows in an upload.
	r2MaxParts = 10000
	// r2PullPatience is for how long the pulls of an upload may fail before
	// it is given up: what a full disk, bucket credentials that were
	// replaced or a database that is away take to be put right, a weekend
	// included, and well within the week the bucket keeps an object (its
	// lifecycle rule). It is time that is counted, not attempts: those come
	// 30 seconds apart at first and an hour apart in the end (see
	// store.R2UploadsIn), so a number of them says little of how long the
	// trouble lasted. But no upload is given up on time alone, which also
	// passes while the server is down: r2MinPullTries are made of each.
	r2PullPatience = 72 * time.Hour
	r2MinPullTries = 8
	// r2MismatchTries is how many pulls of an upload may have failed when
	// its object is found not to be what was completed (its size, or a
	// part's checksum) for it to be fetched once more. Fetching it again
	// will hardly give another answer, and each time it is the whole object.
	r2MismatchTries = 3
	// r2MaxInterrupted is how many pulls of one upload in a row must never
	// have returned (the server stopped under them) for no further one to
	// be begun once its patience is over: one that brings the server down
	// each time must not do so for ever. Fewer than that, and the server may
	// as well have been stopped for reasons of its own.
	r2MaxInterrupted = 10
	// r2StartGrace is how long an upload may hold its room with less than
	// one part of it in the bucket, per r2GracePart of part size: a client
	// that sends at all has a 64 MiB part there well within the hour.
	r2StartGrace = time.Hour
	r2GracePart  = 64 << 20
	// r2SweepEvery is how often the worker looks for uploads past that grace
	// (the hourly cleanup alone would let each stand for up to two).
	r2SweepEvery = 5 * time.Minute
	// A completion is the work of one request: seconds. One that still
	// stands after r2CompletingGrace was interrupted (a restart, a lost
	// connection) and is taken up by the worker, which gives it up when the
	// bucket has not let it be settled for r2CompletingMax.
	r2CompletingGrace = 5 * time.Minute
	r2CompletingMax   = 6 * time.Hour
	// r2MaxSending is how many uploads of their own one user may have being
	// sent at once, and r2MaxSendingPerLink how many there may be through one
	// drop link, whoever sends them; a browser sends three.
	r2MaxSending        = 64
	r2MaxSendingPerLink = 8
)

// What an uploader is told of an upload that ended badly. Never the error
// itself: it can name real paths, or the sizes the bucket answered with.
const (
	r2NotFetched  = "the file could not be fetched from the upload buffer"
	r2NotStored   = "the file could not be stored at its destination"
	r2NotVerified = "the upload could not be verified"
	r2NotComplete = "the upload could not be completed"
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
	// room in the bucket; openingBy is the same for each of the limits that
	// one user's uploads are held to (see claimRoom and r2Actor.budgets).
	roomMu    sync.Mutex
	opening   int64
	openingBy map[string]r2Claim

	// App and Share are the handlers for the app origin (the caller's
	// identity in the context) and the share origin (X-Share-Token).
	App, Share http.Handler
}

// EnableR2 routes large uploads through the bucket of client.
func (u *Uploads) EnableR2(client *r2.Client, cfg config.R2) *R2 {
	r := &R2{u: u, client: client, cfg: cfg, store: u.shares.Store, wake: make(chan struct{}, 1), openingBy: map[string]r2Claim{}}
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
// another destination, even if the owner can write there too. (For an upload
// through a drop link, see Uploads.dropDest.)
func (r *R2) canWriteDestination(access *files.Access, dest string) bool {
	dir, err := r.u.files.FS.Authorize(access, dest, files.PermWrite)
	return err == nil && dir == dest
}

// release gives back the quota and, for a drop link, the allowance of up.
func (r *R2) release(ctx context.Context, up *store.R2Upload) {
	r.u.files.Release(up.ID)
	r.u.releaseDrop(ctx, up.Owner, up.Size)
}

// expire ends an upload that is still being sent, reporting whether it was:
// its parts are discarded. One that is being completed, or already was, is
// left alone, so nothing is given back for an object that is being made.
func (r *R2) expire(ctx context.Context, up *store.R2Upload, why string) bool {
	if err := r.store.FinishR2Upload(ctx, up.ID, store.R2Uploading, store.R2Expired, "", why); err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			slog.Error("r2 expiry not recorded", "upload", up.ID, "err", err)
		}
		return false
	}
	r.clear(ctx, up)
	return true
}

// fail ends an upload that is in the state from and whose object exists (or
// may): the object is deleted. It does nothing if the upload has left from.
func (r *R2) fail(ctx context.Context, up *store.R2Upload, from, why string) {
	if err := r.store.FinishR2Upload(ctx, up.ID, from, store.R2Failed, "", why); err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			slog.Error("r2 failure not recorded", "upload", up.ID, "err", err)
		}
		return
	}
	if from == store.R2Pulling {
		// What a pull that was interrupted left in staging.
		root := r.u.files.FS.Root()
		_ = root.Remove(r.staged(up))
		_ = root.Remove(receipt(up))
	}
	r.clear(ctx, up)
}

// clear removes from the bucket what an upload that has just ended left
// there, and gives back what the upload held. Both the parts and the object
// are removed whichever was expected to be there: a completion whose answer
// was lost may have made the object of an upload thought unfinished, and
// nothing would ever look for it again.
func (r *R2) clear(ctx context.Context, up *store.R2Upload) {
	if err := r.client.AbortMultipartUpload(ctx, up.ObjectKey, up.UploadID); err != nil {
		slog.Warn("r2 abort", "upload", up.ID, "err", err) // the bucket's lifecycle rule is the backstop
	}
	if err := r.client.Delete(ctx, up.ObjectKey); err != nil {
		slog.Warn("r2 delete", "upload", up.ID, "err", err)
	}
	r.release(ctx, up)
}

// restoreReservations reserves the quota of the uploads in progress when
// the server last stopped. (A pull that it stopped in the middle of is put
// back in line by Run, as an attempt that failed: one that brings the server
// down each time is given up in the end like any other, see pull.)
func (r *R2) restoreReservations() {
	pending, err := r.store.R2UploadsPending(context.Background())
	if err != nil {
		slog.Error("r2 uploads", "err", err)
		return
	}
	for _, up := range pending {
		r.u.files.RestoreReservation(up.ID, up.UserID, up.Size)
	}
}
