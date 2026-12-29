package uploads

import (
	"context"
	"crypto/md5" // #nosec G501 -- the bucket's part checksums are MD5; this checks transport, not authenticity
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/files"
	"filebrowser/internal/r2"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
)

// Run pulls completed uploads from the bucket until ctx is done.
func (r *R2) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	var swept time.Time
	for {
		r.settle(ctx, time.Now())
		if time.Since(swept) >= r2SweepEvery {
			swept = time.Now()
			r.sweep(ctx, swept, 0, false)
		}
		// This single worker owns pulling rows. A lost connection may have
		// prevented the previous iteration from returning a row to the queue.
		if err := r.store.RequeueInterruptedPulls(ctx); err != nil && ctx.Err() == nil {
			slog.Error("r2 interrupted pulls", "err", err)
		}
		ups, err := r.store.R2UploadsIn(ctx, store.R2Uploaded, 20)
		if err != nil && ctx.Err() == nil {
			slog.Error("r2 uploads", "err", err)
		}
		for _, up := range ups {
			if ctx.Err() != nil {
				return
			}
			r.pullOne(ctx, up, time.Now())
		}
		if len(ups) == 20 && ctx.Err() == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.wake:
		}
	}
}

// pullOne has the worker try to pull up once, at now.
func (r *R2) pullOne(ctx context.Context, up *store.R2Upload, now time.Time) {
	if ok, err := r.store.MoveR2Upload(ctx, up.ID, store.R2Uploaded, store.R2Pulling); err != nil || !ok {
		return
	}
	final, err := r.pull(ctx, up, now)
	bg := context.WithoutCancel(ctx)
	var refused refusal
	switch {
	case err == nil:
		// (No record any more: its user was deleted, and there is nothing to confirm.)
		if err := r.store.FinishR2Upload(bg, up.ID, store.R2Pulling, store.R2Done, final, ""); err != nil && !errors.Is(err, store.ErrNotFound) {
			slog.Error("r2 placement pending database confirmation", "upload", up.ID, "err", err)
			// Leave pulling for RequeueInterruptedPulls with backoff.
			return
		}
		_ = r.u.files.FS.Root().Remove(receipt(up))
		r.u.files.Release(up.ID)
		if err := r.client.Delete(bg, up.ObjectKey); err != nil {
			slog.Warn("r2 delete after pull", "upload", up.ID, "err", err) // the bucket's lifecycle rule is the backstop
		}
	case ctx.Err() != nil:
		// Shutting down: the next start takes it up again.
		_, _ = r.store.MoveR2Upload(bg, up.ID, store.R2Pulling, store.R2Uploaded)
	case errors.As(err, &refused):
		r.fail(bg, up, store.R2Pulling, refused.Error())
	default:
		if why, spent := pullSpent(up, err, now); spent {
			// Whatever is wrong has not passed, and each attempt fetches the
			// whole object and keeps the worker from the uploads behind it.
			givenUp(up, err)
			r.fail(bg, up, store.R2Pulling, why)
			return
		}
		slog.Warn("r2 pull", "upload", up.ID, "attempt", up.Attempts+1, "err", err)
		// The error is for the log. The upload's own record is shown to its
		// uploader once it has ended, and says no more than they may know.
		if err := r.store.RetryR2Upload(bg, up.ID, "fetching failed, to be tried again"); err != nil {
			slog.Error("r2 retry pending", "upload", up.ID, "err", err)
		}
	}
}

// A completed move must survive a failed metadata commit and a worker restart.
func receipt(up *store.R2Upload) string { return files.UploadsDir + "/r2-" + up.ID + ".placed" }

// staged is where the object of up is fetched to before it is placed.
func (r *R2) staged(up *store.R2Upload) string {
	stage, _ := r.u.files.FS.ReservedDir(up.DestDir, "uploads")
	return stage + "/r2-" + up.ID
}

// refusal is a reason a fetched file is not kept, to tell its uploader.
type refusal string

func (e refusal) Error() string { return string(e) }

// mismatch is the error of an object that is not what was completed: its
// size, or the checksum of one of its parts.
type mismatch string

func (e mismatch) Error() string { return string(e) }

// pullSpent reports whether a pull of up that failed with err at now was
// the last, and what its uploader is then told. What a failure says decides
// how long it is worth going on:
//
//   - a refusal says that the file will never be stored: that ends the
//     upload at once (see pullOne);
//   - an object that is not what was completed will hardly be another the
//     next time: it is not fetched again once r2MismatchTries pulls of the
//     upload have failed;
//   - anything else is trouble around the upload, not with it (the bucket
//     does not answer or turns the server away, the disk is full or cannot be
//     written, the database is away), and passes when someone sees to it. The
//     upload waits for that for r2PullPatience from its first failure, and is
//     not given up before r2MinPullTries were made, however long ago that was.
//
// (A pull that does not fail but never returns is seen to before the next
// one, see pull.)
func pullSpent(up *store.R2Upload, err error, now time.Time) (why string, spent bool) {
	tries := up.Attempts + 1
	if _, ok := errors.AsType[mismatch](err); ok {
		return r2NotVerified, tries >= r2MismatchTries
	}
	return r2NotFetched, tries >= r2MinPullTries && failing(up, now) >= r2PullPatience
}

// failing is for how long the pulls of up have failed at now.
func failing(up *store.R2Upload, now time.Time) time.Duration {
	if up.FailingSince == nil {
		return 0
	}
	return now.Sub(*up.FailingSince)
}

// givenUp logs that the pulls of up are at an end. The file is lost with
// them (its object is deleted), so the log says which it was.
func givenUp(up *store.R2Upload, err error) {
	slog.Error("r2 pull given up: the uploaded file is dropped", "upload", up.ID, "object", up.ObjectKey,
		"name", up.Name, "dest", up.DestDir, "size", up.Size, "user", up.UserID, "attempts", up.Attempts+1,
		"interrupted", up.Interrupted, "failing_since", up.FailingSince, "err", err)
}

// checkDestination repeats the authorization at pull time, after the request
// that completed the multipart upload has ended. It returns the folder the
// upload is to be placed in, and the drop link if it came through one. For a
// user's own upload that folder is the one it was begun for. Through a drop
// link it is wherever the way around what is in the way leads now (see
// Uploads.dropDest): a file that has taken the folder's name since must not
// fail the upload, or its uploader could tell from that what the folder held.
func (r *R2) checkDestination(ctx context.Context, up *store.R2Upload) (*store.Share, string, error) {
	if id, ok := ownerShare(up.Owner); ok {
		sh, err := r.store.ShareByID(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, "", err
		}
		if err != nil {
			return nil, "", refusal("the link no longer exists")
		}
		res, err := r.u.shares.ResolveStored(ctx, sh)
		if err != nil && !errors.Is(err, shares.ErrInvalid) {
			return nil, "", err
		}
		if err != nil || sh.OwnerID != up.UserID || sh.Kind != "upload" {
			return nil, "", refusal("the destination is no longer shared")
		}
		dir, err := r.u.dropDest(res, up.DestDir)
		switch {
		case errors.Is(err, files.ErrForbidden):
			return nil, "", refusal("the destination is no longer shared")
		case errors.Is(err, files.ErrNotDir), errors.Is(err, files.ErrBadPath):
			// (The link's own folder, or one above it: nothing leads around those.)
			return nil, "", refusal(r2NotStored)
		}
		return sh, dir, err
	}
	owner, err := r.store.UserByID(ctx, up.UserID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, "", err
	}
	if err != nil || owner.Disabled {
		return nil, "", refusal("the account is unavailable")
	}
	access, err := files.AccessFor(ctx, r.store, owner)
	if err != nil {
		return nil, "", err
	}
	if !r.canWriteDestination(access, up.DestDir) {
		return nil, "", refusal("the destination is no longer writable")
	}
	return nil, up.DestDir, r.checkFolder(up)
}

// checkFolder refuses an upload whose destination can no longer be a folder
// (a file has taken its place since the upload was begun): fetching it would
// only end in a placement that fails however often it is tried.
func (r *R2) checkFolder(up *store.R2Upload) error {
	_, err := r.u.reach(up.DestDir, -1)
	if errors.Is(err, files.ErrNotDir) || errors.Is(err, files.ErrBadPath) {
		return refusal(r2NotStored)
	}
	return err
}

// pull fetches the object of up into staging, checks it and places it, at now.
func (r *R2) pull(ctx context.Context, up *store.R2Upload, now time.Time) (string, error) {
	root := r.u.files.FS.Root()
	if saved, err := root.ReadFile(receipt(up)); err == nil {
		final := string(saved)
		if files.Parent(final) != up.DestDir {
			return "", errors.New("invalid r2 placement receipt")
		}
		info, err := root.Lstat(final)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() || info.Size() != up.Size {
			return "", errors.New("r2 placement changed")
		}
		return final, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if up.Interrupted >= r2MaxInterrupted && failing(up, now) >= r2PullPatience {
		// None of its last pulls returned (see RequeueInterruptedPulls), for
		// as long as any trouble is waited out: another is not begun, as it
		// would not return either. Like every other end but a refusal, this
		// one takes that long: a server that is stopped again and again need
		// not have been stopped by the upload.
		givenUp(up, errors.New("its pulls do not return"))
		return "", refusal(r2NotFetched)
	}
	share, _, err := r.checkDestination(ctx, up)
	if err != nil {
		return "", err
	}
	var parts []r2.Part
	if err := json.Unmarshal(up.Parts, &parts); err != nil || len(parts) == 0 {
		// Nothing to check the object against, now or on any later attempt.
		slog.Error("r2 upload has no parts recorded", "upload", up.ID, "err", err)
		return "", refusal(r2NotVerified)
	}
	staged := r.staged(up)
	f, err := root.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return "", err
	}
	placed := false
	defer func() {
		if !placed {
			_ = root.Remove(staged)
		}
	}()
	body, length, err := r.client.Get(ctx, up.ObjectKey)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, r2.ErrNotFound) {
			// Gone from the bucket (its lifecycle rule, or by hand).
			return "", refusal("the upload is no longer in the upload buffer")
		}
		return "", err
	}
	if length >= 0 && length != up.Size {
		// Not the object that was completed: none of it is taken.
		_, _ = body.Close(), f.Close()
		return "", mismatch(fmt.Sprintf("the object is announced as %d bytes, want %d", length, up.Size))
	}
	err = r.copyChecked(f, body, up, parts)
	_ = body.Close()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	// A drop link's kinds of file, by what was received.
	if share != nil {
		if lim := r.u.shares.Limits(share); len(lim.Types) > 0 {
			sf, err := root.Open(staged)
			if err != nil {
				return "", err
			}
			t, err := files.VerifyFile(up.Name, sf, up.Size)
			_ = sf.Close()
			if err != nil || !lim.Allows(t.Mime) {
				return "", refusal("this link does not accept this kind of file")
			}
		}
	}
	var final string
	for try := 1; ; try++ {
		// A large transfer can outlive the link or a permission change.
		_, dir, err := r.checkDestination(ctx, up)
		if err != nil {
			return "", err
		}
		if dir != up.DestDir {
			// Recorded before the file is there: a placement's receipt is
			// held to the folder on record (see above).
			if err := r.store.SetR2UploadDest(ctx, up.ID, dir); err != nil {
				return "", err
			}
			up.DestDir = dir
		}
		if final, err = r.u.moveIn(staged, dir, up.Name); err == nil {
			break
		}
		if !unstorable(err) {
			return "", err
		}
		// Through a drop link, a file took a folder's name between the two
		// steps: the way around it is found again.
		if share == nil || try >= placeTries {
			slog.Error("r2 place", "upload", up.ID, "err", err)
			return "", refusal(r2NotStored)
		}
	}
	placed = true
	if err := root.WriteFile(receipt(up), []byte(final), 0600); err != nil {
		slog.Error("cannot record r2 placement", "upload", up.ID, "err", err)
	}
	r.u.files.AddUsage(up.UserID, up.Size)
	details := map[string]any{"size": up.Size, "via": "r2"}
	action := audit.FileUpload
	if share != nil {
		action, details["share_id"] = audit.ShareUpload, share.ID
	}
	r.u.audit.LogUser(context.WithoutCancel(ctx), &up.UserID, action, final, details)
	return final, nil
}

// copyChecked copies the object to w, holding it to the size announced and,
// part by part, to the MD5 sums the bucket reported for the parts. With
// verify_md5 on, a part that has no such sum is not taken on trust: the
// check is what tells the object that was uploaded from anything else the
// bucket's address might answer with.
func (r *R2) copyChecked(w io.Writer, body io.Reader, up *store.R2Upload, parts []r2.Part) error {
	var total int64
	for _, p := range parts {
		if r.cfg.VerifyMD5 && !isMD5(p.ETag) {
			return refusal(r2NotVerified)
		}
		var h hash.Hash = md5.New() // #nosec G401 -- see the import // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5
		n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(body, p.Size))
		total += n
		if err != nil {
			return err
		}
		if n != p.Size {
			return mismatch(fmt.Sprintf("part %d is %d bytes, want %d", p.Number, n, p.Size))
		}
		if r.cfg.VerifyMD5 && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), p.ETag) {
			return mismatch(fmt.Sprintf("part %d does not match its checksum", p.Number))
		}
	}
	// Nothing may follow the last part.
	n, err := io.Copy(io.Discard, io.LimitReader(body, 1))
	if err != nil {
		return err
	}
	if n != 0 || total != up.Size {
		return mismatch(fmt.Sprintf("the object is not %d bytes", up.Size))
	}
	return nil
}

// Cleanup ends uploads that have stood still (sooner on drop links, whose
// quota is held on a stranger's word) and forgets old ones.
func (r *R2) Cleanup(ctx context.Context, maxAge time.Duration) {
	r.sweep(ctx, time.Now(), maxAge, true)
	if err := r.store.DeleteR2UploadsBefore(ctx, time.Now().AddDate(0, 0, -7)); err != nil {
		slog.Error("r2 uploads", "err", err)
	}
}

// startGrace is how long an upload of parts of partSize may hold its room
// before the bucket has one of them.
func startGrace(partSize int64) time.Duration {
	return r2StartGrace * time.Duration((partSize+r2GracePart-1)/r2GracePart)
}

// overdue reports whether up, which is being sent, has stood still for too
// long at now. An upload that has not started (the bucket holds less than
// one part of it) has only its grace from when it was begun: its room, quota
// and allowance were had for the asking. One that has started may stand
// still for stale since the bucket last received more, to be taken up again;
// without all, such uploads are not looked at.
func overdue(up *store.R2Upload, now time.Time, stale time.Duration, all bool) bool {
	if _, drop := ownerShare(up.Owner); drop && all {
		stale = min(stale, dropStale)
	}
	if up.ProgressBytes < min(up.PartSize, up.Size) {
		grace := startGrace(up.PartSize)
		if all {
			grace = min(grace, stale)
		}
		return now.Sub(up.CreatedAt) > grace
	}
	return all && now.Sub(up.ProgressAt) > stale
}

// sweep ends the uploads being sent that are overdue at now: with all, any
// that has stood still for stale, else only those that have not started
// within their grace. What counts as an upload going on is what the bucket
// has received of it, which is asked for before one is ended; what its
// client asked of the server (addresses to send to, its status) counts for
// nothing, or an upload could be kept alive, and its room held, without a
// byte being sent.
func (r *R2) sweep(ctx context.Context, now time.Time, stale time.Duration, all bool) {
	ups, err := r.store.R2UploadsIn(ctx, store.R2Uploading, 1000)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("r2 uploads", "err", err)
		}
		return
	}
	for _, up := range ups {
		if ctx.Err() != nil {
			return
		}
		late := overdue(up, now, stale, all)
		if !late && !all {
			continue
		}
		// (With all, every upload is asked after, so that when one last
		// grew is known to the hour and not only once it seems overdue.)
		got, err := r.received(ctx, up)
		switch {
		case errors.Is(err, r2.ErrNotFound):
			late = true // the bucket no longer has the upload: it cannot be completed
		case err != nil:
			slog.Warn("r2 list parts", "upload", up.ID, "err", err)
			continue // not known: it is looked at again next time
		case got > up.ProgressBytes:
			if err := r.store.NoteR2Progress(ctx, up.ID, got); err != nil {
				slog.Error("r2 progress", "upload", up.ID, "err", err)
				continue
			}
			up.ProgressBytes, up.ProgressAt = got, now
			late = overdue(up, now, stale, all)
		}
		if late {
			r.expire(ctx, up, "the upload was not continued")
		}
	}
}

// settle takes up the completions that were interrupted or whose outcome
// was not known (see complete): by now no request is at work on them. What
// the bucket holds decides (see conclude); if it has no object, it is asked
// once more to make it.
func (r *R2) settle(ctx context.Context, now time.Time) {
	ups, err := r.store.R2UploadsIn(ctx, store.R2Completing, 100)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("r2 uploads", "err", err)
		}
		return
	}
	for _, up := range ups {
		if ctx.Err() != nil {
			return
		}
		if now.Sub(up.UpdatedAt) < r2CompletingGrace {
			continue
		}
		var cerr error
		if _, err := r.client.Head(ctx, up.ObjectKey); errors.Is(err, r2.ErrNotFound) {
			var parts []r2.Part
			if json.Unmarshal(up.Parts, &parts) != nil || len(parts) == 0 {
				r.fail(ctx, up, store.R2Completing, r2NotComplete)
				continue
			}
			if cerr = r.client.CompleteMultipartUpload(ctx, up.ObjectKey, up.UploadID, parts); cerr != nil {
				slog.Warn("r2 completion", "upload", up.ID, "err", cerr)
			}
		}
		if state, _ := r.conclude(ctx, up, cerr); state == store.R2Completing && now.Sub(up.UpdatedAt) > r2CompletingMax {
			// The bucket has not let it be settled in all that time.
			slog.Error("r2 completion given up", "upload", up.ID)
			r.fail(ctx, up, store.R2Completing, r2NotComplete)
		}
	}
}
