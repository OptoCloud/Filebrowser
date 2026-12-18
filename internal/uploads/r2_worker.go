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
	for {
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
			r.pullOne(ctx, up)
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

func (r *R2) pullOne(ctx context.Context, up *store.R2Upload) {
	if ok, err := r.store.MoveR2Upload(ctx, up.ID, store.R2Uploaded, store.R2Pulling); err != nil || !ok {
		return
	}
	final, err := r.pull(ctx, up)
	bg := context.WithoutCancel(ctx)
	var refused refusal
	switch {
	case err == nil:
		if err := r.store.FinishR2Upload(bg, up.ID, store.R2Done, final, ""); err != nil {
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
		r.fail(bg, up, refused.Error())
	default:
		slog.Warn("r2 pull", "upload", up.ID, "attempt", up.Attempts+1, "err", err)
		if err := r.store.RetryR2Upload(bg, up.ID, err.Error()); err != nil {
			slog.Error("r2 retry pending", "upload", up.ID, "err", err)
		}
	}
}

// A completed move must survive a failed metadata commit and a worker restart.
func receipt(up *store.R2Upload) string { return files.UploadsDir + "/r2-" + up.ID + ".placed" }

// refusal is a reason a fetched file is not kept, to tell its uploader.
type refusal string

func (e refusal) Error() string { return string(e) }

// checkDestination repeats the authorization at pull time, after the request
// that completed the multipart upload has ended.
func (r *R2) checkDestination(ctx context.Context, up *store.R2Upload) (*store.Share, error) {
	if id, ok := ownerShare(up.Owner); ok {
		sh, err := r.store.ShareByID(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		if err != nil {
			return nil, refusal("the link no longer exists")
		}
		res, err := r.u.shares.ResolveStored(ctx, sh)
		if err != nil && !errors.Is(err, shares.ErrInvalid) {
			return nil, err
		}
		if err != nil || sh.OwnerID != up.UserID || sh.Kind != "upload" || !r.canWriteDestination(res.Access, res, up.DestDir) {
			return nil, refusal("the destination is no longer shared")
		}
		return sh, nil
	}
	owner, err := r.store.UserByID(ctx, up.UserID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err != nil || owner.Disabled {
		return nil, refusal("the account is unavailable")
	}
	access, err := files.AccessFor(ctx, r.store, owner)
	if err != nil {
		return nil, err
	}
	if !r.canWriteDestination(access, nil, up.DestDir) {
		return nil, refusal("the destination is no longer writable")
	}
	return nil, nil
}

// pull fetches the object of up into staging, checks it and places it.
func (r *R2) pull(ctx context.Context, up *store.R2Upload) (string, error) {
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
	share, err := r.checkDestination(ctx, up)
	if err != nil {
		return "", err
	}
	dir := up.DestDir
	var parts []r2.Part
	if err := json.Unmarshal(up.Parts, &parts); err != nil {
		return "", err
	}
	stage, _ := r.u.files.FS.ReservedDir(dir, "uploads")
	staged := stage + "/r2-" + up.ID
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
	body, _, err := r.client.Get(ctx, up.ObjectKey)
	if err != nil {
		_ = f.Close()
		return "", err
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
	// A large transfer can outlive the link or a permission change.
	if _, err := r.checkDestination(ctx, up); err != nil {
		return "", err
	}
	final, err := r.u.moveIn(staged, dir, up.Name)
	if err != nil {
		return "", err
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
// part by part, to the MD5 sums the bucket reported for the parts.
func (r *R2) copyChecked(w io.Writer, body io.Reader, up *store.R2Upload, parts []r2.Part) error {
	var total int64
	for _, p := range parts {
		var h hash.Hash = md5.New() // #nosec G401 -- see the import // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-md5
		n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(body, p.Size))
		total += n
		if err != nil {
			return err
		}
		if n != p.Size {
			return fmt.Errorf("part %d is %d bytes, want %d", p.Number, n, p.Size)
		}
		if r.cfg.VerifyMD5 && len(p.ETag) == 32 && hex.EncodeToString(h.Sum(nil)) != p.ETag {
			return fmt.Errorf("part %d does not match its checksum", p.Number)
		}
	}
	// Nothing may follow the last part.
	n, err := io.Copy(io.Discard, io.LimitReader(body, 1))
	if err != nil {
		return err
	}
	if n != 0 || total != up.Size {
		return fmt.Errorf("the object is not %d bytes", up.Size)
	}
	return nil
}

// Cleanup ends uploads that have stood still (sooner on drop links, whose
// quota is held on a stranger's word) and forgets old ones.
func (r *R2) Cleanup(ctx context.Context, maxAge time.Duration) {
	ups, err := r.store.R2UploadsIn(ctx, store.R2Uploading, 1000)
	if err != nil {
		slog.Error("r2 uploads", "err", err)
		return
	}
	for _, up := range ups {
		age := maxAge
		if _, drop := ownerShare(up.Owner); drop {
			age = min(age, dropStale)
		}
		if time.Since(up.UpdatedAt) > age {
			r.expire(ctx, up, "the upload was not continued")
		}
	}
	if err := r.store.DeleteR2UploadsBefore(ctx, time.Now().AddDate(0, 0, -7)); err != nil {
		slog.Error("r2 uploads", "err", err)
	}
}
