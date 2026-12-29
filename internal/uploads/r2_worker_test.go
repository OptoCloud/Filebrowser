package uploads

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filebrowser/internal/files"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

func TestR2DropDestination(t *testing.T) {
	ctx := t.Context()
	db := storetest.New(t)
	user, err := db.CreateUser(ctx, "owner", "", "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	fs, root := newStore(t)
	for _, dir := range []string{"inbox", "other"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	svc := files.NewService(fs.fs, db)
	r := &R2{store: db, u: &Uploads{files: svc, shares: &shares.Service{Store: db, Files: svc}}}
	sh := &store.Share{TokenHash: make([]byte, 32), OwnerID: user.ID, Path: "inbox", Kind: "upload", IsDir: true, ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.CreateShare(ctx, sh); err != nil {
		t.Fatal(err)
	}
	up := &store.R2Upload{UserID: user.ID, Owner: shareOwner(sh.ID), DestDir: "inbox/child"}
	if _, dir, err := r.checkDestination(ctx, up); err != nil || dir != "inbox/child" {
		t.Fatalf("destination: %q %v", dir, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	var denied refusal
	if _, _, err := r.checkDestination(cancelled, up); err == nil || errors.As(err, &denied) {
		t.Fatalf("lookup failure became a permanent refusal: %v", err)
	}
	if err := db.FinishR2Upload(ctx, "missing", store.R2Pulling, store.R2Done, "inbox/placed", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing row accepted as committed: %v", err)
	}
	up.ID = "abc123"
	up.DestDir = "inbox"
	if err := os.WriteFile(filepath.Join(root, "inbox", "placed"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := fs.fs.Root().WriteFile(receipt(up), []byte("inbox/placed"), 0600); err != nil {
		t.Fatal(err)
	}
	if path, err := r.pull(ctx, up, time.Now()); err != nil || path != "inbox/placed" {
		t.Fatalf("resume: %s %v", path, err)
	}
	if err := db.CreateR2Upload(ctx, up); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.MoveR2Upload(ctx, up.ID, store.R2Uploading, store.R2Pulling); err != nil || !ok {
		t.Fatalf("setup: %v", err)
	}
	if err := db.RequeueInterruptedPulls(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, err := db.R2UploadsIn(ctx, store.R2Uploaded, 20); err != nil || len(rows) != 0 {
		t.Fatalf("no retry backoff: %v", err)
	}
	restored, err := db.R2Upload(ctx, up.ID)
	if err != nil || restored.State != store.R2Uploaded {
		t.Fatalf("did not recover interrupted pull: %v", err)
	}
	// (And a pull that was placed is confirmed however long its pulls have
	// been failing, and however many of them never returned.)
	long := time.Now().Add(-2 * r2PullPatience)
	restored.FailingSince, restored.Interrupted = &long, 2*r2MaxInterrupted
	if final, err := r.pull(ctx, restored, time.Now()); err != nil || final != "inbox/placed" {
		t.Fatalf("placement lost after restart: %v", err)
	}
	up.DestDir = "other"
	if _, _, err := r.checkDestination(ctx, up); !errors.As(err, &denied) {
		t.Fatalf("accepted a destination outside the share: %v", err)
	}
	up.DestDir = "inbox/child"
	// A link or a file that has taken the folder's name is not followed and
	// not a refusal either: the upload goes beside it, as when it is begun.
	t.Run("redirected directory", func(t *testing.T) {
		link := filepath.Join(root, "inbox", "child")
		if err := os.Symlink(filepath.Join("..", "other"), link); err != nil {
			t.Skip(err)
		}
		if _, dir, err := r.checkDestination(ctx, up); err != nil || dir != "inbox/child (1)" {
			t.Fatalf("a replacement symlink: %q %v", dir, err)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	})
	if err := os.WriteFile(filepath.Join(root, "inbox", "child"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, dir, err := r.checkDestination(ctx, up); err != nil || dir != "inbox/child (1)" {
		t.Fatalf("a file of the folder's name: %q %v", dir, err)
	}
	if err := db.RevokeShare(ctx, sh.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.checkDestination(ctx, up); !errors.As(err, &denied) {
		t.Fatalf("accepted a revoked share: %v", err)
	}
}

// How long a pull that failed is worth trying again depends on what the
// failure says and on how long the pulls have failed, not on a number of
// attempts alone.
func TestR2PullSpent(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	trouble := errors.New("the bucket does not answer")
	for name, tc := range map[string]struct {
		up    store.R2Upload
		err   error
		spent bool
		why   string
	}{
		"first failure":                    {store.R2Upload{}, trouble, false, r2NotFetched},
		"many attempts, little time":       {store.R2Upload{Attempts: 500, FailingSince: ago(r2PullPatience - time.Minute)}, trouble, false, r2NotFetched},
		"much time, few attempts":          {store.R2Upload{Attempts: r2MinPullTries - 2, FailingSince: ago(10 * r2PullPatience)}, trouble, false, r2NotFetched},
		"time and attempts":                {store.R2Upload{Attempts: r2MinPullTries - 1, FailingSince: ago(r2PullPatience)}, trouble, true, r2NotFetched},
		"attempts from before the upgrade": {store.R2Upload{Attempts: 500}, trouble, false, r2NotFetched},
		"another object, at first":         {store.R2Upload{Attempts: r2MismatchTries - 2}, mismatch("part 1 does not match its checksum"), false, r2NotVerified},
		"another object, again":            {store.R2Upload{Attempts: r2MismatchTries - 1}, mismatch("part 1 does not match its checksum"), true, r2NotVerified},
	} {
		if why, spent := pullSpent(&tc.up, tc.err, now); spent != tc.spent || why != tc.why {
			t.Errorf("%s: spent %v (%q), want %v (%q)", name, spent, why, tc.spent, tc.why)
		}
	}
}
