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
	if _, err := r.checkDestination(ctx, up); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	var denied refusal
	if _, err := r.checkDestination(cancelled, up); err == nil || errors.As(err, &denied) {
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
	if path, err := r.pull(ctx, up); err != nil || path != "inbox/placed" {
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
	if final, err := r.pull(ctx, restored); err != nil || final != "inbox/placed" {
		t.Fatalf("placement lost after restart: %v", err)
	}
	up.DestDir = "other"
	if _, err := r.checkDestination(ctx, up); err == nil {
		t.Fatal("accepted a destination outside the share")
	}
	up.DestDir = "inbox/child"
	t.Run("redirected directory", func(t *testing.T) {
		link := filepath.Join(root, "inbox", "child")
		if err := os.Symlink(filepath.Join("..", "other"), link); err != nil {
			t.Skip(err)
		}
		if _, err := r.checkDestination(ctx, up); err == nil {
			t.Fatal("followed a replacement symlink")
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	})
	if err := db.RevokeShare(ctx, sh.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.checkDestination(ctx, up); err == nil {
		t.Fatal("accepted a revoked share")
	}
}
