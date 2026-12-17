package uploads

import (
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
