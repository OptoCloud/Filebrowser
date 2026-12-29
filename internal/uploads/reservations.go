package uploads

import (
	"context"
	"strconv"
	"strings"
	"time"

	tushandler "github.com/tus/tusd/v2/pkg/handler"

	"filebrowser/internal/files"
)

// quotaUser is the user whose quota info counts against (0: unknown, an
// upload from before that was recorded and made through a share).
func quotaUser(info tushandler.FileInfo) int64 {
	v := info.Storage[storageUser]
	if v == "" {
		v, _ = strings.CutPrefix(fact(info, storageOwner, legacyOwner), userOwnerPrefix)
	}
	id, _ := strconv.ParseInt(v, 10, 64)
	return id
}

// restoreReservations reserves the quota of the uploads in progress when the
// server last stopped; reservations are otherwise only kept in memory.
func (u *Uploads) restoreReservations() {
	for _, id := range u.pending() {
		up, err := u.store.GetUpload(context.Background(), id)
		if err != nil {
			continue
		}
		info := up.(*rootUpload).info
		if user := quotaUser(info); user != 0 {
			u.files.RestoreReservation(id, user, info.Size)
		}
	}
}

// pending lists the IDs of the uploads that have an .info file.
func (u *Uploads) pending() []string {
	d, err := u.files.FS.Root().Open(files.UploadsDir)
	if err != nil {
		return nil
	}
	names, _ := d.Readdirnames(-1)
	_ = d.Close()
	var ids []string
	for _, name := range names {
		if id, ok := strings.CutSuffix(name, ".info"); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

// Cleanup removes incomplete uploads not touched for maxAge, and with them
// their quota reservations.
func (u *Uploads) Cleanup(maxAge time.Duration) {
	if u.r2 != nil {
		u.r2.Cleanup(context.Background(), maxAge)
	}
	root := u.files.FS.Root()
	d, err := root.Open(files.UploadsDir)
	if err != nil {
		return
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	stale := func(p string) bool {
		fi, err := root.Stat(p)
		return err != nil || fi.ModTime().Before(cutoff)
	}
	// A drop link's uploads hold its owner's quota on a stranger's word, so
	// one that has stood still goes sooner.
	dropCutoff := time.Now().Add(-min(maxAge, dropStale))
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "put-") && !strings.HasSuffix(name, ".info") { // a one-request upload that never finished
			if _, err := root.Stat(infoPath(name)); err == nil {
				continue // converted to a resumable upload, handled by its .info
			}
			if stale(files.UploadsDir + "/" + name) {
				_ = root.Remove(files.UploadsDir + "/" + name)
			}
			continue
		}
		if strings.HasSuffix(name, ".lock") { // left by the file locker used before
			_ = root.Remove(files.UploadsDir + "/" + name)
			continue
		}
		id, ok := strings.CutSuffix(name, ".info")
		if !ok {
			continue
		}
		up, err := u.store.GetUpload(context.Background(), id)
		if err == nil {
			ru := up.(*rootUpload)
			fresh := !stale(ru.binPath())
			if fi, err := root.Stat(ru.binPath()); err == nil && fi.ModTime().Before(dropCutoff) &&
				strings.HasPrefix(fact(ru.info, storageOwner, legacyOwner), shareOwnerPrefix) {
				fresh = false
			}
			if fresh {
				continue // still being written
			}
			_ = ru.Terminate(context.Background()) // which gives back what it held
			continue
		}
		if !stale(infoPath(id)) {
			continue
		}
		// Unreadable info, or from the previous storage backend.
		_ = root.Remove(files.UploadsDir + "/" + id)
		_ = root.Remove(infoPath(id))
		u.files.Release(id)
	}
}
