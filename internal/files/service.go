package files

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"filebrowser/internal/store"
)

// Service applies permission checks on top of FS. All paths given to it must
// already have been through Clean.
type Service struct {
	FS    *FS
	Store *store.Store

	usageMu  sync.Mutex
	usage    map[int64]usageEntry
	reserved map[string]reservation // in-flight uploads by upload ID
	// gen counts, per user, the changes to what is stored or reserved, so
	// that a usage total computed across one is known to be stale.
	gen map[int64]uint64
}

type reservation struct {
	userID int64
	bytes  int64
}

const usageTTL = 5 * time.Minute

type usageEntry struct {
	bytes int64
	at    time.Time
}

func NewService(fsys *FS, st *store.Store) *Service {
	return &Service{FS: fsys, Store: st, usage: map[int64]usageEntry{}, reserved: map[string]reservation{}, gen: map[int64]uint64{}}
}

// Need checks that a has at least want on p. Paths with no access at all are
// reported as not found so their existence is not revealed; reserved names
// are refused as Clean and Resolve refuse them.
func Need(a *Access, p string, want Perm) error {
	if hasReserved(p) {
		return ErrForbidden
	}
	got := a.Perm(p)
	if got >= want {
		return nil
	}
	if got == PermNone {
		return ErrNotFound
	}
	return ErrForbidden
}

func (s *Service) Mkdir(a *Access, dir, name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	real, err := s.FS.Authorize(a, dir, PermWrite)
	if err != nil {
		return "", err
	}
	p := Join(real, name)
	return p, s.FS.Mkdir(p)
}

// entry authorizes an operation on the directory entry p itself (not the
// target of a symlink) and refuses grant roots.
func (s *Service) entry(a *Access, p string) (string, error) {
	if a.IsGrantRoot(p) {
		return "", ErrForbidden
	}
	real, err := s.FS.AuthorizeEntry(a, p, PermWrite)
	if err != nil {
		return "", err
	}
	if a.IsGrantRoot(real) {
		return "", ErrForbidden
	}
	return real, nil
}

func (s *Service) Rename(a *Access, p, newName string) (string, error) {
	if err := ValidName(newName); err != nil {
		return "", err
	}
	real, err := s.entry(a, p)
	if err != nil {
		return "", err
	}
	to := Join(Parent(real), newName)
	if to == real {
		return real, nil
	}
	return to, s.FS.Move(real, to)
}

// Move moves each path into dest. It stops at the first error and returns the
// new paths of items moved so far.
func (s *Service) Move(a *Access, paths []string, dest string) ([]string, error) {
	dest, err := s.FS.Authorize(a, dest, PermWrite)
	if err != nil {
		return nil, err
	}
	if fi, err := s.FS.Stat(dest); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, ErrNotDir
	}
	var moved []string
	for _, p := range paths {
		real, err := s.entry(a, p)
		if err != nil {
			return moved, err
		}
		if Within(dest, real) {
			return moved, ErrBadPath
		}
		to := Join(dest, Base(real))
		if to == real {
			continue
		}
		if err := s.FS.Move(real, to); err != nil {
			return moved, err
		}
		moved = append(moved, to)
	}
	return moved, nil
}

// Delete moves paths to the user's trash.
func (s *Service) Delete(ctx context.Context, userID int64, a *Access, paths []string) ([]*store.TrashItem, error) {
	var items []*store.TrashItem
	for _, p := range paths {
		p, err := s.entry(a, p)
		if err != nil {
			return items, err
		}
		fi, err := s.FS.Lstat(p)
		if err != nil {
			return items, err
		}
		id := newID()
		// Trash on the item's own filesystem, so deleting is a rename.
		trash, _ := s.FS.ReservedDir(Parent(p), "trash")
		dir := trash + "/" + id
		if err := s.FS.Root().Mkdir(dir, 0o750); err != nil {
			return items, mapErr(err)
		}
		size := fi.Size()
		if fi.IsDir() {
			size, _ = s.FS.Size(p)
		}
		tp := dir + "/" + Base(p)
		if err := s.FS.Move(p, tp); err != nil {
			_ = s.FS.Root().Remove(dir)
			return items, err
		}
		item := &store.TrashItem{ID: id, UserID: userID, OriginalPath: p, TrashPath: tp, IsDir: fi.IsDir(), Size: size, TrashedAt: time.Now().UTC()}
		if err := s.Store.AddTrash(ctx, item); err != nil {
			// Put it back rather than orphaning it in the trash.
			_ = s.FS.Move(tp, p)
			_ = s.FS.Root().Remove(dir)
			return items, err
		}
		items = append(items, item)
	}
	s.InvalidateUsage(userID)
	return items, nil
}

// Restore moves a trashed item back to its original location (renamed if the
// name is taken). The user must still have write access there.
func (s *Service) Restore(ctx context.Context, userID int64, a *Access, id string) (string, error) {
	item, err := s.Store.TrashItem(ctx, userID, id)
	if errors.Is(err, store.ErrNotFound) {
		return "", ErrNotFound
	} else if err != nil {
		return "", err
	}
	// The name may have become reserved since it was trashed (snapshots_dir).
	if IsReservedName(Base(item.OriginalPath)) {
		return "", ErrForbidden
	}
	dir, err := s.FS.Authorize(a, Parent(item.OriginalPath), PermWrite)
	if err != nil {
		return "", err
	}
	if err := s.FS.MkdirAll(dir); err != nil {
		return "", err
	}
	to, err := s.FS.UniquePath(Join(dir, Base(item.OriginalPath)))
	if err != nil {
		return "", err
	}
	if err := s.FS.Move(item.TrashPath, to); err != nil {
		return "", err
	}
	_ = s.FS.Root().Remove(Parent(item.TrashPath))
	s.InvalidateUsage(userID)
	return to, s.Store.DeleteTrash(ctx, id)
}

func (s *Service) Purge(ctx context.Context, userID int64, id string) error {
	item, err := s.Store.TrashItem(ctx, userID, id)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return s.purge(ctx, item)
}

func (s *Service) purge(ctx context.Context, item *store.TrashItem) error {
	if err := s.FS.RemoveAll(Parent(item.TrashPath)); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	s.InvalidateUsage(item.UserID) // trash counts towards the quota
	return s.Store.DeleteTrash(ctx, item.ID)
}

// PurgeAll permanently deletes everything in the user's trash. An item that
// cannot be purged does not keep the others (see purgeEach).
func (s *Service) PurgeAll(ctx context.Context, userID int64) error {
	items, err := s.Store.TrashItems(ctx, userID)
	if err != nil {
		return err
	}
	_, err = s.purgeEach(ctx, items)
	return err
}

// PurgeOlderThan permanently deletes trash items trashed before cutoff, and
// returns how many. An item that cannot be purged does not keep the others
// (see purgeEach).
func (s *Service) PurgeOlderThan(ctx context.Context, cutoff time.Time) (int, error) {
	items, err := s.Store.TrashOlderThan(ctx, cutoff)
	if err != nil {
		return 0, err
	}
	return s.purgeEach(ctx, items)
}

// purgeEach purges items and returns how many of them are gone, with the
// first error if some are not. It goes on past an item that fails: one that
// can never be purged (a tree holding the reserved directories of a
// filesystem mounted in it, which removeTree leaves in place) would otherwise
// stop every purge at the same place, and the trash of everyone listed after
// it would only grow. Such an item stays listed, to be restored or purged
// once what holds it is gone. Only a ctx that has ended stops the rest.
func (s *Service) purgeEach(ctx context.Context, items []*store.TrashItem) (int, error) {
	var first error
	n := 0
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return n, cmp.Or(first, err)
		}
		if err := s.purge(ctx, it); err != nil {
			slog.Warn("trash item not purged", "id", it.ID, "user", it.UserID, "path", it.OriginalPath, "err", err)
			first = cmp.Or(first, err)
			continue
		}
		n++
	}
	return n, first
}

// Usage returns the bytes stored in the user's writable grants plus the
// user's trash (until it is purged, deleting frees no space), cached for a
// few minutes. It is used for the optional per-user quota, so it counts by
// the user's own grants: never by the narrower access of a token or a link,
// which would leave out what the user stores elsewhere.
func (s *Service) Usage(ctx context.Context, u *store.User) (int64, error) {
	s.usageMu.Lock()
	e, ok := s.usage[u.ID]
	gen := s.gen[u.ID]
	s.usageMu.Unlock()
	if ok && time.Since(e.at) < usageTTL {
		return e.bytes, nil
	}
	var total int64
	var roots []string
	if u.IsAdmin() {
		roots = []string{""}
	} else if s.Store != nil {
		grants, err := s.Store.Grants(ctx, u.ID)
		if err != nil {
			return 0, err
		}
		for _, g := range grants {
			if g.Permission == "write" {
				roots = append(roots, g.Path)
			}
		}
	}
	for i, r := range roots {
		nested := false
		for j, o := range roots {
			if i != j && Within(r, o) && (r != o || j < i) {
				nested = true
			}
		}
		if !nested {
			n, err := s.FS.Size(r)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return 0, err
			}
			total += n
		}
	}
	if s.Store != nil {
		trashed, err := s.Store.TrashBytes(ctx, u.ID)
		if err != nil {
			return 0, err
		}
		total += trashed
	}
	s.usageMu.Lock()
	// An upload placed while the tree was walked may or may not have been
	// counted: such a total is not kept.
	if s.gen[u.ID] == gen {
		s.usage[u.ID] = usageEntry{bytes: total, at: time.Now()}
	}
	s.usageMu.Unlock()
	return total, nil
}

// AddUsage adjusts the cached usage after an upload.
func (s *Service) AddUsage(userID, n int64) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	s.gen[userID]++
	if e, ok := s.usage[userID]; ok {
		e.bytes += n
		s.usage[userID] = e
	}
}

func (s *Service) InvalidateUsage(userID int64) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	s.gen[userID]++
	delete(s.usage, userID)
}

// Reserve records n bytes for an in-flight upload, failing if u's stored
// plus reserved bytes would exceed u's quota (none: unlimited).
func (s *Service) Reserve(ctx context.Context, uploadID string, u *store.User, n int64) bool {
	_, ok := s.ReserveUpTo(ctx, uploadID, u, n, n)
	return ok
}

// ReserveUpTo reserves as much of most bytes as u's quota leaves, for an
// upload whose size is not known yet, failing if that is less than least.
// It returns what was reserved.
func (s *Service) ReserveUpTo(ctx context.Context, uploadID string, u *store.User, least, most int64) (int64, bool) {
	quota := u.QuotaBytes
	// Only admit against a current cache entry while holding the reservation
	// lock. A concurrent change can invalidate a scan, so bound retries and
	// refuse the upload rather than using a stale or partial total.
	for attempt := 0; attempt < 6; attempt++ {
		if quota > 0 {
			if _, err := s.Usage(ctx, u); err != nil {
				return 0, false
			}
		}
		s.usageMu.Lock()
		n := most
		if quota > 0 {
			entry, ok := s.usage[u.ID]
			if !ok || time.Since(entry.at) >= usageTTL {
				s.usageMu.Unlock()
				continue
			}
			remaining := quota - entry.bytes
			for _, r := range s.reserved {
				if r.userID == u.ID {
					if r.bytes > remaining {
						s.usageMu.Unlock()
						return 0, false
					}
					remaining -= r.bytes
				}
			}
			n = min(most, remaining)
			if n < least || n < 0 {
				s.usageMu.Unlock()
				return 0, false
			}
		}
		s.reserved[uploadID] = reservation{userID: u.ID, bytes: n}
		s.usageMu.Unlock()
		return n, true
	}
	return 0, false
}

// Release drops a reservation. A reservation lasts as long as its upload:
// it is dropped when the upload is finished, cancelled or cleaned up, never
// by age, or a slow upload would stop counting against the quota.
func (s *Service) Release(uploadID string) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if r, ok := s.reserved[uploadID]; ok {
		s.gen[r.userID]++
		delete(s.reserved, uploadID)
	}
}

// RestoreReservation re-records the reservation of an upload found on disk at
// startup, without a quota check: its bytes were admitted when it was created.
func (s *Service) RestoreReservation(uploadID string, userID, n int64) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	s.reserved[uploadID] = reservation{userID: userID, bytes: n}
}
