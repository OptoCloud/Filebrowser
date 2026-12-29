package files

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"sync"

	"filebrowser/internal/auth"
)

// files_root may span several filesystems (for example one mount per share
// below it). A rename cannot cross them, so:
//   - trash and in-progress uploads live in a Reserved directory at the top of
//     the filesystem that holds the item (ReservedDir), keeping those moves
//     renames;
//   - Move falls back to copy-then-delete for moves that do cross filesystems
//     (between shares, or where the layout cannot be detected).

// ReservedDir returns Reserved/sub on the filesystem holding dir (a real
// path), creating it. It lies at the topmost directory of that filesystem
// within files_root, which is files_root itself when there is only one. The
// bool reports whether the result is known to share dir's filesystem; if the
// layout cannot be detected (no device ids on this platform) or the directory
// cannot be created there, the central one below files_root is returned.
func (f *FS) ReservedDir(dir, sub string) (string, bool) {
	top, known := f.top(dir)
	if top != "" {
		p := Join(top, Reserved+"/"+sub)
		err := f.ownReserved(top)
		if err == nil {
			err = f.mkdirAll(p, 0o750)
		}
		if err == nil {
			return p, true
		}
		known = false // e.g. a read-only mount: use the central directory
	}
	p := Reserved + "/" + sub
	err := f.ownReserved("")
	if err == nil {
		err = f.mkdirAll(p, 0o750)
	}
	if err != nil {
		slog.Error("create reserved directory", "path", p, "err", err)
	}
	return p, known
}

// reservedTops remembers, by filesystem top, the Reserved directory that
// ownReserved found to be in order, and the tops whose refusal was logged.
type reservedTops struct {
	owned, refused sync.Map
}

// ownReserved makes sure that Reserved in top (a real path) is a directory
// which the filesystem lists under a reserved name, creating it if there is
// none. On a filesystem that takes some other spelling for Reserved, one that
// IsReservedName does not know, a directory of that spelling would otherwise
// be adopted: made by whoever may write at the top of a mount, listed, zipped
// and searched like any folder, and filled with other users' trash and staged
// uploads.
func (f *FS) ownReserved(top string) error {
	dir, err := f.openDir(top)
	if err != nil {
		return err
	}
	defer dir.Close()
	fi, err := dir.Lstat(Reserved)
	if errors.Is(err, fs.ErrNotExist) {
		// Mkdir fails if any spelling of the name exists: what it makes is ours.
		if err = dir.Mkdir(Reserved, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return mapErr(err)
		}
		fi, err = dir.Lstat(Reserved)
	}
	if err != nil {
		return mapErr(err)
	}
	if !fi.IsDir() {
		return ErrNotDir // a file or a symlink in its place
	}
	if seen, ok := f.tops.owned.Load(top); ok && os.SameFile(seen.(fs.FileInfo), fi) {
		return nil
	}
	names, err := readNames(dir)
	if err != nil {
		return mapErr(err)
	}
	for _, name := range names {
		if !listedReserved(name) {
			continue
		}
		if nfi, err := dir.Lstat(name); err == nil && os.SameFile(fi, nfi) {
			f.tops.owned.Store(top, fi)
			return nil
		}
	}
	if _, logged := f.tops.refused.LoadOrStore(top, true); !logged {
		slog.Error("reserved directory exists under another name: not used", "dir", top, "name", Reserved)
	}
	return ErrForbidden
}

// listedReserved is IsReservedName for the names that ownReserved finds
// listed at a top. Tests replace it to simulate a filesystem that stores the
// directory it takes for Reserved under a spelling IsReservedName does not
// know.
var listedReserved = IsReservedName

// filesystemTop returns the topmost ancestor of dir (or dir itself) on the
// same filesystem as dir, "" for files_root. A dir that does not exist yet
// belongs to the filesystem of its nearest existing ancestor. ok is false if
// device ids are unavailable.
func (f *FS) filesystemTop(dir string) (top string, ok bool) {
	fi, err := f.Stat(dir)
	for errors.Is(err, ErrNotFound) && dir != "" {
		dir = Parent(dir)
		fi, err = f.Stat(dir)
	}
	if err != nil {
		return "", false
	}
	dev, ok := deviceID(fi)
	if !ok {
		return "", false
	}
	for top = dir; top != ""; top = Parent(top) {
		pfi, err := f.Stat(Parent(top))
		if err != nil {
			return "", false
		}
		if pdev, _ := deviceID(pfi); pdev != dev {
			return top, true
		}
	}
	return "", true
}

// Move moves the entry from to the path to (both real paths), refusing to
// overwrite. Across filesystems the tree is copied into a hidden temporary
// location on the destination filesystem, renamed into place, and only then
// is the source removed, so a partial copy never appears under its final name.
func (f *FS) Move(from, to string) error {
	err := f.renameNoReplace(from, to)
	if err == nil || !isCrossDevice(err) {
		return mapErr(err)
	}
	tmpDir, _ := f.ReservedDir(Parent(to), "tmp")
	tmp := Join(tmpDir, newID())
	if err := f.copyTree(from, tmp); err != nil {
		return mapErr(err)
	}
	if err := f.renameNoReplace(tmp, to); err != nil {
		_ = f.removeAll(tmp)
		if !isCrossDevice(err) {
			return mapErr(err)
		}
		// Filesystem layout unknown: copy straight to the destination.
		if err := f.copyTree(from, to); err != nil {
			return mapErr(err)
		}
	}
	if err := f.removeAll(from); err != nil {
		// The data is safe at its destination; only the source lingers.
		slog.Warn("move: copied but could not remove source", "from", from, "err", err)
	}
	return nil
}

// renameNoReplace renames from to to (real paths) unless to exists. Not every
// platform and filesystem can refuse to replace in the rename itself (see
// renameAt), so the check and the rename also happen under one lock: two of
// our own operations (say, uploads of the same name finishing together) can
// never overwrite each other. Where the rename cannot refuse, a writer
// outside this process (SMB, a shell) can still race it.
func (f *FS) renameNoReplace(from, to string) error {
	f.renameMu.Lock()
	defer f.renameMu.Unlock()
	if err := f.absent(to); err != nil {
		return err
	}
	return f.rename(from, to)
}

// FileID identifies the file or folder at the real path p independently of
// its name, so callers can tell when something else has replaced it. It is ""
// where the platform offers no such identity.
func (f *FS) FileID(p string) (string, error) { return f.fileID(p) }

// absent returns ErrExists if p exists (as any kind of entry, even a dangling symlink).
func (f *FS) absent(p string) error {
	if _, err := f.lstat(p); err == nil {
		return ErrExists
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// copyTree copies from to to (which must not exist), preserving modes and
// modification times; symlinks are copied as links. Special files are
// skipped, and so are the reserved directories of a filesystem mounted inside
// the tree, which removeTree leaves in place. On failure it removes what it
// created.
func (f *FS) copyTree(from, to string) error {
	pfi, err := f.lstat(Parent(from))
	if err != nil {
		return err
	}
	return f.copyEntry(from, to, pfi)
}

// copyEntry is copyTree for an entry of the directory that pfi describes.
func (f *FS) copyEntry(from, to string, pfi fs.FileInfo) (err error) {
	fi, err := f.lstat(from)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		var target string
		err := f.in(from, func(dir *os.Root, name string) (err error) {
			target, err = dir.Readlink(name)
			return err
		})
		if err != nil {
			return err
		}
		return f.in(to, func(dir *os.Root, name string) error { return dir.Symlink(target, name) })
	case fi.IsDir():
		if err := f.in(to, func(dir *os.Root, name string) error { return dir.Mkdir(name, 0o700) }); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				_ = f.removeAll(to)
			}
		}()
		src, err := f.openDir(from)
		if err != nil {
			return err
		}
		names, err := readNames(src)
		_ = src.Close()
		if err != nil {
			return err
		}
		top := otherFilesystem(pfi, fi)
		for _, name := range names {
			if top && IsReservedName(name) {
				continue // trash, staged uploads and snapshots of a nested filesystem stay where they are
			}
			if err := f.copyEntry(Join(from, name), Join(to, name), fi); err != nil {
				return err
			}
		}
		return f.touch(to, fi.Mode().Perm(), fi.ModTime())
	case fi.Mode().IsRegular():
		return f.copyFile(from, to, fi)
	}
	return nil
}

func (f *FS) copyFile(from, to string, fi fs.FileInfo) (err error) {
	src, err := f.open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	var dst *os.File
	// O_EXCL never follows a symlink at the new name.
	err = f.in(to, func(dir *os.Root, name string) (err error) {
		dst, err = dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fi.Mode().Perm())
		return err
	})
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.in(to, func(dir *os.Root, name string) error { return dir.Remove(name) })
		}
	}()
	if _, err = io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	if err = dst.Close(); err != nil {
		return err
	}
	return f.touch(to, fi.Mode().Perm(), fi.ModTime())
}

// removeTree removes the entry name of the open directory dir with everything
// below it; a symlink is removed, not followed. It leaves one thing alone: a
// reserved directory at the top of another filesystem inside the tree (a
// dataset mounted there). That is the trash and the staged uploads of that
// filesystem, which copyTree does not take along either, or its snapshot
// directory, where removing a directory destroys a snapshot. The directories
// that lead to it stay too, and the error says so.
func removeTree(dir *os.Root, name string) error {
	pfi, err := dir.Stat(".")
	if err != nil {
		return err
	}
	return removeEntry(dir, name, pfi)
}

// removeEntry is removeTree for an entry of dir, which pfi describes.
func removeEntry(dir *os.Root, name string, pfi fs.FileInfo) error {
	// As RemoveAll: a file, a link or an empty directory goes at once, and
	// what is not there is no error.
	rmErr := dir.Remove(name)
	if rmErr == nil || errors.Is(rmErr, fs.ErrNotExist) {
		return nil
	}
	fi, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil || !fi.IsDir() {
		return rmErr
	}
	sub, err := enter(dir, name, fi)
	if err != nil {
		return err
	}
	names, err := readNames(sub)
	top := otherFilesystem(pfi, fi)
	kept := false
	for _, n := range names {
		if top && IsReservedName(n) {
			kept = true
			continue
		}
		// Like RemoveAll, go on after a failure and report the first.
		if rerr := removeEntry(sub, n, fi); rerr != nil && err == nil {
			err = rerr
		}
	}
	_ = sub.Close()
	switch {
	case err != nil:
		return err
	case kept:
		return fmt.Errorf("%w: %s holds the reserved directories of a mounted filesystem", ErrForbidden, name)
	}
	return dir.Remove(name)
}

// otherFilesystem reports whether the directory fi is on another filesystem
// than its parent directory, that is, the top of one mounted there. Tests
// replace it to simulate a mount.
var otherFilesystem = func(parent, fi fs.FileInfo) bool {
	pdev, ok := deviceID(parent)
	if !ok {
		return false
	}
	dev, ok := deviceID(fi)
	return ok && dev != pdev
}

// newID returns a random identifier for trash entries and temporary copies.
func newID() string { return auth.NewToken(12) }

// hasReserved reports whether any component of the cleaned path p is a
// reserved name.
func hasReserved(p string) bool {
	for c := range strings.SplitSeq(p, "/") {
		if IsReservedName(c) {
			return true
		}
	}
	return false
}

// aliasesReserved reports whether fi, an entry of the open directory dir, is
// one of dir's reserved directories under a name that IsReservedName does not
// know: a Windows 8.3 short name such as FILEBR~1, or whatever else this
// filesystem takes for the same entry. The filesystem itself is asked, by
// looking up each reserved name next to the entry.
func aliasesReserved(dir *os.Root, fi fs.FileInfo) bool {
	if !fi.IsDir() {
		return false
	}
	for _, n := range *reservedNames.Load() {
		rfi, err := dir.Lstat(n.name)
		if err == nil && os.SameFile(fi, rfi) {
			return true
		}
	}
	return false
}
