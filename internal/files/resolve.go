package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// maxSymlinkHops bounds symlink expansion (loops, deep chains).
const maxSymlinkHops = 40

// Resolve expands symlinks in p and returns the real path relative to
// files_root. os.Root alone only guarantees that a path stays inside
// files_root; symlinks that stay inside it would otherwise let a path inside
// one grant reach files in another, so permissions must be checked on the
// result of Resolve. Components that do not exist yet are kept as given.
//
// No component of the result is a reserved name or another name of a
// reserved directory.
func (f *FS) Resolve(p string) (string, error) {
	parts := splitPath(p)
	if slices.Contains(parts, "..") {
		return "", ErrBadPath // Clean lets none through; only a link's target may climb
	}
	var out []string
	// cur is the directory that out names, held open: each component is
	// looked up in it, and so are the reserved names it may stand for.
	cur, err := f.root.OpenRoot(".")
	if err != nil {
		return "", mapErr(err)
	}
	defer func() { _ = cur.Close() }()
	hops := 0
	for i := 0; i < len(parts); i++ {
		// Refused before it is looked at: a link may bear the name, and
		// nothing here should reach into a snapshot directory.
		if IsReservedName(parts[i]) {
			return "", ErrForbidden
		}
		fi, err := cur.Lstat(parts[i])
		if errors.Is(err, fs.ErrNotExist) {
			out = append(out, parts[i:]...)
			break
		} else if err != nil {
			return "", mapErr(err)
		}
		if aliasesReserved(cur, fi) {
			return "", ErrForbidden
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			out = append(out, parts[i])
			if i+1 == len(parts) {
				break
			}
			var sub *os.Root
			if fi.IsDir() {
				sub, err = enter(cur, parts[i], fi)
			} else if _, err = cur.Lstat(parts[i] + "/" + parts[i+1]); err == nil {
				// Nothing lies below what is no directory. The filesystem
				// usually says so itself, each in its own way.
				err = ErrNotDir
			}
			if errors.Is(err, fs.ErrNotExist) {
				out = append(out, parts[i+1:]...)
				break
			} else if err != nil {
				return "", mapErr(err)
			}
			_ = cur.Close()
			cur = sub
			continue
		}
		if hops++; hops > maxSymlinkHops {
			return "", ErrForbidden
		}
		target, err := cur.Readlink(parts[i])
		if err != nil {
			return "", mapErr(err)
		}
		target = filepath.ToSlash(target)
		if strings.HasPrefix(target, "/") || filepath.IsAbs(target) || filepath.VolumeName(target) != "" {
			return "", ErrForbidden // absolute links are rejected by os.Root as well
		}
		// Continue resolving from the link's directory with the target spliced in.
		next := append(append(append([]string{}, out...), splitPath(target)...), parts[i+1:]...)
		parts, out, i = nil, nil, -1
		for _, c := range next {
			if c == ".." {
				if len(parts) == 0 {
					return "", ErrForbidden // escapes files_root
				}
				parts = parts[:len(parts)-1]
				continue
			}
			parts = append(parts, c)
		}
		top, err := f.root.OpenRoot(".")
		if err != nil {
			return "", mapErr(err)
		}
		_ = cur.Close()
		cur = top
	}
	real := strings.Join(out, "/")
	if hasReserved(real) {
		return "", ErrForbidden
	}
	return real, nil
}

// enter opens the directory name in dir, which lfi (from dir.Lstat) describes
// and which is no symlink, to look up what follows it in a path. As in step,
// what was opened is what Lstat saw.
func enter(dir *os.Root, name string, lfi fs.FileInfo) (*os.Root, error) {
	sub, err := dir.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	fi, err := sub.Stat(".")
	if err != nil || !os.SameFile(lfi, fi) {
		_ = sub.Close()
		if err == nil {
			err = ErrForbidden
		}
		return nil, err
	}
	return sub, nil
}

func splitPath(p string) []string {
	var out []string
	for c := range strings.SplitSeq(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

// Authorize checks that a has want on p and on the real target of p (after
// symlink resolution) and returns the real path, which callers must use for
// the actual file operation.
func (f *FS) Authorize(a *Access, p string, want Perm) (string, error) {
	if err := Need(a, p, want); err != nil {
		return "", err
	}
	real, err := f.Resolve(p)
	if err != nil {
		return "", err
	}
	if err := Need(a, real, want); err != nil {
		return "", err
	}
	return real, nil
}

// AuthorizeEntry is like Authorize but does not follow a symlink in the final
// component, for operations on the directory entry itself (rename, move,
// delete).
func (f *FS) AuthorizeEntry(a *Access, p string, want Perm) (string, error) {
	if p == "" {
		return f.Authorize(a, p, want)
	}
	if err := Need(a, p, want); err != nil {
		return "", err
	}
	dir, err := f.Resolve(Parent(p))
	if err != nil {
		return "", err
	}
	real := Join(dir, Base(p))
	if parent, err := f.openDir(dir); err == nil {
		fi, err := parent.Lstat(Base(p))
		alias := err == nil && aliasesReserved(parent, fi)
		_ = parent.Close()
		if alias {
			return "", ErrForbidden
		}
	}
	if err := Need(a, real, want); err != nil {
		return "", err
	}
	return real, nil
}
