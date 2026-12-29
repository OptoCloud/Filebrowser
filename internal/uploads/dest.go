package uploads

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/shares"
)

// Where an upload may go, checked before any of it is sent: a destination
// that cannot take the file would otherwise only fail once all of it had
// arrived, with its quota and its bytes to be accounted for.

const (
	// maxDirs is how many folders one upload may make on the way to its
	// file, and how deep below a drop link an upload may go: the depth a
	// relative path may have.
	maxDirs = 64
	// maxNameLen is the longest name of a path component, in bytes.
	maxNameLen = 255
	// maxVariants bounds the numbered variants tried for a folder's name.
	maxVariants = 100
	// placeTries is how often the way around what lies in an upload's way on
	// a drop link is looked for again, when something took a folder's name
	// between the looking and the use of it.
	placeTries = 4
)

// reach checks the real path dir as the folder an upload goes to, and
// returns it. What exists of it must be folders. What does not exist yet is
// made when the upload is placed, so it is held to the rules for new names
// and to maxDirs folders.
//
// With around >= 0, the components from that index on were named by the
// uploader on a drop link. Whether one of them exists is not theirs to
// learn, so one that is in the way (a file, or a link: links are not
// followed for a stranger) is not refused: the upload goes to the first
// numbered variant of it that is a folder or is free, "x (1)" (see folderIn).
//
// It is a check before the fact, not the guard: placing the upload walks the
// path again without following links (files.FS.MkdirAll, files.FS.Move).
// Its own errors are files.ErrNotDir and files.ErrBadPath.
func (u *Uploads) reach(dir string, around int) (string, error) {
	var parts []string
	if dir != "" {
		parts = strings.Split(dir, "/")
	}
	cur, err := u.files.FS.Root().OpenRoot(".")
	if err != nil {
		return "", err
	}
	defer func() { _ = cur.Close() }()
	for i := range parts {
		name, exists, err := folderIn(cur, parts[i], around >= 0 && i >= around)
		if err != nil {
			return "", err
		}
		parts[i] = name
		if !exists {
			// Nothing below a folder that does not exist does either.
			if len(parts)-i > maxDirs {
				return "", files.ErrBadPath
			}
			for _, c := range parts[i:] {
				if files.ValidName(c) != nil {
					return "", files.ErrBadPath
				}
			}
			break
		}
		next, err := cur.OpenRoot(name)
		if err != nil {
			return "", err
		}
		_ = cur.Close()
		cur = next
	}
	return strings.Join(parts, "/"), nil
}

// dropDest is the folder that an upload through the drop link of res goes to
// now, stored being the folder it was planned or begun for, and checks that
// the link still reaches it: the owner may write there, and it lies below the
// link's folder.
//
// The way around what is in the way (see reach) is found when an upload is
// planned, and again each time the folder is used after that: for whether
// the uploader may continue the upload, and when it is placed. Were it
// decided once, the folder on record would be the one that was free then, and
// the uploader could fill it afterwards (with a file of its name) to learn
// from the failure which one that was, and so what the link's folder held.
// As it is, a folder whose name has since been taken by a file gives way to
// the next like any other, and the upload is stored all the same.
//
// Its errors are files.ErrForbidden for a folder the link no longer reaches,
// and those of reach.
func (u *Uploads) dropDest(res *shares.Resolved, stored string) (string, error) {
	for try := 1; ; try++ {
		dir, err := u.reach(stored, depth(res.Root))
		if err != nil {
			return "", err
		}
		// reach followed no link, so the path is already the real one.
		real, err := u.files.FS.Authorize(res.Access, dir, files.PermWrite)
		if (unstorable(err) || err == nil && real != dir) && try < placeTries {
			continue // something took a folder's name just now: around that too
		}
		if err != nil || real != dir || !files.Within(dir, res.Root) {
			return "", files.ErrForbidden
		}
		return dir, nil
	}
}

// folderIn looks for name in dir as a folder to go through, reporting
// whether it exists. With around, a name that is taken by something else
// gives way to its first numbered variant that is a folder or is free, and
// when all of those are taken too, to a name of its own: no answer may
// depend on what is there.
func folderIn(dir *os.Root, name string, around bool) (string, bool, error) {
	for n := 0; ; n++ {
		cand := numbered(name, strconv.Itoa(n))
		if n > maxVariants {
			cand = numbered(name, auth.NewToken(9))
		}
		fi, err := dir.Lstat(cand)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return cand, false, nil
		case err != nil:
			if files.ValidName(cand) != nil {
				// A name the filesystem does not take: nothing has it, and
				// nothing is to be made under it.
				return "", false, files.ErrBadPath
			}
			return "", false, err
		case fi.IsDir():
			return cand, true, nil
		case !around:
			return "", false, files.ErrNotDir
		}
	}
}

// numbered is a variant of a folder's name, "x (1)" for the tag 1; the name
// itself for 0. A name at the length limit is cut to make room for the tag.
func numbered(name, tag string) string {
	if tag == "0" {
		return name
	}
	suffix := " (" + tag + ")"
	return cut(name, maxNameLen-len(suffix)) + suffix
}

// cut shortens s to at most n bytes: at a character, and without the dots
// and spaces that would then end it, which no name may end in.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.TrimRight(s[:n], ". ")
}

// roomy shortens a file name at the length limit so that its numbered
// variants ("name (12).ext", see files.FS.UniquePath) are names too.
func roomy(name string) string {
	stem, ext := stemExt(name)
	return cut(stem, maxNameLen-len(" (9999)")-len(ext)) + ext
}

// tagged is a variant of a file's name that nothing has: "name (tag).ext",
// for when every numbered one is taken.
func tagged(name string) string {
	stem, ext := stemExt(name)
	suffix := " (" + auth.NewToken(9) + ")" + ext
	return cut(stem, maxNameLen-len(suffix)) + suffix
}

// stemExt splits a file name where its numbered variants put their number.
func stemExt(name string) (stem, ext string) {
	ext = path.Ext(name)
	if ext == name || len(ext) > 32 {
		ext = "" // a dot file, or not an extension at all
	}
	return strings.TrimSuffix(name, ext), ext
}

// depth is the number of components of the path p.
func depth(p string) int {
	if p == "" {
		return 0
	}
	return strings.Count(p, "/") + 1
}

// refuseDir is the rejection for an error of reach.
func refuseDir(err error) error {
	switch {
	case errors.Is(err, files.ErrNotDir):
		return reject(http.StatusBadRequest, "the destination is not a folder")
	case errors.Is(err, files.ErrBadPath):
		return reject(http.StatusBadRequest, "invalid directory")
	}
	slog.Error("upload destination", "err", err)
	return reject(http.StatusInternalServerError, "internal error")
}

// unstorable reports an error of placing a file that trying again cannot
// cure: something that is not a folder lies on the way, or the filesystem
// does not take the name.
func unstorable(err error) bool {
	if errors.Is(err, files.ErrNotDir) || errors.Is(err, files.ErrBadPath) ||
		errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ENAMETOOLONG) {
		return true
	}
	// ERROR_INVALID_NAME and ERROR_FILENAME_EXCED_RANGE
	return runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(123)) || errors.Is(err, syscall.Errno(206)))
}
