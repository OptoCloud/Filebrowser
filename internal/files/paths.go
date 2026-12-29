// Package files implements confined file access over an os.Root.
//
// Paths in this package are slash-separated and relative to files_root, with ""
// meaning the root itself. They are produced only by Clean, which rejects
// traversal; os.Root additionally guarantees no escape via symlinks.
package files

import (
	"errors"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var (
	ErrBadPath   = errors.New("invalid path")
	ErrForbidden = errors.New("forbidden")
	ErrNotFound  = errors.New("not found")
	ErrExists    = errors.New("already exists")
	ErrIsDir     = errors.New("is a directory")
	ErrNotDir    = errors.New("not a directory")
)

// Reserved names the directories holding trash, in-progress uploads and
// temporary copies: one below files_root, plus one at the top of each other
// filesystem mounted below it. Entries with this name, at any depth, are never
// visible or accessible through the API.
const Reserved = ".filebrowser"

// zfsControl is the directory at the top of every mounted ZFS dataset that
// holds its snapshots, and in which a mkdir or rename creates or renames one.
// It is reserved like Reserved: earlier versions are served by their own
// handler, which authorizes the live path and reads the snapshot itself.
const zfsControl = ".zfs"

// reservedName is a name no client path may hold, in the spelling under which
// its directory is looked up (see aliasesReserved). lower holds its keys in
// lower case, each once, for mayFoldTo.
type reservedName struct {
	name  string
	keys  nameKeys
	lower []string
}

// reservedNames is process-wide, as files_root is: Clean and the walks that
// skip reserved entries have no FS to ask.
var reservedNames atomic.Pointer[[]reservedName]

func init() { ReserveSnapshots("") }

// ReserveSnapshots reserves, besides Reserved and ZFS's ".zfs", the name that
// leads to the snapshots of files_root: the first component of the configured
// snapshots_dir. Like the other two it is reserved at any depth, since the
// walks that skip reserved entries know only names. It replaces what an
// earlier call reserved.
func ReserveSnapshots(snapshotsDir string) {
	var names []reservedName
	for _, name := range []string{Reserved, zfsControl, snapshotsName(snapshotsDir)} {
		n := reservedName{name: name, keys: keysOf(name)}
		if slices.Contains(n.keys[:], "") || matchReserved(names, name) {
			continue
		}
		for _, k := range n.keys {
			if l := strings.ToLower(k); !slices.Contains(n.lower, l) {
				n.lower = append(n.lower, l)
			}
		}
		names = append(names, n)
	}
	reservedNames.Store(&names)
}

// snapshotsName returns the first component of a snapshots_dir, "" if there
// is nothing to reserve: an absolute path or one starting with ".." leaves
// files_root, where nothing is opened.
func snapshotsName(dir string) string {
	if strings.HasPrefix(dir, "/") || filepath.IsAbs(dir) || filepath.VolumeName(dir) != "" {
		return ""
	}
	for c := range strings.SplitSeq(filepath.ToSlash(dir), "/") {
		switch c {
		case "", ".":
			continue
		case "..":
			return ""
		}
		return c
	}
	return ""
}

// IsReservedName reports whether a path component is a reserved name in any
// spelling that a filesystem may resolve to the same entry: another case
// (".FILEBROWSER", and ".fılebrowser" where names are matched by upper-casing),
// another normalization or a compatibility form (".ﬁlebrowser"), characters
// that are ignored in comparison (a zero-width space) and the trailing dots
// and spaces that Windows drops (".filebrowser.", ".filebrowser "). What only
// one filesystem takes for the same entry, such as a Windows 8.3 short name,
// is caught by identity in Resolve.
func IsReservedName(c string) bool { return matchReserved(*reservedNames.Load(), c) }

func matchReserved(names []reservedName, c string) bool {
	c = strings.TrimRight(c, ". ")
	if c == "" {
		return false
	}
	if isASCII(c) {
		// What comparing keysOf(c) amounts to, without allocating: this runs
		// for every entry of a walk.
		for _, n := range names {
			for _, k := range n.keys {
				if len(c) == len(k) && strings.EqualFold(c, k) {
					return true
				}
			}
		}
		return false
	}
	var keys nameKeys
	folded := false
	for _, n := range names {
		may := false
		for _, lower := range n.lower {
			may = may || mayFoldTo(c, lower)
		}
		if !may {
			continue
		}
		if !folded {
			keys, folded = keysOf(c), true
		}
		for i, k := range n.keys {
			if keys[i] == k {
				return true
			}
		}
	}
	return false
}

// mayFoldTo reports whether c can have a key that lower is the lower case
// of. Folding is costly and nearly every name can be told from a reserved one
// without it: ASCII letters and digits and the characters that no folding
// touches (see unfolded) come out of it as they went in but for their case,
// and in the same order, so they must be found in the key in that order.
// What the other characters become, if anything, only folding tells.
func mayFoldTo(c, lower string) bool {
	for i := 0; i < len(c); {
		r, size := utf8.DecodeRuneInString(c[i:])
		i += size
		switch {
		case r == '.' || r == ' ':
			continue // dropped where they end the name, or come to end it
		case 'A' <= r && r <= 'Z':
			r += 'a' - 'A'
		case r >= utf8.RuneSelf && !unfolded(r, c[i-size:i]):
			continue
		}
		at := strings.IndexRune(lower, r)
		if at < 0 {
			return false
		}
		lower = lower[at+utf8.RuneLen(r):]
	}
	return true
}

// nameKeys are the forms of a name under which the spellings that some
// filesystem takes for one another are equal. Filesystems do not agree on
// what those are, so there is one key for each way of matching case: by full
// case folding (ext4 casefold, APFS), by upper-casing each character (NTFS,
// exFAT, ZFS, SMB) and by lower-casing each. Two names are the same to some
// filesystem if they agree in one of them. All three drop what Windows does
// (trailing dots and spaces) and what normalizing filesystems do
// (decomposition, default-ignorable code points); matching too much only
// refuses a name that looks like a reserved one.
type nameKeys [3]string

func keysOf(c string) nameKeys {
	c = strings.TrimRight(c, ". ")
	if isASCII(c) {
		lower := strings.ToLower(c)
		return nameKeys{lower, strings.ToUpper(c), lower}
	}
	return nameKeys{
		foldWith(c, func(s string) string { return cases.Fold().String(s) }),
		foldWith(c, func(s string) string { return strings.Map(unicode.ToUpper, s) }),
		foldWith(c, func(s string) string { return strings.Map(unicode.ToLower, s) }),
	}
}

// foldWith maps the case of c and decomposes it until neither changes it
// further. Filesystems differ in which they do first, and each can uncover
// work for the other: a compatibility form of the dotless ı becomes a plain I
// only when it is decomposed and then upper-cased.
func foldWith(c string, mapCase func(string) string) string {
	for range 4 {
		next := norm.NFKD.String(mapCase(c))
		next = strings.Map(func(r rune) rune {
			if ignorable(r) {
				return -1
			}
			return r
		}, next)
		next = strings.TrimRight(next, ". ")
		if next == c {
			break
		}
		c = next
	}
	return c
}

// ignorable reports the code points that normalizing filesystems skip when
// they compare names (Default_Ignorable_Code_Point, taken generously):
// format characters such as the zero-width space and joiners, the soft
// hyphen, variation selectors.
func ignorable(r rune) bool {
	return r >= 0xad && (unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
		unicode.Is(unicode.Variation_Selector, r))
}

// unfolded reports whether r, which s encodes, is a character that every key
// holds as it is: one without case, decomposition or a place in the
// reordering of combining marks, and not dropped.
func unfolded(r rune, s string) bool {
	if r < utf8.RuneSelf || r == utf8.RuneError || unicode.SimpleFold(r) != r || unicode.ToUpper(r) != r || unicode.ToLower(r) != r ||
		(0xac00 <= r && r <= 0xd7a3) || ignorable(r) { // Hangul syllables decompose by rule, not by table
		return false
	}
	p := norm.NFKD.PropertiesString(s)
	return p.Decomposition() == nil && p.CCC() == 0
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

const maxPathLen = 4096

// Clean validates a client-supplied path and returns its canonical form.
// It rejects rather than normalizes "..", so traversal attempts fail loudly.
func Clean(p string) (string, error) {
	if len(p) > maxPathLen || !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\\") {
		return "", ErrBadPath
	}
	var out []string
	for c := range strings.SplitSeq(p, "/") {
		switch c {
		case "", ".":
			continue
		case "..":
			return "", ErrBadPath
		}
		if IsReservedName(c) {
			return "", ErrForbidden
		}
		if len(c) > 255 || (runtime.GOOS == "windows" && !portable(c)) {
			return "", ErrBadPath
		}
		out = append(out, c)
	}
	return strings.Join(out, "/"), nil
}

// ValidComponent checks a single path component that names an existing
// entry. On Windows it also refuses what the filesystem would read as
// something other than the name given: a colon (an alternate data stream, or
// "::$INDEX_ALLOCATION" for the directory itself) and trailing dots and
// spaces, which are dropped.
func ValidComponent(name string) error {
	if name == "" || name == "." || name == ".." || IsReservedName(name) || len(name) > 255 || !utf8.ValidString(name) ||
		strings.ContainsAny(name, "/\\\x00") || strings.TrimSpace(name) == "" {
		return ErrBadPath
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return ErrBadPath
		}
	}
	if runtime.GOOS == "windows" && !portable(name) {
		return ErrBadPath
	}
	return nil
}

// ValidName checks a name a client gives to something new (a folder, a
// rename, an upload). Besides ValidComponent it holds on every platform to
// the names all of them can store, so that what is made here can be copied
// anywhere: none of < > : " | ? *, no trailing dot or space, and none of
// Windows' device names. Files that already have such names stay readable.
func ValidName(name string) error {
	if err := ValidComponent(name); err != nil {
		return err
	}
	if !portable(name) {
		return ErrBadPath
	}
	return nil
}

// portable reports a name that means the same on every filesystem.
func portable(name string) bool {
	if strings.ContainsAny(name, `<>:"|?*`) || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return false
	}
	// CON, NUL, COM1 and the like are devices on Windows, with any extension.
	stem, _, _ := strings.Cut(name, ".")
	switch stem = strings.ToUpper(strings.TrimRight(stem, " ")); stem {
	case "CON", "PRN", "AUX", "NUL":
		return false
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9' {
		return false
	}
	return true
}

// Within reports whether p equals base or lies below it.
func Within(p, base string) bool {
	return base == "" || p == base || strings.HasPrefix(p, base+"/")
}

func Join(dir, name string) string {
	if name == "" {
		return dir
	}
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

func Parent(p string) string {
	i := strings.LastIndexByte(p, '/')
	if i < 0 {
		return ""
	}
	return p[:i]
}

func Base(p string) string {
	if p == "" {
		return ""
	}
	return path.Base(p)
}

// osPath converts a cleaned path to the form os.Root expects.
func osPath(p string) string {
	if p == "" {
		return "."
	}
	return p
}
