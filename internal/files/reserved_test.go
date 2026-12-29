package files

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"

	"golang.org/x/text/unicode/norm"
)

// reserveSnapshots reserves a snapshots_dir for one test.
func reserveSnapshots(t *testing.T, dir string) {
	t.Helper()
	ReserveSnapshots(dir)
	t.Cleanup(func() { ReserveSnapshots("") })
}

// Filesystems that fold names do not agree with Go's strings.EqualFold: a
// spelling that any of them takes for a reserved name is one.
func TestReservedNameSpellings(t *testing.T) {
	reserved := []string{
		".filebrowser", ".FILEBROWSER", ".FileBrowser", ".filebrowser.", ".filebrowser ", ".filebrowser. .",
		".f\u0131lebrowser",      // dotless i: upper-cases to I (ZFS, NTFS, exFAT tables)
		".F\u0130LEBROWSER",      // dotted capital I: lower-cases to i
		".\ufb01lebrowser",       // fi ligature: compatibility decomposition
		".filebrow\u017fer",      // long s
		"\uff0efilebrowser",      // fullwidth full stop
		".\uff46\uff49lebrowser", // fullwidth letters
		".file\u200bbrowser",     // zero-width space
		".file\u00adbrowser",     // soft hyphen
		".filebrowser\ufe0f",     // variation selector
		"\ufeff.filebrowser",     // byte order mark
		".filebrowser\u3000",     // ideographic space, a space once decomposed
		".f\U0001d6a4lebrowser",  // mathematical dotless i: decomposed, then upper-cased
		".filebrowser.\u200d",    // trailing dot uncovered by dropping a joiner
		".zfs", ".ZFS", ".Zfs.", ".zfs ", ".zf\u017f", ".\uff5afs", ".z\u200dfs",
	}
	for _, n := range reserved {
		if !IsReservedName(n) {
			t.Errorf("IsReservedName(%+q) = false", n)
		}
		if _, err := Clean("a/" + n + "/b"); !errors.Is(err, ErrForbidden) {
			t.Errorf("Clean(a/%+q/b): %v", n, err)
		}
		if ValidName(n) == nil || ValidComponent(n) == nil {
			t.Errorf("%+q accepted as a name", n)
		}
	}
	for _, n := range []string{"", ".", " ", "...", "\u200b", ".filebrowserx", "filebrowser", "x.filebrowser", ".filebrowser.d",
		".zfsx", "zfs", ".zf", ".hidden", "\u00fcn\u00efcode", "\u65e5\u672c\u8a9e", "\ud55c\uae00", "\u00d8ya", ".f\u00eflebrowser", "snapshot"} {
		if IsReservedName(n) {
			t.Errorf("IsReservedName(%+q) = true", n)
		}
	}
}

// The characters that the quick comparison takes to come out of folding as
// they went in do: each is found unchanged in every key.
func TestUnfoldedCharacters(t *testing.T) {
	checked := 0
	for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || !unfolded(r, string(r)) {
			continue
		}
		if !norm.NFKD.IsNormalString(string(r)) {
			t.Fatalf("%+q decomposes", r)
		}
		// Every character in use but for a sample of the ideographs, and a
		// sample of the code points that are private or not assigned.
		if checked++; (unicode.Is(unicode.Han, r) || !unicode.IsPrint(r)) && r%64 != 0 {
			continue
		}
		for i, k := range keysOf("a" + string(r) + "\u0301B") {
			if got, _ := utf8.DecodeRuneInString(k[1:]); got != r || !strings.EqualFold(k[:1], "a") || !strings.EqualFold(k[len(k)-1:], "b") {
				t.Fatalf("key %d of a%+qB is %+q", i, r, k)
			}
		}
	}
	if checked < 50000 {
		t.Fatalf("only %d characters taken for unchanging", checked)
	}
}

// A key is its own key, so spellings that take different numbers of steps to
// reach one agree on it.
func TestNameKeysStable(t *testing.T) {
	checked := 0
	for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || unfolded(r, string(r)) {
			continue // these are their own keys (TestUnfoldedCharacters)
		}
		checked++
		for _, name := range []string{"x" + string(r) + "y", string(r) + "\u0131\u0301" + string(r)} {
			for i, k := range keysOf(name) {
				if again := keysOf(k)[i]; again != k {
					t.Fatalf("key %d of %+q is %+q, whose key is %+q", i, name, k, again)
				}
			}
		}
	}
	if checked < 10000 {
		t.Fatalf("only %d characters checked", checked)
	}
}

// Every character that some way of matching takes for part of a reserved
// name, or drops, makes a reserved name when it stands in that part's place.
func TestReservedNameSubstitutions(t *testing.T) {
	reserveSnapshots(t, "Snaps/daily")
	made := 0
	for r := rune(utf8.RuneSelf); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || unfolded(r, string(r)) {
			continue
		}
		for _, base := range []string{Reserved, zfsControl, "snaps"} {
			// What it becomes between other characters: at the end of a
			// name, one that becomes a dot or a space is dropped with them.
			for i, k := range keysOf("x" + string(r) + "y") {
				if len(k) < 2 || !strings.EqualFold(k[:1], "x") || !strings.EqualFold(k[len(k)-1:], "y") {
					continue
				}
				k = k[1 : len(k)-1]
				whole := keysOf(base)[i]
				for at := 0; at+len(k) <= len(whole); at++ {
					if whole[at:at+len(k)] != k {
						continue
					}
					name := base[:at] + string(r) + base[at+len(k):]
					if made++; !IsReservedName(name) {
						t.Errorf("IsReservedName(%+q) = false: key %d of %+q is %+q", name, i, r, k)
					}
					if _, err := Clean("a/" + name); !errors.Is(err, ErrForbidden) {
						t.Errorf("Clean(a/%+q): %v", name, err)
					}
				}
			}
		}
	}
	if made < 1000 {
		t.Fatalf("only %d spellings tried", made)
	}
}

// The quick comparison never clears a name that the full one finds reserved.
func FuzzReservedName(f *testing.F) {
	for _, n := range []string{"", ".filebrowser", ".f\u0131lebrowser", "\uff0e\ufb01lebrowser\u200b.", ".zf\u017f", "sn\u00e4ps", "SN\u00c4PS .", "sna\u0308ps",
		"\u65e5\u672c\u8a9e.jpg", "\u00d8ya", "\ud55c\uae00", "\xff.zfs", "stra\u00dfe", "STRASSE", ".z\u200dfs\u3000"} {
		f.Add(n)
	}
	ReserveSnapshots("Sn\u00e4ps/daily")
	sets := [][]reservedName{*reservedNames.Load()}
	ReserveSnapshots("Stra\u00dfe")
	sets = append(sets, *reservedNames.Load())
	ReserveSnapshots("")
	f.Fuzz(func(t *testing.T, name string) {
		keys := keysOf(name)
		for _, names := range sets {
			full := false
			for _, n := range names {
				for i, k := range keys {
					full = full || k == n.keys[i]
				}
			}
			if quick := matchReserved(names, name); full && !quick {
				t.Fatalf("%+q has the keys %+q of a reserved name and is not taken for one", name, keys)
			} else if quick && !full && !isASCII(strings.TrimRight(name, ". ")) {
				t.Fatalf("%+q is taken for a reserved name without its keys %+q", name, keys)
			}
		}
	})
}

// The first component of snapshots_dir is reserved like ".zfs".
func TestSnapshotsDirReserved(t *testing.T) {
	dirs := map[string]string{"snaps": "snaps", "snaps/daily": "snaps", "./snaps/": "snaps", "//snaps": "",
		".zfs/snapshot": ".zfs", "Stra\u00dfe/x": "STRASSE", "\u00dcbersicht": "U\u0308BERSICHT"}
	if filepath.Separator == '\\' {
		dirs[`Snaps\daily`] = "snaps"
	}
	for dir, name := range dirs {
		reserveSnapshots(t, dir)
		if name != "" && !IsReservedName(name) {
			t.Errorf("snapshots_dir %q does not reserve %q", dir, name)
		}
		if IsReservedName("daily") || IsReservedName("x") || IsReservedName("snapshot") {
			t.Errorf("snapshots_dir %q reserves more than its first component", dir)
		}
		if !IsReservedName(Reserved) || !IsReservedName(".zfs") {
			t.Errorf("snapshots_dir %q dropped a built-in name", dir)
		}
	}
	reserveSnapshots(t, "snaps/daily")
	for _, p := range []string{"snaps", "snaps/daily/2026-01-01/x", "a/SNAPS/x", "a/snaps."} {
		if _, err := Clean(p); err == nil {
			t.Errorf("Clean(%q) accepted", p)
		}
	}
	for _, p := range []string{"daily", "snapshots", "a/snap"} {
		if _, err := Clean(p); err != nil {
			t.Errorf("Clean(%q): %v", p, err)
		}
	}
	// A directory outside files_root is never opened: its name stays free.
	for _, dir := range []string{"", "/mnt/snaps", "../snaps", `C:\snaps`, `\\host\snaps`, ".", "..."} {
		reserveSnapshots(t, dir)
		for _, n := range []string{"mnt", "snaps", "host", "C:"} {
			if IsReservedName(n) {
				t.Errorf("snapshots_dir %q reserves %q", dir, n)
			}
		}
	}
	ReserveSnapshots("")
	if _, err := Clean("snaps"); err != nil {
		t.Errorf("name still reserved after snapshots_dir was unset: %v", err)
	}
}

// A dataset's snapshot directory is out of reach for reads and writes alike,
// whoever asks, and is left out of everything that walks the tree.
func TestSnapshotDirectoryOutOfReach(t *testing.T) {
	reserveSnapshots(t, "snaps")
	f, dir := newFS(t)
	for _, p := range []string{"ds/.zfs/snapshot/monday/old.txt", "ds/snaps/monday/old.txt", "ds/sub/.zfs/snapshot/monday/old.txt"} {
		os.MkdirAll(filepath.Join(dir, filepath.FromSlash(Parent(p))), 0o755)
		os.WriteFile(filepath.Join(dir, filepath.FromSlash(p)), []byte("deleted since"), 0o644)
	}
	os.WriteFile(filepath.Join(dir, "ds", "live.txt"), []byte("live"), 0o644)
	os.MkdirAll(filepath.Join(dir, "ds", "empty"), 0o755)
	s := &Service{FS: f}
	admin := &Access{Admin: true}
	user := &Access{Grants: []store.Grant{{Path: "ds", Permission: "write"}}}

	for _, a := range []*Access{admin, user} {
		for _, p := range []string{"ds/.zfs", "ds/.zfs/snapshot", "ds/.zfs/snapshot/monday/old.txt", "ds/.ZFS/snapshot", "ds/.zfs./snapshot",
			"ds/snaps/monday/old.txt", "ds/sub/.zfs/snapshot/monday", "ds/.zfs/snapshot/new"} {
			// Called as the handlers would with a path that got past Clean.
			if _, err := f.Authorize(a, p, PermRead); !errors.Is(err, ErrForbidden) {
				t.Errorf("Authorize(%q): %v", p, err)
			}
			if _, err := f.AuthorizeEntry(a, p, PermWrite); !errors.Is(err, ErrForbidden) {
				t.Errorf("AuthorizeEntry(%q): %v", p, err)
			}
			if _, err := f.Resolve(p); !errors.Is(err, ErrForbidden) {
				t.Errorf("Resolve(%q): %v", p, err)
			}
			if got := a.Perm(p); got != PermNone {
				t.Errorf("Perm(%q) = %v", p, got)
			}
			if _, _, err := f.List(a, p); err == nil {
				t.Errorf("List(%q) succeeded", p)
			}
		}
		// Writes: a mkdir or rename below .zfs/snapshot makes or renames a snapshot.
		if _, err := s.Mkdir(a, "ds/.zfs/snapshot", "mine"); !errors.Is(err, ErrForbidden) {
			t.Errorf("Mkdir in the snapshot directory: %v", err)
		}
		for _, name := range []string{".zfs", ".ZFS", "snaps", ".zfs."} {
			if _, err := s.Mkdir(a, "ds/empty", name); !errors.Is(err, ErrBadPath) {
				t.Errorf("Mkdir(%q): %v", name, err)
			}
			if _, err := s.Rename(a, "ds/live.txt", name); !errors.Is(err, ErrBadPath) {
				t.Errorf("Rename to %q: %v", name, err)
			}
		}
		if _, err := s.Rename(a, "ds/.zfs/snapshot/monday", "tuesday"); !errors.Is(err, ErrForbidden) {
			t.Errorf("Rename of a snapshot: %v", err)
		}
		if _, err := s.Rename(a, "ds/.zfs", "zfs"); !errors.Is(err, ErrForbidden) {
			t.Errorf("Rename of the snapshot directory: %v", err)
		}
		if _, err := s.Move(a, []string{"ds/live.txt"}, "ds/.zfs/snapshot"); !errors.Is(err, ErrForbidden) {
			t.Errorf("Move into the snapshot directory: %v", err)
		}
		if _, err := s.Move(a, []string{"ds/.zfs/snapshot/monday"}, "ds/sub"); !errors.Is(err, ErrForbidden) {
			t.Errorf("Move of a snapshot: %v", err)
		}
		if _, err := s.Delete(context.Background(), 1, a, []string{"ds/snaps/monday"}); !errors.Is(err, ErrForbidden) {
			t.Errorf("Delete of a snapshot: %v", err)
		}

		entries, _, err := f.List(a, "ds")
		if err != nil || len(entries) != 3 || entries[0].Name != "empty" || entries[1].Name != "sub" || entries[2].Name != "live.txt" {
			t.Errorf("List = %+v, %v", entries, err)
		}
		if res, _ := f.Search(context.Background(), a, "ds", "old", 100, time.Second); len(res) != 0 {
			t.Errorf("search found snapshot entries: %+v", res)
		}
	}
	for _, p := range []string{"ds/.zfs/snapshot/mine", "ds/.zfs/snapshot/tuesday", "ds/zfs", "ds/sub/monday", "ds/.zfs/snapshot/live.txt"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); err == nil {
			t.Errorf("%s was created", p)
		}
	}
	if des, _ := os.ReadDir(filepath.Join(dir, "ds", "empty")); len(des) != 0 {
		t.Errorf("reserved names were created: %v", des)
	}
	if n, _ := f.Size("ds"); n != int64(len("live")) {
		t.Errorf("Size counted snapshots: %d", n)
	}
	var buf strings.Builder
	if err := f.WriteZip(context.Background(), &buf, []string{"ds"}, func(string) bool { return true }, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "old.txt") || strings.Contains(buf.String(), "deleted since") || !strings.Contains(buf.String(), "live.txt") {
		t.Error("zip includes snapshots")
	}
	// Copied to another filesystem, a dataset does not take its snapshots
	// along. A folder in it that merely bears the name is data like any
	// other: hidden, but not lost in a move.
	mountAt(t, "ds")
	if err := f.copyTree("ds", "copy"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"copy/.zfs", "copy/snaps"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); err == nil {
			t.Errorf("%s: copy includes the snapshot directory", p)
		}
	}
	for _, p := range []string{"copy/live.txt", "copy/sub/.zfs/snapshot/monday/old.txt"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); err != nil {
			t.Errorf("copy is incomplete: %v", err)
		}
	}

	// Nor under the short name that Windows may give the directory.
	for short, long := range map[string]string{"ZFS~1": ".zfs"} {
		if _, err := os.Stat(filepath.Join(dir, "ds", short, "monday", "old.txt")); err != nil {
			if _, err = os.Stat(filepath.Join(dir, "ds", short, "snapshot", "monday", "old.txt")); err != nil {
				t.Logf("no 8.3 alias %s of %s on this filesystem", short, long)
				continue
			}
		}
		if _, err := f.Authorize(admin, "ds/"+short, PermRead); !errors.Is(err, ErrForbidden) {
			t.Errorf("Authorize through the 8.3 alias of %s: %v", long, err)
		}
		if _, err := f.Authorize(admin, "ds/"+short+"/snapshot/monday/old.txt", PermRead); !errors.Is(err, ErrForbidden) {
			t.Errorf("Authorize below the 8.3 alias of %s: %v", long, err)
		}
		if _, err := f.AuthorizeEntry(admin, "ds/"+short, PermWrite); !errors.Is(err, ErrForbidden) {
			t.Errorf("AuthorizeEntry on the 8.3 alias of %s: %v", long, err)
		}
	}

	// Not through a link either, wherever in the path it stands.
	if err := os.Symlink(filepath.Join(".zfs", "snapshot"), filepath.Join(dir, "ds", "history")); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	for _, p := range []string{"ds/history", "ds/history/monday/old.txt"} {
		if _, err := f.Authorize(admin, p, PermRead); !errors.Is(err, ErrForbidden) {
			t.Errorf("Authorize(%q) through a link: %v", p, err)
		}
	}
	entries, _, _ := f.List(admin, "ds")
	for _, e := range entries {
		if e.Name == "history" {
			t.Error("link into the snapshot directory listed")
		}
	}
}

// Resolve takes cleaned paths: one that climbs is refused, not followed, and
// what lies below a file is whatever the platform makes of it, never a
// resolved path inside something else.
func TestResolveRefusesClimbing(t *testing.T) {
	f, dir := newFS(t)
	os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755)
	os.WriteFile(filepath.Join(dir, "a", "f.txt"), nil, 0o644)
	for _, p := range []string{"..", "a/..", "a/b/../..", "a/f.txt/..", "missing/../a"} {
		if got, err := f.Resolve(p); !errors.Is(err, ErrBadPath) {
			t.Errorf("Resolve(%q) = %q, %v", p, got, err)
		}
	}
	if got, err := f.Resolve("a/f.txt/x"); err == nil && got != "a/f.txt/x" {
		t.Errorf("Resolve below a file = %q", got)
	}
}

// A permission check alone refuses reserved names, for an admin too.
func TestNeedRefusesReserved(t *testing.T) {
	if IsReservedName("snaps") {
		t.Fatal("snaps reserved without snapshots_dir")
	}
	reserveSnapshots(t, "snaps")
	if !hasReserved("a/snaps") || !hasReserved(".zfs/snapshot") || hasReserved("a/b") || hasReserved("") {
		t.Fatal("hasReserved wrong")
	}
	admin := &Access{Admin: true}
	for _, p := range []string{"a/snaps", ".zfs/snapshot/monday", "a/" + Reserved + "/trash", "a/.ZFS"} {
		if err := Need(admin, p, PermRead); !errors.Is(err, ErrForbidden) {
			t.Errorf("Need(%q): %v", p, err)
		}
		if got := admin.Perm(p); got != PermNone {
			t.Errorf("Perm(%q) = %v", p, got)
		}
	}
	if err := Need(admin, "a/b", PermWrite); err != nil {
		t.Errorf("Need: %v", err)
	}
}

// What was trashed under a name that has since become reserved does not come
// back under it.
func TestRestoreRefusesReservedName(t *testing.T) {
	f, dir := newFS(t)
	st := storetest.New(t)
	u, err := st.CreateUser(context.Background(), "u", "", "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	s := NewService(f, st)
	a := &Access{Admin: true}
	os.MkdirAll(filepath.Join(dir, "share", "snaps"), 0o755)
	items, err := s.Delete(context.Background(), u.ID, a, []string{"share/snaps"})
	if err != nil || len(items) != 1 {
		t.Fatalf("Delete: %v", err)
	}
	reserveSnapshots(t, "snaps")
	if _, err := s.Restore(context.Background(), u.ID, a, items[0].ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Restore under a reserved name: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "share", "snaps")); err == nil {
		t.Fatal("restored")
	}
}

// The Reserved directory at the top of a filesystem is made by the server or
// is one stored under a reserved name: nothing else is taken for it.
func TestOwnReserved(t *testing.T) {
	f, dir := newFS(t)
	if err := f.ownReserved(""); err != nil {
		t.Fatalf("the central directory: %v", err)
	}
	os.MkdirAll(filepath.Join(dir, "mnt", "sub"), 0o755)
	for range 2 { // made, then found again
		if err := f.ownReserved("mnt"); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Lstat(filepath.Join(dir, "mnt", Reserved)); err != nil || !fi.IsDir() {
		t.Fatalf("not created: %v", err)
	}
	if _, ok := f.tops.owned.Load("mnt"); !ok {
		t.Error("verified directory not remembered")
	}
	// Replaced behind the server's back: looked at again, and still in order.
	os.Remove(filepath.Join(dir, "mnt", Reserved))
	os.Mkdir(filepath.Join(dir, "mnt", Reserved), 0o750)
	if err := f.ownReserved("mnt"); err != nil {
		t.Fatalf("a recreated directory: %v", err)
	}
	// A file in its place is not a directory to put trash in.
	os.WriteFile(filepath.Join(dir, "mnt", "sub", Reserved), nil, 0o644)
	if err := f.ownReserved("mnt/sub"); err == nil {
		t.Error("took a file for the reserved directory")
	}
	if err := f.ownReserved("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a top that does not exist: %v", err)
	}
	// Nor is a link, which would lead trash and uploads elsewhere.
	os.MkdirAll(filepath.Join(dir, "mnt", "linked"), 0o755)
	if err := os.Symlink(filepath.Join("..", "sub"), filepath.Join(dir, "mnt", "linked", Reserved)); err == nil {
		if err := f.ownReserved("mnt/linked"); err == nil {
			t.Error("took a symlink for the reserved directory")
		}
	}
	// Where names are matched without case, another spelling is the same
	// directory and is still one that every walk skips.
	os.MkdirAll(filepath.Join(dir, "mnt", "folded", ".FileBrowser"), 0o750)
	_, err := os.Lstat(filepath.Join(dir, "mnt", "folded", Reserved))
	if folded := err == nil; folded {
		if err := f.ownReserved("mnt/folded"); err != nil {
			t.Errorf("the reserved directory in another case: %v", err)
		}
	} else if err := f.ownReserved("mnt/folded"); err != nil {
		t.Errorf("beside a directory that only looks alike: %v", err)
	}
}

// On a filesystem that takes a spelling IsReservedName does not know for
// Reserved, whoever may write at the top of a mount can make that directory
// first. It is listed, zipped and searched like any folder, so it is not
// taken for the reserved one: nothing is put in it, trash and staged uploads
// go to the central directory, and as files_root's own it stops the start.
func TestOwnReservedRefusesAlias(t *testing.T) {
	f, dir := newFS(t)
	theirs := filepath.Join(dir, "mnt", Reserved)
	if err := os.MkdirAll(theirs, 0o755); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "mnt", "x"), 0o755)
	// As long as it is listed under a reserved name it is the reserved one.
	if err := f.ownReserved("mnt"); err != nil {
		t.Fatalf("a directory listed as %s: %v", Reserved, err)
	}
	f.tops.owned.Delete("mnt")

	// No filesystem at hand folds a name that IsReservedName does not: the
	// directory that Reserved leads to is made to be listed under one here.
	known := listedReserved
	listedReserved = func(name string) bool { return name != Reserved && known(name) }
	t.Cleanup(func() { listedReserved = known })
	for range 2 { // refused, and not remembered as in order
		if err := f.ownReserved("mnt"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("ownReserved of a directory under another spelling: %v", err)
		}
		if _, ok := f.tops.owned.Load("mnt"); ok {
			t.Fatal("remembered as the reserved directory")
		}
	}
	// A reserved name beside it that is not the same directory changes nothing.
	os.Mkdir(filepath.Join(dir, "mnt", ".zfs"), 0o755)
	if err := f.ownReserved("mnt"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("beside another reserved name: %v", err)
	}

	// With mnt the top of a filesystem, what is deleted or uploaded in it
	// goes to the central directory, as on a mount that cannot be written.
	f.top = func(d string) (string, bool) {
		if d == "mnt" || strings.HasPrefix(d, "mnt/") {
			return "mnt", true
		}
		return "", true
	}
	for _, sub := range []string{"trash", "uploads", "tmp"} {
		if got, same := f.ReservedDir("mnt/x", sub); got != Reserved+"/"+sub || same {
			t.Errorf("ReservedDir(mnt/x, %s) = %q, %v; want the central directory", sub, got, same)
		}
	}
	if names, err := os.ReadDir(theirs); err != nil || len(names) != 0 {
		t.Errorf("something was put in the directory: %v, %v", names, err)
	}
	// Elsewhere nothing changes.
	if got, same := f.ReservedDir("other", "trash"); got != TrashDir || !same {
		t.Errorf("ReservedDir(other) = %q, %v", got, same)
	}

	// The seam is what refuses: put back, the same top is in order again.
	listedReserved = known
	if got, same := f.ReservedDir("mnt/x", "trash"); got != "mnt/"+TrashDir || !same {
		t.Errorf("ReservedDir(mnt/x) with the name known = %q, %v", got, same)
	}

	// files_root's own: the server does not start on it.
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, Reserved), 0o755); err != nil {
		t.Fatal(err)
	}
	listedReserved = func(name string) bool { return name != Reserved && known(name) }
	if started, err := OpenFS(root); !errors.Is(err, ErrForbidden) {
		if err == nil {
			started.Close()
		}
		t.Errorf("OpenFS on a files_root whose %s is listed under another spelling: %v", Reserved, err)
	}
	if names, err := os.ReadDir(filepath.Join(root, Reserved)); err != nil || len(names) != 0 {
		t.Errorf("OpenFS put something in the directory: %v, %v", names, err)
	}
	listedReserved = known
	started, err := OpenFS(root)
	if err != nil {
		t.Fatalf("OpenFS with the name known: %v", err)
	}
	started.Close()
}

// mountAt makes the directories of the given name pass for the top of a
// filesystem mounted there, for one test.
func mountAt(t *testing.T, name string) {
	t.Helper()
	real := otherFilesystem
	otherFilesystem = func(_, fi fs.FileInfo) bool { return fi.Name() == name }
	t.Cleanup(func() { otherFilesystem = real })
}

func mkfile(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(rel), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Removing a tree takes everything on its own filesystem with it, whatever
// its name, and never follows a link out of it.
func TestRemoveTree(t *testing.T) {
	reserveSnapshots(t, "snaps")
	f, dir := newFS(t)
	for _, p := range []string{"t/a/b/c/f.txt", "t/a/g.txt", "t/a/.zfs/snapshot/x.txt", "t/snaps/y.txt", "t/" + Reserved + "/z.txt", "keep/k.txt"} {
		mkfile(t, dir, p)
	}
	os.MkdirAll(filepath.Join(dir, "t", "empty"), 0o755)
	os.Chmod(filepath.Join(dir, "t", "a", "g.txt"), 0o444)
	linked := os.Symlink(filepath.Join("..", "keep"), filepath.Join(dir, "t", "out")) == nil
	if err := f.removeAll("t"); err != nil {
		t.Fatalf("removeAll: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "t")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the tree remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keep", "k.txt")); err != nil {
		t.Fatalf("removed through a link (made: %v): %v", linked, err)
	}
	if err := f.removeAll("t"); err != nil {
		t.Errorf("removeAll of nothing: %v", err)
	}
	mkfile(t, dir, "one.txt")
	if err := f.removeAll("one.txt"); err != nil {
		t.Errorf("removeAll of a file: %v", err)
	}
	if err := f.RemoveAll(""); !errors.Is(err, ErrForbidden) {
		t.Errorf("RemoveAll of files_root: %v", err)
	}
}

// A dataset mounted inside a tree keeps its snapshot directory, where rmdir
// destroys a snapshot, and its own trash and staged uploads, when the tree is
// purged from the trash or removed after being copied to another filesystem.
func TestRemoveTreeSparesMountedReserved(t *testing.T) {
	reserveSnapshots(t, "snaps")
	mountAt(t, "ds")
	kept := []string{"ds/.zfs/snapshot/monday/old.txt", "ds/" + Reserved + "/trash/id/theirs.txt", "ds/snaps/monday/old.txt"}
	gone := []string{"ds/live.txt", "ds/sub/deep/x.txt", "ds/sub/.zfs/not-a-top.txt", "beside.txt", ".zfs/not-a-top.txt"}
	plant := func(dir, base string) {
		for _, p := range append(append([]string{}, kept...), gone...) {
			mkfile(t, dir, base+"/"+p)
		}
	}
	check := func(dir, base string) {
		t.Helper()
		for _, p := range kept {
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(base+"/"+p))); err != nil {
				t.Errorf("%s was removed: %v", p, err)
			}
		}
		for _, p := range gone {
			if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(base+"/"+p))); err == nil {
				t.Errorf("%s remains", p)
			}
		}
	}

	f, dir := newFS(t)
	trashed := TrashDir + "/someid"
	plant(dir, trashed+"/folder")
	if err := f.RemoveAll(trashed); !errors.Is(err, ErrForbidden) {
		t.Errorf("purge of a tree holding a mounted dataset: %v", err)
	}
	check(dir, trashed+"/folder")
	if err := f.RemoveAll(trashed); !errors.Is(err, ErrForbidden) { // and again: nothing more goes
		t.Errorf("second purge: %v", err)
	}
	check(dir, trashed+"/folder")

	if errCrossDevice == nil {
		return
	}
	f, dir = newFS(t)
	crossDevice(f, true)
	plant(dir, "a/folder")
	os.MkdirAll(filepath.Join(dir, "b"), 0o755)
	if err := f.Move("a/folder", "b/folder"); err != nil {
		t.Fatalf("Move: %v", err)
	}
	check(dir, "a/folder")
	for _, p := range gone {
		// What only bears a reserved name is data of the tree and moves with it.
		if _, err := os.Stat(filepath.Join(dir, "b", "folder", filepath.FromSlash(p))); err != nil {
			t.Errorf("%s was not copied: %v", p, err)
		}
	}
	for _, p := range kept {
		if _, err := os.Lstat(filepath.Join(dir, "b", "folder", filepath.FromSlash(p))); err == nil {
			t.Errorf("%s was copied", p)
		}
	}
}

// A trash item that can never be purged (its tree holds the reserved
// directories of a filesystem mounted in it) stays in the trash, and does not
// keep the items around it there: neither the retention purge, which goes
// through everyone's trash, nor "empty trash".
func TestPurgeGoesOnPastAnItemThatCannotBePurged(t *testing.T) {
	mountAt(t, "ds")
	f, dir := newFS(t)
	st := storetest.New(t)
	ctx := context.Background()
	s := NewService(f, st)
	a := &Access{Admin: true}
	var users []*store.User
	for _, name := range []string{"ann", "bob"} {
		u, err := st.CreateUser(ctx, name, "", "user", 0)
		if err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
	}
	// Each round trashes one tree that holds a mounted dataset with its own
	// trash, with an ordinary item before and after it and one of another
	// user: whatever the order they are listed in, the stuck one has
	// neighbours on both sides.
	trash := func(round string) (stuck *store.TrashItem, others []*store.TrashItem) {
		t.Helper()
		del := func(u *store.User, p string) *store.TrashItem {
			t.Helper()
			items, err := s.Delete(ctx, u.ID, a, []string{p})
			if err != nil || len(items) != 1 {
				t.Fatalf("Delete(%s): %v", p, err)
			}
			return items[0]
		}
		for _, p := range []string{"before.txt", "folder/ds/live.txt", "folder/ds/" + Reserved + "/trash/id/theirs.txt", "after.txt", "bobs.txt"} {
			mkfile(t, dir, round+"/"+p)
		}
		others = append(others, del(users[0], round+"/before.txt"))
		stuck = del(users[0], round+"/folder")
		others = append(others, del(users[0], round+"/after.txt"), del(users[1], round+"/bobs.txt"))
		return stuck, others
	}
	check := func(stuck *store.TrashItem, others []*store.TrashItem) {
		t.Helper()
		for _, it := range others {
			if _, err := st.TrashItem(ctx, it.UserID, it.ID); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s is still listed in the trash: %v", it.OriginalPath, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(it.TrashPath))); err == nil {
				t.Errorf("%s is still on disk", it.OriginalPath)
			}
		}
		// What could not go is still there to be restored, and still counted.
		if _, err := st.TrashItem(ctx, stuck.UserID, stuck.ID); err != nil {
			t.Errorf("the item that was not purged is no longer listed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(stuck.TrashPath), "ds", Reserved, "trash", "id", "theirs.txt")); err != nil {
			t.Errorf("the mounted dataset's own trash was removed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(stuck.TrashPath), "ds", "live.txt")); err == nil {
			t.Error("the purge left the dataset's files")
		}
	}

	stuck, others := trash("retention")
	n, err := s.PurgeOlderThan(ctx, time.Now().Add(time.Hour))
	if !errors.Is(err, ErrForbidden) || n != len(others) {
		t.Errorf("PurgeOlderThan = %d, %v; want %d purged and the refusal", n, err, len(others))
	}
	check(stuck, others)
	// The next run finds only the one that stays, and says so again.
	if n, err := s.PurgeOlderThan(ctx, time.Now().Add(time.Hour)); !errors.Is(err, ErrForbidden) || n != 0 {
		t.Errorf("second PurgeOlderThan = %d, %v", n, err)
	}

	stuck2, others := trash("empty")
	if err := s.PurgeAll(ctx, users[0].ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("PurgeAll: %v", err)
	}
	check(stuck2, others[:2])
	if _, err := st.TrashItem(ctx, users[1].ID, others[2].ID); err != nil {
		t.Errorf("PurgeAll took another user's trash: %v", err)
	}

	// A purge that is cancelled stops; one that fails for an item goes on.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if n, err := s.PurgeOlderThan(ctx, time.Now().Add(time.Hour)); !errors.Is(err, ErrForbidden) || n != 1 {
		t.Errorf("PurgeOlderThan of the rest = %d, %v", n, err)
	}
	items, err := st.TrashOlderThan(ctx, time.Now().Add(time.Hour))
	if err != nil || len(items) != 2 {
		t.Fatalf("left in the trash: %d, %v", len(items), err)
	}
	if n, err := s.purgeEach(gone, items); !errors.Is(err, context.Canceled) || n != 0 {
		t.Errorf("purgeEach after cancellation = %d, %v", n, err)
	}
}

// TestRealMountKeepsReserved checks against a real mount (see
// TestRealMultipleFilesystems) that a filesystem's reserved directories are
// found at its top, and are neither copied nor removed with a tree around it.
func TestRealMountKeepsReserved(t *testing.T) {
	dir := os.Getenv("FB_TEST_MULTIFS_ROOT")
	if dir == "" {
		t.Skip("FB_TEST_MULTIFS_ROOT not set")
	}
	f, err := OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, known := f.ReservedDir("mnt", "trash"); got != "mnt/"+Reserved+"/trash" || !known {
		t.Fatalf("ReservedDir on the mount = %q, %v", got, known)
	}
	kept := []string{"mnt/" + Reserved + "/trash/id/theirs.txt", "mnt/.zfs/snapshot/monday/old.txt"}
	gone := []string{"mnt/data/x.txt", "mnt/data/.zfs/not-a-top.txt"}
	for _, p := range append(append([]string{}, kept...), gone...) {
		mkfile(t, dir, p)
	}
	t.Cleanup(func() {
		os.RemoveAll(filepath.Join(dir, "copy-of-mnt"))
		os.RemoveAll(filepath.Join(dir, "mnt", ".zfs"))
		os.RemoveAll(filepath.Join(dir, "mnt", Reserved, "trash", "id"))
	})
	if err := f.copyTree("mnt", "copy-of-mnt"); err != nil {
		t.Fatalf("copyTree: %v", err)
	}
	for _, p := range gone {
		if _, err := os.Stat(filepath.Join(dir, "copy-of-"+filepath.FromSlash(p))); err != nil {
			t.Errorf("%s was not copied: %v", p, err)
		}
	}
	for _, p := range kept {
		if _, err := os.Lstat(filepath.Join(dir, "copy-of-"+filepath.FromSlash(p))); err == nil {
			t.Errorf("%s was copied", p)
		}
	}
	if err := f.removeAll("mnt"); !errors.Is(err, ErrForbidden) {
		t.Errorf("removeAll of a mounted filesystem: %v", err)
	}
	for _, p := range kept {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(p))); err != nil {
			t.Errorf("%s was removed: %v", p, err)
		}
	}
	for _, p := range gone {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); err == nil {
			t.Errorf("%s remains", p)
		}
	}
}
