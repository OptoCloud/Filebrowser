package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Where the filesystem tells when an inode was made, the identity says so,
// after device and inode as earlier versions wrote them.
func TestFileIDHasBirthTime(t *testing.T) {
	f, dir := newFS(t)
	p := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(p, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.FileID("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	old := statID(fi)
	if same, fuller := SameFileID(old, id); !same || id != old && !fuller {
		t.Fatalf("identity %q does not continue the earlier form %q", id, old)
	}
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, p, 0, unix.STATX_BTIME, &stx); err != nil || stx.Mask&unix.STATX_BTIME == 0 {
		t.Skipf("no birth time from this filesystem (%v); identity is %q", err, id)
	}
	if !strings.HasPrefix(id, old+idSep+"b") {
		t.Errorf("identity %q has no birth time after %q", id, old)
	}
	t.Logf("identity: %q", id)
}

// Files made and deleted in turn: wherever the filesystem gives a new file
// the inode number of a deleted one (ext4 does at once), the identities
// still differ.
func TestFileIDTellsReusedInodes(t *testing.T) {
	f, dir := newFS(t)
	p := filepath.Join(dir, "f.txt")
	seen, inodes, reused, last := map[string]bool{}, map[string]bool{}, 0, ""
	for i := range 100 {
		if err := os.WriteFile(p, []byte{byte(i)}, 0o644); err != nil {
			t.Fatal(err)
		}
		id, err := f.FileID("f.txt")
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(id, idSep)
		if len(parts) < 3 {
			t.Skipf("this filesystem tells no more than device and inode: %q", id)
		}
		if seen[id] {
			t.Fatalf("file %d has the identity %q of an earlier, deleted file", i, id)
		}
		inode := strings.Join(parts[:2], idSep)
		if inodes[inode] {
			reused++
		}
		seen[id], inodes[inode], last = true, true, id
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(id, idSep+"g") {
			// With no generation there is the birth time alone, which is
			// only as fine as the kernel's clock tick.
			time.Sleep(15 * time.Millisecond)
		}
	}
	t.Logf("inode numbers reused %d times in 100; identities are like %q", reused, last)
}
