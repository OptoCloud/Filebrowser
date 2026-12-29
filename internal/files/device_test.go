package files

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSameFileID(t *testing.T) {
	for _, c := range []struct {
		stored, current string
		same, fuller    bool
	}{
		{"", "", true, false}, // a platform without identities
		{"fd00:1a2b", "fd00:1a2b", true, false},
		{"fd00:1a2b:b6950.1f:g7", "fd00:1a2b:b6950.1f:g7", true, false},
		// Stored by an earlier version, or before the filesystem told more.
		{"", "fd00:1a2b:b6950.1f", true, true},
		{"fd00:1a2b", "fd00:1a2b:b6950.1f", true, true},
		{"fd00:1a2b", "fd00:1a2b:b6950.1f:g7", true, true},
		{"fd00:1a2b:b6950.1f", "fd00:1a2b:b6950.1f:g7", true, true},
		// The inode number given to a later file: another birth, another generation.
		{"fd00:1a2b:b6950.1f", "fd00:1a2b:b6951.0", false, false},
		{"fd00:1a2b:b6950.1f:g7", "fd00:1a2b:b6950.1f:g8", false, false},
		{"fd00:1a2b:b6950.1f", "fd00:1a2b:b6950.1f0", false, false},
		// Another inode, however alike it is written; and less than was stored.
		{"fd00:1a2b", "fd00:1a2b0", false, false},
		{"fd00:1a2b", "fd00:1a2", false, false},
		{"fd00:1a2b:b6950.1f", "fd00:1a2b", false, false},
		{"fd00:1a2b", "", false, false},
	} {
		if same, fuller := SameFileID(c.stored, c.current); same != c.same || fuller != c.fuller {
			t.Errorf("SameFileID(%q, %q) = %v, %v; want %v, %v", c.stored, c.current, same, fuller, c.same, c.fuller)
		}
	}
}

// What is added to device and inode holds for the life of the file: writing
// to it, renaming it and moving its folder leave the identity as it was.
func TestFileIDSurvivesWritesAndRenames(t *testing.T) {
	f, dir := newFS(t)
	if err := os.MkdirAll(filepath.Join(dir, "d", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "d", "sub", "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	file, err := f.FileID("d/sub/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	folder, err := f.FileID("d/sub")
	if err != nil {
		t.Fatal(err)
	}
	if file == "" {
		t.Skip("no file identities on this platform")
	}
	if file == folder {
		t.Fatalf("a file and its folder share the identity %q", file)
	}
	// Written to in place (as over SMB) and added to.
	if err := os.WriteFile(filepath.Join(dir, "d", "sub", "a.txt"), []byte("longer than before"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "d", "sub", "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.Move("d/sub/a.txt", "d/sub/renamed.txt"); err != nil {
		t.Fatal(err)
	}
	if err := f.Move("d/sub", "d/moved"); err != nil {
		t.Fatal(err)
	}
	if got, err := f.FileID("d/moved/renamed.txt"); err != nil || got != file {
		t.Errorf("file identity changed: %q, %v; was %q", got, err, file)
	}
	if got, err := f.FileID("d/moved"); err != nil || got != folder {
		t.Errorf("folder identity changed: %q, %v; was %q", got, err, folder)
	}
	if _, err := f.FileID("d/sub/a.txt"); err == nil {
		t.Error("an identity for a path with nothing at it")
	}
}
