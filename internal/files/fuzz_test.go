package files

import (
	"io/fs"
	"slices"
	"testing"

	"filebrowser/internal/store"
)

func FuzzCleanRoundTrip(f *testing.F) {
	for _, p := range []string{"", "/", "docs", "/docs//./notes.txt/", "Bilder/Øya/日.jpg"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, input string) {
		p, err := Clean(input)
		if err != nil {
			return
		}
		if p != "" && (!fs.ValidPath(p) || p == ".") {
			t.Fatalf("expected a canonical relative path, got %q", p)
		}
		if again, err := Clean(p); err != nil || again != p {
			t.Fatalf("Clean(%q) = %q, %v on second pass", p, again, err)
		}
		if got := Join(Parent(p), Base(p)); got != p {
			t.Fatalf("reassembled %q as %q", p, got)
		}
	})
}

func FuzzAccessNarrow(f *testing.F) {
	// Each bit selects a folder in a small tree. Include siblings with a
	// common prefix and overlapping grants without needing a filesystem.
	tree := []string{"", "a", "a/b", "a/b/c", "a/d", "ab", "ab/b", "z"}
	f.Add(uint8(0), uint8(0), uint8(0), false, false)
	f.Add(uint8(2), uint8(4), uint8(6), false, true)
	f.Add(uint8(0), uint8(1), uint8(2), false, false)
	f.Add(uint8(0), uint8(0), uint8(32), true, true)
	f.Fuzz(func(t *testing.T, reads, writes, scopes uint8, admin, write bool) {
		owner := Access{Admin: admin}
		var paths []string
		for i, p := range tree {
			bit := uint8(1 << i)
			if reads&bit != 0 {
				owner.Grants = append(owner.Grants, store.Grant{Path: p, Permission: "read"})
			}
			if writes&bit != 0 {
				owner.Grants = append(owner.Grants, store.Grant{Path: p, Permission: "write"})
			}
			if scopes&bit != 0 {
				paths = append(paths, p)
			}
		}
		token := owner.Narrow(paths, write)
		for _, p := range tree {
			// Compute effective rights by walking ancestors independently of Narrow.
			var inScope bool
			for dir := p; ; dir = Parent(dir) {
				inScope = slices.Contains(paths, dir)
				if inScope || dir == "" {
					break
				}
			}
			have, got := owner.Perm(p), token.Perm(p)
			wantRead := inScope && have >= PermRead
			wantWrite := inScope && write && have == PermWrite
			if got > have || (got >= PermRead) != wantRead || (got == PermWrite) != wantWrite {
				t.Fatalf("path %q: owner %v, token %v, want read=%t write=%t", p, have, got, wantRead, wantWrite)
			}
		}
	})
}
