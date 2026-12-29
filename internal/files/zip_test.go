package files

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A zip is made at its reader's pace, so what allowed it is asked again
// along the way: before every entry, and while a large file is copied.
func TestWriteZipStopsWhenNoLongerValid(t *testing.T) {
	root := t.TempDir()
	put := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("docs/a.txt", "first")
	put("docs/b/big.bin", strings.Repeat("B", 1<<20))
	put("docs/c.txt", "LATER-CONTENT")
	put("docs/d/e.txt", "LATER-CONTENT")
	f, err := OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	all := func(string) bool { return true }
	gone := errors.New("revoked")

	// While it holds, nothing changes.
	var whole bytes.Buffer
	asked := 0
	if err := f.WriteZip(context.Background(), &whole, []string{"docs"}, all, func() error { asked++; return nil }); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(whole.String(), "LATER-CONTENT"); n != 2 {
		t.Fatalf("the whole zip holds the later files %d times, want 2", n)
	}
	// docs, a.txt, b, big.bin, c.txt, d, e.txt: seven entries, and the large
	// file is not copied in one piece.
	if asked < 7+8 {
		t.Errorf("asked %d times: not while the large file was copied", asked)
	}

	// Ended before an entry: that entry and all after it are left out.
	for _, stopAt := range []int{1, 2, 3} {
		var buf bytes.Buffer
		n := 0
		err := f.WriteZip(context.Background(), &buf, []string{"docs"}, all, func() error {
			if n++; n >= stopAt {
				return gone
			}
			return nil
		})
		if !errors.Is(err, gone) {
			t.Fatalf("stop at %d: err = %v", stopAt, err)
		}
		if strings.Contains(buf.String(), "LATER-CONTENT") || strings.Contains(buf.String(), "BBBB") {
			t.Errorf("stop at %d: files were read after the zip was no longer valid", stopAt)
		}
	}

	// Ended while the large file is copied: the copy stops, and what comes
	// after it is never opened.
	var buf bytes.Buffer
	n := 0
	err = f.WriteZip(context.Background(), &buf, []string{"docs"}, all, func() error {
		if n++; n > 6 { // docs, a.txt and its content, b, big.bin and a piece of it
			return gone
		}
		return nil
	})
	if !errors.Is(err, gone) {
		t.Fatalf("err = %v", err)
	}
	if got := strings.Count(buf.String(), "B"); got == 0 || got >= 1<<20 {
		t.Errorf("%d bytes of the large file were written, want some but not all", got)
	}
	if strings.Contains(buf.String(), "LATER-CONTENT") {
		t.Error("files were read after the zip was no longer valid")
	}

	// A cancelled request ends it as before, and valid is not asked.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = f.WriteZip(ctx, &bytes.Buffer{}, []string{"docs"}, all, func() error { t.Error("asked after cancel"); return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: err = %v", err)
	}
}
