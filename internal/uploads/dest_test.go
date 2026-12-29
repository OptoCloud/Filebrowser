package uploads

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	tushandler "github.com/tus/tusd/v2/pkg/handler"

	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/r2"
	"filebrowser/internal/store"
)

// nested is a path of n folders, each of a one-letter name.
func nested(n int) string {
	return strings.TrimSuffix(strings.Repeat("d/", n), "/")
}

// An upload's destination is checked before any of it is sent: what exists
// of it must be folders, and what it would make must be names the app would
// give, and not too many of them.
func TestReach(t *testing.T) {
	st, root := newStore(t)
	u := &Uploads{files: files.NewService(st.fs, nil)}
	for _, d := range []string{"a/sub", "a/taken (1)"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"a/file", "a/taken", "a/all"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(f)), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= maxVariants; i++ {
		if err := os.WriteFile(filepath.Join(root, "a", "all ("+strconv.Itoa(i)+")"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, c := range []struct {
		dir  string
		want string
		err  error
	}{
		{"", "", nil},
		{"a", "a", nil},
		{"a/sub", "a/sub", nil},
		{"a/sub/new/deeper", "a/sub/new/deeper", nil},
		{"a/file", "", files.ErrNotDir},
		{"a/file/below", "", files.ErrNotDir},
		{"a/sub/bad?name", "", files.ErrBadPath},
		{"a/sub/new/ends in a dot.", "", files.ErrBadPath},
		{"a/sub/new/CON", "", files.ErrBadPath},
		{"a/sub/" + nested(maxDirs), "a/sub/" + nested(maxDirs), nil},
		{"a/sub/" + nested(maxDirs+1), "", files.ErrBadPath},
	} {
		got, err := u.reach(c.dir, -1)
		if !errors.Is(err, c.err) || (c.err == nil && err != nil) || got != c.want {
			t.Errorf("reach(%q) = %q, %v; want %q, %v", c.dir, got, err, c.want, c.err)
		}
	}

	// On a drop link, what the uploader named goes around what is in its
	// way: every destination is taken, whatever is there.
	for _, c := range []struct{ dir, want string }{
		{"a/sub/new", "a/sub/new"},
		{"a/file", "a/file (1)"},
		{"a/file/below", "a/file (1)/below"},
		{"a/taken/below", "a/taken (1)/below"},
	} {
		if got, err := u.reach(c.dir, 1); err != nil || got != c.want {
			t.Errorf("reach(%q) around = %q, %v; want %q", c.dir, got, err, c.want)
		}
	}
	// Not even every numbered variant being taken is told.
	got, err := u.reach("a/all/below", 1)
	if err != nil || !strings.HasPrefix(got, "a/all (") || !strings.HasSuffix(got, ")/below") {
		t.Fatalf("reach around a name whose variants are all taken = %q, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(files.Parent(got)))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%q is taken: %v", files.Parent(got), err)
	}
	// What lies above the link's folder is not the uploader's to go around.
	if _, err := u.reach("a/file/below", 2); !errors.Is(err, files.ErrNotDir) {
		t.Fatalf("reach went around a file above the link's folder: %v", err)
	}

	t.Run("link", func(t *testing.T) {
		if err := os.Symlink("sub", filepath.Join(root, "a", "link")); err != nil {
			t.Skip(err)
		}
		// A real path holds no link: one found there is not gone through.
		if _, err := u.reach("a/link/x", -1); !errors.Is(err, files.ErrNotDir) {
			t.Fatalf("reach went through a link: %v", err)
		}
		if got, err := u.reach("a/link/x", 1); err != nil || got != "a/link (1)/x" {
			t.Fatalf("reach around a link = %q, %v", got, err)
		}
	})
}

// The dir an upload names is held to the rules of a relative path where a
// stranger gives it (a drop link); a user may name a folder that exists
// under a name the app would not give, which reach then looks at.
func TestTargetDir(t *testing.T) {
	meta := func(dir, rel string) tushandler.MetaData {
		return tushandler.MetaData{"filename": "f.bin", "dir": dir, "relativePath": rel}
	}
	for _, c := range []struct {
		dir, rel string
		strict   bool
		want     string
		status   int
	}{
		{"x/y", "", true, "base/x/y", 0},
		{"x/y", "p/q/f.bin", true, "base/x/y/p/q", 0},
		{"x/y", "", false, "base/x/y", 0},
		{"../x", "", true, "", 400},
		{"../x", "", false, "", 400},
		{"x/a?b", "", true, "", 400},
		{"x/ends in a space ", "", true, "", 400},
		{"x/NUL.txt", "", true, "", 400},
		{"x/tab\there", "", true, "", 400},
		{nested(maxDirs - 1), "", true, "base/" + nested(maxDirs-1), 0},
		{nested(maxDirs), "", true, "", 400},
		{nested(2000), "", true, "", 400},
		{nested(maxDirs / 2), nested(maxDirs/2) + "/f.bin", true, "", 400},
		{"", nested(maxDirs-1) + "/f.bin", true, "base/" + nested(maxDirs-1), 0},
		{"", nested(maxDirs) + "/f.bin", true, "", 400},
		{"", "p/a?b/f.bin", false, "", 400},
	} {
		dir, name, err := target("base", meta(c.dir, c.rel), c.strict)
		status := 0
		if err != nil {
			status, _ = rejection(err)
		}
		if status != c.status || dir != c.want || (err == nil && name != "f.bin") {
			t.Errorf("target(dir %.40q, relativePath %.40q, strict %v) = %.40q, %d; want %.40q, %d", c.dir, c.rel, c.strict, dir, status, c.want, c.status)
		}
	}
}

// The variants of a name stay names, however long the name.
func TestNameVariants(t *testing.T) {
	long := strings.Repeat("é", 126) + ".bin" // 256 bytes would be too long: this is 252 + 4
	long = long[2:]                           // 254 bytes
	for _, name := range []string{"a", "a.txt", ".profile", strings.Repeat("n", maxNameLen), long, strings.Repeat("n", 250) + ".tar"} {
		for _, got := range []string{numbered(name, "1"), numbered(name, "100"), roomy(name), tagged(name)} {
			if len(got) > maxNameLen || files.ValidName(got) != nil {
				t.Errorf("variant of %.20q...: %d bytes, %v", name, len(got), files.ValidName(got))
			}
		}
		if got := numbered(name, "0"); got != name {
			t.Errorf("numbered(%.20q, 0) = %.20q", name, got)
		}
		// The numbered variants of a roomy name fit too.
		stem, ext := stemExt(roomy(name))
		if n := len(stem + " (9999)" + ext); n > maxNameLen {
			t.Errorf("numbered variant of roomy(%.20q...) is %d bytes", name, n)
		}
		if a, b := tagged(name), tagged(name); a == b {
			t.Errorf("tagged(%.20q) is the same twice", name)
		}
	}
	if got := roomy("short.txt"); got != "short.txt" {
		t.Errorf("roomy cut a short name: %q", got)
	}
	if got := tagged("photo.jpg"); !strings.HasPrefix(got, "photo (") || !strings.HasSuffix(got, ").jpg") {
		t.Errorf("tagged(photo.jpg) = %q", got)
	}
}

// A file is stored even when its name and every numbered variant of it are
// taken, and one whose name is at the length limit when that name is taken.
func TestMoveInAlwaysFindsAName(t *testing.T) {
	st, root := newStore(t)
	u := &Uploads{files: files.NewService(st.fs, nil)}
	if err := os.MkdirAll(filepath.Join(root, "in"), 0o755); err != nil {
		t.Fatal(err)
	}
	stage := func() string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "staged"), []byte("new"), 0o644); err != nil {
			t.Fatal(err)
		}
		return "staged"
	}
	long := strings.Repeat("n", maxNameLen-4) + ".bin"
	if err := os.WriteFile(filepath.Join(root, "in", long), []byte("old"), 0o644); err != nil {
		t.Skip("this filesystem does not take a name of 255 bytes:", err)
	}
	final, err := u.moveIn(stage(), "in", long)
	if err != nil || final == "in/"+long || len(files.Base(final)) > maxNameLen {
		t.Fatalf("moveIn of a taken name at the length limit = %.30q, %v", final, err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "in", long)); string(got) != "old" {
		t.Fatal("the file that was there was overwritten")
	}
	if got, _ := os.ReadFile(filepath.Join(root, filepath.FromSlash(final))); string(got) != "new" {
		t.Fatalf("the file was not stored as %.30q", final)
	}
}

// With verify_md5 on, a part without an MD5 sum is not taken on trust, and
// one that does not match its sum is not taken at all.
func TestCopyChecked(t *testing.T) {
	data := []byte("the first part" + "and the second")
	parts := []r2.Part{{Number: 1, ETag: md5hex(data[:14]), Size: 14}, {Number: 2, ETag: md5hex(data[14:]), Size: 14}}
	up := &store.R2Upload{Size: int64(len(data))}
	check := func(verify bool, body []byte, parts []r2.Part) error {
		r := &R2{cfg: config.R2{VerifyMD5: verify}}
		var out bytes.Buffer
		err := r.copyChecked(&out, bytes.NewReader(body), up, parts)
		if err == nil && !bytes.Equal(out.Bytes(), data) {
			t.Fatal("copied something else")
		}
		return err
	}
	if err := check(true, data, parts); err != nil {
		t.Fatal(err)
	}
	other := bytes.ToUpper(data)
	if err := check(true, other, parts); err == nil {
		t.Fatal("a body that does not match the checksums was taken")
	}
	for _, etag := range []string{"", "not-a-checksum", md5hex(data[:14]) + "-1", strings.Repeat("z", 32), md5hex(data[:14])[:30]} {
		unverifiable := []r2.Part{{Number: 1, ETag: etag, Size: 14}, parts[1]}
		var refused refusal
		if err := check(true, data, unverifiable); !errors.As(err, &refused) || refused.Error() != r2NotVerified {
			t.Fatalf("a part with the ETag %q was taken unchecked: %v", etag, err)
		}
		if err := check(false, data, unverifiable); err != nil {
			t.Fatalf("with verify_md5 off: %v", err)
		}
	}
	// Sizes are always checked.
	if err := check(false, data[:20], parts); err == nil {
		t.Fatal("a short body was taken")
	}
	if err := check(false, append(append([]byte{}, data...), '!'), parts); err == nil {
		t.Fatal("a long body was taken")
	}
}

// What keeps an upload that is being sent alive is what the bucket has of it.
func TestOverdue(t *testing.T) {
	now := time.Now()
	const part = 64 << 20
	up := func(owner string, age time.Duration, progress int64, since time.Duration) *store.R2Upload {
		return &store.R2Upload{Owner: owner, Size: 10 * part, PartSize: part, CreatedAt: now.Add(-age),
			ProgressBytes: progress, ProgressAt: now.Add(-since)}
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		name string
		up   *store.R2Upload
		all  bool
		want bool
	}{
		{"new", up("u:1", time.Minute, 0, time.Minute), false, false},
		{"nothing sent within the grace", up("u:1", r2StartGrace-time.Minute, 0, 0), false, false},
		{"nothing sent after the grace", up("u:1", r2StartGrace+time.Minute, 0, 0), false, true},
		{"less than a part after the grace", up("u:1", r2StartGrace+time.Minute, part-1, 0), false, true},
		{"a part sent", up("u:1", 2*day, part, 2*day), false, false},
		{"a part sent, still within a day", up("u:1", 2*day, part, day-time.Hour), true, false},
		{"a part sent, still for a day", up("u:1", 2*day, part, day+time.Hour), true, true},
		{"on a drop link, still for two hours", up("s:1", day, part, dropStale+time.Minute), true, true},
		{"on a drop link, still for less", up("s:1", day, part, dropStale-time.Minute), true, false},
	} {
		if got := overdue(c.up, now, day, c.all); got != c.want {
			t.Errorf("%s: overdue = %v", c.name, got)
		}
	}
	// Larger parts take longer to arrive.
	big := &store.R2Upload{Owner: "u:1", Size: 100 << 30, PartSize: 4 * part, CreatedAt: now.Add(-3 * time.Hour)}
	if overdue(big, now, day, false) {
		t.Error("an upload of 256 MiB parts was overdue after three hours")
	}
	if big.CreatedAt = now.Add(-5 * time.Hour); !overdue(big, now, day, false) {
		t.Error("an upload of 256 MiB parts was not overdue after five hours")
	}
}

// What an upload held is given back when its staged data is removed, once.
func TestTerminateGivesBackOnce(t *testing.T) {
	s, dir := newStore(t)
	ended := 0
	s.ended = func(context.Context, tushandler.FileInfo) { ended++ }
	ctx := context.Background()
	stage, _ := s.fs.ReservedDir("", "uploads")
	if _, err := s.NewUpload(ctx, tushandler.FileInfo{ID: "abc", Size: 10, Storage: map[string]string{storageDir: stage}}); err != nil {
		t.Fatal(err)
	}
	first, err := s.GetUpload(ctx, "abc")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := s.GetUpload(ctx, "abc")
	for _, up := range []tushandler.Upload{first, second, first} {
		if err := s.AsTerminatableUpload(up).Terminate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if ended != 1 {
		t.Fatalf("an upload removed once gave back what it held %d times", ended)
	}
	left, _ := os.ReadDir(filepath.Join(dir, filepath.FromSlash(stage)))
	if len(left) != 0 {
		t.Fatalf("left in staging: %v", left)
	}
}

func TestUnstorable(t *testing.T) {
	for _, err := range []error{files.ErrNotDir, files.ErrBadPath, &os.PathError{Op: "mkdir", Path: "x", Err: syscall.ENOTDIR},
		&os.PathError{Op: "rename", Path: "x", Err: syscall.ENAMETOOLONG}} {
		if !unstorable(err) {
			t.Errorf("%v can be cured by trying again", err)
		}
	}
	for _, err := range []error{files.ErrExists, files.ErrForbidden, context.DeadlineExceeded, &os.PathError{Op: "rename", Path: "x", Err: syscall.ENOSPC}} {
		if unstorable(err) {
			t.Errorf("%v cannot be cured by trying again", err)
		}
	}
}
