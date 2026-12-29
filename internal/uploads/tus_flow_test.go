package uploads

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

// tusEnv is the tus side of Uploads over a real database and a temporary
// files_root, driven through the handlers the server mounts.
type tusEnv struct {
	t      *testing.T
	db     *store.Store
	root   string
	svc    *files.Service
	shares *shares.Service
	u      *Uploads
}

func newTusEnv(t *testing.T) *tusEnv {
	t.Helper()
	db := storetest.New(t)
	st, root := newStore(t)
	svc := files.NewService(st.fs, db)
	keys, err := auth.NewKeys(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	sh := &shares.Service{Store: db, Keys: keys, Files: svc, UploadMaxSize: 1 << 30}
	u, err := New(svc, sh, &audit.Logger{Store: db}, "https://files.test", "https://share.test", 1<<30, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &tusEnv{t: t, db: db, root: root, svc: svc, shares: sh, u: u}
}

// tusClient makes requests as a signed-in user, or as the uploader on a drop link.
type tusClient struct {
	e        *tusEnv
	identity *httpx.Identity
	token    string
	share    *store.Share
}

// user makes a user with write access to a folder of their name.
func (e *tusEnv) user(name string, quota int64) *tusClient {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.db.CreateUser(ctx, name, "", "user", quota)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.db.SetGrants(ctx, u.ID, []store.Grant{{Path: name, Permission: "write"}}); err != nil {
		e.t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(e.root, name), 0o755); err != nil {
		e.t.Fatal(err)
	}
	access, err := files.AccessFor(ctx, e.db, u)
	if err != nil {
		e.t.Fatal(err)
	}
	return &tusClient{e: e, identity: &httpx.Identity{User: u, Access: access}}
}

// drop makes a drop link of owner's on path.
func (e *tusEnv) drop(owner *tusClient, path string, adjust func(*store.Share)) *tusClient {
	e.t.Helper()
	if err := os.MkdirAll(filepath.Join(e.root, filepath.FromSlash(path)), 0o755); err != nil {
		e.t.Fatal(err)
	}
	token := auth.NewToken(24)
	sh := &store.Share{TokenHash: e.shares.Keys.HashToken(token), OwnerID: owner.identity.User.ID, Path: path, Kind: "upload",
		IsDir: true, ExpiresAt: time.Now().Add(time.Hour)}
	if adjust != nil {
		adjust(sh)
	}
	if err := e.db.CreateShare(context.Background(), sh); err != nil {
		e.t.Fatal(err)
	}
	return &tusClient{e: e, token: token, share: sh}
}

func (c *tusClient) do(method, path string, headers map[string]string, body []byte) *httptest.ResponseRecorder {
	handler, prefix := c.e.u.App, AppPrefix
	if c.identity == nil {
		handler, prefix = c.e.u.Share, SharePrefix
	}
	req := httptest.NewRequest(method, prefix+path, bytes.NewReader(body))
	req.Header.Set("Tus-Resumable", "1.0.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c.identity != nil {
		req = req.WithContext(httpx.WithIdentity(req.Context(), c.identity))
	} else {
		req.Header.Set(ShareHeader, c.token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// create starts an upload of size bytes with the metadata kv, and returns
// the answer and the upload's id.
func (c *tusClient) create(size int, kv ...string) (*httptest.ResponseRecorder, string) {
	var meta []string
	for i := 0; i < len(kv); i += 2 {
		meta = append(meta, kv[i]+" "+base64.StdEncoding.EncodeToString([]byte(kv[i+1])))
	}
	rec := c.do("POST", "", map[string]string{"Upload-Length": strconv.Itoa(size), "Upload-Metadata": strings.Join(meta, ",")}, nil)
	if rec.Code != http.StatusCreated {
		return rec, ""
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		c.e.t.Fatal(err)
	}
	return rec, loc.Path[strings.LastIndex(loc.Path, "/")+1:]
}

// send sends the whole of data to the upload id.
func (c *tusClient) send(id string, data []byte) *httptest.ResponseRecorder {
	return c.do("PATCH", id, map[string]string{"Upload-Offset": "0", "Content-Type": "application/offset+octet-stream"}, data)
}

// upload does both, and returns the answer to the last request made.
func (c *tusClient) upload(data []byte, kv ...string) *httptest.ResponseRecorder {
	rec, id := c.create(len(data), kv...)
	if id == "" || len(data) == 0 {
		return rec // refused, or an empty file, which is whole once it is created
	}
	return c.send(id, data)
}

// staged lists the files that lie in the staging directories.
func (e *tusEnv) staged() []string {
	var names []string
	_ = filepath.WalkDir(e.root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.Contains(filepath.ToSlash(p), "/"+files.UploadsDir+"/") {
			names = append(names, d.Name())
		}
		return nil
	})
	return names
}

// held reports whether something is reserved against the user's quota: n
// more bytes, which the stored files leave room for, do not fit.
func (e *tusEnv) held(c *tusClient, n int64) bool {
	e.t.Helper()
	e.svc.InvalidateUsage(c.identity.User.ID)
	if e.svc.Reserve(context.Background(), "probe", c.identity.User, n) {
		e.svc.Release("probe")
		return false
	}
	return true
}

func (e *tusEnv) write(path, content string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.root, filepath.FromSlash(path)), []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tusEnv) read(path string) string {
	b, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(path)))
	if err != nil {
		return "(" + err.Error() + ")"
	}
	return string(b)
}

// A destination that is a file is refused when the upload is created. One
// that becomes a file afterwards makes placing the upload fail: the upload
// is then removed, and what it held is given back only with its bytes.
func TestTusPlacementFailure(t *testing.T) {
	e := newTusEnv(t)
	const quota = 1000
	rosa := e.user("rosa", quota)
	e.write("rosa/x", "in the way") // 10 bytes
	data := bytes.Repeat([]byte("d"), 600)

	for _, meta := range [][]string{
		{"filename", "big.bin", "dir", "rosa/x"},
		{"filename", "big.bin", "dir", "rosa", "relativePath", "x/big.bin"},
		{"filename", "big.bin", "dir", "rosa/x/deeper"},
	} {
		if rec, _ := rosa.create(len(data), meta...); rec.Code != 400 {
			t.Fatalf("create %v: %d %s", meta, rec.Code, rec.Body)
		}
	}
	for _, dir := range []string{"rosa/x", "rosa/x/deeper"} {
		if _, _, err := e.u.Put(context.Background(), rosa.identity, dir, "big.bin", bytes.NewReader(data), int64(len(data))); !errors.Is(err, files.ErrNotDir) {
			t.Fatalf("one-request upload into %s: %v", dir, err)
		}
	}
	if left := e.staged(); len(left) != 0 {
		t.Fatalf("refused uploads left %v in staging", left)
	}
	if e.held(rosa, quota-10) {
		t.Fatal("a refused upload holds quota")
	}

	rec, id := rosa.create(len(data), "filename", "big.bin", "dir", "rosa/later")
	if id == "" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if !e.held(rosa, quota-10-int64(len(data))+1) {
		t.Fatal("an upload in progress holds no quota")
	}
	e.write("rosa/later", "")
	if rec := rosa.send(id, data); rec.Code != 409 {
		t.Fatalf("placing below a file: %d %s", rec.Code, rec.Body)
	}
	// Nothing of it is left on disk, and so nothing is held for it. (Before,
	// the quota was given back while the bytes stayed in staging.)
	if left := e.staged(); len(left) != 0 {
		t.Fatalf("left in staging after a placement that failed: %v", left)
	}
	if e.held(rosa, quota-10) {
		t.Fatal("an upload that was removed still holds quota")
	}
	if rec := rosa.do("HEAD", id, nil, nil); rec.Code != 404 {
		t.Fatalf("the removed upload answers %d", rec.Code)
	}

	// An upload that is cancelled, or cleaned up, gives back what it held
	// when its bytes are gone.
	_, id = rosa.create(len(data), "filename", "a.bin", "dir", "rosa")
	if rec := rosa.do("PATCH", id, map[string]string{"Upload-Offset": "0", "Content-Type": "application/offset+octet-stream"}, data[:100]); rec.Code != 204 {
		t.Fatalf("part of an upload: %d %s", rec.Code, rec.Body)
	}
	if !e.held(rosa, quota-10-int64(len(data))+1) || len(e.staged()) == 0 {
		t.Fatal("an upload in progress holds nothing")
	}
	if rec := rosa.do("DELETE", id, nil, nil); rec.Code != 204 {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
	}
	if left := e.staged(); len(left) != 0 || e.held(rosa, quota-10) {
		t.Fatalf("after a cancel: %v in staging, quota held: %v", left, e.held(rosa, quota-10))
	}
	_, id = rosa.create(len(data), "filename", "b.bin", "dir", "rosa")
	if id == "" {
		t.Fatal("create after a cancel")
	}
	e.u.Cleanup(-time.Hour) // everything is stale
	if left := e.staged(); len(left) != 0 || e.held(rosa, quota-10) {
		t.Fatalf("after cleanup: %v in staging, quota held: %v", left, e.held(rosa, quota-10))
	}

	// And one that is placed counts as the file it now is.
	if rec := rosa.upload(data, "filename", "c.bin", "dir", "rosa"); rec.Code != 204 || rec.Header().Get("X-Fb-Path") != "rosa/c.bin" {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	if e.held(rosa, quota-10-int64(len(data))) || !e.held(rosa, quota-10-int64(len(data))+1) {
		t.Fatal("a stored upload is not counted exactly once")
	}
}

// A drop link's allowance, like the quota, is given back when an upload
// that could not be placed is removed.
func TestTusDropPlacementFailure(t *testing.T) {
	e := newTusEnv(t)
	rosa := e.user("rosa", 0)
	link := e.drop(rosa, "rosa/inbox", func(sh *store.Share) { sh.MaxFiles = 1 })
	data := []byte("hello")
	rec, id := link.create(len(data), "filename", "a.txt", "relativePath", "sub/a.txt")
	if id == "" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec, _ := link.create(len(data), "filename", "b.txt"); rec.Code != 413 {
		t.Fatalf("a second file on a link for one: %d", rec.Code)
	}
	e.write("rosa/inbox/sub", "")
	if rec := link.send(id, data); rec.Code != 409 || strings.Contains(rec.Body.String(), "inbox") {
		t.Fatalf("placing below a file: %d %s", rec.Code, rec.Body)
	}
	if left := e.staged(); len(left) != 0 {
		t.Fatalf("left in staging: %v", left)
	}
	sh, err := e.db.ShareByID(context.Background(), link.share.ID)
	if err != nil || sh.UploadFiles != 0 || sh.UploadBytes != 0 {
		t.Fatalf("the link still counts %d files, %d bytes (%v)", sh.UploadFiles, sh.UploadBytes, err)
	}
	if rec := link.upload(data, "filename", "b.txt"); rec.Code != 204 {
		t.Fatalf("upload after the failed one: %d %s", rec.Code, rec.Body)
	}
}

// The dir an upload names cannot make folders without number or under names
// the app would not give: not for a stranger on a drop link, and not for a user.
func TestTusDirRules(t *testing.T) {
	e := newTusEnv(t)
	rosa := e.user("rosa", 0)
	link := e.drop(rosa, "rosa/inbox", nil)
	entries := func(dir string) int {
		list, _ := os.ReadDir(filepath.Join(e.root, filepath.FromSlash(dir)))
		return len(list)
	}

	for _, dir := range []string{nested(2000), nested(maxDirs), "a/b?c", "a/trailing dot.", "a/CON", "a/tab\there", "a/../b"} {
		if rec := link.upload(nil, "filename", "f.txt", "dir", dir); rec.Code != 400 {
			t.Errorf("drop into dir %.30q: %d %s", dir, rec.Code, rec.Body)
		}
	}
	if rec := link.upload(nil, "filename", "f.txt", "dir", nested(maxDirs/2), "relativePath", nested(maxDirs/2)+"/f.txt"); rec.Code != 400 {
		t.Errorf("drop into a dir and a relative path too deep together: %d", rec.Code)
	}
	if n := entries("rosa/inbox"); n != 0 {
		t.Fatalf("refused uploads made %d entries in the drop folder", n)
	}
	if rec := link.upload(nil, "filename", "f.txt", "dir", "a/b"); rec.Code != 201 {
		t.Fatalf("drop into a/b: %d %s", rec.Code, rec.Body)
	}
	if e.read("rosa/inbox/a/b/f.txt") != "" {
		t.Fatal("the dropped file is not in a/b")
	}

	for _, dir := range []string{"rosa/" + nested(maxDirs+1), "rosa/b?c", "rosa/new/trailing dot.", "rosa/LPT1"} {
		if rec := rosa.upload(nil, "filename", "f.txt", "dir", dir); rec.Code != 400 {
			t.Errorf("upload into dir %.30q: %d %s", dir, rec.Code, rec.Body)
		}
		// (The one-request upload is given a path that was cleaned, which
		// on Windows refuses these names already.)
		if _, err := files.Clean(dir); err != nil {
			continue
		}
		if _, _, err := e.u.Put(context.Background(), rosa.identity, dir, "f.txt", strings.NewReader("x"), 1); !errors.Is(err, files.ErrBadPath) {
			t.Errorf("one-request upload into dir %.30q: %v", dir, err)
		}
	}
	if n := entries("rosa"); n != 1 { // the inbox
		t.Fatalf("refused uploads made entries in the user's folder: %d", n)
	}
	if rec := rosa.upload([]byte("x"), "filename", "f.txt", "dir", "rosa/new/deeper"); rec.Code != 204 {
		t.Fatalf("upload into new folders: %d %s", rec.Code, rec.Body)
	}
	if runtime.GOOS != "windows" {
		// A folder that exists under such a name (made over SMB, say) is
		// still one to upload to; nothing like it can be made below it.
		odd := "rosa/what? this"
		if err := os.Mkdir(filepath.Join(e.root, filepath.FromSlash(odd)), 0o755); err != nil {
			t.Skip(err)
		}
		if rec := rosa.upload([]byte("x"), "filename", "f.txt", "dir", odd); rec.Code != 204 {
			t.Fatalf("upload into an existing folder of an odd name: %d %s", rec.Code, rec.Body)
		}
		if rec := rosa.upload([]byte("x"), "filename", "f.txt", "dir", odd+"/and? this"); rec.Code != 400 {
			t.Fatalf("upload making a folder of an odd name: %d", rec.Code)
		}
	}
}

// The uploader on a drop link gets the same answers whatever the folder
// holds: the name they gave, never the one the file was stored under, and
// no refusal for a name that a file has.
func TestTusDropTellsNothing(t *testing.T) {
	e := newTusEnv(t)
	rosa := e.user("rosa", 0)
	link := e.drop(rosa, "rosa/inbox", nil)
	e.write("rosa/inbox/taken.bin", "there before")
	long := strings.Repeat("n", maxNameLen-4) + ".bin"
	longTaken := os.WriteFile(filepath.Join(e.root, "rosa", "inbox", long), []byte("there before"), 0o644) == nil
	e.write("rosa/inbox/all", "")
	for i := 1; i <= maxVariants; i++ {
		e.write("rosa/inbox/all ("+strconv.Itoa(i)+")", "")
	}
	data := []byte("dropped")

	answer := func(rec *httptest.ResponseRecorder) string {
		body, _ := io.ReadAll(rec.Body)
		return strconv.Itoa(rec.Code) + " " + rec.Header().Get("X-Fb-Name") + " " + rec.Header().Get("X-Fb-Path") + " " + string(body)
	}
	for _, name := range []string{"free.bin", "taken.bin", long} {
		if got := answer(link.upload(data, "filename", name)); got != "204 "+name+"  " {
			t.Errorf("drop of %.20q answered %.60q", name, got)
		}
	}
	if got := e.read("rosa/inbox/taken (1).bin"); got != "dropped" {
		t.Fatalf("the file of a taken name is not beside it: %s", got)
	}
	if got := e.read("rosa/inbox/taken.bin"); got != "there before" {
		t.Fatalf("the file that was there is now %q", got)
	}
	if longTaken && e.read("rosa/inbox/"+long) != "there before" {
		t.Fatal("the file of a long name that was there was overwritten")
	}
	// Below a name that a file has, or that a file and all its numbered
	// variants have, as below one that is free.
	for _, dir := range []string{"free", "taken.bin", "all"} {
		if got := answer(link.upload(data, "filename", "in.bin", "relativePath", dir+"/in.bin")); got != "204 in.bin  " {
			t.Errorf("drop below %q answered %q", dir, got)
		}
		if got := answer(link.upload(data, "filename", "in.bin", "dir", dir)); got != "204 in.bin  " {
			t.Errorf("drop into dir %q answered %q", dir, got)
		}
	}
	if got := e.read("rosa/inbox/taken.bin (1)/in.bin"); got != "dropped" {
		t.Fatalf("the file below a taken name is not beside it: %s", got)
	}
	if got := e.read("rosa/inbox/taken.bin (1)/in (1).bin"); got != "dropped" {
		t.Fatalf("the second file below a taken name: %s", got)
	}
	// The owner is told where the file is.
	if got := answer(rosa.upload(data, "filename", "taken.bin", "dir", "rosa/inbox")); got != "204  rosa/inbox/taken (2).bin " {
		t.Fatalf("the owner's own upload answered %q", got)
	}
	if rec, _ := rosa.create(1, "filename", "in.bin", "dir", "rosa/inbox/taken.bin"); rec.Code != 400 {
		t.Fatalf("the owner's own upload below a file: %d", rec.Code)
	}
}
