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

	tushandler "github.com/tus/tusd/v2/pkg/handler"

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

// On a drop link, a folder whose name a file has taken since the upload was
// created is no failure: the upload goes beside it, as it would have had the
// file been there before (see dropDest). And a link's allowance, like the
// quota, is given back when an upload that is refused at its end is removed.
func TestTusDropPlacement(t *testing.T) {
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
	if rec := link.do("HEAD", id, nil, nil); rec.Code != 200 {
		t.Fatalf("asking after an upload below a name that a file has taken: %d", rec.Code)
	}
	if rec := link.send(id, data); rec.Code != 204 || rec.Header().Get("X-Fb-Name") != "a.txt" {
		t.Fatalf("placing below a name that a file has taken: %d %s", rec.Code, rec.Body)
	}
	if got := e.read("rosa/inbox/sub (1)/a.txt"); got != "hello" {
		t.Fatalf("the file is not beside the name that was taken: %s", got)
	}
	if got := e.read("rosa/inbox/sub"); got != "" {
		t.Fatalf("the file that took the name is now %q", got)
	}
	if left := e.staged(); len(left) != 0 {
		t.Fatalf("left in staging: %v", left)
	}

	// What a link does not take, by what it turns out to be, is refused when
	// it has arrived, and removed with what it held.
	pics := e.drop(rosa, "rosa/pics", func(sh *store.Share) { sh.MaxFiles, sh.AllowedTypes = 1, []string{"image"} })
	if rec := pics.upload([]byte("<script>alert(1)</script>"), "filename", "a.png"); rec.Code != 415 || strings.Contains(rec.Body.String(), "pics") {
		t.Fatalf("a script named .png: %d %s", rec.Code, rec.Body)
	}
	if left := e.staged(); len(left) != 0 {
		t.Fatalf("left in staging: %v", left)
	}
	sh, err := e.db.ShareByID(context.Background(), pics.share.ID)
	if err != nil || sh.UploadFiles != 0 || sh.UploadBytes != 0 {
		t.Fatalf("the link still counts %d files, %d bytes (%v)", sh.UploadFiles, sh.UploadBytes, err)
	}
	png := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), bytes.Repeat([]byte{0}, 2000)...)
	if rec := pics.upload(png, "filename", "b.png"); rec.Code != 204 {
		t.Fatalf("upload after the refused one: %d %s", rec.Code, rec.Body)
	}
}

// Where an upload through a drop link goes is decided when it is placed, not
// only when it is created: the uploader cannot learn what the folder held by
// taking, in between, the name that the upload was given to go around it.
func TestTusDropTellsNothingLater(t *testing.T) {
	e := newTusEnv(t)
	rosa := e.user("rosa", 0)
	// The same steps on a link whose folder holds a file "secret.txt" and on
	// one whose folder does not: every answer must be the same.
	probe := func(folder string, there bool) (answers []string) {
		t.Helper()
		link := e.drop(rosa, "rosa/"+folder, nil)
		if there {
			e.write("rosa/"+folder+"/secret.txt", "there before")
		}
		say := func(rec *httptest.ResponseRecorder) {
			h := rec.Header()
			answers = append(answers, strings.Join([]string{strconv.Itoa(rec.Code), h.Get("Upload-Offset"), h.Get("Upload-Length"),
				h.Get("X-Fb-Name"), h.Get("X-Fb-Path"), rec.Body.String()}, "|"))
		}
		// An upload into a folder of the file's name: created, not yet sent.
		rec, id := link.create(1, "filename", "f.bin", "dir", "secret.txt/d")
		if say(rec); id == "" {
			t.Fatalf("create: %d %s", rec.Code, rec.Body)
		}
		// A file of the name that a folder beside "secret.txt" would have.
		say(link.upload(nil, "filename", "secret.txt (1)"))
		// The first upload is asked after, and sent.
		say(link.do("HEAD", id, nil, nil))
		say(link.send(id, []byte("x")))
		return answers
	}
	with, without := probe("with", true), probe("without", false)
	if a, b := strings.Join(with, "\n"), strings.Join(without, "\n"); a != b {
		t.Fatalf("the answers tell whether the file is there:\n%s\n\n%s", a, b)
	}
	if !strings.HasPrefix(with[3], "204|") {
		t.Fatalf("the upload was not stored: %s", with[3])
	}
	if got := e.read("rosa/with/secret.txt"); got != "there before" {
		t.Fatalf("the file that was there is now %q", got)
	}
	// It went around the file, and around the uploader's own.
	if got := e.read("rosa/with/secret.txt (1) (1)/d/f.bin"); got != "x" {
		t.Fatalf("with the file there: %s", got)
	}
	if got := e.read("rosa/without/secret.txt/d/f.bin"); got != "x" {
		t.Fatalf("without the file: %s", got)
	}
	if left := e.staged(); len(left) != 0 {
		t.Fatalf("left in staging: %v", left)
	}
}

// impatient shortens, for a test, how long an upload that has arrived waits
// for an answer to what it asks before it is placed (see asked).
func impatient(t *testing.T) {
	wait, patience := askWait, askPatience
	askWait, askPatience = time.Millisecond, 60*time.Millisecond
	t.Cleanup(func() { askWait, askPatience = wait, patience })
}

// An upload that has arrived in full asks again who its request acts as. A
// failure to find out (the database is away for a moment) is not an answer:
// the upload waits for a retry with its quota still held. A definite
// refusal ends it immediately.
func TestUploadOutlastsAFailingRecheck(t *testing.T) {
	impatient(t)
	e := newTusEnv(t)
	const quota = 1000
	rosa := e.user("rosa", quota)
	data := bytes.Repeat([]byte("d"), 100)
	// The first failing askings fail with what.
	var asks, failing int
	var what error
	away := &httpx.Refusal{Status: http.StatusInternalServerError}
	who := *rosa.identity
	rosa.identity.Recheck = func() (*httpx.Identity, error) {
		if asks++; asks <= failing {
			return nil, what
		}
		id := who
		return &id, nil
	}
	const never = 1 << 30
	stored := int64(0)
	nothingKept := func(when string) {
		t.Helper()
		if left := e.staged(); len(left) != 0 {
			t.Fatalf("%s: left in staging: %v", when, left)
		}
		if e.held(rosa, quota-stored) {
			t.Fatalf("%s: quota is still held", when)
		}
	}

	// tus: no answer twice, then one.
	asks, failing, what = 0, 2, away
	if rec := rosa.upload(data, "filename", "a.bin", "dir", "rosa"); rec.Code != 204 || rec.Header().Get("X-Fb-Path") != "rosa/a.bin" {
		t.Fatalf("an upload that could not ask at first: %d %s", rec.Code, rec.Body)
	}
	if asks != 3 || e.read("rosa/a.bin") != string(data) {
		t.Fatalf("asked %d times, stored %.20q", asks, e.read("rosa/a.bin"))
	}
	stored += int64(len(data))
	nothingKept("stored")

	// No answer for as long as it waits.
	asks, failing = 0, never
	rec, id := rosa.create(len(data), "filename", "b.bin", "dir", "rosa")
	if id == "" {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	began := time.Now()
	if rec := rosa.send(id, data); rec.Code != 500 || !strings.Contains(rec.Body.String(), "ERR_FB_REJECTED") {
		t.Fatalf("an upload that could never ask: %d %s", rec.Code, rec.Body)
	}
	if took := time.Since(began); asks < 3 || took > 5*time.Second {
		t.Fatalf("asked %d times in %v", asks, took)
	}
	if e.read("rosa/b.bin") == string(data) {
		t.Fatal("stored without an answer")
	}
	resume := func(id, name string) {
		t.Helper()
		if !e.held(rosa, quota-stored) {
			t.Fatal("waiting upload no longer holds quota")
		}
		if got := e.read(files.UploadsDir + "/" + id); got != string(data) {
			t.Fatalf("missing staged data for %s: %q", id, got)
		}
		asks, failing = 0, 0
		rec := rosa.do("HEAD", id, nil, nil)
		offset := strconv.Itoa(len(data) - 1)
		if rec.Code != 200 || rec.Header().Get("Upload-Offset") != offset {
			t.Fatalf("resume: %d %v", rec.Code, rec.Header())
		}
		rec = rosa.do("PATCH", id, map[string]string{"Upload-Offset": offset, "Content-Type": "application/offset+octet-stream"}, data[len(data)-1:])
		if rec.Code != 204 || asks != 1 || e.read("rosa/"+name) != string(data) {
			t.Fatalf("resume: %d %s after %d rechecks", rec.Code, rec.Body, asks)
		}
		stored += int64(len(data))
		nothingKept("resumed")
	}
	resume(id, "b.bin")
	// A refusal is an answer: it is not asked for twice.
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		asks, failing, what = 0, never, &httpx.Refusal{Status: status}
		if rec := rosa.upload(data, "filename", "c.bin", "dir", "rosa"); rec.Code != status || asks != 1 {
			t.Fatalf("refused with %d: answered %d after %d askings", status, rec.Code, asks)
		}
		nothingKept("refused")
	}

	// The same for an upload in one request.
	put := func(name string) error {
		_, _, err := e.u.Put(context.Background(), rosa.identity, "rosa", name, bytes.NewReader(data), int64(len(data)))
		return err
	}
	asks, failing, what = 0, 2, away
	if err := put("put.bin"); err != nil || asks != 3 || e.read("rosa/put.bin") != string(data) {
		t.Fatalf("a one-request upload that could not ask at first: %v, asked %d times", err, asks)
	}
	stored += int64(len(data))
	asks, failing = 0, never
	err := put("put2.bin")
	ref, ok := errors.AsType[*httpx.Refusal](err)
	if !ok || ref.Status != 500 || asks < 3 {
		t.Fatalf("failed PUT recheck: %v, asked %d times", err, asks)
	}
	resume(strings.TrimPrefix(ref.Header.Get("Upload-Location"), AppPrefix), "put2.bin")
	asks, failing, what = 0, never, &httpx.Refusal{Status: http.StatusUnauthorized}
	if err := put("put3.bin"); !errors.Is(err, what) || asks != 1 {
		t.Fatalf("a one-request upload that is refused: %v, asked %d times", err, asks)
	}
	if e.read("rosa/put3.bin") == string(data) {
		t.Fatal("stored without leave")
	}
	nothingKept("one-request uploads")
}

// Simulate a database outage between resolving a drop link and finishing
// its upload. The link's allowance stays reserved until the retry succeeds.
func TestDropRecheckUnavailable(t *testing.T) {
	impatient(t)
	e := newTusEnv(t)
	rosa := e.user("rosa", 100)
	link := e.drop(rosa, "rosa/inbox", func(sh *store.Share) { sh.MaxFiles = 1 })
	_, id := link.create(3, "filename", "a.txt")
	ctx := context.Background()
	res, err := e.shares.Resolve(ctx, link.token)
	if err != nil {
		t.Fatal(err)
	}
	up, err := e.u.store.GetUpload(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.WriteChunk(ctx, 0, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	info, err := up.GetInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	offline, err := store.Open(ctx, os.Getenv("FB_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	offline.Close()
	e.shares.Store = offline
	ev := tushandler.HookEvent{Context: context.WithValue(ctx, shareCtxKey{}, res), Upload: info}
	_, err = e.u.finished(ev, e.u.shareFinish)
	e.shares.Store = e.db
	if status, _ := rejection(err); status != 500 || !e.held(rosa, 100) {
		t.Fatalf("recheck: %v, quota held: %v", err, e.held(rosa, 100))
	}
	if rec, _ := link.create(1, "filename", "b.txt"); rec.Code != 413 {
		t.Fatalf("allowance released before resume: %d", rec.Code)
	}
	rec := link.do("PATCH", id, map[string]string{"Upload-Offset": "2", "Content-Type": "application/offset+octet-stream"}, []byte("c"))
	if rec.Code != 204 || e.read("rosa/inbox/a.txt") != "abc" || len(e.staged()) != 0 {
		t.Fatalf("resume: %d %s, staging: %v", rec.Code, rec.Body, e.staged())
	}
}

// asked puts its question again only while there is no answer, and not for
// longer than it has.
func TestAsked(t *testing.T) {
	impatient(t)
	no, trouble := errors.New("no"), errors.New("no answer")
	isNo := func(err error) bool { return errors.Is(err, no) }
	n := 0
	after := func(fails int, then error) func() (int, error) {
		n = 0
		return func() (int, error) {
			if n++; n <= fails {
				return 0, trouble
			}
			return n, then
		}
	}
	if v, err := asked(after(0, nil), isNo); v != 1 || err != nil {
		t.Fatalf("answered at once: %d %v", v, err)
	}
	if v, err := asked(after(3, nil), isNo); v != 4 || err != nil {
		t.Fatalf("answered at the fourth asking: %d %v", v, err)
	}
	if _, err := asked(after(2, no), isNo); !errors.Is(err, no) || n != 3 {
		t.Fatalf("refused at the third asking: %v after %d", err, n)
	}
	began := time.Now()
	if _, err := asked(after(1<<30, nil), isNo); !errors.Is(err, trouble) || n < 3 {
		t.Fatalf("never answered: %v after %d askings", err, n)
	}
	// (Waits of 1, 2, 4 ... ms that must fit in 60 ms: at most six of them.)
	if took := time.Since(began); n > 7 || took > 5*time.Second {
		t.Fatalf("asked %d times in %v", n, took)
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
