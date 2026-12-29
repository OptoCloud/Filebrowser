package uploads

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"filebrowser/internal/audit"
	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/r2"
	"filebrowser/internal/shares"
	"filebrowser/internal/store"
	"filebrowser/internal/store/storetest"
)

// fakeBucket is the little of S3 the upload buffer uses, in memory, with the
// ways of going wrong that the tests need.
type fakeBucket struct {
	mu      sync.Mutex
	uploads map[string]map[int][]byte // upload id -> part number -> data
	objects map[string][]byte
	next    int
	gets    int // object GETs answered

	// onComplete runs when a completion arrives, before it is carried out.
	onComplete func()
	// failComplete answers a completion with a failure of the bucket's own:
	// after carrying it out (the answer is lost) with lostAnswer, else
	// instead of it. refuseComplete answers it with a refusal.
	failComplete, lostAnswer, refuseComplete bool
	// failGet answers an object GET with an error.
	failGet bool
	// etag makes a part's ETag; nil for its MD5 sum.
	etag func([]byte) string
}

func md5hex(b []byte) string { s := md5.Sum(b); return hex.EncodeToString(s[:]) }

func (f *fakeBucket) tag(b []byte) string {
	if f.etag != nil {
		return f.etag(b)
	}
	return md5hex(b)
}

func (f *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	id := q.Get("uploadId")
	if r.Method == "POST" && id != "" && f.onComplete != nil {
		f.onComplete()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == "POST" && q.Has("uploads"):
		f.next++
		id = "up" + strconv.Itoa(f.next)
		f.uploads[id] = map[int][]byte{}
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>", id)
	case r.Method == "PUT" && id != "":
		body, _ := io.ReadAll(r.Body)
		if f.uploads[id] == nil {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		n, _ := strconv.Atoi(q.Get("partNumber"))
		f.uploads[id][n] = body
		w.Header().Set("ETag", `"`+f.tag(body)+`"`)
	case r.Method == "GET" && id != "":
		if f.uploads[id] == nil {
			http.Error(w, "<Error><Code>NoSuchUpload</Code></Error>", 404)
			return
		}
		var ns []int
		for n := range f.uploads[id] {
			ns = append(ns, n)
		}
		sort.Ints(ns)
		fmt.Fprint(w, "<ListPartsResult>")
		for _, n := range ns {
			fmt.Fprintf(w, `<Part><PartNumber>%d</PartNumber><ETag>"%s"</ETag><Size>%d</Size></Part>`, n, f.tag(f.uploads[id][n]), len(f.uploads[id][n]))
		}
		fmt.Fprint(w, "</ListPartsResult>")
	case r.Method == "POST" && id != "":
		if f.refuseComplete {
			http.Error(w, "<Error><Code>InvalidPart</Code></Error>", 400)
			return
		}
		if f.failComplete && !f.lostAnswer {
			http.Error(w, "<Error><Code>InternalError</Code></Error>", 500)
			return
		}
		if f.uploads[id] == nil {
			http.Error(w, "<Error><Code>NoSuchUpload</Code></Error>", 404)
			return
		}
		var in struct {
			Parts []struct{ PartNumber int } `xml:"Part"`
		}
		xml.NewDecoder(r.Body).Decode(&in)
		var obj []byte
		for _, p := range in.Parts {
			obj = append(obj, f.uploads[id][p.PartNumber]...)
		}
		f.objects[key] = obj
		delete(f.uploads, id)
		if f.failComplete {
			http.Error(w, "<Error><Code>InternalError</Code></Error>", 500)
			return
		}
		fmt.Fprint(w, "<CompleteMultipartUploadResult/>")
	case r.Method == "DELETE" && id != "":
		delete(f.uploads, id)
		w.WriteHeader(204)
	case r.Method == "DELETE":
		delete(f.objects, key)
		w.WriteHeader(204)
	case r.Method == "GET" || r.Method == "HEAD":
		obj, ok := f.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", 404)
			return
		}
		if r.Method == "GET" {
			f.gets++
			if f.failGet {
				http.Error(w, "<Error><Code>InternalError</Code></Error>", 500)
				return
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj)))
		if r.Method == "GET" {
			w.Write(obj)
		}
	default:
		http.Error(w, "unexpected", 400)
	}
}

// left is what the bucket still holds: unfinished uploads and objects.
func (f *fakeBucket) left() (uploads, objects int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.uploads), len(f.objects)
}

// r2Env is an upload buffer over a fake bucket, a real database and a
// temporary files_root. Its worker does not run: the tests take its steps.
type r2Env struct {
	t      *testing.T
	db     *store.Store
	root   string
	svc    *files.Service
	shares *shares.Service
	r      *R2
	bucket *fakeBucket
}

const r2TestPart = 5 << 20

func newR2Env(t *testing.T, adjust func(*config.R2)) *r2Env {
	t.Helper()
	db := storetest.New(t)
	st, root := newStore(t)
	svc := files.NewService(st.fs, db)
	sh := &shares.Service{Store: db, Files: svc, UploadMaxSize: 1 << 30}
	u, err := New(svc, sh, &audit.Logger{Store: db}, "https://files.test", "https://share.test", 1<<30, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	bucket := &fakeBucket{uploads: map[string]map[int][]byte{}, objects: map[string][]byte{}}
	srv := httptest.NewServer(bucket)
	t.Cleanup(srv.Close)
	cfg := config.R2{Endpoint: srv.URL, Region: "auto", Bucket: "bucket", AccessKeyID: "k", SecretAccessKey: "s",
		Threshold: 1, PartSize: r2TestPart, MaxPendingBytes: 64 << 20, VerifyMD5: true}
	if adjust != nil {
		adjust(&cfg)
	}
	client, err := r2.New(cfg.Endpoint, cfg.Bucket, r2.Credentials{AccessKeyID: cfg.AccessKeyID, SecretAccessKey: cfg.SecretAccessKey, Region: cfg.Region})
	if err != nil {
		t.Fatal(err)
	}
	return &r2Env{t: t, db: db, root: root, svc: svc, shares: sh, r: u.EnableR2(client, cfg), bucket: bucket}
}

// user makes a user with write access to a folder of their name, and the
// actor that their requests are.
func (e *r2Env) user(name, role string, quota int64) *r2Actor {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.db.CreateUser(ctx, name, "", role, quota)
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
	return &r2Actor{owner: userOwner(u.ID), user: u, access: access}
}

// drop makes a drop link on path for owner, and the actor that its
// uploaders are.
func (e *r2Env) drop(owner *r2Actor, path string) *r2Actor {
	e.t.Helper()
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Join(e.root, filepath.FromSlash(path)), 0o755); err != nil {
		e.t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(path))
	sh := &store.Share{TokenHash: hash[:], OwnerID: owner.user.ID, Path: path, Kind: "upload", IsDir: true, ExpiresAt: time.Now().Add(time.Hour)}
	if err := e.db.CreateShare(ctx, sh); err != nil {
		e.t.Fatal(err)
	}
	res, err := e.shares.ResolveStored(ctx, sh)
	if err != nil {
		e.t.Fatal(err)
	}
	return &r2Actor{owner: shareOwner(sh.ID), user: res.Owner, access: res.Access, share: res}
}

// call makes one request of the upload buffer as a.
func (e *r2Env) call(a *r2Actor, method, op string, body any) (int, map[string]any) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "/api/r2/"+op, rd)
	rec := httptest.NewRecorder()
	e.r.serve(rec, req, a)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// begin starts an upload of size bytes and returns its id.
func (e *r2Env) begin(a *r2Actor, in map[string]any, size int) string {
	e.t.Helper()
	in["size"] = size
	code, out := e.call(a, "POST", "begin", in)
	if code != 200 {
		e.t.Fatalf("begin %v: %d %v", in, code, out)
	}
	return out["id"].(string)
}

// send puts the given parts of data (all of them if none is named) into the
// bucket, the way the page does.
func (e *r2Env) send(a *r2Actor, id string, data []byte, parts ...int) {
	e.t.Helper()
	n := partCount(int64(len(data)), r2TestPart)
	if len(parts) == 0 {
		for i := 1; i <= n; i++ {
			parts = append(parts, i)
		}
	}
	code, out := e.call(a, "POST", "sign", map[string]any{"id": id, "parts": parts})
	if code != 200 {
		e.t.Fatalf("sign: %d %v", code, out)
	}
	urls := out["urls"].(map[string]any)
	for _, i := range parts {
		part := data[(i-1)*r2TestPart : min(i*r2TestPart, len(data))]
		req, _ := http.NewRequest("PUT", urls[strconv.Itoa(i)].(string), bytes.NewReader(part))
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != 200 {
			e.t.Fatalf("part %d: %v %v", i, res, err)
		}
		res.Body.Close()
	}
}

// row is the upload's record as it stands.
func (e *r2Env) row(id string) *store.R2Upload {
	e.t.Helper()
	up, err := e.db.R2Upload(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return up
}

// pull has the worker try the upload once, whatever wait it is under.
func (e *r2Env) pull(id string) *store.R2Upload {
	e.t.Helper()
	return e.pullAt(id, time.Now())
}

// pullAt is pull at another time than now.
func (e *r2Env) pullAt(id string, now time.Time) *store.R2Upload {
	e.t.Helper()
	e.r.pullOne(context.Background(), e.row(id), now)
	return e.row(id)
}

// interrupt has a pull of the upload begin and never return, n times.
func (e *r2Env) interrupt(id string, n int) {
	e.t.Helper()
	for range n {
		if ok, err := e.db.MoveR2Upload(context.Background(), id, store.R2Uploaded, store.R2Pulling); err != nil || !ok {
			e.t.Fatalf("interrupt: %v", err)
		}
		if err := e.db.RequeueInterruptedPulls(context.Background()); err != nil {
			e.t.Fatal(err)
		}
	}
}

// completed is an upload of data by a that is in the bucket, to be pulled.
func (e *r2Env) completed(a *r2Actor, in map[string]any, data []byte) string {
	e.t.Helper()
	id := e.begin(a, in, len(data))
	e.send(a, id, data)
	if code, out := e.call(a, "POST", "complete", map[string]any{"id": id}); code != 200 {
		e.t.Fatalf("complete: %d %v", code, out)
	}
	return id
}

// r2Data is a file of n bytes that is not the same in every part.
func r2Data(n int) []byte {
	return bytes.Repeat([]byte("filebrowser-r2-"), n/15+1)[:n]
}
