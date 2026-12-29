package uploads

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

// reserved reports whether n more bytes no longer fit a's quota, that is,
// whether something is still held against it.
func (e *r2Env) reserved(a *r2Actor, n int64) bool {
	e.t.Helper()
	if e.svc.Reserve(context.Background(), "probe", a.user, n) {
		e.svc.Release("probe")
		return false
	}
	return true
}

// staging lists what lies in the central staging directory.
func (e *r2Env) staging() []string {
	entries, _ := os.ReadDir(filepath.Join(e.root, filepath.FromSlash(files.UploadsDir)))
	var names []string
	for _, en := range entries {
		names = append(names, en.Name())
	}
	return names
}

// A pull that keeps failing is tried again, with a wait in between, for as
// long as the trouble around it may pass: that is a matter of time, however
// many attempts it takes. Only then does the upload fail: its object leaves
// the bucket and what it held is given back.
func TestR2PullGivesUp(t *testing.T) {
	e := newR2Env(t, nil)
	data := r2Data(r2TestPart + 4321)
	a := e.user("rosa", "user", int64(len(data))+10)
	id := e.completed(a, map[string]any{"dir": "rosa", "name": "video.bin"}, data)
	e.bucket.failGet = true
	start := time.Now()
	// Far more attempts than the ten that once were all an upload had, over
	// most of three days: a disk that was full since Friday evening.
	const tries = 30
	for i := 1; i <= tries; i++ {
		up := e.pullAt(id, start.Add(r2PullPatience-time.Hour))
		if up.State != store.R2Uploaded || up.Attempts != i || up.FailingSince == nil {
			t.Fatalf("after attempt %d: %s, %d attempts, failing since %v", i, up.State, up.Attempts, up.FailingSince)
		}
		// It waits before it is in line again.
		if rows, err := e.db.R2UploadsIn(context.Background(), store.R2Uploaded, 20); err != nil || len(rows) != 0 {
			t.Fatalf("after attempt %d: in line again at once (%d, %v)", i, len(rows), err)
		}
		if !e.reserved(a, 20) {
			t.Fatal("the quota was given back while the upload is still pending")
		}
	}
	if _, objs := e.bucket.left(); objs != 1 {
		t.Fatal("the object of an upload that is still to be pulled is gone")
	}
	up := e.pullAt(id, start.Add(r2PullPatience+time.Hour))
	if up.State != store.R2Failed || up.Error != r2NotFetched {
		t.Fatalf("after the last attempt: %s %q", up.State, up.Error)
	}
	if e.bucket.gets != tries+1 {
		t.Fatalf("the object was fetched %d times", e.bucket.gets)
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket: %d uploads, %d objects", ups, objs)
	}
	if e.reserved(a, int64(len(data))) {
		t.Fatal("the failed upload still holds its quota")
	}
	if left := e.staging(); len(left) != 0 {
		t.Fatalf("left in staging: %v", left)
	}
	// The uploader is told that it failed, and nothing of why.
	if code, st := e.call(a, "GET", "status?id="+id, nil); code != 200 || st["state"] != "failed" || st["error"] != r2NotFetched {
		t.Fatalf("status: %d %v", code, st)
	}

	// Time alone ends nothing: it also passes while the server is down. An
	// upload whose pull failed once, a month ago, is still tried, and stored
	// when what was wrong has passed.
	id = e.completed(a, map[string]any{"dir": "rosa", "name": "later.bin"}, data)
	e.pull(id)
	month := start.Add(30 * 24 * time.Hour)
	for i := 2; i < r2MinPullTries; i++ {
		if up := e.pullAt(id, month); up.State != store.R2Uploaded || up.Attempts != i {
			t.Fatalf("attempt %d, long after the first: %s, %d attempts", i, up.State, up.Attempts)
		}
	}
	e.bucket.failGet = false
	if up := e.pullAt(id, month); up.State != store.R2Done {
		t.Fatalf("a pull that works again: %s %q", up.State, up.Error)
	}
	if got, _ := os.ReadFile(filepath.Join(e.root, "rosa", "later.bin")); !bytes.Equal(got, data) {
		t.Fatal("the stored file is not what was sent")
	}

	// An object that is not what was completed is another matter: fetching
	// it again gives the same, so that is not done for days.
	b := e.user("sam", "user", 0)
	id = e.completed(b, map[string]any{"dir": "sam", "name": "changed.bin"}, data)
	key := e.row(id).ObjectKey
	e.bucket.mu.Lock()
	changed := bytes.Clone(e.bucket.objects[key])
	changed[len(changed)-1] ^= 1
	e.bucket.objects[key] = changed
	e.bucket.mu.Unlock()
	gets := e.bucket.gets
	for i := 1; i < r2MismatchTries; i++ {
		if up := e.pull(id); up.State != store.R2Uploaded {
			t.Fatalf("attempt %d at another object: %s", i, up.State)
		}
	}
	if up := e.pull(id); up.State != store.R2Failed || up.Error != r2NotVerified {
		t.Fatalf("an object that is not what was completed: %s %q", up.State, up.Error)
	}
	if n := e.bucket.gets - gets; n != r2MismatchTries {
		t.Fatalf("another object was fetched %d times", n)
	}
	if _, err := os.Stat(filepath.Join(e.root, "sam", "changed.bin")); err == nil {
		t.Fatal("an object that is not what was completed was stored")
	}

	// A pull that never returned (the server stopped under it) is an attempt
	// that failed, and no more than that: a server that is stopped often has
	// not been stopped by the upload.
	id = e.completed(b, map[string]any{"dir": "sam", "name": "stopped.bin"}, data)
	e.interrupt(id, 2*r2MaxInterrupted)
	if up := e.row(id); up.Interrupted != 2*r2MaxInterrupted || up.Attempts != 2*r2MaxInterrupted || up.FailingSince == nil {
		t.Fatalf("after pulls that never returned: %d interrupted, %d attempts, failing since %v", up.Interrupted, up.Attempts, up.FailingSince)
	}
	if up := e.pull(id); up.State != store.R2Done {
		t.Fatalf("an upload whose pulls were interrupted: %s %q", up.State, up.Error)
	}
	// One whose pulls have not returned for days is not pulled again: it may
	// be what stops the server.
	id = e.completed(b, map[string]any{"dir": "sam", "name": "never.bin"}, data)
	e.interrupt(id, r2MaxInterrupted)
	gets = e.bucket.gets
	if up := e.pullAt(id, time.Now().Add(r2PullPatience+time.Hour)); up.State != store.R2Failed || up.Error != r2NotFetched {
		t.Fatalf("an upload whose pulls never return: %s %q", up.State, up.Error)
	}
	if e.bucket.gets != gets {
		t.Fatal("another pull was begun of an upload whose pulls never return")
	}
	// But a pull that did return, with whatever error, shows that they can.
	id = e.completed(b, map[string]any{"dir": "sam", "name": "mixed.bin"}, data)
	e.interrupt(id, r2MaxInterrupted)
	e.bucket.failGet = true
	if up := e.pull(id); up.State != store.R2Uploaded || up.Interrupted != 0 {
		t.Fatalf("after a pull that returned: %s, %d interrupted", up.State, up.Interrupted)
	}
	e.bucket.failGet = false
	if up := e.pullAt(id, time.Now().Add(r2PullPatience+time.Hour)); up.State != store.R2Done {
		t.Fatalf("an upload whose pulls return again: %s %q", up.State, up.Error)
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket: %d uploads, %d objects", ups, objs)
	}
}

// A destination that is a file is refused when the upload is begun, and one
// that became a file afterwards fails the upload without the object being
// fetched even once.
func TestR2DestinationMustBeAFolder(t *testing.T) {
	e := newR2Env(t, nil)
	a := e.user("rosa", "admin", 0)
	data := r2Data(1000)
	if err := os.WriteFile(filepath.Join(e.root, "rosa", "x"), []byte("in the way"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, in := range []map[string]any{
		{"dir": "rosa/x", "name": "big.bin", "size": len(data)},
		{"dir": "rosa", "name": "big.bin", "relative_path": "x/big.bin", "size": len(data)},
	} {
		if code, out := e.call(a, "POST", "begin", in); code != 400 {
			t.Fatalf("begin %v: %d %v", in, code, out)
		}
	}
	if ups, _ := e.bucket.left(); ups != 0 {
		t.Fatal("a refused upload was opened in the bucket")
	}

	id := e.begin(a, map[string]any{"dir": "rosa", "name": "big.bin", "relative_path": "later/big.bin"}, len(data))
	e.send(a, id, data)
	if code, out := e.call(a, "POST", "complete", map[string]any{"id": id}); code != 200 {
		t.Fatalf("complete: %d %v", code, out)
	}
	if err := os.WriteFile(filepath.Join(e.root, "rosa", "later"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	up := e.pull(id)
	if up.State != store.R2Failed || up.Error != r2NotStored || up.Attempts != 0 {
		t.Fatalf("pull into a file: %s %q, %d attempts", up.State, up.Error, up.Attempts)
	}
	if e.bucket.gets != 0 {
		t.Fatal("the object was fetched for a destination that cannot take it")
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket: %d uploads, %d objects", ups, objs)
	}
}

// What keeps an upload alive is what the bucket has of it. Asking for
// addresses does not, so room cannot be held without sending anything.
func TestR2UploadMustArrive(t *testing.T) {
	e := newR2Env(t, nil)
	data := r2Data(r2TestPart + 100)
	a := e.user("rosa", "user", int64(len(data))+10)
	ctx := context.Background()
	now := time.Now()

	// Nothing sent: gone after the grace, however often addresses are asked for.
	id := e.begin(a, map[string]any{"dir": "rosa", "name": "held.bin"}, len(data))
	e.r.sweep(ctx, now.Add(r2StartGrace/2), 0, false)
	if up := e.row(id); up.State != store.R2Uploading {
		t.Fatalf("within the grace: %s", up.State)
	}
	if code, _ := e.call(a, "POST", "sign", map[string]any{"id": id, "parts": []int{1}}); code != 200 {
		t.Fatalf("sign: %d", code)
	}
	e.r.sweep(ctx, now.Add(r2StartGrace+time.Minute), 0, false)
	if up := e.row(id); up.State != store.R2Expired {
		t.Fatalf("an upload of which nothing was sent is %s after its grace", up.State)
	}
	if ups, _ := e.bucket.left(); ups != 0 {
		t.Fatal("the expired upload is still in the bucket")
	}
	if e.reserved(a, int64(len(data))) {
		t.Fatal("the expired upload still holds its quota")
	}
	if code, _ := e.call(a, "POST", "sign", map[string]any{"id": id, "parts": []int{1}}); code != 409 {
		t.Fatalf("sign after expiry: %d", code)
	}

	// The small last part alone is not a start either.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "tail.bin"}, len(data))
	e.send(a, id, data, 2)
	e.r.sweep(ctx, now.Add(r2StartGrace+time.Minute), 0, false)
	if up := e.row(id); up.State != store.R2Expired {
		t.Fatalf("an upload with only its last 100 bytes sent is %s after its grace", up.State)
	}

	// A whole part is: the upload stays, to be taken up again, for as long
	// as an upload may stand still, counted from when the bucket last got more.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "started.bin"}, len(data))
	e.send(a, id, data, 1)
	e.r.sweep(ctx, now.Add(r2StartGrace+time.Minute), 0, false)
	up := e.row(id)
	if up.State != store.R2Uploading || up.ProgressBytes != r2TestPart {
		t.Fatalf("an upload with a part sent: %s, %d bytes seen", up.State, up.ProgressBytes)
	}
	e.r.sweep(ctx, now.Add(23*time.Hour), 24*time.Hour, true)
	if up := e.row(id); up.State != store.R2Uploading {
		t.Fatalf("a started upload within a day: %s", up.State)
	}
	e.send(a, id, data, 2)
	e.r.sweep(ctx, now.Add(25*time.Hour), 24*time.Hour, true)
	if up := e.row(id); up.State != store.R2Uploading || up.ProgressBytes != int64(len(data)) {
		t.Fatalf("an upload that went on: %s, %d bytes seen", up.State, up.ProgressBytes)
	}
	e.r.sweep(ctx, now.Add(50*time.Hour), 24*time.Hour, true)
	if up := e.row(id); up.State != store.R2Expired {
		t.Fatalf("an upload that stood still for a day is %s", up.State)
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket: %d uploads, %d objects", ups, objs)
	}
}

// Only one of complete and abort can take an upload out of being sent.
func TestR2CompleteOrAbort(t *testing.T) {
	e := newR2Env(t, nil)
	data := r2Data(r2TestPart + 100)
	a := e.user("rosa", "user", int64(len(data))+10)
	in := func(id string) map[string]any { return map[string]any{"id": id} }

	// An abort that arrives while the object is being made finds nothing to
	// end, and gives nothing back.
	id := e.begin(a, map[string]any{"dir": "rosa", "name": "raced.bin"}, len(data))
	e.send(a, id, data)
	aborted := 0
	e.bucket.onComplete = func() { aborted, _ = e.call(a, "POST", "abort", in(id)) }
	code, out := e.call(a, "POST", "complete", in(id))
	e.bucket.onComplete = nil
	if code != 200 || aborted != 409 {
		t.Fatalf("complete %d %v, abort during it %d", code, out, aborted)
	}
	if up := e.row(id); up.State != store.R2Uploaded {
		t.Fatalf("after the race: %s", up.State)
	}
	if _, objs := e.bucket.left(); objs != 1 {
		t.Fatal("the completed object is gone")
	}
	if !e.reserved(a, 20) {
		t.Fatal("the quota of an upload that is still to be pulled was given back")
	}
	if up := e.pull(id); up.State != store.R2Done {
		t.Fatalf("pull: %s %q", up.State, up.Error)
	}
	if got, _ := os.ReadFile(filepath.Join(e.root, "rosa", "raced.bin")); !bytes.Equal(got, data) {
		t.Fatal("the stored file is not what was sent")
	}
	os.Remove(filepath.Join(e.root, "rosa", "raced.bin"))
	e.svc.InvalidateUsage(a.user.ID)

	// An abort that came first leaves nothing to complete.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "gone.bin"}, len(data))
	e.send(a, id, data)
	if code, _ := e.call(a, "POST", "abort", in(id)); code != 200 {
		t.Fatalf("abort: %d", code)
	}
	if code, _ := e.call(a, "POST", "complete", in(id)); code != 409 {
		t.Fatalf("complete after abort: %d", code)
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket after an abort: %d uploads, %d objects", ups, objs)
	}

	// A completion whose answer is lost is one all the same.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "lost.bin"}, len(data))
	e.send(a, id, data)
	e.bucket.failComplete, e.bucket.lostAnswer = true, true
	if code, out := e.call(a, "POST", "complete", in(id)); code != 200 || e.row(id).State != store.R2Uploaded {
		t.Fatalf("complete with its answer lost: %d %v, %s", code, out, e.row(id).State)
	}
	if code, _ := e.call(a, "POST", "abort", in(id)); code != 409 {
		t.Fatalf("abort of a completed upload: %d", code)
	}
	if up := e.pull(id); up.State != store.R2Done {
		t.Fatalf("pull: %s %q", up.State, up.Error)
	}
	os.Remove(filepath.Join(e.root, "rosa", "lost.bin"))
	e.svc.InvalidateUsage(a.user.ID)

	// One that the bucket refused can be tried again, or cancelled; and
	// cancelling removes the object too, should the bucket have made it
	// without the server knowing.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "refused.bin"}, len(data))
	e.send(a, id, data)
	e.bucket.failComplete, e.bucket.lostAnswer, e.bucket.refuseComplete = false, false, true
	if code, _ := e.call(a, "POST", "complete", in(id)); code != 502 || e.row(id).State != store.R2Uploading {
		t.Fatalf("complete that the bucket refused: %d, %s", code, e.row(id).State)
	}
	e.bucket.refuseComplete = false
	e.bucket.mu.Lock()
	e.bucket.objects[e.row(id).ObjectKey] = data
	e.bucket.mu.Unlock()
	if code, _ := e.call(a, "POST", "abort", in(id)); code != 200 {
		t.Fatalf("abort: %d", code)
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket after an abort: %d uploads, %d objects", ups, objs)
	}
	if e.reserved(a, int64(len(data))) {
		t.Fatal("something is still held after every upload has ended")
	}

	// One that the bucket failed at may have been made all the same, or may
	// yet be: it cannot be cancelled, and the worker asks again.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "unknown.bin"}, len(data))
	e.send(a, id, data)
	e.bucket.failComplete = true
	if code, _ := e.call(a, "POST", "complete", in(id)); code != 502 || e.row(id).State != store.R2Completing {
		t.Fatalf("complete that the bucket failed at: %d, %s", code, e.row(id).State)
	}
	if code, _ := e.call(a, "POST", "abort", in(id)); code != 409 {
		t.Fatalf("abort of a completion not known to have failed: %d", code)
	}
	if !e.reserved(a, 20) {
		t.Fatal("the quota of a completion not known to have failed was given back")
	}
	e.r.settle(context.Background(), time.Now().Add(r2CompletingGrace+time.Minute))
	if up := e.row(id); up.State != store.R2Completing {
		t.Fatalf("a completion the bucket still fails at is %s", up.State)
	}
	e.bucket.failComplete = false
	e.r.settle(context.Background(), time.Now().Add(r2CompletingGrace+time.Minute))
	if up := e.row(id); up.State != store.R2Uploaded {
		t.Fatalf("a completion asked for again is %s", up.State)
	}
	if up := e.pull(id); up.State != store.R2Done {
		t.Fatalf("pull: %s %q", up.State, up.Error)
	}
	os.Remove(filepath.Join(e.root, "rosa", "unknown.bin"))
	e.svc.InvalidateUsage(a.user.ID)

	// One whose parts are gone, with no object made of them, has failed; and
	// so has one that the bucket never lets be settled.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "lostparts.bin"}, len(data))
	e.send(a, id, data)
	e.bucket.onComplete = func() {
		e.bucket.mu.Lock()
		delete(e.bucket.uploads, e.row(id).UploadID)
		e.bucket.mu.Unlock()
	}
	code, out = e.call(a, "POST", "complete", in(id))
	e.bucket.onComplete = nil
	if up := e.row(id); code != 409 || up.State != store.R2Failed || up.Error != r2NotComplete {
		t.Fatalf("complete of parts that are gone: %d %v, %s %q", code, out, up.State, up.Error)
	}
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "never.bin"}, len(data))
	e.send(a, id, data)
	e.bucket.failComplete = true
	e.call(a, "POST", "complete", in(id))
	e.r.settle(context.Background(), time.Now().Add(r2CompletingMax+time.Minute))
	e.bucket.failComplete = false
	if up := e.row(id); up.State != store.R2Failed || up.Error != r2NotComplete {
		t.Fatalf("a completion never settled is %s %q", up.State, up.Error)
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket: %d uploads, %d objects", ups, objs)
	}
	if e.reserved(a, int64(len(data))) {
		t.Fatal("something is still held after every upload has ended")
	}

	// A completion that was interrupted (a restart) is taken up by the worker.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "resumed.bin"}, len(data))
	e.send(a, id, data)
	good, _, err := e.r.have(context.Background(), e.row(id))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(good)
	if ok, err := e.db.BeginR2Completion(context.Background(), id, raw); err != nil || !ok {
		t.Fatalf("setup: %v", err)
	}
	if ok, _ := e.db.BeginR2Completion(context.Background(), id, raw); ok {
		t.Fatal("an upload was taken to completing twice")
	}
	if code, _ := e.call(a, "POST", "abort", in(id)); code != 409 {
		t.Fatalf("abort of an upload being completed: %d", code)
	}
	e.r.sweep(context.Background(), time.Now().Add(100*time.Hour), -time.Second, true)
	if up := e.row(id); up.State != store.R2Completing {
		t.Fatalf("an upload being completed was expired: %s", up.State)
	}
	e.r.settle(context.Background(), time.Now())
	if up := e.row(id); up.State != store.R2Completing {
		t.Fatalf("a completion was taken from its request: %s", up.State)
	}
	e.r.settle(context.Background(), time.Now().Add(r2CompletingGrace+time.Minute))
	if up := e.row(id); up.State != store.R2Uploaded {
		t.Fatalf("an interrupted completion is %s", up.State)
	}
	if up := e.pull(id); up.State != store.R2Done {
		t.Fatalf("pull: %s %q", up.State, up.Error)
	}
}

// One user, or the drop links of one, cannot take the whole room. What the
// bucket has no room for is turned away in a way that says so: the file can
// still go to the server itself.
func TestR2RoomPerUser(t *testing.T) {
	e := newR2Env(t, nil) // 64 MiB in all: 32 MiB for one user, 16 MiB of that for the user's drop links
	rosa, sam, admin := e.user("rosa", "user", 0), e.user("sam", "user", 0), e.user("ada", "admin", 0)
	begin := func(a *r2Actor, name string, size int) (int, any, string) {
		in := map[string]any{"name": name, "size": size}
		if a.share == nil {
			in["dir"] = a.user.Username
		}
		code, out := e.call(a, "POST", "begin", in)
		id, _ := out["id"].(string)
		return code, out["code"], id
	}
	// Larger than the bucket ever takes from her: waiting will not help, and
	// the answer says how much it does take.
	if code, out := e.call(rosa, "POST", "begin", map[string]any{"dir": "rosa", "name": "huge.bin", "size": 40 << 20}); code != 413 ||
		out["code"] != r2TooLarge || out["max_bytes"] != float64(32<<20) {
		t.Fatalf("more than one user's share at once: %d %v", code, out)
	}
	code, _, first := begin(rosa, "a.bin", 20<<20)
	if code != 200 {
		t.Fatalf("first upload: %d", code)
	}
	if code, why, _ := begin(rosa, "b.bin", 20<<20); code != 503 || why != r2Busy {
		t.Fatalf("past one user's share: %d %v", code, why)
	}
	// What comes through her drop link counts with her own, and the link is
	// held to its part of her share.
	link := e.drop(rosa, "rosa/inbox")
	if code, why, _ := begin(link, "c.bin", 20<<20); code != 413 || why != r2TooLarge {
		t.Fatalf("more than the links' part at once: %d %v", code, why)
	}
	if code, why, _ := begin(link, "c.bin", 14<<20); code != 503 || why != r2Busy {
		t.Fatalf("past one user's share through a drop link: %d %v", code, why)
	}
	if code, _, _ := begin(link, "c.bin", 10<<20); code != 200 {
		t.Fatalf("within the share, through a drop link: %d", code)
	}
	if code, _, _ := begin(rosa, "d.bin", 4<<20); code != 503 {
		t.Fatalf("past the share, with what her link holds: %d", code)
	}
	// Others still have room, and an administrator all that is left.
	if code, _, _ := begin(sam, "a.bin", 20<<20); code != 200 {
		t.Fatalf("another user: %d", code)
	}
	if code, _, _ := begin(admin, "a.bin", 14<<20); code != 200 {
		t.Fatalf("an administrator: %d", code)
	}
	if code, why, _ := begin(admin, "b.bin", 1); code != 503 || why != r2Busy {
		t.Fatalf("past the room in all: %d %v", code, why)
	}
	// Given back, it can be had again.
	if code, _ := e.call(rosa, "POST", "abort", map[string]any{"id": first}); code != 200 {
		t.Fatalf("abort: %d", code)
	}
	if code, _, _ := begin(rosa, "b.bin", 20<<20); code != 200 {
		t.Fatalf("after giving room back: %d", code)
	}

	// The share can be set.
	e = newR2Env(t, func(c *config.R2) { c.MaxPendingBytesPerUser = 8 << 20 })
	rosa = e.user("rosa", "user", 0)
	if code, out := e.call(rosa, "POST", "begin", map[string]any{"dir": "rosa", "name": "a.bin", "size": 9 << 20}); code != 413 || out["max_bytes"] != float64(8<<20) {
		t.Fatalf("past the configured share: %d %v", code, out)
	}
	// What the page is told, to send a larger file to the server itself.
	admin = e.user("ada", "admin", 0)
	for name, tc := range map[string]struct {
		id   httpx.Identity
		want int64
	}{
		"a user":                   {httpx.Identity{User: rosa.user}, 8 << 20},
		"an administrator":         {httpx.Identity{User: admin.user}, 64 << 20},
		"an administrator's token": {httpx.Identity{User: admin.user, Token: &store.APIToken{}}, 8 << 20},
	} {
		if got := e.r.MaxBytes(&tc.id); got != tc.want {
			t.Errorf("the largest upload of %s: %d, want %d", name, got, tc.want)
		}
	}
	if got := e.r.LinkMaxBytes(); got != 4<<20 {
		t.Errorf("the largest upload through a drop link: %d", got)
	}
}

// Whoever holds a drop link is a stranger. What they begin through it is
// counted for that link, and takes at most the links' part of the owner's
// share: it does not keep the owner, or the owner's other links, from
// uploading.
func TestR2LinksLeaveTheOwnerRoom(t *testing.T) {
	e := newR2Env(t, nil) // 32 MiB for one user, 16 MiB of that for the user's drop links
	rosa := e.user("rosa", "user", 0)
	one, two := e.drop(rosa, "rosa/one"), e.drop(rosa, "rosa/two")
	// An opening upload counts even before the bucket returns its ID.
	ctx := context.Background()
	for range r2MaxSendingPerLink {
		if err := e.r.claimRoom(ctx, one, 1); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.r.claimRoom(ctx, one, 1); err == nil {
		t.Fatal("overlapping begins exceeded the link's sending limit")
	}
	if err := e.r.claimRoom(ctx, two, 16<<20-r2MaxSendingPerLink); err != nil {
		t.Fatal(err)
	}
	if err := e.r.claimRoom(ctx, two, 1); err == nil {
		t.Fatal("overlapping begins exceeded the links' byte limit")
	}
	if err := e.r.claimRoom(ctx, rosa, 16<<20); err != nil {
		t.Fatal(err)
	}
	e.r.unclaimRoom(rosa, 16<<20)
	e.r.unclaimRoom(two, 16<<20-r2MaxSendingPerLink)
	for range r2MaxSendingPerLink {
		e.r.unclaimRoom(one, 1)
	}
	if e.r.opening != 0 || len(e.r.openingBy) != 0 {
		t.Fatal("opening reservations leaked")
	}
	n := 0
	begin := func(a *r2Actor, size int) (int, any) {
		n++
		in := map[string]any{"name": "f" + strconv.Itoa(n) + ".bin", "size": size}
		if a.share == nil {
			in["dir"] = a.user.Username
		}
		code, out := e.call(a, "POST", "begin", in)
		return code, out["code"]
	}
	// One byte each, of which nothing is ever sent: as many uploads as one
	// link may have being sent, for nothing.
	for i := range r2MaxSendingPerLink {
		if code, _ := begin(one, 1); code != 200 {
			t.Fatalf("upload %d through a link: %d", i+1, code)
		}
	}
	if code, why := begin(one, 1); code != 503 || why != r2Busy {
		t.Fatalf("more uploads through one link than it may have being sent: %d %v", code, why)
	}
	if code, _ := begin(rosa, 1); code != 200 {
		t.Fatalf("the owner, with a link of hers full of uploads: %d", code)
	}
	if code, _ := begin(two, 1); code != 200 {
		t.Fatalf("another link of the owner's: %d", code)
	}
	// All the room the links may hold, through the second.
	if code, _ := begin(two, 16<<20-r2MaxSendingPerLink-1); code != 200 {
		t.Fatalf("the rest of the links' part: %d", code)
	}
	for _, link := range []*r2Actor{one, two} {
		if code, why := begin(link, 1); code != 503 || why != r2Busy {
			t.Fatalf("past the links' part of the share: %d %v", code, why)
		}
	}
	// The rest of her share is the owner's whatever the links hold.
	if code, _ := begin(rosa, 16<<20-1); code != 200 {
		t.Fatalf("the owner, with her links holding all they may: %d", code)
	}
	if code, why := begin(rosa, 1); code != 503 || why != r2Busy {
		t.Fatalf("past the share: %d %v", code, why)
	}

	// A user's own uploads being sent are counted too, apart from the links'.
	sam := e.user("sam", "user", 0)
	inbox := e.drop(sam, "sam/inbox")
	for i := range r2MaxSending {
		if code, _ := begin(sam, 1); code != 200 {
			t.Fatalf("upload %d of a user's own: %d", i+1, code)
		}
	}
	if code, why := begin(sam, 1); code != 503 || why != r2Busy {
		t.Fatalf("more uploads of one user's than may be sent at once: %d %v", code, why)
	}
	if code, _ := begin(inbox, 1); code != 200 {
		t.Fatalf("a link of a user who is sending all they may: %d", code)
	}
}

// An API token is not the administrator whose account it belongs to: what
// it begins is held to one user's share, and so cannot hold the whole room.
// What the administrator uploads signed in is not counted against it.
func TestR2RoomOfAnAdministratorsToken(t *testing.T) {
	e := newR2Env(t, nil) // 64 MiB in all, 32 MiB for one user
	admin := e.user("ada", "admin", 0)
	token := *admin
	token.identity = &httpx.Identity{User: admin.user, Access: admin.access, Token: &store.APIToken{}}
	session := *admin
	session.identity = &httpx.Identity{User: admin.user, Access: admin.access, Session: &store.Session{}}
	begin := func(a *r2Actor, name string, size int) (int, any) {
		code, out := e.call(a, "POST", "begin", map[string]any{"dir": "ada", "name": name, "size": size})
		return code, out["code"]
	}
	if code, why := begin(&token, "huge.bin", 40<<20); code != 413 || why != r2TooLarge {
		t.Fatalf("a token, more than one user's share at once: %d %v", code, why)
	}
	if code, _ := begin(&session, "own.bin", 24<<20); code != 200 {
		t.Fatalf("the administrator: %d", code)
	}
	if code, _ := begin(&token, "a.bin", 20<<20); code != 200 {
		t.Fatalf("a token, within the share: %d", code)
	}
	if code, why := begin(&token, "b.bin", 14<<20); code != 503 || why != r2Busy {
		t.Fatalf("a token, past the share: %d %v", code, why)
	}
	// The room it left is still there for others, the administrator included.
	if code, _ := begin(&session, "more.bin", 14<<20); code != 200 {
		t.Fatalf("the administrator, with a token holding its share: %d", code)
	}
	if up, err := e.db.R2PendingOf(context.Background(), admin.user.ID, admin.owner); err != nil || up.OwnBytes != 20<<20 || up.Sending != 1 {
		t.Fatalf("counted against the account's share: %+v %v", up, err)
	}
}

// The uploader on a drop link gets the same answers whatever the folder
// holds: the name they gave, never the one the file was stored under, and
// no refusal for a name that is taken.
func TestR2DropTellsNothing(t *testing.T) {
	e := newR2Env(t, nil)
	owner := e.user("rosa", "user", 0)
	link := e.drop(owner, "rosa/inbox")
	data := r2Data(1000)
	if err := os.WriteFile(filepath.Join(e.root, "rosa", "inbox", "taken.bin"), []byte("there before"), 0o644); err != nil {
		t.Fatal(err)
	}
	finish := func(a *r2Actor, in map[string]any) map[string]any {
		t.Helper()
		id := e.begin(a, in, len(data))
		e.send(a, id, data)
		if code, out := e.call(a, "POST", "complete", map[string]any{"id": id}); code != 200 {
			t.Fatalf("complete: %d %v", code, out)
		}
		if up := e.pull(id); up.State != store.R2Done {
			t.Fatalf("pull: %s %q", up.State, up.Error)
		}
		_, st := e.call(a, "GET", "status?id="+id, nil)
		return st
	}
	for _, name := range []string{"taken.bin", "free.bin"} {
		if st := finish(link, map[string]any{"name": name}); st["name"] != name || st["path"] != nil {
			t.Fatalf("drop of %s answered %v", name, st)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "rosa", "inbox", "taken (1).bin")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(e.root, "rosa", "inbox", "taken.bin")); string(got) != "there before" {
		t.Fatal("the file that was there was overwritten")
	}
	// A folder of a name that a file has goes beside it.
	if st := finish(link, map[string]any{"name": "in.bin", "relative_path": "taken.bin/in.bin"}); st["state"] != "done" || st["name"] != "in.bin" {
		t.Fatalf("drop below a name that is a file: %v", st)
	}
	if _, err := os.Stat(filepath.Join(e.root, "rosa", "inbox", "taken.bin (1)", "in.bin")); err != nil {
		t.Fatal(err)
	}
	// The owner is told where the file is.
	if st := finish(owner, map[string]any{"dir": "rosa/inbox", "name": "taken.bin"}); st["name"] != "taken (2).bin" || st["path"] != "rosa/inbox/taken (2).bin" {
		t.Fatalf("the owner's own upload answered %v", st)
	}
}

// Where an upload through a drop link goes is decided when it is placed, not
// only when it is begun: the uploader cannot learn what the folder held by
// taking, in between, the name that the upload was given to go around it.
func TestR2DropTellsNothingLater(t *testing.T) {
	e := newR2Env(t, nil)
	owner := e.user("rosa", "user", 0)
	data := r2Data(1000)
	// The same steps on a link whose folder holds a file "secret.txt" and on
	// one whose folder does not: every answer must be the same.
	probe := func(folder string, there bool) (answers []any) {
		t.Helper()
		link := e.drop(owner, "rosa/"+folder)
		if there {
			if err := os.WriteFile(filepath.Join(e.root, "rosa", folder, "secret.txt"), []byte("there before"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		say := func(code int, out map[string]any) {
			delete(out, "id")
			answers = append(answers, code, out)
		}
		// An upload into a folder of the file's name: begun, not yet sent.
		code, out := e.call(link, "POST", "begin", map[string]any{"name": "f.bin", "relative_path": "secret.txt/d/f.bin", "size": len(data)})
		id, _ := out["id"].(string)
		say(code, out)
		// A file of the name that a folder beside "secret.txt" would have.
		other := e.completed(link, map[string]any{"name": "secret.txt (1)"}, data)
		if up := e.pull(other); up.State != store.R2Done {
			t.Fatalf("pull: %s %q", up.State, up.Error)
		}
		// The first upload is continued and completed.
		say(e.call(link, "GET", "status?id="+id, nil))
		e.send(link, id, data)
		say(e.call(link, "POST", "complete", map[string]any{"id": id}))
		up := e.pull(id)
		say(e.call(link, "GET", "status?id="+id, nil))
		if up.State != store.R2Done {
			t.Fatalf("with secret.txt there (%v), the upload is %s %q", there, up.State, up.Error)
		}
		if got, _ := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(up.FinalPath))); !bytes.Equal(got, data) {
			t.Fatalf("the upload is not at %s", up.FinalPath)
		}
		if !strings.HasPrefix(up.FinalPath, "rosa/"+folder+"/") || files.Parent(up.FinalPath) != up.DestDir {
			t.Fatalf("stored at %s, on record for %s", up.FinalPath, up.DestDir)
		}
		return answers
	}
	with, without := probe("with", true), probe("without", false)
	if a, b := fmt.Sprint(with), fmt.Sprint(without); a != b {
		t.Fatalf("the answers tell whether the file is there:\n%s\n%s", a, b)
	}
	if got, _ := os.ReadFile(filepath.Join(e.root, "rosa", "with", "secret.txt")); string(got) != "there before" {
		t.Fatal("the file that was there was changed")
	}
	// It went around the file, and around the uploader's own.
	if _, err := os.Stat(filepath.Join(e.root, "rosa", "with", "secret.txt (1) (1)", "d", "f.bin")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.root, "rosa", "without", "secret.txt", "d", "f.bin")); err != nil {
		t.Fatal(err)
	}
	if left := e.staging(); len(left) != 0 {
		t.Fatalf("left in staging: %v", left)
	}
}

// With verify_md5 on, an upload whose parts carry no MD5 sum is not taken
// unchecked.
func TestR2PartsMustBeVerifiable(t *testing.T) {
	e := newR2Env(t, nil)
	a := e.user("rosa", "admin", 0)
	data := r2Data(1000)
	e.bucket.etag = func(b []byte) string { return md5hex(b) + "-1" }
	id := e.begin(a, map[string]any{"dir": "rosa", "name": "a.bin"}, len(data))
	e.send(a, id, data)
	if code, out := e.call(a, "POST", "complete", map[string]any{"id": id}); code != 502 || !strings.Contains(out["error"].(string), "verified") {
		t.Fatalf("complete of unverifiable parts: %d %v", code, out)
	}
	if up := e.row(id); up.State != store.R2Expired {
		t.Fatalf("the unverifiable upload is %s", up.State)
	}
	if ups, objs := e.bucket.left(); ups != 0 || objs != 0 {
		t.Fatalf("left in the bucket: %d uploads, %d objects", ups, objs)
	}

	// Turned off, for a store whose ETags are not MD5 sums.
	e = newR2Env(t, func(c *config.R2) { c.VerifyMD5 = false })
	a = e.user("rosa", "admin", 0)
	e.bucket.etag = func(b []byte) string { return md5hex(b) + "-1" }
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "a.bin"}, len(data))
	e.send(a, id, data)
	if code, out := e.call(a, "POST", "complete", map[string]any{"id": id}); code != 200 {
		t.Fatalf("complete with verify_md5 off: %d %v", code, out)
	}
	if up := e.pull(id); up.State != store.R2Done {
		t.Fatalf("pull with verify_md5 off: %s %q", up.State, up.Error)
	}
}
