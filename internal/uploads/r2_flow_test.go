package uploads

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/files"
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

// A pull that keeps failing is tried a bounded number of times, with a wait
// in between, and then the upload fails: its object leaves the bucket and
// what it held is given back.
func TestR2PullGivesUp(t *testing.T) {
	e := newR2Env(t, nil)
	data := r2Data(r2TestPart + 4321)
	a := e.user("rosa", "user", int64(len(data))+10)
	id := e.begin(a, map[string]any{"dir": "rosa", "name": "video.bin"}, len(data))
	e.send(a, id, data)
	if code, out := e.call(a, "POST", "complete", map[string]any{"id": id}); code != 200 {
		t.Fatalf("complete: %d %v", code, out)
	}
	e.bucket.failGet = true
	for i := 1; i < r2MaxPullAttempts; i++ {
		if up := e.pull(id); up.State != store.R2Uploaded || up.Attempts != i {
			t.Fatalf("after attempt %d: %s, %d attempts", i, up.State, up.Attempts)
		}
		// It waits before it is in line again.
		if rows, err := e.db.R2UploadsIn(context.Background(), store.R2Uploaded, 20); err != nil || len(rows) != 0 {
			t.Fatalf("after attempt %d: in line again at once (%d, %v)", i, len(rows), err)
		}
		if !e.reserved(a, 20) {
			t.Fatal("the quota was given back while the upload is still pending")
		}
	}
	up := e.pull(id)
	if up.State != store.R2Failed || up.Error != r2NotFetched {
		t.Fatalf("after the last attempt: %s %q", up.State, up.Error)
	}
	if e.bucket.gets != r2MaxPullAttempts {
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
	// Pulls that were interrupted count as attempts too.
	id = e.begin(a, map[string]any{"dir": "rosa", "name": "again.bin"}, len(data))
	e.send(a, id, data)
	e.call(a, "POST", "complete", map[string]any{"id": id})
	e.bucket.failGet = false
	for range r2MaxPullAttempts {
		if ok, err := e.db.MoveR2Upload(context.Background(), id, store.R2Uploaded, store.R2Pulling); err != nil || !ok {
			t.Fatalf("setup: %v", err)
		}
		if err := e.db.RequeueInterruptedPulls(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if up := e.pull(id); up.State != store.R2Failed {
		t.Fatalf("an upload whose pull never returns is %s", up.State)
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

// One user, or the drop links of one, cannot take the whole room.
func TestR2RoomPerUser(t *testing.T) {
	e := newR2Env(t, nil) // 64 MiB in all, so 32 MiB for one user
	rosa, sam, admin := e.user("rosa", "user", 0), e.user("sam", "user", 0), e.user("ada", "admin", 0)
	begin := func(a *r2Actor, name string, size int) (int, string) {
		code, out := e.call(a, "POST", "begin", map[string]any{"dir": a.user.Username, "name": name, "size": size})
		id, _ := out["id"].(string)
		return code, id
	}
	if code, _ := begin(rosa, "huge.bin", 40<<20); code != 413 {
		t.Fatalf("more than one user's share at once: %d", code)
	}
	code, first := begin(rosa, "a.bin", 20<<20)
	if code != 200 {
		t.Fatalf("first upload: %d", code)
	}
	if code, _ := begin(rosa, "b.bin", 20<<20); code != 503 {
		t.Fatalf("past one user's share: %d", code)
	}
	// What comes through her drop link counts with her own.
	link := e.drop(rosa, "rosa/inbox")
	if code, _ := e.call(link, "POST", "begin", map[string]any{"name": "c.bin", "size": 20 << 20}); code != 503 {
		t.Fatalf("past one user's share through a drop link: %d", code)
	}
	// Others still have room, and an administrator all that is left.
	if code, _ := begin(sam, "a.bin", 20<<20); code != 200 {
		t.Fatalf("another user: %d", code)
	}
	if code, _ := begin(admin, "a.bin", 24<<20); code != 200 {
		t.Fatalf("an administrator: %d", code)
	}
	if code, _ := begin(admin, "b.bin", 1); code != 503 {
		t.Fatalf("past the room in all: %d", code)
	}
	// Given back, it can be had again.
	if code, _ := e.call(rosa, "POST", "abort", map[string]any{"id": first}); code != 200 {
		t.Fatalf("abort: %d", code)
	}
	if code, _ := begin(rosa, "b.bin", 20<<20); code != 200 {
		t.Fatalf("after giving room back: %d", code)
	}

	// The share can be set.
	e = newR2Env(t, func(c *config.R2) { c.MaxPendingBytesPerUser = 8 << 20 })
	rosa = e.user("rosa", "user", 0)
	if code, _ := e.call(rosa, "POST", "begin", map[string]any{"dir": "rosa", "name": "a.bin", "size": 9 << 20}); code != 413 {
		t.Fatalf("past the configured share: %d", code)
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
