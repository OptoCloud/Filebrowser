package media

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/jpeg"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/httpx"
)

func TestByRequester(t *testing.T) {
	visitor := httpx.WithIP(context.Background(), "203.0.113.7")
	if byRequester(asUser(1), "k") == byRequester(asUser(2), "k") || byRequester(asUser(1), "k") == byRequester(visitor, "k") {
		t.Fatal("two requesters share a call")
	}
	if byRequester(asUser(1), "k") != byRequester(httpx.WithIP(asUser(1), "203.0.113.7"), "k") || byRequester(asUser(1), "k") == byRequester(asUser(1), "l") {
		t.Fatal("a requester's calls are shared by key")
	}
	// A share link's visitors are its owner.
	if byRequester(OnBehalfOf(visitor, 1), "k") != byRequester(asUser(1), "k") {
		t.Fatal("work for a share link is not shared with its owner's")
	}
	// No key of one requester is another's key of something else.
	if byRequester(context.Background(), "user:1|k") == byRequester(asUser(1), "k") {
		t.Fatal("keys collide")
	}
}

func writePhoto(t *testing.T, root, name string) {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 640, 320)), nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, name), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// eventually waits for what another goroutine is about to do.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

type thumbResult struct {
	size int64
	err  error
}

func thumbnailOf(s *Service, ctx context.Context, path string) <-chan thumbResult {
	got := make(chan thumbResult, 1)
	go func() {
		f, err := s.Thumbnail(ctx, path)
		if err != nil {
			got <- thumbResult{err: err}
			return
		}
		defer f.Close()
		cfg, err := jpeg.DecodeConfig(f)
		if err == nil && (cfg.Width != thumbSize || cfg.Height != thumbSize/2) {
			err = os.ErrInvalid
		}
		fi, _ := f.Stat()
		got <- thumbResult{size: fi.Size(), err: err}
	}()
	return got
}

// A thumbnail that one user is waiting for, behind a queue of their own, is
// not kept from another user who asks for the same file: each waits in their
// own turn. Whoever comes second does not make it again.
func TestThumbnailWaitsInTheRequestersOwnTurn(t *testing.T) {
	s, _, root := newCacheService(t, config.Default().Media)
	writePhoto(t, root, "photo.jpg")
	alice, bob := asUser(1), asUser(2)
	waiting := func(ctx context.Context) int {
		s.thumbSem.mu.Lock()
		defer s.thumbSem.mu.Unlock()
		return len(s.thumbSem.waiting[requester(ctx)])
	}

	// Alice's images are being decoded in both slots, and two more wait.
	var busy []func()
	for range 2 {
		release, err := s.thumbSem.acquire(alice)
		if err != nil {
			t.Fatal(err)
		}
		busy = append(busy, release)
	}
	queued := make(chan func(), 2)
	for i := range 2 {
		go func() {
			release, err := s.thumbSem.acquire(alice)
			if err != nil {
				t.Error(err)
			}
			queued <- release
		}()
		eventually(t, "Alice's queue", func() bool { return waiting(alice) == i+1 })
	}
	// Behind them, she asks for the photo, and holds the request open.
	hers := thumbnailOf(s, alice, "photo.jpg")
	eventually(t, "Alice's request for the photo", func() bool { return waiting(alice) == 3 })

	// Bob asks for the same photo. His turn comes with the second slot that
	// is freed; the first goes to the next of Alice's own.
	his := thumbnailOf(s, bob, "photo.jpg")
	eventually(t, "Bob's request for the photo", func() bool { return waiting(bob) == 1 })
	busy[0]()
	busy[1]()
	select {
	case got := <-his:
		if got.err != nil {
			t.Fatalf("Bob's thumbnail: %v", got.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Bob's thumbnail waits behind Alice's queue")
	}
	select {
	case got := <-hers:
		t.Fatalf("Alice's request was served out of turn: %+v", got)
	default:
	}
	name := cacheName("thumbs", cacheKey("photo.jpg", mustStat(t, s, "photo.jpg"), "thumb"), ".jpg")
	made, err := os.Stat(filepath.Join(s.cacheDir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}

	// Her turn comes: the thumbnail is there, and is served as it is.
	(<-queued)()
	(<-queued)()
	select {
	case got := <-hers:
		if got.err != nil {
			t.Fatalf("Alice's thumbnail: %v", got.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Alice's thumbnail did not come")
	}
	served, err := os.Stat(filepath.Join(s.cacheDir, filepath.FromSlash(name)))
	if err != nil || !os.SameFile(made, served) || !served.ModTime().Equal(made.ModTime()) {
		t.Errorf("the thumbnail was made a second time (%v)", err)
	}
	s.thumbSem.mu.Lock()
	defer s.thumbSem.mu.Unlock()
	if s.thumbSem.free != 2 || len(s.thumbSem.waiting) != 0 {
		t.Errorf("slots left behind: %d free, %d waiting", s.thumbSem.free, len(s.thumbSem.waiting))
	}
}

func mustStat(t *testing.T, s *Service, path string) os.FileInfo {
	t.Helper()
	fi, err := s.fs.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// The same for the short tasks that run ffmpeg, which wait for a slot of
// their requester's share of the light pool: here a probe.
func TestProbeWaitsInTheRequestersOwnShare(t *testing.T) {
	s, st, root := newCacheService(t, config.Default().Media)
	if err := os.WriteFile(filepath.Join(root, "clip.mkv"), []byte("not a film"), 0o644); err != nil {
		t.Fatal(err)
	}
	alice, bob := asUser(1), asUser(2)
	tasks := func(ctx context.Context) int {
		s.runner.mu.Lock()
		defer s.runner.mu.Unlock()
		if share := s.runner.lightBy[requester(ctx)]; share != nil {
			return share.users
		}
		return 0
	}
	// Both of Alice's slots are taken by slow tasks of hers.
	var busy []func()
	for range lightPerRequester {
		release, err := s.runner.AcquireLight(alice)
		if err != nil {
			t.Fatal(err)
		}
		busy = append(busy, release)
	}
	type probed struct {
		p   *Probe
		err error
	}
	probe := func(ctx context.Context) <-chan probed {
		got := make(chan probed, 1)
		go func() {
			p, err := s.Probe(ctx, "clip.mkv")
			got <- probed{p, err}
		}()
		return got
	}
	hers := probe(alice)
	eventually(t, "Alice's probe", func() bool { return tasks(alice) == lightPerRequester+1 })

	// Bob's probe of the same file runs at once, in his own share. (What
	// ffprobe makes of the file, or whether it is installed, is not the
	// point: his call comes back.)
	select {
	case <-probe(bob):
	case <-time.After(60 * time.Second):
		t.Fatal("Bob's probe waits behind Alice's tasks")
	}
	select {
	case got := <-hers:
		t.Fatalf("Alice's probe ran past her share: %+v", got)
	default:
	}

	// Someone's probe finishes while hers waits: with her slot, she takes
	// that result and runs nothing.
	fi := mustStat(t, s, "clip.mkv")
	raw, _ := json.Marshal(&Probe{Format: "made-by-another", Duration: 42})
	if err := st.PutProbe(context.Background(), "clip.mkv", fi.Size(), fi.ModTime().UnixNano(), raw); err != nil {
		t.Fatal(err)
	}
	busy[0]()
	select {
	case got := <-hers:
		if got.err != nil || got.p.Format != "made-by-another" || got.p.Duration != 42 {
			t.Fatalf("Alice's probe = %+v, %v; want the one stored meanwhile", got.p, got.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Alice's probe did not come")
	}
	busy[1]()
	eventually(t, "the slots to be returned", func() bool {
		s.runner.mu.Lock()
		defer s.runner.mu.Unlock()
		return len(s.runner.lightBy) == 0 && len(s.runner.light) == 0
	})
}

// Two users can plan the same stream independently while still registering
// only one session. A cached probe takes both straight to the keyframe queue.
func TestHLSPlanWaitsInTheRequestersOwnShare(t *testing.T) {
	s, st, root := newCacheService(t, config.Default().Media)
	mkv := synthMKV(0, cuePoints(10, 1, func(i int) uint32 { return uint32(2000 * i) }), true)
	if err := os.WriteFile(filepath.Join(root, "v.mkv"), mkv, 0o600); err != nil {
		t.Fatal(err)
	}
	fi := mustStat(t, s, "v.mkv")
	raw, _ := json.Marshal(Probe{Duration: 20, Streams: []Stream{{Type: "video", Index: 1}}})
	if err := st.PutProbe(t.Context(), "v.mkv", fi.Size(), fi.ModTime().UnixNano(), raw); err != nil {
		t.Fatal(err)
	}
	alice := asUser(1)
	var held []func()
	for range lightPerRequester {
		release, err := s.runner.AcquireLight(alice)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, sync.OnceFunc(release))
		defer held[len(held)-1]()
	}
	type result struct {
		session *hlsSession
		err     error
	}
	hers := make(chan result, 1)
	go func() {
		h, err := s.hlsSession(alice, 1, "v.mkv", "remux-an")
		hers <- result{h, err}
	}()
	eventually(t, "Alice's keyframe request", func() bool {
		s.runner.mu.Lock()
		defer s.runner.mu.Unlock()
		return s.runner.lightBy[requester(alice)].users == lightPerRequester+1
	})
	ctx, cancel := context.WithTimeout(asUser(2), 10*time.Second)
	defer cancel()
	his, err := s.hlsSession(ctx, 2, "v.mkv", "remux-an")
	if err != nil {
		t.Fatal(err)
	}
	held[0]()
	select {
	case got := <-hers:
		if got.err != nil || got.session != his {
			t.Fatalf("expected one shared session, got %p and %p, %v", his, got.session, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Alice's plan did not finish")
	}
}

// Requesters who ask for the same thumbnail at the same moment each make it,
// and each gets a whole one: no call writes into another's file.
func TestSameThumbnailFromManyRequesters(t *testing.T) {
	s, _, root := newCacheService(t, config.Default().Media)
	for round := range 5 {
		name := "photo" + string(rune('a'+round)) + ".jpg"
		writePhoto(t, root, name)
		var results []<-chan thumbResult
		for id := range 8 {
			results = append(results, thumbnailOf(s, asUser(int64(id+1)), name))
		}
		for id, got := range results {
			select {
			case got := <-got:
				if got.err != nil || got.size == 0 {
					t.Fatalf("round %d, requester %d: %+v", round, id+1, got)
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("round %d, requester %d: no thumbnail", round, id+1)
			}
		}
	}
	// Nothing half-made stays beside the thumbnails.
	err := filepath.WalkDir(filepath.Join(s.cacheDir, "thumbs"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasSuffix(p, ".jpg") {
			t.Errorf("left in the cache: %s", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A cache file that cannot be replaced because it is being read stands: it
// has the same key. Anything else in its place is an error as before.
func TestPlace(t *testing.T) {
	dir := t.TempDir()
	out, tmp := filepath.Join(dir, "out.jpg"), filepath.Join(dir, "out.jpg.1.tmp")
	write := func(p, content string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(tmp, "first")
	if err := place(tmp, out); err != nil {
		t.Fatalf("place: %v", err)
	}
	// Many at once over a file that stays open: every call succeeds, the
	// file is whole, and no temporary file stays.
	reading, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			tmp := filepath.Join(dir, "out.jpg."+string(rune('a'+i))+".tmp")
			if err := os.WriteFile(tmp, []byte("again"), 0o600); err != nil {
				t.Error(err)
				return
			}
			if err := place(tmp, out); err != nil {
				t.Errorf("place over a file being read: %v", err)
			}
		})
	}
	wg.Wait()
	reading.Close()
	if err := place(filepath.Join(dir, "missing.tmp"), out); err == nil {
		t.Error("missing source treated as a concurrent publication")
	}
	if b, err := os.ReadFile(out); err != nil || (string(b) != "first" && string(b) != "again") {
		t.Fatalf("the cache file holds %q, %v", b, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
	// A directory where the cache file belongs is not a cache file.
	blocked := filepath.Join(dir, "blocked.jpg")
	if err := os.MkdirAll(filepath.Join(blocked, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(tmp, "new")
	if err := place(tmp, blocked); err == nil {
		t.Error("place over a directory succeeded")
	}
	if err := place(filepath.Join(dir, "missing.tmp"), filepath.Join(dir, "none.jpg")); err == nil {
		t.Error("place of nothing succeeded")
	}
}
