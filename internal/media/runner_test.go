package media

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/httpx"
	"filebrowser/internal/store"
)

func asUser(id int64) context.Context {
	return httpx.WithIdentity(context.Background(), &httpx.Identity{User: &store.User{ID: id}})
}

func TestRequester(t *testing.T) {
	session := httpx.WithIP(asUser(7), "203.0.113.7")
	token := httpx.WithIdentity(httpx.WithIP(context.Background(), "198.51.100.1"),
		&httpx.Identity{User: &store.User{ID: 7}, Token: &store.APIToken{}})
	if requester(session) != requester(token) || requester(session) == requester(asUser(8)) {
		t.Fatal("a user is one requester, whatever the address or credential")
	}
	visitor := func(ip string) string { return requester(httpx.WithIP(context.Background(), ip)) }
	if visitor("203.0.113.7") == visitor("203.0.113.8") || visitor("203.0.113.7") == requester(session) {
		t.Fatal("visitors are told apart by address, and from users")
	}
	if visitor("2001:db8:1:2::1") != visitor("2001:db8:1:2:ffff::2") {
		t.Fatal("one IPv6 /64 is one visitor")
	}
	// A share link's visitors count as its owner, whoever and wherever they
	// are: the owner gets no second share of the pool through their own link.
	link := func(ctx context.Context) string { return requester(OnBehalfOf(ctx, 7)) }
	if link(httpx.WithIP(context.Background(), "203.0.113.9")) != requester(session) || link(asUser(8)) != requester(session) {
		t.Fatal("work for a share link is not counted against its owner")
	}
}

// One requester holding slow light tasks leaves room for everyone else's.
func TestLightPoolPerRequester(t *testing.T) {
	r := NewRunner(config.Default().Media)
	alice := asUser(1)
	var held []func()
	for range lightPerRequester {
		release, err := r.AcquireLight(alice)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	// Her next task waits for one of her own to finish...
	waiting, cancel := context.WithTimeout(alice, 50*time.Millisecond)
	if _, err := r.AcquireLight(waiting); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a requester took more than %d light slots: %v", lightPerRequester, err)
	}
	cancel()
	// ...while those of another user and of a share visitor start at once.
	for _, ctx := range []context.Context{asUser(2), httpx.WithIP(context.Background(), "203.0.113.7")} {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		release, err := r.AcquireLight(ctx)
		cancel()
		if err != nil {
			t.Fatalf("%s is kept out by another requester: %v", requester(ctx), err)
		}
		held = append(held, release)
	}
	got := make(chan error, 1)
	go func() {
		release, err := r.AcquireLight(alice)
		if err == nil {
			release()
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("acquired past the limit: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	held[0]()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a freed slot did not go to the requester's waiting task")
	}
	for _, release := range held[1:] {
		release()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lightBy) != 0 || len(r.light) != 0 {
		t.Fatalf("slots left behind: %d requesters, %d of the pool", len(r.lightBy), len(r.light))
	}
}

// A requester with many tasks waiting does not keep another's behind them all,
// and one alone is not held back.
func TestTurns(t *testing.T) {
	sem := newTurns(2)
	alice, bob := asUser(1), asUser(2)
	acquire := func(ctx context.Context) func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		release, err := sem.acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return release
	}
	// queue starts a task that waits, and returns where its slot arrives.
	queue := func(ctx context.Context) <-chan func() {
		t.Helper()
		got := make(chan func(), 1)
		sem.mu.Lock()
		before := len(sem.waiting[requester(ctx)])
		sem.mu.Unlock()
		go func() {
			if release, err := sem.acquire(ctx); err == nil {
				got <- release
			}
		}()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			sem.mu.Lock()
			n := len(sem.waiting[requester(ctx)])
			sem.mu.Unlock()
			if n > before {
				return got
			}
			if time.Now().After(deadline) {
				t.Fatal("the task did not start waiting")
			}
		}
	}
	served := func(got <-chan func()) func() {
		t.Helper()
		select {
		case release := <-got:
			return release
		case <-time.After(5 * time.Second):
			t.Fatal("a waiting task was not given the freed slot")
			return nil
		}
	}
	waits := func(got <-chan func()) {
		t.Helper()
		select {
		case <-got:
			t.Fatal("served out of turn")
		case <-time.After(20 * time.Millisecond):
		}
	}

	// Alone, alice has both slots.
	a1, a2 := acquire(alice), acquire(alice)
	var hers []<-chan func()
	for range 5 {
		hers = append(hers, queue(alice))
	}
	// Bob arrives last. Alice's oldest waiting task is served first, then his.
	his := queue(bob)
	a1()
	a3 := served(hers[0])
	waits(his)
	a2()
	b1 := served(his)
	waits(hers[1])
	// From here on they alternate, however many of hers wait.
	his = queue(bob)
	a3()
	a4 := served(hers[1])
	b1()
	b2 := served(his)
	waits(hers[2])

	// A task that is given up leaves the queue, and its slot is not lost.
	gone, cancel := context.WithCancel(bob)
	left := make(chan error, 1)
	go func() {
		_, err := sem.acquire(gone)
		left <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		sem.mu.Lock()
		n := len(sem.waiting[requester(bob)])
		sem.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the task did not start waiting")
		}
	}
	cancel()
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	a4()
	b2()
	for _, got := range hers[2:] {
		served(got)()
	}
	sem.mu.Lock()
	defer sem.mu.Unlock()
	if sem.free != 2 || len(sem.waiting) != 0 || len(sem.ring) != 0 {
		t.Fatalf("left behind: %d free, %d waiting, ring %v", sem.free, len(sem.waiting), sem.ring)
	}
}

// With the filter required, a bwrap command that cannot have it does not run.
func TestSeccompIsRequired(t *testing.T) {
	cfg := config.Default().Media
	cfg.Sandbox, cfg.Seccomp = "bwrap", true
	ctx := context.Background()
	version := func(string) []string { return []string{"-version"} }

	for _, cause := range []error{errors.New("pipe: too many open files"), errNoSeccomp} {
		r := NewRunner(cfg)
		r.seccomp = func() (*os.File, error) { return nil, cause }
		cmd := r.Command(ctx, "ffmpeg", nil, "", version)
		if !errors.Is(cmd.Err, cause) {
			t.Fatalf("command without its filter is not refused: %v", cmd.Err)
		}
		if err := cmd.Start(); !errors.Is(err, cause) {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			t.Fatalf("Start: %v", err)
		}
		if _, err := run(r.Command(ctx, "ffmpeg", nil, "", version)); !errors.Is(err, cause) {
			t.Fatalf("run: %v", err)
		}
		// So does the self-test at startup: outside dev mode the server then
		// does not start.
		if err := (&Service{cfg: cfg, runner: r}).SelfTest(ctx); !errors.Is(err, cause) {
			t.Fatalf("self-test passed without the filter: %v", err)
		}
	}

	// With it, bubblewrap is told which descriptor holds it.
	filter, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer filter.Close()
	r := NewRunner(cfg)
	r.seccomp = func() (*os.File, error) { return filter, nil }
	cmd := r.Command(ctx, "ffmpeg", nil, "", version)
	if i := slices.Index(cmd.Args, "--seccomp"); i < 0 || cmd.Args[i+1] != "3" || len(cmd.ExtraFiles) != 1 || cmd.ExtraFiles[0] != filter {
		t.Fatalf("filter not passed: %v, %d files", cmd.Args, len(cmd.ExtraFiles))
	}

	// Only the operator's explicit choice runs bubblewrap without one.
	cfg.Seccomp = false
	r = NewRunner(cfg)
	r.seccomp = func() (*os.File, error) {
		t.Error("filter made although turned off")
		return nil, errNoSeccomp
	}
	cmd = r.Command(ctx, "ffmpeg", nil, "", version)
	if slices.Contains(cmd.Args, "--seccomp") || len(cmd.ExtraFiles) != 0 || errors.Is(cmd.Err, errNoSeccomp) {
		t.Fatalf("media.seccomp = false: %v, %v", cmd.Args, cmd.Err)
	}
}

func TestStderrBuffer(t *testing.T) {
	var buf stderrBuffer
	for _, chunk := range []string{"start", strings.Repeat("x", 8192), "end"} {
		n, err := buf.Write([]byte(chunk))
		if err != nil || n != len(chunk) {
			t.Fatalf("short write: %d, %v", n, err)
		}
	}
	if buf.buf.String() != "start"+strings.Repeat("x", 8192-5) {
		t.Fatal("expected only the first 8 KiB")
	}
}

func TestStdoutLimit(t *testing.T) {
	var b stdoutBuffer
	chunk := make([]byte, maxStdout)
	if n, err := b.Write(chunk); n != len(chunk) || err != nil || b.overflow {
		t.Fatal("rejected an exact fit")
	}
	for range 3 {
		if n, err := b.Write(chunk); n != len(chunk) || err != nil || !b.overflow || b.buf.Len() != maxStdout {
			t.Fatal("excess output was not drained and discarded")
		}
	}
}
