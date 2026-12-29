package webhooks

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filebrowser/internal/auth"
	"filebrowser/internal/store"
)

// outcome is what a delivery was recorded as on its hook.
type outcome struct {
	hook   int64
	status int
	text   string
	ok     bool
}

type bench struct {
	t *testing.T
	d *Dispatcher
	// outcomes has every recorded delivery, in order.
	outcomes chan outcome
	secret   []byte
}

// newBench is a dispatcher that records to a channel in place of the
// database; with run false its queues are filled but nothing is sent.
func newBench(t *testing.T, run bool) *bench {
	t.Helper()
	keys, err := auth.NewKeys(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	b := &bench{t: t, d: New(nil, keys), outcomes: make(chan outcome, 10000)}
	b.d.record = func(_ context.Context, hookID int64, _ time.Time, status int, text string, ok bool) error {
		b.outcomes <- outcome{hookID, status, text, ok}
		return nil
	}
	if b.secret, err = keys.Encrypt([]byte("secret"), []byte("webhook")); err != nil {
		t.Fatal(err)
	}
	if run {
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			b.d.loop(ctx)
		}()
		// The test is over when nothing of it runs any more: the next may
		// change the package's times.
		t.Cleanup(func() {
			cancel()
			<-stopped
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
				b.d.mu.Lock()
				out := b.d.inFlight
				b.d.mu.Unlock()
				if out == 0 {
					return
				}
			}
			t.Error("calls still out after the dispatcher was stopped")
		})
	}
	return b
}

func (b *bench) hook(id, user int64, url string) *store.Webhook {
	return &store.Webhook{ID: id, UserID: user, URL: url, Secret: b.secret}
}

// send queues an event for h as an administrator's, who may call the test
// receivers on loopback.
func (b *bench) send(h *store.Webhook) bool {
	return b.d.enqueue(h, true, false, FileUploaded, "a.txt", nil)
}

func (b *bench) outcome() outcome {
	b.t.Helper()
	select {
	case o := <-b.outcomes:
		return o
	case <-time.After(10 * time.Second):
		b.t.Fatal("no delivery was recorded")
		return outcome{}
	}
}

func (b *bench) none(wait time.Duration) {
	b.t.Helper()
	select {
	case o := <-b.outcomes:
		b.t.Fatalf("recorded %+v", o)
	case <-time.After(wait):
	}
}

// set changes one of the package's times for the test.
func set(t *testing.T, v *time.Duration, to time.Duration) {
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

func setRetries(t *testing.T, waits ...time.Duration) {
	old := retryAfter
	retryAfter = waits
	t.Cleanup(func() { retryAfter = old })
}

// receiver answers with what answer returns for the n-th call (from 1).
func receiver(t *testing.T, answer func(n int) int) (*httptest.Server, *atomic.Int64) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(answer(int(calls.Add(1))))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// A user whose receivers do not answer keeps that user's share of the calls
// busy, and fills that user's queue: another user's events still go out at
// once.
func TestSlowReceiverHoldsUpItsOwnUserOnly(t *testing.T) {
	b := newBench(t, true)
	var open, most atomic.Int64
	stall := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := open.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		select {
		case <-stall:
		case <-r.Context().Done():
		}
		open.Add(-1)
	}))
	defer slow.Close()
	defer close(stall)
	fast, calls := receiver(t, func(int) int { return 200 })

	for hook := int64(1); hook <= MaxPerUser; hook++ {
		h := b.hook(hook, 1, slow.URL)
		for range 20 {
			if !b.send(h) {
				t.Fatal("no room in the user's own queue")
			}
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for open.Load() < maxInFlightPerUser && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// Settled: nothing more of this user's is started while these are out.
	time.Sleep(100 * time.Millisecond)
	if n := most.Load(); n != maxInFlightPerUser {
		t.Fatalf("%d calls out for one user, want %d", n, maxInFlightPerUser)
	}

	other := b.hook(100, 2, fast.URL)
	start := time.Now()
	for range 5 {
		if !b.send(other) {
			t.Fatal("no room for another user")
		}
	}
	for range 5 {
		if o := b.outcome(); o.hook != 100 || !o.ok || o.status != 200 {
			t.Fatalf("another user's delivery: %+v", o)
		}
	}
	if took := time.Since(start); took > 2*time.Second || calls.Load() != 5 {
		t.Fatalf("another user's deliveries took %v (%d calls)", took, calls.Load())
	}
}

// One hook has no more than its share of its user's calls, so the user's
// other hooks are not held up by it either.
func TestSlowHookLeavesTheOthersOfItsUser(t *testing.T) {
	b := newBench(t, true)
	stall := make(chan struct{})
	var open atomic.Int64
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		open.Add(1)
		select {
		case <-stall:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(stall)
	fast, _ := receiver(t, func(int) int { return 200 })
	stuck := b.hook(1, 1, slow.URL)
	for range 10 {
		b.send(stuck)
	}
	deadline := time.Now().Add(5 * time.Second)
	for open.Load() < maxInFlightPerHook && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	b.send(b.hook(2, 1, fast.URL))
	if o := b.outcome(); o.hook != 2 || !o.ok {
		t.Fatalf("the user's other hook: %+v", o)
	}
	if n := open.Load(); n != maxInFlightPerHook {
		t.Fatalf("%d calls out to one hook, want %d", n, maxInFlightPerHook)
	}
}

// A user's queue is that user's: when it is full their events are dropped,
// and others still have room.
func TestQueueIsPerUser(t *testing.T) {
	b := newBench(t, false)
	h := b.hook(1, 1, "https://example.com/")
	for i := range maxQueuedPerUser {
		if !b.send(h) {
			t.Fatalf("dropped at %d", i)
		}
	}
	if b.send(h) || b.d.Test(h, false) {
		t.Fatal("queued past the user's share")
	}
	if !b.send(b.hook(2, 2, "https://example.com/")) {
		t.Fatal("no room for another user")
	}
	if b.d.queued != maxQueuedPerUser+1 {
		t.Fatalf("queued = %d", b.d.queued)
	}
}

// A failed delivery waits in the queue to be tried again, holding no call.
func TestRetryWaitsInTheQueue(t *testing.T) {
	setRetries(t, 300*time.Millisecond, 300*time.Millisecond)
	b := newBench(t, true)
	srv, calls := receiver(t, func(n int) int {
		if n < 3 {
			return 503
		}
		return 200
	})
	start := time.Now()
	b.send(b.hook(1, 1, srv.URL))
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	b.d.mu.Lock()
	out, waiting := b.d.inFlight, b.d.queued
	b.d.mu.Unlock()
	if out != 0 || waiting != 1 {
		t.Fatalf("between attempts: %d out, %d waiting", out, waiting)
	}
	if o := b.outcome(); !o.ok || o.status != 200 || calls.Load() != 3 {
		t.Fatalf("outcome %+v after %d calls", o, calls.Load())
	}
	if took := time.Since(start); took < 600*time.Millisecond {
		t.Fatalf("three attempts in %v", took)
	}
	b.none(100 * time.Millisecond)
	b.d.mu.Lock()
	defer b.d.mu.Unlock()
	if len(b.d.users) != 0 || len(b.d.hooks) != 0 || len(b.d.order) != 0 || b.d.queued != 0 || b.d.inFlight != 0 {
		t.Fatalf("left behind: %d users, %d hooks, %d queued, %d out", len(b.d.users), len(b.d.hooks), b.d.queued, b.d.inFlight)
	}
}

// A hook that keeps failing is left alone for a while: what waits for it is
// given up, new events are dropped, and afterwards one call at a time finds
// out whether it works again. A test ping is sent all the same.
func TestCircuitBreaker(t *testing.T) {
	setRetries(t, 10*time.Millisecond, 10*time.Millisecond)
	set(t, &breakFor, 400*time.Millisecond)
	b := newBench(t, true)
	var down atomic.Bool
	down.Store(true)
	srv, calls := receiver(t, func(int) int {
		if down.Load() {
			return 500
		}
		return 204
	})
	h := b.hook(1, 1, srv.URL)

	// Three attempts of one delivery fail: the circuit opens.
	b.send(h)
	if o := b.outcome(); o.ok || o.status != 500 || o.text != "the receiver answered 500" || calls.Load() != breakAfter {
		t.Fatalf("outcome %+v after %d calls", o, calls.Load())
	}
	for range 5 {
		if b.send(h) {
			t.Fatal("an event was queued for a hook that is left alone")
		}
	}
	b.none(100 * time.Millisecond)
	if n := calls.Load(); n != breakAfter {
		t.Fatalf("%d calls while the hook is left alone", n)
	}
	// A ping goes through, and its failure is not tried again.
	if !b.d.Test(h, true) {
		t.Fatal("ping refused")
	}
	if o := b.outcome(); o.ok || calls.Load() != breakAfter+1 {
		t.Fatalf("ping: %+v after %d calls", o, calls.Load())
	}

	// After the wait (doubled by the ping's failure) one call is tried, once.
	time.Sleep(850 * time.Millisecond)
	if !b.send(h) {
		t.Fatal("still left alone after the wait")
	}
	if o := b.outcome(); o.ok || calls.Load() != breakAfter+2 {
		t.Fatalf("after the wait: %+v after %d calls", o, calls.Load())
	}
	b.none(100 * time.Millisecond)

	// When the receiver works again, a ping closes the circuit.
	down.Store(false)
	b.d.Test(h, true)
	if o := b.outcome(); !o.ok || o.status != 204 {
		t.Fatalf("ping of a working receiver: %+v", o)
	}
	if !b.send(h) {
		t.Fatal("left alone though it works again")
	}
	if o := b.outcome(); !o.ok {
		t.Fatalf("after recovery: %+v", o)
	}
}

// When the circuit opens, what waits for the hook is given up; a delivery
// that had been tried is noted as failed, one that had not is only dropped.
func TestCircuitDropsWhatWaits(t *testing.T) {
	setRetries(t, time.Hour, time.Hour)
	b := newBench(t, true)
	srv, calls := receiver(t, func(int) int { return 500 })
	h := b.hook(1, 1, srv.URL)
	for range 20 {
		b.send(h)
	}
	// The circuit opens at the breakAfter-th failure; calls that were out
	// at that moment still end.
	for i := range breakAfter {
		if o := b.outcome(); o.ok || o.status != 500 {
			t.Fatalf("outcome %d: %+v", i, o)
		}
	}
	time.Sleep(200 * time.Millisecond)
	b.d.mu.Lock()
	defer b.d.mu.Unlock()
	n := int(calls.Load())
	if n < breakAfter || n >= breakAfter+maxInFlightPerHook || b.d.queued != 0 || len(b.d.users) != 0 {
		t.Fatalf("%d calls, %d still queued", n, b.d.queued)
	}
	// Each delivery that was tried is noted once, and no other.
	if noted := breakAfter + len(b.outcomes); noted != n {
		t.Fatalf("%d outcomes noted for %d calls", noted, n)
	}
}

// What waits for a hook is not sent once the hook is deleted, and a call
// that was out when it was deleted is not tried again.
func TestForgetDeletedHook(t *testing.T) {
	setRetries(t, 50*time.Millisecond, 50*time.Millisecond)
	b := newBench(t, true)
	var calls atomic.Int64
	arrived, answer := make(chan struct{}, 10), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		arrived <- struct{}{}
		<-answer
		w.WriteHeader(503)
	}))
	defer srv.Close()
	h := b.hook(1, 1, srv.URL)
	for range 10 {
		b.send(h)
	}
	for range maxInFlightPerHook {
		<-arrived
	}
	b.d.Forget(1, 1)
	b.d.mu.Lock()
	waiting := b.d.queued
	b.d.mu.Unlock()
	if waiting != 0 {
		t.Fatalf("%d still wait for a deleted hook", waiting)
	}
	close(answer)
	// The calls that were out end, each noted once, and that is all.
	for range maxInFlightPerHook {
		if o := b.outcome(); o.ok || o.status != 503 {
			t.Fatalf("outcome %+v", o)
		}
	}
	b.none(300 * time.Millisecond)
	b.d.mu.Lock()
	defer b.d.mu.Unlock()
	if n := calls.Load(); n != maxInFlightPerHook || len(b.d.users) != 0 || len(b.d.hooks) != 0 || len(b.d.order) != 0 {
		t.Fatalf("%d calls; left behind: %d users, %d hooks", n, len(b.d.users), len(b.d.hooks))
	}
}

// An answer that comes later than a receiver may take is a failure, and is
// not asked for again.
func TestSlowAnswerFails(t *testing.T) {
	set(t, &slowAfter, 50*time.Millisecond)
	setRetries(t, 10*time.Millisecond, 10*time.Millisecond)
	b := newBench(t, true)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(200 * time.Millisecond)
	}))
	defer srv.Close()
	b.send(b.hook(1, 1, srv.URL))
	if o := b.outcome(); o.ok || o.status != 200 || o.text != FailSlow {
		t.Fatalf("outcome %+v", o)
	}
	b.none(150 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("%d calls", calls.Load())
	}
}

// No attempt takes longer than the timeout, whatever the receiver does.
func TestAttemptTimeout(t *testing.T) {
	set(t, &timeout, 150*time.Millisecond)
	setRetries(t)
	b := newBench(t, true)
	stall := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Headers at once, then a body that never ends.
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		select {
		case <-stall:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(stall)
	start := time.Now()
	b.send(b.hook(1, 1, srv.URL))
	o := b.outcome()
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the attempt took %v", took)
	}
	if o.ok || o.text != FailSlow {
		t.Fatalf("outcome %+v", o)
	}
}

// What a user who is no administrator is told of a failure says nothing of
// the server's network: not the address a name resolved to, nor which
// resolver was asked.
func TestFailureKinds(t *testing.T) {
	setRetries(t)
	b := newBench(t, true)
	srv, calls := receiver(t, func(int) int { return 200 })
	// A user's hook whose name resolves into the server's network: the
	// test receiver on loopback stands in for it.
	h := b.hook(1, 1, srv.URL)
	b.d.enqueue(h, false, false, FileUploaded, "a.txt", nil)
	o := b.outcome()
	if o.ok || o.text != FailAddress || calls.Load() != 0 {
		t.Fatalf("a private address for a user: %+v (%d calls)", o, calls.Load())
	}
	// An administrator's own hook has the error with it; shown to anyone
	// else it is the kind alone.
	closed := httptest.NewServer(http.NotFoundHandler())
	addr := closed.Listener.Addr().String()
	closed.Close()
	b.d.enqueue(b.hook(2, 2, "http://"+addr+"/hook?key=receiver-secret"), true, false, FileUploaded, "a.txt", nil)
	o = b.outcome()
	if o.ok || !strings.HasPrefix(o.text, FailConnect+": ") || !strings.Contains(o.text, addr) || strings.Contains(o.text, "receiver-secret") {
		t.Fatalf("a closed port for an administrator: %+v", o)
	}
	if got := PublicError(o.text); got != FailConnect {
		t.Fatalf("PublicError(%q) = %q", o.text, got)
	}

	op := func(err error) error {
		return &url.Error{Op: "Post", URL: "https://internal.example/hook", Err: &net.OpError{Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.IPv4(10, 1, 2, 3), Port: 443}, Err: err}}
	}
	for want, err := range map[string]error{
		FailAddress: op(errPrivate),
		FailTimeout: op(context.DeadlineExceeded),
		FailTLS:     op(&tls.CertificateVerificationError{Err: errors.New("x509: certificate signed by unknown authority")}),
		FailConnect: op(errors.New("connect: connection refused")),
	} {
		if got := failureOf(err); got != want {
			t.Errorf("failureOf(%v) = %q, want %q", err, got, want)
		}
	}
	dns := &url.Error{Op: "Post", URL: "https://nas.internal/", Err: &net.OpError{Op: "dial", Net: "tcp",
		Err: &net.DNSError{Err: "no such host", Name: "nas.internal", Server: "10.0.0.2:53", IsNotFound: true}}}
	if got := failureOf(dns); got != FailAddress {
		t.Errorf("failureOf(%v) = %q", dns, got)
	}

	for in, want := range map[string]string{
		"":                          "",
		"the receiver answered 503": "the receiver answered 503",
		FailAddress:                 FailAddress,
		FailTimeout:                 FailTimeout,
		FailSlow:                    FailSlow,
		FailConnect + ": dial tcp 10.1.2.3:443: connect: connection refused": FailConnect,
		// Rows from before failures had kinds.
		"dial tcp 10.1.2.3:443: webhooks to private addresses are for administrators": FailOther,
		"dial tcp: lookup nas.internal on 10.0.0.2:53: no such host":                  FailOther,
		"the receiver answered 503 from 10.1.2.3":                                     FailOther,
	} {
		if got := PublicError(in); got != want {
			t.Errorf("PublicError(%q) = %q, want %q", in, got, want)
		}
	}
}

// The users with deliveries waiting are served in turn, however many each has.
func TestUsersAreServedInTurn(t *testing.T) {
	b := newBench(t, false)
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
	}))
	defer srv.Close()
	for i := range 40 {
		b.send(b.hook(1, 1, fmt.Sprintf("%s/1/%d", srv.URL, i)))
	}
	for user := int64(2); user <= 4; user++ {
		b.send(b.hook(user, user, fmt.Sprintf("%s/%d/0", srv.URL, user)))
	}
	// The first round of picks has one delivery of each user.
	now := time.Now()
	b.d.mu.Lock()
	var first []int64
	for range 4 {
		first = append(first, b.d.pick(now).hook.UserID)
	}
	b.d.mu.Unlock()
	if fmt.Sprint(first) != "[1 2 3 4]" {
		t.Fatalf("picked in the order %v", first)
	}
}
