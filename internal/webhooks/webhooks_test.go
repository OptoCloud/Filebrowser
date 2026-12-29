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
	"filebrowser/internal/store/storetest"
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
	// Nothing changes between a delivery being queued and being sent, unless
	// a test says so.
	b.d.current = func(_ context.Context, dl *delivery) (*store.Webhook, bool, error) {
		return dl.hook, dl.private, nil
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

// state is what the dispatcher holds: the deliveries waiting, the calls out,
// and the users and hooks it remembers.
func (b *bench) state() (queued, out, users, hooks int) {
	b.d.mu.Lock()
	defer b.d.mu.Unlock()
	return b.d.queued, b.d.inFlight, len(b.d.users), len(b.d.hooks)
}

// until waits for what the dispatcher is about to do.
func (b *bench) until(what string, ok func() bool) {
	b.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			b.t.Fatalf("timed out waiting for %s", what)
		}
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

// A hook whose deliveries keep failing is left alone for a while: what waits
// for it is given up, new events are dropped, and afterwards one call at a
// time finds out whether it works again. A test ping is sent all the same.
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
	tries := int64(1 + len(retryAfter))

	// A delivery that fails all its attempts is one failure, not three: the
	// hook is still called.
	b.send(h)
	if o := b.outcome(); o.ok || o.status != 500 || o.text != "the receiver answered 500" || calls.Load() != tries {
		t.Fatalf("outcome %+v after %d calls", o, calls.Load())
	}
	// The circuit opens when breakAfter deliveries in a row have failed so.
	for range breakAfter - 1 {
		if !b.send(h) {
			t.Fatal("left alone before enough deliveries had failed")
		}
	}
	for range breakAfter - 1 {
		if o := b.outcome(); o.ok || o.status != 500 {
			t.Fatalf("outcome %+v", o)
		}
	}
	sent := breakAfter * tries
	if n := calls.Load(); n != sent {
		t.Fatalf("%d calls for %d deliveries that failed, want %d", n, breakAfter, sent)
	}
	for range 5 {
		if b.send(h) {
			t.Fatal("an event was queued for a hook that is left alone")
		}
	}
	b.none(100 * time.Millisecond)
	if n := calls.Load(); n != sent {
		t.Fatalf("%d calls while the hook is left alone", n-sent)
	}
	// A ping goes through, and its failure is not tried again.
	if !b.d.Test(h, true) {
		t.Fatal("ping refused")
	}
	if o := b.outcome(); o.ok || calls.Load() != sent+1 {
		t.Fatalf("ping: %+v after %d calls", o, calls.Load())
	}

	// After the wait (doubled by the ping's failure) one call is tried, once.
	time.Sleep(850 * time.Millisecond)
	if !b.send(h) {
		t.Fatal("still left alone after the wait")
	}
	if o := b.outcome(); o.ok || calls.Load() != sent+2 {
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
// that had been tried is noted as failed (see TestCircuitNotesWhatWasTried),
// one that had not is only dropped.
func TestCircuitDropsWhatWaits(t *testing.T) {
	setRetries(t) // every failure is for good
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

// The deliveries that wait to be tried again when the circuit opens have
// failed: each is noted on the hook, once.
func TestCircuitNotesWhatWasTried(t *testing.T) {
	setRetries(t, time.Hour)
	b := newBench(t, true)
	srv, calls := receiver(t, func(int) int { return 500 })
	h := b.hook(1, 1, srv.URL)
	const waiting = 5
	for range waiting {
		b.send(h)
	}
	// Each has failed once and waits for its second attempt. That is no
	// failure of the hook's yet.
	b.until("the first attempts", func() bool {
		queued, out, _, _ := b.state()
		return calls.Load() == waiting && queued == waiting && out == 0
	})
	b.none(50 * time.Millisecond)
	b.d.mu.Lock()
	e := b.d.hooks[1]
	b.d.mu.Unlock()
	if e != nil {
		t.Fatalf("%d failures held against the hook for attempts that are tried again", e.strikes)
	}
	// Pings are not tried again: breakAfter of them open the circuit.
	for range breakAfter {
		if !b.d.Test(h, true) {
			t.Fatal("ping refused")
		}
	}
	for i := range breakAfter + waiting {
		if o := b.outcome(); o.ok || o.status != 500 || o.text != "the receiver answered 500" {
			t.Fatalf("outcome %d: %+v", i, o)
		}
	}
	b.none(100 * time.Millisecond)
	if queued, out, users, _ := b.state(); calls.Load() != waiting+breakAfter || queued != 0 || out != 0 || users != 0 {
		t.Fatalf("%d calls, %d still queued, %d out", calls.Load(), queued, out)
	}
}

// A receiver that is away for a moment fails a burst of events all at once.
// That is what the retries are for: every event arrives, also one that came
// during the outage, and the hook is not left alone for it.
func TestBurstDuringAShortOutage(t *testing.T) {
	setRetries(t, 300*time.Millisecond, 300*time.Millisecond)
	b := newBench(t, true)
	var down atomic.Bool
	down.Store(true)
	srv, calls := receiver(t, func(int) int {
		if down.Load() {
			return 503
		}
		return 200
	})
	h := b.hook(1, 1, srv.URL)
	const burst = 3 * breakAfter
	for range burst {
		if !b.send(h) {
			t.Fatal("no room for the burst")
		}
	}
	b.until("the burst's first attempts", func() bool {
		queued, out, _, _ := b.state()
		return calls.Load() >= burst && queued == burst && out == 0
	})
	b.d.mu.Lock()
	e := b.d.hooks[1]
	b.d.mu.Unlock()
	if e != nil {
		t.Fatalf("%d failures held against the hook after one failed burst", e.strikes)
	}
	if !b.send(h) {
		t.Fatal("an event during the outage was dropped")
	}
	down.Store(false)
	for i := range burst + 1 {
		if o := b.outcome(); !o.ok || o.status != 200 {
			t.Fatalf("delivery %d: %+v", i, o)
		}
	}
	b.none(100 * time.Millisecond)
	if n := calls.Load(); n < 2*burst+1 {
		t.Fatalf("%d calls for %d events that each failed once", n, burst)
	}
	if !b.send(h) {
		t.Fatal("an event after the outage was dropped")
	}
	if o := b.outcome(); !o.ok {
		t.Fatalf("after the outage: %+v", o)
	}
	if queued, out, users, hooks := b.state(); queued != 0 || users != 0 || hooks != 0 {
		t.Fatalf("left behind: %d queued, %d out, %d users, %d hooks", queued, out, users, hooks)
	}
}

// A delivery that is tried again keeps its place ahead of what has not been
// tried, and waits there until it is due.
func TestRetryKeepsItsPlace(t *testing.T) {
	b := newBench(t, false)
	h := b.hook(1, 1, "https://example.com/")
	for range 4 {
		b.send(h)
	}
	now := time.Now()
	pick := func(at time.Time) *delivery {
		t.Helper()
		b.d.mu.Lock()
		defer b.d.mu.Unlock()
		dl := b.d.pick(at)
		if dl == nil {
			t.Fatal("nothing to send")
		}
		dl.attempts++
		return dl
	}
	first, second := pick(now), pick(now)
	for _, dl := range []*delivery{second, first} {
		if again, dropped := b.d.settle(dl, failed, now); !again || len(dropped) != 0 {
			t.Fatalf("a first failure: again = %v, %d dropped", again, len(dropped))
		}
	}
	b.d.mu.Lock()
	queue := b.d.users[1].queue
	inOrder := len(queue) == 4 && queue[0] == second && queue[1] == first && queue[2].attempts == 0 && queue[3].attempts == 0
	e := b.d.hooks[1]
	b.d.mu.Unlock()
	if !inOrder || e != nil {
		t.Fatalf("queue of %d not in order, or failures held against the hook", len(queue))
	}
	// Not due yet: what has not been tried goes first.
	if dl := pick(now); dl.attempts != 1 {
		t.Fatal("a delivery was tried again before its time")
	}
	// Due: before the last one that has not been tried.
	due := now.Add(retryAfter[0])
	if dl := pick(due); dl != second {
		t.Fatal("a delivery that is due again waits behind what has not been tried")
	}
}

// A receiver that is down is found out in the time a delivery is tried for,
// however much waits for it: the hook's calls are not kept busy until all
// that waits has been tried once.
func TestDeadReceiverBehindALongQueue(t *testing.T) {
	setRetries(t, 20*time.Millisecond, 20*time.Millisecond)
	b := newBench(t, true)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		w.WriteHeader(502)
	}))
	defer srv.Close()
	h := b.hook(1, 1, srv.URL)
	const waiting = 200
	for range waiting {
		b.send(h)
	}
	b.until("the hook to be left alone", func() bool {
		b.d.mu.Lock()
		defer b.d.mu.Unlock()
		e := b.d.hooks[1]
		return e != nil && e.strikes >= breakAfter && b.d.queued == 0 && b.d.inFlight == 0
	})
	// Far fewer calls than one for each delivery.
	if n := calls.Load(); n >= waiting/2 {
		t.Fatalf("%d calls to a dead receiver before it was left alone", n)
	}
	if b.send(h) {
		t.Fatal("an event was queued for a hook that is left alone")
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

// A user's deliveries are all given up at once (the user was disabled or
// deleted, or their hooks were disabled in a recovery): nothing that waits is
// sent, calls that are out are not tried again, and nobody else's are touched.
func TestForgetUser(t *testing.T) {
	setRetries(t, 50*time.Millisecond, 50*time.Millisecond)
	b := newBench(t, true)
	var mine, theirs atomic.Int64
	arrived, answer := make(chan struct{}, 100), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-answer
		if r.URL.Path == "/theirs" {
			theirs.Add(1)
			return
		}
		mine.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	for range 10 {
		b.send(b.hook(1, 1, srv.URL+"/mine"))
		b.send(b.hook(2, 1, srv.URL+"/mine"))
	}
	const others = 3
	for range others {
		b.send(b.hook(3, 2, srv.URL+"/theirs"))
	}
	out := maxInFlightPerUser + maxInFlightPerHook
	for range out {
		<-arrived
	}
	b.d.ForgetUser(1)
	if queued, _, _, _ := b.state(); queued != others-maxInFlightPerHook {
		t.Fatalf("%d deliveries wait after a user's were given up, want the other user's %d", queued, others-maxInFlightPerHook)
	}
	b.d.ForgetUser(4) // nobody the dispatcher knows
	close(answer)
	failed, ok := 0, 0
	for range maxInFlightPerUser + others {
		switch o := b.outcome(); {
		case o.hook == 3 && o.ok:
			ok++
		case o.hook != 3 && !o.ok && o.status == 503:
			failed++
		default:
			t.Fatalf("outcome %+v", o)
		}
	}
	b.none(300 * time.Millisecond)
	if failed != maxInFlightPerUser || ok != others || mine.Load() != maxInFlightPerUser || theirs.Load() != others {
		t.Fatalf("%d of the user's calls ended (%d made), %d of the other's (%d made)", failed, mine.Load(), ok, theirs.Load())
	}
	if queued, out, users, hooks := b.state(); queued != 0 || out != 0 || users != 0 || hooks != 0 {
		t.Fatalf("left behind: %d queued, %d out, %d users, %d hooks", queued, out, users, hooks)
	}
}

// A delivery waits in memory, and its hook may be disabled or deleted
// meanwhile without the dispatcher being told (the command line is another
// process). It is looked up before every call: what waits for a hook that is
// not to be called any more is not sent, and nothing is noted on the hook.
func TestHookDisabledWhileDeliveriesWait(t *testing.T) {
	setRetries(t, 50*time.Millisecond, 50*time.Millisecond)
	b := newBench(t, true)
	var calls, others atomic.Int64
	arrived, answer := make(chan struct{}, 100), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			others.Add(1)
			return
		}
		calls.Add(1)
		arrived <- struct{}{}
		<-answer
		w.WriteHeader(503)
	}))
	defer srv.Close()
	var disabled atomic.Bool
	b.d.current = func(_ context.Context, dl *delivery) (*store.Webhook, bool, error) {
		if dl.hook.ID == 1 && disabled.Load() {
			return nil, false, store.ErrNotFound
		}
		return dl.hook, dl.private, nil
	}
	h, other := b.hook(1, 1, srv.URL), b.hook(2, 1, srv.URL+"/other")
	for range 10 {
		b.send(h)
	}
	for range maxInFlightPerHook {
		<-arrived
	}
	disabled.Store(true)
	close(answer)
	// The calls that were out end as they would have, and no other is
	// made. One that failed before the hook was found disabled waits to be
	// tried again, and is given up when it is asked about then; one that
	// failed after is noted.
	b.until("what waits to be given up", func() bool {
		queued, out, users, hooks := b.state()
		return queued == 0 && out == 0 && users == 0 && hooks == 0
	})
	time.Sleep(300 * time.Millisecond)
	if n := calls.Load(); n != maxInFlightPerHook {
		t.Fatalf("%d calls, want the %d that were out", n, maxInFlightPerHook)
	}
	if n := len(b.outcomes); n > maxInFlightPerHook {
		t.Fatalf("%d outcomes noted for %d calls", n, maxInFlightPerHook)
	}
	for range len(b.outcomes) {
		if o := b.outcome(); o.hook != 1 || o.ok || o.status != 503 {
			t.Fatalf("outcome %+v", o)
		}
	}
	// A ping that was asked for just before goes the same way; the user's
	// other hooks are called as before.
	if !b.d.Test(h, true) || !b.send(other) {
		t.Fatal("no room")
	}
	if o := b.outcome(); o.hook != 2 || !o.ok {
		t.Fatalf("outcome %+v", o)
	}
	b.none(100 * time.Millisecond)
	if n := calls.Load(); n != maxInFlightPerHook || others.Load() != 1 {
		t.Fatalf("%d calls to a disabled hook after it was disabled, %d to the user's other hook", n-maxInFlightPerHook, others.Load())
	}
}

// When the hook cannot be looked up (the database is away) nothing is sent,
// and the delivery is asked about again like a call that failed. That is not
// the receiver's failure: nothing is noted and the hook is not left alone.
func TestLookupFailureIsAskedAgain(t *testing.T) {
	setRetries(t, 20*time.Millisecond, 20*time.Millisecond)
	b := newBench(t, true)
	srv, calls := receiver(t, func(int) int { return 200 })
	var asked, away atomic.Int64
	b.d.current = func(_ context.Context, dl *delivery) (*store.Webhook, bool, error) {
		if asked.Add(1) <= away.Load() {
			return nil, false, errors.New("connection refused")
		}
		return dl.hook, dl.private, nil
	}
	h := b.hook(1, 1, srv.URL)
	// Away for the first two askings: delivered at the third.
	away.Store(2)
	b.send(h)
	if o := b.outcome(); !o.ok || calls.Load() != 1 || asked.Load() != 3 {
		t.Fatalf("outcome %+v after %d calls and %d askings", o, calls.Load(), asked.Load())
	}
	// Away for good: given up after as many askings as a call has attempts.
	away.Store(1 << 30)
	for range 2 * breakAfter {
		b.send(h)
	}
	want := int64(3 + 2*breakAfter*(1+len(retryAfter)))
	b.until("the deliveries to be given up", func() bool {
		queued, out, users, _ := b.state()
		return asked.Load() == want && queued == 0 && out == 0 && users == 0
	})
	b.none(100 * time.Millisecond)
	if _, _, _, hooks := b.state(); calls.Load() != 1 || hooks != 0 {
		t.Fatalf("%d calls, %d hooks with failures remembered", calls.Load(), hooks)
	}
	away.Store(0)
	if !b.send(h) {
		t.Fatal("the hook is left alone for lookups that failed")
	}
	if o := b.outcome(); !o.ok {
		t.Fatalf("after the database is back: %+v", o)
	}
}

// A delivery is sent for the hook and the user as they are when it is sent:
// one that was queued for an administrator who has been demoted since does
// not reach a private address.
func TestDeliveryFollowsWhatTheHookIsNow(t *testing.T) {
	setRetries(t)
	b := newBench(t, true)
	old, oldCalls := receiver(t, func(int) int { return 200 })
	now, nowCalls := receiver(t, func(int) int { return 200 })
	var admin atomic.Bool
	b.d.current = func(_ context.Context, dl *delivery) (*store.Webhook, bool, error) {
		return b.hook(dl.hook.ID, dl.hook.UserID, now.URL), admin.Load(), nil
	}
	b.send(b.hook(1, 1, old.URL)) // queued as an administrator's
	if o := b.outcome(); o.ok || o.text != FailAddress {
		t.Fatalf("a private address for a user who was an administrator: %+v", o)
	}
	admin.Store(true)
	b.send(b.hook(1, 1, old.URL))
	if o := b.outcome(); !o.ok || oldCalls.Load() != 0 || nowCalls.Load() != 1 {
		t.Fatalf("outcome %+v; %d calls to the address queued with, %d to the hook's", o, oldCalls.Load(), nowCalls.Load())
	}
}

// lookup against the database: a hook is called while it and its user stand.
func TestLookup(t *testing.T) {
	st := storetest.New(t)
	ctx := context.Background()
	b := newBench(t, false)
	d := New(st, b.d.Keys)
	admin, err := st.CreateUser(ctx, "ann", "", "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, "bob", "", "user", 0)
	if err != nil {
		t.Fatal(err)
	}
	hook := func(u *store.User) *store.Webhook {
		t.Helper()
		h := &store.Webhook{UserID: u.ID, Name: "n", URL: "https://example.com/", Secret: b.secret, Events: []string{FileUploaded}}
		if err := st.CreateWebhook(ctx, h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	now := func(h *store.Webhook) (*store.Webhook, bool, error) {
		return d.current(ctx, &delivery{hook: h})
	}
	standing := func(h *store.Webhook, wantAdmin bool) {
		t.Helper()
		got, isAdmin, err := now(h)
		if err != nil || got.ID != h.ID || got.URL != h.URL || isAdmin != wantAdmin {
			t.Fatalf("lookup = %+v, %v, %v", got, isAdmin, err)
		}
	}
	ended := func(what string, h *store.Webhook) {
		t.Helper()
		if _, _, err := now(h); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s: lookup = %v", what, err)
		}
	}
	hers, his, his2 := hook(admin), hook(user), hook(user)
	standing(hers, true)
	standing(his, false)
	ended("another user's hook", &store.Webhook{ID: his.ID, UserID: admin.ID})

	// Disabled for failing: that hook alone.
	if err := st.RecordWebhook(ctx, his2.ID, time.Now(), 500, "x", false, 1); err != nil {
		t.Fatal(err)
	}
	ended("a hook disabled for failing", his2)
	standing(his, false)
	// Disabled in a recovery of the account, as `user reset-totp
	// -disable-webhooks` does from another process.
	if _, err := st.Recover(ctx, user.ID, store.Recovery{Revoke: store.Revoke{Webhooks: true}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	ended("a hook disabled in a recovery", his)
	standing(hers, true)
	// The user is disabled, and enabled again.
	off, on := true, false
	if err := st.UpdateUser(ctx, admin.ID, store.UserUpdate{Disabled: &off}); err != nil {
		t.Fatal(err)
	}
	ended("the hook of a disabled user", hers)
	if err := st.UpdateUser(ctx, admin.ID, store.UserUpdate{Disabled: &on}); err != nil {
		t.Fatal(err)
	}
	standing(hers, true)
	// Demoted: still called, but no longer as an administrator's.
	role := "user"
	if err := st.UpdateUser(ctx, admin.ID, store.UserUpdate{Role: &role}); err != nil {
		t.Fatal(err)
	}
	standing(hers, false)
	// Deleted, and deleted with its user.
	if err := st.DeleteWebhook(ctx, admin.ID, hers.ID); err != nil {
		t.Fatal(err)
	}
	ended("a deleted hook", hers)
	if _, err := st.DeleteUser(ctx, user.ID); err != nil {
		t.Fatal(err)
	}
	ended("the hook of a deleted user", his)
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
