// Package webhooks calls the addresses users have registered when something
// happens to their files.
package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/store"
)

// Events a webhook can take.
const (
	FileUploaded  = "file.uploaded"  // the user (or a token of theirs) uploaded a file
	DropReceived  = "drop.received"  // someone uploaded through one of the user's drop links
	ShareCreated  = "share.created"  // a share link was made
	ShareAccessed = "share.accessed" // a share link was used for a download
	Ping          = "ping"           // sent by the "test" button
)

var Events = []string{FileUploaded, DropReceived, ShareCreated, ShareAccessed}

const (
	// MaxPerUser bounds how many hooks a user can have.
	MaxPerUser = 10
	// maxFailures in a row disable a hook.
	maxFailures = 20

	// How many calls are out at once: in all, for one user and to one hook.
	// A receiver that is slow keeps its own hook's share busy, and with all
	// of a user's hooks that user's, never everyone's.
	maxInFlight        = 16
	maxInFlightPerUser = 4
	maxInFlightPerHook = 2
	// How many deliveries may wait, in all and for one user. More are
	// dropped: a user whose receivers do not keep up loses their own events.
	maxQueued        = 4000
	maxQueuedPerUser = 500
	// breakAfter failed attempts in a row stop the calls to a hook for a
	// while (see endpoint).
	breakAfter = 3
)

// Times; variables for the tests.
var (
	// timeout is the time one attempt may take in all.
	timeout = 10 * time.Second
	// slowAfter is how long a receiver may take to answer. An answer later
	// than this is a failure, though not one to try again: a receiver that
	// answers just inside the timeout would otherwise hold its calls open
	// for as long as it liked without ever failing.
	slowAfter = 5 * time.Second
	// retryAfter are the waits before the second and third attempt.
	retryAfter = []time.Duration{5 * time.Second, 30 * time.Second}
	// breakFor is how long a hook is left alone when it has failed
	// breakAfter times in a row; the time doubles with every failure after
	// that, up to breakMax.
	breakFor = 30 * time.Second
	breakMax = 15 * time.Minute
	// forgetAfter this long without a call, a hook's failures are forgotten.
	forgetAfter = time.Hour
)

// What went wrong with a delivery, as a hook's owner is told. The error
// itself is not for them: it names the addresses a name resolved to and the
// resolver that was asked, which is the server's view of its own network.
// It goes to the server's log, and to an administrator's own hooks.
const (
	// FailAddress is both a name that does not resolve and an address that
	// is refused, so that it does not tell which names exist inside.
	FailAddress = "the address was not found or is not allowed"
	FailTimeout = "the receiver did not answer in time"
	FailSlow    = "the receiver took too long to answer"
	FailTLS     = "no secure connection to the receiver"
	FailConnect = "could not connect to the receiver"
	FailOther   = "delivery failed"
)

var failures = []string{FailAddress, FailTimeout, FailSlow, FailTLS, FailConnect, FailOther}

// failStatus is the failure of a receiver that answered, but not with success.
func failStatus(status int) string { return fmt.Sprintf("the receiver answered %d", status) }

var failStatusText = regexp.MustCompile(`^the receiver answered \d{3}$`)

// PublicError is what of a hook's stored last error someone who is not an
// administrator may see: the kind of failure, without the detail an
// administrator's hook has with it or a row from before there were kinds.
func PublicError(lastError string) string {
	if lastError == "" || failStatusText.MatchString(lastError) {
		return lastError
	}
	for _, f := range failures {
		if lastError == f || strings.HasPrefix(lastError, f+": ") {
			return f
		}
	}
	return FailOther
}

type delivery struct {
	hook    *store.Webhook
	private bool
	// probe marks a test ping: asked for by the owner, so it is sent even
	// while the hook is being left alone, and is not tried again.
	probe bool
	body  []byte
	event string
	id    string

	// attempts made, and when the next may be.
	attempts  int
	notBefore time.Time
	// How the last attempt went ("" is delivered).
	status  int
	failure string
	detail  error
}

// userQueue is what waits and what is out for one user.
type userQueue struct {
	queue    []*delivery
	inFlight int
}

// endpoint is how a hook has been doing lately: a circuit breaker. After
// breakAfter failed attempts in a row the hook is left alone until
// openUntil; events for it are dropped meanwhile. Then one call is let
// through at a time, and a success closes the circuit again.
type endpoint struct {
	inFlight  int
	strikes   int
	openUntil time.Time
	last      time.Time // the last attempt's end
	// gone marks a hook that was deleted while a call to it was out.
	gone bool
}

// admits reports whether dl may be sent to the hook now.
func (e *endpoint) admits(dl *delivery, now time.Time) bool {
	if e.strikes >= breakAfter {
		return (dl.probe || !now.Before(e.openUntil)) && e.inFlight == 0
	}
	return e.inFlight < maxInFlightPerHook
}

// Dispatcher delivers events. Emit never blocks: deliveries wait in bounded
// queues, one per user, and are dropped (and logged) when theirs is full
// rather than hold up the request that caused them. The users are served in
// turn, each with a bounded number of calls out at once, so that a receiver
// that is slow or dead delays the events of its own user only; and a
// delivery waiting to be tried again waits in the queue, not in a call.
type Dispatcher struct {
	Store *store.Store
	Keys  *auth.Keys

	// public and private are the clients of hooks that may not and may
	// reach private addresses. They are apart so that a connection one opened
	// is never reused by the other: the address is checked when dialing.
	public, private *http.Client
	// record notes a delivery's outcome on its hook.
	record func(ctx context.Context, hookID int64, at time.Time, status int, errText string, ok bool) error

	mu    sync.Mutex
	users map[int64]*userQueue
	// order is the users in users, the one served longest ago first.
	order []int64
	// hooks has the hooks with calls out or failures remembered.
	hooks            map[int64]*endpoint
	queued, inFlight int
	lastGC           time.Time
	// wake tells Run that something may have become deliverable.
	wake chan struct{}
}

func New(st *store.Store, keys *auth.Keys) *Dispatcher {
	d := &Dispatcher{Store: st, Keys: keys, public: newClient(false), private: newClient(true),
		users: map[int64]*userQueue{}, hooks: map[int64]*endpoint{}, wake: make(chan struct{}, 1)}
	d.record = func(ctx context.Context, hookID int64, at time.Time, status int, errText string, ok bool) error {
		return st.RecordWebhook(ctx, hookID, at, status, errText, ok, maxFailures)
	}
	return d
}

func newClient(private bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	// The check is on the address being connected to, after the name was
	// resolved, so a name cannot be pointed somewhere else between a check
	// and the connection.
	dialer.ControlContext = func(_ context.Context, _, address string, _ syscall.RawConn) error {
		return CheckAddress(address, private)
	}
	return &http.Client{
		// Every attempt has its own deadline (see post).
		Transport: &http.Transport{
			DialContext: dialer.DialContext, Proxy: nil, MaxIdleConns: 10, IdleConnTimeout: time.Minute,
			TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		},
		// A redirect could lead where the address check would not have let the hook point.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Prefixes of IPv6 addresses that carry an IPv4 address in their last 32
// bits (NAT64) or in bits 16 to 48 (6to4), which a gateway may route to that
// IPv4 address; and others that translate to IPv4 in ways not worth decoding.
var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour = netip.MustParsePrefix("2002::/16")
	opaque    = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
		netip.MustParsePrefix("2001::/32"),      // Teredo
		netip.MustParsePrefix("::/96"),          // IPv4-compatible (deprecated)
	}
	reserved4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
)

// CheckAddress reports whether a webhook may connect to address (ip:port).
// Only an administrator's hooks may reach private, loopback and link-local
// addresses: those are the server's own network, which other users must not
// be able to make it call into.
func CheckAddress(address string, private bool) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	a := ap.Addr().Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return errAddress
	}
	if private {
		return nil
	}
	if !public(a) {
		return errPrivate
	}
	return nil
}

// Why CheckAddress refuses an address.
var (
	errAddress = errors.New("address not allowed")
	errPrivate = errors.New("webhooks to private addresses are for administrators")
)

// public reports whether a is outside the server's own network, also when
// it is an IPv6 address that stands for an IPv4 one.
func public(a netip.Addr) bool {
	b := a.As16()
	switch {
	case a.Is4():
		for _, p := range reserved4 {
			if p.Contains(a) {
				return false
			}
		}
	case nat64.Contains(a):
		return public(netip.AddrFrom4([4]byte(b[12:16])))
	case sixToFour.Contains(a):
		return public(netip.AddrFrom4([4]byte(b[2:6])))
	default:
		for _, p := range opaque {
			if p.Contains(a) {
				return false
			}
		}
	}
	return !a.IsLoopback() && !a.IsPrivate() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !a.IsMulticast()
}

// CheckURL validates the address of a new webhook.
func CheckURL(raw string, private bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || len(raw) > 2000 {
		return errors.New("a webhook address is an http(s) URL")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !private) {
		return errors.New("a webhook address must use https")
	}
	// A literal address is checked now; a name when it is connected to.
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		return CheckAddress(netip.AddrPortFrom(a, 443).String(), private)
	}
	return nil
}

// Run delivers queued events until ctx is done.
func (d *Dispatcher) Run(ctx context.Context) { go d.loop(ctx) }

// loop starts what may be sent whenever something changed or came due.
func (d *Dispatcher) loop(ctx context.Context) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for ctx.Err() == nil {
		timer.Reset(d.dispatch(ctx))
		select {
		case <-ctx.Done():
		case <-d.wake:
		case <-timer.C:
		}
	}
}

// nudge has Run look at the queues again.
func (d *Dispatcher) nudge() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// dispatch starts every call that may start now, and returns how long it
// is until time alone lets another start.
func (d *Dispatcher) dispatch(ctx context.Context) time.Duration {
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for d.inFlight < maxInFlight {
		dl := d.pick(now)
		if dl == nil {
			break
		}
		go d.attempt(ctx, dl)
	}
	if now.Sub(d.lastGC) > time.Minute {
		d.lastGC = now
		for id, e := range d.hooks {
			if e.inFlight == 0 && now.Sub(e.last) > forgetAfter {
				delete(d.hooks, id)
			}
		}
	}
	// What is due and was not picked waits for a call to end, which nudges.
	next := time.Minute
	for _, u := range d.users {
		for _, dl := range u.queue {
			at := dl.notBefore
			if e := d.hooks[dl.hook.ID]; e != nil && !dl.probe && e.openUntil.After(at) {
				at = e.openUntil
			}
			if wait := at.Sub(now); wait > 0 && wait < next {
				next = wait
			}
		}
	}
	return next
}

// pick takes the next delivery to send from the queues, or returns nil: the
// first that may go of the user who was served longest ago and has one.
// Called with d.mu held.
func (d *Dispatcher) pick(now time.Time) *delivery {
	for i, uid := range d.order {
		u := d.users[uid]
		if u.inFlight >= maxInFlightPerUser {
			continue
		}
		for j, dl := range u.queue {
			if dl.notBefore.After(now) {
				continue
			}
			e := d.hooks[dl.hook.ID]
			if e == nil {
				e = &endpoint{}
				d.hooks[dl.hook.ID] = e
			} else if !e.admits(dl, now) {
				continue
			}
			u.queue = slices.Delete(u.queue, j, j+1)
			d.queued--
			u.inFlight++
			e.inFlight++
			d.inFlight++
			d.order = append(slices.Delete(d.order, i, i+1), uid)
			return dl
		}
	}
	return nil
}

// Emit queues event for the hooks of userID that take it and whose path the
// file is under. path is relative to files_root; data is event-specific.
func (d *Dispatcher) Emit(ctx context.Context, userID int64, event, path string, data any) {
	ctx = context.WithoutCancel(ctx)
	hooks, err := d.Store.WebhooksFor(ctx, userID, event)
	if err != nil || len(hooks) == 0 {
		if err != nil {
			slog.Error("webhooks", "err", err)
		}
		return
	}
	user, err := d.Store.UserByID(ctx, userID)
	if err != nil || user.Disabled {
		return
	}
	for _, h := range hooks {
		if !files.Within(path, h.Path) {
			continue
		}
		d.enqueue(h, user.IsAdmin(), false, event, path, data)
	}
}

// Test queues a ping for one hook, and reports whether there was room for it.
func (d *Dispatcher) Test(h *store.Webhook, admin bool) bool {
	return d.enqueue(h, admin, true, Ping, "", nil)
}

func (d *Dispatcher) enqueue(h *store.Webhook, admin, probe bool, event, path string, data any) bool {
	id := auth.NewToken(12)
	body, err := json.Marshal(map[string]any{"id": id, "event": event, "time": time.Now().UTC().Format(time.RFC3339),
		"path": path, "data": data})
	if err != nil {
		return false
	}
	dl := &delivery{hook: h, private: admin, probe: probe, body: body, event: event, id: id}
	now := time.Now()
	d.mu.Lock()
	u := d.users[h.UserID]
	e := d.hooks[h.ID]
	switch {
	case !probe && e != nil && e.strikes >= breakAfter && now.Before(e.openUntil):
		d.mu.Unlock()
		// Said when the hook began to be left alone, not for every event.
		slog.Debug("webhook failing, event dropped", "webhook", h.ID, "user", h.UserID, "event", event)
		return false
	case d.queued >= maxQueued || (u != nil && len(u.queue) >= maxQueuedPerUser):
		d.mu.Unlock()
		slog.Warn("webhook queue full, event dropped", "webhook", h.ID, "user", h.UserID, "event", event)
		return false
	}
	if u == nil {
		u = &userQueue{}
		d.users[h.UserID] = u
		d.order = append(d.order, h.UserID)
	}
	u.queue = append(u.queue, dl)
	d.queued++
	d.mu.Unlock()
	d.nudge()
	return true
}

// Forget gives up what waits for a hook that was deleted, so that it is not
// called once it is gone. A call that is out ends as it would have.
func (d *Dispatcher) Forget(userID, hookID int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if u := d.users[userID]; u != nil {
		n := len(u.queue)
		u.queue = slices.DeleteFunc(u.queue, func(q *delivery) bool { return q.hook.ID == hookID })
		d.queued -= n - len(u.queue)
		d.leave(userID, u)
	}
	if e := d.hooks[hookID]; e != nil {
		// A call that is out still needs it, and is not tried again.
		e.gone = true
		if e.inFlight == 0 {
			delete(d.hooks, hookID)
		}
	}
}

// leave drops a user who has nothing waiting and nothing out. Called with
// d.mu held.
func (d *Dispatcher) leave(userID int64, u *userQueue) {
	if u.inFlight == 0 && len(u.queue) == 0 {
		delete(d.users, userID)
		d.order = slices.DeleteFunc(d.order, func(id int64) bool { return id == userID })
	}
}

// How an attempt ended.
type result int

const (
	delivered   result = iota
	failed             // and tried again, if it has not been too often
	failedFinal        // and not tried again
	unsent             // not sent, or not to its end, for nothing the receiver did
)

// attempt makes one call for dl, which pick took from the queue, and
// settles what follows from how it went.
func (d *Dispatcher) attempt(ctx context.Context, dl *delivery) {
	defer d.nudge()
	dl.attempts++
	secret, err := d.Keys.Decrypt(dl.hook.Secret, []byte("webhook"))
	if err != nil {
		slog.Error("webhook secret", "webhook", dl.hook.ID, "err", err)
		d.settle(dl, unsent, time.Now())
		return
	}
	dl.status, dl.failure, dl.detail = d.post(ctx, dl, secret)
	now := time.Now()
	res := delivered
	switch {
	case ctx.Err() != nil:
		// The server is stopping.
		d.settle(dl, unsent, now)
		return
	case dl.failure == FailSlow:
		// An answer that came too late is not asked for again: it did come.
		res = failedFinal
	case dl.failure != "":
		res = failed
	}
	if res != delivered {
		slog.Info("webhook delivery failed", "webhook", dl.hook.ID, "user", dl.hook.UserID, "event", dl.event,
			"attempt", dl.attempts, "status", dl.status, "reason", dl.failure, "err", dl.detail)
	}
	again, dropped := d.settle(dl, res, now)
	if again {
		return
	}
	d.note(ctx, dl, now)
	for _, q := range dropped {
		// One that was never sent has no outcome to note.
		if q.attempts > 0 {
			d.note(ctx, q, now)
		}
	}
}

// settle takes the end of dl's attempt into account: the call is no longer
// out, the hook has succeeded or failed once more, and dl, if it failed and
// may be tried again, is back in the queue, which again reports. When the
// failure makes the hook one to leave alone, what waits for the hook is
// given up and returned as dropped.
func (d *Dispatcher) settle(dl *delivery, res result, now time.Time) (again bool, dropped []*delivery) {
	d.mu.Lock()
	defer d.mu.Unlock()
	uid, hid := dl.hook.UserID, dl.hook.ID
	u, e := d.users[uid], d.hooks[hid]
	u.inFlight--
	e.inFlight--
	d.inFlight--
	e.last = now
	switch res {
	case delivered:
		e.strikes, e.openUntil = 0, time.Time{}
	case failed, failedFinal:
		e.strikes++
		if e.strikes >= breakAfter {
			wait := breakFor << min(e.strikes-breakAfter, 16)
			if wait > breakMax || wait <= 0 {
				wait = breakMax
			}
			e.openUntil = now.Add(wait)
			u.queue = slices.DeleteFunc(u.queue, func(q *delivery) bool {
				if q.hook.ID != hid || q.probe {
					return false
				}
				dropped = append(dropped, q)
				return true
			})
			d.queued -= len(dropped)
			slog.Warn("webhook keeps failing, left alone for a while", "webhook", hid, "user", uid,
				"failures", e.strikes, "for", wait.String(), "dropped", len(dropped))
		} else if res == failed && !dl.probe && !e.gone && dl.attempts <= len(retryAfter) {
			dl.notBefore = now.Add(retryAfter[dl.attempts-1])
			u.queue = append(u.queue, dl)
			d.queued++
			again = true
		}
	}
	if e.inFlight == 0 && (e.strikes == 0 || e.gone) {
		delete(d.hooks, hid)
	}
	d.leave(uid, u)
	return again, dropped
}

// note records how dl ended on its hook.
func (d *Dispatcher) note(ctx context.Context, dl *delivery, at time.Time) {
	text := dl.failure
	if dl.private && dl.detail != nil {
		// An administrator's hook may point into the server's own network,
		// and its owner may know what the server saw there.
		text += ": " + dl.detail.Error()
		if len(text) > 300 {
			text = strings.ToValidUTF8(text[:300], "")
		}
	}
	if err := d.record(context.WithoutCancel(ctx), dl.hook.ID, at, dl.status, text, dl.failure == ""); err != nil {
		slog.Error("webhook record", "err", err)
	}
}

// Sign is the signature of a delivery: HMAC-SHA256 over "<timestamp>.<body>"
// with the hook's secret, so a receiver can tell the call is the server's
// and how old it is.
func Sign(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// post makes one call, and returns the receiver's status and what went
// wrong: the kind of failure ("" when it was delivered) and, for one that
// has it, the error behind it.
func (d *Dispatcher) post(ctx context.Context, dl *delivery, secret []byte) (status int, failure string, detail error) {
	// The deadline is the attempt's own and covers all of it, the answer's
	// body too, so that no receiver holds a call for longer.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dl.hook.URL, bytes.NewReader(dl.body))
	if err != nil {
		return 0, FailAddress, errors.New("not an address")
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "filebrowser-webhook")
	req.Header.Set("X-Fb-Event", dl.event)
	req.Header.Set("X-Fb-Delivery", dl.id)
	req.Header.Set("X-Fb-Timestamp", ts)
	req.Header.Set("X-Fb-Signature", Sign(secret, ts, dl.body))
	client := d.public
	if dl.private {
		client = d.private
	}
	res, err := client.Do(req)
	if err != nil {
		// Without the address: it is the hook's own, and may hold a secret of the receiver.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, failureOf(err), err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
	switch {
	case res.StatusCode < 200 || res.StatusCode > 299:
		return res.StatusCode, failStatus(res.StatusCode), nil
	case time.Since(start) > slowAfter || ctx.Err() != nil:
		// Also an answer whose body did not end before the deadline.
		return res.StatusCode, FailSlow, nil
	}
	return res.StatusCode, "", nil
}

// failureOf is the kind of failure a call's error is.
func failureOf(err error) string {
	var (
		dns     *net.DNSError
		timeout net.Error
		cert    *tls.CertificateVerificationError
		record  tls.RecordHeaderError
		alert   tls.AlertError
	)
	switch {
	case errors.Is(err, errPrivate), errors.Is(err, errAddress), errors.As(err, &dns):
		return FailAddress
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return FailTimeout
	case errors.As(err, &cert), errors.As(err, &record), errors.As(err, &alert):
		return FailTLS
	}
	return FailConnect
}
