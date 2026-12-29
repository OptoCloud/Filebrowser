package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filebrowser/internal/store"
	"filebrowser/internal/webhooks"
)

func TestWebhooks(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.srv.hooks.Run(ctx)

	type call struct {
		event, ts, sig string
		body           []byte
	}
	calls := make(chan call, 10)
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		calls <- call{r.Header.Get("X-Fb-Event"), r.Header.Get("X-Fb-Timestamp"), r.Header.Get("X-Fb-Signature"), body}
	}))
	defer recv.Close()
	wait := func() call {
		t.Helper()
		select {
		case c := <-calls:
			return c
		case <-time.After(5 * time.Second):
			t.Fatal("no webhook call")
			return call{}
		}
	}

	admin := h.user("root", "admin")
	plain := h.user("quin", "user", store.Grant{Path: "quin", Permission: "write"})
	os.MkdirAll(filepath.Join(h.root, "quin"), 0o755)
	os.MkdirAll(filepath.Join(h.root, "in", "docs"), 0o755)

	// Only an administrator's hooks may point into the server's own network,
	// and only a fresh session sets one up.
	p := h.session(plain, time.Minute)
	hook := func(url string) map[string]any {
		return map[string]any{"name": "n", "url": url, "events": []string{webhooks.FileUploaded}}
	}
	for _, u := range []string{recv.URL, "https://127.0.0.1/x", "https://10.1.2.3/", "https://[::1]/", "https://169.254.169.254/",
		"http://example.com/", "ftp://example.com/", "https://user:pw@example.com/", "nonsense"} {
		if rec := p.do("POST", "/api/me/webhooks", hook(u)); rec.Code != 400 {
			t.Errorf("user webhook to %s: %d", u, rec.Code)
		}
	}
	expect(t, p.do("POST", "/api/me/webhooks", hook("https://example.com/hook")), 200)
	expect(t, h.session(plain, time.Hour).do("POST", "/api/me/webhooks", hook("https://example.com/hook")), 401)
	expect(t, p.do("POST", "/api/me/webhooks", map[string]any{"name": "n", "url": "https://example.com/", "events": []string{"everything"}}), 400)

	a := h.session(admin, time.Minute)
	req := hook(recv.URL)
	req["path"] = "in"
	rec := a.do("POST", "/api/me/webhooks", req)
	expect(t, rec, 200)
	created := decode[map[string]any](t, rec)
	secret, _ := created["secret"].(string)
	id := itoa(int64(created["webhook"].(map[string]any)["id"].(float64)))
	if secret == "" || created["webhook"].(map[string]any)["secret"] != nil {
		t.Fatalf("created = %v", created)
	}

	// An upload below the hook's path is told, signed; one elsewhere is not.
	r, _ := a.tusUpload("/api/uploads/", "quin", "elsewhere.txt", "x")
	expect(t, r, 204)
	r, _ = a.tusUpload("/api/uploads/", "in/docs", "scan.pdf", "%PDF-1.4")
	expect(t, r, 204)
	c := wait()
	var msg struct {
		Event, Path string
		Data        map[string]any
	}
	if err := json.Unmarshal(c.body, &msg); err != nil {
		t.Fatal(err)
	}
	if c.event != webhooks.FileUploaded || msg.Event != c.event || msg.Path != "in/docs/scan.pdf" || msg.Data["size"] != float64(8) {
		t.Fatalf("call = %s %s", c.event, c.body)
	}
	if want := webhooks.Sign([]byte(secret), c.ts, c.body); c.sig != want || c.ts == "" {
		t.Fatalf("signature %q, want %q", c.sig, want)
	}

	expect(t, a.do("POST", "/api/me/webhooks/"+id+"/test", struct{}{}), 200)
	if c := wait(); c.event != webhooks.Ping {
		t.Fatalf("test sent %s", c.event)
	}
	// Another user cannot test or delete it.
	expect(t, p.do("POST", "/api/me/webhooks/"+id+"/test", struct{}{}), 404)
	expect(t, p.do("DELETE", "/api/me/webhooks/"+id, nil), 404)

	// The outcome is on the hook.
	deadline := time.Now().Add(3 * time.Second)
	for {
		list := decode[[]map[string]any](t, a.do("GET", "/api/me/webhooks", nil))
		if len(list) == 1 && list[0]["last_status"] == float64(200) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("webhooks = %v", list)
		}
		time.Sleep(20 * time.Millisecond)
	}
	expect(t, a.do("DELETE", "/api/me/webhooks/"+id, nil), 200)
	r, _ = a.tusUpload("/api/uploads/", "in/docs", "later.pdf", "%PDF-1.4")
	expect(t, r, 204)
	select {
	case c := <-calls:
		t.Fatalf("a deleted webhook was called: %s", c.body)
	case <-time.After(200 * time.Millisecond):
	}
}

// A recovery that disables an account's webhooks cuts off what an intruder
// set up: the events that still wait for such a hook are not sent to it
// either. That holds for the administrator's reset, which tells the
// dispatcher, and for the command line's, which is another process and
// cannot: a delivery is sent only if its hook still stands when its turn
// comes.
func TestWebhookDisabledInARecoveryIsNotCalled(t *testing.T) {
	for name, reset := range map[string]func(t *testing.T, h *harness, admin, target *store.User){
		"the administrator's reset": func(t *testing.T, h *harness, admin, target *store.User) {
			a := h.sessionBy(admin, time.Minute, "password")
			rev := revoked(t, a.do("POST", "/api/admin/users/"+itoa(target.ID)+"/reset-totp", map[string]bool{"disable_webhooks": true}))
			if rev["webhooks"] != float64(1) {
				t.Fatalf("revoked = %v", rev)
			}
		},
		"the command line's reset": func(t *testing.T, h *harness, _, target *store.User) {
			rv := store.RevokeAccess
			rv.SecondFactors, rv.OIDC, rv.Webhooks = true, true, true
			if _, err := h.store.Recover(context.Background(), target.ID, store.Recovery{Revoke: rv}, time.Now()); err != nil {
				t.Fatal(err)
			}
		},
		"the account disabled": func(t *testing.T, h *harness, _, target *store.User) {
			off := true
			rec := store.Recovery{Update: &store.UserUpdate{Disabled: &off}, Revoke: store.RevokeAccess}
			if _, err := h.store.Recover(context.Background(), target.ID, rec, time.Now()); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.srv.hooks.Run(ctx)
			var calls atomic.Int64
			arrived, answer := make(chan struct{}, 100), make(chan struct{})
			recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				arrived <- struct{}{}
				<-answer
			}))
			defer recv.Close()
			release := sync.OnceFunc(func() { close(answer) })
			defer release()
			admin := h.user("root", "admin")
			// An administrator's, so that the hook may call the test's receiver.
			target := h.user("mia", "admin")
			os.MkdirAll(filepath.Join(h.root, "in"), 0o755)
			m := h.session(target, time.Minute)
			expect(t, m.do("POST", "/api/me/webhooks", map[string]any{"name": "theirs", "url": recv.URL, "events": []string{webhooks.FileUploaded}}), 200)
			const events = 8
			for i := range events {
				rec, _ := m.tusUpload("/api/uploads/", "in", "f"+strconv.Itoa(i)+".txt", "x")
				expect(t, rec, 204)
			}
			// Two calls are out to one hook at a time; the rest wait.
			const out = 2
			for range out {
				select {
				case <-arrived:
				case <-time.After(5 * time.Second):
					t.Fatal("no webhook call")
				}
			}
			time.Sleep(100 * time.Millisecond)
			if n := calls.Load(); n != out {
				t.Fatalf("%d calls out to one hook, want %d", n, out)
			}

			reset(t, h, admin, target)
			release()
			time.Sleep(500 * time.Millisecond)
			if n := calls.Load(); n != out {
				t.Errorf("%d of the %d events that waited were sent after the recovery", n-out, events-out)
			}
		})
	}
}

func TestWebhookAddresses(t *testing.T) {
	for addr, public := range map[string]bool{
		"93.184.216.34:443": true, "[2606:2800:220:1:248:1893:25c8:1946]:443": true,
		"127.0.0.1:80": false, "10.0.0.1:443": false, "192.168.1.5:8000": false, "172.20.0.2:80": false,
		"169.254.169.254:80": false, "100.64.1.1:443": false, "[::1]:443": false, "[fd00::1]:443": false,
		"[fe80::1]:443": false, "[::ffff:10.0.0.1]:443": false,
		// IPv6 that a NAT64 or 6to4 gateway routes to the IPv4 address within.
		"[64:ff9b::a00:1]:443": false, "[64:ff9b::7f00:1]:443": false, "[64:ff9b::5db8:d822]:443": true,
		"[2002:a00:1::1]:443": false, "[2002:5db8:d822::1]:443": true,
		"[64:ff9b:1::a00:1]:443": false, "[2001:0:4136:e378::1]:443": false, "[::a00:1]:443": false,
		"198.18.0.1:443": false, "192.0.0.8:443": false,
	} {
		if err := webhooks.CheckAddress(addr, false); (err == nil) != public {
			t.Errorf("CheckAddress(%s) for a user: %v", addr, err)
		}
		if err := webhooks.CheckAddress(addr, true); err != nil {
			t.Errorf("CheckAddress(%s) for an administrator: %v", addr, err)
		}
	}
	for _, addr := range []string{"0.0.0.0:80", "224.0.0.1:80", "[::]:80"} {
		if webhooks.CheckAddress(addr, true) == nil {
			t.Errorf("CheckAddress(%s) accepted", addr)
		}
	}
}

// A test ping is a call the server makes because a user asked: a user may
// ask only so often, whichever of their hooks it is for, and a hook that was
// disabled for failing is not called again.
func TestWebhookTestIsLimited(t *testing.T) {
	h := newHarness(t) // the dispatcher is not run: pings only wait
	ctx := context.Background()
	hook := map[string]any{"name": "n", "url": "https://example.com/hook", "events": []string{webhooks.FileUploaded}}
	make := func(c *client) string {
		rec := c.do("POST", "/api/me/webhooks", hook)
		expect(t, rec, 200)
		return itoa(int64(decode[map[string]any](t, rec)["webhook"].(map[string]any)["id"].(float64)))
	}
	u := h.session(h.user("quin", "user", store.Grant{Path: "quin", Permission: "write"}), time.Minute)
	first, second := make(u), make(u)
	for i := range hookTests.burst {
		id := first
		if i%2 == 1 {
			id = second
		}
		expect(t, u.do("POST", "/api/me/webhooks/"+id+"/test", struct{}{}), 200)
	}
	for _, id := range []string{first, second} {
		rec := u.do("POST", "/api/me/webhooks/"+id+"/test", struct{}{})
		if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("a ping past the limit: %d", rec.Code)
		}
	}
	// The limit is each user's own.
	other := h.session(h.user("root", "admin"), time.Minute)
	theirs := make(other)
	expect(t, other.do("POST", "/api/me/webhooks/"+theirs+"/test", struct{}{}), 200)

	// Twenty failures in a row disable a hook, and with it its pings.
	id := int64(decode[[]map[string]any](t, other.do("GET", "/api/me/webhooks", nil))[0]["id"].(float64))
	for range 20 {
		if err := h.store.RecordWebhook(ctx, id, time.Now(), 500, "the receiver answered 500", false, 20); err != nil {
			t.Fatal(err)
		}
	}
	if rec := other.do("POST", "/api/me/webhooks/"+theirs+"/test", struct{}{}); rec.Code != 409 {
		t.Fatalf("a ping of a disabled webhook: %d %s", rec.Code, rec.Body.String())
	}
}

// What went wrong with a delivery is shown in kind to a user who is no
// administrator, never as the error, which tells how names resolve from
// where the server stands; also for a row that an earlier version wrote,
// and for one written while its owner was an administrator.
func TestWebhookErrorKindForUsers(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	hook := map[string]any{"name": "n", "url": "https://example.com/hook", "events": []string{webhooks.FileUploaded}}
	plain := h.user("quin", "user", store.Grant{Path: "quin", Permission: "write"})
	admin := h.user("root", "admin")
	lastError := func(u *store.User, text string) any {
		t.Helper()
		c := h.session(u, time.Minute)
		list := decode[[]map[string]any](t, c.do("GET", "/api/me/webhooks", nil))
		if len(list) == 0 {
			expect(t, c.do("POST", "/api/me/webhooks", hook), 200)
			list = decode[[]map[string]any](t, c.do("GET", "/api/me/webhooks", nil))
		}
		if err := h.store.RecordWebhook(ctx, int64(list[0]["id"].(float64)), time.Now(), 0, text, false, 20); err != nil {
			t.Fatal(err)
		}
		return decode[[]map[string]any](t, c.do("GET", "/api/me/webhooks", nil))[0]["last_error"]
	}
	detail := webhooks.FailConnect + ": dial tcp 10.1.2.3:443: connect: connection refused"
	for text, want := range map[string]string{
		"dial tcp 10.1.2.3:443: webhooks to private addresses are for administrators": webhooks.FailOther,
		"dial tcp: lookup nas.internal on 10.0.0.2:53: no such host":                  webhooks.FailOther,
		detail:                      webhooks.FailConnect,
		webhooks.FailAddress:        webhooks.FailAddress,
		"the receiver answered 503": "the receiver answered 503",
	} {
		if got := lastError(plain, text); got != want {
			t.Errorf("a user is shown %q for %q", got, text)
		}
	}
	if got := lastError(admin, detail); got != detail {
		t.Errorf("an administrator is shown %q", got)
	}
}
