package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/store"
)

// heldBody is a request body that is held open: before its last bytes
// (tail of them, at least one) arrive, something happens (a logout, a
// revocation), as it can to a request whose sender takes their time.
type heldBody struct {
	data string
	tail int
	held func()
}

func (b *heldBody) Read(p []byte) (int, error) {
	tail := max(b.tail, 1)
	switch {
	case len(b.data) == 0:
		return 0, io.EOF
	case len(b.data) > tail:
		n := copy(p, b.data[:len(b.data)-tail])
		b.data = b.data[n:]
		return n, nil
	}
	if b.held != nil {
		b.held()
		b.held = nil
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

// hold sends a request like do, with a body during which held happens.
func (c *client) hold(method, target, body string, held func()) *httptest.ResponseRecorder {
	return c.holdTail(method, target, body, 1, held)
}

// holdTail is hold with the last tail bytes of the body held back.
func (c *client) holdTail(method, target, body string, tail int, held func()) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, &heldBody{data: body, tail: tail, held: held})
	req.ContentLength = int64(len(body))
	req.Host = c.host
	if c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.h.h.ServeHTTP(rec, req)
	return rec
}

// token makes an API token of the session c for paths, and a client using it.
func (c *client) token(paths []string, caps ...string) *client {
	c.h.t.Helper()
	rec := c.do("POST", "/api/me/tokens", map[string]any{"name": "t", "paths": paths, "caps": caps})
	expect(c.h.t, rec, 200)
	a := c.h.app()
	a.origin = ""
	a.headers["Authorization"] = "Bearer " + decode[map[string]any](c.h.t, rec)["token"].(string)
	return a
}

// The ways access ends while a request is under way.
type endings struct {
	h *harness
	u *store.User
}

func (e endings) logout() {
	if _, err := e.h.store.DeleteUserSessions(context.Background(), e.u.ID, nil); err != nil {
		e.h.t.Fatal(err)
	}
}

func (e endings) disable() {
	yes := true
	if err := e.h.store.UpdateUser(context.Background(), e.u.ID, store.UserUpdate{Disabled: &yes}); err != nil {
		e.h.t.Fatal(err)
	}
}

func (e endings) ungrant() {
	if err := e.h.store.SetGrants(context.Background(), e.u.ID, nil); err != nil {
		e.h.t.Fatal(err)
	}
}

func (e endings) revokeTokens() {
	list, err := e.h.store.APITokens(context.Background(), e.u.ID)
	if err != nil {
		e.h.t.Fatal(err)
	}
	for _, tk := range list {
		_ = e.h.store.RevokeAPIToken(context.Background(), e.u.ID, tk.ID, time.Now())
	}
}

func (e endings) revokeShares() {
	list, err := e.h.store.Shares(context.Background(), e.u.ID)
	if err != nil {
		e.h.t.Fatal(err)
	}
	for _, sh := range list {
		_ = e.h.store.RevokeShare(context.Background(), sh.ID, time.Now())
	}
}

func exists(root, rel string) bool {
	_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil
}

// A request acts as who it is when its body has arrived, not when its
// headers did: one held open across a logout, a disabled account, a revoked
// token or a removed grant does nothing.
func TestHeldRequestDoesNotOutliveAccess(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	os.MkdirAll(filepath.Join(h.root, "pia"), 0o755)
	end := endings{h, u}
	mkdir := func(c *client, name string, held func()) *httptest.ResponseRecorder {
		c.headers["Content-Type"] = "application/json"
		return c.hold("POST", "/api/files/mkdir", `{"path":"pia","name":"`+name+`"}`, held)
	}

	// Nothing happens meanwhile: the request does what it asks.
	expect(t, mkdir(h.session(u, time.Minute), "kept", func() {}), 200)
	if !exists(h.root, "pia/kept") {
		t.Fatal("the folder was not made")
	}

	cases := []struct {
		name   string
		client func() *client
		held   func()
		status int
	}{
		{"logout", func() *client { return h.session(u, time.Minute) }, end.logout, 401},
		{"disabled", func() *client { return h.session(u, time.Minute) }, end.disable, 401},
		{"grant", func() *client { return h.session(u, time.Minute) }, end.ungrant, 404},
		{"token", func() *client { return h.session(u, time.Minute).token([]string{"pia"}, "upload") }, end.revokeTokens, 401},
		{"token-disabled", func() *client { return h.session(u, time.Minute).token([]string{"pia"}, "upload") }, end.disable, 401},
		{"token-grant", func() *client { return h.session(u, time.Minute).token([]string{"pia"}, "upload") }, end.ungrant, 404},
	}
	for _, tc := range cases {
		// Each from a clean slate: enabled, with the grant.
		no := false
		if err := h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{Disabled: &no}); err != nil {
			t.Fatal(err)
		}
		if err := h.store.SetGrants(context.Background(), u.ID, []store.Grant{{Path: "pia", Permission: "write"}}); err != nil {
			t.Fatal(err)
		}
		rec := mkdir(tc.client(), tc.name, tc.held)
		if rec.Code != tc.status {
			t.Errorf("%s: status %d, want %d (%s)", tc.name, rec.Code, tc.status, rec.Body)
		}
		if exists(h.root, "pia/"+tc.name) {
			t.Errorf("%s: the folder was made after access had ended", tc.name)
		}
	}
}

// An admin who is being demoted cannot undo it with a request held open
// from before.
func TestHeldRequestCannotUndoDemotion(t *testing.T) {
	h := newHarness(t)
	h.user("root", "admin")
	a := h.user("mallory", "admin")
	c := h.login("mallory")
	c.headers["Content-Type"] = "application/json"
	role := "user"
	demote := func() {
		if err := h.store.UpdateUser(context.Background(), a.ID, store.UserUpdate{Role: &role}); err != nil {
			t.Fatal(err)
		}
	}
	rec := c.hold("PATCH", "/api/admin/users/"+itoa(a.ID), `{"role":"admin"}`, demote)
	expect(t, rec, 403)
	if got, _ := h.store.UserByID(context.Background(), a.ID); got.Role != "user" {
		t.Fatalf("role is %q: the demotion was undone", got.Role)
	}
	// The same with the sessions ended, as the admin page does it.
	admin := "admin"
	if err := h.store.UpdateUser(context.Background(), a.ID, store.UserUpdate{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	rec = c.hold("PATCH", "/api/admin/users/"+itoa(a.ID), `{"role":"admin"}`, func() { demote(); endings{h, a}.logout() })
	expect(t, rec, 401)
	if got, _ := h.store.UserByID(context.Background(), a.ID); got.Role != "user" {
		t.Fatalf("role is %q: the demotion was undone", got.Role)
	}
}

// A zip of files chosen in the browser is asked for with a form, which is
// read like any other body before the request is let in.
func TestHeldZipFormDoesNotOutliveSession(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "read"})
	write(t, h.root, "pia/a.txt", "CONTENT")
	c := h.session(u, time.Minute)
	c.headers["Content-Type"] = "application/x-www-form-urlencoded"
	form := url.Values{"paths": {"pia"}}.Encode()
	if rec := c.hold("POST", "/api/files/zip", form, func() {}); rec.Code != 200 || !strings.Contains(rec.Body.String(), "CONTENT") {
		t.Fatalf("zip: %d", rec.Code)
	}
	rec := c.hold("POST", "/api/files/zip", form, endings{h, u}.logout)
	if rec.Code != 401 || strings.Contains(rec.Body.String(), "CONTENT") {
		t.Fatalf("zip after logout: %d", rec.Code)
	}
}

// An upload is stored as who its request acts as when the body is in.
func TestHeldUploadDoesNotOutliveAccess(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	os.MkdirAll(filepath.Join(h.root, "pia"), 0o755)
	end := endings{h, u}
	reset := func() {
		no := false
		if err := h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{Disabled: &no}); err != nil {
			t.Fatal(err)
		}
		if err := h.store.SetGrants(context.Background(), u.ID, []store.Grant{{Path: "pia", Permission: "write"}}); err != nil {
			t.Fatal(err)
		}
	}
	staged := func() []string {
		left, _ := filepath.Glob(filepath.Join(h.root, ".filebrowser", "uploads", "put-*"))
		return left
	}
	inStaging := func() []string {
		left, _ := filepath.Glob(filepath.Join(h.root, ".filebrowser", "uploads", "*"))
		return left
	}
	withToken := func() *client { return h.session(u, time.Minute).token([]string{"pia"}, "upload", "share") }
	withSession := func() *client { return h.session(u, time.Minute) }

	// PUT.
	expect(t, withToken().hold("PUT", "/api/v1/files/pia/kept.txt", "content", func() {}), 201)
	for name, tc := range map[string]struct {
		client func() *client
		held   func()
		status int
	}{
		"token":   {withToken, end.revokeTokens, 401},
		"grant":   {withToken, end.ungrant, 404},
		"disable": {withToken, end.disable, 401},
		"logout":  {withSession, end.logout, 401},
	} {
		reset()
		rec := tc.client().hold("PUT", "/api/v1/files/pia/put-"+name+".txt", "content", tc.held)
		if rec.Code != tc.status {
			t.Errorf("PUT, %s: status %d, want %d (%s)", name, rec.Code, tc.status, rec.Body)
		}
		if exists(h.root, "pia/put-"+name+".txt") {
			t.Errorf("PUT, %s: the file was stored after access had ended", name)
		}
		if left := staged(); len(left) != 0 {
			t.Errorf("PUT, %s: staged files left: %v", name, left)
		}
	}

	// A multipart form, and the link made for it.
	reset()
	const closing = "\r\n--xx--\r\n"
	form := func(c *client, name string, tail int, held func()) *httptest.ResponseRecorder {
		c.headers["Content-Type"] = "multipart/form-data; boundary=xx"
		body := "--xx\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + "\"\r\n\r\ncontent" + closing
		return c.holdTail("POST", "/api/v1/upload?dir=pia&share=1", body, tail, held)
	}
	links := func() int {
		list, _ := h.store.Shares(context.Background(), u.ID)
		return len(list)
	}
	expect(t, form(withToken(), "form-kept.txt", 1, func() {}), 201)
	// Held within the file: it is not stored.
	expect(t, form(withToken(), "form.txt", len(closing)+1, end.revokeTokens), 401)
	if exists(h.root, "pia/form.txt") || len(staged()) != 0 || links() != 1 {
		t.Errorf("form: stored %v, staged %v, %d links (want 1)", exists(h.root, "pia/form.txt"), staged(), links())
	}
	// Held after the file, which is then here in full and stored: but no
	// link to it is made for a token that is no more.
	expect(t, form(withToken(), "form-late.txt", 1, end.revokeTokens), 401)
	if !exists(h.root, "pia/form-late.txt") || links() != 1 {
		t.Errorf("form held at its end: stored %v, %d links (want 1)", exists(h.root, "pia/form-late.txt"), links())
	}

	// tus: the request that brings the last of the file.
	tus := func(c *client, prefix, dir, name string, held func()) *httptest.ResponseRecorder {
		t.Helper()
		c.headers["Tus-Resumable"] = "1.0.0"
		c.headers["Upload-Length"] = "7"
		c.headers["Upload-Metadata"] = tusMeta("filename", name, "dir", dir)
		created := c.do("POST", prefix, []byte{})
		delete(c.headers, "Upload-Length")
		delete(c.headers, "Upload-Metadata")
		expect(t, created, 201)
		loc, _ := url.Parse(created.Header().Get("Location"))
		c.headers["Upload-Offset"] = "0"
		c.headers["Content-Type"] = "application/offset+octet-stream"
		return c.hold("PATCH", loc.Path, "content", held)
	}
	reset()
	expect(t, tus(withSession(), "/api/uploads/", "pia", "tus-kept.txt", func() {}), 204)
	if !exists(h.root, "pia/tus-kept.txt") {
		t.Fatal("tus upload was not stored")
	}
	for name, tc := range map[string]struct {
		client func() *client
		held   func()
		status int
	}{
		"logout":  {withSession, end.logout, 401},
		"disable": {withSession, end.disable, 401},
		"grant":   {withSession, end.ungrant, 403},
		"token":   {withToken, end.revokeTokens, 401},
	} {
		reset()
		rec := tus(tc.client(), "/api/uploads/", "pia", "tus-"+name+".txt", tc.held)
		if rec.Code != tc.status {
			t.Errorf("tus, %s: status %d, want %d (%s)", name, rec.Code, tc.status, rec.Body)
		}
		if exists(h.root, "pia/tus-"+name+".txt") {
			t.Errorf("tus, %s: the file was stored after access had ended", name)
		}
		// What can no longer be finished is not kept (a grant that is gone
		// may come back, so that upload waits like any that is not placed).
		if left := inStaging(); len(left) != 0 && name != "grant" {
			t.Errorf("tus, %s: left in staging: %v", name, left)
		}
		h.srv.uploads.Cleanup(-time.Second)
	}

	// A drop link: revoked, or its owner disabled or without the folder.
	for name, held := range map[string]func(){"revoked": end.revokeShares, "disable": end.disable, "grant": end.ungrant} {
		reset()
		created := decode[map[string]any](t, withSession().do("POST", "/api/shares", map[string]any{"path": "pia", "kind": "upload"}))
		s := h.share()
		s.headers["X-Share-Token"] = strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
		expect(t, tus(s, "/_upload/", "", "drop-kept-"+name+".txt", func() {}), 204)
		rec := tus(s, "/_upload/", "", "drop-"+name+".txt", held)
		if rec.Code != 404 {
			t.Errorf("drop link, %s: status %d, want 404 (%s)", name, rec.Code, rec.Body)
		}
		if !exists(h.root, "pia/drop-kept-"+name+".txt") || exists(h.root, "pia/drop-"+name+".txt") {
			t.Errorf("drop link, %s: stored after the link had ended", name)
		}
		if left := inStaging(); len(left) != 0 {
			t.Errorf("drop link, %s: left in staging: %v", name, left)
		}
	}
}

// The same over a real connection: an upload whose last bytes are held
// back until its token is revoked.
func TestHeldConnectionDoesNotOutliveToken(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	os.MkdirAll(filepath.Join(h.root, "pia"), 0o755)
	tok := h.session(u, time.Minute).token([]string{"pia"}, "upload").headers["Authorization"]
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = h.srv.HTTPServer("")
	ts.Start()
	defer ts.Close()

	put := func(name string, held func()) int {
		t.Helper()
		conn, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		fmt.Fprintf(conn, "PUT /api/v1/files/pia/%s HTTP/1.1\r\nHost: files.test\r\nAuthorization: %s\r\nContent-Length: 10\r\n\r\nhello", name, tok)
		// The request is let in and its body awaited: the upload is being staged.
		for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
			if left, _ := filepath.Glob(filepath.Join(h.root, ".filebrowser", "uploads", "put-*")); len(left) == 1 {
				break
			}
			if time.Since(start) > 10*time.Second {
				t.Fatal("the upload was not started")
			}
		}
		held()
		fmt.Fprint(conn, "world")
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := put("kept.txt", func() {}); code != 201 || !exists(h.root, "pia/kept.txt") {
		t.Fatalf("PUT: %d", code)
	}
	if code := put("late.txt", endings{h, u}.revokeTokens); code != 401 {
		t.Fatalf("PUT finished after its token was revoked: %d", code)
	}
	if exists(h.root, "pia/late.txt") {
		t.Fatal("the file was stored after the token was revoked")
	}
}

// A body that no handler bounds itself does not hold a connection open: the
// server gives every request a time to arrive in (bodyReadTimeout, which
// TestReadTimeoutEndsWithTheBody checks is set; shortened here).
func TestStalledBodyIsCut(t *testing.T) {
	h := newHarness(t)
	hs := h.srv.HTTPServer("")
	hs.ReadTimeout = 300 * time.Millisecond
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = hs
	ts.Start()
	defer ts.Close()
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A policy report (public, read with no deadline of its own) that stops
	// after a few bytes.
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: files.test\r\nContent-Type: application/csp-report\r\nContent-Length: 100\r\n\r\n{\"csp-", cspReportPath)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	start := time.Now()
	if _, err := io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("the connection was still held after %v: %v", time.Since(start), err)
	}
}

// revokingWriter is a download during which something happens: once its
// first bytes have been written.
type revokingWriter struct {
	*httptest.ResponseRecorder
	held func()
}

func (w *revokingWriter) Write(p []byte) (int, error) {
	if w.held != nil {
		w.held()
		w.held = nil
	}
	return w.ResponseRecorder.Write(p)
}

// download answers a GET into a response during which held happens, and
// reports whether the server broke the response off.
func (c *client) download(target string, held func()) (rec *httptest.ResponseRecorder, aborted bool) {
	req := httptest.NewRequest("GET", target, nil)
	req.Host = c.host
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	w := &revokingWriter{ResponseRecorder: httptest.NewRecorder(), held: held}
	defer func() {
		if v := recover(); v != nil {
			if v != http.ErrAbortHandler {
				panic(v)
			}
			aborted = true
		}
	}()
	c.h.h.ServeHTTP(w, req)
	return w.ResponseRecorder, false
}

// A zip is made at the pace of whoever downloads it. It stops when what
// allowed it ends, and reads nothing that it had not reached by then.
func TestZipDoesNotOutliveAccess(t *testing.T) {
	h := newHarness(t)
	h.srv.zipRecheck = 0 // look every time
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	// The walk is in name order: the large file first, so that the zip is
	// under way (and its first bytes sent) before the later ones are reached.
	write(t, h.root, "pia/docs/a.bin", strings.Repeat("a", 256<<10))
	write(t, h.root, "pia/docs/sub/z.txt", "LATER-CONTENT")
	write(t, h.root, "pia/docs/z.txt", "LATER-CONTENT")
	end := endings{h, u}
	reset := func() {
		no := false
		if err := h.store.UpdateUser(context.Background(), u.ID, store.UserUpdate{Disabled: &no}); err != nil {
			t.Fatal(err)
		}
		if err := h.store.SetGrants(context.Background(), u.ID, []store.Grant{{Path: "pia", Permission: "write"}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, rec *httptest.ResponseRecorder, aborted, want bool) {
		t.Helper()
		if aborted != want {
			t.Errorf("%s: broken off = %v, want %v", name, aborted, want)
		}
		if want && rec != nil {
			t.Errorf("%s: answered in full", name)
		}
		if !want && (rec.Code != 200 || strings.Count(rec.Body.String(), "LATER-CONTENT") != 2) {
			t.Errorf("%s: the zip is not whole (%d)", name, rec.Code)
		}
	}
	withSession := func() *client { return h.session(u, time.Minute) }
	withToken := func() *client { return h.session(u, time.Minute).token([]string{"pia/docs"}, "read") }

	// From the app, with a session or a token.
	rec, aborted := withSession().download("/api/files/zip?paths=pia/docs", func() {})
	check("session", rec, aborted, false)
	for name, tc := range map[string]struct {
		client func() *client
		held   func()
	}{
		"logout":         {withSession, end.logout},
		"disable":        {withSession, end.disable},
		"grant":          {withSession, end.ungrant},
		"token":          {withToken, end.revokeTokens},
		"token, disable": {withToken, end.disable},
		"token, grant":   {withToken, end.ungrant},
	} {
		reset()
		rec, aborted := tc.client().download("/api/files/zip?paths=pia/docs", tc.held)
		check(name, rec, aborted, true)
	}
	// A grant that is narrowed, not removed: what is left of it does not
	// cover what the zip was asked for.
	reset()
	rec, aborted = withSession().download("/api/files/zip?paths=pia/docs", func() {
		if err := h.store.SetGrants(context.Background(), u.ID, []store.Grant{{Path: "pia/docs/sub", Permission: "read"}}); err != nil {
			t.Fatal(err)
		}
	})
	check("narrowed grant", rec, aborted, true)

	// Through a share link.
	for name, held := range map[string]func(){"revoked": end.revokeShares, "owner disabled": end.disable, "owner's grant": end.ungrant} {
		reset()
		created := decode[map[string]any](t, withSession().do("POST", "/api/shares", map[string]any{"path": "pia/docs"}))
		link := strings.TrimPrefix(created["url"].(string), shareOrigin)
		rec, aborted := h.share().download(link+"/zip", func() {})
		check("share", rec, aborted, false)
		rec, aborted = h.share().download(link+"/zip", held)
		check("share, "+name, rec, aborted, true)
	}
	// And one that expires while it is being downloaded.
	reset()
	created := decode[map[string]any](t, withSession().do("POST", "/api/shares", map[string]any{"path": "pia/docs", "expires_in": 2}))
	rec, aborted = h.share().download(strings.TrimPrefix(created["url"].(string), shareOrigin)+"/zip", func() { time.Sleep(2100 * time.Millisecond) })
	check("share, expired", rec, aborted, true)

	// How often it looks is bounded: within zipRecheck the last answer holds.
	reset()
	h.srv.zipRecheck = time.Hour
	rec, aborted = withSession().download("/api/files/zip?paths=pia/docs", end.logout)
	check("within the interval", rec, aborted, false)
}

// The deadlines that bound a request's body and a zip's writing are set on
// the connection: over a real one, requests of each kind still go through,
// one after the other on the same connection.
func TestDeadlinesOverARealConnection(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	write(t, h.root, "pia/docs/a.bin", strings.Repeat("a", 4<<20))
	auth := h.session(u, time.Minute).token([]string{"pia"}, "read", "upload").headers["Authorization"]
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = h.srv.HTTPServer("")
	ts.Start()
	defer ts.Close()
	do := func(method, path, body string, headers ...string) (int, string, http.Header) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "files.test"
		req.Header.Set("Authorization", auth)
		for i := 0; i < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		got, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return res.StatusCode, string(got), res.Header
	}
	for range 2 {
		if code, body, _ := do("GET", "/api/files/zip?paths=pia/docs", ""); code != 200 || strings.Count(body, "a") < 4<<20 {
			t.Fatalf("zip: %d, %d bytes", code, len(body))
		}
		if code, body, _ := do("POST", "/api/files/mkdir", `{"path":"pia","name":"new"}`, "Content-Type", "application/json"); code != 200 && code != 409 {
			t.Fatalf("mkdir: %d %s", code, body)
		}
		if code, body, _ := do("PUT", "/api/v1/files/pia/put.bin", strings.Repeat("p", 1<<20)); code != 201 {
			t.Fatalf("PUT: %d %s", code, body)
		}
		code, body, hdr := do("POST", "/api/uploads/", "", "Tus-Resumable", "1.0.0", "Upload-Length", "1048576",
			"Upload-Metadata", tusMeta("filename", "tus.bin", "dir", "pia"))
		if code != 201 {
			t.Fatalf("tus create: %d %s", code, body)
		}
		loc, _ := url.Parse(hdr.Get("Location"))
		if code, body, _ := do("PATCH", loc.Path, strings.Repeat("t", 1<<20), "Tus-Resumable", "1.0.0", "Upload-Offset", "0",
			"Content-Type", "application/offset+octet-stream"); code != 204 {
			t.Fatalf("tus PATCH: %d %s", code, body)
		}
	}
	for _, name := range []string{"put.bin", "put (1).bin", "tus.bin", "tus (1).bin"} {
		if fi, err := os.Stat(filepath.Join(h.root, "pia", name)); err != nil || fi.Size() != 1<<20 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// serveReal answers on a real connection, as the program does, with what
// adjust changes; dial opens a connection to it.
func (h *harness) serveReal(adjust func(*http.Server)) (dial func() net.Conn) {
	h.t.Helper()
	hs := h.srv.HTTPServer("")
	if adjust != nil {
		adjust(hs)
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = hs
	ts.Start()
	h.t.Cleanup(ts.Close)
	return func() net.Conn {
		h.t.Helper()
		conn, err := net.Dial("tcp", ts.Listener.Addr().String())
		if err != nil {
			h.t.Fatal(err)
		}
		h.t.Cleanup(func() { conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		return conn
	}
}

// The time a request has to arrive in is not the time an upload has: that
// may take as long as it needs while its body keeps coming, with a session
// or a token, in one request or resumable, and through a drop link.
func TestUploadOutlastsReadTimeout(t *testing.T) {
	h := newHarness(t)
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	os.MkdirAll(filepath.Join(h.root, "pia"), 0o755)
	const readTimeout = 200 * time.Millisecond
	dial := h.serveReal(func(hs *http.Server) { hs.ReadTimeout = readTimeout })
	// slow sends a request whose body ("helloworld") pauses for several
	// times as long as a request has to arrive.
	slow := func(head string, body [2]string) int {
		t.Helper()
		conn := dial()
		fmt.Fprint(conn, head+body[0])
		time.Sleep(5 * readTimeout)
		fmt.Fprint(conn, body[1])
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%.40q: %v", head, err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	stored := func(rel string) {
		t.Helper()
		if got, _ := os.ReadFile(filepath.Join(h.root, filepath.FromSlash(rel))); string(got) != "helloworld" {
			t.Errorf("%s holds %q", rel, got)
		}
	}
	halves := [2]string{"hello", "world"}
	c := h.session(u, time.Minute).token([]string{"pia"}, "upload")
	auth := "Host: files.test\r\nAuthorization: " + c.headers["Authorization"] + "\r\n"

	if code := slow("PUT /api/v1/files/pia/put.txt HTTP/1.1\r\n"+auth+"Content-Length: 10\r\n\r\n", halves); code != 201 {
		t.Errorf("PUT: %d", code)
	}
	stored("pia/put.txt")

	form := "--xx\r\nContent-Disposition: form-data; name=\"file\"; filename=\"form.txt\"\r\n\r\nhelloworld\r\n--xx--\r\n"
	head := fmt.Sprintf("POST /api/v1/upload?dir=pia HTTP/1.1\r\n%sContent-Type: multipart/form-data; boundary=xx\r\nContent-Length: %d\r\n\r\n", auth, len(form))
	cut := strings.Index(form, "world")
	if code := slow(head, [2]string{form[:cut], form[cut:]}); code != 201 {
		t.Errorf("form: %d", code)
	}
	stored("pia/form.txt")

	// tus: the upload is made in the usual way, its data sent slowly.
	create := func(c *client, prefix, dir, name string) string {
		t.Helper()
		c.headers["Tus-Resumable"] = "1.0.0"
		c.headers["Upload-Length"] = "10"
		c.headers["Upload-Metadata"] = tusMeta("filename", name, "dir", dir)
		created := c.do("POST", prefix, []byte{})
		expect(t, created, 201)
		loc, _ := url.Parse(created.Header().Get("Location"))
		return loc.Path
	}
	const patch = "Tus-Resumable: 1.0.0\r\nUpload-Offset: 0\r\nContent-Type: application/offset+octet-stream\r\nContent-Length: 10\r\n\r\n"
	if code := slow("PATCH "+create(c, "/api/uploads/", "pia", "tus.txt")+" HTTP/1.1\r\n"+auth+patch, halves); code != 204 {
		t.Errorf("tus: %d", code)
	}
	stored("pia/tus.txt")

	made := decode[map[string]any](t, h.session(u, time.Minute).do("POST", "/api/shares", map[string]any{"path": "pia", "kind": "upload"}))
	s := h.share()
	s.headers["X-Share-Token"] = strings.TrimPrefix(made["url"].(string), shareOrigin+"/s/")
	link := "Host: share.test\r\nOrigin: " + shareOrigin + "\r\nX-Share-Token: " + s.headers["X-Share-Token"] + "\r\n"
	if code := slow("PATCH "+create(s, "/_upload/", "", "drop.txt")+" HTTP/1.1\r\n"+link+patch, halves); code != 204 {
		t.Errorf("drop link: %d", code)
	}
	stored("pia/drop.txt")
}

// An upload whose body stands still is ended, and nothing of it is kept.
func TestStalledUploadIsCut(t *testing.T) {
	h := newHarness(t)
	h.srv.bodyStall = 300 * time.Millisecond
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "write"})
	os.MkdirAll(filepath.Join(h.root, "pia"), 0o755)
	auth := h.session(u, time.Minute).token([]string{"pia"}, "upload").headers["Authorization"]
	conn := h.serveReal(nil)()
	fmt.Fprintf(conn, "PUT /api/v1/files/pia/stalled.txt HTTP/1.1\r\nHost: files.test\r\nAuthorization: %s\r\nContent-Length: 10\r\n\r\nhello", auth)
	start := time.Now()
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer after %v: %v", time.Since(start), err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusRequestTimeout || !res.Close {
		t.Errorf("answered %d (connection closed: %v), want 408 and closed", res.StatusCode, res.Close)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("held for %v", time.Since(start))
	}
	if exists(h.root, "pia/stalled.txt") {
		t.Error("the file was stored")
	}
	if left, _ := filepath.Glob(filepath.Join(h.root, ".filebrowser", "uploads", "put-*")); len(left) != 0 {
		t.Errorf("staged files left: %v", left)
	}
}

// A zip whose reader stops taking it is ended: the connection is not held
// for as long as the reader likes.
func TestStalledZipIsCut(t *testing.T) {
	h := newHarness(t)
	h.srv.zipStall = 300 * time.Millisecond
	u := h.user("pia", "user", store.Grant{Path: "pia", Permission: "read"})
	// More than the connection's buffers hold, so that writing has to wait
	// for the reader.
	const size = 64 << 20
	write(t, h.root, "pia/docs/a.txt", "first")
	big, err := os.Create(filepath.Join(h.root, "pia", "docs", "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := big.Truncate(size); err != nil {
		t.Fatal(err)
	}
	big.Close()
	auth := h.session(u, time.Minute).token([]string{"pia"}, "read").headers["Authorization"]
	conn := h.serveReal(nil)()
	fmt.Fprintf(conn, "GET /api/files/zip?paths=pia/docs HTTP/1.1\r\nHost: files.test\r\nAuthorization: %s\r\n\r\n", auth)
	// The download starts, and then its reader takes nothing for a while.
	buf := make([]byte, 1<<10)
	if _, err := io.ReadFull(conn, buf); err != nil || !strings.HasPrefix(string(buf), "HTTP/1.1 200") {
		t.Fatalf("zip: %v, %.20q", err, buf)
	}
	time.Sleep(10 * h.srv.zipStall)
	// By now the server has given up: what is left to read is what was
	// already on its way, not the rest of the file.
	n, _ := io.Copy(io.Discard, conn)
	if n >= size/2 {
		t.Errorf("%d bytes came after the reader had stood still", n)
	}
}
