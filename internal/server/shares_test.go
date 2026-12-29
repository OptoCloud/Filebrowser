package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/auth"
	"filebrowser/internal/files"
	"filebrowser/internal/store"
)

// F3: Range requests must not bypass share download limits.
func TestShareLimitRangeBypass(t *testing.T) {
	h := newHarness(t)
	h.user("lim", "user", store.Grant{Path: "lim", Permission: "write"})
	write(t, h.root, "lim/f.bin", "0123456789")
	c := h.login("lim")
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "lim/f.bin", "max_downloads": 1}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	first := h.share()
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 200)
	first.headers["Range"] = "bytes=5-"
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 206) // the same browser may resume
	for _, rng := range []string{"bytes=1-", "bytes=-100", "bytes=0-"} {
		other := h.share()
		other.headers["Range"] = rng
		if rec := other.do("GET", "/s/"+token+"/file", nil); rec.Code != http.StatusGone {
			t.Errorf("Range %s from a new browser: %d", rng, rec.Code)
		}
	}
}

// F13/F15: signed links are never cached and carry CORP.
func TestSignedLinkHeaders(t *testing.T) {
	h := newHarness(t)
	h.user("adm", "admin")
	write(t, h.root, "doc.pdf", "%PDF-1.4")
	a := h.login("adm")
	link := decode[map[string]string](t, a.do("POST", "/api/files/preview-url", map[string]string{"path": "doc.pdf"}))["url"]
	rec := h.share().do("GET", strings.TrimPrefix(link, shareOrigin), nil)
	expect(t, rec, 200)
	if rec.Header().Get("Cache-Control") != "private, no-store" || rec.Header().Get("Cross-Origin-Resource-Policy") == "" {
		t.Errorf("headers %v", rec.Header())
	}
}

// A locked share reveals nothing; weak passwords are refused; guessing is
// limited per share as well as per client.
func TestShareLockAndPasswordRules(t *testing.T) {
	h := newHarness(t)
	h.user("eve", "user", store.Grant{Path: "eve", Permission: "write"})
	write(t, h.root, "eve/secret-plans.pdf", "%PDF")
	c := h.login("eve")
	rec := c.do("POST", "/api/shares", map[string]any{"path": "eve/secret-plans.pdf", "password": "1234"})
	expect(t, rec, 400)
	if !strings.Contains(rec.Body.String(), "10 to 256 characters") {
		t.Errorf("weak password error: %s", rec.Body.String())
	}
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "eve/secret-plans.pdf", "password": "long enough pw"}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	info := h.share().do("GET", "/s/"+token+"/api/info", nil)
	if strings.Contains(info.Body.String(), "secret-plans") || strings.Contains(info.Body.String(), "expires") {
		t.Errorf("locked share info leaks metadata: %s", info.Body.String())
	}
	// Guesses from many clients hit the per-share limit.
	var last int
	for i := range 14 {
		s := h.share()
		s.ip = "198.51.100." + strconv.Itoa(i+1)
		last = s.do("POST", "/s/"+token+"/api/unlock", map[string]string{"password": "guess " + strconv.Itoa(i)}).Code
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("distributed guessing not limited per share: last status %d", last)
	}
}

// A share stops working when its file is replaced by another one at the same path.
func TestShareBoundToFileIdentity(t *testing.T) {
	h := newHarness(t)
	h.user("fay", "user", store.Grant{Path: "fay", Permission: "write"})
	write(t, h.root, "fay/report.txt", "original")
	c := h.login("fay")
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "fay/report.txt"}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	expect(t, h.share().do("GET", "/s/"+token+"/api/info", nil), 200)
	expect(t, c.do("POST", "/api/files/delete", map[string]any{"paths": []string{"fay/report.txt"}}), 200)
	write(t, h.root, "fay/report.txt", "something else entirely")
	rec := h.share().do("GET", "/s/"+token+"/file", nil)
	if rec.Code == 200 || strings.Contains(rec.Body.String(), "something else") {
		t.Fatalf("share served the replacement file: %d %q", rec.Code, rec.Body.String())
	}
}

// A signed link is for the file it was made for, not a later one at its path.
func TestSignedLinkBoundToFileIdentity(t *testing.T) {
	h := newHarness(t)
	h.user("ivy", "admin")
	write(t, h.root, "doc.pdf", "%PDF-1.4 original")
	a := h.login("ivy")
	link := decode[map[string]string](t, a.do("POST", "/api/files/preview-url", map[string]string{"path": "doc.pdf"}))["url"]
	path := strings.TrimPrefix(link, shareOrigin)
	expect(t, h.share().do("GET", path, nil), 200)
	// Replaced as an upload does it: a new file renamed over the path.
	write(t, h.root, "new.pdf", "%PDF-1.4 replacement")
	if err := os.Rename(filepath.Join(h.root, "new.pdf"), filepath.Join(h.root, "doc.pdf")); err != nil {
		t.Fatal(err)
	}
	rec := h.share().do("GET", path, nil)
	if rec.Code != 404 || strings.Contains(rec.Body.String(), "replacement") {
		t.Fatalf("signed link served the replacement file: %d %q", rec.Code, rec.Body.String())
	}
}

// A share and a signed link whose file is gone stay dead when a later file at
// the path is given the inode number of the deleted one, as ext4 and XFS do
// at once: the number is not the whole identity.
func TestLinksNotRevivedByRecycledInode(t *testing.T) {
	h := newHarness(t)
	h.user("kai", "admin")
	write(t, h.root, "kai/report.pdf", "%PDF-1.4 original")
	c := h.login("kai")
	share := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "kai/report.pdf"}))
	signed := strings.TrimPrefix(decode[map[string]string](t, c.do("POST", "/api/files/preview-url", map[string]string{"path": "kai/report.pdf"}))["url"], shareOrigin)
	expect(t, h.share().do("GET", share+"/file", nil), 200)
	expect(t, h.share().do("GET", signed, nil), 200)
	inode := func() string {
		id, err := h.srv.files.FS.FileID("kai/report.pdf")
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.SplitN(id, ":", 3)
		return strings.Join(parts[:min(len(parts), 2)], ":")
	}
	was, reused := inode(), false
	// Deleted for good, as a purge of the trash does, and another file made
	// in its place: until one gets the old number, where the filesystem
	// hands numbers out again at all.
	for i := 0; i < 50 && !reused; i++ {
		if err := os.Remove(filepath.Join(h.root, "kai", "report.pdf")); err != nil {
			t.Fatal(err)
		}
		write(t, h.root, "kai/report.pdf", "%PDF-1.4 unshared "+strconv.Itoa(i))
		reused = was != "" && inode() == was
	}
	for _, link := range []string{share + "/file", share + "/api/info", signed} {
		if rec := h.share().do("GET", link, nil); rec.Code != 404 || strings.Contains(rec.Body.String(), "unshared") {
			t.Errorf("%s served the later file (inode number reused: %v): %d %q", link, reused, rec.Code, rec.Body.String())
		}
	}
	if !reused {
		t.Logf("the filesystem did not give the inode number %q to a later file: the links were dead by the number alone", was)
	}
}

// The cookie that lets a browser go on using a download it was counted for
// runs out, so a copy of it is not a pass for as long as the link lasts.
func TestShareCountedCookieExpires(t *testing.T) {
	h := newHarness(t)
	h.user("lea", "admin")
	write(t, h.root, "one.txt", "once")
	a := h.login("lea")
	created := decode[map[string]any](t, a.do("POST", "/api/shares", map[string]any{"path": "one.txt", "max_downloads": 1}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")
	first := h.share()
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 200)
	expect(t, first.do("GET", "/s/"+token+"/file", nil), 200) // the same browser, again
	expect(t, h.share().do("GET", "/s/"+token+"/file", nil), 410)
	var counted *http.Cookie
	for _, c := range first.cookies {
		counted = c
	}
	if counted == nil || time.Until(counted.Expires) > 25*time.Hour {
		t.Fatalf("counted cookie = %+v", counted)
	}
	// A cookie in the old form (no expiry) no longer counts.
	old := h.share()
	sh, _ := h.store.Shares(context.Background(), 0)
	sig := h.srv.keys.Sign("share-counted", []byte(strconv.FormatInt(sh[0].ID, 10)))
	old.cookies[counted.Name] = &http.Cookie{Name: counted.Name, Value: base64.RawURLEncoding.EncodeToString(sig)}
	expect(t, old.do("GET", "/s/"+token+"/file", nil), 410)
}

// bearer is a client that sends an API token, as a script does.
func (h *harness) bearer(tok string) *client {
	a := h.app()
	a.origin = "" // no browser, no Origin
	a.headers["Authorization"] = "Bearer " + tok
	return a
}

// apiToken makes an API token for u in the store, valid for ttl (0: for good).
func (h *harness) apiToken(u *store.User, ttl time.Duration, paths []string, caps ...string) (string, *store.APIToken) {
	h.t.Helper()
	raw := tokenPrefix + auth.NewToken(32)
	tk := &store.APIToken{UserID: u.ID, Name: "test", TokenHash: h.srv.keys.HashToken(raw), Hint: raw[:8], Paths: paths, Caps: caps}
	if ttl > 0 {
		exp := time.Now().Add(ttl)
		tk.ExpiresAt = &exp
	}
	if err := h.store.CreateAPIToken(context.Background(), tk); err != nil {
		h.t.Fatal(err)
	}
	return raw, tk
}

// shareLink is the path on the share origin of the link a create call answered with.
func shareLink(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	expect(t, rec, 200)
	return strings.TrimPrefix(decode[map[string]any](t, rec)["url"].(string), shareOrigin)
}

// A token publishes no more than it may do itself: a drop link takes uploads,
// so the capability to share is not enough to make one.
func TestTokenDropLinkNeedsUpload(t *testing.T) {
	h := newHarness(t)
	u := h.user("nia", "user", store.Grant{Path: "nia", Permission: "write"})
	write(t, h.root, "nia/inbox/a.txt", "a")
	sharer, _ := h.apiToken(u, 0, []string{"nia"}, capShare)
	both, _ := h.apiToken(u, 0, []string{"nia"}, capShare, capUpload)

	rec := h.bearer(sharer).do("POST", "/api/shares", map[string]any{"path": "nia/inbox", "kind": "upload"})
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "token_scope") {
		t.Fatalf("drop link with a share-only token: %d %s", rec.Code, rec.Body.String())
	}
	if list, err := h.store.Shares(context.Background(), u.ID); err != nil || len(list) != 0 {
		t.Fatalf("a refused drop link was stored: %v %v", list, err)
	}
	// What the capability is for still works, and a token that may upload
	// may make a drop link.
	expect(t, h.share().do("GET", shareLink(t, h.bearer(sharer).do("POST", "/api/shares", map[string]any{"path": "nia/inbox/a.txt"}))+"/api/info", nil), 200)
	drop := shareLink(t, h.bearer(both).do("POST", "/api/shares", map[string]any{"path": "nia/inbox", "kind": "upload"}))
	expect(t, h.share().do("GET", drop+"/api/info", nil), 200)
}

// The links a token made are the token's: they end when it is revoked or
// expires, and a link made in a session is no token's.
func TestTokenSharesEndWithToken(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("odo", "user", store.Grant{Path: "odo", Permission: "write"})
	write(t, h.root, "odo/a.txt", "a")
	write(t, h.root, "odo/in/keep", "")
	c := h.session(u, time.Minute)
	raw, tk := h.apiToken(u, 0, []string{"odo"}, capShare, capUpload)
	brief, btk := h.apiToken(u, 3*time.Second, []string{"odo"}, capShare, capUpload)

	down := shareLink(t, h.bearer(raw).do("POST", "/api/shares", map[string]any{"path": "odo/a.txt"}))
	drop := shareLink(t, h.bearer(raw).do("POST", "/api/shares", map[string]any{"path": "odo/in", "kind": "upload"}))
	// The one-request upload that answers with a link ties it too.
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("file", "shot.txt")
	fw.Write([]byte("pixels"))
	mw.Close()
	up := h.bearer(raw)
	up.headers["Content-Type"] = mw.FormDataContentType()
	rec := up.do("POST", "/api/v1/upload?dir=odo&share=1", form.Bytes())
	expect(t, rec, 201)
	shot := strings.TrimPrefix(decode[map[string]any](t, rec)["url"].(string), shareOrigin)
	rec = h.bearer(brief).do("POST", "/api/shares", map[string]any{"path": "odo/a.txt", "expires_in": 3600})
	short := shareLink(t, rec)
	// A link is not said to last longer than the token it ends with.
	made := decode[struct {
		Share struct {
			ExpiresAt time.Time `json:"expires_at"`
		} `json:"share"`
	}](t, rec).Share.ExpiresAt
	if made.IsZero() || made.After(*btk.ExpiresAt) {
		t.Errorf("link of a token that expires %v says it expires %v", btk.ExpiresAt, made)
	}
	// And should a link of the token's say more all the same, the token's
	// end is still its end.
	longer := auth.NewToken(18)
	if err := h.store.CreateShare(ctx, &store.Share{TokenHash: h.srv.keys.HashToken(longer), OwnerID: u.ID, Path: "odo/a.txt", Kind: "download",
		ExpiresAt: time.Now().Add(time.Hour), TokenID: &btk.ID}); err != nil {
		t.Fatal(err)
	}
	own := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "odo/a.txt"}))
	for _, link := range []string{down, drop, shot, short, "/s/" + longer, own} {
		expect(t, h.share().do("GET", link+"/api/info", nil), 200)
	}

	// Expiry of the token ends its links, with nobody doing anything.
	time.Sleep(time.Until(*btk.ExpiresAt) + 200*time.Millisecond)
	for _, link := range []string{short, "/s/" + longer} {
		expect(t, h.share().do("GET", link+"/api/info", nil), 404)
		expect(t, h.share().do("GET", link+"/file", nil), 404)
	}

	// Revoking the token revokes its links, of both kinds.
	expect(t, c.do("DELETE", "/api/me/tokens/"+itoa(tk.ID), nil), 200)
	for _, link := range []string{down, drop, shot} {
		expect(t, h.share().do("GET", link+"/api/info", nil), 404)
	}
	expect(t, h.share().do("GET", down+"/file", nil), 404)
	dropper := h.share()
	dropper.headers["X-Share-Token"] = strings.TrimPrefix(drop, "/s/")
	if rec, _ = dropper.tusUpload("/_upload/", "", "late.txt", "x"); rec.Code < 400 {
		t.Errorf("upload through the drop link of a revoked token: %d", rec.Code)
	}
	expect(t, h.share().do("GET", own+"/api/info", nil), 200)

	// The owner's list tells them so: revoked with the token, or (the links
	// of the one that expired) ended with it.
	active, ended := 0, 0
	for _, sh := range decode[[]map[string]any](t, c.do("GET", "/api/shares", nil)) {
		switch {
		case sh["active"] == true:
			active++
			if sh["token_id"] != nil {
				t.Errorf("a share of an ended token is listed as active: %v", sh)
			}
		case sh["token_id"] == nil:
			t.Errorf("the session's share is listed as ended: %v", sh)
		case sh["token_id"] == float64(tk.ID) && sh["revoked_at"] == nil:
			t.Errorf("a share of the revoked token is not listed as revoked: %v", sh)
		case sh["ended"] == endedToken:
			ended++
		}
	}
	if active != 1 || ended != 1 {
		t.Errorf("active shares = %d, ended with their token = %d; want the one made in the session, and the one that still had time left", active, ended)
	}

	// A token ended some other way (here: in the store, as an account
	// recovery does) takes its links with it all the same.
	other, otk := h.apiToken(u, 0, []string{"odo"}, capShare)
	link := shareLink(t, h.bearer(other).do("POST", "/api/shares", map[string]any{"path": "odo/a.txt"}))
	expect(t, h.share().do("GET", link+"/api/info", nil), 200)
	if err := h.store.RevokeAPIToken(ctx, u.ID, otk.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	expect(t, h.share().do("GET", link+"/api/info", nil), 404)
}

// A link name stays with the user who used it: nobody else can take it over
// when its share is revoked, or learn from the refusal whether it is in use.
func TestLinkNamesStayWithTheirUser(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ann := h.user("ann", "user", store.Grant{Path: "ann", Permission: "write"})
	h.user("bob", "user", store.Grant{Path: "bob", Permission: "write"})
	os.MkdirAll(filepath.Join(h.root, "ann", "inbox"), 0o755)
	os.MkdirAll(filepath.Join(h.root, "bob", "inbox"), 0o755)
	a, b := h.login("ann"), h.login("bob")
	mine := map[string]any{"path": "ann/inbox", "kind": "upload", "slug": "press-kit"}
	theirs := map[string]any{"path": "bob/inbox", "kind": "upload", "slug": "press-kit"}

	expect(t, a.do("POST", "/api/shares", mine), 200)
	inUse := b.do("POST", "/api/shares", theirs)
	expect(t, inUse, 400)

	// Revoked: the name leads nowhere, and still not to bob. He is told the
	// same as before, so the answer does not show the moment it was retired.
	list := decode[[]map[string]any](t, a.do("GET", "/api/shares", nil))
	expect(t, a.do("DELETE", "/api/shares/"+itoa(int64(list[0]["id"].(float64))), nil), 200)
	expect(t, h.share().do("GET", "/s/press-kit/api/info", nil), 404)
	retired := b.do("POST", "/api/shares", theirs)
	expect(t, retired, 400)
	if retired.Body.String() != inUse.Body.String() {
		t.Errorf("the refusal tells a name in use (%s) from a retired one (%s)", inUse.Body.String(), retired.Body.String())
	}
	expect(t, h.share().do("GET", "/s/press-kit/api/info", nil), 404)
	// Its own user may use it again, and bob is as free as ever to pick another.
	expect(t, a.do("POST", "/api/shares", mine), 200)
	expect(t, b.do("POST", "/api/shares", map[string]any{"path": "bob/inbox", "kind": "upload", "slug": "bobs-kit"}), 200)

	// Deleting the account does not hand its names out either.
	if _, err := h.store.DeleteUser(ctx, ann.ID); err != nil {
		t.Fatal(err)
	}
	expect(t, h.share().do("GET", "/s/press-kit/api/info", nil), 404)
	expect(t, b.do("POST", "/api/shares", theirs), 400)

	// Only a name whose time is over is anyone's again: here one that was on
	// a share due to expire longer ago than names are kept.
	old := &store.Share{TokenHash: []byte(auth.NewToken(24)), OwnerID: h.user("cy", "admin").ID, Path: "bob", IsDir: true, Kind: "download",
		Slug: "long-gone", ExpiresAt: time.Now().Add(-store.ShareNameQuarantine - time.Hour)}
	if err := h.store.CreateShare(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := h.store.RevokeShare(ctx, old.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	expect(t, b.do("POST", "/api/shares", map[string]any{"path": "bob/inbox", "kind": "upload", "slug": "long-gone"}), 200)
}

// A share that cannot be stored is refused before its link name is asked for,
// in the same words whoever has the name, and leaves nothing behind: the
// refusal does not tell a name that is taken from one that is free. A name
// that is refused is recorded.
func TestShareLimitsTellNothingAboutNames(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.user("ann", "user", store.Grant{Path: "ann", Permission: "write"})
	bob := h.user("bob", "user", store.Grant{Path: "bob", Permission: "write"})
	h.user("cat", "user", store.Grant{Path: "cat", Permission: "write"})
	for _, name := range []string{"ann", "bob", "cat"} {
		write(t, h.root, name+"/inbox/keep", "")
	}
	write(t, h.root, "bob/a.txt", "a")
	a, b := h.login("ann"), h.login("bob")
	expect(t, a.do("POST", "/api/shares", map[string]any{"path": "ann/inbox", "kind": "upload", "slug": "press-kit"}), 200)
	refusals := func() []*store.AuditEntry {
		t.Helper()
		list, err := h.store.Audit(ctx, store.AuditQuery{Action: auditShareNameRefused})
		if err != nil {
			t.Fatal(err)
		}
		return list
	}

	// More than the 32-bit columns hold.
	const tooMany = 3_000_000_000
	for _, req := range []map[string]any{
		{"path": "bob/a.txt", "max_downloads": tooMany},
		{"path": "bob/inbox", "kind": "upload", "max_files": tooMany},
	} {
		var answers []string
		for _, slug := range []string{"press-kit", "nobody-has-this", ""} {
			req["slug"] = slug
			rec := b.do("POST", "/api/shares", req)
			expect(t, rec, 400)
			answers = append(answers, rec.Body.String())
		}
		if answers[0] != answers[1] || answers[1] != answers[2] || !strings.Contains(answers[0], "too large") {
			t.Errorf("%v is answered %s with a name that is taken, %s with one that is free and %s without one",
				req, answers[0], answers[1], answers[2])
		}
	}
	if list, err := h.store.Shares(ctx, bob.ID); err != nil || len(list) != 0 {
		t.Fatalf("shares stored by what was refused: %v %v", list, err)
	}
	if n := len(refusals()); n != 0 {
		t.Fatalf("%d names recorded as refused before any was asked for", n)
	}
	// The name that was free still is, for someone else too.
	expect(t, h.login("cat").do("POST", "/api/shares", map[string]any{"path": "cat/inbox", "kind": "upload", "slug": "nobody-has-this"}), 200)
	// What the columns do hold is taken, and a download link has no limit on files.
	expect(t, b.do("POST", "/api/shares", map[string]any{"path": "bob/a.txt", "max_downloads": 1<<31 - 1}), 200)
	expect(t, b.do("POST", "/api/shares", map[string]any{"path": "bob/a.txt", "max_files": tooMany}), 200)

	// A name that cannot be had is refused as before, and the log says who
	// asked for which.
	rec := b.do("POST", "/api/shares", map[string]any{"path": "bob/a.txt", "slug": " Press-Kit "})
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "not available") {
		t.Fatalf("a name that is taken: %d %s", rec.Code, rec.Body.String())
	}
	if list := refusals(); len(list) != 1 || list[0].Target != "press-kit" || list[0].UserID == nil || *list[0].UserID != bob.ID {
		t.Fatalf("refused names in the log: %+v", list)
	}
	if list, err := h.store.Shares(ctx, bob.ID); err != nil || len(list) != 2 {
		t.Fatalf("bob has %d shares, want the two that were made: %v", len(list), err)
	}
}

// An administrator can let go of a link name that is kept for its last user,
// or for nobody since that user was deleted, with a recent login and on
// record; not of one that a link is using.
func TestAdminReleasesLinkName(t *testing.T) {
	h := newHarness(t)
	admin := h.user("root", "admin")
	ann := h.user("ann", "user", store.Grant{Path: "ann", Permission: "write"})
	bob := h.user("bob", "user", store.Grant{Path: "bob", Permission: "write"})
	write(t, h.root, "ann/inbox/keep", "")
	write(t, h.root, "bob/inbox/keep", "")
	b := h.session(bob, time.Minute)
	mine := map[string]any{"path": "ann/inbox", "kind": "upload", "slug": "team-uploads"}
	theirs := map[string]any{"path": "bob/inbox", "kind": "upload", "slug": "team-uploads"}
	expect(t, h.session(ann, time.Minute).do("POST", "/api/shares", mine), 200)
	fresh, stale := h.sessionBy(admin, time.Minute, "password"), h.sessionBy(admin, time.Hour, "password")
	const release = "/api/admin/share-names/"

	// Not from under a link that works.
	expectCode(t, fresh.do("DELETE", release+"team-uploads", nil), 409, "name_in_use")
	expect(t, h.share().do("GET", "/s/team-uploads/api/info", nil), 200)

	// The user leaves and the account is deleted: the published name is
	// nobody's, and nobody can put it on a new link.
	expect(t, fresh.do("DELETE", "/api/admin/users/"+itoa(ann.ID), nil), 200)
	expect(t, h.share().do("GET", "/s/team-uploads/api/info", nil), 404)
	expect(t, b.do("POST", "/api/shares", theirs), 400)

	// Letting it go is an administrator's decision, and not one for a
	// session that may be a copy.
	expect(t, b.do("DELETE", release+"team-uploads", nil), 403)
	expectCode(t, stale.do("DELETE", release+"team-uploads", nil), 401, "reauth_required")
	expect(t, b.do("POST", "/api/shares", theirs), 400)
	expect(t, fresh.do("DELETE", release+"nobody-has-this", nil), 404)

	rec := fresh.do("DELETE", release+"Team-Uploads", nil)
	expect(t, rec, 200)
	got := decode[struct {
		Name store.ShareName `json:"name"`
	}](t, rec).Name
	if got.Slug != "team-uploads" || got.OwnerID != nil || got.Owner != nil || got.HeldUntil.After(time.Now().Add(store.ShareNameDeletedHold+time.Minute)) {
		t.Fatalf("released = %+v", got)
	}
	if d := h.lastAudit(auditShareNameReleased); d["held_until"] == nil || d["owner"] != nil {
		t.Fatalf("audit = %v", d)
	}
	expect(t, fresh.do("DELETE", release+"team-uploads", nil), 404)

	// The name is anyone's now, and its new user's from then on.
	expect(t, b.do("POST", "/api/shares", theirs), 200)
	expect(t, h.share().do("GET", "/s/team-uploads/api/info", nil), 200)
	expectCode(t, fresh.do("DELETE", release+"team-uploads", nil), 409, "name_in_use")

	// A name kept for a user who is still there is released the same way,
	// once its link is revoked; the log says whose it was.
	list := decode[[]map[string]any](t, b.do("GET", "/api/shares", nil))
	expect(t, b.do("DELETE", "/api/shares/"+itoa(int64(list[0]["id"].(float64))), nil), 200)
	expect(t, fresh.do("DELETE", release+"team-uploads", nil), 200)
	if d := h.lastAudit(auditShareNameReleased); d["owner"] != "bob" || d["owner_id"] != float64(bob.ID) {
		t.Fatalf("audit = %v", d)
	}
}

// Asking for link names is limited per account: each answer says whether
// someone has the name.
func TestLinkNameProbingIsLimited(t *testing.T) {
	h := newHarness(t)
	dee := h.user("dee", "user", store.Grant{Path: "dee", Permission: "write"})
	h.user("eli", "user", store.Grant{Path: "eli", Permission: "write"})
	write(t, h.root, "dee/a.txt", "a")
	write(t, h.root, "eli/a.txt", "a")
	d := h.login("dee")
	last := 0
	for i := range shareNames.burst + 3 {
		last = d.do("POST", "/api/shares", map[string]any{"path": "dee/a.txt", "slug": "guess-" + strconv.Itoa(i)}).Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("link names asked for without limit: last status %d", last)
	}
	// From another address too: the limit is the account's. Links without a
	// name, and other accounts, are not held up.
	elsewhere := h.session(dee, time.Minute)
	elsewhere.ip = "198.51.100.9"
	expect(t, elsewhere.do("POST", "/api/shares", map[string]any{"path": "dee/a.txt", "slug": "one-more"}), 429)
	expect(t, d.do("POST", "/api/shares", map[string]any{"path": "dee/a.txt"}), 200)
	expect(t, h.login("eli").do("POST", "/api/shares", map[string]any{"path": "eli/a.txt", "slug": "elis-own"}), 200)
}

// A share lasts while its owner could make it again: with write access to
// what it shares. Reduced to reading, the owner loses the links of both kinds.
func TestShareNeedsOwnersWriteAccess(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("gil", "user", store.Grant{Path: "gil", Permission: "write"})
	write(t, h.root, "gil/docs/a.txt", "a")
	c := h.login("gil")
	file := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "gil/docs/a.txt"}))
	dir := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "gil/docs"}))
	drop := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "gil/docs", "kind": "upload"}))
	all := []string{file, dir, drop}
	check := func(when string, status int) {
		t.Helper()
		for _, link := range all {
			if rec := h.share().do("GET", link+"/api/info", nil); rec.Code != status {
				t.Errorf("%s: %s = %d, want %d", when, link, rec.Code, status)
			}
		}
		for _, get := range []string{file + "/file", dir + "/api/list", dir + "/zip", dir + "/file?path=a.txt"} {
			if rec := h.share().do("GET", get, nil); rec.Code != status {
				t.Errorf("%s: %s = %d, want %d", when, get, rec.Code, status)
			}
		}
	}
	// What the lists say of the links: the owner's own, and the admin's of everyone's.
	admin := h.session(h.user("root", "admin"), time.Minute)
	listed := func(when string, active bool, ended any) {
		t.Helper()
		for who, rec := range map[string]*httptest.ResponseRecorder{"owner": c.do("GET", "/api/shares", nil), "admin": admin.do("GET", "/api/shares?all=1", nil)} {
			list := decode[[]map[string]any](t, rec)
			if len(list) != len(all) {
				t.Fatalf("%s: %s lists %d shares, want %d", when, who, len(list), len(all))
			}
			for _, sh := range list {
				if sh["active"] != active || sh["ended"] != ended {
					t.Errorf("%s: %s is told active=%v ended=%v, want %v %v", when, who, sh["active"], sh["ended"], active, ended)
				}
			}
		}
	}
	check("with the write grant", 200)
	listed("with the write grant", true, nil)
	if err := h.store.SetGrants(ctx, u.ID, []store.Grant{{Path: "gil", Permission: "read"}}); err != nil {
		t.Fatal(err)
	}
	check("reduced to reading", 404)
	listed("reduced to reading", false, endedAccess)
	// Write access elsewhere is not write access to what is shared.
	if err := h.store.SetGrants(ctx, u.ID, []store.Grant{{Path: "gil", Permission: "read"}, {Path: "gil/other", Permission: "write"}}); err != nil {
		t.Fatal(err)
	}
	check("with write access elsewhere", 404)
	// The grant is looked at on each use, so giving it back brings them back.
	if err := h.store.SetGrants(ctx, u.ID, []store.Grant{{Path: "gil", Permission: "write"}}); err != nil {
		t.Fatal(err)
	}
	check("with the write grant back", 200)
}

// A share stored with an identity that says less than identities do now
// (made by an earlier version) still works for its file, and is given the
// fuller one; an identity that disagrees ends it.
func TestShareFileIdentityUpgrade(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	u := h.user("hal", "user", store.Grant{Path: "hal", Permission: "write"})
	write(t, h.root, "hal/a.txt", "a")
	write(t, h.root, "hal/b.txt", "b")
	c := h.login("hal")
	stored := func(link string) *store.Share {
		t.Helper()
		list, err := h.store.Shares(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, sh := range list {
			if bytes.Equal(sh.TokenHash, h.srv.keys.HashToken(strings.TrimPrefix(link, "/s/"))) {
				return sh
			}
		}
		t.Fatalf("no share for %s", link)
		return nil
	}
	la := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "hal/a.txt"}))
	lb := shareLink(t, c.do("POST", "/api/shares", map[string]any{"path": "hal/b.txt"}))
	full := stored(la).FileID
	if full == "" {
		t.Skip("no file identities on this platform")
	}
	// The identities of earlier versions: none, and the first two parts.
	olds := []string{""}
	if parts := strings.Split(full, ":"); len(parts) > 2 {
		olds = append(olds, strings.Join(parts[:2], ":"))
	}
	for _, old := range olds {
		if err := h.store.SetShareFileID(ctx, stored(la).ID, stored(la).FileID, old); err != nil {
			t.Fatal(err)
		}
		if got := stored(la).FileID; got != old {
			t.Fatalf("stored identity = %q, want %q", got, old)
		}
		expect(t, h.share().do("GET", la+"/file", nil), 200)
		if got := stored(la).FileID; got != full {
			t.Errorf("identity %q was not completed on use: %q, want %q", old, got, full)
		}
		// Without anyone opening the link, the sweep does the same.
		if err := h.store.SetShareFileID(ctx, stored(la).ID, full, old); err != nil {
			t.Fatal(err)
		}
		if n, err := h.srv.shares.UpgradeFileIDs(ctx); err != nil || n != 1 {
			t.Errorf("UpgradeFileIDs = %d, %v; want 1", n, err)
		}
		if got := stored(la).FileID; got != full {
			t.Errorf("identity %q was not completed by the sweep: %q, want %q", old, got, full)
		}
	}
	// The same inode with another birth is another file: one more part that
	// differs is enough.
	other := stored(lb)
	if err := h.store.SetShareFileID(ctx, other.ID, other.FileID, other.FileID+":b0.0"); err != nil {
		t.Fatal(err)
	}
	expect(t, h.share().do("GET", lb+"/file", nil), 404)
	if same, _ := files.SameFileID(other.FileID+":b0.0", other.FileID); same {
		t.Error("an identity that says more than the file does was accepted")
	}
}
