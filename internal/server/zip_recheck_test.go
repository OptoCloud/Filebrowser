package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/files"
	"filebrowser/internal/httpx"
	"filebrowser/internal/shares"
)

// A zip that is broken off cannot be taken up again. So what ends one is a
// refusal; that the question could not be asked (the database is away for a
// moment) does not, unless it goes on.
func TestZipAuthorization(t *testing.T) {
	away := errors.New("connection refused")
	unknown := &httpx.Refusal{Status: http.StatusInternalServerError}
	// asked plays the answers in turn, and then nil for ever.
	asked := func(answers ...error) (check func() error, n *int) {
		n = new(int)
		return func() error {
			*n++
			if *n > len(answers) {
				return nil
			}
			return answers[*n-1]
		}, n
	}

	// A refusal is final at once, whatever went before.
	for _, no := range []error{
		&httpx.Refusal{Status: http.StatusUnauthorized},
		&httpx.Refusal{Status: http.StatusForbidden},
		&httpx.Refusal{Status: http.StatusTooManyRequests},
		shares.ErrInvalid,
		files.ErrForbidden,
		fmt.Errorf("%w: narrowed", files.ErrForbidden),
	} {
		if !zipRefused(no) {
			t.Errorf("%v is not taken for a refusal", no)
		}
		check, n := asked(no)
		if err := zipAuthorization(check, 3)(); err != no || *n != 1 {
			t.Errorf("%v: answered = %v after %d askings", no, err, *n)
		}
		check, _ = asked(away, unknown, no)
		still := zipAuthorization(check, 3)
		if err := errors.Join(still(), still()); err != nil {
			t.Errorf("%v: ended before it was said: %v", no, err)
		}
		if err := still(); err != no {
			t.Errorf("%v after two failures: answered = %v", no, err)
		}
	}
	for _, err := range []error{away, unknown, &httpx.Refusal{Status: http.StatusServiceUnavailable}, files.ErrNotFound, errors.New("request refused: 401")} {
		if zipRefused(err) {
			t.Errorf("%v is taken for a refusal", err)
		}
	}

	// No answer: what held before holds, tries-1 times in a row.
	check, n := asked(away, unknown, away, unknown)
	still := zipAuthorization(check, 3)
	if err := errors.Join(still(), still()); err != nil {
		t.Fatalf("ended on a failure to ask: %v", err)
	}
	if err := still(); err != away || *n != 3 {
		t.Fatalf("third failure in a row: %v after %d askings", err, *n)
	}
	// An answer in between starts the count again.
	check, n = asked(away, away, nil, unknown, away, nil, nil, away, away, away)
	still = zipAuthorization(check, 3)
	for i := range 9 {
		if err := still(); err != nil {
			t.Fatalf("asking %d: %v", i+1, err)
		}
	}
	if err := still(); err != away || *n != 10 {
		t.Fatalf("three in a row at the end: %v after %d askings", err, *n)
	}
	// One try is no patience at all.
	check, _ = asked(away)
	if err := zipAuthorization(check, 1)(); err != away {
		t.Fatalf("tries = 1: %v", err)
	}
}

// The same through serveZip: a zip goes on over a recheck that fails for a
// while, ends on one that keeps failing, and ends at once on a refusal.
func TestZipOutlastsAFailingRecheck(t *testing.T) {
	root := t.TempDir()
	fsys, err := files.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fsys.Close() })
	for i := range 20 {
		p := filepath.Join(root, "docs", fmt.Sprintf("%02d.txt", i))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("CONTENT"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{files: files.NewService(fsys, nil), zipStall: zipStallTimeout} // zipRecheck 0: ask every time
	zip := func(valid func() error) (rec *httptest.ResponseRecorder, aborted bool) {
		rec = httptest.NewRecorder()
		defer func() {
			if v := recover(); v != nil {
				if v != http.ErrAbortHandler {
					panic(v)
				}
				aborted = true
			}
		}()
		s.serveZip(rec, httptest.NewRequest("GET", "/api/files/zip?paths=docs", nil), []string{"docs"}, func(string) bool { return true }, valid)
		return rec, false
	}
	whole := func(rec *httptest.ResponseRecorder) bool {
		return rec.Code == 200 && strings.Count(rec.Body.String(), "CONTENT") == 20
	}
	away := &httpx.Refusal{Status: http.StatusInternalServerError}

	n := 0
	rec, aborted := zip(func() error { n++; return nil })
	if aborted || !whole(rec) || n < 20 {
		t.Fatalf("a zip that stays allowed: broken off = %v after %d askings", aborted, n)
	}
	asked := n

	// The database is away for two askings out of every three, all the way.
	n = 0
	rec, aborted = zip(func() error {
		if n++; n%3 != 0 {
			return away
		}
		return nil
	})
	if aborted || !whole(rec) || n != asked {
		t.Errorf("a recheck that fails now and then: broken off = %v after %d askings (of %d)", aborted, n, asked)
	}

	// It stays away: the zip does not go on unchecked.
	n = 0
	rec, aborted = zip(func() error {
		if n++; n > 5 {
			return errors.New("connection refused")
		}
		return nil
	})
	if !aborted || n != 5+zipRecheckTries || whole(rec) {
		t.Errorf("a recheck that keeps failing: broken off = %v after %d askings", aborted, n)
	}

	// A refusal ends it there, as before.
	for _, no := range []error{&httpx.Refusal{Status: http.StatusUnauthorized}, shares.ErrInvalid, files.ErrForbidden} {
		n = 0
		rec, aborted = zip(func() error {
			if n++; n > 5 {
				return no
			}
			return nil
		})
		if !aborted || n != 6 || whole(rec) {
			t.Errorf("%v: broken off = %v after %d askings", no, aborted, n)
		}
	}
}

// A zip's reader may stop for a while (a paused download cannot be resumed),
// and what bounds a zip that is no longer allowed is the recheck, not this.
func TestZipStallAllowsAPause(t *testing.T) {
	if zipStallTimeout < 10*time.Minute {
		t.Errorf("zipStallTimeout = %v: a paused download would be cut off", zipStallTimeout)
	}
	if zipRecheck > 10*time.Second {
		t.Errorf("zipRecheck = %v", zipRecheck)
	}
}
