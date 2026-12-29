package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"filebrowser/internal/media"
	"filebrowser/internal/store"
)

// A share link's visitors have no account, and as many addresses as they
// like. The thumbnails made for them count against the link's owner: counted
// by address, every address would have a share of the short tasks' slots of
// its own, and an owner a second one through a link to their own files.
func TestShareThumbCountsAgainstOwner(t *testing.T) {
	h := newHarness(t)
	owner := h.user("dave", "user", store.Grant{Path: "dave", Permission: "write"})
	reader := h.user("erin", "user", store.Grant{Path: "dave", Permission: "read"})
	write(t, h.root, "dave/album/cover.jpg", "jpg")
	c := h.login("dave")
	created := decode[map[string]any](t, c.do("POST", "/api/shares", map[string]any{"path": "dave/album"}))
	token := strings.TrimPrefix(created["url"].(string), shareOrigin+"/s/")

	// Who each thumbnail is made for, and of what. None is made: the answer
	// is that the file has none.
	type made struct{ requester, path string }
	var seen []made
	real := thumbnail
	thumbnail = func(_ *media.Service, ctx context.Context, p string) (*os.File, error) {
		seen = append(seen, made{media.Requester(ctx), p})
		return nil, media.ErrNoThumbnail
	}
	t.Cleanup(func() { thumbnail = real })
	asked := func(who string, rec *httptest.ResponseRecorder) made {
		t.Helper()
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status %d, want the 404 of a file without a thumbnail", who, rec.Code)
		}
		if len(seen) != 1 {
			t.Fatalf("%s: %d thumbnails asked for, want 1", who, len(seen))
		}
		got := seen[0]
		seen = nil
		return got
	}

	want := made{"user:" + strconv.FormatInt(owner.ID, 10), "dave/album/cover.jpg"}
	for _, ip := range []string{"203.0.113.7", "198.51.100.9", "[2001:db8:1::7]", "[2001:db8:2::7]"} {
		visitor := h.share()
		visitor.ip = ip
		if got := asked(ip, visitor.do("GET", "/s/"+token+"/thumb?path=cover.jpg", nil)); got != want {
			t.Errorf("a visitor from %s: thumbnail of %q made for %q, want for the link's owner %q", ip, got.path, got.requester, want.requester)
		}
	}
	// The owner's own requests are counted with them.
	if got := asked("the owner", c.do("GET", "/api/thumb?path=dave/album/cover.jpg", nil)); got != want {
		t.Errorf("the owner: thumbnail of %q made for %q, want %q", got.path, got.requester, want.requester)
	}
	// Another user's are that user's.
	other := h.login("erin")
	theirs := made{"user:" + strconv.FormatInt(reader.ID, 10), "dave/album/cover.jpg"}
	if got := asked("another user", other.do("GET", "/api/thumb?path=dave/album/cover.jpg", nil)); got != theirs {
		t.Errorf("another user: thumbnail of %q made for %q, want %q", got.path, got.requester, theirs.requester)
	}
}
