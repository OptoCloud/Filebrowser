package server

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The playlist is streamed with the request's own path in its URLs, escaped,
// and the segment and initialization URLs it lists are served.
func TestHLSPlaylistHandler(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("ffmpeg not installed")
	}
	h := newHarness(t)
	h.user("admin", "admin")
	c := h.login("admin")
	// A name that must be escaped in a URL, and not end the playlist's line.
	const name = "films/a b&n=9 #1.mkv"
	if err := os.MkdirAll(filepath.Join(h.root, "films"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
		"-f", "lavfi", "-i", "testsrc=duration=14:size=160x120:rate=25",
		"-c:v", "libx264", "-preset", "ultrafast", "-g", "50", filepath.Join(h.root, filepath.FromSlash(name))).CombinedOutput()
	if err != nil {
		t.Fatalf("ffmpeg: %v\n%s", err, out)
	}

	query := url.Values{"path": {name}, "variant": {"remux-an"}}.Encode()
	rec := c.do("GET", "/api/media/hls/playlist?"+query, nil)
	expect(t, rec, 200)
	if ct := rec.Header().Get("Content-Type"); ct != "application/vnd.apple.mpegurl" {
		t.Errorf("Content-Type = %q", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("headers = %v", rec.Header())
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if lines[0] != "#EXTM3U" || lines[len(lines)-1] != "#EXT-X-ENDLIST" {
		t.Fatalf("playlist:\n%s", rec.Body.String())
	}
	var segs []string
	initURL := ""
	for _, line := range lines {
		if v, ok := strings.CutPrefix(line, "#EXT-X-MAP:URI="); ok {
			initURL = strings.Trim(v, `"`)
		} else if !strings.HasPrefix(line, "#") {
			segs = append(segs, line)
		}
	}
	if initURL != "init?"+query || len(segs) < 2 {
		t.Fatalf("init %q, segments %q", initURL, segs)
	}
	for i, seg := range segs {
		if want := "segment?" + query + "&n=" + strconv.Itoa(i); seg != want {
			t.Fatalf("segment %d: %q, want %q", i, seg, want)
		}
	}
	// The URLs are relative to the playlist's.
	for _, u := range []string{initURL, segs[len(segs)-1], segs[0]} {
		rec := c.do("GET", "/api/media/hls/"+u, nil)
		expect(t, rec, 200)
		if rec.Body.Len() == 0 {
			t.Errorf("%s: empty", u)
		}
	}
	expect(t, c.do("GET", "/api/media/hls/segment?"+query+"&n="+strconv.Itoa(len(segs)), nil), 404)
}
