package media

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"filebrowser/internal/files"
)

// Live HLS: video is copied and audio copied or transcoded while the file
// plays, in segments generated on demand, instead of repackaging or
// converting the whole file before playback starts.
//
// Segments are cut at video keyframes, so with the video copied the playlist
// is planned from the keyframe list (Matroska cues, else a packet scan). One
// ffmpeg run per session writes fragmented MP4 to a pipe with a fragment per
// keyframe and absolute timestamps; the fragments are grouped into the planned
// segments by their timestamps. A request for a segment the run will not reach
// soon (a seek) restarts it there, and a run stops when it gets far ahead of
// playback, reaches segments that already exist, or nobody fetches any more.
const (
	hlsTarget = 6.0 // preferred segment length, seconds
	// hlsTSOffset is added to output timestamps so that B-frame decode times
	// and AAC priming at the start of the file are never negative.
	hlsTSOffset = 10.0
	hlsMaxAhead = 120.0 // seconds of media a run may produce beyond playback
	hlsSeekGap  = 20.0  // a request further ahead than this restarts the run
	hlsRefill   = 60.0  // restart a stopped run when playback gets this close to a gap
	hlsIdle     = time.Minute
	hlsTTL      = 30 * time.Minute // segments of an unused session are deleted
	hlsWait     = 45 * time.Second
)

type hlsSession struct {
	key, path, variant string
	dir                string
	spec               variantSpec
	probe              *Probe
	video              *Stream
	keyframes          []float64
	bounds             []float64 // segment start times, plus the end

	// Guarded by Service.hlsMu.
	have     []bool
	size     []int64 // bytes of each produced segment
	init     bool
	run      *hlsRun
	err      error
	lastReq  int
	lastUsed time.Time
	changed  chan struct{} // closed on every change
}

type hlsRun struct {
	userID int64
	start  int
	next   int // first segment not yet produced
	cancel context.CancelFunc
	done   chan struct{}
}

func (h *hlsSession) segments() int { return len(h.bounds) - 1 }

func (h *hlsSession) segPath(n int) string {
	return filepath.Join(h.dir, "s"+strconv.Itoa(n)+".m4s")
}

// broadcast wakes waiters; the caller holds hlsMu.
func (h *hlsSession) broadcast() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// hlsSession returns the session for path and variant, planning it (which
// may need a keyframe scan) on first use.
func (s *Service) hlsSession(ctx context.Context, userID int64, path, variant string) (*hlsSession, error) {
	spec, err := parseVariant(variant)
	if err != nil {
		return nil, files.ErrBadPath
	}
	fi, err := s.fs.Stat(path)
	if err != nil {
		return nil, err
	}
	key := cacheKey(path, fi, "hls-"+variant)
	s.hlsMu.Lock()
	h := s.hls[key]
	if h != nil {
		h.lastUsed = time.Now()
	}
	s.hlsMu.Unlock()
	if h != nil {
		return h, nil
	}
	return s.hlsPlans.do(ctx, key, func(ctx context.Context) (*hlsSession, error) {
		probe, err := s.Probe(ctx, path)
		if err != nil {
			return nil, err
		}
		var video *Stream
		nth := 0
		for i := range probe.Streams {
			if st := &probe.Streams[i]; st.Type == "video" && !st.AttachedPic {
				video = st
				break
			} else if st.Type == "video" {
				nth++
			}
		}
		if video == nil || (spec.audio >= 0 && !hasStream(probe, spec.audio, "audio")) {
			return nil, files.ErrBadPath
		}
		kf, err := s.keyframes(ctx, userID, path, video.Index, nth)
		if err != nil {
			return nil, err
		}
		dir := filepath.Join(s.cacheDir, "hls", key)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
		bounds := planSegments(kf, probe.Duration)
		h := &hlsSession{
			key: key, path: path, variant: variant, dir: dir, spec: spec, probe: probe, video: video,
			keyframes: kf, bounds: bounds, have: make([]bool, len(bounds)-1), size: make([]int64, len(bounds)-1), lastUsed: time.Now(), changed: make(chan struct{}),
		}
		s.hlsMu.Lock()
		if old := s.hls[key]; old != nil {
			h = old
		} else {
			s.hls[key] = h
		}
		s.hlsMu.Unlock()
		return h, nil
	})
}

// HLSPlaylist returns the media playlist. segURL and initURL give the
// (relative) URLs of the segments and the initialization section.
func (s *Service) HLSPlaylist(ctx context.Context, userID int64, path, variant string, initURL string, segURL func(int) string) ([]byte, error) {
	h, err := s.hlsSession(ctx, userID, path, variant)
	if err != nil {
		return nil, err
	}
	longest := 0.0
	for i := range h.segments() {
		longest = max(longest, h.bounds[i+1]-h.bounds[i])
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:%d\n#EXT-X-PLAYLIST-TYPE:VOD\n"+
		"#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-INDEPENDENT-SEGMENTS\n#EXT-X-MAP:URI=%q\n", int(math.Ceil(longest)), initURL)
	for i := range h.segments() {
		fmt.Fprintf(&b, "#EXTINF:%.6f,\n%s\n", h.bounds[i+1]-h.bounds[i], segURL(i))
	}
	b.WriteString("#EXT-X-ENDLIST\n")
	return b.Bytes(), nil
}

// HLSInit returns the initialization section (ftyp and moov).
func (s *Service) HLSInit(ctx context.Context, userID int64, path, variant string) (*os.File, error) {
	h, err := s.hlsSession(ctx, userID, path, variant)
	if err != nil {
		return nil, err
	}
	return s.hlsWait(ctx, h, userID, -1)
}

// HLSSegment returns media segment n, generating it if needed.
func (s *Service) HLSSegment(ctx context.Context, userID int64, path, variant string, n int) (*os.File, error) {
	h, err := s.hlsSession(ctx, userID, path, variant)
	if err != nil {
		return nil, err
	}
	if n < 0 || n >= h.segments() {
		return nil, files.ErrNotFound
	}
	return s.hlsWait(ctx, h, userID, n)
}

// hlsWait waits for segment n (or the init section, n < 0) to exist,
// starting or redirecting the run as needed.
func (s *Service) hlsWait(ctx context.Context, h *hlsSession, userID int64, n int) (*os.File, error) {
	timeout := time.NewTimer(hlsWait)
	defer timeout.Stop()
	started := false
	s.hlsMu.Lock()
	h.lastUsed = time.Now()
	if n >= 0 {
		h.lastReq = n
	}
	for {
		if n < 0 && h.init {
			s.hlsMu.Unlock()
			return os.Open(filepath.Join(h.dir, "init.mp4")) // #nosec G304 -- server cache path
		}
		if n >= 0 && h.have[n] {
			s.refill(h, userID, n)
			s.hlsMu.Unlock()
			return os.Open(h.segPath(n)) // #nosec G304 -- server cache path
		}
		if started && h.run == nil && h.err != nil {
			err := h.err
			s.hlsMu.Unlock()
			return nil, err
		}
		want := max(n, 0)
		if n < 0 {
			want = h.lastReq
		}
		if r := h.run; r == nil || (n >= 0 && (n < r.start || h.bounds[n]-h.bounds[min(r.next, n)] > hlsSeekGap)) {
			s.startRun(h, userID, firstMissing(h, want))
			started = true
		}
		ch := h.changed
		s.hlsMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeout.C:
			return nil, ErrBusy
		}
		s.hlsMu.Lock()
	}
}

func firstMissing(h *hlsSession, from int) int {
	for i := from; i < len(h.have); i++ {
		if !h.have[i] {
			return i
		}
	}
	return from
}

// refill restarts a stopped run when playback approaches the next missing
// segment. The caller holds hlsMu.
func (s *Service) refill(h *hlsSession, userID int64, n int) {
	if h.run != nil {
		return
	}
	m := firstMissing(h, n)
	if !h.have[m] && h.bounds[m]-h.bounds[n] < hlsRefill {
		s.startRun(h, userID, m)
	}
}

// startRun replaces the session's run with one starting at segment start.
// It also stops the user's runs for other streams: a user watches one at a
// time (switching audio tracks starts another), and they hold the user's job
// slots. The caller holds hlsMu.
func (s *Service) startRun(h *hlsSession, userID int64, start int) {
	var old []*hlsRun
	for _, o := range s.hls {
		if r := o.run; r != nil && (o == h || r.userID == userID) {
			r.cancel()
			old = append(old, r)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.JobTimeout.Duration)
	r := &hlsRun{userID: userID, start: start, next: start, cancel: cancel, done: make(chan struct{})}
	h.run, h.err = r, nil
	go func() { // #nosec G118 -- the run outlives the request that started it
		defer close(r.done)
		defer cancel()
		var err error
		for _, o := range old {
			<-o.done // their job slots must be released first
		}
		if ctx.Err() == nil {
			_, err = guard(func() (struct{}, error) { return struct{}{}, s.hlsRun(ctx, h, r, userID) })
		}
		s.hlsMu.Lock()
		if h.run == r {
			h.run = nil
			if err != nil && !errors.Is(err, errStopRun) {
				h.err = err
				slog.Error("hls run failed", "path", h.path, "variant", h.variant, "segment", r.start, "err", err)
			}
		}
		h.broadcast()
		s.hlsMu.Unlock()
	}()
}

var errStopRun = errors.New("run no longer needed")
