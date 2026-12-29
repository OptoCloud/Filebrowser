package media

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"sync"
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
	// hlsUserPlan bounds what the sessions one user had planned keep in
	// memory, in units of 8 bytes (a keyframe time): one file at every limit,
	// or 64 of ordinary length. A file with many audio tracks has as many
	// variants, each a session of its own.
	hlsUserPlan = 3 * maxKeyframes
	// hlsUserLists is how many playlists are written to one user at a time.
	hlsUserLists = 4
	// hlsUserPlanning is how many requests of one user may be planning
	// sessions at a time. Each holds a copy of the probe, and a keyframe list
	// once it has one, while it waits its turn to read the index or scan, and
	// the index is read in a place shared with every user's short tasks. A
	// player plans one stream at a time.
	hlsUserPlanning = 2
)

// userLimit bounds how many of something each user has in progress.
type userLimit struct {
	mu sync.Mutex
	n  map[int64]int
}

// take counts one more for userID, unless they have limit already. The
// returned function ends it, and may be called more than once.
func (l *userLimit) take(userID int64, limit int) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.n[userID] >= limit {
		return nil, false
	}
	if l.n == nil {
		l.n = map[int64]int{}
	}
	l.n[userID]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.n[userID]--; l.n[userID] <= 0 {
				delete(l.n, userID)
			}
		})
	}, true
}

type hlsSession struct {
	key, path, variant string
	dir                string
	spec               variantSpec
	probe              *Probe
	video              *Stream
	keyframes          []float64
	bounds             []float64 // segment start times, plus the end

	// Guarded by Service.hlsMu.
	user     int64 // who had the session planned, and is charged for it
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

// cost is what the session counts for against hlsUserPlan: its keyframes,
// its segments and its copy of the probe (a file may declare thousands of
// streams, with titles), and no less than a 64th of the allowance, for its
// files on disk.
func (h *hlsSession) cost() int {
	n := len(h.keyframes) + 3*len(h.bounds) // a start time, and the state of the segment
	if h.probe != nil {
		for i := range h.probe.Streams {
			st := &h.probe.Streams[i]
			n += 16 + (len(st.Codec)+len(st.Profile)+len(st.Language)+len(st.Title))/8
		}
	}
	return max(n, hlsUserPlan/64)
}

func (h *hlsSession) segPath(n int) string {
	return filepath.Join(h.dir, "s"+strconv.Itoa(n)+".m4s")
}

// broadcast wakes waiters; the caller holds hlsMu.
func (h *hlsSession) broadcast() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// hlsSession returns the session for path and variant, planning it (which
// may need a keyframe scan) on first use. That fails with ErrBusy when
// hlsUserPlanning requests of the user are planning already.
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
	// Planning a file that cannot be played costs a parse or a whole scan,
	// with the same result every time.
	file := cacheKey(path, fi, "hls")
	if s.noHLS.has(file) {
		return nil, fmt.Errorf("%w: %w", ErrConvert, errUnplayable)
	}
	// A file may have a thousand variants, each planned on its own.
	done, ok := s.hlsPlanning.take(userID, hlsUserPlanning)
	if !ok {
		return nil, ErrBusy
	}
	defer done()
	// One plan per user and stream, not per stream: a plan waits for slots
	// that are its user's (the short tasks' and, for a scan, the job slot),
	// and a user who joined another's plan would wait in that user's queue
	// (see byRequester). The session is the stream's all the same: whoever
	// finishes first registers it below, and the others take that one.
	return s.hlsPlans.do(ctx, strconv.FormatInt(userID, 10)+"|"+key, func(ctx context.Context) (*hlsSession, error) {
		probe, err := s.Probe(ctx, path)
		if err != nil {
			return nil, err
		}
		s.hlsMu.Lock()
		planned := s.hls[key]
		s.hlsMu.Unlock()
		if planned != nil {
			return planned, nil // by another user, while this plan waited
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
		kf, err := s.keyframes(ctx, userID, path, video.Index, nth, probe.Duration)
		var bounds []float64
		if err == nil {
			bounds, err = planHLS(kf, probe.Duration)
		}
		if err != nil {
			if errors.Is(err, errUnplayable) {
				s.noHLS.add(file)
			}
			return nil, err
		}
		dir := filepath.Join(s.cacheDir, "hls", key)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
		h := &hlsSession{
			key: key, path: path, variant: variant, dir: dir, spec: spec, probe: probe, video: video,
			keyframes: kf, bounds: bounds, have: make([]bool, len(bounds)-1), size: make([]int64, len(bounds)-1), lastUsed: time.Now(), changed: make(chan struct{}),
		}
		s.hlsMu.Lock()
		if old := s.hls[key]; old != nil {
			h = old
		} else {
			s.hls[key] = h
			s.chargeHLS(h, userID)
		}
		s.hlsMu.Unlock()
		return h, nil
	})
}

// HLSPlaylist is the media playlist of a stream. It is written to the client
// as it is made: a playlist lists every segment with its URL, which for a
// long file under a long path is far too much to build in memory for each
// request, and the URLs are the request's own, so it cannot be kept either.
type HLSPlaylist struct {
	bounds []float64
	done   func()
}

// HLSPlaylist returns the media playlist, planning the stream on first use.
// The caller must Close it. It fails with ErrBusy when the user is being sent
// hlsUserLists playlists already.
func (s *Service) HLSPlaylist(ctx context.Context, userID int64, path, variant string) (*HLSPlaylist, error) {
	h, err := s.hlsSession(ctx, userID, path, variant)
	if err != nil {
		return nil, err
	}
	done, ok := s.hlsLists.take(userID, hlsUserLists)
	if !ok {
		return nil, ErrBusy
	}
	return &HLSPlaylist{bounds: h.bounds, done: done}, nil
}

// Close ends the use of the playlist.
func (p *HLSPlaylist) Close() { p.done() }

// Segments is the number of media segments.
func (p *HLSPlaylist) Segments() int { return len(p.bounds) - 1 }

// Write writes the playlist to w. initURL is the (relative) URL of the
// initialization section, and segURL that of a segment up to its number,
// which is appended. Both are written as they are and must be escaped.
func (p *HLSPlaylist) Write(w io.Writer, initURL, segURL string) error {
	longest := 0.0
	for i := range p.Segments() {
		longest = max(longest, p.bounds[i+1]-p.bounds[i])
	}
	bw := bufio.NewWriterSize(w, 32<<10)
	fmt.Fprintf(bw, "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:%d\n#EXT-X-PLAYLIST-TYPE:VOD\n"+
		"#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-INDEPENDENT-SEGMENTS\n#EXT-X-MAP:URI=%q\n", int(math.Ceil(longest)), initURL)
	var num [32]byte
	for i := range p.Segments() {
		_, _ = bw.WriteString("#EXTINF:")
		_, _ = bw.Write(strconv.AppendFloat(num[:0], p.bounds[i+1]-p.bounds[i], 'f', 6, 64))
		_, _ = bw.WriteString(",\n")
		_, _ = bw.WriteString(segURL)
		_, _ = bw.Write(strconv.AppendInt(num[:0], int64(i), 10))
		// The writer keeps its first error: stop when the client has gone.
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
	}
	_, _ = bw.WriteString("#EXT-X-ENDLIST\n")
	return bw.Flush()
}

// HLSInit returns the initialization section (ftyp and moov).
func (s *Service) HLSInit(ctx context.Context, userID int64, path, variant string) (*os.File, error) {
	return s.hlsPart(ctx, userID, path, variant, -1)
}

// HLSSegment returns media segment n, generating it if needed.
func (s *Service) HLSSegment(ctx context.Context, userID int64, path, variant string, n int) (*os.File, error) {
	if n < 0 {
		return nil, files.ErrNotFound
	}
	return s.hlsPart(ctx, userID, path, variant, n)
}

// errHLSDropped: the session was dropped after it was looked up.
var errHLSDropped = errors.New("hls session dropped")

// hlsPart returns segment n of the stream, or its initialization section
// (n < 0).
func (s *Service) hlsPart(ctx context.Context, userID int64, path, variant string, n int) (*os.File, error) {
	// A session dropped in between (see chargeHLS) is planned again, from the
	// cached keyframes; not for ever, should it keep being dropped.
	for range 3 {
		h, err := s.hlsSession(ctx, userID, path, variant)
		if err != nil {
			return nil, err
		}
		if n >= h.segments() {
			return nil, files.ErrNotFound
		}
		f, err := s.hlsWait(ctx, h, userID, n)
		if !errors.Is(err, errHLSDropped) {
			return f, err
		}
	}
	return nil, ErrBusy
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
		// Sessions without a run are dropped when unused or over a limit; a
		// run for one that is gone would write to a directory that is, too.
		if s.hls[h.key] != h {
			s.hlsMu.Unlock()
			return nil, errHLSDropped
		}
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
