package media

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"filebrowser/internal/config"
	"filebrowser/internal/files"
)

// ebml builds an EBML element.
func ebml(id uint32, payload ...[]byte) []byte {
	var b []byte
	for i := 3; i >= 0; i-- {
		if c := byte(id >> (8 * i)); c != 0 || len(b) > 0 {
			b = append(b, c)
		}
	}
	n := 0
	for _, p := range payload {
		n += len(p)
	}
	switch {
	case n < 0x7F:
		b = append(b, 0x80|byte(n))
	case n < 1<<28-1:
		b = binary.BigEndian.AppendUint32(b, 0x10000000|uint32(n))
	default:
		b = binary.BigEndian.AppendUint64(b, 1<<56|uint64(n))
	}
	for _, p := range payload {
		b = append(b, p...)
	}
	return b
}

func ebmlUintElem(id uint32, v uint64) []byte {
	return ebml(id, binary.BigEndian.AppendUint64(nil, v))
}

// cuePoints is the payload of a Cues element: n cue points of a track at the
// given times (in timestamp units).
func cuePoints(n int, track byte, at func(i int) uint32) []byte {
	b := make([]byte, 0, n*13)
	for i := range n {
		b = append(b, 0xBB, 0x8B, 0xB3, 0x84) // CuePoint, CueTime
		b = binary.BigEndian.AppendUint32(b, at(i))
		b = append(b, 0xB7, 0x83, 0xF7, 0x81, track) // CueTrackPositions, CueTrack
	}
	return b
}

// synthMKV is the index of a Matroska file with an audio track (2) and a
// video track (1), without media. scale is the TimestampScale (0: not
// written) and cues the payload of the Cues element, which is placed before
// the first cluster, or after it and listed in a SeekHead.
func synthMKV(scale uint64, cues []byte, viaSeekHead bool) []byte {
	var info []byte
	if scale > 0 {
		info = ebmlUintElem(mkvTimestampScale, scale)
	}
	info = ebml(mkvInfo, info)
	tracks := ebml(mkvTracks,
		ebml(mkvTrackEntry, ebmlUintElem(mkvTrackNumber, 2), ebmlUintElem(mkvTrackType, 2)),
		ebml(mkvTrackEntry, ebmlUintElem(mkvTrackNumber, 1), ebmlUintElem(mkvTrackType, 1)))
	index := ebml(mkvCues, cues)
	body := [][]byte{info, tracks, index}
	if viaSeekHead {
		seekHead := func(pos uint64) []byte {
			return ebml(mkvSeekHead, ebml(mkvSeek,
				ebml(mkvSeekID, binary.BigEndian.AppendUint32(nil, mkvCues)), ebmlUintElem(mkvSeekPosition, pos)))
		}
		cluster := ebml(mkvCluster)
		pos := len(seekHead(0)) + len(info) + len(tracks) + len(cluster)
		body = [][]byte{seekHead(uint64(pos)), info, tracks, cluster, index}
	}
	return append(ebml(mkvEBML), ebml(mkvSegment, body...)...)
}

func everyMS(i int) uint32 { return uint32(i) }

// The cue index of a file is its uploader's: it is read within fixed limits,
// and one with more cue points than a playable file has keyframes is refused
// instead of kept.
func TestMatroskaCueLimits(t *testing.T) {
	keyframes := func(b []byte) ([]float64, error) { return matroskaKeyframes(bytesReaderAt(b), 0) }
	every2s := func(i int) uint32 { return uint32(2000 * i) }

	for _, viaSeekHead := range []bool{false, true} {
		kf, err := keyframes(synthMKV(0, cuePoints(3, 1, every2s), viaSeekHead))
		if err != nil || !slices.Equal(kf, []float64{0, 2, 4}) {
			t.Fatalf("SeekHead %v: keyframes = %v, %v", viaSeekHead, kf, err)
		}
	}

	// As many cue points as a playable file has keyframes, and one more.
	kf, err := keyframes(synthMKV(0, cuePoints(maxKeyframes, 1, everyMS), false))
	if err != nil || len(kf) != maxKeyframes {
		t.Fatalf("%d cue points: %d keyframes, %v", maxKeyframes, len(kf), err)
	}
	for _, viaSeekHead := range []bool{false, true} {
		kf, err = keyframes(synthMKV(0, cuePoints(maxKeyframes+1, 1, everyMS), viaSeekHead))
		if !errors.Is(err, errTooManyCues) || kf != nil {
			t.Fatalf("SeekHead %v, %d cue points: %d keyframes, %v", viaSeekHead, maxKeyframes+1, len(kf), err)
		}
	}
	// The limit is on the cue points of the video track.
	cues := append(cuePoints(maxKeyframes+1, 2, everyMS), cuePoints(3, 1, every2s)...)
	if kf, err = keyframes(synthMKV(0, cues, false)); err != nil || len(kf) != 3 {
		t.Fatalf("cues of another track: %d keyframes, %v", len(kf), err)
	}

	// An index element larger than a real file's is not read, whatever is in
	// it: here three cue points and padding (a Void element).
	cues = append(cuePoints(3, 1, every2s), ebml(0xEC, make([]byte, mkvMaxCues))...)
	if kf, err = keyframes(synthMKV(0, cues, false)); err == nil {
		t.Fatalf("Cues of %d bytes: %d keyframes", len(cues), len(kf))
	}
	for _, viaSeekHead := range []bool{false, true} {
		if _, err := keyframes(synthMKV(0, cues, viaSeekHead)); err == nil {
			t.Errorf("SeekHead %v: read Cues of %d bytes", viaSeekHead, len(cues))
		}
	}

	// A timestamp unit of a second is the coarsest accepted.
	if kf, err = keyframes(synthMKV(mkvMaxTimestampScale, cuePoints(3, 1, everyMS), false)); err != nil || !slices.Equal(kf, []float64{0, 1, 2}) {
		t.Fatalf("scale of 1 s: keyframes = %v, %v", kf, err)
	}
	if kf, err = keyframes(synthMKV(mkvMaxTimestampScale+1, cuePoints(3, 1, everyMS), false)); err == nil {
		t.Fatalf("scale over 1 s: keyframes = %v", kf)
	}
	if kf, err = keyframes(synthMKV(math.MaxUint64, cuePoints(3, 1, everyMS), false)); err == nil {
		t.Fatalf("largest scale: keyframes = %v", kf)
	}
}

// Whatever the file holds, the parser neither panics nor returns more than
// maxKeyframes sorted, finite times.
func FuzzMatroskaKeyframes(f *testing.F) {
	for _, viaSeekHead := range []bool{false, true} {
		f.Add(synthMKV(1_000_000, cuePoints(5, 1, everyMS), viaSeekHead), 0)
	}
	f.Add(synthMKV(0, nil, false), 1)
	f.Add([]byte{0x1A, 0x45, 0xDF, 0xA3, 0x80, 0x18, 0x53, 0x80, 0x67, 0xFF}, 0)
	f.Fuzz(func(t *testing.T, b []byte, nth int) {
		kf, err := matroskaKeyframes(bytesReaderAt(b), nth)
		if err != nil {
			return
		}
		if len(kf) == 0 || len(kf) > maxKeyframes || !slices.IsSorted(kf) {
			t.Fatalf("%d keyframes, sorted %v", len(kf), slices.IsSorted(kf))
		}
		for _, v := range kf {
			if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				t.Fatalf("keyframe at %v", v)
			}
		}
	})
}

func TestCoversDuration(t *testing.T) {
	every := func(step float64, n int) []float64 {
		kf := make([]float64, n)
		for i := range kf {
			kf[i] = float64(i) * step
		}
		return kf
	}
	for _, c := range []struct {
		name     string
		kf       []float64
		duration float64
		want     bool
	}{
		{"complete", every(2, 50), 100, true},
		{"none", nil, 100, false},
		{"late start", []float64{6, 8, 10}, 12, false},
		{"gap", []float64{0, 2, 40, 42}, 44, false},
		{"stops early", every(2, 10), 100, false},
		// Timestamps starting at 3 s, with a duration that does not count it.
		{"offset", []float64{3, 5, 7, 9, 11}, 10, true},
		{"past the end", every(2, 50), 60, false},
		{"far past the end", every(10, 1000), 4, false},
		{"unknown duration", every(2, 50), 0, false},
		{"bad duration", every(2, 50), math.NaN(), false},
	} {
		if got := coversDuration(c.kf, c.duration); got != c.want {
			t.Errorf("%s: coversDuration = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPlanHLSLimits(t *testing.T) {
	// A keyframe every 5 s makes a segment of each.
	every5s := func(n int) []float64 {
		kf := make([]float64, n)
		for i := range kf {
			kf[i] = 5 * float64(i)
		}
		return kf
	}
	bounds, err := planHLS(every5s(maxSegments), 5*maxSegments)
	if err != nil || len(bounds)-1 != maxSegments {
		t.Fatalf("%d segments: planned %d, %v", maxSegments, len(bounds)-1, err)
	}
	for _, kf := range [][]float64{every5s(maxSegments + 1), every5s(maxKeyframes), make([]float64, maxKeyframes+1), nil} {
		bounds, err := planHLS(kf, 5*float64(len(kf)))
		if !errors.Is(err, errUnplayable) || !errors.Is(err, ErrConvert) || bounds != nil {
			t.Errorf("%d keyframes: planned %d segments, %v", len(kf), len(bounds)-1, err)
		}
	}
}

// A cached list from before the limit is not loaded.
func TestReadKeyframes(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "kf.json")
	write := func(kf []float64) {
		t.Helper()
		b, err := json.Marshal(kf)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cache, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	list := func(n int) []float64 {
		kf := make([]float64, n)
		for i := range kf {
			kf[i] = float64(i) / 4
		}
		return kf
	}
	if kf := readKeyframes(cache); kf != nil {
		t.Errorf("no file: %d keyframes", len(kf))
	}
	write(list(maxKeyframes))
	if kf := readKeyframes(cache); len(kf) != maxKeyframes {
		t.Errorf("%d cached: read %d", maxKeyframes, len(kf))
	}
	write(list(maxKeyframes + 1))
	if kf := readKeyframes(cache); kf != nil {
		t.Errorf("%d cached: read %d", maxKeyframes+1, len(kf))
	}
	write(list(20 * maxKeyframes)) // larger than is read at all
	if kf := readKeyframes(cache); kf != nil {
		t.Errorf("%d cached: read %d", 20*maxKeyframes, len(kf))
	}
	write([]float64{})
	if kf := readKeyframes(cache); kf != nil {
		t.Errorf("empty list: read %d", len(kf))
	}
}

// planService is a Service without a database, for what needs none: keyframe
// lists and sessions that are already planned.
func planService(t *testing.T) (*Service, string) {
	t.Helper()
	root := t.TempDir()
	fsys, err := files.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fsys.Close() })
	cfg := config.Default().Media
	cfg.Sandbox = "none"
	return &Service{cfg: cfg, fs: fsys, filesRoot: root, cacheDir: t.TempDir(), runner: NewRunner(cfg),
		hls: map[string]*hlsSession{}}, root
}

// The cue index is read and parsed holding a place among the runner's short
// tasks, so only so many are in memory at once.
func TestKeyframesHoldLimiter(t *testing.T) {
	s, root := planService(t)
	// An index alone: cues every 2 s for 20 s, which needs no scan.
	mkv := synthMKV(0, cuePoints(10, 1, func(i int) uint32 { return uint32(2000 * i) }), true)
	if err := os.WriteFile(filepath.Join(root, "v.mkv"), mkv, 0o600); err != nil {
		t.Fatal(err)
	}
	var held []func()
	// Each place is taken by another requester: one holds only its own share.
	for i := range cap(s.runner.light) {
		release, err := s.runner.AcquireLight(OnBehalfOf(context.Background(), int64(100+i)))
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if kf, err := s.keyframes(ctx, 1, "v.mkv", 1, 0, 20); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("with every place taken: %d keyframes, %v", len(kf), err)
	}
	for _, release := range held {
		release()
	}
	for range 2 { // from the index, then from the cache
		kf, err := s.keyframes(context.Background(), 1, "v.mkv", 1, 0, 20)
		if err != nil || len(kf) != 10 || kf[9] != 18 {
			t.Fatalf("keyframes = %v, %v", kf, err)
		}
	}
	if len(s.runner.light) != 0 {
		t.Errorf("%d places still held", len(s.runner.light))
	}
}

// recut returns the Matroska file b, as ffmpeg writes it, with the payload of
// its Cues element replaced and, unless zero, its duration set (in timestamp
// units).
func recut(t *testing.T, b, cues []byte, duration float64) []byte {
	t.Helper()
	b = slices.Clone(b)
	r := bytesReaderAt(b)
	head, err := ebmlHeader(r, 0)
	if err != nil {
		t.Fatal(err)
	}
	seg, err := ebmlHeader(r, head.data+head.size)
	if err != nil || seg.id != mkvSegment {
		t.Fatalf("segment: %+v, %v", seg, err)
	}
	start, end := int64(-1), int64(-1)
	for off := seg.data; off < int64(len(b)); {
		e, err := ebmlHeader(r, off)
		if err != nil || e.size < 0 {
			t.Fatalf("element at %d: %+v, %v", off, e, err)
		}
		switch e.id {
		case mkvCues:
			start, end = off, e.data+e.size
		case mkvInfo:
			for o := e.data; duration > 0 && o < e.data+e.size; {
				c, err := ebmlHeader(r, o)
				if err != nil || c.size < 0 {
					t.Fatalf("element at %d: %+v, %v", o, c, err)
				}
				if c.id == 0x4489 && c.size == 8 { // Duration, a float
					binary.BigEndian.PutUint64(b[c.data:], math.Float64bits(duration))
					duration = 0
				}
				o = c.data + c.size
			}
		}
		off = e.data + e.size
	}
	if start < 0 || duration > 0 {
		t.Fatalf("ffmpeg wrote no Cues element (at %d) or no Duration", start)
	}
	b = slices.Concat(b[:start], ebml(mkvCues, cues), b[end:])
	// The segment has another size now: make it unknown.
	size := b[head.data+head.size+4 : seg.data]
	size[0] = 1<<(9-len(size)) - 1
	for i := range size[1:] {
		size[1+i] = 0xFF
	}
	return b
}

// A file with a real video track and a cue index that does not describe it
// is planned from its real keyframes: the index is checked against the limit
// and the duration, and the packet scan, which is bounded, takes its place.
func TestKeyframesDistrustCues(t *testing.T) {
	for _, tool := range []string{"ffmpeg", "ffprobe"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	s, root := planService(t)
	ctx := context.Background()
	// 4 s of video with a keyframe every second.
	real := filepath.Join(root, "real.mkv")
	ffmpeg(t, "-f", "lavfi", "-i", "testsrc=duration=4:size=160x120:rate=25",
		"-c:v", "libx264", "-preset", "ultrafast", "-g", "25", "-keyint_min", "25", "-sc_threshold", "0", real)
	want := []float64{0, 1, 2, 3}
	check := func(name string) {
		t.Helper()
		kf, err := s.keyframes(ctx, 1, name, 0, 0, 4)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(kf) != len(want) {
			t.Fatalf("%s: %d keyframes (%.3v ...), want %v", name, len(kf), kf[:min(len(kf), 8)], want)
		}
		for i := range want {
			if math.Abs(kf[i]-want[i]) > 0.01 {
				t.Fatalf("%s: keyframes %v, want %v", name, kf, want)
			}
		}
	}
	check("real.mkv")

	orig, err := os.ReadFile(real)
	if err != nil {
		t.Fatal(err)
	}
	craft := func(name string, cues []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), recut(t, orig, cues, 0), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// More cue points than a playable file has keyframes, all within the
	// duration.
	craft("many.mkv", cuePoints(maxKeyframes+1, 1, func(i int) uint32 { return uint32(i / 100) }))
	f, err := os.Open(filepath.Join(root, "many.mkv"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = matroskaKeyframes(f, 0)
	f.Close()
	if !errors.Is(err, errTooManyCues) {
		t.Fatalf("many.mkv: cue index: %v, want %v", err, errTooManyCues)
	}
	check("many.mkv")

	// Cue points for an hour of video in a file of 4 s.
	craft("long.mkv", cuePoints(1800, 1, func(i int) uint32 { return uint32(2000 * i) }))
	check("long.mkv")

	// The lists are cached, and read back within the same limits.
	check("many.mkv")
	if n, err := filepath.Glob(filepath.Join(s.cacheDir, "keyframes", "*", "*.json")); err != nil || len(n) != 3 {
		t.Errorf("cached keyframe lists: %v, %v", n, err)
	}
}

// The same through the service: a stream is planned from the real keyframes
// of a file whose index lists too many, and a file that cannot be planned
// within the limits is refused, and not planned again for every request.
func TestHLSCraftedIndex(t *testing.T) {
	s, root := newService(t, "none")
	ctx := context.Background()
	real := filepath.Join(root, "real.mkv")
	ffmpeg(t, "-f", "lavfi", "-i", "testsrc=duration=4:size=160x120:rate=25",
		"-c:v", "libx264", "-preset", "ultrafast", "-g", "25", "-keyint_min", "25", "-sc_threshold", "0", real)
	orig, err := os.ReadFile(real)
	if err != nil {
		t.Fatal(err)
	}
	many := recut(t, orig, cuePoints(maxKeyframes+1, 1, func(i int) uint32 { return uint32(i / 100) }), 0)
	if err := os.WriteFile(filepath.Join(root, "many.mkv"), many, 0o600); err != nil {
		t.Fatal(err)
	}
	pl, err := s.HLSPlaylist(ctx, 1, "many.mkv", "remux-an")
	if err != nil {
		t.Fatal(err)
	}
	pl.Close()
	if pl.Segments() != 2 { // keyframes at 0, 1, 2 and 3 s
		t.Errorf("%d segments planned for 4 s of video", pl.Segments())
	}
	f, err := s.HLSSegment(ctx, 1, "many.mkv", "remux-an", 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()

	// 150000 s by its header and its index, a keyframe every 5 s: within the
	// keyframe limit, and a segment each.
	endless := recut(t, orig, cuePoints(30000, 1, func(i int) uint32 { return uint32(5000 * i) }), 150_000_000)
	if err := os.WriteFile(filepath.Join(root, "endless.mkv"), endless, 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := s.Probe(ctx, "endless.mkv"); err != nil || p.Duration != 150000 {
		t.Fatalf("probe = %+v, %v", p, err)
	}
	fi, err := s.fs.Stat("endless.mkv")
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"remux-an", "remux-an", "aac-a1"} {
		if _, err := s.HLSPlaylist(ctx, 1, "endless.mkv", variant); !errors.Is(err, ErrConvert) {
			t.Fatalf("endless.mkv, %s: %v, want %v", variant, err, ErrConvert)
		}
		if !s.noHLS.has(cacheKey("endless.mkv", fi, "hls")) {
			t.Fatal("the refusal should be remembered")
		}
	}
	s.hlsMu.Lock()
	n := len(s.hls)
	s.hlsMu.Unlock()
	if dirs, err := os.ReadDir(filepath.Join(s.cacheDir, "hls")); err != nil || len(dirs) != 1 || n != 1 {
		t.Errorf("%d sessions, %d directories (%v), want those of many.mkv only", n, len(dirs), err)
	}
}

// A session that was dropped (see chargeHLS) is planned again when its
// segments are asked for, and a new plan is not started for a user who has
// hlsUserPlanning being made.
func TestHLSReplansDropped(t *testing.T) {
	s, root := newService(t, "none")
	ctx := context.Background()
	ffmpeg(t, "-f", "lavfi", "-i", "testsrc=duration=4:size=160x120:rate=25",
		"-c:v", "libx264", "-preset", "ultrafast", "-g", "25", "-keyint_min", "25", "-sc_threshold", "0", filepath.Join(root, "v.mkv"))
	f, err := s.HLSSegment(ctx, 1, "v.mkv", "remux-an", 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	drop := func() {
		t.Helper()
		s.hlsMu.Lock()
		defer s.hlsMu.Unlock()
		for _, h := range s.hls {
			for h.run != nil {
				h.run.cancel()
				done := h.run.done
				s.hlsMu.Unlock()
				<-done
				s.hlsMu.Lock()
			}
			s.dropHLS(h)
		}
		if len(s.hls) != 0 || s.hlsBytes != 0 {
			t.Fatalf("%d sessions and %d bytes left", len(s.hls), s.hlsBytes)
		}
	}
	drop()
	if f, err = s.HLSSegment(ctx, 1, "v.mkv", "remux-an", 1); err != nil {
		t.Fatalf("segment of a dropped session: %v", err)
	}
	f.Close()
	if _, err := s.HLSSegment(ctx, 1, "v.mkv", "remux-an", 2); !errors.Is(err, files.ErrNotFound) {
		t.Errorf("segment past the end: %v", err)
	}

	drop()
	var planning []func()
	for range hlsUserPlanning {
		done, ok := s.hlsPlanning.take(1, hlsUserPlanning)
		if !ok {
			t.Fatal("no place to plan in")
		}
		planning = append(planning, done)
	}
	if _, err := s.HLSInit(ctx, 1, "v.mkv", "remux-an"); !errors.Is(err, ErrBusy) {
		t.Fatalf("planning with every place taken: %v, want %v", err, ErrBusy)
	}
	if f, err = s.HLSInit(ctx, 2, "v.mkv", "remux-an"); err != nil {
		t.Fatalf("another user: %v", err)
	}
	f.Close()
	// Planned now, which the first user needs no place for.
	if f, err = s.HLSInit(ctx, 1, "v.mkv", "remux-an"); err != nil {
		t.Fatalf("a planned session, with every place taken: %v", err)
	}
	f.Close()
	for _, done := range planning {
		done()
	}
	if len(s.hlsPlanning.n) != 0 {
		t.Errorf("still planning: %v", s.hlsPlanning.n)
	}
}

// testSession adds a planned session to s, charged to user.
func (s *Service) testSession(t *testing.T, key string, user int64, keyframes, segs int, used time.Duration) *hlsSession {
	t.Helper()
	h := &hlsSession{key: key, dir: filepath.Join(t.TempDir(), key), keyframes: make([]float64, keyframes),
		bounds: make([]float64, segs+1), have: make([]bool, segs), size: make([]int64, segs),
		lastUsed: time.Now().Add(-used), changed: make(chan struct{})}
	if err := os.MkdirAll(h.dir, 0o750); err != nil {
		t.Fatal(err)
	}
	h.user = user
	s.hls[key] = h
	return h
}

// The sessions a user had planned stay within hlsUserPlan: the least
// recently used go, those with a run and those of other users stay.
func TestChargeHLS(t *testing.T) {
	s := &Service{hls: map[string]*hlsSession{}}
	big := hlsUserPlan * 2 / 5 // two fit, three do not
	oldest := s.testSession(t, "oldest", 1, big, 10, 3*time.Hour)
	running := s.testSession(t, "running", 1, big, 10, 2*time.Hour)
	running.run = &hlsRun{}
	other := s.testSession(t, "other", 2, maxKeyframes, maxSegments, 4*time.Hour)
	oldest.have[0], oldest.size[0] = true, 100
	s.hlsBytes = 100

	fresh := s.testSession(t, "fresh", 0, big, 10, 0)
	s.chargeHLS(fresh, 1)
	if fresh.user != 1 {
		t.Fatalf("new session charged to %d", fresh.user)
	}
	if _, ok := s.hls[oldest.key]; ok {
		t.Error("the least recently used session should be dropped")
	}
	if _, err := os.Stat(oldest.dir); !os.IsNotExist(err) {
		t.Error("its files should be deleted")
	}
	if s.hlsBytes != 0 {
		t.Errorf("hlsBytes = %d after dropping its segments", s.hlsBytes)
	}
	for _, h := range []*hlsSession{running, other, fresh} {
		if s.hls[h.key] != h {
			t.Errorf("session %q should stay", h.key)
		}
	}

	// The new session is not the one to go, though others were used since.
	huge := s.testSession(t, "huge", 0, maxKeyframes, maxSegments, time.Hour)
	s.chargeHLS(huge, 1)
	if _, ok := s.hls[fresh.key]; ok {
		t.Error("user 1 is over the allowance again: the idle session should be dropped")
	}
	if s.hls[huge.key] != huge || s.hls[running.key] != running || s.hls[other.key] != other {
		t.Error("the new session, the one with a run and the other user's should stay")
	}

	// Short files count a 64th each, however little they hold.
	s = &Service{hls: map[string]*hlsSession{}}
	for i := range 64 {
		s.chargeHLS(s.testSession(t, "s"+strconv.Itoa(i), 0, 5, 2, time.Duration(100-i)*time.Minute), 1)
	}
	if len(s.hls) != 64 {
		t.Fatalf("%d sessions of 64 kept", len(s.hls))
	}
	s.chargeHLS(s.testSession(t, "s64", 0, 5, 2, 0), 1)
	if _, ok := s.hls["s0"]; ok || len(s.hls) != 64 {
		t.Errorf("65th session: %d kept, the oldest among them: %v", len(s.hls), ok)
	}
}

func TestUserLimit(t *testing.T) {
	var l userLimit
	first, ok := l.take(1, 2)
	if !ok {
		t.Fatal("first of two refused")
	}
	if _, ok := l.take(1, 2); !ok {
		t.Fatal("second of two refused")
	}
	if _, ok := l.take(1, 2); ok {
		t.Fatal("third of two taken")
	}
	if _, ok := l.take(2, 1); !ok {
		t.Fatal("another user is refused for it")
	}
	first()
	first() // ends it once
	if _, ok := l.take(1, 2); !ok {
		t.Fatal("refused after one ended")
	}
	if _, ok := l.take(1, 2); ok {
		t.Fatal("ending one twice made room for two")
	}
}

// A session dropped after a request looked it up is not given a run, which
// would write to its deleted directory and hold the user's job slot for it.
func TestHLSWaitDropped(t *testing.T) {
	s := &Service{hls: map[string]*hlsSession{}}
	h := s.testSession(t, "gone", 1, 3, 3, 0)
	s.hlsMu.Lock()
	s.dropHLS(h)
	s.hlsMu.Unlock()
	for _, n := range []int{-1, 0} {
		if _, err := s.hlsWait(context.Background(), h, 1, n); !errors.Is(err, errHLSDropped) {
			t.Errorf("part %d of a dropped session: %v, want %v", n, err, errHLSDropped)
		}
	}
	if h.run != nil {
		t.Error("a run was started for a dropped session")
	}
}

// chunks records the sizes of the writes it gets, and fails after a number
// of them.
type chunks struct {
	n, largest int
	total      int64
	failAfter  int
}

func (c *chunks) Write(p []byte) (int, error) {
	if c.failAfter > 0 && c.n >= c.failAfter {
		return 0, io.ErrClosedPipe
	}
	c.n++
	c.largest = max(c.largest, len(p))
	c.total += int64(len(p))
	return len(p), nil
}

// The playlist is written to the client as it is made, to a few users'
// requests at a time, instead of being built whole for every request.
func TestHLSPlaylist(t *testing.T) {
	s, root := planService(t)
	ctx := context.Background()
	if err := os.WriteFile(filepath.Join(root, "v.mkv"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := s.fs.Stat("v.mkv")
	if err != nil {
		t.Fatal(err)
	}
	h := s.testSession(t, cacheKey("v.mkv", fi, "hls-remux-an"), 2, 3, 3, 0)
	h.bounds = []float64{0, 6, 12.5, 14}

	pl, err := s.HLSPlaylist(ctx, 1, "v.mkv", "remux-an")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := pl.Write(&b, "init?path=v.mkv", "segment?path=v.mkv&n="); err != nil {
		t.Fatal(err)
	}
	want := "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:7\n#EXT-X-PLAYLIST-TYPE:VOD\n" +
		"#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-INDEPENDENT-SEGMENTS\n#EXT-X-MAP:URI=\"init?path=v.mkv\"\n" +
		"#EXTINF:6.000000,\nsegment?path=v.mkv&n=0\n#EXTINF:6.500000,\nsegment?path=v.mkv&n=1\n" +
		"#EXTINF:1.500000,\nsegment?path=v.mkv&n=2\n#EXT-X-ENDLIST\n"
	if b.String() != want {
		t.Errorf("playlist:\n%s\nwant:\n%s", b.String(), want)
	}
	if h.user != 2 {
		t.Errorf("a session user 2 had planned is charged to %d for being used", h.user)
	}

	// One user is written hlsUserLists playlists at a time; others are not
	// held up by it.
	open := []*HLSPlaylist{pl}
	for len(open) < hlsUserLists {
		p, err := s.HLSPlaylist(ctx, 1, "v.mkv", "remux-an")
		if err != nil {
			t.Fatalf("playlist %d: %v", len(open)+1, err)
		}
		open = append(open, p)
	}
	if _, err := s.HLSPlaylist(ctx, 1, "v.mkv", "remux-an"); !errors.Is(err, ErrBusy) {
		t.Fatalf("playlist %d: %v, want %v", hlsUserLists+1, err, ErrBusy)
	}
	theirs, err := s.HLSPlaylist(ctx, 2, "v.mkv", "remux-an")
	if err != nil {
		t.Fatalf("another user: %v", err)
	}
	theirs.Close()
	open[0].Close()
	open[0].Close() // closing twice frees one place
	p, err := s.HLSPlaylist(ctx, 1, "v.mkv", "remux-an")
	if err != nil {
		t.Fatalf("after closing one: %v", err)
	}
	if _, err := s.HLSPlaylist(ctx, 1, "v.mkv", "remux-an"); !errors.Is(err, ErrBusy) {
		t.Fatalf("after closing one twice: %v, want %v", err, ErrBusy)
	}
	for _, p := range append(open[1:], p) {
		p.Close()
	}
	if len(s.hlsLists.n) != 0 {
		t.Errorf("playlists still counted: %v", s.hlsLists.n)
	}

	// Sessions are planned for hlsUserPlanning requests of a user at a time,
	// before anything of the file is read. One that is planned needs no place.
	var planning []func()
	for range hlsUserPlanning {
		done, ok := s.hlsPlanning.take(1, hlsUserPlanning)
		if !ok {
			t.Fatal("no place to plan in")
		}
		planning = append(planning, done)
	}
	if _, err := s.HLSPlaylist(ctx, 1, "v.mkv", "remux-a1"); !errors.Is(err, ErrBusy) {
		t.Fatalf("planning with every place taken: %v, want %v", err, ErrBusy)
	}
	if p, err = s.HLSPlaylist(ctx, 1, "v.mkv", "remux-an"); err != nil {
		t.Fatalf("a planned session, with every place taken: %v", err)
	}
	p.Close()
	for _, done := range planning {
		done()
	}
	if len(s.hlsPlanning.n) != 0 || len(s.hlsLists.n) != 0 {
		t.Errorf("still counted: planning %v, playlists %v", s.hlsPlanning.n, s.hlsLists.n)
	}

	// The longest playlist there is, under a long path: over 100 MB, of
	// which next to nothing is held in memory.
	long := &HLSPlaylist{bounds: make([]float64, maxSegments+1)}
	for i := range long.bounds {
		long.bounds[i] = 3 * float64(i)
	}
	segURL := "segment?path=" + strings.Repeat("a", 4096) + "&n="
	var out chunks
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err := long.Write(&out, "init", segURL); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if out.total < maxSegments*int64(len(segURL)) || out.largest > 64<<10 {
		t.Errorf("wrote %d bytes, at most %d at a time", out.total, out.largest)
	}
	// (All of the process is counted, so not held to the 32 KiB it takes.)
	if n := after.TotalAlloc - before.TotalAlloc; n > 8<<20 {
		t.Errorf("writing a playlist of %d bytes allocated %d", out.total, n)
	}

	// It stops when the client has gone.
	gone := chunks{failAfter: 3}
	if err := long.Write(&gone, "init", segURL); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("write to a closed connection: %v", err)
	}
	if gone.n != 3 {
		t.Errorf("%d writes after the connection closed", gone.n-3)
	}
}
