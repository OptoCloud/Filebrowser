package media

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// errUnplayable marks a file whose keyframes cannot be planned as live HLS
// within maxKeyframes and maxSegments, however often it is tried.
var errUnplayable = errors.New("not playable as live HLS")

// planSegments groups keyframes into segments of about hlsTarget seconds and
// returns their start times followed by the end of the media.
func planSegments(kf []float64, duration float64) []float64 {
	bounds := []float64{kf[0]}
	for i := 1; i < len(kf); i++ {
		d := kf[i] - bounds[len(bounds)-1]
		next := math.Inf(1)
		if i+1 < len(kf) {
			next = kf[i+1] - bounds[len(bounds)-1]
		}
		// Cut at the target length, or earlier when the next keyframe would
		// make the segment too long.
		if d >= hlsTarget || (d >= hlsTarget/2 && next > hlsTarget*1.5) {
			bounds = append(bounds, kf[i])
		}
	}
	end := max(duration, bounds[len(bounds)-1]+0.1)
	// A final sliver joins the previous segment.
	if len(bounds) > 1 && end-bounds[len(bounds)-1] < 1 {
		bounds = bounds[:len(bounds)-1]
	}
	return append(bounds, end)
}

// maxSegments bounds the segments of a session, which holds their state and
// lists them all in its playlist: a day of video in the shortest segments
// planSegments makes (half of hlsTarget), two days at the usual length.
const maxSegments = 28800

// planHLS is planSegments for keyframes from a file, which may describe more
// video than can be played as one stream.
func planHLS(kf []float64, duration float64) ([]float64, error) {
	if len(kf) == 0 || len(kf) > maxKeyframes {
		return nil, fmt.Errorf("%w: %w: %d keyframes", ErrConvert, errUnplayable, len(kf))
	}
	if math.IsNaN(duration) || math.IsInf(duration, 0) {
		duration = 0 // the header's, and not a time: the last keyframe ends the plan
	}
	bounds := planSegments(kf, duration)
	if len(bounds)-1 > maxSegments {
		return nil, fmt.Errorf("%w: %w: more than %d segments", ErrConvert, errUnplayable, maxSegments)
	}
	return bounds, nil
}

// keyframes returns the keyframe times of the video stream (the nth video
// stream), cached on disk: at least one and no more than maxKeyframes.
// duration is the probed duration of the file.
func (s *Service) keyframes(ctx context.Context, userID int64, path string, index, nth int, duration float64) ([]float64, error) {
	in, fi, err := s.open(path)
	if err != nil {
		return nil, err
	}
	defer in.File.Close()
	cache, err := s.cachePath("keyframes", cacheKey(path, fi, "keyframes-"+strconv.Itoa(index)), ".json")
	if err != nil {
		return nil, err
	}
	// The cached list and the index are read and parsed in this process, with
	// megabytes in memory for a hostile file, so no more of them at a time
	// than the short tasks. Not a job slot: the user's own stream holds theirs
	// while it runs, and switching to another file must not be refused for it.
	done, err := s.runner.AcquireLight(ctx)
	if err != nil {
		return nil, err
	}
	kf := readKeyframes(cache)
	if kf != nil {
		done()
		return kf, nil
	}
	kf, err = matroskaKeyframes(in.File, nth)
	done()
	if err != nil || !coversDuration(kf, duration) {
		// No index that can be trusted: read every packet of the video
		// stream, which finds the real keyframes and stops at maxKeyframes.
		release, err := s.runner.Acquire(ctx, userID)
		if err != nil {
			return nil, err
		}
		kf, err = s.scanKeyframes(ctx, path, index)
		release()
		if err != nil {
			return nil, err
		}
	}
	if len(kf) == 0 {
		return nil, fmt.Errorf("%w: %w: no keyframes", ErrConvert, errUnplayable)
	}
	if b, err := json.Marshal(kf); err == nil {
		// Different users may plan this stream at once. Publish only a
		// complete index, even when two plans finish together.
		if f, err := os.CreateTemp(filepath.Dir(cache), "keyframes-*.tmp"); err == nil {
			_, writeErr := f.Write(b)
			if closeErr := f.Close(); writeErr != nil || closeErr != nil || place(f.Name(), cache) != nil {
				_ = os.Remove(f.Name())
			}
		}
	}
	return kf, nil
}

// maxKeyframeCache is more than the JSON of maxKeyframes timestamps takes.
const maxKeyframeCache = 32 * maxKeyframes

// readKeyframes returns a cached keyframe list, or nil. A list over
// maxKeyframes is ignored (and then replaced): versions before the limit
// cached the cues of any file whole.
func readKeyframes(cache string) []float64 {
	f, err := os.Open(cache) // #nosec G304 -- server cache path
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.Size() > maxKeyframeCache {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyframeCache+1))
	if err != nil || len(b) > maxKeyframeCache {
		return nil
	}
	var kf []float64
	if json.Unmarshal(b, &kf) != nil || len(kf) == 0 || len(kf) > maxKeyframes {
		return nil
	}
	cached(cache)
	return kf
}

// coversDuration reports whether a cue list can stand for the keyframes of
// a file of the probed duration. Cues that leave long stretches without a
// keyframe (incomplete indexes) would make huge segments, and cues that go on
// past the end of the file do not describe it: the playlist would list
// segments that are never made. Without a duration neither can be told.
func coversDuration(kf []float64, duration float64) bool {
	if len(kf) == 0 || kf[0] > 5 || math.IsNaN(duration) || duration <= 0 {
		return false
	}
	// The timestamps of a file may start after zero (by kf[0] at most), which
	// its duration may or may not include.
	if kf[len(kf)-1] > duration+kf[0]+1 {
		return false
	}
	prev := kf[0]
	for _, t := range kf[1:] {
		if t-prev > 30 {
			return false
		}
		prev = t
	}
	return duration-prev <= 30
}

// scanKeyframes lists the keyframe timestamps of a stream with ffprobe.
func (s *Service) scanKeyframes(ctx context.Context, path string, index int) ([]float64, error) {
	in, _, err := s.open(path)
	if err != nil {
		return nil, err
	}
	defer in.File.Close()
	ctx, cancel := context.WithTimeout(ctx, s.cfg.JobTimeout.Duration)
	defer cancel()
	cmd := s.runner.Command(ctx, "ffprobe", in, "", func(input string) []string {
		return append([]string{"-v", "error", "-select_streams", strconv.Itoa(index),
			"-show_entries", "packet=pts_time,flags", "-of", "csv=p=0"}, headerProbeArgs(input)...)
	})
	// ffprobe writes a line per packet, which for a file of many small
	// packets is far more than the file: it is read as it comes, keeping
	// only the keyframes, and of those no more than a playable file has.
	var stderr stderrBuffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("%w: keyframe scan: %v", ErrConvert, err)
	}
	var kf []float64
	tooMany := false
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		ts, flags, ok := strings.Cut(sc.Text(), ",")
		if !ok || !strings.HasPrefix(flags, "K") {
			continue
		}
		if t, err := strconv.ParseFloat(ts, 64); err == nil && !math.IsNaN(t) && !math.IsInf(t, 0) {
			if len(kf) >= maxKeyframes {
				tooMany = true
				cancel()
				break
			}
			kf = append(kf, t)
		}
	}
	_, _ = io.Copy(io.Discard, out) // let ffprobe finish
	err = cmd.Wait()
	if tooMany {
		return nil, fmt.Errorf("%w: %w: keyframe scan: more than %d keyframes", ErrConvert, errUnplayable, maxKeyframes)
	}
	if err == nil {
		err = sc.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("%w: keyframe scan: %v: %s", ErrConvert, err, bytes.TrimSpace(stderr.buf.Bytes()))
	}
	sort.Float64s(kf)
	return kf, nil
}

// maxKeyframes bounds the keyframes of a file played as live HLS: a day of
// video with a keyframe every quarter second.
const maxKeyframes = 4 * 86400

// snapKeyframe returns the keyframe time nearest to t, if close. ffprobe's
// packet scan and ffmpeg read MP4 edit lists differently, by up to the
// B-frame delay or the audio priming, which must not move a fragment across
// a segment boundary. Keyframes are much further apart than this.
func snapKeyframe(kf []float64, t float64) float64 {
	best, dist := t, 0.2
	i := sort.SearchFloat64s(kf, t)
	for _, j := range []int{i - 1, i} {
		if j >= 0 && j < len(kf) && math.Abs(kf[j]-t) <= dist {
			best, dist = kf[j], math.Abs(kf[j]-t)
		}
	}
	return best
}

// segmentAt returns the segment containing time t.
func segmentAt(bounds []float64, t float64) int {
	const eps = 0.005 // keyframe times are exact to the millisecond
	i := sort.Search(len(bounds)-1, func(i int) bool { return bounds[i] > t+eps }) - 1
	return max(i, 0)
}
