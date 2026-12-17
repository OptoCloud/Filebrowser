package media

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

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

// keyframes returns the keyframe times of the video stream (the nth video
// stream), cached on disk.
func (s *Service) keyframes(ctx context.Context, userID int64, path string, index, nth int) ([]float64, error) {
	in, fi, err := s.open(path)
	if err != nil {
		return nil, err
	}
	defer in.File.Close()
	cache, err := s.cachePath("keyframes", cacheKey(path, fi, "keyframes-"+strconv.Itoa(index)), ".json")
	if err != nil {
		return nil, err
	}
	var kf []float64
	if b, err := os.ReadFile(cache); err == nil && json.Unmarshal(b, &kf) == nil && len(kf) > 0 { // #nosec G304 -- server cache path
		cached(cache)
		return kf, nil
	}
	if kf, err = matroskaKeyframes(in.File, nth); err != nil || !coversDuration(kf, s.probeDuration(ctx, path)) {
		// No (complete) index: read every packet of the video stream.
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
		return nil, fmt.Errorf("%w: no keyframes", ErrConvert)
	}
	if b, err := json.Marshal(kf); err == nil {
		_ = os.WriteFile(cache, b, 0o600)
	}
	return kf, nil
}

func (s *Service) probeDuration(ctx context.Context, path string) float64 {
	if p, err := s.Probe(ctx, path); err == nil {
		return p.Duration
	}
	return 0
}

// coversDuration rejects cue lists that leave long stretches without a
// keyframe (incomplete indexes), which would make huge segments.
func coversDuration(kf []float64, duration float64) bool {
	if len(kf) == 0 || kf[0] > 5 {
		return false
	}
	prev := kf[0]
	for _, t := range append(kf[1:], duration) {
		if t-prev > 30 {
			return false
		}
		prev = t
	}
	return true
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
		if t, err := strconv.ParseFloat(ts, 64); err == nil {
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
		return nil, fmt.Errorf("%w: keyframe scan: more than %d keyframes", ErrConvert, maxKeyframes)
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
