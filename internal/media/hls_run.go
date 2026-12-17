package media

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func (s *Service) hlsRun(ctx context.Context, h *hlsSession, r *hlsRun, userID int64) error {
	release, err := s.runner.Acquire(ctx, userID)
	if err != nil {
		if ctx.Err() != nil {
			return errStopRun
		}
		return err
	}
	defer release()
	in, _, err := s.open(h.path)
	if err != nil {
		return err
	}
	defer in.File.Close()
	// -seek_timestamp: -ss is a timestamp, as are the keyframe times; the
	// demuxer seeks to a keyframe at or before it, and earlier fragments are
	// dropped below.
	ss := strconv.FormatFloat(h.bounds[r.start]+0.001, 'f', 6, 64)
	movflags := "+frag_keyframe+empty_moov+default_base_moof+frag_discont"
	if h.spec.audio >= 0 && !h.spec.transcodeAudio {
		// A copied AC3/E-AC3 track has its parameters in the first packet.
		// Not with the AAC encoder: its delay merges the first fragments.
		movflags += "+delay_moov"
	}
	cmd := s.runner.Command(ctx, "ffmpeg", in, "", func(input string) []string {
		args := ffmpegArgs(input, "-copyts", "-seek_timestamp", "1", "-ss", ss)
		// Transcoded audio is stereo: AAC encoding must stay well ahead of playback on slow CPUs,
		// and ffmpeg's encoder is several times slower for 5.1.
		args = append(args, streamArgs(h.probe, h.video, h.spec, 2)...)
		return append(args, "-sn", "-dn", "-map_chapters", "-1", "-map_metadata", "-1",
			"-avoid_negative_ts", "disabled", "-output_ts_offset", strconv.FormatFloat(hlsTSOffset, 'f', -1, 64),
			"-use_editlist", "0", "-f", "mp4",
			"-movflags", movflags, "pipe:1")
	})
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr stderrBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	waited := false
	// wait is called at the end of the output: a killed ffmpeg also ends it
	// at a box boundary, so the last segment is complete only if ffmpeg
	// succeeded.
	wait := func() error {
		waited = true
		if err := cmd.Wait(); err != nil {
			if ctx.Err() != nil {
				return errStopRun
			}
			return fmt.Errorf("%w: ffmpeg: %v: %s", ErrConvert, err, stderr.buf.String())
		}
		return nil
	}
	err = s.hlsSplit(h, r, bufio.NewReaderSize(stdout, 1<<20), wait)
	stopped := ctx.Err() != nil // stopped from outside, before the cancel below
	if !waited {
		r.cancel() // stop ffmpeg; its exit status no longer matters
		_ = cmd.Wait()
	}
	switch {
	case err == nil:
		return nil
	case stopped || errors.Is(err, errStopRun):
		return errStopRun
	case !waited:
		return fmt.Errorf("%w (ffmpeg: %s)", err, bytes.TrimSpace(stderr.buf.Bytes()))
	}
	return err
}

// hlsSplit reads ffmpeg's fragmented MP4 output and writes the planned
// segments. It returns errStopRun when the run should stop early; at the end
// of the output it calls wait before keeping the last segment.
func (s *Service) hlsSplit(h *hlsSession, r *hlsRun, out io.Reader, wait func() error) error {
	ftyp, err := readBox(out, 1<<10)
	if err != nil || ftyp.typ != "ftyp" {
		return errBadMP4
	}
	moov, err := readBox(out, 4<<20)
	if err != nil || moov.typ != "moov" {
		return errBadMP4
	}
	track, timescale, err := mp4VideoTrack(moov.raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConvert, err)
	}
	s.hlsMu.Lock()
	needInit := !h.init
	s.hlsMu.Unlock()
	if needInit {
		// Every run writes the same initialization section.
		if err := writeAtomic(filepath.Join(h.dir, "init.mp4"), append(ftyp.raw, moov.raw...)); err != nil {
			return err
		}
		s.hlsMu.Lock()
		h.init = true
		h.broadcast()
		s.hlsMu.Unlock()
	}

	cur := -1 // segment being written, -1 while skipping pre-roll
	var f *os.File
	defer func() {
		if f != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	finish := func() error {
		if f == nil {
			return nil
		}
		name := f.Name()
		var size int64
		fi, err := f.Stat()
		if err == nil {
			size = fi.Size()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		f = nil
		if err == nil {
			err = os.Rename(name, h.segPath(cur))
		}
		if err != nil {
			_ = os.Remove(name)
			return err
		}
		s.hlsMu.Lock()
		defer s.hlsMu.Unlock()
		h.have[cur] = true
		h.size[cur] = size
		s.hlsBytes += size
		r.next = cur + 1
		s.trimHLS()
		h.broadcast()
		return nil
	}
	for {
		box, err := readBox(out, 64<<20)
		if errors.Is(err, io.EOF) {
			if err := wait(); err != nil {
				return err
			}
			return finish()
		} else if err != nil {
			return err
		}
		if box.typ == "moof" {
			if ticks, ok := moofVideoPTS(box.raw, track); ok {
				t := snapKeyframe(h.keyframes, float64(ticks)/float64(timescale)-hlsTSOffset)
				i := segmentAt(h.bounds, t)
				if i != cur {
					if err := finish(); err != nil {
						return err
					}
					if i < r.start {
						cur = -1
					} else {
						if err := s.hlsContinue(h, i); err != nil {
							return err
						}
						cur = i
						if f, err = os.CreateTemp(h.dir, "s"+strconv.Itoa(i)+"-*.tmp"); err != nil {
							return err
						}
					}
				}
			}
		}
		if f == nil || (box.typ != "moof" && box.typ != "mdat") {
			if box.typ == "mdat" {
				if _, err := io.CopyN(io.Discard, out, box.size); err != nil {
					return errBadMP4
				}
			}
			continue
		}
		if _, err := f.Write(box.raw); err != nil {
			return err
		}
		if box.typ == "mdat" {
			if _, err := io.CopyN(f, out, box.size); err != nil {
				return err
			}
		}
	}
}

// hlsContinue decides whether the run should go on to produce segment i.
func (s *Service) hlsContinue(h *hlsSession, i int) error {
	s.hlsMu.Lock()
	defer s.hlsMu.Unlock()
	switch {
	case h.have[i]:
		return errStopRun // produced by an earlier run
	case h.bounds[i]-h.bounds[h.lastReq] > hlsMaxAhead:
		return errStopRun // far enough ahead of playback; refill restarts it
	case time.Since(h.lastUsed) > hlsIdle:
		return errStopRun // nobody is watching
	}
	return nil
}

func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	return os.Rename(f.Name(), path)
}
