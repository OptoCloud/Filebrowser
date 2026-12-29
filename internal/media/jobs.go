package media

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"filebrowser/internal/files"
	"filebrowser/internal/store"
)

// Job is a remux/transcode in progress (or finished).
type Job struct {
	Path     string  `json:"path"`
	Variant  string  `json:"variant"`
	State    string  `json:"state"` // queued, running, done, failed
	Progress float64 `json:"progress"`
	Error    string  `json:"error,omitempty"`

	key      string
	userID   int64
	finished time.Time
}

// Prepare ensures the variant exists in the cache, starting a background job
// if necessary. It returns the current job state.
func (s *Service) Prepare(ctx context.Context, userID int64, path, variant string) (*Job, error) {
	spec, err := parseVariant(variant)
	if err != nil {
		return nil, files.ErrBadPath
	}
	fi, err := s.fs.Stat(path)
	if err != nil {
		return nil, err
	}
	if _, err := s.store.MediaCache(ctx, path, fi.Size(), fi.ModTime().UnixNano(), variant); err == nil {
		return &Job{Path: path, Variant: variant, State: "done", Progress: 1}, nil
	}
	key := cacheKey(path, fi, variant)
	if j := s.job(key); j != nil && j.State != "failed" {
		return j, nil
	}
	probe, err := s.Probe(ctx, path)
	if err != nil {
		return nil, err
	}
	if spec.audio >= 0 && !hasStream(probe, spec.audio, "audio") {
		return nil, files.ErrBadPath
	}
	in, fi, err := s.open(path)
	if err != nil {
		return nil, err
	}

	s.jobsMu.Lock()
	if j, ok := s.jobs[key]; ok && j.State != "failed" {
		snap := *j
		s.jobsMu.Unlock()
		_ = in.File.Close()
		return &snap, nil
	}
	active := 0
	for _, j := range s.jobs {
		if j.userID == userID && (j.State == "queued" || j.State == "running") {
			active++
		}
	}
	if active >= max(s.cfg.MaxJobsPerUser, 1) {
		s.jobsMu.Unlock()
		_ = in.File.Close()
		return nil, ErrBusy
	}
	j := &Job{Path: path, Variant: variant, State: "queued", key: key, userID: userID}
	s.jobs[key] = j
	snap := *j
	s.jobsMu.Unlock()

	go func() { // #nosec G118 -- conversion jobs intentionally outlive the request
		defer in.File.Close()
		release, err := s.runner.Acquire(context.Background(), userID)
		if err == nil {
			s.setState(j, "running")
			_, err = guard(func() (struct{}, error) { return struct{}{}, s.runJob(j, in, fi, probe, spec) })
			release()
		}
		s.jobsMu.Lock()
		j.finished = time.Now()
		if err != nil {
			j.State, j.Error = "failed", "conversion failed"
			slog.Error("media job failed", "path", path, "variant", variant, "err", err)
		} else {
			j.State, j.Progress = "done", 1
		}
		s.jobsMu.Unlock()
		s.Evict(context.Background())
	}()
	return &snap, nil
}

func (s *Service) job(key string) *Job {
	s.jobsMu.Lock()
	defer s.jobsMu.Unlock()
	if j, ok := s.jobs[key]; ok {
		snap := *j
		return &snap
	}
	return nil
}

func (s *Service) setState(j *Job, state string) {
	s.jobsMu.Lock()
	j.State = state
	s.jobsMu.Unlock()
}

func hasStream(p *Probe, idx int, typ string) bool {
	for _, st := range p.Streams {
		if st.Index == idx && st.Type == typ {
			return true
		}
	}
	return false
}

// JobStatus returns the state of a job started by Prepare.
func (s *Service) JobStatus(ctx context.Context, path, variant string) (*Job, error) {
	fi, err := s.fs.Stat(path)
	if err != nil {
		return nil, err
	}
	if _, err := s.store.MediaCache(ctx, path, fi.Size(), fi.ModTime().UnixNano(), variant); err == nil {
		return &Job{Path: path, Variant: variant, State: "done", Progress: 1}, nil
	}
	if j := s.job(cacheKey(path, fi, variant)); j != nil {
		return j, nil
	}
	return nil, files.ErrNotFound
}

func (s *Service) runJob(j *Job, in *Input, fi fs.FileInfo, probe *Probe, spec variantSpec) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.JobTimeout.Duration)
	defer cancel()
	out, err := s.cachePath("media", j.key, ".mp4")
	if err != nil {
		return err
	}
	jobDir, done, err := s.jobDir()
	if err != nil {
		return err
	}
	defer done()
	tmp := filepath.Join(jobDir, "out.mp4")

	var video *Stream
	for i := range probe.Streams {
		if st := probe.Streams[i]; st.Type == "video" && !st.AttachedPic {
			video = &probe.Streams[i]
			break
		}
	}
	cmd := s.runner.Command(ctx, "ffmpeg", in, jobDir, func(input string) []string {
		args := append(ffmpegArgs(input), streamArgs(probe, video, spec, 6)...)
		return append(args, "-sn", "-dn", "-map_chapters", "-1", "-movflags", "+faststart",
			"-f", "mp4", "-progress", "pipe:1", "-nostats", tmp)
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
	trackProgress(stdout, probe.Duration, func(p float64) {
		s.jobsMu.Lock()
		j.Progress = p
		s.jobsMu.Unlock()
	})
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("ffmpeg: %w: %s", err, stderr.buf.String())
	}
	if err := publish(tmp, out, nil); err != nil {
		return err
	}
	st, err := os.Stat(out)
	if err != nil {
		return err
	}
	name := cacheName("media", j.key, ".mp4")
	old, err := s.store.PutMediaCache(ctx, &store.MediaCacheEntry{
		SourcePath: j.Path, SourceSize: fi.Size(), SourceMtime: fi.ModTime().UnixNano(), Variant: j.Variant,
		CachePath: name, Bytes: st.Size(), LastUsedAt: time.Now(),
	})
	s.removeStored(old, "media", ".mp4", name)
	return err
}
