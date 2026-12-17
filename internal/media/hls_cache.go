package media

import (
	"os"
	"slices"
	"time"
)

// evictHLS stops idle runs and deletes sessions unused for hlsTTL.
func (s *Service) evictHLS() {
	s.hlsMu.Lock()
	defer s.hlsMu.Unlock()
	for _, h := range s.hls {
		if time.Since(h.lastUsed) > hlsTTL {
			if h.run != nil {
				h.run.cancel()
				continue // deleted next time, once the run has exited
			}
			s.dropHLS(h)
		}
	}
}

// hlsBehind is how many segments before the playhead trimHLS keeps (a short
// seek back should not need a new run).
const hlsBehind = 5

// hlsBudget caps the disk used by live HLS segments: a quarter of the media
// cache cap, or none when that is unlimited.
func (s *Service) hlsBudget() int64 { return s.cfg.CacheMaxBytes / 4 }

// trimHLS brings the segments on disk back under hlsBudget: first whole idle
// sessions, least recently used first, then segments well behind playback.
// Segments are made on request, so anything deleted is made again if needed;
// what is left over the budget is ahead of playback, which hlsMaxAhead and
// the job slots bound. The caller holds hlsMu.
func (s *Service) trimHLS() {
	budget := s.hlsBudget()
	if budget <= 0 || s.hlsBytes <= budget {
		return
	}
	idle := make([]*hlsSession, 0, len(s.hls))
	for _, h := range s.hls {
		if h.run == nil && time.Since(h.lastUsed) > hlsIdle {
			idle = append(idle, h)
		}
	}
	slices.SortFunc(idle, func(a, b *hlsSession) int { return a.lastUsed.Compare(b.lastUsed) })
	for _, h := range idle {
		if s.hlsBytes <= budget {
			return
		}
		s.dropHLS(h)
	}
	for _, h := range s.hls {
		for i := 0; i < h.lastReq-hlsBehind && s.hlsBytes > budget; i++ {
			// A segment that is open cannot be removed on Windows; it stays.
			if h.have[i] && os.Remove(h.segPath(i)) == nil {
				h.have[i] = false
				s.hlsBytes -= h.size[i]
				h.size[i] = 0
			}
		}
	}
}

// dropHLS forgets a session without a run and deletes its files. The caller
// holds hlsMu.
func (s *Service) dropHLS(h *hlsSession) {
	delete(s.hls, h.key)
	for _, n := range h.size {
		s.hlsBytes -= n
	}
	_ = os.RemoveAll(h.dir)
}
