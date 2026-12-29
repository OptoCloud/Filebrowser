package server

import (
	"context"
	"log/slog"
	"runtime/debug"
	"time"
)

// Janitor runs periodic cleanup until ctx is done.
func (s *Server) Janitor(ctx context.Context) {
	s.hooks.Run(ctx)
	if s.r2 != nil {
		go s.r2.Run(ctx)
	}
	t := time.NewTicker(janitorEvery)
	defer t.Stop()
	for {
		func() {
			defer func() {
				if v := recover(); v != nil {
					slog.Error("panic in cleanup", "err", v, "stack", string(debug.Stack()))
				}
			}()
			s.cleanup(ctx)
		}()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) cleanup(ctx context.Context) {
	now := time.Now()
	s.refreshCloudflareRanges(ctx)
	if n, err := s.store.DeleteSessionsBefore(ctx, now.Add(-s.cfg.Session.IdleTimeout.Duration), now); err != nil {
		slog.Error("session cleanup", "err", err)
	} else if n > 0 {
		slog.Info("expired sessions removed", "count", n)
	}
	if s.cfg.Trash.RetentionDays > 0 {
		cutoff := now.AddDate(0, 0, -s.cfg.Trash.RetentionDays)
		if n, err := s.files.PurgeOlderThan(ctx, cutoff); err != nil {
			slog.Error("trash purge", "err", err)
		} else if n > 0 {
			slog.Info("trash purged", "count", n)
		}
	}
	if n, err := s.shares.UpgradeFileIDs(ctx); err != nil {
		slog.Error("share file identities", "err", err)
	} else if n > 0 {
		slog.Info("share file identities completed", "count", n)
	}
	// Keep expired/revoked shares for 30 days for the owner's reference.
	if _, err := s.store.DeleteSharesExpiredBefore(ctx, now.AddDate(0, 0, -keepEndedDays)); err != nil {
		slog.Error("share cleanup", "err", err)
	}
	if err := s.store.DeleteAPITokensBefore(ctx, now.AddDate(0, 0, -keepEndedDays)); err != nil {
		slog.Error("token cleanup", "err", err)
	}
	if err := s.store.DeleteFileTypesBefore(ctx, now.AddDate(0, 0, -keepFileTypesDays)); err != nil {
		slog.Error("file type cleanup", "err", err)
	}
	s.uploads.Cleanup(staleUpload)
	s.pending.gc()
	s.webauthn.GC()
	if s.media != nil {
		s.media.Evict(ctx)
	}
}
