package shares

import (
	"context"
	"errors"

	"filebrowser/internal/store"
)

// Refresh resolves the share of r again, as it is now. A Resolved is true
// when a request arrives; an upload or a zip can last long after that, and
// the link may meanwhile be revoked or expire, its owner be disabled or lose
// the path. What lasts asks again before it acts. Like Resolve it returns
// ErrInvalid for a share that no longer stands.
func (s *Service) Refresh(ctx context.Context, r *Resolved) (*Resolved, error) {
	sh, err := s.Store.ShareByID(ctx, r.Share.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrInvalid
	} else if err != nil {
		return nil, err
	}
	return s.ResolveStored(ctx, sh)
}
