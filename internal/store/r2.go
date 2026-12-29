package store

import (
	"context"
	"time"
)

// R2Upload is an upload through the R2 buffer (see migrations 0010 and 0015).
type R2Upload struct {
	ID        string
	Owner     string
	UserID    int64
	DestDir   string
	Name      string
	Size      int64
	PartSize  int64
	ObjectKey string
	UploadID  string
	State     string
	Parts     []byte
	Attempts  int
	Error     string
	FinalPath string
	CreatedAt time.Time
	UpdatedAt time.Time
	// ProgressBytes is what the bucket was last seen to hold of the upload,
	// and ProgressAt when that last grew.
	ProgressBytes int64
	ProgressAt    time.Time
	// Exempt marks an upload that is held only to the room as a whole, not
	// to its user's share of it: an administrator's own, made signed in.
	Exempt bool
	// FailingSince is when the pulls of the upload began to fail (nil: none
	// has), and Interrupted how many in a row never returned.
	FailingSince *time.Time
	Interrupted  int
}

// States of an R2Upload. The first four hold quota and bucket space. Every
// step from one to the next is taken with the state it leaves as a condition
// (MoveR2Upload, BeginR2Completion, FinishR2Upload), so two requests can
// never both take it: an upload that is being completed cannot be cancelled,
// and one that was cancelled cannot be completed.
const (
	R2Uploading  = "uploading"
	R2Completing = "completing"
	R2Uploaded   = "uploaded"
	R2Pulling    = "pulling"
	R2Done       = "done"
	R2Failed     = "failed"
	R2Expired    = "expired"
)

const r2Cols = `id, owner, user_id, dest_dir, name, size, part_size, object_key, upload_id, state, parts, attempts, error, final_path, created_at, updated_at, progress_bytes, progress_at, exempt, failing_since, interrupted`

// r2Pending are the states that hold quota and bucket space.
const r2Pending = `('uploading', 'completing', 'uploaded', 'pulling')`

func (s *Store) CreateR2Upload(ctx context.Context, u *R2Upload) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO r2_uploads (id, owner, user_id, dest_dir, name, size, part_size, object_key, upload_id, exempt)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, u.ID, u.Owner, u.UserID, u.DestDir, u.Name, u.Size, u.PartSize, u.ObjectKey, u.UploadID, u.Exempt)
	return err
}

func (s *Store) R2Upload(ctx context.Context, id string) (*R2Upload, error) {
	return queryOne[R2Upload](ctx, s, `SELECT `+r2Cols+` FROM r2_uploads WHERE id = $1`, id)
}

// NoteR2Progress records that the bucket holds bytes of an upload that is
// being sent, if that is more than was seen before. Only this keeps such an
// upload from being given up: it is what arrived, not what was asked for.
func (s *Store) NoteR2Progress(ctx context.Context, id string, bytes int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE r2_uploads SET progress_bytes = $2, progress_at = now()
		WHERE id = $1 AND state = 'uploading' AND progress_bytes < $2`, id, bytes)
	return err
}

// MoveR2Upload takes an upload from one state to another, reporting
// whether it was in the first: two requests cannot both take the step.
func (s *Store) MoveR2Upload(ctx context.Context, id, from, to string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE r2_uploads SET state = $3, updated_at = now() WHERE id = $1 AND state = $2`, id, from, to)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// BeginR2Completion takes an upload that is being sent to completing,
// recording the parts it is made of, and reports whether it was being sent.
// It is the one step out of uploading besides expiry, and only one of the
// two can be taken.
func (s *Store) BeginR2Completion(ctx context.Context, id string, parts []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE r2_uploads SET state = 'completing', parts = $2, updated_at = now()
		WHERE id = $1 AND state = 'uploading'`, id, parts)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// FinishR2Upload ends an upload that is in from in state (done, failed or
// expired). It returns ErrNotFound if the upload is not in from, so what an
// ended upload held is given back once and by whoever ended it.
func (s *Store) FinishR2Upload(ctx context.Context, id, from, state, finalPath, errText string) error {
	return affected(s.pool.Exec(ctx, `UPDATE r2_uploads SET state = $3, final_path = $4, error = $5, updated_at = now()
		WHERE id = $1 AND state = $2`, id, from, state, finalPath, errText))
}

// RetryR2Upload puts a pull that failed back in line, counting the attempt
// and noting, at the first, since when the upload's pulls have failed.
func (s *Store) RetryR2Upload(ctx context.Context, id, errText string) error {
	_, err := s.pool.Exec(ctx, `UPDATE r2_uploads SET state = 'uploaded', attempts = attempts + 1, interrupted = 0,
		failing_since = COALESCE(failing_since, now()), error = $2, updated_at = now()
		WHERE id = $1 AND state = 'pulling'`, id, errText)
	return err
}

// RequeueInterruptedPulls puts the pulls that never returned back in line,
// as attempts that failed. It is called only between batches by the sole R2
// worker.
func (s *Store) RequeueInterruptedPulls(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `UPDATE r2_uploads SET state = 'uploaded', attempts = attempts + 1, interrupted = interrupted + 1,
		failing_since = COALESCE(failing_since, now()), updated_at = now()
		WHERE state = 'pulling'`)
	return err
}

// SetR2UploadDest records the folder that an upload which is being pulled is
// placed in, where that is no longer the one it was begun for.
func (s *Store) SetR2UploadDest(ctx context.Context, id, dir string) error {
	return affected(s.pool.Exec(ctx, `UPDATE r2_uploads SET dest_dir = $2 WHERE id = $1 AND state = 'pulling'`, id, dir))
}

// R2UploadsIn lists the uploads in a state, oldest first. A pull that failed
// waits before it is listed again: 30 seconds, doubling with each attempt up
// to an hour.
func (s *Store) R2UploadsIn(ctx context.Context, state string, limit int) ([]*R2Upload, error) {
	return queryAll[R2Upload](ctx, s, `SELECT `+r2Cols+` FROM r2_uploads WHERE state = $1
        AND (state <> 'uploaded' OR attempts = 0 OR updated_at <= now() - LEAST(
            interval '30 seconds' * power(2::float8, LEAST(attempts, 16) - 1), interval '1 hour'))
        ORDER BY updated_at LIMIT $2`, state, limit)
}

// R2UploadsPending lists the uploads that hold quota and bucket space.
func (s *Store) R2UploadsPending(ctx context.Context) ([]*R2Upload, error) {
	return queryAll[R2Upload](ctx, s, `SELECT `+r2Cols+` FROM r2_uploads WHERE state IN `+r2Pending)
}

// R2PendingBytes is how much the pending uploads may come to hold in the bucket.
func (s *Store) R2PendingBytes(ctx context.Context) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(SUM(size), 0)::bigint FROM r2_uploads WHERE state IN `+r2Pending).Scan(&n)
	return n, err
}

// R2Held is what the pending uploads counted against one user's quota may
// come to hold in the bucket.
type R2Held struct {
	// OwnBytes is the user's own (but for the exempt ones, see R2Upload), and
	// LinkBytes what came through the user's drop links.
	OwnBytes, LinkBytes int64
	// Sending is how many of one owner's are still being sent.
	Sending int
}

// R2PendingOf is what the pending uploads counted against the quota of the
// user userID hold, and how many of those of owner (the user, or one drop
// link of theirs) are still being sent.
func (s *Store) R2PendingOf(ctx context.Context, userID int64, owner string) (h R2Held, err error) {
	err = s.pool.QueryRow(ctx, `SELECT
			COALESCE(SUM(size) FILTER (WHERE owner NOT LIKE 's:%' AND NOT exempt), 0)::bigint,
			COALESCE(SUM(size) FILTER (WHERE owner LIKE 's:%'), 0)::bigint,
			COUNT(*) FILTER (WHERE owner = $2 AND NOT exempt AND state = 'uploading')::int
		FROM r2_uploads WHERE user_id = $1 AND state IN `+r2Pending, userID, owner).Scan(&h.OwnBytes, &h.LinkBytes, &h.Sending)
	return h, err
}

// DeleteR2UploadsBefore forgets ended uploads older than cutoff.
func (s *Store) DeleteR2UploadsBefore(ctx context.Context, cutoff time.Time) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM r2_uploads WHERE state IN ('done', 'failed', 'expired') AND updated_at < $1`, cutoff)
	return err
}
