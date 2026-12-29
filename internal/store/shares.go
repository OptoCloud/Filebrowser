package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type Share struct {
	ID            int64      `json:"id"`
	TokenHash     []byte     `json:"-"`
	OwnerID       int64      `json:"owner_id"`
	Path          string     `json:"path"`
	IsDir         bool       `json:"is_dir"`
	Kind          string     `json:"kind"` // download or upload
	PasswordHash  string     `json:"-"`
	ExpiresAt     time.Time  `json:"expires_at"`
	MaxDownloads  int        `json:"max_downloads"`
	DownloadCount int        `json:"download_count"`
	CreatedAt     time.Time  `json:"created_at"`
	RevokedAt     *time.Time `json:"revoked_at"`
	// FileID identifies the shared file or folder (see files.FS.FileID).
	FileID string `json:"-"`
	// Limits of a drop link (0 or empty: the server default), and what it
	// has accepted so far, uploads in progress included.
	MaxBytes      int64    `json:"max_bytes"`
	MaxFiles      int      `json:"max_files"`
	MaxFileBytes  int64    `json:"max_file_bytes"`
	AllowedTypes  []string `json:"allowed_types"`
	SingleSession bool     `json:"single_session"`
	SessionHash   []byte   `json:"-"`
	UploadBytes   int64    `json:"upload_bytes"`
	UploadFiles   int      `json:"upload_files"`
	// Slug is a link name chosen by the owner, used in place of the token.
	Slug  string `json:"slug"`
	Title string `json:"title"`
	Note  string `json:"note"`
	// AskName makes a drop link ask uploaders for their name.
	AskName bool `json:"ask_name"`
	// TokenID is the API token the share was made with, if it was made with
	// one. The share is that token's and ends with it: TokenEnds is when the
	// token was revoked or expires, if either (see TokenEnded).
	TokenID   *int64     `json:"token_id"`
	TokenEnds *time.Time `json:"-"`
}

// TokenEnded reports a share whose API token has been revoked or has expired
// by now. Such a share no longer works, whatever ended the token.
func (sh *Share) TokenEnded(now time.Time) bool {
	return sh.TokenEnds != nil && !now.Before(*sh.TokenEnds)
}

// shareCols reads from the table under its own name: the end of the share's
// token is looked up beside the row, so every reader of a share has it.
const shareCols = `id, token_hash, owner_id, path, is_dir, kind, password_hash, expires_at, max_downloads, download_count, created_at, revoked_at, file_id,
	max_bytes, max_files, max_file_bytes, allowed_types, single_session, session_hash, upload_bytes, upload_files,
	slug, title, note, ask_name, token_id,
	(SELECT LEAST(t.revoked_at, t.expires_at) FROM api_tokens t WHERE t.id = shares.token_id)`

// ShareNameQuarantine is how long a link name stays with the user who last
// used it, counted from when the share that carried it was due to expire.
// Links with the name may still be in circulation: until then nobody else can
// make them lead to a share of their own. (Migration 0014 names the same
// time for the shares that existed before it.)
const ShareNameQuarantine = 365 * 24 * time.Hour

// ShareNameDeletedHold is how long the link names of a deleted user stay
// taken, where ShareNameQuarantine would keep them for longer. They have no
// owner who could use them again, so the full time would only keep them from
// everyone; this still leaves the links that are in circulation a while to
// be forgotten. An administrator can let a name go sooner (ReleaseShareName).
const ShareNameDeletedHold = 30 * 24 * time.Hour

// CreateShare stores a new share. One with a link name also takes the name:
// ErrConflict if it is another user's (see ShareNameQuarantine) or is on one
// of the owner's own shares that has not been revoked.
func (s *Store) CreateShare(ctx context.Context, sh *Share) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The share is stored before its name is asked for. What makes a share
		// impossible to store then fails in the same way whoever has the
		// name, and so does not tell a name that is taken from one that is
		// free without leaving a share behind.
		err := tx.QueryRow(ctx, `INSERT INTO shares (token_hash, owner_id, path, is_dir, kind, password_hash, expires_at, max_downloads, file_id,
				max_bytes, max_files, max_file_bytes, allowed_types, single_session, slug, title, note, ask_name, token_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING id, created_at`,
			sh.TokenHash, sh.OwnerID, sh.Path, sh.IsDir, sh.Kind, sh.PasswordHash, sh.ExpiresAt, sh.MaxDownloads, sh.FileID,
			sh.MaxBytes, sh.MaxFiles, sh.MaxFileBytes, append([]string{}, sh.AllowedTypes...), sh.SingleSession,
			sh.Slug, sh.Title, sh.Note, sh.AskName, sh.TokenID,
		).Scan(&sh.ID, &sh.CreatedAt)
		if err != nil || sh.Slug == "" {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO share_names AS n (slug, owner_id, held_until) VALUES ($1, $2, $3)
			ON CONFLICT (slug) DO UPDATE SET owner_id = EXCLUDED.owner_id, held_until = GREATEST(n.held_until, EXCLUDED.held_until)
			WHERE n.owner_id = EXCLUDED.owner_id OR n.held_until < now()`,
			sh.Slug, sh.OwnerID, sh.ExpiresAt.Add(ShareNameQuarantine))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrConflict // rolls the share back
		}
		return nil
	})
	if isUniqueViolation(err) {
		return ErrConflict // the name is on a share that is not revoked
	}
	return err
}

// ShareName is a link name that is taken, and by whom.
type ShareName struct {
	Slug string `json:"slug"`
	// OwnerID and Owner are nil for a name whose user was deleted.
	OwnerID   *int64    `json:"owner_id"`
	Owner     *string   `json:"owner"`
	HeldUntil time.Time `json:"held_until"`
}

// ReleaseShareName lets go of a link name before its time is over (see
// ShareNameQuarantine), so that any user can put it on a share. That is an
// administrator's decision: links with the name may still be in circulation,
// and will lead to whatever share takes it next. It returns what was held.
//
// ErrNotFound if nobody holds the name, and ErrConflict if a share that has
// neither been revoked nor expired carries it: the name is not taken from
// under a link that works. A share that has expired but is still on record
// is marked revoked, since it would keep the name to itself otherwise.
func (s *Store) ReleaseShareName(ctx context.Context, slug string, at time.Time) (*ShareName, error) {
	var name ShareName
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT n.slug, n.owner_id, u.username, n.held_until
			FROM share_names n LEFT JOIN users u ON u.id = n.owner_id WHERE n.slug = $1 FOR UPDATE OF n`, slug).
			Scan(&name.Slug, &name.OwnerID, &name.Owner, &name.HeldUntil)
		if err != nil {
			return notFound(err)
		}
		var inUse bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM shares
			WHERE slug = $1 AND revoked_at IS NULL AND expires_at > $2)`, slug, at).Scan(&inUse); err != nil {
			return err
		}
		if inUse {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE shares SET revoked_at = $2 WHERE slug = $1 AND revoked_at IS NULL`, slug, at); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM share_names WHERE slug = $1`, slug)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &name, nil
}

// ShareBySlug finds the share that currently has the link name slug.
func (s *Store) ShareBySlug(ctx context.Context, slug string) (*Share, error) {
	return queryOne[Share](ctx, s, `SELECT `+shareCols+` FROM shares WHERE slug = $1 AND revoked_at IS NULL`, slug)
}

func (s *Store) ShareByTokenHash(ctx context.Context, hash []byte) (*Share, error) {
	return queryOne[Share](ctx, s, `SELECT `+shareCols+` FROM shares WHERE token_hash = $1`, hash)
}

func (s *Store) ShareByID(ctx context.Context, id int64) (*Share, error) {
	return queryOne[Share](ctx, s, `SELECT `+shareCols+` FROM shares WHERE id = $1`, id)
}

// Shares lists shares; ownerID 0 lists all.
func (s *Store) Shares(ctx context.Context, ownerID int64) ([]*Share, error) {
	return queryAll[Share](ctx, s, `SELECT `+shareCols+` FROM shares WHERE ($1 = 0 OR owner_id = $1) ORDER BY created_at DESC`, ownerID)
}

// SetShareFileID replaces the identity old of a share's file with a fuller
// one of the same file (see files.SameFileID): on first use, for a share
// created before file_id existed or before identities said as much as they
// do now.
func (s *Store) SetShareFileID(ctx context.Context, id int64, old, fileID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE shares SET file_id = $3 WHERE id = $1 AND file_id = $2`, id, old, fileID)
	return err
}

func (s *Store) RevokeShare(ctx context.Context, id int64, at time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE shares SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL`, id, at))
}

// RevokeTokenShares revokes the shares made with an API token and reports how
// many there were. They stop working with the token in any case (see
// Share.TokenEnded); this is what shows them to their owner as revoked.
func (s *Store) RevokeTokenShares(ctx context.Context, tokenID int64, at time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE shares SET revoked_at = $2 WHERE token_id = $1 AND revoked_at IS NULL`, tokenID, at)
	return tag.RowsAffected(), err
}

// CountShareDownload atomically increments the counter if the limit allows.
func (s *Store) CountShareDownload(ctx context.Context, id int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE shares SET download_count = download_count + 1
		WHERE id = $1 AND (max_downloads = 0 OR download_count < max_downloads)`, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// DeleteSharesExpiredBefore removes shares that ended before cutoff. Their
// link names stay taken (see ShareNameQuarantine); those whose time is over
// are forgotten here too.
func (s *Store) DeleteSharesExpiredBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM shares WHERE expires_at < $1 OR revoked_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM share_names WHERE held_until < now()`)
	return tag.RowsAffected(), err
}

// ReserveShareUpload counts one more file of n bytes against a drop link,
// unless that would pass maxBytes or maxFiles (0: no limit).
func (s *Store) ReserveShareUpload(ctx context.Context, id, n, maxBytes int64, maxFiles int) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE shares SET upload_bytes = upload_bytes + $2::bigint, upload_files = upload_files + 1
		WHERE id = $1 AND ($3::bigint = 0 OR upload_bytes + $2::bigint <= $3::bigint) AND ($4::int = 0 OR upload_files < $4::int)`, id, n, maxBytes, maxFiles)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ReleaseShareUpload takes back what ReserveShareUpload counted, for an
// upload that was cancelled, refused or cleaned up.
func (s *Store) ReleaseShareUpload(ctx context.Context, id, n int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE shares SET upload_bytes = GREATEST(upload_bytes - $2::bigint, 0),
		upload_files = GREATEST(upload_files - 1, 0) WHERE id = $1`, id, n)
	return err
}

// ClaimShareSession binds a single-session link to its first browser,
// reporting whether this call was the one that did.
func (s *Store) ClaimShareSession(ctx context.Context, id int64, hash []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE shares SET session_hash = $2 WHERE id = $1 AND session_hash IS NULL`, id, hash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
