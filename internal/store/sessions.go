package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Session struct {
	IDHash     []byte    `json:"-"`
	UserID     int64     `json:"user_id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	AuthMethod string    `json:"auth_method"`
	MFA        bool      `json:"mfa"`
	// AuthAt is when the user logged in. A session started in place of
	// another (after a password change, say) keeps it, so unlike CreatedAt
	// it says how recently the user proved who they are.
	AuthAt time.Time `json:"auth_at"`
}

const sessionCols = `id_hash, user_id, created_at, last_seen_at, expires_at, ip, user_agent, auth_method, mfa, auth_at`

const insertSession = `INSERT INTO sessions (` + sessionCols + `) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`

func (sess *Session) values() []any {
	return []any{sess.IDHash, sess.UserID, sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt, sess.IP, sess.UserAgent,
		sess.AuthMethod, sess.MFA, sess.AuthAt}
}

// CreateSession stores a session as it is. AuthAt is not filled in here: a
// session stored without one never counts as a recent login. The server
// starts its sessions with StartSession.
func (s *Store) CreateSession(ctx context.Context, sess *Session) error {
	_, err := s.pool.Exec(ctx, insertSession, sess.values()...)
	return err
}

// StartSession stores the session that a login ends in. epoch is the user's
// AuthEpoch when the login began (when the password or the identity was
// looked at). It returns ErrNotFound, and stores nothing, if access to the
// account was taken back since, or the user is disabled or gone: a login
// with the old password that was under way while the password was changed
// must not come out with a session.
func (s *Store) StartSession(ctx context.Context, sess *Session, epoch int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The row lock puts this in order with Recover, which holds it while
		// it ends the sessions: either this waits and then sees the new
		// count, or Recover waits and ends this session with the others.
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 AND auth_epoch = $2 AND NOT disabled FOR SHARE`,
			sess.UserID, epoch).Scan(&one); err != nil {
			return notFound(err)
		}
		_, err := tx.Exec(ctx, insertSession, sess.values()...)
		return err
	})
}

// ErrSessionEnded refuses what a session asked for once the session has ended.
var ErrSessionEnded = errors.New("session ended")

// querier is the pool or a transaction.
type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// How bySession locks the user's row: lockShare for what adds a row that
// refers to the user, lockUpdate for what changes the user's own row. (Two
// transactions that each held the shared lock and then went on to change the
// row would wait for each other.)
const (
	lockShare  = `FOR SHARE`
	lockUpdate = `FOR NO KEY UPDATE`
)

// bySession runs fn in a transaction for the session that asked for what fn
// stores: something that outlives the request, like an API token, a key, a
// linked identity or an invite. It returns ErrSessionEnded without running fn
// if that session no longer stands, or its user is disabled or gone.
//
// A request is let in on its session before it gets here, and access to the
// account can be taken back in between (see Recover), which must not leave
// the request able to add to what was just taken away. The lock on the
// user's row puts the two in order, as in StartSession: either this waits
// and then finds its session gone, or Recover waits and takes what fn stored
// with the rest. The session is what is looked at, not the user's AuthEpoch:
// a request reads the session and then the user, so it may hold the new
// count beside a session that has ended.
func (s *Store) bySession(ctx context.Context, userID int64, session []byte, lock string, fn func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 AND NOT disabled `+lock, userID).Scan(&one)
		if err == nil {
			err = tx.QueryRow(ctx, `SELECT 1 FROM sessions WHERE id_hash = $2 AND user_id = $1`, userID, session).Scan(&one)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSessionEnded
		} else if err != nil {
			return err
		}
		return fn(tx)
	})
}

func (s *Store) SessionByHash(ctx context.Context, hash []byte) (*Session, error) {
	return queryOne[Session](ctx, s, `SELECT `+sessionCols+` FROM sessions WHERE id_hash = $1`, hash)
}

func (s *Store) TouchSession(ctx context.Context, hash []byte, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = $2 WHERE id_hash = $1`, hash, at)
	return err
}

func (s *Store) DeleteSession(ctx context.Context, hash []byte) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1`, hash)
	return err
}

// DeleteUserSession deletes a session only if it belongs to userID.
func (s *Store) DeleteUserSession(ctx context.Context, userID int64, hash []byte) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM sessions WHERE id_hash = $1 AND user_id = $2`, hash, userID))
}

// DeleteUserSessions removes all sessions of a user except keep (may be nil).
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64, keep []byte) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND ($2::bytea IS NULL OR id_hash <> $2)`,
		userID, keep)
	return tag.RowsAffected(), err
}

func (s *Store) UserSessions(ctx context.Context, userID int64) ([]*Session, error) {
	return queryAll[Session](ctx, s, `SELECT `+sessionCols+` FROM sessions WHERE user_id = $1 ORDER BY last_seen_at DESC`, userID)
}

type SessionWithUser struct {
	Session
	Username string `json:"username"`
}

func (s *Store) AllSessions(ctx context.Context) ([]*SessionWithUser, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+prefixed("s.", sessionCols)+`, u.username
		FROM sessions s JOIN users u ON u.id = s.user_id ORDER BY s.last_seen_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SessionWithUser
	for rows.Next() {
		var x SessionWithUser
		if err := rows.Scan(&x.IDHash, &x.UserID, &x.CreatedAt, &x.LastSeenAt, &x.ExpiresAt, &x.IP,
			&x.UserAgent, &x.AuthMethod, &x.MFA, &x.AuthAt, &x.Username); err != nil {
			return nil, err
		}
		out = append(out, &x)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSessionsBefore(ctx context.Context, idleCutoff, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $2 OR last_seen_at < $1`, idleCutoff, now)
	return tag.RowsAffected(), err
}
