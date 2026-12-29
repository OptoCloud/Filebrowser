package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	QuotaBytes   int64     `json:"quota_bytes"`
	TOTPSecret   []byte    `json:"-"`
	TOTPPending  []byte    `json:"-"`
	TOTPLastStep int64     `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	Disabled     bool      `json:"disabled"`
	// MFAExempt lifts the two-factor requirement for a non-admin writer.
	MFAExempt bool `json:"mfa_exempt"`
	// MustChangePassword: the password was chosen by someone else, and the
	// user must replace it before doing anything else.
	MustChangePassword bool `json:"must_change_password"`
	// SessionBinding ends the user's sessions when they are used from
	// another browser or network than they were started from.
	SessionBinding bool `json:"session_binding"`
	// AuthEpoch counts the times access to the account was taken back (see
	// Recover). A login in progress that started under an earlier count is void.
	AuthEpoch int64 `json:"-"`
}

func (u *User) IsAdmin() bool     { return u.Role == "admin" }
func (u *User) TOTPEnabled() bool { return len(u.TOTPSecret) > 0 }

type Grant struct {
	Path       string `json:"path"`
	Permission string `json:"permission"` // read or write
}

const userCols = `id, username, password_hash, role, quota_bytes, totp_secret, totp_pending, totp_last_step, created_at, disabled, mfa_exempt, must_change_password, session_binding, auth_epoch`

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.QuotaBytes,
		&u.TOTPSecret, &u.TOTPPending, &u.TOTPLastStep, &u.CreatedAt, &u.Disabled, &u.MFAExempt, &u.MustChangePassword, &u.SessionBinding, &u.AuthEpoch)
	if err != nil {
		return nil, notFound(err)
	}
	return &u, nil
}

func (s *Store) CreateUser(ctx context.Context, username, passwordHash, role string, quota int64) (*User, error) {
	u, err := scanUser(s.pool.QueryRow(ctx,
		`INSERT INTO users (username, password_hash, role, quota_bytes) VALUES ($1, $2, $3, $4) RETURNING `+userCols,
		username, passwordHash, role, quota))
	if isUniqueViolation(err) {
		return nil, ErrConflict
	}
	return u, err
}

func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id = $1`, id))
}

func (s *Store) UserByName(ctx context.Context, username string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE lower(username) = lower($1)`, username))
}

func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY lower(username)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND NOT disabled`).Scan(&n)
	return n, err
}

type UserUpdate struct {
	Role       *string
	QuotaBytes *int64
	Disabled   *bool
	MFAExempt  *bool
}

const updateUserSQL = `UPDATE users SET
	role = COALESCE($2, role),
	quota_bytes = COALESCE($3, quota_bytes),
	disabled = COALESCE($4, disabled),
	mfa_exempt = COALESCE($5, mfa_exempt)
	WHERE id = $1`

// UpdateUser changes the account and nothing else. Demoting or disabling a
// user also takes things from them: that goes through Recover.
func (s *Store) UpdateUser(ctx context.Context, id int64, up UserUpdate) error {
	return affected(s.pool.Exec(ctx, updateUserSQL, id, up.Role, up.QuotaBytes, up.Disabled, up.MFAExempt))
}

func (s *Store) SetSessionBinding(ctx context.Context, id int64, on bool) error {
	return affected(s.pool.Exec(ctx, `UPDATE users SET session_binding = $2 WHERE id = $1`, id, on))
}

// SetPassword stores a new password hash. mustChange says the password was
// chosen for the user, who has to replace it at the next login. It is for an
// account being made; replacing a password that was in use goes through
// Recover, which also ends what the old one gave access to.
func (s *Store) SetPassword(ctx context.Context, id int64, hash string, mustChange bool) error {
	return affected(s.pool.Exec(ctx, `UPDATE users SET password_hash = $2, must_change_password = $3 WHERE id = $1`,
		id, hash, mustChange))
}

// DeleteUser removes the user and what belongs to them, the invites they
// made that nobody has redeemed included: the reference from an invite to
// its creator would otherwise just be cleared, leaving the invite usable.
// It returns how many invites that were. The user's share link names stay
// taken for a while longer (see ShareNameDeletedHold).
func (s *Store) DeleteUser(ctx context.Context, id int64) (int64, error) {
	var invites int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Locked first, as by Recover and AcceptInvite.
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, id).Scan(&one); err != nil {
			return notFound(err)
		}
		tag, err := tx.Exec(ctx, `DELETE FROM invites WHERE created_by = $1 AND used_at IS NULL`, id)
		if err != nil {
			return err
		}
		invites = tag.RowsAffected()
		// The names lose their owner with the user and would be nobody's to
		// use again until their time is over: that time is cut short.
		if _, err := tx.Exec(ctx, `UPDATE share_names SET held_until = LEAST(held_until, $2) WHERE owner_id = $1`,
			id, time.Now().Add(ShareNameDeletedHold)); err != nil {
			return err
		}
		return affected(tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id))
	})
	return invites, err
}

func (s *Store) SetTOTPPending(ctx context.Context, id int64, enc []byte) error {
	return affected(s.pool.Exec(ctx, `UPDATE users SET totp_pending = $2 WHERE id = $1`, id, enc))
}

// EnableTOTP makes enc the user's TOTP secret as it is, whoever asks. lastStep
// records the code used to confirm. The server enables the secret that a user
// confirmed with EnableTOTPBy.
func (s *Store) EnableTOTP(ctx context.Context, id int64, enc []byte, lastStep int64) error {
	return affected(s.pool.Exec(ctx,
		`UPDATE users SET totp_secret = $2, totp_pending = NULL, totp_last_step = $3 WHERE id = $1`, id, enc, lastStep))
}

// EnableTOTPBy promotes the pending secret enc, which a session of the user
// has confirmed with a code. It changes nothing and returns ErrSessionEnded
// if the session has ended since (see bySession), or ErrNotFound if enc is no
// longer the secret that is pending. A recovery clears the pending secret: one
// that was set up before it must not become the account's second factor
// after it.
func (s *Store) EnableTOTPBy(ctx context.Context, id int64, session, enc []byte, lastStep int64) error {
	return s.bySession(ctx, id, session, lockUpdate, func(tx pgx.Tx) error {
		return affected(tx.Exec(ctx, `UPDATE users SET totp_secret = $2, totp_pending = NULL, totp_last_step = $3
			WHERE id = $1 AND totp_pending = $2`, id, enc, lastStep))
	})
}

// DisableTOTP removes the user's TOTP. It returns ErrLastLogin instead if
// keepOne is set and TOTP is the user's last second factor (no key). The
// check holds the same row lock as DeleteWebAuthnCredential, so the two
// cannot each take the other's factor for the one that stays. keepSession
// is the session asking for it (see lastFactorGone).
func (s *Store) DisableTOTP(ctx context.Context, id int64, keepOne bool, keepSession []byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, id).Scan(&one); err != nil {
			return notFound(err)
		}
		var keys int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM webauthn_credentials WHERE user_id = $1`, id).Scan(&keys); err != nil {
			return err
		}
		if keepOne && keys == 0 {
			return ErrLastLogin
		}
		if _, err := tx.Exec(ctx,
			`UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0 WHERE id = $1`, id); err != nil {
			return err
		}
		if keys == 0 {
			return lastFactorGone(ctx, tx, id, keepSession)
		}
		return nil
	})
}

// lastFactorGone is what follows when a user removes their last second
// factor: the account is now easier to get into, so every session but the
// one that asked for it (keep, nil for none) ends, and that one stops
// vouching for a factor that is gone.
func lastFactorGone(ctx context.Context, tx pgx.Tx, userID int64, keep []byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND ($2::bytea IS NULL OR id_hash <> $2)`,
		userID, keep); err != nil {
		return err
	}
	return clearSessionMFA(ctx, tx, userID)
}

// clearSessionMFA marks the user's sessions as not having presented a second
// factor, once the user has none left: a session must not go on vouching
// for a factor that is gone. (A session whose factor the login provider
// vouched for loses the mark too, until the next login through it.)
func clearSessionMFA(ctx context.Context, tx pgx.Tx, userID int64) error {
	_, err := tx.Exec(ctx, `UPDATE sessions SET mfa = false WHERE user_id = $1 AND mfa`, userID)
	return err
}

// ConsumeTOTPStep records a used time step, failing if it (or a later one) was
// already used. This prevents code replay.
func (s *Store) ConsumeTOTPStep(ctx context.Context, id, step int64) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2`, id, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) Grants(ctx context.Context, userID int64) ([]Grant, error) {
	rows, err := s.pool.Query(ctx, `SELECT path, permission FROM grants WHERE user_id = $1 ORDER BY path`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Grant])
}

func (s *Store) SetGrants(ctx context.Context, userID int64, grants []Grant) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE user_id = $1`, userID); err != nil {
			return err
		}
		for _, g := range grants {
			if _, err := tx.Exec(ctx,
				`INSERT INTO grants (user_id, path, permission) VALUES ($1, $2, $3)
				 ON CONFLICT (user_id, path) DO UPDATE SET permission = excluded.permission`,
				userID, g.Path, g.Permission); err != nil {
				return err
			}
		}
		return nil
	})
}

type OIDCIdentity struct {
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Store) UserByOIDC(ctx context.Context, issuer, subject string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+prefixed("u.", userCols)+` FROM users u
		JOIN oidc_identities o ON o.user_id = u.id WHERE o.issuer = $1 AND o.subject = $2`, issuer, subject))
}

func insertOIDC(ctx context.Context, q querier, userID int64, issuer, subject string) error {
	_, err := q.Exec(ctx, `INSERT INTO oidc_identities (user_id, issuer, subject) VALUES ($1, $2, $3)`,
		userID, issuer, subject)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return err
}

// LinkOIDC links an identity to the user as it is, whoever asks. The server
// links the identities of its users with LinkOIDCBy.
func (s *Store) LinkOIDC(ctx context.Context, userID int64, issuer, subject string) error {
	return insertOIDC(ctx, s.pool, userID, issuer, subject)
}

// LinkOIDCBy links the identity that a session of the user asked to link, or
// returns ErrSessionEnded if that session has ended since (see bySession):
// the login provider's page may have been open while the account was taken
// back, identities included.
func (s *Store) LinkOIDCBy(ctx context.Context, userID int64, session []byte, issuer, subject string) error {
	return s.bySession(ctx, userID, session, lockShare, func(tx pgx.Tx) error {
		return insertOIDC(ctx, tx, userID, issuer, subject)
	})
}

// UnlinkOIDC removes a linked identity. With keepLogin it returns
// ErrLastLogin instead if that would leave the user with no way to log in
// (no password and no other linked identity). Sessions do not record the
// identity they were started through, so every session of the user that came
// from a login provider ends with it, except keepSession (the one asking,
// nil for none); it returns how many those were.
func (s *Store) UnlinkOIDC(ctx context.Context, userID int64, issuer, subject string, keepLogin bool, keepSession []byte) (int64, error) {
	var sessions int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Lock the user row so concurrent unlinks cannot both pass the check.
		var hasPassword bool
		if err := tx.QueryRow(ctx, `SELECT password_hash <> '' FROM users WHERE id = $1 FOR UPDATE`, userID).
			Scan(&hasPassword); err != nil {
			return notFound(err)
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM oidc_identities WHERE user_id = $1`, userID).Scan(&n); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM oidc_identities WHERE user_id = $1 AND issuer = $2 AND subject = $3`,
			userID, issuer, subject)
		if err := affected(tag, err); err != nil {
			return err
		}
		if keepLogin && !hasPassword && n <= 1 {
			return ErrLastLogin // rolls the delete back
		}
		tag, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id = $1 AND auth_method = 'oidc'
			AND ($2::bytea IS NULL OR id_hash <> $2)`, userID, keepSession)
		if err != nil {
			return err
		}
		sessions = tag.RowsAffected()
		// A login through the identity that still waits for its second factor.
		_, err = tx.Exec(ctx, `UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = $1`, userID)
		return err
	})
	return sessions, err
}

func (s *Store) OIDCIdentities(ctx context.Context, userID int64) ([]OIDCIdentity, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT issuer, subject, created_at FROM oidc_identities WHERE user_id = $1 ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[OIDCIdentity])
}

func prefixed(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = prefix + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}
