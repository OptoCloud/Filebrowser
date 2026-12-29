package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account recovery: taking back access to an account from whoever may have
// had it. Changing the password or the second factor is not enough for that,
// because a session, an API token, a linked login-provider identity or an
// invite made earlier would let them stay or return. Every such action
// therefore goes through Recover, which changes the account and takes these
// away in one transaction.

// Revoke names what is taken from a user.
type Revoke struct {
	// Sessions ends every session, and with them the logins and enrollments
	// that are in progress.
	Sessions bool
	// Tokens revokes the API tokens.
	Tokens bool
	// Invites deletes the invites the user made that nobody has redeemed.
	Invites bool
	// OIDC unlinks the login-provider identities.
	OIDC bool
	// SecondFactors removes TOTP and every security key and passkey.
	SecondFactors bool
	// Shares revokes the share links, and Webhooks disables the webhooks.
	// Neither gives access to the account, so a recovery leaves them unless
	// asked; what it leaves is counted (see Revoked).
	Shares   bool
	Webhooks bool
}

// RevokeAccess is what stands on the user's logins, not being one itself:
// sessions, API tokens and unredeemed invites. Every recovery takes these.
var RevokeAccess = Revoke{Sessions: true, Tokens: true, Invites: true}

// Recovery is one recovery action: an optional change to the account, and
// what is revoked with it.
type Recovery struct {
	// Password, if not nil, is the new password hash; MustChange is as for
	// SetPassword.
	Password   *string
	MustChange bool
	// Update, if not nil, is applied as by UpdateUser.
	Update *UserUpdate
	Revoke
}

// Revoked counts what a recovery took away and what it left in place.
type Revoked struct {
	Sessions int64 `json:"sessions"`
	Tokens   int64 `json:"tokens"`
	Invites  int64 `json:"invites"`
	OIDC     int64 `json:"oidc_identities"`
	TOTP     bool  `json:"totp"`
	Keys     int64 `json:"keys"`
	Shares   int64 `json:"shares"`
	Webhooks int64 `json:"webhooks"`
	// Left in place, for whoever recovers the account to look through.
	OIDCLeft     int64 `json:"oidc_identities_left"`
	SharesLeft   int64 `json:"shares_left"`
	WebhooksLeft int64 `json:"webhooks_left"`
	// NoLogin reports an account left with no password and no linked
	// identity: nobody can log in to it until it is given a password.
	NoLogin bool `json:"no_login"`
	// AuthEpoch is the user's AuthEpoch after the action: what a session
	// started for whoever asked for it stands on (see StartSession).
	AuthEpoch int64 `json:"-"`
}

// Recover applies rec to the user. at is the time recorded on what is revoked.
func (s *Store) Recover(ctx context.Context, userID int64, rec Recovery, at time.Time) (*Revoked, error) {
	var out Revoked
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The row lock puts this in order with the removal of a single factor
		// or identity and with the redemption of the user's invites, which
		// all take it first.
		if err := tx.QueryRow(ctx, `SELECT totp_secret IS NOT NULL FROM users WHERE id = $1 FOR UPDATE`, userID).
			Scan(&out.TOTP); err != nil {
			return notFound(err)
		}
		out.TOTP = out.TOTP && rec.SecondFactors
		if rec.Password != nil {
			if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, must_change_password = $3 WHERE id = $1`,
				userID, *rec.Password, rec.MustChange); err != nil {
				return err
			}
		}
		if up := rec.Update; up != nil {
			if _, err := tx.Exec(ctx, updateUserSQL, userID, up.Role, up.QuotaBytes, up.Disabled, up.MFAExempt); err != nil {
				return err
			}
		}
		count := func(n *int64, sql string, args ...any) error {
			tag, err := tx.Exec(ctx, sql, args...)
			*n = tag.RowsAffected()
			return err
		}
		if rec.SecondFactors {
			if _, err := tx.Exec(ctx,
				`UPDATE users SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0 WHERE id = $1`, userID); err != nil {
				return err
			}
			if err := count(&out.Keys, `DELETE FROM webauthn_credentials WHERE user_id = $1`, userID); err != nil {
				return err
			}
			if err := clearSessionMFA(ctx, tx, userID); err != nil {
				return err
			}
		}
		if rec.Sessions {
			if err := count(&out.Sessions, `DELETE FROM sessions WHERE user_id = $1`, userID); err != nil {
				return err
			}
			// A TOTP secret set up in one of them and not yet confirmed.
			if _, err := tx.Exec(ctx, `UPDATE users SET totp_pending = NULL WHERE id = $1`, userID); err != nil {
				return err
			}
		}
		if rec.Sessions || rec.OIDC || rec.Password != nil {
			// What was begun before this moment is over too: a login that
			// has shown the old password or identity and waits for its
			// second factor, or has not got its session yet. It carries
			// the old count (see User.AuthEpoch).
			if _, err := tx.Exec(ctx, `UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = $1`, userID); err != nil {
				return err
			}
		}
		if rec.Tokens {
			if err := count(&out.Tokens, `UPDATE api_tokens SET revoked_at = $2
				WHERE user_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)`, userID, at); err != nil {
				return err
			}
		}
		if rec.Invites {
			if err := count(&out.Invites, `DELETE FROM invites WHERE created_by = $1 AND used_at IS NULL`, userID); err != nil {
				return err
			}
		}
		if rec.OIDC {
			if err := count(&out.OIDC, `DELETE FROM oidc_identities WHERE user_id = $1`, userID); err != nil {
				return err
			}
		}
		if rec.Shares {
			if err := count(&out.Shares, `UPDATE shares SET revoked_at = $2
				WHERE owner_id = $1 AND revoked_at IS NULL AND expires_at > $2`, userID, at); err != nil {
				return err
			}
		}
		if rec.Webhooks {
			if err := count(&out.Webhooks, `UPDATE webhooks SET disabled = true WHERE user_id = $1 AND NOT disabled`, userID); err != nil {
				return err
			}
		}
		var hasPassword bool
		if err := tx.QueryRow(ctx, `SELECT u.password_hash <> '', u.auth_epoch,
				(SELECT count(*) FROM oidc_identities WHERE user_id = u.id),
				(SELECT count(*) FROM shares WHERE owner_id = u.id AND revoked_at IS NULL AND expires_at > $2),
				(SELECT count(*) FROM webhooks WHERE user_id = u.id AND NOT disabled)
			FROM users u WHERE u.id = $1`, userID, at).
			Scan(&hasPassword, &out.AuthEpoch, &out.OIDCLeft, &out.SharesLeft, &out.WebhooksLeft); err != nil {
			return err
		}
		out.NoLogin = !hasPassword && out.OIDCLeft == 0
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}
