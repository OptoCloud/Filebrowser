-- When the user of a session proved who they are. A session started in place
-- of another (after a password change, or when a second factor is enrolled)
-- has a new created_at but keeps this, so it is no more recently
-- authenticated than the one it replaced. Sessions from before the column
-- cannot say when that was and do not count as recent. The default stays: a
-- session stored without the column (by an earlier version of the server
-- running against this schema after a rollback) is then not recent either.
ALTER TABLE sessions ADD COLUMN auth_at TIMESTAMPTZ NOT NULL DEFAULT 'epoch';

-- Counts the times access to the account was taken back (a password change,
-- "log out everywhere", a reset, disabling). A login waiting for its second
-- factor carries the number it started under and is void once that has
-- changed, whether the server or the command line changed it.
ALTER TABLE users ADD COLUMN auth_epoch BIGINT NOT NULL DEFAULT 0;

-- An invite stands on the administrator who made it: one whose creator is
-- gone, disabled or no longer an administrator must not make accounts.
DELETE FROM invites i WHERE i.used_at IS NULL AND NOT EXISTS (
    SELECT 1 FROM users u WHERE u.id = i.created_by AND u.role = 'admin' AND NOT u.disabled);

-- Disabling an account now revokes its API tokens, so that they do not work
-- again when it is enabled. The same for the accounts that are disabled now.
UPDATE api_tokens t SET revoked_at = now() WHERE t.revoked_at IS NULL
    AND EXISTS (SELECT 1 FROM users u WHERE u.id = t.user_id AND u.disabled);
