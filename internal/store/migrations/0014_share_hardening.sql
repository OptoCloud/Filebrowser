-- The API token a share was made with, if it was made with one. Such a share
-- is the token's: it stops working when the token is revoked or expires, and
-- is deleted with it. Shares made before this column are tied to no token.
ALTER TABLE shares ADD COLUMN token_id BIGINT REFERENCES api_tokens ON DELETE CASCADE;
CREATE INDEX shares_token ON shares (token_id) WHERE token_id IS NOT NULL;

-- Link names stay with the user who used them. A name in a link that has
-- been handed out must not start leading to someone else's share when its
-- own is revoked or deleted, so another user can take a name only once
-- held_until has passed: a year (store.ShareNameQuarantine) after the last
-- share that carried it was due to expire. Deleting the user does not hand
-- their names out at once either: they stay taken for 30 days more at most
-- (store.ShareNameDeletedHold). An administrator can release a name sooner.
CREATE TABLE share_names (
    slug       TEXT PRIMARY KEY,
    owner_id   BIGINT REFERENCES users ON DELETE SET NULL,
    held_until TIMESTAMPTZ NOT NULL
);
-- Names in use now, or on a share that is still on record, go to the owner
-- of the live share, or else of the latest one.
INSERT INTO share_names (slug, owner_id, held_until)
SELECT DISTINCT ON (slug) slug, owner_id, max(expires_at) OVER (PARTITION BY slug) + interval '365 days'
FROM shares
WHERE slug <> ''
ORDER BY slug, (revoked_at IS NULL) DESC, created_at DESC;
