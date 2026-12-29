-- An upload through the R2 buffer holds room in the bucket, its owner's quota
-- and a drop link's allowance on the size it announced. What keeps it alive
-- is now what the bucket has received of it, not the requests of its client:
-- progress_bytes is what was last seen there, progress_at when that grew.
ALTER TABLE r2_uploads
    ADD COLUMN progress_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN progress_at    TIMESTAMPTZ NOT NULL DEFAULT now();
UPDATE r2_uploads SET progress_at = updated_at;

-- uploading -> completing -> uploaded -> pulling -> done; or failed, expired.
-- "completing" is the step in which the server makes the object out of the
-- parts: from then on the upload cannot be cancelled or expired, so that no
-- object is made for an upload that was given up at the same moment.
ALTER TABLE r2_uploads ADD CONSTRAINT r2_uploads_state_check
    CHECK (state IN ('uploading', 'completing', 'uploaded', 'pulling', 'done', 'failed', 'expired'));

-- What one user's uploads hold is summed when another is begun.
CREATE INDEX r2_uploads_user_pending ON r2_uploads (user_id)
    WHERE state IN ('uploading', 'completing', 'uploaded', 'pulling');

-- Only an administrator's own uploads, made signed in, are held to nothing
-- but the room as a whole (exempt). Uploads from before count like any other.
ALTER TABLE r2_uploads ADD COLUMN exempt BOOLEAN NOT NULL DEFAULT false;

-- A pull that fails is tried again for as long as the trouble may pass, and
-- that is a matter of time, not of a number of attempts: failing_since is
-- when the pulls of an upload began to fail. interrupted counts the pulls in
-- a row that never returned (the server stopped under them): an upload whose
-- pulls do nothing else for all that time is the one kind that is given up
-- without another being tried.
ALTER TABLE r2_uploads
    ADD COLUMN failing_since TIMESTAMPTZ,
    ADD COLUMN interrupted   INTEGER NOT NULL DEFAULT 0;
-- The attempts counted so far were made under the rule before this one, which
-- had no end, and say nothing of how long an upload has waited. They are not
-- held against the uploads still waiting: each starts afresh, and is tried
-- again at once instead of an hour after its last attempt.
UPDATE r2_uploads SET attempts = 0 WHERE state IN ('uploaded', 'pulling');
