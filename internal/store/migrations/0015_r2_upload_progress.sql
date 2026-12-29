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
