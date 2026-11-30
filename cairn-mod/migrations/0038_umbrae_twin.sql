-- Umbrae twins: a moderation labeler's presence on the Umbrae layer. The
-- twin is an Umbrae labeler row of its own whose Umbrae id is its parent's
-- public DID, as Umbrae's model has it: a labeler Umbrae's authority is the
-- labeler's own DID. Its labels, profile, policies, reasons and audiences
-- are Umbrae records like any Umbrae labeler's, with `src` that DID. It
-- takes labels on hidden posts and reposts only.
--
-- Additive for the binary before this file: it reads none of the new
-- columns, and sees a twin row as an Umbrae labeler.

SET LOCAL lock_timeout = '5s';

-- The moderation labeler whose twin this row is. One twin per labeler.
ALTER TABLE labeler ADD COLUMN umbrae_twin_of bigint UNIQUE REFERENCES labeler (id);
-- The twin's labeler Umbrae policy: a memberspace policy, not publicly
-- readable or writable, published, whose `allowedApps` are the serving
-- apps' OAuth client IDs. Checked before every write of its records.
ALTER TABLE labeler ADD COLUMN umbrae_twin_policy jsonb;
ALTER TABLE labeler ADD CONSTRAINT labeler_umbrae_twin_check
    CHECK ((umbrae_twin_of IS NULL AND umbrae_twin_policy IS NULL)
        OR (umbrae_twin_of IS NOT NULL AND umbrae_twin_policy IS NOT NULL
            AND umbrae_id IS NOT NULL AND kind = 'moderation'
            AND umbrae_community_app IS NULL AND umbrae_twin_of <> id));

-- A twin's Umbrae id is a public DID, so the Umbrae-id shape is required
-- of every other Umbrae labeler only. The primary is still never one.
ALTER TABLE labeler DROP CONSTRAINT labeler_umbrae_check;
ALTER TABLE labeler ADD CONSTRAINT labeler_umbrae_check
    CHECK (umbrae_id IS NULL OR (NOT is_primary
        AND (umbrae_id LIKE 'did:web:%:labeler:%' OR umbrae_twin_of IS NOT NULL)));

-- The Umbrae communities whose app names a twin's account as the
-- community's labeler: where its unrestricted labels on the community's
-- hidden posts are also written in-space, and where its `!takedown` counts
-- as the community's. Every write still asks the app first.
CREATE TABLE umbrae_twin_community (
    labeler_id bigint NOT NULL REFERENCES labeler (id),
    app        text NOT NULL,
    key        text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (labeler_id, app, key)
);
