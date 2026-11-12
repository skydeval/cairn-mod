-- Labeler profiles and the Locus trust link's record writes ( design
-- A4).
--
-- * `labeler_profile`: each identity's profile as cairn holds it (display
--   name, description, avatar and banner, PNG or JPEG of at most 1,000,000
--   bytes each, with the blob CID of each image's bytes). A public identity
--   publishes it as `app.bsky.actor.profile`; a twin's is served only to
--   prism, from the twin's own origin.
-- * `labeler_profile_original`: the account's profile record as it was
--   before cairn's first profile write, with its avatar and banner bytes,
--   so an unpublish puts it back. Dropped once restored.
-- * `labeler_publish.record_kind` gains `profile`.
-- * `labeler_write_route`: which write path an identity's PDS answered last
--   (`managed`, the trust link; `oauth`, a sign-in as the account).
-- * `labeler_write_pending`: every write cairn makes through the trust link,
--   matched against the PDS's write notifications; a notification no row
--   matches is the status header's alarm.
-- * `labeler_twin_profile_served`: the twin profile answer's ETag and the
--   `indexedAt` it carries, which changes only when the answer does.

SET LOCAL lock_timeout = '5s';

CREATE TABLE labeler_profile (
    identity_id  bigint PRIMARY KEY REFERENCES labeler_identity (id) ON DELETE CASCADE,
    display_name text,
    description  text,
    avatar       bytea CHECK (avatar IS NULL OR octet_length(avatar) <= 1000000),
    avatar_mime  text CHECK (avatar_mime IN ('image/png', 'image/jpeg')),
    avatar_cid   text,
    banner       bytea CHECK (banner IS NULL OR octet_length(banner) <= 1000000),
    banner_mime  text CHECK (banner_mime IN ('image/png', 'image/jpeg')),
    banner_cid   text,
    updated_at   timestamptz NOT NULL,
    updated_by   text NOT NULL
);

CREATE TABLE labeler_profile_original (
    identity_id bigint PRIMARY KEY REFERENCES labeler_identity (id) ON DELETE CASCADE,
    -- NULL: the account had no profile record.
    record      jsonb,
    record_cid  text,
    avatar      bytea,
    avatar_mime text,
    banner      bytea,
    banner_mime text,
    saved_at    timestamptz NOT NULL
);

ALTER TABLE labeler_publish DROP CONSTRAINT labeler_publish_record_kind_check;
ALTER TABLE labeler_publish ADD CONSTRAINT labeler_publish_record_kind_check
    CHECK (record_kind IN ('service', 'reason_set', 'profile'));

CREATE TABLE labeler_write_route (
    identity_id bigint PRIMARY KEY REFERENCES labeler_identity (id) ON DELETE CASCADE,
    pds_url     text NOT NULL,
    route       text NOT NULL CHECK (route IN ('managed', 'oauth')),
    why         text NOT NULL DEFAULT '',
    at          timestamptz NOT NULL
);

CREATE TABLE labeler_write_pending (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    did         text NOT NULL,
    pds_did     text NOT NULL,
    op          text NOT NULL CHECK (op IN ('put', 'delete', 'blob')),
    collection  text,
    cid         text,
    created_at  timestamptz NOT NULL,
    matched_at  timestamptz,
    -- The matching notification's `at` (a retried notification matches
    -- again).
    notice_at   text
);

CREATE INDEX labeler_write_pending_did_idx ON labeler_write_pending (did, op, created_at);

CREATE TABLE labeler_twin_profile_served (
    identity_id bigint PRIMARY KEY REFERENCES labeler_identity (id) ON DELETE CASCADE,
    etag        text NOT NULL,
    indexed_at  timestamptz NOT NULL
);
