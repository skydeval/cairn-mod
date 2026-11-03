-- The Outbox screen's two listings that are not outbox rows (,
--): label-only takedowns whose author's PDS matched no configured
-- target (`pds_target_unmatched`, shown as a count with the latest few), and
-- blobs that joined a takedown from a version stored while it was in force
-- (`takedown_blob_joined`). Written with the event (unmatched) or the
-- version (joined); `created_at` is the database clock ( S13).

CREATE TABLE outbox_note (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('pds_target_unmatched', 'takedown_blob_joined')),
    did         text NOT NULL,
    uri         text,
    -- The label-only takedown (unmatched).
    event_id    bigint,
    -- The author's #atproto_pds endpoint, normalized; null when the DID
    -- document names none (unmatched).
    pds_url     text,
    -- The blob row's target and the joined CID, canonical (joined).
    target_did  text,
    blob_cid    text,
    created_at  timestamptz NOT NULL,
    CHECK (kind <> 'pds_target_unmatched' OR event_id IS NOT NULL),
    CHECK (kind <> 'takedown_blob_joined'
           OR (uri IS NOT NULL AND target_did IS NOT NULL AND blob_cid IS NOT NULL))
);

CREATE INDEX outbox_note_kind_idx ON outbox_note (kind, id);
