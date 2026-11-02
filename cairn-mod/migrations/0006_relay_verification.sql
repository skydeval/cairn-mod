-- Relay commit verification: the schema (relay-verification.md,;
--). Additive: every  row is kept and
-- marked as written before verification existed.
--
-- Every new time column is the database clock: written from
-- clock_timestamp() in the writing transaction.
--
-- Until the verification paths that write these columns are built, rows
-- the  writers insert leave them null (not yet classed); only the
-- rows that exist when this runs are marked `not_checked` here.

-- ---------------------------------------------------------------------------
-- hosting_event
-- ---------------------------------------------------------------------------

ALTER TABLE hosting_event
    ADD COLUMN verification text CHECK (verification IN (
        'verified', 'pending',
        'identity_unavailable', 'no_key', 'unsupported_key', 'not_checked',
        'bad_signature', 'commit_missing', 'commit_invalid', 'frame_mismatch',
        'mst_mismatch', 'mst_incomplete', 'mst_invalid', 'deferred_cap',
        'unchecked')),
    -- For a verified create or update: whether its (uri, cid) is stored.
    ADD COLUMN content_held boolean,
    -- The arrival time of the copy whose outcome set the row's class.
    ADD COLUMN evidence_at timestamptz,
    -- The frame's commit CID (canonical base32).
    ADD COLUMN commit_cid text,
    -- For a verified row: the signed rev, and newer/older against the
    -- URI's mark and floor when it became verified (never recomputed).
    ADD COLUMN signed_rev text,
    ADD COLUMN signed_state text CHECK (signed_state IN ('newer', 'older')),
    -- Unsigned frames (account, identity) carry no class.
    ADD CONSTRAINT hosting_event_verification_kind
        CHECK (verification IS NULL OR kind IN ('record', 'sync')),
    -- Only a create or update can hold content.
    ADD CONSTRAINT hosting_event_content_held_verified
        CHECK (content_held IS NULL OR (verification = 'verified' AND op IN ('create', 'update'))),
    ADD CONSTRAINT hosting_event_signed_verified
        CHECK ((signed_rev IS NULL AND signed_state IS NULL) OR verification = 'verified');

--  rows: written before verification existed.
UPDATE hosting_event SET verification = 'not_checked' WHERE kind IN ('record', 'sync');
UPDATE hosting_event SET evidence_at = received_at;

-- ---------------------------------------------------------------------------
-- subject_snapshot
-- ---------------------------------------------------------------------------

ALTER TABLE subject_snapshot
    -- Null for a version never seen in a relay frame. Raise-only.
    ADD COLUMN commit_proof text CHECK (commit_proof IN ('verified', 'unverified')),
    ADD COLUMN commit_proof_reason text CHECK (commit_proof_reason IN (
        'identity_unavailable', 'no_key', 'unsupported_key', 'not_checked')),
    ADD COLUMN commit_proof_rev text,
    ADD COLUMN commit_proof_cid text,
    ADD COLUMN commit_proof_at timestamptz,
    -- A reason exactly for an unverified proof.
    ADD CONSTRAINT subject_snapshot_commit_proof_reason
        CHECK ((commit_proof = 'unverified') = (commit_proof_reason IS NOT NULL)),
    ADD CONSTRAINT subject_snapshot_commit_proof_set
        CHECK (commit_proof IS NOT NULL OR (commit_proof_rev IS NULL AND commit_proof_cid IS NULL
                                            AND commit_proof_at IS NULL));

--  relay versions: unverified, not checked.
UPDATE subject_snapshot
    SET commit_proof = 'unverified', commit_proof_reason = 'not_checked'
    WHERE source = 'relay';

-- ---------------------------------------------------------------------------
-- relay_chain and subject_record_state
-- ---------------------------------------------------------------------------

-- The `data` of the verified commit at last_rev; null whenever last_rev was
-- last moved by anything else.
ALTER TABLE relay_chain ADD COLUMN last_data text;

-- The URI's signed-rev high mark.
ALTER TABLE subject_record_state ADD COLUMN relay_signed_rev text;

-- ---------------------------------------------------------------------------
-- relay_proof
-- ---------------------------------------------------------------------------

-- One row per verified presence (uri, cid), first verified frame (or
-- backfill read) wins, and one per verified absence (uri, rev) with an empty
-- cid. `blocks` is a CARv1 of the commit block and the MST nodes visited,
-- never the record block, at most 64 KiB. Purged with the DID's other relay
-- data.
CREATE TABLE relay_proof (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    uri          text NOT NULL,
    -- '' for an absence (a verified delete).
    cid          text NOT NULL,
    did          text NOT NULL,
    commit_cid   text NOT NULL,
    rev          text NOT NULL,
    -- The multibase key it verified under.
    key          text NOT NULL,
    proof_source text NOT NULL CHECK (proof_source IN ('relay', 'pds_sync_get_record')),
    -- The relay or PDS URL.
    proof_host   text NOT NULL,
    blocks       bytea NOT NULL CHECK (octet_length(blocks) <= 65536),
    created_at   timestamptz NOT NULL
);

CREATE UNIQUE INDEX relay_proof_presence_idx ON relay_proof (uri, cid) WHERE cid <> '';
CREATE UNIQUE INDEX relay_proof_absence_idx ON relay_proof (uri, rev) WHERE cid = '';
CREATE INDEX relay_proof_did_idx ON relay_proof (did);

-- ---------------------------------------------------------------------------
-- relay_pending_verification
-- ---------------------------------------------------------------------------

-- A parked proof bundle: deleted when settled and by the L55 purge.
CREATE TABLE relay_pending_verification (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    relay            text NOT NULL,
    did              text NOT NULL,
    uri              text NOT NULL,
    op               text NOT NULL CHECK (op IN ('create', 'update', 'delete')),
    -- '' for a delete.
    cid              text NOT NULL,
    rev              text NOT NULL,
    seq              bigint NOT NULL,
    commit_cid       text NOT NULL,
    hosting_event_id bigint NOT NULL REFERENCES hosting_event (id) ON DELETE CASCADE,
    -- A CARv1 of blocks.
    bundle           bytea NOT NULL,
    -- For the per-relay byte bound.
    bundle_bytes     integer NOT NULL CHECK (bundle_bytes >= 0),
    -- The keyless lookup's result.
    lookup           text NOT NULL CHECK (lookup IN ('absent', 'mst_invalid')
                                          OR lookup LIKE 'found:_%'),
    created_at       timestamptz NOT NULL,
    attempts         integer NOT NULL DEFAULT 0,
    next_at          timestamptz NOT NULL DEFAULT '-infinity',
    UNIQUE (hosting_event_id, relay, commit_cid)
);

CREATE INDEX relay_pending_verification_next_idx ON relay_pending_verification (next_at);
CREATE INDEX relay_pending_verification_relay_idx ON relay_pending_verification (relay);
CREATE INDEX relay_pending_verification_did_idx ON relay_pending_verification (did);
