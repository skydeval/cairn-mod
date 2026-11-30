-- cairn's first schema.
--
-- Conventions:
-- * Timestamps are timestamptz. No column defaults to the current time:
--   every stored time is written by cairn from one read of the database
--   clock taken after the transaction's locks (one-clock rule).
-- * "None" for a non-null time column is '-infinity'.
-- * Status and kind columns are text with CHECK constraints.
-- * CIDs are canonical CIDv1 base32 text.
-- * Arrays are native Postgres arrays.

-- ---------------------------------------------------------------------------
-- Event log and fold
-- ---------------------------------------------------------------------------

CREATE TABLE moderation_event (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    action              text NOT NULL CHECK (action IN (
                            'modEventReport', 'modEventAcknowledge', 'modEventEscalate',
                            'modEventTakedown', 'modEventReverseTakedown',
                            'modEventResolveAppeal', 'modEventMute', 'modEventUnmute',
                            'modEventComment', 'modEventTag', 'modEventLabel')),
    subject_type        text NOT NULL CHECK (subject_type IN ('account', 'record')),
    subject_did         text NOT NULL,
    -- '' for an account subject; collection/rkey for a record.
    subject_record_path text NOT NULL DEFAULT '',
    subject_uri         text,
    subject_cid         text,
    subject_blob_cids   text[] NOT NULL DEFAULT '{}',
    create_label_vals   text[] NOT NULL DEFAULT '{}',
    negate_label_vals   text[] NOT NULL DEFAULT '{}',
    added_tags          text[] NOT NULL DEFAULT '{}',
    removed_tags        text[] NOT NULL DEFAULT '{}',
    comment             text,
    -- Report reason type (modEventReport).
    report_type         text,
    duration_in_hours   integer,
    expires_at          timestamptz,
    external_id         text,
    -- Type-specific fields with no column of their own (sticky,
    -- acknowledgeAccountSubjects, policies, modTool, ...).
    meta                jsonb NOT NULL DEFAULT '{}',
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL,
    -- Audit chain: position in the one chain shared with kryphocron_view.
    chain_seq           bigint NOT NULL UNIQUE,
    prev_hash           bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash                bytea NOT NULL CHECK (octet_length(hash) = 32),
    CHECK ((subject_type = 'account') = (subject_record_path = '')),
    CHECK ((subject_type = 'record') = (subject_uri IS NOT NULL))
);

-- The reveal rule's own bases.
CREATE INDEX moderation_event_subject_idx
    ON moderation_event (subject_did, subject_record_path);
CREATE INDEX moderation_event_created_at_idx ON moderation_event (created_at);
-- externalId is unique per (event type, externalId, subject).
CREATE UNIQUE INDEX moderation_event_external_id_idx
    ON moderation_event (action, external_id, subject_did, subject_record_path)
    WHERE external_id IS NOT NULL;

CREATE TABLE moderation_subject_status (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    did              text NOT NULL,
    record_path      text NOT NULL DEFAULT '',
    record_cid       text,
    blob_cids        text[] NOT NULL DEFAULT '{}',
    review_state     text NOT NULL CHECK (review_state IN ('none', 'open', 'escalated', 'closed')),
    -- The sticky comment.
    comment          text,
    mute_until       timestamptz,
    suspend_until    timestamptz,
    last_reviewed_by text,
    last_reviewed_at timestamptz,
    last_reported_at timestamptz,
    last_appealed_at timestamptz,
    takendown        boolean NOT NULL DEFAULT false,
    -- Ozone's three states: null never appealed, true pending, false answered.
    appealed         boolean,
    tags             text[] NOT NULL DEFAULT '{}',
    created_at       timestamptz NOT NULL,
    updated_at       timestamptz NOT NULL,
    UNIQUE (did, record_path)
);

CREATE INDEX moderation_subject_status_review_state_idx
    ON moderation_subject_status (review_state);
CREATE INDEX moderation_subject_status_last_reported_idx
    ON moderation_subject_status (last_reported_at DESC NULLS LAST, id DESC);

-- Actioned-subject notifications.
CREATE TABLE author_notification (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    author_did  text NOT NULL,
    subject_did text NOT NULL,
    subject_uri text,
    event_id    bigint NOT NULL,
    event_type  text NOT NULL,
    created_at  timestamptz NOT NULL
);

CREATE INDEX author_notification_author_idx
    ON author_notification (author_did, created_at DESC);

-- ---------------------------------------------------------------------------
-- Snapshots
-- ---------------------------------------------------------------------------

CREATE TABLE subject_snapshot (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    uri          text NOT NULL,
    did          text NOT NULL,
    cid          text NOT NULL,
    -- The record value as its source served it, as the DAG-CBOR block that
    -- hashes to `cid`.
    value_cbor   bytea NOT NULL,
    source       text NOT NULL CHECK (source IN (
                     'prism_index', 'pds', 'record_cache', 'appview', 'relay', 'reveal_fetch')),
    cid_source   text NOT NULL CHECK (cid_source IN ('given', 'computed')),
    provenance   text NOT NULL CHECK (provenance IN ('author_pds', 'index', 'source_asserted')),
    e5_fallback  boolean NOT NULL DEFAULT false,
    source_relay text,
    fetched_at   timestamptz NOT NULL,
    indexed_at   timestamptz,
    observed_at  timestamptz NOT NULL,
    UNIQUE (uri, cid),
    CHECK ((source = 'relay') = (source_relay IS NOT NULL))
);

CREATE INDEX subject_snapshot_did_idx ON subject_snapshot (did);

-- The DID document and handle kept with a subject's snapshots. One row per
-- DID, replaced by each later resolution stored with a snapshot.
CREATE TABLE stored_did_document (
    did         text PRIMARY KEY,
    document    jsonb NOT NULL,
    handle      text,
    resolved_at timestamptz NOT NULL
);

CREATE TABLE subject_record_state (
    uri                       text PRIMARY KEY,
    did                       text NOT NULL,
    -- Live state.
    current_cid               text,
    deleted_at                timestamptz,
    state_at                  timestamptz,
    checked_at                timestamptz,
    source                    text CHECK (source IN ('prism_index', 'pds')),
    -- E5 fallback and re-read.
    e5_failing_since          timestamptz,
    e5_reread_due             boolean NOT NULL DEFAULT false,
    live_from_fallback        boolean NOT NULL DEFAULT false,
    reread_since              timestamptz,
    e5_reread_stopped_at      timestamptz,
    -- 'not_held' or a CID.
    e5_last_state             text,
    e5_state_at_stop          text,
    e5_reread_attempts        integer NOT NULL DEFAULT 0,
    e5_reread_next_at         timestamptz NOT NULL DEFAULT '-infinity',
    e5_reread_last_attempt_at timestamptz NOT NULL DEFAULT '-infinity',
    -- Takedown re-reads.
    takedown_reread_next_at   timestamptz NOT NULL DEFAULT '-infinity',
    takedown_reread_attempts  integer NOT NULL DEFAULT 0,
    takedown_reread_failing   timestamptz,
    -- The capture before a takedown.
    takedown_capture          text CHECK (takedown_capture IN (
                                  'captured', 'deleted', 'failed', 'captured_late')),
    takedown_capture_at       timestamptz,
    takedown_capture_pds      text CHECK (takedown_capture_pds IN (
                                  'ok', 'own_takedown', 'failed', 'not_read')),
    takedown_capture_e5       text CHECK (takedown_capture_e5 IN (
                                  'version', 'not_held', 'failed', 'absent')),
    e5_served_at              timestamptz,
    -- Relay follow-up reads.
    relay_followup_due        timestamptz NOT NULL DEFAULT '-infinity',
    relay_followup_last_at    timestamptz NOT NULL DEFAULT '-infinity',
    relay_followup_attempts   integer NOT NULL DEFAULT 0
);

CREATE INDEX subject_record_state_did_idx ON subject_record_state (did);

-- Per event that took a snapshot; record subjects only.
CREATE TABLE report_snapshot (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id        bigint NOT NULL UNIQUE,
    uri             text NOT NULL,
    reported_cid    text,
    status          text NOT NULL CHECK (status IN ('matched', 'not_found', 'gone', 'unavailable')),
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT '-infinity',
    last_attempt_at timestamptz NOT NULL DEFAULT '-infinity'
);

CREATE INDEX report_snapshot_uri_idx ON report_snapshot (uri);
CREATE INDEX report_snapshot_due_idx ON report_snapshot (next_attempt_at)
    WHERE status <> 'matched';

-- Blob facts; no media bytes in this or any table.
CREATE TABLE subject_blob (
    did                text NOT NULL,
    cid                text NOT NULL,
    declared_mime_type text,
    declared_size      bigint,
    detected_type      text,
    byte_size          bigint,
    sha256             bytea CHECK (sha256 IS NULL OR octet_length(sha256) = 32),
    first_fetched_at   timestamptz,
    last_failed_at     timestamptz,
    last_failure       text CHECK (last_failure IN (
                           'unavailable', 'gone', 'cap', 'unverifiable', 'cid_mismatch',
                           'type', 'own_takedown')),
    PRIMARY KEY (did, cid)
);

-- ---------------------------------------------------------------------------
-- Relay log
-- ---------------------------------------------------------------------------

CREATE TABLE tracked_account (
    did                  text PRIMARY KEY,
    deleted_seen_at      timestamptz,
    deleted_confirmed_at timestamptz,
    purging_at           timestamptz,
    purged_at            timestamptz
);

CREATE TABLE hosting_event (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    did         text NOT NULL,
    -- Null for account and identity events.
    uri         text,
    kind        text NOT NULL CHECK (kind IN ('record', 'account', 'identity', 'sync')),
    op          text CHECK (op IN ('create', 'update', 'delete')),
    status      text,
    active      boolean,
    -- '' for a delete.
    cid         text,
    rev         text,
    handle      text,
    relay       text NOT NULL,
    seq         bigint NOT NULL,
    event_time  timestamptz,
    received_at timestamptz NOT NULL,
    CHECK (kind <> 'record' OR (uri IS NOT NULL AND op IS NOT NULL AND cid IS NOT NULL AND rev IS NOT NULL)),
    CHECK (kind = 'record' OR op IS NULL)
);

CREATE UNIQUE INDEX hosting_event_record_op_idx
    ON hosting_event (did, uri, rev, op, cid)
    WHERE kind = 'record';
CREATE INDEX hosting_event_did_idx ON hosting_event (did, received_at);

CREATE TABLE relay_chain (
    relay        text NOT NULL,
    did          text NOT NULL,
    -- The highest non-future rev this relay delivered; gap detection only.
    last_rev     text,
    -- Up to 16 missing `since` revs: [{"rev": ..., "first_seen_at": ...}].
    missing_revs jsonb NOT NULL DEFAULT '[]',
    -- The per-day op counter.
    ops_day      date,
    ops_count    integer NOT NULL DEFAULT 0,
    PRIMARY KEY (relay, did)
);

CREATE SEQUENCE relay_gap_version;

CREATE TABLE relay_gap (
    did     text PRIMARY KEY,
    kind    text NOT NULL CHECK (kind IN ('did', 'relay')),
    -- Drawn from relay_gap_version on insert and on every merge.
    version bigint NOT NULL
);

-- ---------------------------------------------------------------------------
-- Labels
-- ---------------------------------------------------------------------------

-- Append-only; id is the subscribeLabels sequence. The active value of a
-- (src, uri, cid, val) is its latest row.
CREATE TABLE label (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    src      text NOT NULL,
    uri      text NOT NULL,
    -- '' when the label has no cid.
    cid      text NOT NULL DEFAULT '',
    val      text NOT NULL,
    neg      boolean NOT NULL DEFAULT false,
    -- The exact signed strings.
    cts      text NOT NULL,
    exp      text,
    sig      bytea NOT NULL,
    event_id bigint
);

CREATE INDEX label_uri_idx ON label (uri);
CREATE INDEX label_key_idx ON label (src, uri, cid, val, id DESC);

-- Reversal negations waiting for the PDS.
CREATE TABLE label_negation_pending (
    id                     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind                   text NOT NULL CHECK (kind IN ('own', 'author_account')),
    subject_did            text NOT NULL,
    subject_uri            text,
    reversal_event_id      bigint NOT NULL,
    outbox_row_id          bigint NOT NULL,
    generation_at_reversal bigint,
    created_at             timestamptz NOT NULL,
    CHECK ((kind = 'own') = (generation_at_reversal IS NOT NULL))
);

CREATE INDEX label_negation_pending_reversal_idx
    ON label_negation_pending (reversal_event_id);
CREATE INDEX label_negation_pending_outbox_idx
    ON label_negation_pending (outbox_row_id);

CREATE TABLE prism_reindex_check (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    subject_did       text NOT NULL,
    subject_uri       text,
    negation_label_id bigint NOT NULL,
    due_at            timestamptz NOT NULL,
    attempts          integer NOT NULL DEFAULT 0
);

CREATE INDEX prism_reindex_check_due_idx ON prism_reindex_check (due_at);
CREATE INDEX prism_reindex_check_subject_idx ON prism_reindex_check (subject_did, subject_uri);

CREATE TABLE prism_reindex_note (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    subject_did       text NOT NULL,
    subject_uri       text,
    cause             text NOT NULL CHECK (cause IN (
                          'reversal_confirmed_after_release',
                          'suspension_ended_during_prism_restore',
                          'prism_not_reindexed')),
    verified          boolean NOT NULL,
    uris              text[] NOT NULL DEFAULT '{}',
    event_id_at_write bigint NOT NULL,
    created_at        timestamptz NOT NULL,
    -- null, 'e5', 'operator', 'purge' or a moderator DID.
    resolved_by       text,
    resolved_at       timestamptz,
    resolved_reason   text,
    concerns_account  boolean NOT NULL,
    CHECK ((resolved_by IS NULL) = (resolved_at IS NULL))
);

CREATE INDEX prism_reindex_note_subject_idx ON prism_reindex_note (subject_did, subject_uri);

-- ---------------------------------------------------------------------------
-- Enforcement outbox
-- ---------------------------------------------------------------------------

CREATE TABLE enforcement_outbox (
    id                                          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind                                        text NOT NULL CHECK (kind IN ('account', 'record', 'blob')),
    target_did                                  text NOT NULL,
    target_url                                  text NOT NULL,
    did                                         text NOT NULL,
    uri                                         text,
    blob_cid                                    text,
    -- The strongRef cid of the latest takedown (record rows).
    record_cid                                  text,
    -- The record URIs whose takedown covers this blob (blob rows).
    parent_uris                                 text[] NOT NULL DEFAULT '{}',
    ref                                         text NOT NULL,
    applied                                     boolean NOT NULL,
    generation                                  bigint NOT NULL DEFAULT 1,
    pushed_generation                           bigint NOT NULL DEFAULT 0,
    pushed_applied                              boolean NOT NULL DEFAULT false,
    -- Process clock.
    pushed_confirmed_at                         timestamptz NOT NULL DEFAULT '-infinity',
    negation_released_unconfirmed_at            timestamptz NOT NULL DEFAULT '-infinity',
    negation_released_unconfirmed_uris          text[] NOT NULL DEFAULT '{}',
    suspended_during_prism_restore_event_id     bigint,
    suspended_during_prism_restore_negation_id  bigint,
    suspended_during_prism_restore_uris         text[],
    suspended_during_prism_restore_unverified   boolean,
    reversal_confirmed_after_release_at         timestamptz NOT NULL DEFAULT '-infinity',
    reversal_confirmed_after_release_event_id   bigint,
    claim_token                                 uuid,
    claimed_until                               timestamptz NOT NULL DEFAULT '-infinity',
    uncertain_until                             timestamptz NOT NULL DEFAULT '-infinity',
    attempts                                    integer NOT NULL DEFAULT 0,
    next_attempt_at                             timestamptz NOT NULL DEFAULT '-infinity',
    reconcile_attempts                          integer NOT NULL DEFAULT 0,
    reconcile_next_at                           timestamptz NOT NULL DEFAULT '-infinity',
    dead                                        boolean NOT NULL DEFAULT false,
    reconcile_failed                            boolean NOT NULL DEFAULT false,
    restore_frozen                              boolean NOT NULL DEFAULT false,
    created_at                                  timestamptz NOT NULL,
    updated_at                                  timestamptz NOT NULL,
    CHECK (kind <> 'account' OR (uri IS NULL AND blob_cid IS NULL)),
    CHECK (kind <> 'record' OR (uri IS NOT NULL AND blob_cid IS NULL)),
    CHECK (kind <> 'blob' OR (blob_cid IS NOT NULL AND uri IS NULL))
);

-- One partial unique index per kind: a single UNIQUE over the nullable
-- columns would never conflict.
CREATE UNIQUE INDEX enforcement_outbox_account_idx
    ON enforcement_outbox (target_did, did) WHERE kind = 'account';
CREATE UNIQUE INDEX enforcement_outbox_record_idx
    ON enforcement_outbox (target_did, uri) WHERE kind = 'record';
CREATE UNIQUE INDEX enforcement_outbox_blob_idx
    ON enforcement_outbox (target_did, did, blob_cid) WHERE kind = 'blob';
CREATE INDEX enforcement_outbox_did_idx ON enforcement_outbox (did);

CREATE TABLE enforcement_target (
    target_did         text PRIMARY KEY,
    rate_limited_until timestamptz NOT NULL DEFAULT '-infinity'
);

-- ---------------------------------------------------------------------------
-- Team, sessions, reveals, auth
-- ---------------------------------------------------------------------------

CREATE TABLE member (
    did             text PRIMARY KEY,
    role            text NOT NULL CHECK (role IN ('admin', 'moderator', 'triage')),
    disabled        boolean NOT NULL DEFAULT false,
    handle          text,
    display_name    text,
    last_updated_by text,
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL
);

-- OAuth-backed UI sessions. The session and CSRF tokens are stored
-- hashed.
CREATE TABLE ui_session (
    token_hash      bytea PRIMARY KEY,
    did             text NOT NULL,
    csrf_token_hash bytea NOT NULL,
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL
);

CREATE INDEX ui_session_did_idx ON ui_session (did);

-- Reveal audit rows.
CREATE TABLE kryphocron_view (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    moderator_did text NOT NULL,
    subject_uri   text NOT NULL,
    cid           text NOT NULL,
    basis         text NOT NULL CHECK (basis IN ('record', 'account', 'context')),
    anchor_uri    text,
    relation      text CHECK (relation IN (
                      'parent', 'root', 'quote', 'reply', 'quoted_by', 'via_reveal')),
    rationale     text NOT NULL,
    created_at    timestamptz NOT NULL,
    -- Audit chain: position in the one chain shared with moderation_event.
    chain_seq     bigint NOT NULL UNIQUE,
    prev_hash     bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash          bytea NOT NULL CHECK (octet_length(hash) = 32),
    CHECK ((basis = 'context') = (relation IS NOT NULL)),
    CHECK (relation IS NULL OR (relation = 'via_reveal') = (anchor_uri IS NULL)),
    CHECK (basis = 'context' OR anchor_uri IS NULL)
);

CREATE INDEX kryphocron_view_anchor_uri_idx ON kryphocron_view (anchor_uri);
CREATE INDEX kryphocron_view_subject_uri_idx ON kryphocron_view (subject_uri);
CREATE INDEX kryphocron_view_moderator_idx ON kryphocron_view (moderator_did, subject_uri);

-- Replay cache for inbound service JWTs, keyed (iss, jti) until exp.
CREATE TABLE jti_seen (
    iss        text NOT NULL,
    jti        text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (iss, jti)
);

CREATE INDEX jti_seen_expires_idx ON jti_seen (expires_at);

-- ---------------------------------------------------------------------------
-- Service state
-- ---------------------------------------------------------------------------

CREATE TABLE service_state (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL
);
