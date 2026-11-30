-- Ozone parity: the schema for chat subjects, the new event types, the
-- verifier role, verification, age assurance, CDN invalidation, outside-call
-- intents and the Ozone import.
--
-- Expand only, so the file's locks are short:
--
-- * every new column has a default or is nullable, so Postgres adds it
--   without rewriting the table;
-- * every CHECK added to an existing table is added `NOT VALID` under an
--   explicit name: new rows are checked at once, and `cairn migrate
--   --contract` validates the rows already there (its `NOT_VALID_CHECKS`)
--   under SHARE UPDATE EXCLUSIVE, with writes going on;
-- * the constraints replaced are dropped by their exact names, with no
--   `IF EXISTS`, so a missing name stops the file inside its transaction
--   rather than leaving the old CHECK beside the new one;
-- * the new and re-formed lookup keys of the existing tables are not built
--   here: `cairn migrate`'s index step builds them `CONCURRENTLY` after
--   this file (`crate::db::indexes`).
--
-- Same conventions as 0001: kinds are text with CHECK constraints; a stored
-- time is written by cairn (the fixed rows here take the migration's own
-- `clock_timestamp()`).

SET LOCAL lock_timeout = '5s';

-- ---------------------------------------------------------------------------
-- The key digest
-- ---------------------------------------------------------------------------

-- The SHA-256 of a text's bytes, written after each free-text prefix in the
-- subject lookup keys, so a lookup of one value visits that value's rows
-- only, whatever shares its prefix. The value and its prefix stay in every
-- key; this only tells values with one prefix apart. The SQL-standard body
-- binds its functions when created, so it does not depend on a later
-- session's search_path, and with no SET clause the planner inlines it in an
-- index expression and in a query alike.
CREATE FUNCTION cairn_key_digest(t text) RETURNS bytea
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    RETURN sha256(decode(replace(t, E'\\', E'\\\\'), 'escape'));

-- ---------------------------------------------------------------------------
-- Events
-- ---------------------------------------------------------------------------

-- Every type: the seventeen of the earlier migrations and eight new ones.
ALTER TABLE moderation_event DROP CONSTRAINT moderation_event_action_check;
ALTER TABLE moderation_event ADD CONSTRAINT moderation_event_action_check CHECK (action IN (
    'modEventReport', 'modEventAcknowledge', 'modEventEscalate',
    'modEventTakedown', 'modEventReverseTakedown',
    'modEventResolveAppeal', 'modEventMute', 'modEventUnmute',
    'modEventComment', 'modEventTag', 'modEventLabel',
    'modEventPriorityScore', 'modEventMuteReporter', 'modEventUnmuteReporter',
    'scheduleTakedownEvent', 'cancelScheduledTakedownEvent',
    'modEventEmail',
    'modEventDivert',
    'ageAssuranceEvent', 'ageAssuranceOverrideEvent', 'ageAssurancePurgeEvent',
    'revokeAccountCredentialsEvent',
    'accountEvent', 'identityEvent', 'recordEvent')) NOT VALID;

ALTER TABLE moderation_event
    -- A message subject's id; null for every other kind.
    ADD COLUMN subject_message_id text,
    -- A conversation's convo id, or the one a message was reported with
    -- ('' allowed, as Ozone stores it); null for an account or a record.
    ADD COLUMN subject_convo_id   text,
    -- A `modTool` kept losslessly when its canonical form is refused.
    ADD COLUMN mod_tool_json      jsonb,
    -- sha256(salt || dag_cbor(payload)) of an age-assurance event's detail.
    ADD COLUMN detail_commitment  bytea,
    -- Not hashed (derived, like mod_tool_name): the purge event that removed
    -- the detail.
    ADD COLUMN detail_purged_by   bigint;

-- Four subject kinds.
ALTER TABLE moderation_event DROP CONSTRAINT moderation_event_subject_type_check;
ALTER TABLE moderation_event ADD CONSTRAINT moderation_event_subject_type_check
    CHECK (subject_type IN ('account', 'record', 'message', 'convo')) NOT VALID;

-- The two shape CHECKs of 0001 become five.
ALTER TABLE moderation_event DROP CONSTRAINT moderation_event_check;
ALTER TABLE moderation_event DROP CONSTRAINT moderation_event_check1;
ALTER TABLE moderation_event
    ADD CONSTRAINT moderation_event_kind_path_check
        CHECK ((subject_type IN ('account', 'convo')) = (subject_record_path = '')) NOT VALID,
    ADD CONSTRAINT moderation_event_kind_uri_check
        CHECK ((subject_type = 'record') = (subject_uri IS NOT NULL)) NOT VALID,
    ADD CONSTRAINT moderation_event_kind_message_check
        CHECK ((subject_type = 'message') = (subject_message_id IS NOT NULL)) NOT VALID,
    -- A conversation carries a convo id, possibly ''; a message may carry
    -- one; nothing else does.
    ADD CONSTRAINT moderation_event_convo_id_required_check
        CHECK (subject_type <> 'convo' OR subject_convo_id IS NOT NULL) NOT VALID,
    ADD CONSTRAINT moderation_event_convo_id_chat_only_check
        CHECK (subject_type IN ('message', 'convo') OR subject_convo_id IS NULL) NOT VALID,
    ADD CONSTRAINT moderation_event_detail_commitment_check
        CHECK (octet_length(detail_commitment) = 32) NOT VALID;

-- ---------------------------------------------------------------------------
-- Subject statuses, reports and tags
-- ---------------------------------------------------------------------------

ALTER TABLE moderation_subject_status
    ADD COLUMN hosting_status           text NOT NULL DEFAULT 'unknown',
    ADD COLUMN hosting_deleted_at       timestamptz,
    ADD COLUMN hosting_updated_at       timestamptz,
    ADD COLUMN hosting_created_at       timestamptz,
    ADD COLUMN hosting_deactivated_at   timestamptz,
    ADD COLUMN hosting_reactivated_at   timestamptz,
    ADD COLUMN age_assurance_state      text NOT NULL DEFAULT 'unknown',
    ADD COLUMN age_assurance_updated_by text,
    -- '' for an account, record or message status; a conversation's id.
    ADD COLUMN convo_id                 text NOT NULL DEFAULT '';
-- Open values, bounded: any non-empty hosting status, any age-assurance
-- state or setter, each at most 64 bytes.
ALTER TABLE moderation_subject_status
    ADD CONSTRAINT moderation_subject_status_hosting_status_check
        CHECK (hosting_status <> '' AND octet_length(hosting_status) <= 64) NOT VALID,
    ADD CONSTRAINT moderation_subject_status_age_assurance_state_check
        CHECK (octet_length(age_assurance_state) <= 64) NOT VALID,
    ADD CONSTRAINT moderation_subject_status_age_assurance_updated_by_check
        CHECK (octet_length(age_assurance_updated_by) <= 64) NOT VALID;

ALTER TABLE expiring_tag ADD COLUMN convo_id text NOT NULL DEFAULT '';

-- A report's kind is stored as Ozone stores it: `record_path` is a record's
-- path and '' for every other kind; `subject_message_id` a message
-- report's id; `convo_id` null for an account or record report and the
-- event's convo id (possibly '') for a message or conversation report.
-- Every existing report is an account or record report, so takes the nulls.
ALTER TABLE report
    ADD COLUMN convo_id           text,
    ADD COLUMN subject_message_id text;

-- ---------------------------------------------------------------------------
-- Labelers, labels and enforcement
-- ---------------------------------------------------------------------------

-- The record key a trust-link write chose.
ALTER TABLE labeler_write_pending ADD COLUMN rkey text;

-- An imported definition whose identifier fails the identifier rule: kept and
-- published as it is.
ALTER TABLE label_definition ADD COLUMN legacy_identifier boolean NOT NULL DEFAULT false;

-- Whether label events may apply a value with no definition.
ALTER TABLE labeler ADD COLUMN undefined_values text NOT NULL DEFAULT 'refuse';
ALTER TABLE labeler ADD CONSTRAINT labeler_undefined_values_check
    CHECK (undefined_values IN ('refuse', 'allow')) NOT VALID;

-- An imported identity's source DID document.
ALTER TABLE labeler_identity ADD COLUMN did_document_base jsonb;

-- A push row's target kind: a PDS or an AppView.
ALTER TABLE enforcement_outbox ADD COLUMN target_kind text NOT NULL DEFAULT 'pds';
ALTER TABLE enforcement_outbox ADD CONSTRAINT enforcement_outbox_target_kind_check
    CHECK (target_kind IN ('pds', 'appview')) NOT VALID;

-- False once a target answers that it has no getSubjectStatus.
ALTER TABLE enforcement_target ADD COLUMN reconcile_supported boolean NOT NULL DEFAULT true;

-- ---------------------------------------------------------------------------
-- The verifier role and the new permissions
-- ---------------------------------------------------------------------------

-- The CHECKs gain the verifier token and built-in first: a NOT VALID CHECK
-- checks every row written after it, so the inserts below must follow.
ALTER TABLE role DROP CONSTRAINT role_ozone_token_check;
ALTER TABLE role ADD CONSTRAINT role_ozone_token_check CHECK (ozone_token IN (
    'tools.ozone.team.defs#roleAdmin',
    'tools.ozone.team.defs#roleModerator',
    'tools.ozone.team.defs#roleTriage',
    'tools.ozone.team.defs#roleVerifier')) NOT VALID;
ALTER TABLE role DROP CONSTRAINT role_built_in_check;
ALTER TABLE role ADD CONSTRAINT role_built_in_check
    CHECK (built_in IN ('owner', 'admin', 'moderator', 'triage', 'verifier')) NOT VALID;

-- The built-in `verifier`, one rank below the lowest, under the first of
-- `verifier`, `verifier (built-in)`, `verifier (built-in 2)`, … that no role
-- holds: an operator's role may already be named `verifier`. There are
-- count(*) + 1 candidates for count(*) taken names, so one is always free.
INSERT INTO role (name, rank, permissions, ozone_token, built_in,
                  created_at, updated_at, updated_by)
SELECT c.name, (SELECT max(rank) + 1 FROM role),
       ARRAY['cases.view', 'verification.manage'],
       'tools.ozone.team.defs#roleVerifier', 'verifier',
       clock_timestamp(), clock_timestamp(), 'operator'
FROM (SELECT i, CASE i WHEN 0 THEN 'verifier'
                       WHEN 1 THEN 'verifier (built-in)'
                       ELSE 'verifier (built-in ' || i || ')' END AS name
      FROM generate_series(0, (SELECT count(*) FROM role)) AS i) AS c
WHERE NOT EXISTS (SELECT 1 FROM role r WHERE r.name = c.name)
ORDER BY c.i
LIMIT 1;

DO $$
DECLARE
    n text;
BEGIN
    SELECT name INTO n FROM role WHERE built_in = 'verifier';
    IF n <> 'verifier' THEN
        RAISE NOTICE 'builtin_role_renamed_at_insert: a role named verifier exists, so the built-in verifier role is named %', n;
    END IF;
END
$$;

ALTER TABLE ozone_wire_default DROP CONSTRAINT ozone_wire_default_token_check;
ALTER TABLE ozone_wire_default ADD CONSTRAINT ozone_wire_default_token_check CHECK (token IN (
    'tools.ozone.team.defs#roleAdmin',
    'tools.ozone.team.defs#roleModerator',
    'tools.ozone.team.defs#roleTriage',
    'tools.ozone.team.defs#roleVerifier')) NOT VALID;

INSERT INTO ozone_wire_default (token, role_id)
SELECT 'tools.ozone.team.defs#roleVerifier', id FROM role WHERE built_in = 'verifier';

-- The seven new permissions, added to `owner`, `admin` and `moderator` only
-- where the built-in still holds every permission it was created with, so an
-- operator's edits stand; an edited built-in is named here and shows the new
-- permissions unticked in the role editor.
DO $$
DECLARE
    n text;
BEGIN
    FOR n IN
        SELECT name FROM role
        WHERE (built_in = 'owner' AND NOT permissions @> ARRAY[
                   'instance.labelers', 'instance.roles', 'instance.members', 'instance.audit',
                   'cases.view', 'cases.triage', 'reports.manage', 'reports.admin',
                   'labels.apply', 'labels.system', 'takedowns', 'takedowns.feedgen', 'mutes',
                   'reindex.resolve', 'email', 'email.send', 'scheduled', 'settings',
                   'settings.admin', 'sets', 'safelink', 'stats', 'stats.moderators',
                   'stats.refresh', 'team.assign', 'labeler.definitions', 'labeler.setup',
                   'labeler.publish', 'horizon.reveal'])
           OR (built_in = 'admin' AND NOT permissions @> ARRAY[
                   'instance.members', 'instance.audit',
                   'cases.view', 'cases.triage', 'reports.manage', 'reports.admin',
                   'labels.apply', 'labels.system', 'takedowns', 'takedowns.feedgen', 'mutes',
                   'reindex.resolve', 'email', 'email.send', 'scheduled', 'settings',
                   'settings.admin', 'sets', 'safelink', 'stats', 'stats.moderators',
                   'stats.refresh', 'team.assign', 'labeler.definitions', 'labeler.setup',
                   'labeler.publish'])
           OR (built_in = 'moderator' AND NOT permissions @> ARRAY[
                   'cases.view', 'cases.triage', 'reports.manage', 'labels.apply',
                   'labels.system', 'takedowns', 'mutes', 'reindex.resolve', 'email',
                   'email.send', 'scheduled', 'sets', 'safelink', 'stats', 'stats.refresh'])
    LOOP
        RAISE NOTICE 'builtin_role_edited: the built-in role % was edited, so it does not get the new permissions', n;
    END LOOP;
END
$$;

UPDATE role
SET permissions = permissions || ARRAY(
        SELECT p FROM unnest(ARRAY[
            'verification.manage', 'privacy.view', 'divert', 'age_assurance.override',
            'age_assurance.purge', 'credentials.revoke', 'chat.context']) AS p
        WHERE p <> ALL (role.permissions))
WHERE (built_in = 'owner' AND permissions @> ARRAY[
           'instance.labelers', 'instance.roles', 'instance.members', 'instance.audit',
           'cases.view', 'cases.triage', 'reports.manage', 'reports.admin',
           'labels.apply', 'labels.system', 'takedowns', 'takedowns.feedgen', 'mutes',
           'reindex.resolve', 'email', 'email.send', 'scheduled', 'settings',
           'settings.admin', 'sets', 'safelink', 'stats', 'stats.moderators',
           'stats.refresh', 'team.assign', 'labeler.definitions', 'labeler.setup',
           'labeler.publish', 'horizon.reveal'])
   OR (built_in = 'admin' AND permissions @> ARRAY[
           'instance.members', 'instance.audit',
           'cases.view', 'cases.triage', 'reports.manage', 'reports.admin',
           'labels.apply', 'labels.system', 'takedowns', 'takedowns.feedgen', 'mutes',
           'reindex.resolve', 'email', 'email.send', 'scheduled', 'settings',
           'settings.admin', 'sets', 'safelink', 'stats', 'stats.moderators',
           'stats.refresh', 'team.assign', 'labeler.definitions', 'labeler.setup',
           'labeler.publish']);

UPDATE role
SET permissions = permissions || ARRAY(
        SELECT p FROM unnest(ARRAY[
            'divert', 'age_assurance.override', 'age_assurance.purge', 'chat.context',
            'privacy.view']) AS p
        WHERE p <> ALL (role.permissions))
WHERE built_in = 'moderator' AND permissions @> ARRAY[
          'cases.view', 'cases.triage', 'reports.manage', 'labels.apply',
          'labels.system', 'takedowns', 'mutes', 'reindex.resolve', 'email',
          'email.send', 'scheduled', 'sets', 'safelink', 'stats', 'stats.refresh'];

-- ---------------------------------------------------------------------------
-- New tables
-- ---------------------------------------------------------------------------

-- Ozone's verification table, column for column, and two audit columns of
-- cairn's (null for indexed and imported rows). The instance's, so no
-- labeler_id. The times are text, as Ozone stores and compares them.
CREATE TABLE verification (
    uri           text PRIMARY KEY,
    cid           text NOT NULL,
    issuer        text NOT NULL,
    subject       text NOT NULL,
    handle        text NOT NULL,
    display_name  text NOT NULL,
    -- The record's createdAt string, verbatim.
    created_at    text NOT NULL,
    revoke_reason text,
    revoked_by    text,
    revoked_at    text,
    updated_at    text NOT NULL,
    -- The member who granted it here.
    granted_by    text,
    -- The labeler the granting or revoking member acted on.
    acted_via     bigint REFERENCES labeler (id)
);
CREATE INDEX verification_issuer_idx ON verification (issuer);
CREATE INDEX verification_subject_idx ON verification (subject);
CREATE INDEX verification_createdat_uri_idx ON verification (created_at, uri);

-- An age-assurance event's personal fields, salted, outside the event's
-- `meta`; the event carries only the commitment, so a purge can delete
-- this row and keep the chain.
CREATE TABLE age_assurance_detail (
    event_id   bigint PRIMARY KEY REFERENCES moderation_event (id),
    labeler_id bigint NOT NULL REFERENCES labeler (id),
    did        text NOT NULL,
    salt       bytea NOT NULL CHECK (octet_length(salt) = 32),
    payload    jsonb NOT NULL
);
CREATE INDEX age_assurance_detail_did_idx ON age_assurance_detail (labeler_id, did);

-- One CDN or video invalidation of a taken-down blob.
CREATE TABLE cdn_invalidation (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    labeler_id      bigint NOT NULL REFERENCES labeler (id),
    event_id        bigint NOT NULL REFERENCES moderation_event (id),
    did             text NOT NULL,
    blob_cid        text NOT NULL,
    sender          text NOT NULL CHECK (sender IN ('bunny', 'cloudfront', 'video')),
    -- The request items, fixed at creation: Bunny's purge URLs,
    -- CloudFront's prefixed paths; null for video, whose request is the DID
    -- and CID.
    paths           text[],
    -- CloudFront's CallerReference, fixed with the paths; null for the
    -- others.
    caller_ref      text,
    state           text NOT NULL DEFAULT 'pending'
                        CHECK (state IN ('pending', 'done', 'failed')),
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL,
    claim_token     uuid,
    claimed_until   timestamptz,
    -- A status and code, never a key or a response body.
    last_error      text,
    created_at      timestamptz NOT NULL,
    done_at         timestamptz,
    CONSTRAINT cdn_invalidation_event_id_blob_cid_sender_key
        UNIQUE (event_id, blob_cid, sender),
    CHECK ((sender = 'video') = (paths IS NULL)),
    CHECK ((sender = 'cloudfront') = (caller_ref IS NOT NULL))
);
CREATE INDEX cdn_invalidation_due_idx ON cdn_invalidation (next_attempt_at)
    WHERE state = 'pending';

-- One run of `cairn import ozone`, and what it did.
CREATE TABLE import_run (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_kind    text NOT NULL CHECK (source_kind IN ('ozone')),
    -- The newest applied migration of the source.
    source_version text NOT NULL,
    source_schema  text NOT NULL,
    snapshot_at    timestamptz NOT NULL,
    finished_at    timestamptz NOT NULL,
    -- A fixed list of flags, never a secret or URL credential.
    options        jsonb NOT NULL,
    -- Per table: read, written, skipped.
    counts         jsonb NOT NULL,
    -- max(seq) after the import.
    label_head     bigint NOT NULL,
    -- The source's label sequence's last value.
    label_seq_last bigint,
    -- max(enforcement_outbox.id) at the commit; null with no row.
    outbox_id_max  bigint,
    -- The report's contents that are neither counts nor items.
    summary        jsonb NOT NULL,
    -- Set in the run's transaction once the items are written; never null
    -- in a committed run.
    report_sha256  bytea CHECK (octet_length(report_sha256) = 32)
);

CREATE TABLE import_item (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id       bigint NOT NULL REFERENCES import_run (id),
    source_table text NOT NULL,
    -- The row's key, never its content.
    source_id    text NOT NULL,
    action       text NOT NULL
                     CHECK (action IN ('skipped', 'transformed', 'noted', 'refold_diff')),
    -- A code naming the reason.
    reason       text NOT NULL,
    detail       jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX import_item_run_idx ON import_item (run_id, action, reason);

-- Source rows the import keeps whole but does not write to their tables.
CREATE TABLE import_held_row (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id       bigint NOT NULL REFERENCES import_run (id),
    item_id      bigint NOT NULL REFERENCES import_item (id),
    -- The source table the row was read from.
    source_table text NOT NULL,
    -- The source row as read; in no index.
    row          jsonb NOT NULL
);
CREATE INDEX import_held_row_run_idx ON import_held_row (run_id, source_table);

-- A durable record written before every outside call that cannot be undone,
-- and settled after it, so a stop or a kill between the call and the event
-- that records it leaves a trace the next start reports. An operational
-- record, outside the audit chain.
CREATE TABLE outside_call_intent (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('divert', 'revocation', 'email')),
    labeler_id  bigint NOT NULL REFERENCES labeler (id),
    subject_did text NOT NULL,
    subject_uri text,
    -- The host called; an email's is filled when the send resolves it.
    host        text,
    -- The serve that owns the row.
    serve_id    uuid NOT NULL,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL,
    settled_at  timestamptz,
    outcome     text CHECK (outcome IN ('recorded', 'not_sent', 'unrecorded', 'unknown')),
    event_id    bigint REFERENCES moderation_event (id),
    -- The error's name, counts and the like; never content.
    detail      jsonb,
    CONSTRAINT outside_call_intent_settled_check
        CHECK ((settled_at IS NULL) = (outcome IS NULL)),
    CONSTRAINT outside_call_intent_recorded_check
        CHECK ((outcome = 'recorded') = (event_id IS NOT NULL)),
    CONSTRAINT outside_call_intent_host_check
        CHECK (kind = 'email' OR host IS NOT NULL)
);
CREATE INDEX outside_call_intent_open_idx ON outside_call_intent (id)
    WHERE settled_at IS NULL;
