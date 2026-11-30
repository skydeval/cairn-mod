-- Umbrae labelers: labelers that exist only between cairn, prism and
-- Horizon. An Umbrae labeler has no identity, key, host or DID document;
-- its labels and records are Umbrae records kept here and pulled by prism.
--
-- Additive for the binary before this file, which writes none of these
-- values. Same conventions as 0001: kinds are text with CHECK constraints;
-- a stored time is written by cairn.

SET LOCAL lock_timeout = '5s';

-- An Umbrae labeler is an ordinary labeler row with an Umbrae id: a
-- DID-shaped id that never resolves, fixed when the labeler is created.
-- The primary is never one.
ALTER TABLE labeler ADD COLUMN umbrae_id text UNIQUE;
ALTER TABLE labeler ADD CONSTRAINT labeler_umbrae_check
    CHECK (umbrae_id IS NULL OR (NOT is_primary AND umbrae_id LIKE 'did:web:%:labeler:%'));

-- Every Umbrae record, stored as its Umbrae record value (lexicon JSON).
-- One row per record; a delete keeps the row as a tombstone so the pull
-- reports it. `seq` is the change cursor: taken from the sequence under
-- the chain-tip lock (held to commit), so seqs commit in order and are
-- never reused. A rolled-back write leaves a gap, which the cursor ignores.
CREATE SEQUENCE umbrae_record_seq;
CREATE TABLE umbrae_record (
    labeler_id bigint NOT NULL REFERENCES labeler (id),
    collection text NOT NULL CHECK (collection IN (
        'tools.umbrae.label', 'tools.umbrae.labelerProfile',
        'tools.umbrae.labelerPolicies', 'tools.umbrae.labelerReasons',
        'tools.umbrae.labelerAudience')),
    rkey       text NOT NULL,
    -- NULL once deleted.
    value      jsonb,
    -- The record's CID; NULL once deleted.
    cid        text,
    subject    text GENERATED ALWAYS AS (value ->> 'uri') STORED,
    event_id   bigint REFERENCES moderation_event (id),
    -- nextval('umbrae_record_seq') on every write.
    seq        bigint NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (labeler_id, collection, rkey),
    CHECK ((value IS NULL) = (cid IS NULL))
);
CREATE UNIQUE INDEX umbrae_record_seq_idx ON umbrae_record (seq);
CREATE INDEX umbrae_record_subject_idx ON umbrae_record (labeler_id, subject)
    WHERE collection = 'tools.umbrae.label';

-- An Umbrae labeler's profile images, served to prism by CID.
CREATE TABLE umbrae_image (
    labeler_id bigint NOT NULL REFERENCES labeler (id),
    cid        text NOT NULL,
    mime       text NOT NULL CHECK (mime IN ('image/png', 'image/jpeg')),
    bytes      bytea NOT NULL CHECK (octet_length(bytes) <= 1000000),
    PRIMARY KEY (labeler_id, cid)
);

-- A flag from an Umbrae moderation labeler to a public one: the Umbrae
-- case's escalation and the report it files at the target.
CREATE TABLE umbrae_flag (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    labeler_id      bigint NOT NULL REFERENCES labeler (id),
    target_id       bigint NOT NULL REFERENCES labeler (id),
    escalate_event  bigint NOT NULL REFERENCES moderation_event (id),
    report_event    bigint NOT NULL REFERENCES moderation_event (id),
    created_at      timestamptz NOT NULL
);

-- An Umbrae post carried as evidence on its author's account report at a
-- public labeler, keyed by the `modEventReport` event and written in the
-- filing transaction. Readers join `report.event_id`. Never read by a
-- `tools.ozone.*` method.
CREATE TABLE hidden_evidence (
    event_id bigint PRIMARY KEY REFERENCES moderation_event (id),
    uri      text NOT NULL CHECK (octet_length(uri) <= 2048),
    cid      text
);

-- When a member was first given a row on a labeler: set when the row is
-- inserted, never by an upsert's update. Existing rows take their grant
-- time.
ALTER TABLE member_role ADD COLUMN created_at timestamptz;
UPDATE member_role SET created_at = granted_at;
ALTER TABLE member_role ALTER COLUMN created_at SET DEFAULT clock_timestamp(),
                        ALTER COLUMN created_at SET NOT NULL;

-- `horizon.hidden_posts`: read Umbrae posts in Horizon. The built-in
-- moderation roles hold it by default. As 0030 does, it is added only where
-- the built-in still holds every permission it was left with after 0030, so
-- an operator's edits stand. Operator-made roles and `verifier` are left
-- alone.
UPDATE role SET permissions = permissions || ARRAY['horizon.hidden_posts']
WHERE NOT ('horizon.hidden_posts' = ANY (permissions))
  AND ((built_in = 'owner' AND permissions @> ARRAY[
            'instance.labelers', 'instance.roles', 'instance.members', 'instance.audit',
            'cases.view', 'cases.triage', 'reports.manage', 'reports.admin',
            'labels.apply', 'labels.system', 'takedowns', 'takedowns.feedgen', 'mutes',
            'reindex.resolve', 'email', 'email.send', 'scheduled', 'settings',
            'settings.admin', 'sets', 'safelink', 'stats', 'stats.moderators',
            'stats.refresh', 'team.assign', 'labeler.definitions', 'labeler.setup',
            'labeler.publish', 'horizon.reveal',
            'verification.manage', 'privacy.view', 'divert', 'age_assurance.override',
            'age_assurance.purge', 'credentials.revoke', 'chat.context'])
    OR (built_in = 'admin' AND permissions @> ARRAY[
            'instance.members', 'instance.audit',
            'cases.view', 'cases.triage', 'reports.manage', 'reports.admin',
            'labels.apply', 'labels.system', 'takedowns', 'takedowns.feedgen', 'mutes',
            'reindex.resolve', 'email', 'email.send', 'scheduled', 'settings',
            'settings.admin', 'sets', 'safelink', 'stats', 'stats.moderators',
            'stats.refresh', 'team.assign', 'labeler.definitions', 'labeler.setup',
            'labeler.publish',
            'verification.manage', 'privacy.view', 'divert', 'age_assurance.override',
            'age_assurance.purge', 'credentials.revoke', 'chat.context'])
    OR (built_in = 'moderator' AND permissions @> ARRAY[
            'cases.view', 'cases.triage', 'reports.manage', 'labels.apply',
            'labels.system', 'takedowns', 'mutes', 'reindex.resolve', 'email',
            'email.send', 'scheduled', 'sets', 'safelink', 'stats', 'stats.refresh',
            'divert', 'age_assurance.override', 'age_assurance.purge', 'chat.context',
            'privacy.view'])
    OR (built_in = 'triage' AND permissions @> ARRAY[
            'cases.view', 'cases.triage', 'email.send', 'stats']));
