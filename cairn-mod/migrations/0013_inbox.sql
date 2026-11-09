-- : the inbox.
--
-- Same conventions as 0001: identity id columns ( convention, in
-- place of `bigserial`); no column defaults to the current time (every
-- stored time is one read of the database clock taken after the
-- transaction's locks, S13); kinds are text with CHECK constraints.
--
-- `author_notification` is dropped by the migration that replaces its writer
-- (S3-08), not here.

-- ---------------------------------------------------------------------------
-- Notifications
-- ---------------------------------------------------------------------------

CREATE TABLE inbox_notification (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recipient_did text NOT NULL,
    reason        text NOT NULL CHECK (reason IN (
                      'reportResolved', 'reportReopened', 'actionTaken',
                      'actionReversed', 'appealResolved', 'standingChanged')),
    section       text NOT NULL CHECK (section IN ('reports', 'subjects', 'accountStatus')),
    -- The lexicon object it is served as, `$type` included.
    target        jsonb NOT NULL,
    -- `moderation-event:<id>:action|standing` or
    -- `report-activity:<activityId>:<reason>`; inserts are ON CONFLICT DO
    -- NOTHING.
    source_key    text NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL
);

CREATE INDEX inbox_notification_recipient_idx
    ON inbox_notification (recipient_did, created_at DESC, id DESC);
CREATE INDEX inbox_notification_section_idx
    ON inbox_notification (recipient_did, section, created_at DESC, id DESC);

-- Per-section "seen" watermarks, stored truncated to milliseconds.
CREATE TABLE inbox_seen (
    did     text NOT NULL,
    section text NOT NULL CHECK (section IN ('reports', 'subjects', 'accountStatus')),
    seen_at timestamptz NOT NULL,
    PRIMARY KEY (did, section)
);

-- Push categories; null reads as true. No legacy `push` column.
CREATE TABLE inbox_notification_preference (
    did     text PRIMARY KEY,
    reports boolean,
    account boolean,
    labels  boolean
);

-- ---------------------------------------------------------------------------
-- Event columns: each part of the row's chain content only when
-- non-null, so rows written before this migration verify unchanged.
-- ---------------------------------------------------------------------------

ALTER TABLE moderation_event
    ADD COLUMN appeal_action_type  text,
    ADD COLUMN appeal_action_id    bigint,
    ADD COLUMN appeal_label        text,
    ADD COLUMN appeal_submitted_by text,
    ADD COLUMN target_services     text;

-- The author inbox's public events (Ozone's PUBLIC_EVENT_ACTIONS; slices 4
-- and 6 widen the action CHECK for the three cairn does not write yet).
CREATE INDEX moderation_event_public_idx
    ON moderation_event (subject_did, created_at DESC, id DESC)
    WHERE action IN ('modEventTakedown', 'modEventLabel', 'modEventEmail',
                     'modEventMuteReporter', 'revokeAccountCredentialsEvent',
                     'modEventReverseTakedown');

-- ---------------------------------------------------------------------------
-- Report indexes. Both appeal tokens count as appeals.
-- 2b's `(reporter_did, created_at)` stays.
-- ---------------------------------------------------------------------------

CREATE INDEX report_reporter_updated_idx
    ON report (reporter_did, updated_at DESC, id DESC)
    WHERE report_type NOT IN ('tools.ozone.report.defs#reasonAppeal',
                              'com.atproto.moderation.defs#reasonAppeal');
CREATE INDEX report_reporter_created_idx
    ON report (reporter_did, created_at DESC, id DESC)
    WHERE report_type NOT IN ('tools.ozone.report.defs#reasonAppeal',
                              'com.atproto.moderation.defs#reasonAppeal');
CREATE INDEX report_appeal_subject_idx
    ON report (did, record_path, id DESC)
    WHERE report_type IN ('tools.ozone.report.defs#reasonAppeal',
                          'com.atproto.moderation.defs#reasonAppeal');
