-- Communication.
--
-- Same conventions as 0001 and 0015: identity id columns; no column defaults
-- to the current time (every stored time is one read of the database clock
-- taken after the transaction's locks).

-- ---------------------------------------------------------------------------
-- Message templates: configuration, not audit-chained.
-- ---------------------------------------------------------------------------

CREATE TABLE communication_template (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name             text NOT NULL,
    content_markdown text NOT NULL,
    subject          text,
    lang             text,
    disabled         boolean NOT NULL DEFAULT false,
    created_at       timestamptz NOT NULL,
    updated_at       timestamptz NOT NULL,
    last_updated_by  text NOT NULL,
    -- Ozone's key: an enabled and a disabled template may share a name.
    CONSTRAINT communication_template_unique_name UNIQUE (name, disabled)
);

-- ---------------------------------------------------------------------------
-- Email event columns: written for modEventEmail only, each part of
-- the row's chain content only when non-null, so earlier rows verify
-- unchanged. Columns, not `meta` (the Events screen's filter indexes one).
-- ---------------------------------------------------------------------------

ALTER TABLE moderation_event
    ADD COLUMN email_subject_line text,
    ADD COLUMN email_content      text,
    ADD COLUMN email_is_delivered boolean;

-- The Events screen's "Email not delivered" filter.
CREATE INDEX moderation_event_email_undelivered_idx ON moderation_event (created_at)
    WHERE email_is_delivered = false;

-- Every type present at this migration: 0001's eleven, 0015's three,
-- 0018's two (0018 runs first; this list must keep them), and
-- modEventEmail.
ALTER TABLE moderation_event DROP CONSTRAINT moderation_event_action_check;
ALTER TABLE moderation_event ADD CONSTRAINT moderation_event_action_check CHECK (action IN (
    'modEventReport', 'modEventAcknowledge', 'modEventEscalate',
    'modEventTakedown', 'modEventReverseTakedown',
    'modEventResolveAppeal', 'modEventMute', 'modEventUnmute',
    'modEventComment', 'modEventTag', 'modEventLabel',
    'modEventPriorityScore', 'modEventMuteReporter', 'modEventUnmuteReporter',
    'scheduleTakedownEvent', 'cancelScheduledTakedownEvent',
    'modEventEmail'));
