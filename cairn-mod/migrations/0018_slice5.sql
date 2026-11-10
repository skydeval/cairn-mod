-- : scheduled takedowns and batch actions (,,
--,,).
--
-- Same conventions as 0001: identity id columns (in place of
-- `bigserial`); no column defaults to the current time (every stored time is
-- one read of the database clock taken after the transaction's locks, A6);
-- kinds are text with CHECK constraints.

-- ---------------------------------------------------------------------------
-- Scheduled actions, Ozone's `scheduled_action`.
-- ---------------------------------------------------------------------------

CREATE TABLE scheduled_action (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Only `takedown` exists.
    action              text NOT NULL CHECK (action IN ('takedown')),
    -- The server-built action object.
    event_data          jsonb,
    -- `modTool` as canonical DAG-CBOR, passed to the fire.
    mod_tool            bytea,
    did                 text NOT NULL,
    execute_at          timestamptz,
    execute_after       timestamptz,
    execute_until       timestamptz,
    randomize_execution boolean NOT NULL DEFAULT false,
    created_by          text NOT NULL,
    created_at          timestamptz NOT NULL,
    updated_at          timestamptz NOT NULL,
    status              text NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'executed', 'cancelled', 'failed')),
    last_executed_at    timestamptz,
    last_failure_reason text,
    execution_event_id  bigint
);

-- At most one pending row per subject and action (Ozone's
-- `scheduled_action_unique_pending_subject`).
CREATE UNIQUE INDEX scheduled_action_unique_pending_subject
    ON scheduled_action (did, action) WHERE status = 'pending';
CREATE INDEX scheduled_action_execute_idx
    ON scheduled_action (execute_at, execute_after, status);
CREATE INDEX scheduled_action_did_idx ON scheduled_action (did);
CREATE INDEX scheduled_action_status_idx ON scheduled_action (status, created_at);

-- ---------------------------------------------------------------------------
-- Event columns: a scheduleTakedownEvent's times, each part of
-- the row's chain content only when non-null, so earlier rows verify
-- unchanged.
-- ---------------------------------------------------------------------------

ALTER TABLE moderation_event
    ADD COLUMN execute_at    timestamptz,
    ADD COLUMN execute_after timestamptz,
    ADD COLUMN execute_until timestamptz,
    -- Derived from the chained `mod_tool` at write time; not chained.
    ADD COLUMN mod_tool_name     text,
    ADD COLUMN mod_tool_batch_id text;

CREATE INDEX moderation_event_mod_tool_name_idx ON moderation_event (mod_tool_name);
CREATE INDEX moderation_event_mod_tool_batch_id_idx ON moderation_event (mod_tool_batch_id)
    WHERE mod_tool_batch_id IS NOT NULL;

-- The full list present at this point (the constraint is re-created whole by
-- each slice that extends it).
ALTER TABLE moderation_event DROP CONSTRAINT moderation_event_action_check;
ALTER TABLE moderation_event ADD CONSTRAINT moderation_event_action_check CHECK (action IN (
    'modEventReport', 'modEventAcknowledge', 'modEventEscalate',
    'modEventTakedown', 'modEventReverseTakedown',
    'modEventResolveAppeal', 'modEventMute', 'modEventUnmute',
    'modEventComment', 'modEventTag', 'modEventLabel',
    'modEventPriorityScore', 'modEventMuteReporter', 'modEventUnmuteReporter',
    'scheduleTakedownEvent', 'cancelScheduledTakedownEvent'));

-- The derived columns' back-fill is application-side (Postgres cannot
-- decode DAG-CBOR): `cairn migrate` and `serve`'s migration step run it in
-- primary-key batches, recording progress here (null: not started).
INSERT INTO service_state (key, value, updated_at)
VALUES ('mod_tool_backfill', 'null'::jsonb, clock_timestamp())
ON CONFLICT (key) DO NOTHING;

-- ---------------------------------------------------------------------------
-- The UI workspace, per team member on the server.
-- ---------------------------------------------------------------------------

CREATE TABLE ui_workspace (
    member_did text PRIMARY KEY,
    batch_id   text NOT NULL
);

CREATE TABLE ui_workspace_item (
    member_did text NOT NULL,
    subject    text NOT NULL,
    added_at   timestamptz NOT NULL,
    PRIMARY KEY (member_did, subject)
);
