-- : policy and standing.
--
-- Same conventions as 0001: identity id columns ( convention, in
-- place of `serial` / `bigserial`); no column defaults to the current
-- time (every stored time is one read of the database clock taken after the
-- transaction's locks, P4); kinds are text with CHECK constraints. None of
-- these tables references a 2b or  table, so only the migration order
-- depends on theirs.

-- ---------------------------------------------------------------------------
-- Settings: Ozone's key/value options, instance or personal.
-- ---------------------------------------------------------------------------

CREATE TABLE setting (
    id              int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key             text NOT NULL,
    -- The service DID for an instance row, the caller's for a personal one.
    did             text NOT NULL,
    value           jsonb NOT NULL,
    description     text NOT NULL DEFAULT '',
    manager_role    text CHECK (manager_role IN (
                        'tools.ozone.team.defs#roleAdmin',
                        'tools.ozone.team.defs#roleModerator',
                        'tools.ozone.team.defs#roleTriage',
                        'tools.ozone.team.defs#roleVerifier')),
    scope           text NOT NULL CHECK (scope IN ('instance', 'personal')),
    created_by      text NOT NULL,
    last_updated_by text NOT NULL,
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    UNIQUE (did, scope, key)
);

-- ---------------------------------------------------------------------------
-- Sets: named string lists nothing on a server path reads.
-- ---------------------------------------------------------------------------

CREATE TABLE set_detail (
    id          int GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text,
    created_at  timestamptz NOT NULL,
    updated_at  timestamptz NOT NULL
);

CREATE TABLE set_value (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    set_id     int NOT NULL REFERENCES set_detail (id),
    value      text NOT NULL,
    created_at timestamptz NOT NULL,
    UNIQUE (set_id, value)
);

CREATE INDEX set_value_order_idx ON set_value (set_id, created_at, id);

-- ---------------------------------------------------------------------------
-- Strikes: per-DID totals, derived from chained events.
-- ---------------------------------------------------------------------------

CREATE TABLE account_strike (
    did                 text PRIMARY KEY,
    first_strike_at     timestamptz,
    last_strike_at      timestamptz,
    active_strike_count bigint NOT NULL DEFAULT 0,
    total_strike_count  bigint NOT NULL DEFAULT 0
);

CREATE INDEX account_strike_active_idx ON account_strike (active_strike_count);

-- ---------------------------------------------------------------------------
-- Expiring tags.
-- ---------------------------------------------------------------------------

CREATE TABLE expiring_tag (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id    bigint NOT NULL,
    did         text NOT NULL,
    record_path text NOT NULL,
    tag         text NOT NULL,
    expires_at  timestamptz NOT NULL,
    created_by  text NOT NULL
);

CREATE INDEX expiring_tag_expires_idx ON expiring_tag (expires_at);
CREATE INDEX expiring_tag_subject_idx ON expiring_tag (did, record_path);

-- ---------------------------------------------------------------------------
-- Event columns: each part of the row's chain content only when
-- non-null, so rows written before this migration verify unchanged.
-- ---------------------------------------------------------------------------

ALTER TABLE moderation_event
    ADD COLUMN severity_level    text,
    ADD COLUMN strike_count      int,
    ADD COLUMN strike_expires_at timestamptz,
    -- Ozone's comma-joined policies string `J`.
    ADD COLUMN policies          text,
    ADD COLUMN priority_score    int,
    -- true or null.
    ADD COLUMN reporter_muted    boolean;

ALTER TABLE moderation_event DROP CONSTRAINT moderation_event_action_check;
ALTER TABLE moderation_event ADD CONSTRAINT moderation_event_action_check CHECK (action IN (
    'modEventReport', 'modEventAcknowledge', 'modEventEscalate',
    'modEventTakedown', 'modEventReverseTakedown',
    'modEventResolveAppeal', 'modEventMute', 'modEventUnmute',
    'modEventComment', 'modEventTag', 'modEventLabel',
    'modEventPriorityScore', 'modEventMuteReporter', 'modEventUnmuteReporter'));

CREATE INDEX moderation_event_strike_idx ON moderation_event (subject_did, strike_count);
CREATE INDEX moderation_event_strike_expiry_idx ON moderation_event (strike_expires_at, strike_count)
    WHERE strike_expires_at IS NOT NULL AND strike_count IS NOT NULL;
-- The reporter-mute basis: has this DID filed a
-- report in cairn's log?
CREATE INDEX moderation_event_reporter_idx ON moderation_event (created_by)
    WHERE action = 'modEventReport';

-- ---------------------------------------------------------------------------
-- Status columns.
-- ---------------------------------------------------------------------------

ALTER TABLE moderation_subject_status
    ADD COLUMN mute_reporting_until timestamptz,
    ADD COLUMN priority_score       int NOT NULL DEFAULT 0;

CREATE INDEX moderation_subject_status_priority_idx
    ON moderation_subject_status (priority_score, id);

-- ---------------------------------------------------------------------------
-- The strike-expiry worker's cursor: null until its first run.
-- ---------------------------------------------------------------------------

INSERT INTO service_state (key, value, updated_at)
VALUES ('strike_expiry_cursor', 'null'::jsonb, clock_timestamp())
ON CONFLICT (key) DO NOTHING;
