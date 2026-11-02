-- : the report-ticket layer (,,,
--, R10, R12).
--
-- Same conventions as 0001: no column defaults to the current time (every
-- stored time is one read of the database clock taken after the
-- transaction's locks); status and kind columns are text with CHECK
-- constraints; arrays are native Postgres arrays.

-- modTool: canonical DAG-CBOR bytes, null when the caller sent
-- none. Part of the event's chain content only when non-null. Never stored
-- in `meta`.
ALTER TABLE moderation_event ADD COLUMN mod_tool bytea;

-- The router's scan: report events by id.
CREATE INDEX moderation_event_report_id_idx
    ON moderation_event (id)
    WHERE action = 'modEventReport';

-- ---------------------------------------------------------------------------
-- Queues
-- ---------------------------------------------------------------------------

CREATE TABLE report_queue (
    id                   serial PRIMARY KEY,
    name                 text NOT NULL,
    subject_types        text[] NOT NULL,
    collection           text,
    report_types         text[] NOT NULL,
    reporter_tags        text[] NOT NULL DEFAULT '{}',
    account_tags         text[] NOT NULL DEFAULT '{}',
    description          text,
    -- Empty until  policy list exists.
    recommended_policies text[] NOT NULL,
    recommended_labels   text[] NOT NULL,
    created_by           text NOT NULL,
    created_at           timestamptz NOT NULL,
    updated_at           timestamptz NOT NULL,
    enabled              boolean NOT NULL,
    strict_access        boolean NOT NULL DEFAULT false,
    -- Soft delete.
    deleted_at           timestamptz
);

-- A name is unique among live queues; a deleted queue's name can be reused.
CREATE UNIQUE INDEX report_queue_live_name_idx
    ON report_queue (name)
    WHERE deleted_at IS NULL;

-- ---------------------------------------------------------------------------
-- Report tickets
-- ---------------------------------------------------------------------------

CREATE TABLE report (
    id                      bigserial PRIMARY KEY,
    event_id                bigint NOT NULL UNIQUE REFERENCES moderation_event (id),
    -- A queue id, or -1 for "no matching queue"; never null. No
    -- foreign key, because -1 is a value.
    queue_id                int NOT NULL,
    queued_at               timestamptz,
    action_event_ids        bigint[],
    action_note             text,
    is_muted                boolean NOT NULL,
    is_automated            boolean NOT NULL DEFAULT false,
    status                  text NOT NULL CHECK (status IN (
                                'open', 'queued', 'assigned', 'escalated', 'closed')),
    report_type             text NOT NULL,
    -- Null until  priority settings exist.
    priority_level          text,
    priority_score          int,
    priority_target_minutes int,
    did                     text NOT NULL,
    -- '' for an account subject; collection/rkey for a record.
    record_path             text NOT NULL,
    reporter_did            text NOT NULL,
    created_at              timestamptz NOT NULL,
    updated_at              timestamptz NOT NULL,
    closed_at               timestamptz,
    assigned_to             text,
    assigned_at             timestamptz
);

CREATE INDEX report_status_created_idx ON report (status, created_at, id);
CREATE INDEX report_status_updated_idx ON report (status, updated_at, id);
CREATE INDEX report_by_queue_idx ON report (queue_id, status, created_at, id);
CREATE INDEX report_subject_idx ON report (did, record_path);
-- queryReports' `collections` prefix filter.
CREATE INDEX report_record_path_prefix_idx ON report (record_path text_pattern_ops);
CREATE INDEX report_assigned_to_idx ON report (assigned_to) WHERE assigned_to IS NOT NULL;
-- The reporter's reports ().
CREATE INDEX report_reporter_idx ON report (reporter_did, created_at);

-- ---------------------------------------------------------------------------
-- Activities
-- ---------------------------------------------------------------------------

CREATE TABLE report_activity (
    id              bigserial PRIMARY KEY,
    report_id       bigint NOT NULL REFERENCES report (id),
    -- Stored without the tools.ozone.report.defs# prefix.
    activity_type   text NOT NULL CHECK (activity_type IN (
                        'queueActivity', 'assignmentActivity', 'escalationActivity',
                        'closeActivity', 'reopenActivity', 'noteActivity',
                        'unassignmentActivity')),
    previous_status text,
    internal_note   text,
    public_note     text,
    meta            jsonb,
    is_automated    boolean NOT NULL,
    created_by      text NOT NULL,
    created_at      timestamptz NOT NULL
);

CREATE INDEX report_activity_report_idx
    ON report_activity (report_id, created_at DESC, id DESC);
CREATE INDEX report_activity_created_idx ON report_activity (created_at, id);
-- Online members: manual activities only.
CREATE INDEX report_activity_member_idx
    ON report_activity (created_by, created_at)
    WHERE NOT is_automated;

-- ---------------------------------------------------------------------------
-- Claims and queue membership
-- ---------------------------------------------------------------------------

-- report_id set: a claim on a report. Only queue_id set: queue membership.
-- end_at null: permanent.
CREATE TABLE moderator_assignment (
    id        bigserial PRIMARY KEY,
    did       text NOT NULL,
    report_id bigint REFERENCES report (id),
    queue_id  int,
    start_at  timestamptz NOT NULL,
    end_at    timestamptz
);

CREATE INDEX moderator_assignment_report_idx
    ON moderator_assignment (report_id, end_at)
    WHERE report_id IS NOT NULL;
CREATE INDEX moderator_assignment_queue_idx
    ON moderator_assignment (queue_id, did, end_at)
    WHERE report_id IS NULL;
-- getAssignments by dids ( noteN4).
CREATE INDEX moderator_assignment_did_idx
    ON moderator_assignment (did, end_at, id)
    WHERE report_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- The router's cursor: the last materialized event id. Created
-- here so the row always exists for the router's FOR UPDATE.
-- ---------------------------------------------------------------------------

INSERT INTO service_state (key, value, updated_at)
VALUES ('report_router_cursor', '{"event_id": 0}', clock_timestamp())
ON CONFLICT (key) DO NOTHING;
