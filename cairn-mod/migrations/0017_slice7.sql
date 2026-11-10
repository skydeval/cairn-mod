-- : report stats.
--
-- Same conventions as 0001: an identity id column ( convention, in
-- place of `bigserial`); no column defaults to the current time
-- (`computed_at` is the computation's own `clock_timestamp()` read, M4).
-- Rows are derived counts and sums: no record content, never purged, not
-- chained.
--
-- The timeline's relay-log read needs an index on hosting_event
-- (did); 0001's hosting_event_did_idx (did, received_at) already serves it,
-- so nothing is added for it here.

-- ---------------------------------------------------------------------------
-- report_stat: one row per (UTC date, group).
-- ---------------------------------------------------------------------------

CREATE TABLE report_stat (
    id                           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    date                         date NOT NULL,
    -- Ozone's groupKey: <queueId|null>|<moderatorDid|null>|<JSON types|null>.
    group_key                    text NOT NULL,
    queue_id                     int,
    moderator_did                text,
    report_types                 text[],
    inbound_count                int,
    pending_count                int,
    closure_target_overdue_count int,
    closure_target_met_count     int,
    closure_target_missed_count  int,
    closed_count                 int,
    actioned_count               int,
    acknowledged_count           int,
    escalated_count              int,
    label_action_count           int,
    tag_action_count             int,
    takedown_action_count        int,
    aht_sample_count             int,
    resolution_sample_count      int,
    aht_duration_sec             bigint,
    resolution_duration_sec      bigint,
    action_rate                  int,
    avg_handling_time_sec        int,
    avg_resolution_time_sec      int,
    -- Millisecond precision.
    computed_at                  timestamptz NOT NULL,
    -- Set only by the gated finalization; never served.
    finalized                    boolean NOT NULL DEFAULT false,
    UNIQUE (date, group_key)
);

-- getHistoricalStats' keyset.
CREATE INDEX report_stat_history_idx
    ON report_stat (group_key, computed_at DESC, id DESC);

-- ---------------------------------------------------------------------------
-- The four queries' scans.
-- ---------------------------------------------------------------------------

CREATE INDEX report_closed_at_idx ON report (closed_at) WHERE closed_at IS NOT NULL;
CREATE INDEX report_created_at_idx ON report (created_at);
CREATE INDEX report_activity_type_created_idx ON report_activity (activity_type, created_at);
