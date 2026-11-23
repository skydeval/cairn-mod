-- Per-member UI preferences, pinned labelers and queues, and the team's
-- defaults (`src/ui/prefs.rs`).
--
-- * `ui_preference`: one row per member DID, kept across labelers and
--   devices. A NULL column, or no row, takes the labeler's team default,
--   then the instance's, then the built-in default.
-- * `ui_pin`: a member's pinned labelers (`queue_id` NULL) and queues, per
--   labeler, in `position` order. A labeler's or queue's delete removes its
--   pins.
-- * `ui_team_default`: the instance's defaults (`labeler_id` NULL) and each
--   labeler's, with the sections the team hides from its screens.
--
-- `member_did` has no foreign key, as `ui_layout`: a removed member's row is
-- inert. Times are written with `clock_timestamp()`.

SET LOCAL lock_timeout = '5s';

CREATE TABLE ui_preference (
    member_did     text PRIMARY KEY,
    layout         text CHECK (layout IN ('classic','focus','inbox','board','wall','thread')),
    narrow_layout  text CHECK (narrow_layout IN ('stack','rows','thumb','same')),
    density        text CHECK (density IN ('comfortable','compact')),
    landing        text CHECK (landing IN ('home','work','reports','queue')),
    keys           boolean,
    veil_classic   boolean,
    updated_at     timestamptz NOT NULL
);

CREATE TABLE ui_pin (
    member_did  text   NOT NULL,
    labeler_id  bigint NOT NULL REFERENCES labeler(id) ON DELETE CASCADE,
    -- NULL: the labeler itself.
    queue_id    int    REFERENCES report_queue(id) ON DELETE CASCADE,
    position    int    NOT NULL,
    created_at  timestamptz NOT NULL
);
-- One pin per labeler or queue (an expression, so no PG15
-- `NULLS NOT DISTINCT` is needed).
CREATE UNIQUE INDEX ui_pin_one ON ui_pin (member_did, labeler_id, coalesce(queue_id, -1));

CREATE TABLE ui_team_default (
    -- NULL: the instance-wide row.
    labeler_id      bigint REFERENCES labeler(id) ON DELETE CASCADE,
    layout          text CHECK (layout IN ('classic','focus','inbox','board','wall','thread')),
    narrow_layout   text CHECK (narrow_layout IN ('stack','rows','thumb','same')),
    density         text CHECK (density IN ('comfortable','compact')),
    landing         text CHECK (landing IN ('home','work','reports','queue')),
    hidden_sections text[] NOT NULL DEFAULT '{}',
    updated_by      text NOT NULL,
    updated_at      timestamptz NOT NULL
);
CREATE UNIQUE INDEX ui_team_default_one ON ui_team_default (coalesce(labeler_id, -1));
