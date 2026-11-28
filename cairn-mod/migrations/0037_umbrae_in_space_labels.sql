-- In-space labels of a community labeler: its unrestricted labels on the
-- community's hidden posts and reposts, also written as
-- `com.atproto.label.record`s into the post's own community Umbrae, in the
-- labeler account's repo, through a kept OAuth session. Every label still
-- goes to the community's app over the direct methods too.
--
-- Additive for the binary before this file, which reads none of it.

SET LOCAL lock_timeout = '5s';

-- The labeler account a community labeler writes in-space labels as: set
-- when someone signs in as it, cleared on sign-out. NULL: none.
ALTER TABLE labeler ADD COLUMN umbrae_writer_did text;

-- One row per (labeler, subject, value): whether the label should be in
-- the subject's Umbrae now, and what is written there. A row needs work
-- while `wanted` and nothing is written (or it was written with another
-- `exp`), or while not `wanted` and a record is written. Removing a label
-- deletes its record; nothing negates it.
CREATE TABLE umbrae_space_label (
    labeler_id bigint NOT NULL REFERENCES labeler (id),
    -- The hidden post's or repost's URI (`at:space/` form).
    subject text NOT NULL,
    val text NOT NULL,
    wanted boolean NOT NULL,
    -- The label's `cts` and `exp` as last set.
    cts timestamptz NOT NULL,
    exp timestamptz,
    -- The `umbrae_record` label row that last set it (its rkey).
    label_rkey text NOT NULL,
    -- What is written in the Umbrae: the record's URI and CID, the account
    -- that wrote it and the `exp` it carries. All NULL when nothing is.
    record_uri text,
    record_cid text,
    writer text,
    written_exp timestamptz,
    -- The outbox side: failed tries since the last success, when to try
    -- next, and the last failure in words (no token, no record value).
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_error text,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (labeler_id, subject, val),
    CHECK ((record_uri IS NULL) = (writer IS NULL))
);
