-- The kryphocron posts and Umbrae posts open to the moderation team: one
-- row per open post per report. A report opens the post it names and the
-- posts above it in its thread; a post with no row here is closed. Rows for
-- the reports filed before this migration are written by the server's worker
-- after it starts.
--
-- uri, reported_uri: in the `at:space/` form for an Umbrae post.
-- reason:     'reported', the report's own post; 'evidence', the Umbrae post
--             attached to a report; 'appeal', the post an appeal is about;
--             'above', a post above a reported one; 'reposted', the post a
--             reported repost names.
-- hops:       how many posts above the reported one it is.
-- named_cid:  the version the report, or the reply below, named.
-- walked_cid: the version the next post up is read from; set once.
-- climb:      'waiting' while the post above is still to be found.
CREATE TABLE opened_post (
    uri          text NOT NULL,
    event_id     bigint NOT NULL REFERENCES moderation_event (id) ON DELETE CASCADE,
    reported_uri text NOT NULL,
    reason       text NOT NULL CHECK (reason IN
                     ('reported', 'evidence', 'appeal', 'above', 'reposted')),
    hops         int NOT NULL CHECK (hops >= 0),
    named_cid    text,
    walked_cid   text,
    climb        text NOT NULL CHECK (climb IN ('waiting', 'done', 'gave_up')),
    attempts     int NOT NULL DEFAULT 0,
    next_at      timestamptz NOT NULL,
    opened_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (uri, event_id),
    CHECK (uri = cairn_umbrae_canonical(uri)),
    CHECK (reported_uri = cairn_umbrae_canonical(reported_uri))
);
CREATE INDEX opened_post_event_idx ON opened_post (event_id);
CREATE INDEX opened_post_waiting_idx ON opened_post (next_at) WHERE climb = 'waiting';
