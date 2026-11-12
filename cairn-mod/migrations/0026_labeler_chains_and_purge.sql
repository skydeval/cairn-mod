-- One audit chain per labeler, and deleting a labeler for good (
-- A2, A3).
--
-- * `audit_chain_per_labeler` (`service_state`): the one-time re-link of
--   the rows written as one global chain into one chain per labeler
--   (`crate::db::audit::relink_per_labeler`). The re-link hashes DAG-CBOR,
--   so it is Rust, run by `cairn migrate` right after this file and by
--   `cairn serve` before it serves; this file only marks it pending, and
--   only when a chain row exists (an empty database starts done).
-- * `moderation_event_labeler_chain_idx`: a labeler's chain tip (its latest
--   event by `chain_seq`), read by every event append. Built here, not
--   CONCURRENTLY: `cairn migrate` runs while `cairn serve` is stopped.
-- * `labeler_account_deletion`: the outbox of the Locus trust link's
--   `deleteLabelerAccount` for a deleted labeler's accounts that cairn
--   created there. The only thing a deleted labeler leaves, and only until
--   it is delivered: the DID, the PDS it was created at and the attempts.

SET LOCAL lock_timeout = '5s';

INSERT INTO service_state (key, value, updated_at)
SELECT 'audit_chain_per_labeler',
       CASE WHEN EXISTS (SELECT 1 FROM moderation_event)
                 OR EXISTS (SELECT 1 FROM private_view)
                 OR EXISTS (SELECT 1 FROM config_change)
                 OR EXISTS (SELECT 1 FROM label_action)
            THEN '{"pending": true}'::jsonb
            ELSE '{"done": true}'::jsonb
       END,
       clock_timestamp()
ON CONFLICT (key) DO NOTHING;

CREATE INDEX moderation_event_labeler_chain_idx ON moderation_event (labeler_id, chain_seq);

CREATE TABLE labeler_account_deletion (
    did             text PRIMARY KEY,
    -- The PDS cairn called createLabelerAccount at.
    pds_url         text NOT NULL,
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL
);
