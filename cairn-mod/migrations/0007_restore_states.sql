-- prism's restore signal (E6, getRestoreStates) replaces most of
-- re-index stamps (): the schema.
--
-- Removed: the outbox stamps the restore-state check replaces
-- (`negation_released_unconfirmed_*`, `suspended_during_prism_restore_*`,
-- `reversal_confirmed_after_release_*`), and the re-index note's causes they
-- wrote, its `uris` and `concerns_account`.
--
-- Added: the re-index check's prism answer, its end and its outcome (
-- `prism_reindex_check`), one row per subject of any kind; the note's new
-- causes and `prism_last_answer`.
--
-- Every time column is the database clock ( S13), except the
-- `prism_*` times prism answered, which are prism's own clock as served.

-- ---------------------------------------------------------------------------
-- enforcement_outbox
-- ---------------------------------------------------------------------------

ALTER TABLE enforcement_outbox
    DROP COLUMN negation_released_unconfirmed_at,
    DROP COLUMN negation_released_unconfirmed_uris,
    DROP COLUMN suspended_during_prism_restore_event_id,
    DROP COLUMN suspended_during_prism_restore_negation_id,
    DROP COLUMN suspended_during_prism_restore_uris,
    DROP COLUMN suspended_during_prism_restore_unverified,
    DROP COLUMN reversal_confirmed_after_release_at,
    DROP COLUMN reversal_confirmed_after_release_event_id;

-- ---------------------------------------------------------------------------
-- prism_reindex_check
-- ---------------------------------------------------------------------------

-- Nothing writes check rows yet; any left from a development database
-- are dropped with their old shape.
DELETE FROM prism_reindex_check;

ALTER TABLE prism_reindex_check
    -- The negation's label time.
    ADD COLUMN negated_at            timestamptz NOT NULL,
    -- prism answered `restored` with a not-back answer: only the PDS step runs.
    ADD COLUMN pds_step              boolean NOT NULL DEFAULT false,
    -- prism's latest usable answer (null before any).
    ADD COLUMN prism_state           text CHECK (prism_state IN (
                                         'removing', 'active', 'restoring',
                                         'restored', 'abandoned', 'none')),
    ADD COLUMN prism_last_answer     text CHECK (prism_last_answer IN (
                                         'found', 'deleted', 'gone', 'notFound',
                                         'takedown', 'transient', 'refused', 'failed')),
    ADD COLUMN prism_changed_at      timestamptz,
    ADD COLUMN prism_updated_at      timestamptz,
    ADD COLUMN prism_waiting_since   timestamptz,
    ADD COLUMN prism_next_attempt_at timestamptz,
    -- When cairn read that answer.
    ADD COLUMN prism_read_at         timestamptz,
    -- The first of an unbroken run of `restoring` / `failed` answers.
    ADD COLUMN prism_failing_since   timestamptz,
    ADD COLUMN prism_asked_at        timestamptz,
    ADD COLUMN ended_at              timestamptz,
    ADD COLUMN ended_by              text CHECK (ended_by IN ('prism', 'fallback')),
    ADD COLUMN outcome               text CHECK (outcome IN (
                                         'restored', 'nothing_to_reindex', 'held_elsewhere',
                                         'held_by_account', 'not_member', 'note', 'unanswered')),
    -- After `refused`: the check waits on and follows the author DID's check.
    ADD COLUMN follows_did           boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT prism_reindex_check_ended
        CHECK ((ended_at IS NULL) = (ended_by IS NULL)
               AND (ended_at IS NULL) = (outcome IS NULL)),
    ADD CONSTRAINT prism_reindex_check_answer
        CHECK ((prism_state IS NULL) = (prism_read_at IS NULL)),
    ADD CONSTRAINT prism_reindex_check_follows
        CHECK (NOT follows_did OR subject_uri IS NOT NULL);

DROP INDEX prism_reindex_check_subject_idx;
-- One row per subject, any kind: an account's `subject_uri` is null, so the
-- key treats it as one value.
CREATE UNIQUE INDEX prism_reindex_check_subject_idx
    ON prism_reindex_check (subject_did, coalesce(subject_uri, ''));

-- ---------------------------------------------------------------------------
-- prism_reindex_note
-- ---------------------------------------------------------------------------

-- Notes of the removed causes go with them (nothing writes notes yet).
DELETE FROM prism_reindex_note WHERE cause <> 'prism_not_reindexed';

ALTER TABLE prism_reindex_note
    DROP CONSTRAINT prism_reindex_note_cause_check,
    DROP COLUMN uris,
    DROP COLUMN concerns_account,
    -- prism's lastAnswer behind the note; null when the fallback steps wrote it.
    ADD COLUMN prism_last_answer text CHECK (prism_last_answer IN (
                                     'found', 'deleted', 'gone', 'notFound',
                                     'takedown', 'transient', 'refused', 'failed')),
    ADD CONSTRAINT prism_reindex_note_cause_check
        CHECK (cause IN ('prism_abandoned', 'prism_not_reindexed'));
