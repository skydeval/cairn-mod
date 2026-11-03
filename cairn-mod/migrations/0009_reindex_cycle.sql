-- The re-index check's own-cycle mark (,
-- ): `none` ends a check as `held_elsewhere` only after the check
-- has read `removing`, `active` or `restoring` since its negation. A terminal
-- answer from before the negation (read as "not yet") does not set it. The
-- latest answer alone cannot carry this, since a stale terminal answer may be
-- read in between.

ALTER TABLE prism_reindex_check
    ADD COLUMN prism_cycle_seen boolean NOT NULL DEFAULT false;
