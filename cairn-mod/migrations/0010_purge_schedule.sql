-- The deleted-account purge's schedule ( "The deleted-account
-- purge", L55). The design names when a check or a purge attempt runs, not
-- where that is kept, so both live on the DID's `tracked_account` row:
--
-- * `purge_check_due`: a confirmation check is owed (an `#account` frame with
--   status `deleted`, an `#account` frame with `active = true` while
--   `deleted_seen_at` is set, or any `#identity` frame), or a failed check is
--   retried (a day later). Null when none is owed.
-- * `purge_next_at`: the earliest next purge attempt, a day after one that
--   found a hold, failed to re-confirm or was stopped. Null before any.

ALTER TABLE tracked_account
    ADD COLUMN purge_check_due timestamptz,
    ADD COLUMN purge_next_at   timestamptz;

CREATE INDEX tracked_account_check_due_idx ON tracked_account (purge_check_due)
    WHERE purge_check_due IS NOT NULL;
