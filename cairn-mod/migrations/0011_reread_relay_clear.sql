-- The takedown note for a failing mark cleared by the relay log alone (design
--; relay-verification).
--
-- * `takedown_reread_relay_cleared`: the `hosting_event` row (its id) whose
--   relay capture or relay deletion last cleared `takedown_reread_failing`.
--   Set by the relay hook when it clears the mark; cleared by every applied
--   read, by every takedown that flags the URI, and with the flag. Null when
--   the last clear (if any) came from a version answer. The note reads the
--   row's class when it is shown, so its wording follows the row's current
--   class. No foreign key: the URI's purge deletes this row with the
--   hosting rows, and a missing row only means no note.

ALTER TABLE subject_record_state
    ADD COLUMN takedown_reread_relay_cleared bigint;
