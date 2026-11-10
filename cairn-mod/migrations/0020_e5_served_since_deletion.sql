-- A deleted private post cairn never captured stays deleted (
-- "Live state after a fallback",; #326).
--
-- * `e5_served_since_deletion`: E5 has served the URI (a version, or a
--   `live` field) since the stored deletion was last read from the author's
--   PDS. Every applied PDS reading of a deletion sets it to whether the same
--   read's own E5 answer served the URI; any other parsed E5 answer serving
--   the URI while the stored state is deleted sets it, but only when its
--   request was sent after that deletion's `state_at` (database clock). An E5
--   `RecordNotFound` agrees with a stored deletion only when it is true (and
--   no fallback version is held). Existing rows start false, so their marker
--   is kept until E5 serves the URI: the safe direction.

ALTER TABLE subject_record_state
    ADD COLUMN e5_served_since_deletion boolean NOT NULL DEFAULT false;
