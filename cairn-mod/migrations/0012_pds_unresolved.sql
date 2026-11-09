-- The subject screen's "the author's DID no longer resolves" note (design
--).
--
-- * `pds_unresolved_at`: when an applied read of the URI last tried the
--   author's PDS and could not, because the author's DID did not resolve to
--   a PDS. Set by such a read (kept from the first while it repeats);
--   cleared by an applied read that reached a PDS host. Null otherwise.

ALTER TABLE subject_record_state
    ADD COLUMN pds_unresolved_at timestamptz;
