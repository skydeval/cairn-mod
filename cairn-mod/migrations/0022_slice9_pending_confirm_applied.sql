--  ( "A pending negation and another labeler's
-- takedown"): labeler L's `own` pending negation on a row that labeler M's
-- prism-removing takedown applied again is released only once the PDS has
-- confirmed M's push, at or past the generation it set
-- (`generation_at_reversal`), instead of a lift. `confirm_applied` marks
-- such an entry. A column with a constant default: no table rewrite.

SET LOCAL lock_timeout = '5s';

ALTER TABLE label_negation_pending
    ADD COLUMN confirm_applied boolean NOT NULL DEFAULT false;
