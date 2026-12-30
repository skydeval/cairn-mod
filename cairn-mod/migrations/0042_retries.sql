-- Work that waits for something outside cairn.
--
-- enforcement_outbox.unanswered_since: when the row's target stopped
-- answering cairn's calls for this row ('-infinity': its last call was
-- answered, or none was made). While it does not answer, the row is tried
-- again for a day before it is marked dead or reconcile_failed; a refusal
-- counts in `attempts` as before.
ALTER TABLE enforcement_outbox
    ADD COLUMN unanswered_since timestamptz NOT NULL DEFAULT '-infinity';

-- scheduled_action.email_due: the scheduled takedown was made and its email
-- not yet begun. Set in the takedown's own transaction and cleared with the
-- email's intent row, so a stop between the two loses no email. false for
-- every row executed before this column.
ALTER TABLE scheduled_action
    ADD COLUMN email_due boolean NOT NULL DEFAULT false;
CREATE INDEX scheduled_action_email_due_idx ON scheduled_action (id) WHERE email_due;
