-- Disabling and deleting labelers.
--
-- A labeler is **disabled** by retiring it (`state = 'retired'`):
-- reversible, its host keeps serving its DID document and labels, its
-- intake is closed.
--
-- * `deleted`: a draft deleted from the UI. Its row stays, so the
--   `config_change` rows naming it keep verifying; its identities, keys and
--   sidecars are gone (its DIDs and hosts leave the host map) and its
--   slug is freed.
-- * `labeler.hidden_at`: a retired labeler "deleted" from the UI. It is left
--   out of every list and the switcher; it stays retired, its DIDs stay
--   reserved and its host keeps serving, so its labels stay verifiable.
-- * `labeler_publish.unpublished_at`: cairn deleted the record from the
--   repo (an unpublish); a missing record is then not drift. A publish
--   clears it.
-- * `member_effective` leaves out retired and deleted labelers: the team
--   cannot act as them.
--
-- Additive for the outgoing binary: it writes none of the new values.

SET LOCAL lock_timeout = '5s';

ALTER TABLE labeler DROP CONSTRAINT labeler_state_check;

ALTER TABLE labeler ADD CONSTRAINT labeler_state_check
    CHECK (state IN ('draft', 'active', 'retired', 'deleted'));

ALTER TABLE labeler ADD COLUMN hidden_at timestamptz;

ALTER TABLE labeler ADD COLUMN deleted_at timestamptz;

ALTER TABLE labeler_publish ADD COLUMN unpublished_at timestamptz;

CREATE OR REPLACE VIEW member_effective AS
SELECT m.did, l.id AS labeler_id, l.kind AS labeler_kind, mr.role_id, m.instance_role_id
FROM member m
CROSS JOIN labeler l
LEFT JOIN member_role mr ON mr.member_did = m.did AND mr.labeler_id = l.id
WHERE NOT m.disabled
  AND NOT coalesce(mr.disabled, false)
  AND (mr.role_id IS NOT NULL OR m.instance_role_id IS NOT NULL)
  AND l.state NOT IN ('retired', 'deleted');
