-- Many labelers, the role model.
--
-- Additive, like 0021: the outgoing binary may still serve and reads none of it.
--
-- * Two permissions of 0021 split where a gate is finer than the permission,
--   so each built-in role still passes exactly what its fixed role passed:
--   - `reports.admin`: the report layer's admin-only gates (strict-access queues:
--     seeing them unassigned, setting the flag, adding their members; and
--     acting for another member: queue membership and report claims), beside
--     `reports.manage`, its moderator gate;
--   - `email.send`: an email event sent through the Ozone API (triage, as in
--     Ozone), beside `email`, cairn's composer and the templates (moderator).
--   `owner` holds every permission.
-- * `member_effective`: one row per member and labeler where the member has
--   an effective assignment: the role on that labeler or the
--   instance role, counted only while the labeler's `disabled` flag is unset
--   and `member.disabled` is false.

SET LOCAL lock_timeout = '5s';

UPDATE role SET permissions = permissions || ARRAY['reports.admin', 'email.send']
WHERE built_in IN ('owner', 'admin');

UPDATE role SET permissions = permissions || ARRAY['email.send']
WHERE built_in IN ('moderator', 'triage');

CREATE VIEW member_effective AS
SELECT m.did, l.id AS labeler_id, l.kind AS labeler_kind, mr.role_id, m.instance_role_id
FROM member m
CROSS JOIN labeler l
LEFT JOIN member_role mr ON mr.member_did = m.did AND mr.labeler_id = l.id
WHERE NOT m.disabled
  AND NOT coalesce(mr.disabled, false)
  AND (mr.role_id IS NOT NULL OR m.instance_role_id IS NOT NULL);
