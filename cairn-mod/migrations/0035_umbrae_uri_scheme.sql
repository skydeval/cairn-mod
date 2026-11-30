-- Umbrae URIs move to the `at:space/` form:
--
--   group:  at:space/{ownerDid}/{groupType}/{key}
--   record: at:space/{ownerDid}/{groupType}/{key}/{authorDid}/{collection}/{rkey}
--
-- The old form, `at://{ownerDid}/space/...`, names the same thing. cairn
-- keys an Umbrae post by its URI, so every stored old-form URI cairn may
-- rewrite is rewritten here, and the old and new spellings of one post are
-- one subject (one status, one set of reports, strikes and labels).
--
-- Rewritten (old form to new, nothing else touched):
--   moderation_subject_status.record_path   (the status key)
--   report.record_path                      (the report key)
--   expiring_tag.record_path
--   report_snapshot.uri
--   subject_snapshot.uri                    (the value is left as it is)
--   subject_record_state.uri
--   umbrae_evidence.uri
--   ui_workspace_item.subject
--   label_holding.subject_uri
--   outside_call_intent.subject_uri
--
-- Never rewritten, and matched by their canonical form on read:
--   moderation_event (subject_record_path, subject_uri, and all its content),
--   kryphocron_view, label_action, config_change: the audit chain's hash
--     covers them. An event lookup matches both spellings, and an event row
--     is read in the new form.
--   label: its signature covers `uri`. cairn signs no label on an Umbrae
--     post (routing refuses one), so it holds none.
--   umbrae_record: a label record's content is its CID, and Umbrae's rules
--     no longer read an old-form subject. The old rows stay as they are and
--     are not read; each old-form label still in force is issued again in
--     the new form, once, at the next start of a build with Umbrae support
--     (`service_state.umbrae_label_reissue`, null until done).
--
-- Holding no Umbrae URI, so untouched: the enforcement tables
-- (enforcement_outbox, label_negation_pending, prism_reindex_check,
-- prism_reindex_note, outbox_note), which only an account or a public
-- record reaches; hosting_event, relay_proof and relay_pending_verification
-- (the relay's public records); verification; inbox_notification (an Umbrae
-- post's notification names its author's account).
--
-- Every old-form URI cairn stored was written by Umbrae's parser, so is
-- well formed; the rewrite takes the shape test below. A row whose new form
-- is already stored beside it (cairn never wrote one) keeps its old text.

SET LOCAL lock_timeout = '5s';

-- An old-form Umbrae URI's new form; any other text unchanged.
CREATE FUNCTION cairn_umbrae_canonical(t text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    RETURN CASE
        WHEN octet_length(t) = char_length(t)
         AND t ~ '^at://[^/?#[:space:]]+/space/[^/?#[:space:]]+/[^/?#[:space:]]+(/[^/?#[:space:]]+/[^/?#[:space:]]+/[^/?#[:space:]]+)?$'
        THEN regexp_replace(t, '^at://([^/]+)/space/', 'at:space/\1/')
        ELSE t
    END;

-- A new-form Umbrae URI's old spelling, for matching the rows that keep it;
-- NULL for any other text.
CREATE FUNCTION cairn_umbrae_legacy(t text) RETURNS text
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    RETURN CASE
        WHEN octet_length(t) = char_length(t)
         AND t ~ '^at:space/[^/?#[:space:]]+/[^/?#[:space:]]+/[^/?#[:space:]]+(/[^/?#[:space:]]+/[^/?#[:space:]]+/[^/?#[:space:]]+)?$'
        THEN regexp_replace(t, '^at:space/([^/]+)/', 'at://\1/space/')
        ELSE NULL
    END;

UPDATE moderation_subject_status s
SET record_path = cairn_umbrae_canonical(s.record_path)
WHERE cairn_umbrae_canonical(s.record_path) <> s.record_path
  AND NOT EXISTS (
      SELECT 1 FROM moderation_subject_status o
      WHERE o.labeler_id = s.labeler_id AND o.did = s.did
        AND o.record_path = cairn_umbrae_canonical(s.record_path)
        AND o.convo_id = s.convo_id);

UPDATE report
SET record_path = cairn_umbrae_canonical(record_path)
WHERE cairn_umbrae_canonical(record_path) <> record_path;

UPDATE expiring_tag
SET record_path = cairn_umbrae_canonical(record_path)
WHERE cairn_umbrae_canonical(record_path) <> record_path;

UPDATE report_snapshot
SET uri = cairn_umbrae_canonical(uri)
WHERE cairn_umbrae_canonical(uri) <> uri;

UPDATE subject_snapshot s
SET uri = cairn_umbrae_canonical(s.uri)
WHERE cairn_umbrae_canonical(s.uri) <> s.uri
  AND NOT EXISTS (
      SELECT 1 FROM subject_snapshot o
      WHERE o.uri = cairn_umbrae_canonical(s.uri) AND o.cid = s.cid);

UPDATE subject_record_state s
SET uri = cairn_umbrae_canonical(s.uri)
WHERE cairn_umbrae_canonical(s.uri) <> s.uri
  AND NOT EXISTS (
      SELECT 1 FROM subject_record_state o WHERE o.uri = cairn_umbrae_canonical(s.uri));

UPDATE umbrae_evidence
SET uri = cairn_umbrae_canonical(uri)
WHERE cairn_umbrae_canonical(uri) <> uri;

UPDATE ui_workspace_item s
SET subject = cairn_umbrae_canonical(s.subject)
WHERE cairn_umbrae_canonical(s.subject) <> s.subject
  AND NOT EXISTS (
      SELECT 1 FROM ui_workspace_item o
      WHERE o.member_did = s.member_did AND o.subject = cairn_umbrae_canonical(s.subject));

UPDATE label_holding s
SET subject_uri = cairn_umbrae_canonical(s.subject_uri)
WHERE cairn_umbrae_canonical(s.subject_uri) <> s.subject_uri
  AND NOT EXISTS (
      SELECT 1 FROM label_holding o
      WHERE o.labeler_id = s.labeler_id AND o.subject_did = s.subject_did
        AND o.subject_uri = cairn_umbrae_canonical(s.subject_uri)
        AND o.identifier = s.identifier);

UPDATE outside_call_intent
SET subject_uri = cairn_umbrae_canonical(subject_uri)
WHERE cairn_umbrae_canonical(subject_uri) <> subject_uri;

-- The one-time issue of the old-form Umbrae labels in force, in the new
-- form: null until a start with Umbrae support has done it.
INSERT INTO service_state (key, value, updated_at)
VALUES ('umbrae_label_reissue', 'null'::jsonb, clock_timestamp())
ON CONFLICT (key) DO NOTHING;
