-- The openings log: which member opened which kryphocron or Umbrae post, and
-- when, on a moderation team of two or more. It holds no post content. It is
-- outside the hash chains: who owns the instance may edit, delete and clear
-- it.
--
-- uri:        in the `at:space/` form for an Umbrae post.
-- event_id:   the event of the report that opened the post. No foreign key:
--             the entry outlives it.
-- how:        'case', a case, report, subject or thread screen; 'list', the
--             summary in a list; 'image', an image or video asked for with no
--             screen before it.
-- own_report: the member filed a report that opened the post.
-- edited_at:  when the entry was last edited by hand.
SET LOCAL lock_timeout = '5s';

CREATE TABLE post_opening (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    opened_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    member_did text NOT NULL,
    uri        text NOT NULL CHECK (uri = cairn_umbrae_canonical(uri)),
    event_id   bigint,
    how        text NOT NULL CHECK (how IN ('case', 'list', 'image')),
    own_report boolean NOT NULL,
    note       text NOT NULL DEFAULT '',
    edited_at  timestamptz
);
CREATE INDEX post_opening_time_idx ON post_opening (opened_at DESC, id DESC);
CREATE INDEX post_opening_member_idx ON post_opening (member_did, uri, opened_at DESC);

-- `openings.view` and `openings.manage`: `owner` holds every permission, so it
-- gains both; no other built-in role does.
UPDATE role SET permissions = permissions || ARRAY['openings.view']
WHERE built_in = 'owner' AND NOT ('openings.view' = ANY (permissions));
UPDATE role SET permissions = permissions || ARRAY['openings.manage']
WHERE built_in = 'owner' AND NOT ('openings.manage' = ANY (permissions));
