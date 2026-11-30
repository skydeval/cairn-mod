-- Reveal in Horizon.
--
-- * `horizon.reveal`: a labeler-scope permission, use Reveal in Horizon
--   (through prism) on that labeler's kryphocron posts. `owner` holds every
--   permission, so it gains it; no other built-in role does.
--   Nothing in cairn checks it: cairn's own reveal stays open to the whole
--   moderation team.
-- * `reveal_holders`: per labeler, a hash of the holder list prism last
--   read from `tools.cairn.team.getRevealHolders` and when that list last
--   changed, so `updatedAt` survives restarts. A labeler's delete removes
--   its row with every other `labeler_id` table.

SET LOCAL lock_timeout = '5s';

UPDATE role SET permissions = permissions || ARRAY['horizon.reveal']
WHERE built_in = 'owner' AND NOT ('horizon.reveal' = ANY (permissions));

CREATE TABLE reveal_holders (
    labeler_id   bigint PRIMARY KEY REFERENCES labeler (id),
    holders_hash text NOT NULL,
    updated_at   timestamptz NOT NULL
);
