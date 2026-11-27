-- A community labeler: an Umbrae labeler that serves one Umbrae community,
-- whose membership the community's managing app keeps. cairn keeps no
-- member list for it. It holds the community ({app, key}) and the policy
-- its labeler Umbrae has: a managedspace policy naming the app. Every write
-- of its records checks that policy first, and a policy that fails the
-- check writes nothing.
--
-- Additive for the binary before this file, which reads none of these
-- columns. Set at creation, never changed.

SET LOCAL lock_timeout = '5s';

-- The managing app's service ref (`did#serviceId`).
ALTER TABLE labeler ADD COLUMN umbrae_community_app text;
-- The community's key within that app.
ALTER TABLE labeler ADD COLUMN umbrae_community_key text;
-- The labeler Umbrae's policy, as the policy object
-- (`com.atproto.managedspace.policy`).
ALTER TABLE labeler ADD COLUMN umbrae_policy jsonb;
ALTER TABLE labeler ADD CONSTRAINT labeler_umbrae_community_check
    CHECK ((umbrae_community_app IS NULL AND umbrae_community_key IS NULL
            AND umbrae_policy IS NULL)
        OR (umbrae_id IS NOT NULL AND umbrae_community_app IS NOT NULL
            AND umbrae_community_key IS NOT NULL AND umbrae_policy IS NOT NULL));
