-- The work a push worker collects: one row for each inbox notification made
-- while `[inbox] push_enabled` is on, unless its recipient turned that
-- category off or it names a kryphocron post. It names the notification and
-- holds no content.
--
-- created_at:  the notification's time. Work over an hour old expires.
-- lease_token: random, new at each claim. An acknowledgement must carry it.
SET LOCAL lock_timeout = '5s';

CREATE TABLE inbox_push_outbox (
    notification_id bigint PRIMARY KEY
                    REFERENCES inbox_notification (id) ON DELETE CASCADE,
    labeler_id      bigint NOT NULL,
    created_at      timestamptz NOT NULL,
    state           text NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending', 'handed_off', 'expired', 'suppressed')),
    lease_token     text,
    lease_until     timestamptz,
    attempts        integer NOT NULL DEFAULT 0,
    finished_at     timestamptz,
    CHECK ((state = 'pending') = (finished_at IS NULL))
);
CREATE INDEX inbox_push_outbox_pending_idx
    ON inbox_push_outbox (labeler_id, created_at, notification_id)
    WHERE state = 'pending';
CREATE INDEX inbox_push_outbox_age_idx ON inbox_push_outbox (created_at);

-- `inbox.push`: the built-in roles that pass Ozone's moderator check. As
-- earlier additions, `admin` and `moderator` get it only where they still hold
-- every permission they were left with before, so an operator's edits stand.
UPDATE role SET permissions = permissions || ARRAY['inbox.push']
WHERE NOT ('inbox.push' = ANY (permissions))
  AND (built_in = 'owner'
    OR (built_in = 'admin' AND permissions @> ARRAY[
            'instance.members', 'instance.audit',
            'cases.view', 'cases.triage', 'reports.manage', 'reports.admin',
            'labels.apply', 'labels.system', 'takedowns', 'takedowns.feedgen', 'mutes',
            'reindex.resolve', 'email', 'email.send', 'scheduled', 'settings',
            'settings.admin', 'sets', 'safelink', 'stats', 'stats.moderators',
            'stats.refresh', 'team.assign', 'labeler.definitions', 'labeler.setup',
            'labeler.publish', 'horizon.umbrae_posts',
            'verification.manage', 'privacy.view', 'divert', 'age_assurance.override',
            'age_assurance.purge', 'credentials.revoke', 'chat.context'])
    OR (built_in = 'moderator' AND permissions @> ARRAY[
            'cases.view', 'cases.triage', 'reports.manage', 'labels.apply',
            'labels.system', 'takedowns', 'mutes', 'reindex.resolve', 'email',
            'email.send', 'scheduled', 'sets', 'safelink', 'stats', 'stats.refresh',
            'divert', 'age_assurance.override', 'age_assurance.purge', 'chat.context',
            'privacy.view', 'horizon.umbrae_posts']));
