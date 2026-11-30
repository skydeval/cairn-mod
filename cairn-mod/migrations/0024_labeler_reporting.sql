-- Who may report to a moderation labeler (the "community only" setting).
--
-- Additive: the outgoing binary reads none of it, and every labeler keeps taking
-- reports from any app and any PDS until someone ticks the box.
--
-- * `report_community_only`: createReport is accepted only when the
--   PDS-signed service JWT carries the community claim with an accepted
--   value (`crate::model::labeler::reporting`).
-- * `report_community_clients`: the accepted values; NULL means the built-in
--   default list.
-- * `report_hide_other_apps`: while community only, the published
--   `app.bsky.labeler.service` carries empty report lists, so other apps do
--   not offer this labeler as a report destination.

SET LOCAL lock_timeout = '5s';

ALTER TABLE labeler
    ADD COLUMN report_community_only boolean NOT NULL DEFAULT false,
    ADD COLUMN report_community_clients text[],
    ADD COLUMN report_hide_other_apps boolean NOT NULL DEFAULT false;
