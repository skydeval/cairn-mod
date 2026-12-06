-- Which events a team member wrote from a client (the direct moderation
-- methods, `tools.cairn.moderation.emitDirectEvent`), for the Activity
-- screen's "from a client" mark. true for those; NULL for every other
-- route (cairn's own screens, emitEvent, the workers) and for every event
-- written before this column. It is a note beside the event, outside the
-- audit chain's hash.
ALTER TABLE moderation_event ADD COLUMN from_client boolean;
