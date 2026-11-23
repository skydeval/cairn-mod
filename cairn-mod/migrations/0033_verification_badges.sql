-- Verification badges: the badge an indexed or granted record awards.
-- NULL for a stock app.bsky.graph.verification record (the default badge,
-- `verified`); the badge id for an app.nearhorizon.verification.badge
-- record. Existing rows are all stock records, so they stay NULL.
ALTER TABLE verification ADD COLUMN badge text;
