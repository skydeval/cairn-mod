-- Per-member screen layouts: the order of a screen's cards, saved by a
-- drag and drop (`src/ui/layout.rs`), so it follows the member across
-- devices.
--
-- * `page`: the screen's layout key (`report`).
-- * `cards`: the card keys in order. Keys the screen no longer has are
--   ignored when read, and cards it has that are not listed are appended in
--   the screen's default order, so adding or removing a card never breaks
--   a saved layout.
-- * Reset layout deletes the row.

SET LOCAL lock_timeout = '5s';

CREATE TABLE ui_layout (
    member_did text NOT NULL,
    page       text NOT NULL,
    cards      text[] NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (member_did, page)
);
