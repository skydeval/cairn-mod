-- : link safety rules,
-- ported from Ozone's safelink tables.
--
-- Same conventions as 0001: no column defaults to the current time (every
-- stored time is the write's one read of the database clock, truncated to
-- milliseconds); kind columns are text with CHECK constraints. No safelink
-- path relies on these CHECKs: every value is validated before a statement
-- runs. created_by has no foreign key: a former member's DID stays
--.

-- One row per active rule; a (url, pattern) has at most one rule across all
-- sources, and its source owns it. url is stored exactly as sent.
CREATE TABLE safelink_rule (
    id         bigserial PRIMARY KEY,
    url        text NOT NULL,
    pattern    text NOT NULL CHECK (pattern IN ('domain', 'url')),
    action     text NOT NULL CHECK (action IN ('block', 'warn', 'whitelist')),
    reason     text NOT NULL CHECK (reason IN ('csam', 'spam', 'phishing', 'none')),
    source     text NOT NULL DEFAULT 'ozone/default' CHECK (octet_length(source) <= 128),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    comment    text,
    CONSTRAINT safelink_rule_url_pattern_key UNIQUE (url, pattern)
);

CREATE INDEX safelink_rule_action_idx ON safelink_rule (action);
CREATE INDEX safelink_rule_reason_idx ON safelink_rule (reason);
CREATE INDEX safelink_rule_source_idx ON safelink_rule (source);

-- Append-only, one row per change. Ids are drawn only under the safelink
-- lock, so they commit in order; the sequence keeps CACHE 1, since a
-- cached sequence would hand backends out-of-order blocks.
CREATE TABLE safelink_event (
    id         bigserial PRIMARY KEY,
    event_type text NOT NULL CHECK (event_type IN ('addRule', 'updateRule', 'removeRule')),
    url        text NOT NULL,
    pattern    text NOT NULL CHECK (pattern IN ('domain', 'url')),
    action     text NOT NULL CHECK (action IN ('block', 'warn', 'whitelist')),
    reason     text NOT NULL CHECK (reason IN ('csam', 'spam', 'phishing', 'none')),
    source     text NOT NULL DEFAULT 'ozone/default' CHECK (octet_length(source) <= 128),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL,
    comment    text
);

ALTER SEQUENCE safelink_event_id_seq CACHE 1;

CREATE INDEX safelink_event_url_pattern_idx ON safelink_event (url, pattern);
