-- The client the "Open in ..." links lead to, as set in the UI (Configure ->
-- Client): at most one row, none while it is not set there. The row takes
-- precedence over `[service] horizon_url` in the configuration file, which
-- is the default without it.
CREATE TABLE client_settings (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- The client's https origin, with no path and no trailing slash.
    url text NOT NULL,
    -- The name the links show; NULL: the origin's host.
    name text,
    -- Whether the client shows kryphocron and Umbrae posts: without it those
    -- subjects get no link.
    layers boolean NOT NULL DEFAULT false,
    set_by text NOT NULL,
    set_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
