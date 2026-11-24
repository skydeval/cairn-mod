-- The instance verifier as set up in the UI (Configure -> Verification): at
-- most one row, none while it is not set up there. A [verification] section
-- in the configuration file takes precedence over it. No secret is kept
-- here: the verifier's OAuth session lives in the key directory.
CREATE TABLE verifier_settings (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    -- The verifier account.
    did text NOT NULL,
    -- The login service: the account's PDS unless overridden (an entryway).
    login_url text NOT NULL,
    -- The #atproto_pds its DID document named when it was last resolved.
    pds_seen text,
    -- Empty: every issuer's verifications are indexed.
    issuers_to_index text[] NOT NULL DEFAULT '{}',
    -- The jetstream the listener reads; NULL: the daily reconcile only.
    jetstream_url text,
    publish_to_prism boolean NOT NULL DEFAULT true,
    set_by text NOT NULL,
    set_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
