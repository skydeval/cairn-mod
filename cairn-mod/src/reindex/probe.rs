//! Confirmed at prism.
//!
//! An identity is **confirmed at prism** while
//! `labeler_identity.prism_confirmed_at` is set. cairn sets it when an E6
//! call signed as that identity is answered `200`: the **probe**, which asks
//! about the identity's own DID (prism answers `none` by E6's visibility
//! rule, so it reveals nothing; for a twin this is the one call about a
//! subject that is not its own), sent at start and then hourly, always
//! ([`run`]), or at once by `cairn admin labeler probe <did>`. A `401`
//! clears it (prism does not list the identity, or has not re-read its
//! document after a key switch); any other failure changes only
//! `prism_probe_at`. Only a takedown from a confirmed identity is
//! prism-removing ([`super::prism_removing_stands`]), so an unconfirmed
//! identity only makes the overlap decisions take the safe branch. A probe
//! that confirms an identity makes its `!takedown`s prism-removing; the
//! negation release's next pass re-evaluates every `other_holder` entry
//! (`crate::outbox::release`).

use std::time::Duration;

use sqlx::PgPool;

use crate::clients::prism::e6::{E6Client, E6Failed, E6ParseError};

/// How often each identity is probed.
pub const EVERY: Duration = Duration::from_secs(60 * 60);

/// What one probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// `200`: prism accepts the identity.
    Confirmed,
    /// `401`: prism does not accept it.
    Refused,
    /// Any other failure: the flag is left as it was.
    Failed,
}

impl Probe {
    /// The spelling in logs and on the CLI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// The probe's outcome of an E6 read.
pub fn outcome<T>(read: &Result<T, E6Failed>) -> Probe {
    match read {
        Ok(_) => Probe::Confirmed,
        Err(E6Failed::Parse(E6ParseError::Status(401))) => Probe::Refused,
        Err(_) => Probe::Failed,
    }
}

/// Record a probe of identity `did`: `prism_probe_at` now; confirmed sets
/// `prism_confirmed_at` (kept when already set), refused clears it. Returns
/// whether a `labeler_identity` row has the DID.
///
/// # Errors
///
/// A database error.
pub async fn record(pool: &PgPool, did: &str, probe: Probe) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE labeler_identity SET
             prism_probe_at = clock_timestamp(),
             prism_confirmed_at = CASE $2
                 WHEN 'confirmed' THEN coalesce(prism_confirmed_at, clock_timestamp())
                 WHEN 'refused' THEN NULL
                 ELSE prism_confirmed_at END
         WHERE did = $1",
    )
    .bind(did)
    .bind(probe.as_str())
    .execute(pool)
    .await?
    .rows_affected();
    tracing::info!(event = "labeler_prism_probe", did, outcome = probe.as_str());
    Ok(n > 0)
}

/// Probe identity `did` through `client` (signed as it) and record it.
///
/// # Errors
///
/// A database error recording it.
pub async fn probe(pool: &PgPool, did: &str, client: &E6Client) -> Result<Probe, sqlx::Error> {
    let read = client.restore_states(&[did.to_owned()]).await;
    let p = outcome(&read);
    record(pool, did, p).await?;
    Ok(p)
}

/// Probe every identity of `identities` now and then every [`EVERY`],
/// forever.
pub async fn run(pool: PgPool, identities: Vec<(String, E6Client)>) {
    loop {
        for (did, client) in &identities {
            if let Err(e) = probe(&pool, did, client).await {
                tracing::warn!(
                    event = "labeler_prism_probe_failed",
                    did = %did,
                    error = %crate::error::Error::from(e)
                );
            }
        }
        tokio::time::sleep(EVERY).await;
    }
}
