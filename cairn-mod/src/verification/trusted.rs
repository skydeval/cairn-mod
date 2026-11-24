//! The trusted verifier cairn names to prism, and what cairn remembers of
//! prism's reads of it.
//!
//! prism reads `tools.cairn.verification.getTrustedVerifier` from the cairn
//! it uses as its label service ([`crate::xrpc::trusted_verifier`]) and
//! trusts the DID it names as a verifier issuer. cairn never calls prism for
//! it. Two `service_state` keys:
//!
//! - **`trusted_verifier_served`** `{hash, updatedAt}`: a hash of the value
//!   served and the time it was first served. `updatedAt` moves only when
//!   the value does, so the answer is the same across restarts and a change
//!   shows at prism's next read.
//! - **`prism_verifier_read`** `{readAt, verifier?, updatedAt}`: prism's
//!   last authenticated read (a `200` or a `304`) and the value it was
//!   served. Written at most once a minute while the value served stays the
//!   same, at once when it differs.
//!
//! Configure → Verification shows **confirmed** while the last read was
//! served the current value (its `updatedAt` is the current one) and
//! **pending** otherwise: never read, or read before the value changed.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::store;
use crate::config::Config;

/// `service_state` key: the value served and when it was first served.
pub const SERVED_KEY: &str = "trusted_verifier_served";
/// `service_state` key: prism's last read.
pub const READ_KEY: &str = "prism_verifier_read";

/// The DID this cairn names as its trusted verifier: `[verification] did`
/// while `publish_to_prism` is on; none without the section.
pub fn current(config: &Config) -> Option<&str> {
    config
        .verification
        .as_ref()
        .and_then(|v| v.trusted_verifier())
}

/// The DID this cairn names now: [`current`], or, without `[verification]`
/// in the file, the verifier set up in the UI while its `publish_to_prism`
/// is on.
///
/// # Errors
///
/// A database error.
pub async fn current_in_force(
    config: &Config,
    pool: &PgPool,
) -> Result<Option<String>, sqlx::Error> {
    Ok(super::settings::effective(config, pool)
        .await?
        .and_then(|v| v.trusted_verifier().map(str::to_owned)))
}

/// The hash `trusted_verifier_served` keeps of `verifier`.
pub fn hash_of(verifier: Option<&str>) -> String {
    let text = serde_json::to_string(&verifier).unwrap_or_default();
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// The answer's `updatedAt` for `verifier`: the stored time while the value
/// is the one stored, else now (stored with the new hash).
///
/// # Errors
///
/// A database error.
pub async fn updated_at(pool: &PgPool, verifier: Option<&str>) -> Result<String, sqlx::Error> {
    let hash = hash_of(verifier);
    if let Some(v) = store::state(pool, SERVED_KEY).await?
        && v["hash"].as_str() == Some(hash.as_str())
        && let Some(at) = v["updatedAt"].as_str()
    {
        return Ok(at.to_owned());
    }
    let now = crate::model::labels::label_time(Utc::now());
    // Two first reads at once keep one time: whichever stored the hash first.
    let at: Option<String> = sqlx::query_scalar(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE
         SET value = CASE WHEN service_state.value->>'hash' = EXCLUDED.value->>'hash'
                          THEN service_state.value ELSE EXCLUDED.value END,
             updated_at = CASE WHEN service_state.value->>'hash' = EXCLUDED.value->>'hash'
                               THEN service_state.updated_at ELSE EXCLUDED.updated_at END
         RETURNING value->>'updatedAt'",
    )
    .bind(SERVED_KEY)
    .bind(json!({"hash": hash, "updatedAt": now}))
    .fetch_one(pool)
    .await?;
    Ok(at.unwrap_or(now))
}

/// The stored `trusted_verifier_served`: its hash and `updatedAt`.
///
/// # Errors
///
/// A database error.
pub async fn served(pool: &PgPool) -> Result<Option<(String, String)>, sqlx::Error> {
    Ok(store::state(pool, SERVED_KEY).await?.and_then(|v| {
        Some((
            v["hash"].as_str()?.to_owned(),
            v["updatedAt"].as_str()?.to_owned(),
        ))
    }))
}

/// Note prism's authenticated read, served `verifier` with `updated_at`:
/// written when the value served differs from the stored read, or the
/// stored read is a minute old.
///
/// # Errors
///
/// A database error.
pub async fn record_read(
    pool: &PgPool,
    verifier: Option<&str>,
    updated_at: &str,
) -> Result<(), sqlx::Error> {
    let mut value = json!({
        "readAt": crate::model::labels::label_time(Utc::now()),
        "updatedAt": updated_at,
    });
    if let Some(v) = verifier {
        value["verifier"] = json!(v);
    }
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
         WHERE service_state.value->'verifier' IS DISTINCT FROM EXCLUDED.value->'verifier'
            OR service_state.value->'updatedAt' IS DISTINCT FROM EXCLUDED.value->'updatedAt'
            OR service_state.updated_at < clock_timestamp() - interval '1 minute'",
    )
    .bind(READ_KEY)
    .bind(value)
    .execute(pool)
    .await
    .map(|_| ())
}

/// prism's last read, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// When prism read.
    pub read_at: Option<DateTime<Utc>>,
    /// The DID it was served, if any.
    pub verifier: Option<String>,
    /// The `updatedAt` it was served.
    pub updated_at: String,
}

/// The stored read, when prism has read at all.
///
/// # Errors
///
/// A database error.
pub async fn last_read(pool: &PgPool) -> Result<Option<Read>, sqlx::Error> {
    Ok(store::state(pool, READ_KEY).await?.map(|v: Value| Read {
        read_at: v["readAt"]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&Utc)),
        verifier: v["verifier"].as_str().map(str::to_owned),
        updated_at: v["updatedAt"].as_str().unwrap_or_default().to_owned(),
    }))
}

/// Whether prism has read the value served now ([`current`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The last read was served the current value.
    Confirmed(Read),
    /// prism has not read the current value: never read (`None`), or read
    /// before it changed.
    Pending(Option<Read>),
}

/// The state for the value `verifier` served now. Reads only: the current
/// value counts as read when the stored served hash is its own and the
/// last read was served that `updatedAt`.
///
/// # Errors
///
/// A database error.
pub async fn state(pool: &PgPool, verifier: Option<&str>) -> Result<State, sqlx::Error> {
    let read = last_read(pool).await?;
    let served = served(pool).await?;
    let confirmed = match (&served, &read) {
        (Some((hash, at)), Some(r)) => {
            *hash == hash_of(verifier) && *at == r.updated_at && r.verifier.as_deref() == verifier
        }
        _ => false,
    };
    Ok(match read {
        Some(r) if confirmed => State::Confirmed(r),
        other => State::Pending(other),
    })
}
