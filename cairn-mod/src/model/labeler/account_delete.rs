//! Deleting a deleted labeler's accounts at their PDS (
//! A3): the Locus trust link's `app.nearhorizon.locus.deleteLabelerAccount`,
//! delivered through a small outbox so a PDS that is down does not lose it.
//!
//! [`super::lifecycle::delete`] writes one `labeler_account_deletion` row
//! per account (its DID, the PDS, the attempts): the only thing a deleted
//! labeler leaves, and only until delivery. [`Outbox::run`] (in `cairn
//! serve`) sends each due row:
//!
//! - **The call.** `POST <pds>/xrpc/app.nearhorizon.locus.deleteLabelerAccount`,
//!   body `{"did"}`, with the primary public labeler's service JWT: `iss`
//!   its DID (`#atproto_labeler`), `aud` the PDS's DID (its
//!   `describeServer`), `lxm` the NSID, a single-use `jti`, a minute's
//!   life ([`crate::auth::outbound`]).
//! - **Done** (the row is deleted): `200`, or `404 AccountNotFound` (already
//!   gone).
//! - **Final** (the row is deleted, a warning logged; retrying cannot
//!   help): `403` (`NotCreatedByThisCairn`: the account was not made through
//!   the trust link, so it must be deleted at the PDS itself;
//!   `NotRegisteredLabeler`), `501` or another `404` (a PDS without the
//!   call), and any other `4xx`.
//! - **Retried** with backoff (30 s doubling, at most 6 h): `401` (a later
//!   token may pass; at most [`MAX_AUTH_ATTEMPTS`], then dropped with a
//!   warning), `408`, `429`, `5xx`, or the PDS unreachable.

use std::time::Duration;

use serde_json::json;
use sqlx::PgPool;
use zeroize::Zeroizing;

use super::account::{LIMITS, bearer, body_of, pds_did, xrpc};
use crate::auth::outbound::ServiceSigner;
use crate::clients::http::HttpClient;

/// The call.
pub const DELETE_LABELER_ACCOUNT: &str = "app.nearhorizon.locus.deleteLabelerAccount";

/// `401` answers before a row is dropped.
pub const MAX_AUTH_ATTEMPTS: i32 = 8;

/// The first retry's wait; each later one doubles it.
const FIRST_BACKOFF: i64 = 30;
/// The longest wait between tries.
const MAX_BACKOFF: i64 = 6 * 3600;
/// Rows sent per pass.
const BATCH: i64 = 50;
/// How often [`Outbox::run`] looks for due rows.
const TICK: Duration = Duration::from_secs(30);

/// What one delivery came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Deleted (`200`), or already gone (`404 AccountNotFound`).
    Done {
        /// The PDS answered `404 AccountNotFound`.
        already_gone: bool,
    },
    /// Refused for good: the row is dropped (the PDS's words).
    Final(String),
    /// Try again later; `auth` for a `401`.
    Retry {
        /// Why.
        why: String,
        /// A `401`.
        auth: bool,
    },
}

/// Ask the PDS at `pds` to delete `did`'s account (module docs).
pub async fn deliver(http: &HttpClient, signer: &ServiceSigner, pds: &str, did: &str) -> Outcome {
    let retry = |why: String| Outcome::Retry { why, auth: false };
    let url = match xrpc(pds, DELETE_LABELER_ACCOUNT) {
        Ok(u) => u,
        Err(e) => return Outcome::Final(e.to_string()),
    };
    let aud = match pds_did(http, pds).await {
        Ok(a) => a,
        Err(e) => return retry(e.to_string()),
    };
    let token = Zeroizing::new(signer.token(&aud, DELETE_LABELER_ACCOUNT));
    let a = match http
        .post_json(&url, bearer(&token), &json!({"did": did}), LIMITS)
        .await
    {
        Ok(a) => a,
        Err(e) => return retry(format!("the PDS could not be reached: {e}")),
    };
    let status = a.status;
    let v = body_of(a);
    let name = v["error"].as_str().unwrap_or_default().to_owned();
    let words = format!(
        "{status} {name}: {}",
        v["message"].as_str().unwrap_or_default()
    );
    match status {
        200..=299 => Outcome::Done {
            already_gone: false,
        },
        404 if name == "AccountNotFound" => Outcome::Done { already_gone: true },
        401 => Outcome::Retry {
            why: words,
            auth: true,
        },
        408 | 429 | 500..=599 if status != 501 => retry(words),
        _ => Outcome::Final(words),
    }
}

/// The deletion outbox's sender.
#[derive(Debug, Clone)]
pub struct Outbox {
    /// The database.
    pub pool: PgPool,
    /// The outbound client.
    pub http: HttpClient,
    /// The primary public labeler's signer.
    pub signer: ServiceSigner,
}

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pass {
    /// Rows delivered (or already gone).
    pub done: usize,
    /// Rows dropped.
    pub dropped: usize,
    /// Rows to try again.
    pub retried: usize,
}

impl Outbox {
    /// Send every due row once (module docs).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn pass(&self) -> Result<Pass, sqlx::Error> {
        let due: Vec<(String, String, i32)> = sqlx::query_as(
            "SELECT did, pds_url, attempts FROM labeler_account_deletion
             WHERE next_attempt_at <= clock_timestamp() ORDER BY next_attempt_at LIMIT $1",
        )
        .bind(BATCH)
        .fetch_all(&self.pool)
        .await?;
        let mut pass = Pass::default();
        for (did, pds, attempts) in due {
            let outcome = deliver(&self.http, &self.signer, &pds, &did).await;
            let drop_row = match &outcome {
                Outcome::Done { already_gone } => {
                    if *already_gone {
                        tracing::info!(
                            event = "labeler_account_already_gone",
                            did,
                            pds,
                            status = 404
                        );
                    } else {
                        tracing::info!(event = "labeler_account_deleted", did, pds, status = 200);
                    }
                    pass.done += 1;
                    true
                }
                Outcome::Final(why) => {
                    tracing::warn!(
                        event = "labeler_account_delete_refused",
                        did,
                        pds,
                        why = %why,
                        hint = "the account was not deleted; delete it at the PDS itself"
                    );
                    pass.dropped += 1;
                    true
                }
                Outcome::Retry { why, auth } if *auth && attempts + 1 >= MAX_AUTH_ATTEMPTS => {
                    tracing::warn!(
                        event = "labeler_account_delete_refused",
                        did,
                        pds,
                        why = %why,
                        attempts = attempts + 1,
                        hint = "the PDS refused this cairn's token every time; delete the account at the PDS itself"
                    );
                    pass.dropped += 1;
                    true
                }
                Outcome::Retry { why, auth } => {
                    if *auth {
                        tracing::warn!(event = "labeler_account_delete_retry", did, pds, why = %why);
                    } else {
                        tracing::info!(event = "labeler_account_delete_retry", did, pds, why = %why);
                    }
                    pass.retried += 1;
                    false
                }
            };
            if drop_row {
                sqlx::query("DELETE FROM labeler_account_deletion WHERE did = $1")
                    .bind(&did)
                    .execute(&self.pool)
                    .await?;
            } else {
                let wait = FIRST_BACKOFF
                    .saturating_mul(1_i64 << attempts.clamp(0, 20))
                    .min(MAX_BACKOFF);
                sqlx::query(
                    "UPDATE labeler_account_deletion
                     SET attempts = attempts + 1,
                         next_attempt_at = clock_timestamp() + ($2::bigint || ' seconds')::interval
                     WHERE did = $1",
                )
                .bind(&did)
                .bind(wait)
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(pass)
    }

    /// Run [`Outbox::pass`] every 30 s, forever.
    pub async fn run(self) {
        loop {
            match self.pass().await {
                Ok(p) if p != Pass::default() => tracing::info!(
                    event = "labeler_account_deletion_pass",
                    done = p.done,
                    dropped = p.dropped,
                    retried = p.retried
                ),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(event = "labeler_account_deletion_failed", error = %crate::error::Error::from(e));
                }
            }
            tokio::time::sleep(TICK).await;
        }
    }
}

#[cfg(test)]
#[path = "account_delete_tests.rs"]
mod tests;
