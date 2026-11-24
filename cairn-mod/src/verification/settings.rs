//! The verifier as set up in the UI: the `verifier_settings` row, its audit
//! rows, and which verifier is in force.
//!
//! - **Precedence.** A `[verification]` section in the configuration file
//!   always wins: while it is there the row is not read, and the setup form
//!   cannot change anything. Without it the row is the verifier; without
//!   either there is none.
//! - **The row** holds no secret: the account, the login service, the PDS
//!   its DID document named when it was saved, the index options, and who
//!   saved it when. The OAuth session the verifier writes with is kept in the
//!   key directory, never here.
//! - **Audit.** Every save, removal, sign-in and sign-out is a
//!   `config_change` row with no labeler (the instance's), written with the
//!   change in one transaction where there is a row to change.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::config::{Config, Did, NormalizedUrl, VerificationConfig};
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::txn::{OrderedTx, TxError};
use crate::error::Error;

/// The audit kind of a saved verifier (set up or changed).
pub const SET: &str = "verifier_set";
/// The audit kind of a removed verifier.
pub const REMOVED: &str = "verifier_removed";
/// The audit kind of a sign-in as the verifier.
pub const SIGNED_IN: &str = "verifier_signed_in";
/// The audit kind of a sign-in refused (another account signed in).
pub const SIGN_IN_REFUSED: &str = "verifier_sign_in_refused";
/// The audit kind of a sign-out.
pub const SIGNED_OUT: &str = "verifier_signed_out";

/// The verifier as the setup form saves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The account.
    pub did: String,
    /// The login service.
    pub login_url: String,
    /// The `#atproto_pds` last seen in its DID document.
    pub pds_seen: Option<String>,
    /// The issuers indexed besides the verifier (empty: every issuer).
    pub issuers_to_index: Vec<String>,
    /// The jetstream, when one is read.
    pub jetstream_url: Option<String>,
    /// Whether prism is told to trust the verifier.
    pub publish_to_prism: bool,
    /// Who saved it.
    pub set_by: String,
    /// When.
    pub set_at: DateTime<Utc>,
}

type RowTuple = (
    String,
    String,
    Option<String>,
    Vec<String>,
    Option<String>,
    bool,
    String,
    DateTime<Utc>,
);

impl Settings {
    /// The verifier configuration these settings make: no password file
    /// (an app password is set in the configuration file only). `None` when
    /// a stored value no longer parses.
    pub fn config(&self) -> Option<VerificationConfig> {
        Some(VerificationConfig {
            did: Did::parse(&self.did)?,
            login_url: NormalizedUrl::parse(&self.login_url).ok()?,
            password_file: None,
            issuers_to_index: self
                .issuers_to_index
                .iter()
                .map(|d| Did::parse(d))
                .collect::<Option<Vec<_>>>()?,
            jetstream_url: match &self.jetstream_url {
                Some(j) => Some(NormalizedUrl::parse(j).ok()?),
                None => None,
            },
            publish_to_prism: self.publish_to_prism,
        })
    }

    /// The audit body: every value, never a secret (there is none).
    fn audit_body(&self) -> Value {
        json!({"did": self.did, "loginUrl": self.login_url, "pds": self.pds_seen,
               "issuersToIndex": self.issuers_to_index, "jetstreamUrl": self.jetstream_url,
               "publishToPrism": self.publish_to_prism})
    }
}

fn tx_error(e: TxError) -> Error {
    match e {
        TxError::Db(e) => Error::Database(e),
        TxError::Order(e) => Error::Config(e.to_string()),
    }
}

/// The stored settings, when the verifier is set up in the UI.
///
/// # Errors
///
/// A database error.
pub async fn load(pool: &PgPool) -> Result<Option<Settings>, sqlx::Error> {
    let row: Option<RowTuple> = sqlx::query_as(
        "SELECT did, login_url, pds_seen, issuers_to_index, jetstream_url, publish_to_prism,
                set_by, set_at
         FROM verifier_settings WHERE id",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(
            did,
            login_url,
            pds_seen,
            issuers_to_index,
            jetstream_url,
            publish_to_prism,
            set_by,
            set_at,
        )| {
            Settings {
                did,
                login_url,
                pds_seen,
                issuers_to_index,
                jetstream_url,
                publish_to_prism,
                set_by,
                set_at,
            }
        },
    ))
}

/// One audit row on the instance's chain, alone.
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn audit(pool: &PgPool, by: &str, kind: &str, body: Value) -> Result<(), Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: None,
            actor: by.to_owned(),
            kind: kind.to_owned(),
            body,
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(())
}

/// Save `s` (set by `s.set_by` now) with its audit row, in one transaction.
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn save(pool: &PgPool, s: &Settings) -> Result<(), Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    let before: Option<String> = sqlx::query_scalar("SELECT did FROM verifier_settings WHERE id")
        .fetch_optional(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO verifier_settings (id, did, login_url, pds_seen, issuers_to_index,
                                        jetstream_url, publish_to_prism, set_by, set_at)
         VALUES (true, $1, $2, $3, $4, $5, $6, $7, clock_timestamp())
         ON CONFLICT (id) DO UPDATE
           SET did = EXCLUDED.did, login_url = EXCLUDED.login_url,
               pds_seen = EXCLUDED.pds_seen, issuers_to_index = EXCLUDED.issuers_to_index,
               jetstream_url = EXCLUDED.jetstream_url,
               publish_to_prism = EXCLUDED.publish_to_prism,
               set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at",
    )
    .bind(&s.did)
    .bind(&s.login_url)
    .bind(&s.pds_seen)
    .bind(&s.issuers_to_index)
    .bind(&s.jetstream_url)
    .bind(s.publish_to_prism)
    .bind(&s.set_by)
    .execute(&mut *conn)
    .await?;
    let mut body = s.audit_body();
    body["previous"] = json!(before);
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: None,
            actor: s.set_by.clone(),
            kind: SET.to_owned(),
            body,
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(())
}

/// Remove the stored verifier, with its audit row: the DID removed, or
/// `None` when none was stored (nothing written). The records already
/// written and the index stay.
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn remove(pool: &PgPool, by: &str) -> Result<Option<String>, Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    let gone: Option<String> =
        sqlx::query_scalar("DELETE FROM verifier_settings WHERE id RETURNING did")
            .fetch_optional(&mut *conn)
            .await?;
    let Some(did) = gone else {
        return Ok(None);
    };
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: None,
            actor: by.to_owned(),
            kind: REMOVED.to_owned(),
            body: json!({"did": did}),
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(Some(did))
}

/// The verifier configuration in force: the file's `[verification]`, else
/// the stored settings, else none.
///
/// # Errors
///
/// A database error.
pub async fn effective(
    config: &Config,
    pool: &PgPool,
) -> Result<Option<VerificationConfig>, sqlx::Error> {
    if let Some(v) = &config.verification {
        return Ok(Some(v.clone()));
    }
    Ok(load(pool).await?.and_then(|s| s.config()))
}
