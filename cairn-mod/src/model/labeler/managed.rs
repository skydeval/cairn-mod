//! A managed account's record writes through the Locus trust link
//! (no sign-in, signed by [`TrustLink`]).
//!
//! - **The writes** ([`Managed`]): `putLabelerRecord`, `deleteLabelerRecord`
//!   and `uploadLabelerBlob` ([`super::locus`] holds the contract). An
//!   answer that says this path is not open here ([`WriteError::Fallback`]:
//!   `403 NotManagedByThisCairn`, `KeyNotPinned` or `NotRegisteredLabeler`,
//!   `400 AccountManaged`, `404`, `501`) writes nothing, and the caller signs
//!   in as the account instead (the OAuth path); [`remember`] keeps the answer per
//!   identity, so the next publish goes straight to the path that worked.
//!   Not for an account cairn made through the trust link
//!   ([`trust_link_made`]): it has no password, so a sign-in can never
//!   work; while the PDS still locks it to cairn the publish stops with
//!   what to fix ([`locked_words`]), unless the PDS answers
//!   `NotManagedByThisCairn` (it released the account).
//! - **The ledger** (`labeler_write_pending`): every write is recorded
//!   before it is sent, its CID once known; a write refused with an answer
//!   is struck out (nothing was written), one whose answer never came stays.
//! - **Write notifications** ([`record_written`]): the PDS tells cairn of each
//!   write to a managed account (`tools.cairn.labeler.notifyRecordWritten`);
//!   one that matches a ledger row of the last 3 hours (Locus retries a
//!   notice for about 90 minutes; DID, operation,
//!   collection, the record key when the notice names one, and, when both
//!   name one, CID) is the write cairn made, and a
//!   retried notification matches again. Any other is a write cairn did not
//!   ask for: a `labeler_write_unrequested` audit row and the status header's
//!   red banner, as for an account cairn did not ask for.
//! - **Release** ([`account_released`], `notifyAccountReleased`): the PDS no
//!   longer locks the account to cairn; a `labeler_account_released` audit
//!   row and a notice in the status header, and the next publish signs in.

use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use url::Url;

use super::account::{LIMITS, body_of, pds_did, xrpc};
use super::locus::{Fallback, Form, TrustLink, error, nsid};
use super::setup::{self, SetupError};
use crate::clients::http::{Answer, HttpClient, Limits};
use crate::db::audit::{NewConfigChange, append_config_change};

/// The record key of a labeler's own records (its service and profile
/// records and reason set).
pub const SELF: &str = "self";

/// The audit kind of a write notification no ledger row matches.
pub const WRITE_UNREQUESTED: &str = "labeler_write_unrequested";
/// The audit kind of a release notification.
pub const ACCOUNT_RELEASED: &str = "labeler_account_released";
/// How long a remembered `oauth` answer stands before the trust link is
/// tried again.
pub const OAUTH_ROUTE_HOURS: i64 = 24;

/// A blob upload's limits.
const BLOB_LIMITS: Limits = Limits {
    timeout: std::time::Duration::from_secs(60),
    max_bytes: 64 * 1024,
};

/// Why a managed write did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteError {
    /// This path is not open for the account (nothing was written): sign in
    /// instead.
    Fallback(String),
    /// The record changed since it was read (`InvalidSwap`).
    Swap,
    /// Try again later (`429`, the PDS unreachable).
    Retry(String),
    /// Refused (the PDS's words).
    Refused(String),
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fallback(w) => write!(f, "the trust link is not open for this account ({w})"),
            Self::Swap => f.write_str("the record changed at the PDS"),
            Self::Retry(w) => write!(f, "the PDS asked to try again later ({w})"),
            Self::Refused(w) => write!(f, "the PDS refused the write ({w})"),
        }
    }
}

/// What an answer comes to.
fn classify(a: Answer) -> Result<Value, WriteError> {
    let status = a.status;
    let v = body_of(a);
    if (200..300).contains(&status) {
        return Ok(v);
    }
    let name = v["error"].as_str().unwrap_or_default().to_owned();
    let words = format!(
        "{status} {name}: {}",
        v["message"].as_str().unwrap_or_default()
    );
    Err(match (status, name.as_str()) {
        (403, error::NOT_MANAGED | error::KEY_NOT_PINNED | error::NOT_REGISTERED)
        | (400, error::ACCOUNT_MANAGED)
        | (404 | 501, _) => WriteError::Fallback(words),
        // By its name: Locus answers it with putRecord's status.
        (_, error::INVALID_SWAP) => WriteError::Swap,
        (429, _) | (500..=599, _) => WriteError::Retry(words),
        _ => WriteError::Refused(words),
    })
}

/// Whether the PDS at `pds` takes the record writes from this cairn now: it
/// can be described, and it has pinned cairn's Locus key
/// ([`TrustLink::form_for`], its answer cached for a few minutes). Its DID.
///
/// # Errors
///
/// [`WriteError::Retry`] when the PDS cannot be described;
/// [`WriteError::Fallback`] (`KeyNotPinned`) when it has not pinned the key.
pub async fn link_open(
    http: &HttpClient,
    trust: &TrustLink,
    pds: &str,
) -> Result<String, WriteError> {
    let aud = pds_did(http, pds)
        .await
        .map_err(|e| WriteError::Retry(e.to_string()))?;
    let url =
        xrpc(pds, nsid::GET_LABELER_ACCESS).map_err(|e| WriteError::Refused(e.to_string()))?;
    if trust.form_for(http, &url, &aud).await != Form::Pinned {
        return Err(WriteError::Fallback(format!(
            "the PDS has not pinned this cairn's Locus key ({})",
            error::KEY_NOT_PINNED
        )));
    }
    Ok(aud)
}

/// Whether `did`'s account is one cairn made through the trust link and the
/// PDS still locks to it (it has no password; nobody can sign in to it).
/// From the audit chain, no column of its own: the latest
/// `labeler_account_created` row for `did` follows a
/// `labeler_account_requested` row (written only on the trusted path, and
/// what `notifyAccountCreated` is confirmed against) newer than the creation
/// before it, and no `labeler_account_released` (`notifyAccountReleased`) or
/// `labeler_account_abandoned` row came after it.
///
/// # Errors
///
/// A database error.
pub async fn trust_link_made(pool: &PgPool, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "WITH c AS (SELECT max(id) AS id FROM config_change
                    WHERE kind = $2 AND body->>'did' = $1),
              p AS (SELECT coalesce(max(x.id), 0) AS id FROM config_change x, c
                    WHERE x.kind = $2 AND x.body->>'did' = $1 AND x.id < c.id)
         SELECT coalesce((SELECT c.id IS NOT NULL FROM c), false)
            AND EXISTS (SELECT 1 FROM config_change r, c, p
                        WHERE r.kind = $3 AND r.body->>'did' = $1 AND r.id > p.id AND r.id < c.id)
            AND NOT EXISTS (SELECT 1 FROM config_change r, c
                            WHERE r.kind = ANY($4) AND r.body->>'did' = $1 AND r.id > c.id)",
    )
    .bind(did)
    .bind(setup::ACCOUNT_CREATED)
    .bind(setup::ACCOUNT_REQUESTED)
    .bind(&[ACCOUNT_RELEASED, setup::ACCOUNT_ABANDONED][..])
    .fetch_one(pool)
    .await
}

/// What the admin is told when a trust-link-made account
/// ([`trust_link_made`]) cannot be written through the link, from why it is
/// not open (`why`, a [`WriteError`]'s words or another reason): `None` for
/// `NotManagedByThisCairn`, which means the PDS released the account (it can
/// sign in again, so the caller signs in). `cairn_did` and `locus_key` (the
/// Locus key's `did:key`, when loaded) fill in the `set-key` line.
pub fn locked_words(why: &str, cairn_did: &str, locus_key: Option<&str>) -> Option<String> {
    const LOCKED: &str =
        "This account is locked to cairn and can only be written through the Locus trust link";
    if why.contains(error::NOT_MANAGED) {
        return None;
    }
    Some(if why.contains(error::KEY_NOT_PINNED) {
        match locus_key {
            Some(k) => format!(
                "{LOCKED}, but Locus hasn't registered cairn's key yet. On the Locus server run: \
                 {} (see cairn admin locus-key), then press Check again.",
                super::locus::set_key_line(cairn_did, k)
            ),
            None => format!(
                "{LOCKED}, but Locus hasn't registered cairn's key yet, and this cairn has no Locus \
                 key loaded. Run cairn admin locus-key on the cairn server and restart cairn; then \
                 on the Locus server run: {} (with the did:key it prints), then press Check again.",
                super::locus::set_key_line(cairn_did, "<did:key>")
            ),
        }
    } else if why.contains(error::NOT_REGISTERED) {
        format!(
            "{LOCKED}, but its Locus does not have this cairn ({cairn_did}) registered as a \
             labeler (NotRegisteredLabeler). Ask the Locus admin to register it, then press Check \
             again."
        )
    } else {
        format!(
            "{LOCKED}, which is not open for it now ({why}). The account has no password, so \
             cairn offers no sign-in. Press Check again once the link is back."
        )
    })
}

/// One managed account's writer.
#[derive(Debug, Clone)]
pub struct Managed<'a> {
    pool: &'a PgPool,
    http: &'a HttpClient,
    trust: &'a TrustLink,
    pds: String,
    aud: String,
    did: String,
}

impl<'a> Managed<'a> {
    /// The writer for `did` at `pds` (its DID read from `describeServer`).
    /// Only a PDS that has pinned cairn's Locus key takes the record writes,
    /// so one that has not ([`TrustLink::form_for`]) is a fallback before
    /// anything is sent.
    ///
    /// # Errors
    ///
    /// [`WriteError::Retry`] when the PDS cannot be described;
    /// [`WriteError::Fallback`] when it has not pinned the key.
    pub async fn connect(
        pool: &'a PgPool,
        http: &'a HttpClient,
        trust: &'a TrustLink,
        pds: &str,
        did: &str,
    ) -> Result<Self, WriteError> {
        let aud = link_open(http, trust, pds).await?;
        Ok(Self {
            pool,
            http,
            trust,
            pds: pds.trim_end_matches('/').to_owned(),
            aud,
            did: did.to_owned(),
        })
    }

    /// The PDS's URL.
    pub fn pds(&self) -> &str {
        &self.pds
    }

    /// The PDS's DID.
    pub fn pds_did(&self) -> &str {
        &self.aud
    }

    fn url(&self, nsid: &str) -> Result<Url, WriteError> {
        xrpc(&self.pds, nsid).map_err(|e| WriteError::Refused(e.to_string()))
    }

    async fn pending(
        &self,
        op: &str,
        collection: Option<&str>,
        rkey: Option<&str>,
        cid: Option<&str>,
    ) -> Result<i64, WriteError> {
        // `rkey` is null for the `self` records (as the rows written before
        // the column), and the record's key for a verification.
        sqlx::query_scalar(
            "INSERT INTO labeler_write_pending (did, pds_did, op, collection, rkey, cid, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp()) RETURNING id",
        )
        .bind(&self.did)
        .bind(&self.aud)
        .bind(op)
        .bind(collection)
        .bind(rkey.filter(|r| *r != SELF))
        .bind(cid)
        .fetch_one(self.pool)
        .await
        .map_err(|e| WriteError::Retry(format!("the ledger could not be written: {e}")))
    }

    /// After the call: strike the row out when the PDS answered a refusal
    /// (nothing was written), or set the CID the write answered.
    async fn settle(&self, id: i64, outcome: Result<&Value, &WriteError>) {
        let r =
            match outcome {
                Err(_) => {
                    sqlx::query("DELETE FROM labeler_write_pending WHERE id = $1")
                        .bind(id)
                        .execute(self.pool)
                        .await
                }
                Ok(v) => match v.get("cid").and_then(Value::as_str) {
                    Some(cid) => sqlx::query(
                        "UPDATE labeler_write_pending SET cid = coalesce(cid, $2) WHERE id = $1",
                    )
                    .bind(id)
                    .bind(cid)
                    .execute(self.pool)
                    .await,
                    None => return,
                },
            };
        if let Err(e) = r {
            tracing::warn!(event = "labeler_write_ledger_failed", error = %crate::error::Error::from(e));
        }
    }

    async fn send(
        &self,
        id: i64,
        lxm: &str,
        url: &Url,
        content_type: &str,
        body: &[u8],
        limits: Limits,
    ) -> Result<Value, WriteError> {
        let sent = self
            .trust
            .post(
                self.http,
                url,
                &self.aud,
                lxm,
                content_type,
                body,
                limits,
                Fallback::None,
            )
            .await;
        let a = match sent {
            Ok((a, _)) => a,
            // It may have been written: the ledger row stays.
            Err(e) if e.may_have_been_sent() => {
                return Err(WriteError::Retry(format!("the PDS did not answer: {e}")));
            }
            Err(e) => {
                self.settle(id, Err(&WriteError::Retry(String::new())))
                    .await;
                return Err(WriteError::Retry(format!(
                    "the PDS could not be reached: {e}"
                )));
            }
        };
        let out = classify(a);
        self.settle(id, out.as_ref()).await;
        out
    }

    /// `putLabelerRecord` of `record` at `collection`/`self`, swapping
    /// `swap` (`None`: there must be no record yet). The new record's CID.
    ///
    /// # Errors
    ///
    /// [`WriteError`].
    pub async fn put(
        &self,
        collection: &str,
        record: &Value,
        swap: Option<&str>,
    ) -> Result<String, WriteError> {
        self.put_at(collection, SELF, record, swap).await
    }

    /// `putLabelerRecord` of `record` at `collection`/`rkey` (a verification
    /// record's TID; `self` for the labeler's own records), swapping `swap`
    /// (`None`: there must be no record yet, and one there is `InvalidSwap`).
    /// The new record's CID.
    ///
    /// # Errors
    ///
    /// [`WriteError`].
    pub async fn put_at(
        &self,
        collection: &str,
        rkey: &str,
        record: &Value,
        swap: Option<&str>,
    ) -> Result<String, WriteError> {
        let id = self
            .pending("put", Some(collection), Some(rkey), None)
            .await?;
        let body = json!({"did": self.did, "collection": collection, "rkey": rkey,
                          "record": record, "swapRecord": swap});
        let bytes = serde_json::to_vec(&body).expect("json");
        let url = self.url(nsid::PUT_LABELER_RECORD)?;
        let v = self
            .send(
                id,
                nsid::PUT_LABELER_RECORD,
                &url,
                "application/json",
                &bytes,
                LIMITS,
            )
            .await?;
        Ok(v["cid"].as_str().unwrap_or_default().to_owned())
    }

    /// `deleteLabelerRecord` of `collection`/`self`, swapping `swap`.
    ///
    /// # Errors
    ///
    /// [`WriteError`].
    pub async fn delete(&self, collection: &str, swap: Option<&str>) -> Result<(), WriteError> {
        self.delete_at(collection, SELF, swap).await
    }

    /// `deleteLabelerRecord` of `collection`/`rkey`, swapping `swap`. A
    /// missing record succeeds.
    ///
    /// # Errors
    ///
    /// [`WriteError`].
    pub async fn delete_at(
        &self,
        collection: &str,
        rkey: &str,
        swap: Option<&str>,
    ) -> Result<(), WriteError> {
        let id = self
            .pending("delete", Some(collection), Some(rkey), None)
            .await?;
        let mut body = json!({"did": self.did, "collection": collection, "rkey": rkey,
                              "swapRecord": swap});
        // A record at a TID with no swap: no `swapRecord` at all (a null
        // one would say the record must not exist).
        if swap.is_none()
            && rkey != SELF
            && let Some(o) = body.as_object_mut()
        {
            o.remove("swapRecord");
        }
        let bytes = serde_json::to_vec(&body).expect("json");
        let url = self.url(nsid::DELETE_LABELER_RECORD)?;
        self.send(
            id,
            nsid::DELETE_LABELER_RECORD,
            &url,
            "application/json",
            &bytes,
            LIMITS,
        )
        .await
        .map(|_| ())
    }

    /// `uploadLabelerBlob` of `bytes` (`mime`): the blob reference answered.
    ///
    /// # Errors
    ///
    /// [`WriteError`].
    pub async fn upload(&self, bytes: &[u8], mime: &str) -> Result<Value, WriteError> {
        let cid = super::profile::blob_cid(bytes);
        let id = self.pending("blob", None, None, Some(&cid)).await?;
        let mut url = self.url(nsid::UPLOAD_LABELER_BLOB)?;
        url.query_pairs_mut().append_pair("did", &self.did);
        let v = self
            .send(
                id,
                nsid::UPLOAD_LABELER_BLOB,
                &url,
                mime,
                bytes,
                BLOB_LIMITS,
            )
            .await?;
        match v.get("blob") {
            Some(b) if b.is_object() => Ok(b.clone()),
            _ => Err(WriteError::Refused("the PDS answered no blob".into())),
        }
    }
}

/// Identity `identity_id`'s remembered write path at `pds_url`: `Some(true)`
/// the trust link worked, `Some(false)` it did not (within the last
/// [`OAUTH_ROUTE_HOURS`]), `None` not known (try the trust link).
///
/// # Errors
///
/// A database error.
pub async fn remembered(
    pool: &PgPool,
    identity_id: i64,
    pds_url: &str,
) -> Result<Option<(bool, String)>, sqlx::Error> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT route, why FROM labeler_write_route
         WHERE identity_id = $1 AND pds_url = $2
           AND (route = 'managed' OR at > clock_timestamp() - ($3::bigint || ' hours')::interval)",
    )
    .bind(identity_id)
    .bind(pds_url)
    .bind(OAUTH_ROUTE_HOURS)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(r, why)| (r == "managed", why)))
}

/// Remember what identity `identity_id`'s PDS answered: `managed` (the
/// trust link worked) or not, and why.
pub async fn remember(pool: &PgPool, identity_id: i64, pds_url: &str, managed: bool, why: &str) {
    let r = sqlx::query(
        "INSERT INTO labeler_write_route (identity_id, pds_url, route, why, at)
         VALUES ($1, $2, $3, $4, clock_timestamp())
         ON CONFLICT (identity_id) DO UPDATE
         SET pds_url = EXCLUDED.pds_url, route = EXCLUDED.route, why = EXCLUDED.why,
             at = EXCLUDED.at",
    )
    .bind(identity_id)
    .bind(pds_url)
    .bind(if managed { "managed" } else { "oauth" })
    .bind(why)
    .execute(pool)
    .await;
    if let Err(e) = r {
        tracing::warn!(event = "labeler_write_route_store_failed", error = %crate::error::Error::from(e));
    }
}

/// Whether the PDS `pds_did` is one cairn uses the trust link with: it
/// asked it for an account, or wrote through it.
async fn known(conn: &mut PgConnection, pds_did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM config_change WHERE kind = $1 AND body->>'pdsDid' = $2)
             OR EXISTS (SELECT 1 FROM labeler_write_pending WHERE pds_did = $2)",
    )
    .bind(setup::ACCOUNT_REQUESTED)
    .bind(pds_did)
    .fetch_one(conn)
    .await
}

async fn labeler_of(conn: &mut PgConnection, did: &str) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT labeler_id FROM labeler_identity WHERE did = $1")
        .bind(did)
        .fetch_optional(conn)
        .await
}

fn text(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_owned)
}

/// A write notification (`{did, op, collection?, rkey?, cid?, at}`) from
/// the PDS `pds_did` (module docs): `None` when cairn does not use the trust
/// link with that PDS (the caller refuses it), else whether a ledger row
/// matched. An unmatched one writes the `labeler_write_unrequested` row.
///
/// # Errors
///
/// A database error.
pub async fn record_written(
    pool: &PgPool,
    pds_did: &str,
    notice: &Value,
) -> Result<Option<bool>, SetupError> {
    let did = text(notice, "did").unwrap_or_default();
    let op = text(notice, "op").unwrap_or_default();
    let collection = text(notice, "collection");
    let cid = text(notice, "cid");
    // The record key, when the notice names one: two verifications written
    // close together are told apart by it. A row's null key is `self`.
    let rkey = text(notice, "rkey");
    let at = text(notice, "at").unwrap_or_default();
    let (mut tx, _) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    if !known(conn, pds_did).await? {
        tx.rollback().await?;
        return Ok(None);
    }
    // A retried notification of a write already matched.
    let again: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM labeler_write_pending
                        WHERE did = $1 AND op = $2 AND coalesce(collection, '') = coalesce($3, '')
                          AND notice_at = $4 AND matched_at IS NOT NULL
                          AND ($5::text IS NULL OR cid IS NULL OR cid = $5)
                          AND ($6::text IS NULL OR coalesce(rkey, 'self') = $6))",
    )
    .bind(&did)
    .bind(&op)
    .bind(&collection)
    .bind(&at)
    .bind(&cid)
    .bind(&rkey)
    .fetch_one(&mut *conn)
    .await?;
    if again {
        tx.rollback().await?;
        return Ok(Some(true));
    }
    let row: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM labeler_write_pending
         WHERE did = $1 AND op = $2 AND coalesce(collection, '') = coalesce($3, '')
           AND matched_at IS NULL AND created_at > clock_timestamp() - interval '3 hours'
           AND ($4::text IS NULL OR cid IS NULL OR cid = $4)
           AND ($5::text IS NULL OR coalesce(rkey, 'self') = $5)
         ORDER BY created_at LIMIT 1 FOR UPDATE",
    )
    .bind(&did)
    .bind(&op)
    .bind(&collection)
    .bind(&cid)
    .bind(&rkey)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(id) = row {
        sqlx::query(
            "UPDATE labeler_write_pending SET matched_at = clock_timestamp(), notice_at = $2,
                                              cid = coalesce(cid, $3)
             WHERE id = $1",
        )
        .bind(id)
        .bind(&at)
        .bind(&cid)
        .execute(&mut *conn)
        .await?;
        tx.commit().await?;
        return Ok(Some(true));
    }
    let labeler_id = labeler_of(conn, &did).await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id,
            actor: pds_did.to_owned(),
            kind: WRITE_UNREQUESTED.to_owned(),
            body: json!({"did": did, "op": op, "collection": collection,
                         "rkey": notice.get("rkey"), "cid": cid, "at": at, "pdsDid": pds_did}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Some(false))
}

/// A release notification (`{did, at}`) from the PDS `pds_did`: `None` when
/// cairn does not use the trust link with that PDS, else `Some(())` after
/// the `labeler_account_released` row is written and the remembered path
/// forgotten (the next publish finds the account no longer managed).
///
/// # Errors
///
/// A database error.
pub async fn account_released(
    pool: &PgPool,
    pds_did: &str,
    notice: &Value,
) -> Result<Option<()>, SetupError> {
    let did = text(notice, "did").unwrap_or_default();
    let (mut tx, _) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    if !known(conn, pds_did).await? {
        tx.rollback().await?;
        return Ok(None);
    }
    let labeler_id = labeler_of(conn, &did).await?;
    sqlx::query(
        "DELETE FROM labeler_write_route
         WHERE identity_id IN (SELECT id FROM labeler_identity WHERE did = $1)",
    )
    .bind(&did)
    .execute(&mut *conn)
    .await?;
    let handle: Option<String> =
        sqlx::query_scalar("SELECT handle FROM labeler_identity WHERE did = $1")
            .bind(&did)
            .fetch_optional(&mut *conn)
            .await?
            .flatten();
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id,
            actor: pds_did.to_owned(),
            kind: ACCOUNT_RELEASED.to_owned(),
            body: json!({"did": did, "handle": handle, "at": notice.get("at"), "pdsDid": pds_did}),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Some(()))
}

#[cfg(test)]
#[path = "managed_tests.rs"]
mod tests;
