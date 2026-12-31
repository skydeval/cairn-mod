//! The inbox's `record` field, shared by `getActionedSubject` and `getReport`,
//! and `getActionedSubject`'s `account` ([`account`]).
//!
//! - **Kryphocron tier** (a collection `is_kryphocron_collection` takes, such
//!   as `postPrivate`): never served, for any viewer, redacted or not.
//! - **Public records**: the stored `subject_snapshot` value for the given
//!   CID, only while that CID is the URI's current version
//!   (`subject_record_state.current_cid`, not deleted); otherwise omitted.
//!
//! No network call is made; blobs, media and hydration are not
//! involved, and an `encodedContent` value is never served.

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::model::record::{ENCODED_CONTENT, decode_block, value_to_json};
use crate::xrpc::compat::{is_kryphocron_collection, split_uri};

/// The `account` of `did`: the handle and the profile record cairn has
/// stored, each left out when it has none; `None` with neither.
///
/// # Errors
///
/// A database error.
pub async fn account(pool: &PgPool, did: &str) -> Result<Option<Value>, sqlx::Error> {
    let uri = format!("at://{did}/app.bsky.actor.profile/self");
    let (handle, cid): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT (SELECT handle FROM stored_did_document WHERE did = $1),
                (SELECT current_cid FROM subject_record_state WHERE uri = $2)",
    )
    .bind(did)
    .bind(&uri)
    .fetch_one(pool)
    .await?;
    let mut v = json!({});
    if let Some(h) = handle.filter(|h| !h.is_empty() && h != "handle.invalid") {
        v["handle"] = h.into();
    }
    if let Some(p) = record(pool, &uri, cid.as_deref()).await? {
        v["profile"] = p;
    }
    Ok(Some(v).filter(|v| v.as_object().is_some_and(|o| !o.is_empty())))
}

/// The `record` for `uri` at `cid`, or `None` when it is not served.
///
/// # Errors
///
/// A database error.
pub async fn record(
    pool: &PgPool,
    uri: &str,
    cid: Option<&str>,
) -> Result<Option<Value>, sqlx::Error> {
    let Some((_, collection, _)) = split_uri(uri) else {
        return Ok(None);
    };
    let Some(cid) = cid.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    if is_kryphocron_collection(collection) {
        return Ok(None);
    }
    let block: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT v.value_cbor FROM subject_snapshot v
         JOIN subject_record_state s ON s.uri = v.uri
         WHERE v.uri = $1 AND v.cid = $2 AND s.current_cid = $2 AND s.deleted_at IS NULL",
    )
    .bind(uri)
    .bind(cid)
    .fetch_optional(pool)
    .await?;
    let Some(block) = block else {
        return Ok(None);
    };
    let Ok(value) = decode_block(&block) else {
        return Ok(None);
    };
    let json = value_to_json(&value);
    // A public collection never carries encoded content; if one does, it is
    // not served.
    if json.get(ENCODED_CONTENT).is_some() {
        return Ok(None);
    }
    Ok(Some(json))
}
