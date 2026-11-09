//! The inbox's `record` field (; S1, S2, S3
//! #56, D2), shared by `getActionedSubject` and `getReport`.
//!
//! - **Private tier** (`Tier::from_nsid` says private; in 0.1
//!   `postPrivate`): never served, for any viewer, redacted or not.
//! - **Public records**: the stored `subject_snapshot` value for the given
//!   CID, only while that CID is the URI's current version
//!   (`subject_record_state.current_cid`, not deleted); otherwise omitted.
//!
//! No network call is made; blobs, media and hydration are not
//! involved, and an `encodedContent` value is never served.

use serde_json::Value;
use sqlx::PgPool;

use crate::model::record::{ENCODED_CONTENT, decode_block, value_to_json};
use crate::xrpc::compat::{is_private_collection, split_uri};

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
    if is_private_collection(collection) {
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
