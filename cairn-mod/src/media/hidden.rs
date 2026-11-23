//! Hidden-post media.
//!
//! An Umbrae hidden post's images and video load from
//! `/ui/media/hidden/<did>/<cid>` ([`super::gate::hidden_route`]): served
//! to a member of the moderation team only for a CID that a stored version
//! of a hidden post by that DID references ([`hidden_refs`]), and fetched
//! only from prism, by one `tools.cairn.appview.getHiddenBlob` `POST`
//! naming the post and the CID ([`HiddenBlobs`]). Never from the author's
//! PDS or a `[media] sources` host, and nothing at all while `[prism]
//! hidden_posts = "off"`. cairn checks the CID of the bytes itself.
//!
//! A hidden post's blobs are never recorded in `subject_blob`
//! ([`super::facts::clear_refs`]), so the worker's blob check never reads
//! one either.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use sqlx::PgPool;

use crate::clients::http::Limits;
use crate::clients::prism::{CallClass, PrismClient};
use crate::model::cid::BlobCid;
use crate::model::record::{blob_refs, decode_block};
use crate::model::subject::{HIDDEN_URI_SQL, HiddenUri, hidden_author_segment};

/// The hidden route's prefix.
pub const HIDDEN_PREFIX: &str = "/ui/media/hidden/";

/// prism's hidden-blob method, also its `lxm`.
pub const HIDDEN_BLOB_NSID: &str = "tools.cairn.appview.getHiddenBlob";

/// A hidden-blob call's limits: 100 MiB, 60 s.
pub const HIDDEN_BLOB_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(60),
    max_bytes: 100 * 1024 * 1024,
};

/// The hidden path of `(did, cid)`.
pub fn hidden_path(did: &str, cid: &BlobCid) -> String {
    format!("{HIDDEN_PREFIX}{did}/{}", cid.canonical())
}

/// The blobs the hidden path serves for `did`: every blob ref of each
/// stored version of a hidden post by `did` (its `<author>` segment), with
/// the post's URI text.
///
/// # Errors
///
/// A database error.
pub async fn hidden_refs(
    pool: &PgPool,
    did: &str,
) -> Result<BTreeMap<BlobCid, String>, sqlx::Error> {
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(&format!(
        "SELECT uri, value_cbor FROM subject_snapshot WHERE did = $1 AND {HIDDEN_URI_SQL}
         ORDER BY observed_at DESC, id DESC"
    ))
    .bind(did)
    .fetch_all(pool)
    .await?;
    let mut out = BTreeMap::new();
    for (uri, block) in rows {
        if hidden_author_segment(&uri) != Some(did) {
            continue;
        }
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        for cid in blob_refs(&value).into_keys() {
            out.entry(cid).or_insert_with(|| uri.clone());
        }
    }
    Ok(out)
}

/// prism's `getHiddenBlob`, or nothing.
pub trait HiddenBlobs: Send + Sync {
    /// Whether hidden-post reads are on (`[prism] hidden_posts = "read"`).
    fn reads(&self) -> bool;

    /// The bytes prism serves for `cid` of the hidden post `uri`, or `None`
    /// for any failure. Unchecked: the caller checks the CID.
    fn get(&self, uri: &HiddenUri, cid: &BlobCid) -> BoxFuture<'static, Option<Vec<u8>>>;
}

/// No hidden-post media: reads are off, and nothing is ever sent.
#[derive(Debug, Default)]
pub struct NoHiddenBlobs;

impl HiddenBlobs for NoHiddenBlobs {
    fn reads(&self) -> bool {
        false
    }

    fn get(&self, _uri: &HiddenUri, _cid: &BlobCid) -> BoxFuture<'static, Option<Vec<u8>>> {
        Box::pin(async { None })
    }
}

/// `getHiddenBlob` through the shared prism client, with the interactive
/// call class, only while hidden-post reads are on.
#[derive(Debug, Clone)]
pub struct PrismHiddenBlobs {
    prism: Option<Arc<PrismClient>>,
    on: bool,
}

impl PrismHiddenBlobs {
    /// prism's hidden blobs, read when `on` and a prism client exists.
    pub fn new(prism: Option<Arc<PrismClient>>, on: bool) -> Self {
        Self { prism, on }
    }
}

impl HiddenBlobs for PrismHiddenBlobs {
    fn reads(&self) -> bool {
        self.on && self.prism.is_some()
    }

    fn get(&self, uri: &HiddenUri, cid: &BlobCid) -> BoxFuture<'static, Option<Vec<u8>>> {
        let prism = self.prism.clone().filter(|_| self.on);
        let body = serde_json::json!({ "uri": uri, "cid": cid.canonical() });
        Box::pin(async move {
            let prism = prism?;
            let answer = prism
                .procedure(
                    HIDDEN_BLOB_NSID,
                    &body,
                    CallClass::Interactive,
                    HIDDEN_BLOB_LIMITS,
                )
                .await
                .ok()?;
            (answer.status == 200).then_some(answer.body)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: &str = "bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka";

    #[test]
    fn the_hidden_path_names_the_did_and_canonical_cid() {
        let cid = BlobCid::parse(B).unwrap();
        assert_eq!(
            hidden_path("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", &cid),
            format!("/ui/media/hidden/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/{B}")
        );
    }
}
