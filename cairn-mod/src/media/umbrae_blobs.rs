//! Umbrae-post media.
//!
//! An Umbrae post's images and video load from
//! `/ui/media/umbrae/<did>/<cid>` ([`super::gate::umbrae_route`]): served
//! to a member of the moderation team only for a CID that a stored version
//! of an **open** Umbrae post by that DID ([`crate::model::opened`])
//! references ([`umbrae_refs`]), and fetched
//! only from prism, by one `tools.cairn.appview.getUmbraeBlob` `POST`
//! naming the post and the CID ([`UmbraeBlobs`]). Never from the author's
//! PDS or a `[media] sources` host, and nothing at all while `[prism]
//! umbrae_posts = "off"`. cairn checks the CID of the bytes itself.
//!
//! An Umbrae post's blobs are never recorded in `subject_blob`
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
use crate::model::opened::{self, Reader};
use crate::model::record::{blob_refs, decode_block};
use crate::model::subject::{UMBRAE_URI_SQL, UmbraeUri, umbrae_author_segment};

/// The Umbrae route's prefix.
pub const UMBRAE_PREFIX: &str = "/ui/media/umbrae/";

/// prism's Umbrae-blob method, also its `lxm`.
pub const UMBRAE_BLOB_NSID: &str = "tools.cairn.appview.getUmbraeBlob";

/// An Umbrae-blob call's limits: 100 MiB, 60 s.
pub const UMBRAE_BLOB_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(60),
    max_bytes: 100 * 1024 * 1024,
};

/// The Umbrae path of `(did, cid)`.
pub fn umbrae_path(did: &str, cid: &BlobCid) -> String {
    format!("{UMBRAE_PREFIX}{did}/{}", cid.canonical())
}

/// The blobs the Umbrae path serves `reader` for `did`: every blob ref of
/// each stored version of an Umbrae post by `did` (its `<author>` segment)
/// the reader may read, with the URI texts of the posts that name it, newest
/// first. A closed post is left out
/// before any version is read, so a blob it shares is an open post's, and one
/// only it names answers as an unknown one does.
///
/// # Errors
///
/// A database error.
pub async fn umbrae_refs(
    pool: &PgPool,
    reader: Reader<'_>,
    did: &str,
) -> Result<BTreeMap<BlobCid, Vec<String>>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let mut uris: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT DISTINCT uri FROM subject_snapshot WHERE did = $1 AND {UMBRAE_URI_SQL}"
    ))
    .bind(did)
    .fetch_all(&mut *conn)
    .await?;
    uris.retain(|u| umbrae_author_segment(u) == Some(did));
    let open = opened::may_read_among(&mut conn, reader, &uris).await?;
    uris.retain(|u| open.has(u));
    let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT uri, value_cbor FROM subject_snapshot WHERE uri = ANY($1)
         ORDER BY observed_at DESC, id DESC",
    )
    .bind(&uris)
    .fetch_all(&mut *conn)
    .await?;
    drop(conn);
    let mut out: BTreeMap<BlobCid, Vec<String>> = BTreeMap::new();
    for (uri, block) in rows {
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        for cid in blob_refs(&value).into_keys() {
            let posts = out.entry(cid).or_default();
            if !posts.contains(&uri) {
                posts.push(uri.clone());
            }
        }
    }
    Ok(out)
}

/// prism's `getUmbraeBlob`, or nothing.
pub trait UmbraeBlobs: Send + Sync {
    /// Whether Umbrae-post reads are on (`[prism] umbrae_posts = "read"`).
    fn reads(&self) -> bool;

    /// The bytes prism serves for `cid` of the Umbrae post `uri`, or `None`
    /// for any failure. Unchecked: the caller checks the CID.
    fn get(&self, uri: &UmbraeUri, cid: &BlobCid) -> BoxFuture<'static, Option<Vec<u8>>>;
}

/// No Umbrae-post media: reads are off, and nothing is ever sent.
#[derive(Debug, Default)]
pub struct NoUmbraeBlobs;

impl UmbraeBlobs for NoUmbraeBlobs {
    fn reads(&self) -> bool {
        false
    }

    fn get(&self, _uri: &UmbraeUri, _cid: &BlobCid) -> BoxFuture<'static, Option<Vec<u8>>> {
        Box::pin(async { None })
    }
}

/// `getUmbraeBlob` through the shared prism client, with the interactive
/// call class, only while Umbrae-post reads are on.
#[derive(Debug, Clone)]
pub struct PrismUmbraeBlobs {
    prism: Option<Arc<PrismClient>>,
    on: bool,
}

impl PrismUmbraeBlobs {
    /// prism's Umbrae blobs, read when `on` and a prism client exists.
    pub fn new(prism: Option<Arc<PrismClient>>, on: bool) -> Self {
        Self { prism, on }
    }
}

impl UmbraeBlobs for PrismUmbraeBlobs {
    fn reads(&self) -> bool {
        self.on && self.prism.is_some()
    }

    fn get(&self, uri: &UmbraeUri, cid: &BlobCid) -> BoxFuture<'static, Option<Vec<u8>>> {
        let prism = self.prism.clone().filter(|_| self.on);
        let body = serde_json::json!({ "uri": uri, "cid": cid.canonical() });
        Box::pin(async move {
            let prism = prism?;
            let answer = prism
                .procedure(
                    UMBRAE_BLOB_NSID,
                    &body,
                    CallClass::Interactive,
                    UMBRAE_BLOB_LIMITS,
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

    const B: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";

    #[test]
    fn the_umbrae_path_names_the_did_and_canonical_cid() {
        let cid = BlobCid::parse(B).unwrap();
        assert_eq!(
            umbrae_path("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", &cid),
            format!("/ui/media/umbrae/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/{B}")
        );
    }
}
