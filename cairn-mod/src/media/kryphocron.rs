//! Kryphocron media.
//!
//! A decoded kryphocron post's images and video load from
//! `/ui/media/kryphocron/<did>/<cid>`, as public media loads from its own path
//! ([`super::gate`]): served to a member of the moderation team only for a
//! CID that a stored version of an **open** kryphocron post of that DID
//! ([`crate::model::opened`]) references, either
//!
//! - in its stored value, as published (`embedBlobs`, the record-level
//!   `embed`, any non-lexicon field): a **held** ref, which may be recorded
//!   in `subject_blob` and named in logs; or
//! - in its decoded `facets` / `embed` ([`crate::decode::decode`], run in
//!   memory for the request and dropped with it): a **decode-only** ref,
//!   neither recorded nor logged.
//!
//! Nothing decoded is kept: the gate decodes each request's versions again.

use std::collections::BTreeMap;

use serde_json::Value;
use sqlx::PgPool;

use crate::model::cid::BlobCid;
use crate::model::opened::{self, Reader};
use crate::model::record::{Declared, blob_refs, decode_block};
use crate::xrpc::compat::{is_kryphocron_collection, split_uri};

/// The kryphocron route's prefix.
pub const KRYPHOCRON_PREFIX: &str = "/ui/media/kryphocron/";

/// The kryphocron path of `(did, cid)`.
pub fn kryphocron_path(did: &str, cid: &BlobCid) -> String {
    format!("{KRYPHOCRON_PREFIX}{did}/{}", cid.canonical())
}

/// One CID the kryphocron path serves for a DID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KryphocronRef {
    /// The declared facts of every ref to it (stored and decoded).
    pub declared: Declared,
    /// A stored version's value holds it (a held ref); else only decode
    /// output names it.
    pub stored_value: bool,
    /// The open posts a version of which references it, newest first.
    pub posts: Vec<String>,
}

impl KryphocronRef {
    fn named_by(&mut self, uri: &str) {
        if !self.posts.iter().any(|p| p == uri) {
            self.posts.push(uri.to_owned());
        }
    }
}

/// The refs the kryphocron path serves `reader` for `did`: every blob ref of
/// the stored versions of its kryphocron posts the reader may read, held and
/// decoded (module docs). A closed post is left out before any version is
/// read, so its blobs answer as unknown ones do.
///
/// # Errors
///
/// A database error.
pub async fn kryphocron_refs(
    pool: &PgPool,
    reader: Reader<'_>,
    did: &str,
) -> Result<BTreeMap<BlobCid, KryphocronRef>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let mut uris: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT uri FROM subject_snapshot WHERE did = $1")
            .bind(did)
            .fetch_all(&mut *conn)
            .await?;
    uris.retain(|u| split_uri(u).is_some_and(|(d, c, _)| d == did && is_kryphocron_collection(c)));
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
    let mut out: BTreeMap<BlobCid, KryphocronRef> = BTreeMap::new();
    for (uri, block) in rows {
        let Ok(value) = decode_block(&block) else {
            continue;
        };
        for (cid, d) in blob_refs(&value) {
            let e = out.entry(cid).or_default();
            e.stored_value = true;
            e.named_by(&uri);
            e.declared.mime_types.extend(d.mime_types);
            e.declared.size = e.declared.size.or(d.size);
        }
        if let Ok(decoded) = crate::decode::decode(crate::decode::registry(), &uri, &block).await {
            for (cid, d) in json_blob_refs(decoded.facets.iter().chain(decoded.embed.iter())) {
                let e = out.entry(cid).or_default();
                e.named_by(&uri);
                e.declared.mime_types.extend(d.mime_types);
                e.declared.size = e.declared.size.or(d.size);
            }
        }
    }
    Ok(out)
}

/// How one blob of a stored version is listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaItem {
    /// The URL the page loads it from (a public or kryphocron path).
    pub src: String,
    /// The canonical CID.
    pub cid: String,
    /// `image`, `video` or `other`, from the declared types (the served
    /// type is decided from the bytes).
    pub kind: &'static str,
    /// Where the blob stands relative to the post, or empty.
    pub place: &'static str,
    /// What a takedown of the post does for it, or empty.
    pub coverage: &'static str,
    /// The recorded facts and last failure ([`super::facts::facts_line`]),
    /// for a stored-value CID with a row; else empty.
    pub facts: String,
}

/// The listing's kind for declared facts.
pub fn kind_of(d: &Declared) -> &'static str {
    if d.declares_image() {
        "image"
    } else if d.mime_types.iter().any(|m| m.starts_with("video/")) {
        "video"
    } else {
        "other"
    }
}

/// The blob refs of a decoded `facets` / `embed` (ATProto JSON): a typed ref
/// `{$type: "blob", ref: {$link}, mimeType}` or a legacy `{cid, mimeType}`,
/// anywhere, canonical, with declared facts. In memory only.
pub fn json_blob_refs<'a>(
    values: impl IntoIterator<Item = &'a Value>,
) -> BTreeMap<BlobCid, Declared> {
    fn add(
        out: &mut BTreeMap<BlobCid, Declared>,
        cid: BlobCid,
        m: &serde_json::Map<String, Value>,
        mime: &str,
    ) {
        let d = out.entry(cid).or_default();
        d.mime_types.insert(mime.to_owned());
        if d.size.is_none() {
            d.size = m.get("size").and_then(Value::as_i64);
        }
    }
    fn walk(v: &Value, out: &mut BTreeMap<BlobCid, Declared>) {
        match v {
            Value::Object(m) => {
                let mime = m.get("mimeType").and_then(Value::as_str);
                if let Some(mime) = mime {
                    if m.get("$type").and_then(Value::as_str) == Some("blob") {
                        if let Some(link) = m
                            .get("ref")
                            .and_then(|r| r.get("$link"))
                            .and_then(Value::as_str)
                        {
                            if let Ok(c) = BlobCid::parse(link) {
                                add(out, c, m, mime);
                            }
                            return;
                        }
                    } else if !m.contains_key("$type")
                        && let Some(text) = m.get("cid").and_then(Value::as_str)
                    {
                        if let Ok(c) = BlobCid::parse(text) {
                            add(out, c, m, mime);
                        }
                        return;
                    }
                }
                m.values().for_each(|v| walk(v, out));
            }
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = BTreeMap::new();
    for v in values {
        walk(v, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const B: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";

    #[test]
    fn decoded_refs_are_found_in_both_spellings_and_canonicalized() {
        let cid = BlobCid::parse(B).unwrap();
        let z = multibase::encode(multibase::Base::Base58Btc, cid.cid().to_bytes());
        assert!(z.starts_with('z'));
        let embed = json!({"$type": "app.bsky.embed.images", "images": [
            {"image": {"$type": "blob", "ref": {"$link": B}, "mimeType": "image/png", "size": 10}},
            {"image": {"$type": "blob", "ref": {"$link": z}, "mimeType": "image/jpeg", "size": 11}},
            {"image": {"cid": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", "mimeType": "image/png"}}
        ]});
        let refs = json_blob_refs([&embed]);
        assert_eq!(
            refs.len(),
            1,
            "one CID, however spelled; a CIDv0 is skipped"
        );
        let d = &refs[&cid];
        assert_eq!(d.size, Some(10));
        assert!(d.declares_image() && d.mime_types.len() == 2);
    }

    #[test]
    fn the_kryphocron_path_names_the_did_and_canonical_cid() {
        let cid = BlobCid::parse(B).unwrap();
        assert_eq!(
            kryphocron_path("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", &cid),
            format!("/ui/media/kryphocron/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/{B}")
        );
    }
}
