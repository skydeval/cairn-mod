//! Record values: ATProto JSON (`$bytes`, `$link`) to DAG-CBOR, the CID
//! recompute, and the blob-ref walk that builds a
//! record's covered set.
//!
//! Nothing here decodes `encodedContent`: values are handled as published,
//! and the walk never enters that field.

use std::collections::{BTreeMap, BTreeSet};

use proto_blue::lex_cbor;
use proto_blue::lex_data::LexValue;
use proto_blue::lex_json::{self, LexParseOptions};

use super::cid::{BlobCid, RecordCid};

/// The `postPrivate` field that holds the encoded content.
pub const ENCODED_CONTENT: &str = "encodedContent";

/// Why a record value could not be stored. Carries no value content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// The JSON is not a valid ATProto data-model value.
    #[error("not a valid record value")]
    Invalid,
    /// The value is not a map.
    #[error("a record value must be an object")]
    NotAnObject,
    /// The source's CID does not parse as a record CID.
    #[error("the given CID is not a record CID")]
    BadGivenCid,
    /// The value does not hash to the CID the source gave
    /// (`snapshot_cid_unverified`).
    #[error("the value does not hash to its CID")]
    CidMismatch,
    /// A stored block does not decode as canonical DAG-CBOR.
    #[error("the stored block is not canonical DAG-CBOR")]
    BadBlock,
}

/// Where a stored version's CID came from (`subject_snapshot.cid_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidSource {
    /// The source gave it and the value hashes to it.
    Given,
    /// The source gave none; cairn computed it.
    Computed,
}

impl CidSource {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Given => "given",
            Self::Computed => "computed",
        }
    }
}

/// A record value checked against its CID, ready to store.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckedVersion {
    /// The CID the block hashes to.
    pub cid: RecordCid,
    /// Whether the source gave the CID.
    pub cid_source: CidSource,
    /// The DAG-CBOR block (`subject_snapshot.value_cbor`).
    pub block: Vec<u8>,
    /// The value.
    pub value: LexValue,
}

/// Convert an ATProto JSON value to the data model, strictly (a malformed
/// `$link` or `$bytes`, a float or an unsafe integer is refused).
///
/// # Errors
///
/// [`RecordError::Invalid`] or [`RecordError::NotAnObject`].
pub fn value_from_json(json: &serde_json::Value) -> Result<LexValue, RecordError> {
    let value = lex_json::json_to_lex_with(json, LexParseOptions::strict())
        .map_err(|_| RecordError::Invalid)?;
    if value.as_map().is_none() {
        return Err(RecordError::NotAnObject);
    }
    Ok(value)
}

/// The ATProto JSON form of a value.
pub fn value_to_json(value: &LexValue) -> serde_json::Value {
    lex_json::lex_to_json(value)
}

/// Encode a value as its DAG-CBOR block.
///
/// # Errors
///
/// [`RecordError::Invalid`] if the value cannot be encoded.
pub fn encode_block(value: &LexValue) -> Result<Vec<u8>, RecordError> {
    lex_cbor::encode(value).map_err(|_| RecordError::Invalid)
}

/// Decode a stored block, which must be canonical DAG-CBOR.
///
/// # Errors
///
/// [`RecordError::BadBlock`].
pub fn decode_block(block: &[u8]) -> Result<LexValue, RecordError> {
    lex_cbor::decode(block).map_err(|_| RecordError::BadBlock)
}

/// Recompute a version's CID (DAG-CBOR, SHA-256) and check it against the
/// CID the source gave, if any. A mismatch is
/// [`RecordError::CidMismatch`]: the caller drops the version and logs
/// `snapshot_cid_unverified`. A version given without a CID is stored under
/// the computed one ([`CidSource::Computed`]).
///
/// The check proves only that the value hashes to its CID, not that it is a
/// version of the URI.
///
/// # Errors
///
/// [`RecordError`] for an invalid value, a bad given CID or a mismatch.
pub fn check_version(
    json: &serde_json::Value,
    given_cid: Option<&str>,
) -> Result<CheckedVersion, RecordError> {
    let value = value_from_json(json)?;
    let block = encode_block(&value)?;
    let computed = RecordCid::of_block(&block);
    let cid_source = match given_cid {
        None => CidSource::Computed,
        Some(text) => {
            let given = RecordCid::parse(text).map_err(|_| RecordError::BadGivenCid)?;
            if given != computed {
                return Err(RecordError::CidMismatch);
            }
            CidSource::Given
        }
    };
    Ok(CheckedVersion {
        cid: computed,
        cid_source,
        block,
        value,
    })
}

/// Every blob CID a blob ref in `value` names, canonical and deduplicated,
/// found as Ozone's `findBlobRefs` does: a typed ref
/// `{$type: "blob", ref: <CID link>, mimeType}` or a legacy ref
/// `{cid: <string>, mimeType: <string>}`, anywhere in the value, except under
/// the record's top-level `encodedContent`, which is never entered. A ref
/// whose CID is not a raw sha2-256 CIDv1 is skipped: no PDS holds a blob
/// under it.
pub fn blob_cids(value: &LexValue) -> BTreeSet<BlobCid> {
    blob_refs(value).into_keys().collect()
}

/// Declared facts of the blob refs naming one CID: each ref's `mimeType`
/// and, where given, its `size`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declared {
    /// Every declared `mimeType`, sorted.
    pub mime_types: BTreeSet<String>,
    /// The first ref's declared `size`, in walk order.
    pub size: Option<i64>,
}

impl Declared {
    /// Some ref declares an `image/*` type.
    pub fn declares_image(&self) -> bool {
        self.mime_types.iter().any(|m| m.starts_with("image/"))
    }
}

/// [`blob_cids`] with each CID's declared facts: the same walk, keyed by
/// the canonical CID.
pub fn blob_refs(value: &LexValue) -> BTreeMap<BlobCid, Declared> {
    let mut out = BTreeMap::new();
    match value {
        LexValue::Map(map) => {
            if blob_ref(map, &mut out) {
                return out;
            }
            for (key, v) in map {
                if key != ENCODED_CONTENT {
                    walk(v, &mut out);
                }
            }
        }
        other => walk(other, &mut out),
    }
    out
}

/// The union of [`blob_cids`] over every stored version of a record: the
/// covered set.
pub fn covered_set<'a>(versions: impl IntoIterator<Item = &'a LexValue>) -> BTreeSet<BlobCid> {
    versions.into_iter().flat_map(blob_cids).collect()
}

fn walk(value: &LexValue, out: &mut BTreeMap<BlobCid, Declared>) {
    match value {
        LexValue::Map(map) => {
            if !blob_ref(map, out) {
                for v in map.values() {
                    walk(v, out);
                }
            }
        }
        LexValue::Array(items) => items.iter().for_each(|v| walk(v, out)),
        _ => {}
    }
}

/// If `map` is a blob ref, record its CID (when acceptable) and return true.
fn blob_ref(map: &BTreeMap<String, LexValue>, out: &mut BTreeMap<BlobCid, Declared>) -> bool {
    let Some(mime) = map.get("mimeType").and_then(LexValue::as_str) else {
        return false;
    };
    let size = match map.get("size") {
        Some(LexValue::Integer(n)) => Some(*n),
        _ => None,
    };
    let mut add = |blob: BlobCid| {
        let d = out.entry(blob).or_default();
        d.mime_types.insert(mime.to_owned());
        if d.size.is_none() {
            d.size = size;
        }
    };
    if map.get("$type").and_then(LexValue::as_str) == Some("blob") {
        let Some(LexValue::Cid(cid)) = map.get("ref") else {
            return false;
        };
        if let Ok(blob) = BlobCid::from_cid(cid) {
            add(blob);
        }
        return true;
    }
    match map.get("cid").and_then(LexValue::as_str) {
        Some(text) if !map.contains_key("$type") => {
            if let Ok(blob) = BlobCid::parse(text) {
                add(blob);
            }
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record as `com.atproto.repo.getRecord` served it: `{uri, cid,
    /// value}`.
    fn fixture(text: &str) -> (String, serde_json::Value) {
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        (v["cid"].as_str().unwrap().to_owned(), v["value"].clone())
    }

    const FIXTURES: [&str; 3] = [
        include_str!("../../tests/fixtures/records/bsky-profile.json"),
        include_str!("../../tests/fixtures/records/bsky-post.json"),
        include_str!("../../tests/fixtures/records/bsky-post-images.json"),
    ];

    #[test]
    fn recompute_matches_real_record_cids() {
        for text in FIXTURES {
            let (cid, value) = fixture(text);
            let checked = check_version(&value, Some(&cid)).unwrap();
            assert_eq!(checked.cid.canonical(), cid);
            assert_eq!(checked.cid_source, CidSource::Given);
            // The block round-trips and hashes to the CID.
            assert_eq!(decode_block(&checked.block).unwrap(), checked.value);
            assert_eq!(RecordCid::of_block(&checked.block).canonical(), cid);
            // Without a given CID the computed one is used.
            let computed = check_version(&value, None).unwrap();
            assert_eq!(computed.cid.canonical(), cid);
            assert_eq!(computed.cid_source, CidSource::Computed);
        }
    }

    #[test]
    fn a_changed_value_is_a_cid_mismatch() {
        let (cid, mut value) = fixture(FIXTURES[1]);
        value["text"] = serde_json::json!("edited");
        assert_eq!(
            check_version(&value, Some(&cid)),
            Err(RecordError::CidMismatch)
        );
        assert_eq!(
            check_version(
                &value,
                Some("QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
            ),
            Err(RecordError::BadGivenCid)
        );
    }

    #[test]
    fn non_objects_and_floats_are_refused() {
        assert_eq!(
            value_from_json(&serde_json::json!([1, 2])),
            Err(RecordError::NotAnObject)
        );
        assert_eq!(
            value_from_json(&serde_json::json!({"x": 1.5})),
            Err(RecordError::Invalid)
        );
        assert_eq!(
            value_from_json(&serde_json::json!({"x": {"$link": "nope"}})),
            Err(RecordError::Invalid)
        );
    }

    #[test]
    fn bytes_and_links_round_trip() {
        let json = serde_json::json!({
            "$type": "tools.kryphocron.feed.postPrivate",
            "encodedContent": {"$bytes": "AAECAwQ"},
            "encodedContentCodec": "laquna/0.2",
            "quote": {"$link": "bafyreicfhjw57i7cubyg53qqqvgfa3seip23omadrwb7v4zkbwwmtano3u"},
        });
        let v = value_from_json(&json).unwrap();
        let m = v.as_map().unwrap();
        assert_eq!(m["encodedContent"].as_bytes(), Some(&[0u8, 1, 2, 3, 4][..]));
        assert!(m["quote"].as_cid().is_some());
        assert_eq!(value_to_json(&v), json);
    }

    #[test]
    fn walk_finds_every_blob_ref_in_real_records() {
        let (_, profile) = fixture(FIXTURES[0]);
        let cids: Vec<String> = blob_cids(&value_from_json(&profile).unwrap())
            .iter()
            .map(BlobCid::canonical)
            .collect();
        assert_eq!(
            cids,
            [
                "bafkreichzyovokfzmymz36p5jibbjrhsur6n7hjnzxrpbt5jaydp2szvna",
                "bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka",
            ]
        );
        let (_, images) = fixture(FIXTURES[2]);
        let cids: Vec<String> = blob_cids(&value_from_json(&images).unwrap())
            .iter()
            .map(BlobCid::canonical)
            .collect();
        assert_eq!(
            cids,
            ["bafkreigxnoofflq3v4g3x54pk36v5pjtt2nb3imkxtknj7ieisguo527le"]
        );
        let (_, text_only) = fixture(FIXTURES[1]);
        assert!(blob_cids(&value_from_json(&text_only).unwrap()).is_empty());
    }

    const BLOB_A: &str = "bafkreigxnoofflq3v4g3x54pk36v5pjtt2nb3imkxtknj7ieisguo527le";
    const BLOB_B: &str = "bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka";
    const BLOB_C: &str = "bafkreichzyovokfzmymz36p5jibbjrhsur6n7hjnzxrpbt5jaydp2szvna";

    fn typed(cid: &str) -> serde_json::Value {
        serde_json::json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "image/jpeg", "size": 10})
    }

    #[test]
    fn walk_never_enters_encoded_content() {
        // encodedContent as a structure that looks like it holds blob refs
        // (a typed one and a legacy one): nothing in it is found.
        let json = serde_json::json!({
            "$type": "tools.kryphocron.feed.postPrivate",
            "encodedContent": {
                "embed": {"images": [{"image": typed(BLOB_A)}]},
                "legacy": {"cid": BLOB_B, "mimeType": "image/png"},
            },
            "embedBlobs": [typed(BLOB_C)],
        });
        let found: Vec<String> = blob_cids(&value_from_json(&json).unwrap())
            .iter()
            .map(BlobCid::canonical)
            .collect();
        assert_eq!(found, [BLOB_C]);
    }

    #[test]
    fn walk_reads_legacy_refs_and_out_of_lexicon_fields() {
        let json = serde_json::json!({
            "$type": "tools.kryphocron.feed.postPrivate",
            "encodedContent": {"$bytes": "AAEC"},
            "embed": {"$type": "app.bsky.embed.images", "images": [{"image": typed(BLOB_A)}]},
            "avatar": {"cid": BLOB_B, "mimeType": "image/png"},
            "extra": {"nested": [{"deep": typed(BLOB_C)}]},
        });
        let found: Vec<String> = blob_cids(&value_from_json(&json).unwrap())
            .iter()
            .map(BlobCid::canonical)
            .collect();
        let mut want = vec![BLOB_A, BLOB_B, BLOB_C];
        want.sort();
        assert_eq!(found, want);
    }

    #[test]
    fn walk_skips_non_v1_and_non_raw_refs_and_dedupes_spellings() {
        let z = multibase::encode(
            multibase::Base::Base58Btc,
            BlobCid::parse(BLOB_A).unwrap().cid().to_bytes(),
        );
        let json = serde_json::json!({
            "a": {"cid": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", "mimeType": "image/png"},
            // A DAG-CBOR CID in a blob ref is not a blob the PDS holds.
            "b": typed("bafyreicfhjw57i7cubyg53qqqvgfa3seip23omadrwb7v4zkbwwmtano3u"),
            "c": typed(BLOB_A),
            "d": {"cid": z, "mimeType": "image/png"},
        });
        let found: Vec<String> = blob_cids(&value_from_json(&json).unwrap())
            .iter()
            .map(BlobCid::canonical)
            .collect();
        assert_eq!(found, [BLOB_A]);
    }

    #[test]
    fn covered_set_is_the_union_over_versions() {
        let v1 = value_from_json(&serde_json::json!({"embed": typed(BLOB_A)})).unwrap();
        let v2 = value_from_json(&serde_json::json!({"embed": typed(BLOB_B), "x": typed(BLOB_A)}))
            .unwrap();
        let set = covered_set([&v1, &v2]);
        assert_eq!(set.len(), 2);
    }
}
