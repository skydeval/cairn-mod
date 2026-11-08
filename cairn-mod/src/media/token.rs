//! Media tokens.
//!
//! The reveal response issues one opaque token per blob of the
//! revealed version, and the page loads the blob as `/ui/media/t/<token>`.
//! A token is 128 random bits from the OS CSPRNG, written as 32 hex digits.
//! The map (token → `private_view` row id, the moderator, the author's DID,
//! the canonical CID and the declared facts of the version's refs to it) is
//! held only in this process's memory, never written to the database or
//! logged, and an entry expires with its row's hour; a restart drops it.
//!
//! **Which blobs.** The version's blobs are the refs, canonical and one per
//! CID, of (a) the stored value walked as published (`embedBlobs`, the
//! record-level `embed`, any non-lexicon field: its **held** refs,) and
//! (b) the revealed `facets` / `embed` of that reveal's own
//! [`crate::decode::reveal`] output, under the grant built from the same
//! committed row. They are computed here, in memory, as the reveal response
//! issues the tokens; nothing from the decode is stored, and the media
//! handler only checks this map.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use proto_blue::lex_data::LexValue;
use serde_json::Value;
use sqlx::PgPool;
use tokio::time::Instant;

use crate::decode::{PrivateViewGrant, Revealed};
use crate::model::cid::BlobCid;
use crate::model::record::{Declared, blob_refs};

/// How long a `private_view` row covers its version's media.
pub const TOKEN_HOUR: Duration = Duration::from_secs(3600);

/// The token route's prefix.
pub const TOKEN_PREFIX: &str = "/ui/media/t/";

/// What one token serves. Its `Debug` prints no CID.
#[derive(Clone)]
pub struct TokenEntry {
    /// The `private_view` row.
    pub view_id: i64,
    /// The moderator the row was written for.
    pub moderator_did: String,
    /// The post's author (the blob's DID).
    pub did: String,
    /// The blob.
    pub cid: BlobCid,
    /// The declared facts of the version's refs to the CID (clear and
    /// decoded).
    pub declared: Declared,
    /// The CID is in the stored record value (a held ref), so it may be
    /// recorded and logged; otherwise it is known only from decode output.
    pub stored_value: bool,
    /// When the row turns an hour old.
    pub expires: Instant,
}

impl std::fmt::Debug for TokenEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenEntry")
            .field("view_id", &self.view_id)
            .finish_non_exhaustive()
    }
}

/// The in-memory token map.
#[derive(Default)]
pub struct TokenMap {
    map: Mutex<HashMap<String, TokenEntry>>,
}

impl std::fmt::Debug for TokenMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenMap").finish_non_exhaustive()
    }
}

impl TokenMap {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, TokenEntry>> {
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issue a token for `entry`; expired entries are dropped first.
    pub fn issue(&self, entry: TokenEntry) -> String {
        let token = hex::encode(proto_blue::crypto::random_bytes(16));
        let now = Instant::now();
        let mut map = self.lock();
        map.retain(|_, e| e.expires > now);
        map.insert(token.clone(), entry);
        token
    }

    /// The live entry for `token`, if any (an expired one is removed).
    pub fn get(&self, token: &str) -> Option<TokenEntry> {
        let mut map = self.lock();
        match map.get(token) {
            Some(e) if e.expires > Instant::now() => Some(e.clone()),
            Some(_) => {
                map.remove(token);
                None
            }
            None => None,
        }
    }

    /// The number of live and expired entries held (tests).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether the map holds no entry.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// When the row `view_id` turns an hour old, on this process's clock: its
/// age is read once from the database clock and the rest of the hour
/// counted in memory.
///
/// # Errors
///
/// A database error.
pub async fn row_expiry(pool: &PgPool, view_id: i64) -> Result<Instant, sqlx::Error> {
    let age: Option<f64> = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM (clock_timestamp() - created_at))::float8
         FROM private_view WHERE id = $1",
    )
    .bind(view_id)
    .fetch_optional(pool)
    .await?;
    let left = TOKEN_HOUR.as_secs_f64() - age.unwrap_or(f64::INFINITY);
    let left = if left.is_finite() && left > 0.0 {
        Duration::from_secs_f64(left)
    } else {
        Duration::ZERO
    };
    Ok(Instant::now() + left)
}

/// How one blob of a revealed version is shown in its reveal panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaItem {
    /// The URL the page loads it from (a token URL, or the public path).
    pub src: String,
    /// The canonical CID (shown in the panel, never in a URL of a token).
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

/// A held blob absent from the revealed `embed` that `embedBlobs` lists.
pub const LISTED_NOT_IN_POST: &str = "listed by the encoder, not in the post";
/// A held blob the merge hides (record-level `embed`).
pub const IN_RECORD_NOT_IN_POST: &str = "in the record, not in the post";
/// A held blob: the author's PDS holds it.
pub const COVERED: &str = "Covered by a takedown of the post.";
/// A blob named only in the decoded payload.
pub const DECODE_ONLY: &str = "This media exists only inside the post's encoded content and is not held by the author's PDS. Taking down the post covers it.";

/// The panel's kind for declared facts.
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

/// Issue the reveal's media tokens and build its panel's media list
///: the revealed `embed`'s media first, then
/// held refs the post does not show (`embedBlobs` entries as
/// [`LISTED_NOT_IN_POST`], others as [`IN_RECORD_NOT_IN_POST`]). One token
/// per canonical CID.
pub fn issue_for_reveal(
    tokens: &TokenMap,
    grant: &PrivateViewGrant,
    revealed: &Revealed,
    stored: &LexValue,
    expires: Instant,
) -> Vec<MediaItem> {
    let did = grant
        .subject_uri()
        .strip_prefix("at://")
        .and_then(|r| r.split('/').next())
        .unwrap_or_default()
        .to_owned();
    let held = blob_refs(stored);
    let listed: BTreeMap<BlobCid, Declared> = stored
        .as_map()
        .and_then(|m| m.get("embedBlobs"))
        .map(blob_refs)
        .unwrap_or_default();
    let shown = json_blob_refs(revealed.facets.iter().chain(revealed.embed.iter()));
    let mut order: Vec<(BlobCid, &'static str)> = shown.keys().map(|c| (c.clone(), "")).collect();
    for c in held.keys().filter(|c| !shown.contains_key(*c)) {
        let place = if listed.contains_key(c) {
            LISTED_NOT_IN_POST
        } else {
            IN_RECORD_NOT_IN_POST
        };
        order.push((c.clone(), place));
    }
    order
        .into_iter()
        .map(|(cid, place)| {
            let mut declared = held.get(&cid).cloned().unwrap_or_default();
            if let Some(d) = shown.get(&cid) {
                declared.mime_types.extend(d.mime_types.iter().cloned());
                declared.size = declared.size.or(d.size);
            }
            let stored_value = held.contains_key(&cid);
            let kind = kind_of(&declared);
            let token = tokens.issue(TokenEntry {
                view_id: grant.view_id(),
                moderator_did: grant.moderator_did().to_owned(),
                did: did.clone(),
                cid: cid.clone(),
                declared,
                stored_value,
                expires,
            });
            MediaItem {
                src: format!("{TOKEN_PREFIX}{token}"),
                cid: cid.canonical(),
                kind,
                place,
                coverage: if stored_value { COVERED } else { DECODE_ONLY },
                facts: String::new(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const B: &str = "bafkreihwihm6kpd6zuwhhlro75p5qks5qtrcu55jp3gddbfjsieiv7wuka";

    fn entry(expires: Instant) -> TokenEntry {
        TokenEntry {
            view_id: 7,
            moderator_did: "did:plc:m".into(),
            did: "did:plc:a".into(),
            cid: BlobCid::parse(B).unwrap(),
            declared: Declared::default(),
            stored_value: false,
            expires,
        }
    }

    #[tokio::test]
    async fn tokens_are_128_random_bits_and_expire_with_the_hour() {
        let map = TokenMap::default();
        let a = map.issue(entry(Instant::now() + Duration::from_secs(60)));
        let b = map.issue(entry(Instant::now() + Duration::from_secs(60)));
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert!(map.get(&a).is_some());
        assert!(map.get("00000000000000000000000000000000").is_none());
        let gone = map.issue(entry(Instant::now()));
        assert!(map.get(&gone).is_none(), "an expired token serves nothing");
        // The entry's Debug names no CID.
        assert!(!format!("{:?}", map.get(&a).unwrap()).contains("bafk"));
    }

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
}
