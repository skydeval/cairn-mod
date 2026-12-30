//! Canonical CIDs.
//!
//! A **blob** CID is accepted only as a CIDv1 with the raw codec (`0x55`) and
//! a sha2-256 multihash, as atproto blobs are. A **record** CID is a CIDv1
//! with the DAG-CBOR codec (`0x71`) and sha2-256. CIDs are compared parsed,
//! never as strings, and every CID cairn writes is in one canonical form:
//! CIDv1 base32 lowercase (the `b…` multibase string). Canonicalizing
//! re-encodes only the multibase; any other CID (a CIDv0 `Qm…`, another
//! codec, another hash) is refused when parsed.
//!
//! A refusal never carries the CID text: a CID may be one known only from
//! decode output, and callers echo nothing.

use std::fmt;

use proto_blue::lex_data::{CBOR_CODEC, Cid, RAW_CODEC, SHA2_256};

/// A CID that is not acceptable where it was given. Carries no CID text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CidRefused {
    /// Not a parseable CIDv1 (a CIDv0, a bad multibase, a bad varint, a
    /// digest that is not 32 bytes).
    #[error("not a CIDv1")]
    NotV1,
    /// A CIDv1 with the wrong codec for its use.
    #[error("wrong CID codec")]
    Codec,
    /// A CIDv1 whose multihash is not sha2-256.
    #[error("CID hash is not sha2-256")]
    Hash,
}

/// The longest text read as a CID: a sha2-256 CIDv1 in base2, the longest
/// multibase spelling, is 289 characters. Decoding base58 takes time
/// quadratic in its length.
pub const MAX_CID_TEXT: usize = 300;

/// The canonical text of a CID over a sha2-256 digest, or `None` when it
/// has none: the multibase text must decode to exactly one CID, with
/// minimal varints, hash code `0x12` and length `0x20`, and no trailing
/// bytes. A CIDv1 is written as base32 lowercase (`b…`); a CIDv0 (`Qm…`,
/// 46 characters) is its own canonical form. Two texts with one canonical
/// form name one CID.
pub fn canonical_text(text: &str) -> Option<String> {
    if text.len() > MAX_CID_TEXT {
        return None;
    }
    if text.len() == 46 && text.starts_with("Qm") {
        let bytes = multibase::Base::Base58Btc.decode(text).ok()?;
        return (bytes.len() == 34 && bytes[0] == 0x12 && bytes[1] == 0x20)
            .then(|| text.to_owned());
    }
    let (_, bytes) = multibase::decode(text).ok()?;
    let cid = Cid::from_bytes(&bytes).ok()?;
    // Re-encoding gives the minimal varints and no trailing bytes; any
    // other spelling of the bytes is not canonical.
    (cid.version == 1 && cid.hash_code == SHA2_256 && cid.to_bytes() == bytes)
        .then(|| cid.to_string_base32())
}

fn parse_v1(text: &str, codec: u64) -> Result<Cid, CidRefused> {
    if text.len() > MAX_CID_TEXT {
        return Err(CidRefused::NotV1);
    }
    let cid: Cid = text.parse().map_err(|_| CidRefused::NotV1)?;
    if cid.version != 1 {
        return Err(CidRefused::NotV1);
    }
    if cid.codec != codec {
        return Err(CidRefused::Codec);
    }
    if cid.hash_code != SHA2_256 {
        return Err(CidRefused::Hash);
    }
    Ok(cid)
}

/// A blob CID: CIDv1, raw codec, sha2-256. `Display` is the canonical base32
/// form; equality and order are on the parsed CID.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlobCid(Cid);

impl BlobCid {
    /// Parse any multibase spelling of a blob CID.
    ///
    /// # Errors
    ///
    /// The CID is not a raw sha2-256 CIDv1.
    pub fn parse(text: &str) -> Result<Self, CidRefused> {
        parse_v1(text, RAW_CODEC).map(Self)
    }

    /// Parse a blob CID whose bytes are canonical ([`canonical_text`]): any
    /// multibase spelling, but exactly one CID with minimal varints and no
    /// trailing bytes. For a caller's own list of CIDs.
    ///
    /// # Errors
    ///
    /// The bytes are not canonical, or not a raw sha2-256 CIDv1.
    pub fn parse_canonical(text: &str) -> Result<Self, CidRefused> {
        let canonical = canonical_text(text).ok_or(CidRefused::NotV1)?;
        Self::parse(&canonical)
    }

    /// Accept an already-parsed CID if it is a blob CID.
    ///
    /// # Errors
    ///
    /// The CID is not a raw sha2-256 CIDv1.
    pub fn from_cid(cid: &Cid) -> Result<Self, CidRefused> {
        if cid.version != 1 {
            Err(CidRefused::NotV1)
        } else if cid.codec != RAW_CODEC {
            Err(CidRefused::Codec)
        } else if cid.hash_code != SHA2_256 {
            Err(CidRefused::Hash)
        } else {
            Ok(Self(cid.clone()))
        }
    }

    /// The canonical text (CIDv1 base32 lowercase).
    pub fn canonical(&self) -> String {
        self.0.to_string_base32()
    }

    /// The parsed CID.
    pub fn cid(&self) -> &Cid {
        &self.0
    }

    /// The sha2-256 digest the blob's bytes must hash to.
    pub fn digest(&self) -> &[u8; 32] {
        &self.0.digest
    }
}

impl fmt::Display for BlobCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl fmt::Debug for BlobCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobCid({})", self.canonical())
    }
}

/// A record CID: CIDv1, DAG-CBOR codec, sha2-256.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecordCid(Cid);

impl RecordCid {
    /// Parse any multibase spelling of a record CID.
    ///
    /// # Errors
    ///
    /// The CID is not a DAG-CBOR sha2-256 CIDv1.
    pub fn parse(text: &str) -> Result<Self, CidRefused> {
        parse_v1(text, CBOR_CODEC).map(Self)
    }

    /// The CID of a DAG-CBOR block.
    pub fn of_block(cbor: &[u8]) -> Self {
        Self(Cid::for_cbor(cbor))
    }

    /// The canonical text.
    pub fn canonical(&self) -> String {
        self.0.to_string_base32()
    }

    /// The parsed CID.
    pub fn cid(&self) -> &Cid {
        &self.0
    }
}

impl fmt::Display for RecordCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl fmt::Debug for RecordCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RecordCid({})", self.canonical())
    }
}

/// Canonicalize and deduplicate a list of blob CIDs, in canonical order.
///
/// # Errors
///
/// Any entry is not a blob CID. Nothing about which entry is returned.
pub fn canonical_blob_cids<'a>(
    texts: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<BlobCid>, CidRefused> {
    let mut out = texts
        .into_iter()
        .map(BlobCid::parse)
        .collect::<Result<Vec<_>, _>>()?;
    out.sort();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOB_B32: &str = "bafkreiggdriqhq73sja4t7ks3aczshuh5hx4jm56lh6rbb3dbrmwlrxpjq";

    /// Every multibase spelling is read, base2 (the longest) included; a
    /// text longer than that is refused before it is decoded.
    #[test]
    fn an_overlong_cid_is_refused_undecoded() {
        let cid = BlobCid::parse(BLOB_B32).unwrap();
        let base2 = multibase::encode(multibase::Base::Base2, cid.cid().to_bytes());
        assert_eq!(BlobCid::parse(&base2).unwrap(), cid);
        assert_eq!(canonical_text(&base2).as_deref(), Some(BLOB_B32));
        let huge = format!("z{}", "2".repeat(2_000_000));
        let t = std::time::Instant::now();
        assert_eq!(BlobCid::parse(&huge), Err(CidRefused::NotV1));
        assert_eq!(canonical_text(&huge), None);
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
    }

    fn base58btc(cid: &BlobCid) -> String {
        multibase::encode(multibase::Base::Base58Btc, cid.cid().to_bytes())
    }

    #[test]
    fn base32_and_base58btc_spellings_are_one_cid() {
        let b32 = BlobCid::parse(BLOB_B32).unwrap();
        let z = base58btc(&b32);
        assert!(z.starts_with('z'), "{z}");
        assert_ne!(z, BLOB_B32);
        let from_z = BlobCid::parse(&z).unwrap();
        assert_eq!(from_z, b32);
        assert_eq!(from_z.canonical(), BLOB_B32);
        // Upper-case base32 (multibase 'B') is the same CID too.
        let upper = format!("B{}", BLOB_B32[1..].to_ascii_uppercase());
        assert_eq!(BlobCid::parse(&upper).unwrap().canonical(), BLOB_B32);
    }

    #[test]
    fn lists_canonicalize_and_dedupe() {
        let b32 = BlobCid::parse(BLOB_B32).unwrap();
        let z = base58btc(&b32);
        let list = canonical_blob_cids([BLOB_B32, z.as_str(), BLOB_B32]).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].canonical(), BLOB_B32);
    }

    #[test]
    fn cidv0_is_refused() {
        // A real CIDv0 (sha2-256, dag-pb, base58btc with no multibase prefix).
        let v0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
        assert_eq!(BlobCid::parse(v0), Err(CidRefused::NotV1));
        assert_eq!(RecordCid::parse(v0), Err(CidRefused::NotV1));
    }

    #[test]
    fn wrong_codec_and_garbage_are_refused() {
        let record = "bafyreigyyom43xdqbfiynts3lbxstm6tfujv5hjwtwlsu55scocys7iwae";
        assert_eq!(BlobCid::parse(record), Err(CidRefused::Codec));
        assert!(RecordCid::parse(record).is_ok());
        assert_eq!(RecordCid::parse(BLOB_B32), Err(CidRefused::Codec));
        assert_eq!(BlobCid::parse("not a cid"), Err(CidRefused::NotV1));
        assert_eq!(BlobCid::parse(""), Err(CidRefused::NotV1));
        assert!(canonical_blob_cids([BLOB_B32, "bad"]).is_err());
    }

    /// One CID, minimal varints, sha2-256 of 32 bytes, nothing after: the
    /// canonical form, whatever multibase spelled it.
    #[test]
    fn canonical_text_takes_one_minimal_sha256_cid() {
        let cid = BlobCid::parse(BLOB_B32).unwrap();
        let bytes = cid.cid().to_bytes();
        assert_eq!(canonical_text(BLOB_B32).as_deref(), Some(BLOB_B32));
        assert_eq!(canonical_text(&base58btc(&cid)).as_deref(), Some(BLOB_B32));
        let enc = |b: &[u8]| multibase::encode(multibase::Base::Base32Lower, b);
        // Trailing bytes.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(canonical_text(&enc(&trailing)), None);
        // A non-minimal version varint (0x81 0x00 for 1).
        let mut padded = vec![0x81, 0x00];
        padded.extend_from_slice(&bytes[1..]);
        assert_eq!(canonical_text(&enc(&padded)), None);
        // Another hash code.
        let mut other = bytes.clone();
        other[2] = 0x13;
        assert_eq!(canonical_text(&enc(&other)), None);
        // A CIDv0 is its own canonical form.
        let v0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
        assert_eq!(canonical_text(v0).as_deref(), Some(v0));
        assert_eq!(canonical_text("not a cid"), None);
        assert!(BlobCid::parse_canonical(&enc(&trailing)).is_err());
        assert_eq!(BlobCid::parse_canonical(BLOB_B32).unwrap(), cid);
    }

    #[test]
    fn refusals_never_echo_the_cid() {
        let e = BlobCid::parse("bafyreigyyom43xdqbfiynts3lbxstm6tfujv5hjwtwlsu55scocys7iwae")
            .unwrap_err();
        assert!(!e.to_string().contains("bafy"));
        assert!(!format!("{e:?}").contains("bafy"));
    }

    #[test]
    fn digest_is_the_sha256() {
        let data = b"blob bytes";
        let cid = BlobCid::from_cid(&Cid::for_raw(data)).unwrap();
        assert_eq!(cid.digest(), &proto_blue::crypto::sha256(data));
    }
}
