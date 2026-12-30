//! Labels: emission, negation, signing and sequencing.
//!
//! **Signing.** A label is signed over the DAG-CBOR encoding of
//! `{ver: 1, src, uri, cid?, val, neg?, cts, exp?}`: `sig` is never part of
//! the signed bytes, `neg` is present only when true, and `cid` and `exp` only
//! when set (absent, never null). The bytes are SHA-256 hashed and signed
//! with RFC 6979 and low-S normalization, matching `@atproto/crypto` byte for
//! byte; the parity corpus in `tests/fixtures/signature-corpus/` pins it.
//!
//! **Storage.** The `label` table is append-only and written
//! only through this module's store, inside an event transaction holding
//! the chain-tip lock; see [`emit_for_event`], [`negate_active`],
//! [`active_rows`] and [`query_labels`].

pub mod holding;
pub mod identity;
pub mod keys;
pub mod sequencer;
#[cfg(test)]
mod sequencer_tests;
pub mod store;
#[cfg(test)]
mod store_tests;

pub use self::identity::{LabelerIdentity, LabelerKind, Labelers, RouteError};
pub use self::store::{
    CurrentLabel, LabelError, Labeler, QUERY_DEFAULT, QUERY_MAX, QueryLabels, QueryLabelsPage,
    StoredLabel, active_rows, current_labels, emit_for_event, emit_for_event_to, is_active,
    label_json, label_time, negate_active, query_labels, query_labels_json,
};

use std::collections::BTreeMap;

use proto_blue::crypto::{format_did_key, k256_compress_pubkey, parse_multikey, verify_signature};
use proto_blue::lex_data::LexValue;

use crate::auth::key::SigningKey;

/// A label: `com.atproto.label.defs#label`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// The label format version; always 1.
    pub ver: i64,
    /// The labeler's DID.
    pub src: String,
    /// The subject: an AT-URI, or a DID for an account.
    pub uri: String,
    /// The record version the label pins, if any.
    pub cid: Option<String>,
    /// The label value.
    pub val: String,
    /// A negation of an earlier label.
    pub neg: bool,
    /// The creation time, as the exact signed string.
    pub cts: String,
    /// The expiry, as the exact signed string.
    pub exp: Option<String>,
    /// The raw 64-byte `(r, s)` signature, once signed.
    pub sig: Option<[u8; 64]>,
}

/// A label signing or verification failure.
#[derive(Debug, thiserror::Error)]
pub enum LabelSignError {
    /// The label could not be DAG-CBOR encoded.
    #[error("label could not be encoded")]
    Encode,
    /// The label has no signature to verify or send.
    #[error("label is not signed")]
    Unsigned,
    /// The public key is not a secp256k1 multikey.
    #[error("not a secp256k1 label key")]
    BadKey,
    /// The signature does not verify (high-S included).
    #[error("label signature does not verify")]
    BadSignature,
}

/// The map that is encoded for signing: every rule in the module docs.
fn signing_map(label: &Label) -> BTreeMap<String, LexValue> {
    let mut m = BTreeMap::new();
    m.insert("ver".to_owned(), LexValue::Integer(label.ver));
    m.insert("src".to_owned(), LexValue::String(label.src.clone()));
    m.insert("uri".to_owned(), LexValue::String(label.uri.clone()));
    if let Some(cid) = &label.cid {
        m.insert("cid".to_owned(), LexValue::String(cid.clone()));
    }
    m.insert("val".to_owned(), LexValue::String(label.val.clone()));
    if label.neg {
        m.insert("neg".to_owned(), LexValue::Bool(true));
    }
    m.insert("cts".to_owned(), LexValue::String(label.cts.clone()));
    if let Some(exp) = &label.exp {
        m.insert("exp".to_owned(), LexValue::String(exp.clone()));
    }
    m
}

/// The exact bytes a label's signature covers: its DAG-CBOR without `sig`.
///
/// # Errors
///
/// The encoder refused the value.
pub fn canonical_bytes(label: &Label) -> Result<Vec<u8>, LabelSignError> {
    proto_blue::lex_cbor::encode(&LexValue::Map(signing_map(label)))
        .map_err(|_| LabelSignError::Encode)
}

/// The wire value of a signed label: the signed fields plus `sig` as bytes
/// (for `subscribeLabels` frames).
///
/// # Errors
///
/// The label is unsigned.
pub fn wire_value(label: &Label) -> Result<LexValue, LabelSignError> {
    let sig = label.sig.ok_or(LabelSignError::Unsigned)?;
    let mut m = signing_map(label);
    m.insert("sig".to_owned(), LexValue::Bytes(sig.to_vec()));
    Ok(LexValue::Map(m))
}

/// Sign `label` (its `sig` is ignored) and return the signature.
///
/// # Errors
///
/// The label could not be encoded.
pub fn sign_label(key: &SigningKey, label: &Label) -> Result<[u8; 64], LabelSignError> {
    Ok(key.sign(&canonical_bytes(label)?))
}

/// Verify `label.sig` against the `#atproto_label` multikey
/// `public_key_multibase`. High-S signatures are refused.
///
/// # Errors
///
/// The label is unsigned, the key is not secp256k1, or the signature does
/// not verify.
pub fn verify_label(public_key_multibase: &str, label: &Label) -> Result<(), LabelSignError> {
    let sig = label.sig.ok_or(LabelSignError::Unsigned)?;
    if public_key_multibase.len() > crate::clients::did::MAX_MULTIKEY_BYTES {
        return Err(LabelSignError::BadKey);
    }
    let parsed = parse_multikey(public_key_multibase).map_err(|_| LabelSignError::BadKey)?;
    if parsed.jwt_alg != "ES256K" {
        return Err(LabelSignError::BadKey);
    }
    let compressed = k256_compress_pubkey(&parsed.key_bytes).map_err(|_| LabelSignError::BadKey)?;
    let did = format_did_key("ES256K", &compressed);
    match verify_signature(&did, &canonical_bytes(label)?, &sig, false) {
        Ok(true) => Ok(()),
        _ => Err(LabelSignError::BadSignature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label() -> Label {
        Label {
            ver: 1,
            src: "did:plc:testzaaaaaaaaaaaaaaaaaaa".to_owned(),
            uri: "at://did:plc:subjectzaaaaaaaaaaaaaaaa/app.bsky.feed.post/abc123".to_owned(),
            cid: None,
            val: "spam".to_owned(),
            neg: false,
            cts: "2026-04-22T12:00:00.000Z".to_owned(),
            exp: None,
            sig: None,
        }
    }

    #[test]
    fn the_signed_bytes_never_hold_sig_or_a_false_neg() {
        let mut signed = label();
        signed.sig = Some([0u8; 64]);
        let a = canonical_bytes(&label()).unwrap();
        assert_eq!(a, canonical_bytes(&signed).unwrap());
        assert!(!a.windows(3).any(|w| w == b"neg"));
        let mut neg = label();
        neg.neg = true;
        assert!(
            canonical_bytes(&neg)
                .unwrap()
                .windows(3)
                .any(|w| w == b"neg")
        );
    }

    #[test]
    fn the_wire_value_carries_sig_and_the_signed_bytes_do_not() {
        let marker = [0xCD; 64];
        let mut l = label();
        l.sig = Some(marker);
        let wire = proto_blue::lex_cbor::encode(&wire_value(&l).unwrap()).unwrap();
        assert!(wire.windows(64).any(|w| w == marker));
        assert!(
            !canonical_bytes(&l)
                .unwrap()
                .windows(64)
                .any(|w| w == marker)
        );
        assert!(matches!(
            wire_value(&label()).unwrap_err(),
            LabelSignError::Unsigned
        ));
    }

    #[test]
    fn sign_then_verify_and_a_changed_label_fails() {
        let key = SigningKey::from_bytes([0x42; 32]);
        let mut l = label();
        l.sig = Some(sign_label(&key, &l).unwrap());
        verify_label(&key.public_multibase(), &l).unwrap();
        l.val = "other".to_owned();
        assert!(matches!(
            verify_label(&key.public_multibase(), &l).unwrap_err(),
            LabelSignError::BadSignature
        ));
    }

    #[test]
    fn a_high_s_signature_is_refused() {
        let key = SigningKey::from_bytes([0x42; 32]);
        let mut l = label();
        let low = sign_label(&key, &l).unwrap();
        // s' = n - s is the other valid-looking signature (high S).
        const N: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
            0xD0, 0x36, 0x41, 0x41,
        ];
        let mut high = low;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(N[i]) - i16::from(low[32 + i]) - borrow;
            borrow = i16::from(d < 0);
            high[32 + i] = (d + if d < 0 { 256 } else { 0 }) as u8;
        }
        assert_ne!(high, low);
        l.sig = Some(low);
        verify_label(&key.public_multibase(), &l).unwrap();
        l.sig = Some(high);
        assert!(matches!(
            verify_label(&key.public_multibase(), &l).unwrap_err(),
            LabelSignError::BadSignature
        ));
    }

    #[test]
    fn a_p256_key_is_not_a_label_key() {
        let p256 = proto_blue::crypto::P256Keypair::generate();
        use proto_blue::crypto::Keypair as _;
        let multibase = proto_blue::crypto::format_multikey("ES256", &p256.public_key_compressed());
        let mut l = label();
        l.sig = Some([1; 64]);
        assert!(matches!(
            verify_label(&multibase, &l).unwrap_err(),
            LabelSignError::BadKey
        ));
    }
}
