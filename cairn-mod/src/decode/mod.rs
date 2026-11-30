//! The decode boundary. The only module
//! allowed to decode kryphocron content; clippy's `disallowed-methods` and
//! `disallowed-types` (`clippy.toml`) forbid the codec everywhere else, and
//! the `#[expect]` for them appears only here.
//!
//! A kryphocron post is decoded wherever cairn shows a version it captured:
//! the screens call [`decode`] on the stored block as they render, so the
//! decoded content is never stored, logged or traced, and a purge of
//! the stored block leaves nothing decoded behind.
//!
//! - [`Registry`]: decoders keyed exactly by `encodedContentCodec`; it
//!   registers `laquna/0.2` with a 1,000,000-byte decoded-length bound. Each
//!   entry has a [`KeySource`] slot, unused by laquna. [`registry`] is the
//!   process's one registry.
//! - [`decode`]: the decode steps for one stored version, returning the
//!   gated fields for rendering, the context references and the held blob
//!   refs ([`Decoded`]). Nothing it returns or fails with prints content:
//!   [`Decoded`]'s `Debug` is redacted and [`DecodeError`] carries only
//!   cairn-written text.
#![expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "the decode boundary"
)]

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use kryphocron::codec::laquna::Codec as Laquna;
use kryphocron::{
    CodecId, ContentCodec, DecodeContext, EncodedRecord, RotationGenerationMark, TraceId,
};
use proto_blue::lex_data::LexValue;
use proto_blue::syntax::{AtUri, Did, Nsid, RecordKey};
use serde_json::Value;

use crate::model::record::{ENCODED_CONTENT, blob_cids, decode_block, value_to_json};

#[cfg(test)]
mod tests;

/// The lexicon's `maxLength` for `encodedContent`, and laquna's decoded
/// bound.
pub const MAX_ENCODED_LEN: usize = 1_000_000;
/// The codec deadline.
pub const DECODE_DEADLINE: Duration = Duration::from_secs(5);
/// The content-form marker byte.
pub const CONTENT_FORM_MARKER: u8 = 0xFF;

/// The process's decoder registry ([`Registry::standard`]), built once.
pub fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(Registry::standard)
}

/// Key material for an encrypting codec (none for laquna). cairn's own
/// type: kryphocron's codec API has no key concept.
pub trait KeySource: Send + Sync {}

/// One registered decoder.
#[derive(Clone)]
pub struct Decoder {
    codec: Arc<dyn ContentCodec>,
    key: Option<Arc<dyn KeySource>>,
}

impl Decoder {
    /// The key-material slot.
    pub fn key(&self) -> Option<&Arc<dyn KeySource>> {
        self.key.as_ref()
    }
}

/// Decoders keyed exactly by `encodedContentCodec`.
#[derive(Clone, Default)]
pub struct Registry {
    decoders: HashMap<String, Decoder>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ids: Vec<&String> = self.decoders.keys().collect();
        ids.sort();
        f.debug_struct("Registry").field("codecs", &ids).finish()
    }
}

impl Registry {
    /// The registry: `laquna/0.2` with
    /// `with_max_decoded_len(1_000_000)`.
    pub fn standard() -> Self {
        let mut r = Self::default();
        r.register(
            Arc::new(Laquna::default().with_max_decoded_len(MAX_ENCODED_LEN)),
            None,
        );
        r
    }

    /// Register `codec` under its own id.
    pub fn register(&mut self, codec: Arc<dyn ContentCodec>, key: Option<Arc<dyn KeySource>>) {
        let id = codec.codec_id().as_str().to_owned();
        self.decoders.insert(id, Decoder { codec, key });
    }

    /// The decoder for an exact codec id.
    pub fn get(&self, codec: &str) -> Option<&Decoder> {
        self.decoders.get(codec)
    }
}

/// The record's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// `text` and no `encodedContent`: nothing to decode.
    Text,
    /// Encoded, with a text-form payload.
    EncodedText,
    /// Encoded, with a content-form payload (`0xFF` + JSON).
    EncodedContent,
}

/// What [`decode`] returns for rendering. Its `Debug` prints nothing of the
/// content.
#[derive(Clone, PartialEq)]
pub struct Decoded {
    /// The shape.
    pub form: Form,
    /// The text.
    pub text: Option<String>,
    /// The merged facets.
    pub facets: Option<Value>,
    /// The merged embed.
    pub embed: Option<Value>,
    /// Payload fields dropped for their type (`"facets"`, `"embed"`).
    pub dropped: Vec<&'static str>,
    /// The re-derived clear fields disagree with the record's (content form
    /// only).
    pub clear_mismatch: bool,
    /// The quote reference the server check accepts: the clear `quote`'s
    /// URI, else the record-level `embed`'s record URI.
    pub quote_ref: Option<String>,
    /// A quote that appears only in the decoded payload's `embed`.
    pub payload_quote: Option<String>,
    /// Every blob CID held in the stored value outside `encodedContent`.
    pub held_blobs: Vec<String>,
}

impl std::fmt::Debug for Decoded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoded")
            .field("form", &self.form)
            .field("dropped", &self.dropped)
            .field("clear_mismatch", &self.clear_mismatch)
            .finish_non_exhaustive()
    }
}

/// Why a decode produced no content. Carries no content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The stored block is not a record value.
    #[error("the stored version is not a record")]
    BadRecord,
    /// `encodedContentCodec` / `encodedContentGeneration` do not construct.
    #[error("malformed codec metadata")]
    MalformedCodecMetadata,
    /// No decoder for the codec.
    #[error("codec not installed: {codec} (generation {generation:?})")]
    CodecNotInstalled {
        /// The record's codec id.
        codec: String,
        /// Its generation mark.
        generation: Option<String>,
    },
    /// `encodedContent` over 1,000,000 bytes.
    #[error("encoded content over the limit")]
    TooLong,
    /// The codec failed (wrong identity, corruption, over the decoded
    /// bound); shown as a decode failure, never retried.
    #[error("decode failed")]
    DecodeFailed,
    /// The 5 s deadline passed.
    #[error("decode deadline exceeded")]
    Deadline,
    /// The payload is neither form (text not UTF-8, not an object, `text`
    /// not a string).
    #[error("the decoded payload is not a post payload")]
    BadPayload,
}

fn field<'a>(m: &'a std::collections::BTreeMap<String, LexValue>, k: &str) -> Option<&'a LexValue> {
    m.get(k).filter(|v| !matches!(v, LexValue::Null))
}

fn string_field(m: &std::collections::BTreeMap<String, LexValue>, k: &str) -> Option<String> {
    match field(m, k)? {
        LexValue::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn json_field(m: &std::collections::BTreeMap<String, LexValue>, k: &str) -> Option<Value> {
    field(m, k).map(value_to_json)
}

fn quote_uri(embed: Option<&Value>) -> Option<String> {
    let q = kryphocron::post_content::derive_clear_fields(None, embed).quote?;
    q.get("uri")?.as_str().map(str::to_owned)
}

/// A payload field: absent (missing or null), kept, or dropped for its type.
enum PayloadField {
    Absent,
    Kept(Value),
    Dropped(Value),
}

fn payload_field(
    obj: &serde_json::Map<String, Value>,
    k: &str,
    ok: fn(&Value) -> bool,
) -> PayloadField {
    match obj.get(k) {
        None | Some(Value::Null) => PayloadField::Absent,
        Some(v) if ok(v) => PayloadField::Kept(v.clone()),
        Some(v) => PayloadField::Dropped(v.clone()),
    }
}

/// Decode a stored version of `uri` whose DAG-CBOR block is `value_cbor`.
///
/// # Errors
///
/// [`DecodeError`]; none carries content.
pub async fn decode(
    registry: &Registry,
    uri: &str,
    value_cbor: &[u8],
) -> Result<Decoded, DecodeError> {
    let value = decode_block(value_cbor).map_err(|_| DecodeError::BadRecord)?;
    let LexValue::Map(rec) = &value else {
        return Err(DecodeError::BadRecord);
    };
    let held_blobs: Vec<String> = blob_cids(&value).iter().map(|c| c.canonical()).collect();
    let record_facets = json_field(rec, "facets");
    let record_embed = json_field(rec, "embed");
    // The accepted quote reference: the clear `quote` decides when present.
    let quote_ref = match field(rec, "quote") {
        Some(q) => value_to_json(q)
            .get("uri")
            .and_then(Value::as_str)
            .map(str::to_owned),
        None => quote_uri(record_embed.as_ref()),
    };

    // Step 1: text form.
    let encoded = match field(rec, ENCODED_CONTENT) {
        Some(LexValue::Bytes(b)) => b,
        Some(_) => return Err(DecodeError::BadRecord),
        None => {
            return Ok(Decoded {
                form: Form::Text,
                text: string_field(rec, "text"),
                facets: record_facets,
                embed: record_embed,
                dropped: Vec::new(),
                clear_mismatch: false,
                quote_ref,
                payload_quote: None,
                held_blobs,
            });
        }
    };

    // Step 2: codec metadata.
    let codec_text =
        string_field(rec, "encodedContentCodec").ok_or(DecodeError::MalformedCodecMetadata)?;
    let generation_text = match field(rec, "encodedContentGeneration") {
        None => None,
        Some(LexValue::String(s)) => Some(s.clone()),
        Some(_) => return Err(DecodeError::MalformedCodecMetadata),
    };
    let codec_id =
        CodecId::new(codec_text.clone()).map_err(|_| DecodeError::MalformedCodecMetadata)?;
    let generation = generation_text
        .clone()
        .map(RotationGenerationMark::new)
        .transpose()
        .map_err(|_| DecodeError::MalformedCodecMetadata)?;

    // Step 3: lookup.
    let decoder = registry
        .get(codec_id.as_str())
        .ok_or(DecodeError::CodecNotInstalled {
            codec: codec_text,
            generation: generation_text,
        })?;
    if encoded.len() > MAX_ENCODED_LEN {
        return Err(DecodeError::TooLong);
    }

    // Step 4: the record and its context, from the subject's at-URI.
    let at = AtUri::new(uri).map_err(|_| DecodeError::BadRecord)?;
    let originator = Did::new(at.authority()).map_err(|_| DecodeError::BadRecord)?;
    let nsid = Nsid::new(at.collection().ok_or(DecodeError::BadRecord)?)
        .map_err(|_| DecodeError::BadRecord)?;
    let rkey = RecordKey::new(at.rkey().ok_or(DecodeError::BadRecord)?)
        .map_err(|_| DecodeError::BadRecord)?;
    let audience = match string_field(rec, "audienceList") {
        // An audience that does not parse decodes as a mismatch would.
        Some(a) => Some(AtUri::new(&a).map_err(|_| DecodeError::DecodeFailed)?),
        None => None,
    };
    let record = EncodedRecord::new(codec_id, encoded.clone(), generation);
    let ctx = DecodeContext::new(
        nsid,
        rkey,
        originator,
        audience,
        TraceId::from_bytes([0u8; 16]),
        Default::default(),
    );

    // Step 5: decode, 5 s.
    let deadline = std::time::Instant::now() + DECODE_DEADLINE;
    let payload = match tokio::time::timeout(
        DECODE_DEADLINE,
        decoder.codec.decode(&record, &ctx, deadline),
    )
    .await
    {
        Err(_) => return Err(DecodeError::Deadline),
        Ok(Err(e)) if e.class() == kryphocron::CodecErrorClass::DeadlineExceeded => {
            return Err(DecodeError::Deadline);
        }
        Ok(Err(_)) => return Err(DecodeError::DecodeFailed),
        Ok(Ok(p)) => p,
    };

    // Step 6: the payload, field by field.
    let Some(json) = payload.strip_prefix(&[CONTENT_FORM_MARKER]) else {
        let text = String::from_utf8(payload).map_err(|_| DecodeError::BadPayload)?;
        // A text-form payload has no keys: facets and embed are the
        // record's, and there is nothing to compare (step 7).
        return Ok(Decoded {
            form: Form::EncodedText,
            text: Some(text),
            facets: record_facets,
            embed: record_embed,
            dropped: Vec::new(),
            clear_mismatch: false,
            quote_ref,
            payload_quote: None,
            held_blobs,
        });
    };
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(json) else {
        return Err(DecodeError::BadPayload);
    };
    let Some(Value::String(text)) = obj.get("text") else {
        return Err(DecodeError::BadPayload);
    };
    let facets = payload_field(&obj, "facets", Value::is_array);
    let embed = payload_field(&obj, "embed", Value::is_object);
    let mut dropped = Vec::new();
    // Shown: payload value if kept; nothing if dropped; record's if absent.
    // Writer's: payload value if present (kept or dropped); record's if absent.
    let (shown_facets, writer_facets) = match facets {
        PayloadField::Absent => (record_facets.clone(), record_facets.clone()),
        PayloadField::Kept(v) => (Some(v.clone()), Some(v)),
        PayloadField::Dropped(v) => {
            dropped.push("facets");
            (None, Some(v))
        }
    };
    let (shown_embed, writer_embed) = match embed {
        PayloadField::Absent => (record_embed.clone(), record_embed.clone()),
        PayloadField::Kept(v) => (Some(v.clone()), Some(v)),
        PayloadField::Dropped(v) => {
            dropped.push("embed");
            (None, Some(v))
        }
    };

    // Step 7: re-derive the clear fields and compare with what the record
    // asserts (each dedicated field if carried, else derived from the
    // record-level facets and embed).
    let derived = kryphocron::post_content::derive_clear_fields(
        writer_facets.as_ref(),
        writer_embed.as_ref(),
    );
    let from_record = kryphocron::post_content::derive_clear_fields(
        record_facets.as_ref(),
        record_embed.as_ref(),
    );
    let asserted_blobs = match json_field(rec, "embedBlobs") {
        Some(Value::Array(a)) => a,
        Some(other) => vec![other],
        None => from_record.embed_blobs.clone(),
    };
    let asserted_mentions: Vec<Value> = match json_field(rec, "mentionDids") {
        Some(Value::Array(a)) => a,
        Some(other) => vec![other],
        None => from_record
            .mention_dids
            .iter()
            .cloned()
            .map(Value::String)
            .collect(),
    };
    let asserted_quote = json_field(rec, "quote").or(from_record.quote.clone());
    let asserted_media: Vec<Value> = match json_field(rec, "mediaKinds") {
        Some(Value::Array(a)) => a,
        Some(other) => vec![other],
        None => from_record
            .media_kinds
            .iter()
            .map(|k| Value::String((*k).to_owned()))
            .collect(),
    };
    let derived_mentions: Vec<Value> = derived
        .mention_dids
        .iter()
        .cloned()
        .map(Value::String)
        .collect();
    let derived_media: Vec<Value> = derived
        .media_kinds
        .iter()
        .map(|k| Value::String((*k).to_owned()))
        .collect();
    let clear_mismatch = derived.embed_blobs != asserted_blobs
        || derived_mentions != asserted_mentions
        || derived.quote != asserted_quote
        || derived_media != asserted_media;

    let payload_quote = match &shown_embed {
        Some(e) if matches!(obj.get("embed"), Some(Value::Object(_))) => {
            quote_uri(Some(e)).filter(|q| Some(q) != quote_ref.as_ref())
        }
        _ => None,
    };

    Ok(Decoded {
        form: Form::EncodedContent,
        text: Some(text.clone()),
        facets: shown_facets,
        embed: shown_embed,
        dropped,
        clear_mismatch,
        quote_ref,
        payload_quote,
        held_blobs,
    })
}
