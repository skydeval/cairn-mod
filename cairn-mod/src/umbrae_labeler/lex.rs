//! Lexicon JSON to Umbrae's data model (`umbrae_core::drisl::Value`): the
//! one converter every Umbrae record goes through before it is checked and
//! its CID taken.
//!
//! As lexicon JSON defines them: `{"$bytes": "<base64>"}` is a byte string,
//! `{"$link": "<cid>"}` a CID link, and a blob is an ordinary object whose
//! `ref` is such a link. The atproto data model has no floats, so a number
//! that is not an integer is refused, as is an object that carries `$bytes`
//! or `$link` beside other keys.

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde_json::Value as Json;
use umbrae_core::cid::Cid;
use umbrae_core::drisl::Value;

/// Standard base64, with or without padding.
const B64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Why a lexicon JSON value has no data-model form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LexError {
    /// A number that is not an integer in the 64-bit signed range.
    #[error("a number is not a 64-bit integer")]
    Number,
    /// A `$bytes` value that is not base64 text.
    #[error("a $bytes value is not base64")]
    Bytes,
    /// A `$link` value that is not a CID.
    #[error("a $link value is not a CID")]
    Link,
    /// `$bytes` or `$link` beside other keys.
    #[error("$bytes and $link stand alone in their object")]
    Mixed,
}

/// `v` as a data-model value.
///
/// # Errors
///
/// [`LexError`] for a float or out-of-range number, a malformed `$bytes`
/// or `$link`, or one of them beside other keys.
pub fn to_drisl(v: &Json) -> Result<Value, LexError> {
    Ok(match v {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Number(n) => Value::Integer(n.as_i64().ok_or(LexError::Number)?),
        Json::String(s) => Value::Text(s.clone()),
        Json::Array(a) => Value::Array(a.iter().map(to_drisl).collect::<Result<_, _>>()?),
        Json::Object(o) => {
            let special = o.contains_key("$bytes") || o.contains_key("$link");
            if special && o.len() != 1 {
                return Err(LexError::Mixed);
            }
            if let Some(b) = o.get("$bytes") {
                let text = b.as_str().ok_or(LexError::Bytes)?;
                return B64
                    .decode(text)
                    .map(Value::Bytes)
                    .map_err(|_| LexError::Bytes);
            }
            if let Some(l) = o.get("$link") {
                let text = l
                    .as_str()
                    .filter(|t| t.len() <= crate::model::cid::MAX_CID_TEXT)
                    .ok_or(LexError::Link)?;
                return Cid::parse(text)
                    .map(Value::Link)
                    .map_err(|_| LexError::Link);
            }
            Value::Map(
                o.iter()
                    .map(|(k, v)| Ok((k.clone(), to_drisl(v)?)))
                    .collect::<Result<_, LexError>>()?,
            )
        }
    })
}
