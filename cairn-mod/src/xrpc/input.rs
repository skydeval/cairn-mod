//! XRPC input bodies: a size limit per route and value-free errors.
//!
//! **No validation error echoes the offending value.** A rule URL, a comment
//! or any other caller string in a malformed request must reach neither the
//! response nor a log. `serde_json`'s error text often quotes what it could
//! not read (`invalid type: string "…", expected …`, `unknown variant
//! `…``), so it is never returned or logged. [`parse_json`] answers every
//! failure with `400 InvalidRequest` and a message built only from the
//! failure's **path** in the input (`rules[3].url`) and fixed words
//! (`expected a string`), as Ozone's lexicon errors are. Every handler that
//! reads a JSON body goes through it; the messages a handler builds itself
//! name fields, never values.
//!
//! **Body limits.** [`read_json`] refuses a body over the route's limit with
//! `413 PayloadTooLarge` before parsing. A route whose limit is above axum's
//! default buffer limit (2 MB) must also raise that limit with
//! [`route_body_limit`]; a body over it is refused by axum with its own
//! `413`, which quotes nothing.

use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use serde_path_to_error::Segment;

use crate::error::XrpcError;

#[cfg(test)]
mod tests;

/// Ozone's server-wide JSON body limit: 100 KiB.
pub const DEFAULT_JSON_LIMIT: usize = 100 * 1024;

/// `tools.ozone.safelink.syncSource`'s body limit: 5 MiB.
pub const SYNC_SOURCE_JSON_LIMIT: usize = 5 * 1024 * 1024;

/// The longest map key shown in a path; a longer one is shown as `?`.
const MAX_KEY_IN_PATH: usize = 64;

/// The axum buffer limit for a route whose [`read_json`] limit is `limit`:
/// one byte above it, so a body of `limit + 1` bytes still reaches
/// [`read_json`] and gets the XRPC `413`.
pub fn route_body_limit(limit: usize) -> DefaultBodyLimit {
    DefaultBodyLimit::max(limit.saturating_add(1))
}

/// `413 PayloadTooLarge`.
pub fn payload_too_large() -> XrpcError {
    XrpcError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "PayloadTooLarge",
        Some("request body too large"),
    )
}

/// Parse a JSON body of at most `limit` bytes.
///
/// # Errors
///
/// `413 PayloadTooLarge` over the limit; otherwise as [`parse_json`].
pub fn read_json<T: DeserializeOwned>(body: &[u8], limit: usize) -> Result<T, XrpcError> {
    if body.len() > limit {
        return Err(payload_too_large());
    }
    parse_json(body)
}

/// Parse a JSON body into `T`.
///
/// # Errors
///
/// `400 InvalidRequest` whose message is the failure's path and a fixed
/// description, never any part of the input's values.
pub fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T, XrpcError> {
    let mut de = serde_json::Deserializer::from_slice(body);
    let parsed: Result<T, _> = serde_path_to_error::deserialize(&mut de);
    let value = parsed.map_err(|e| {
        let path = render_path(e.path());
        let inner = e.into_inner();
        XrpcError::invalid_request(message(&path, &inner))
    })?;
    // Trailing characters after the value.
    de.end()
        .map_err(|_| XrpcError::invalid_request("Input must be a JSON object"))?;
    Ok(value)
}

/// The first field of `o` that is not in `known`, for a method that refuses
/// one rather than do less than it was asked; `$type` is always allowed. A
/// name that is long or not plain is given as `?`.
pub fn unknown_field<'a>(o: &'a Map<String, Value>, known: &[&str]) -> Option<&'a str> {
    let k = o
        .keys()
        .find(|k| *k != "$type" && !known.contains(&k.as_str()))?;
    Some(if is_plain_key(k) { k } else { "?" })
}

/// [`read_json`] for a method that refuses a field not in `known`.
///
/// # Errors
///
/// As [`read_json`], or `400 InvalidRequest` naming the field.
pub fn read_known<T: DeserializeOwned>(
    body: &[u8],
    limit: usize,
    known: &[&str],
) -> Result<T, XrpcError> {
    let input = read_json(body, limit)?;
    let o: Map<String, Value> = parse_json(body)?;
    match unknown_field(&o, known) {
        None => Ok(input),
        Some(k) => Err(XrpcError::invalid_request(format!(
            "Input: unknown field {k}"
        ))),
    }
}

/// The value-free message for a deserialization failure at `path`.
fn message(path: &str, e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    match e.classify() {
        Category::Syntax | Category::Eof | Category::Io => "Input must be a JSON object".to_owned(),
        Category::Data => {
            let what = describe_data_error(&e.to_string());
            if path.is_empty() {
                format!("Input: {what}")
            } else {
                format!("Input/{path}: {what}")
            }
        }
    }
}

/// A fixed description of a serde data error. Only text that comes from
/// cairn's own types is kept: a missing field's name and the "expected" part
/// of a type error (the target type's description). Everything that can
/// carry input (the unexpected value, an unknown variant or field) is
/// dropped.
fn describe_data_error(text: &str) -> String {
    // serde_json appends " at line L column C"; drop it.
    let text = text.rsplit_once(" at line ").map_or(text, |(t, _)| t);
    if let Some(rest) = text.strip_prefix("missing field `") {
        if let Some(name) = rest.strip_suffix('`').filter(|n| is_plain_key(n)) {
            return format!("missing required field {name}");
        }
        return "missing a required field".to_owned();
    }
    if text.starts_with("invalid type:") || text.starts_with("invalid value:") {
        return match text.rsplit_once(", expected ") {
            Some((_, expected)) if is_fixed_description(expected) => {
                format!("expected {expected}")
            }
            _ => "invalid value".to_owned(),
        };
    }
    if text.starts_with("invalid length") {
        return "invalid length".to_owned();
    }
    if text.starts_with("unknown variant") {
        return "unknown value".to_owned();
    }
    if text.starts_with("unknown field") {
        return "unknown field".to_owned();
    }
    if text.starts_with("duplicate field") {
        return "duplicate field".to_owned();
    }
    "invalid value".to_owned()
}

/// A type description fit to show: short, with no quote, backtick or
/// newline (descriptions come from cairn's types; this is a backstop).
fn is_fixed_description(s: &str) -> bool {
    s.len() <= 64
        && !s
            .chars()
            .any(|c| matches!(c, '"' | '`' | '\'' | '\n' | '\r'))
}

/// A map key shown in a path: a short identifier, as cairn's input field
/// names are. Input types never use caller-keyed typed maps (free-form
/// objects are `serde_json::Value`, which cannot fail), so a key in an error
/// path is a field name; anything else is shown as `?`.
fn is_plain_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= MAX_KEY_IN_PATH
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
}

/// `rules[3].url`-style rendering.
fn render_path(path: &serde_path_to_error::Path) -> String {
    let mut out = String::new();
    for seg in path.iter() {
        match seg {
            Segment::Seq { index } => out.push_str(&format!("[{index}]")),
            Segment::Map { key } | Segment::Enum { variant: key } => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(if is_plain_key(key) { key } else { "?" });
            }
            Segment::Unknown => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push('?');
            }
        }
    }
    out
}
