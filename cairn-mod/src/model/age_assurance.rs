//! Age assurance: Ozone's three account events, their fields, the salted
//! detail row and the purge.
//!
//! - `ageAssuranceEvent` (the user flow's own, written by an outside caller)
//!   carries `status`, `createdAt`, `attemptId`, `access` and the IPs and user
//!   agents of the flow ([`Attempt`]). Those fields are **not** in the
//!   event's `meta`: they go to `age_assurance_detail` with a fresh 32-byte
//!   salt, and the event carries only `detail_commitment =
//!   sha256(salt || dag_cbor(payload))` ([`commitment`]), which the audit
//!   chain hashes. `countryCode` and `regionCode` are not stored, as Ozone
//!   drops them.
//! - `ageAssuranceOverrideEvent` (moderator) keeps its `status` and `access`
//!   in `meta`, as Ozone stores them ([`Override`]).
//! - `ageAssurancePurgeEvent` (moderator), in its own transaction, deletes
//!   every detail row of the DID **on the event's labeler** (payload and
//!   salt) and sets `detail_purged_by` on those events ([`purge`]). The
//!   chained rows stay, so the chain still verifies, and with the salt gone
//!   the commitment cannot be tested against a guessed IP. Another
//!   labeler's details of the same account are its own team's to purge.
//!
//! The fold is Ozone's ([`fold_state`]): an attempt sets the state and
//! `user` unless the state was set by `admin` and is not `reset`; an
//! override sets the state and `admin`; a purge sets `unknown` and no
//! setter. States are open: any string is stored (at most
//! [`MAX_STATE_BYTES`], cut at a character boundary); the UI names the five
//! of [`STATES`] and shows any other as it is.
//!
//! Purged attempts are left out of `queryEvents`, `getEvent` and the account
//! timeline, as Ozone holds no row after its purge; cairn's own screens show
//! them as purged.

use chrono::DateTime;
use serde_json::{Map, Value};
use sqlx::PgConnection;

use crate::error::XrpcError;

/// The states the UI names.
pub const STATES: [&str; 5] = ["unknown", "pending", "assured", "reset", "blocked"];
/// The statuses an override offers (the lexicon's known values).
pub const OVERRIDE_STATUSES: [&str; 3] = ["assured", "reset", "blocked"];
/// The access levels the UI offers (the lexicon's known values).
pub const ACCESS: [&str; 4] = ["unknown", "none", "safe", "full"];
/// A stored state's or setter's bound in bytes.
pub const MAX_STATE_BYTES: usize = 64;
/// `age_assurance_updated_by` of a user's attempt.
pub const BY_USER: &str = "user";
/// `age_assurance_updated_by` of a moderator's override.
pub const BY_ADMIN: &str = "admin";
/// The state an override names to hand the state back to the user flow.
pub const RESET: &str = "reset";
/// The state after a purge.
pub const UNKNOWN: &str = "unknown";

/// The refusal of an age-assurance event on anything but an account
/// (Ozone's text).
pub const INVALID_SUBJECT: &str = "Invalid subject type";

/// An `ageAssuranceEvent`'s fields, every one of which goes to the detail
/// row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attempt {
    /// `status`.
    pub status: String,
    /// `createdAt`, as sent.
    pub created_at: String,
    /// `attemptId`.
    pub attempt_id: String,
    /// `access`.
    pub access: Option<String>,
    /// `initIp`.
    pub init_ip: Option<String>,
    /// `initUa`.
    pub init_ua: Option<String>,
    /// `completeIp`.
    pub complete_ip: Option<String>,
    /// `completeUa`.
    pub complete_ua: Option<String>,
}

impl Attempt {
    /// The stored payload, keyed as Ozone keys `meta`: `status` and
    /// `createdAt` always, every other field only when non-empty. All
    /// values are strings.
    pub fn payload(&self) -> Value {
        let mut m = Map::new();
        m.insert("status".into(), Value::String(self.status.clone()));
        m.insert("createdAt".into(), Value::String(self.created_at.clone()));
        let mut put = |k: &str, v: Option<&str>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                m.insert(k.into(), Value::String(v.to_owned()));
            }
        };
        put("attemptId", Some(&self.attempt_id));
        put("access", self.access.as_deref());
        put("initIp", self.init_ip.as_deref());
        put("initUa", self.init_ua.as_deref());
        put("completeIp", self.complete_ip.as_deref());
        put("completeUa", self.complete_ua.as_deref());
        Value::Object(m)
    }

    /// An attempt read back from a stored payload.
    pub fn from_payload(v: &Value) -> Self {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        Self {
            status: s("status").unwrap_or_default(),
            created_at: s("createdAt").unwrap_or_default(),
            attempt_id: s("attemptId").unwrap_or_default(),
            access: s("access"),
            init_ip: s("initIp"),
            init_ua: s("initUa"),
            complete_ip: s("completeIp"),
            complete_ua: s("completeUa"),
        }
    }

    /// The checks the lexicon makes and the store needs: `createdAt` a
    /// datetime, no U+0000 in any field. Each refusal names the field,
    /// never its value.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn check(&self) -> Result<(), XrpcError> {
        if DateTime::parse_from_rfc3339(&self.created_at).is_err() {
            return Err(XrpcError::invalid_request("createdAt must be a datetime"));
        }
        for (k, v) in [
            ("status", Some(self.status.as_str())),
            ("createdAt", Some(self.created_at.as_str())),
            ("attemptId", Some(self.attempt_id.as_str())),
            ("access", self.access.as_deref()),
            ("initIp", self.init_ip.as_deref()),
            ("initUa", self.init_ua.as_deref()),
            ("completeIp", self.complete_ip.as_deref()),
            ("completeUa", self.complete_ua.as_deref()),
        ] {
            if v.is_some_and(|v| v.contains('\0')) {
                return Err(XrpcError::invalid_request(format!(
                    "{k} may not hold U+0000"
                )));
            }
        }
        Ok(())
    }
}

/// An `ageAssuranceOverrideEvent`'s fields, kept in `meta`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Override {
    /// `status`.
    pub status: String,
    /// `access`.
    pub access: Option<String>,
}

impl Override {
    /// The `meta` keys: `status` always, `access` when non-empty.
    pub fn meta(&self, meta: &mut Map<String, Value>) {
        meta.insert("status".into(), Value::String(self.status.clone()));
        if let Some(a) = self.access.as_deref().filter(|a| !a.is_empty()) {
            meta.insert("access".into(), Value::String(a.to_owned()));
        }
    }

    /// No U+0000 in either field.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn check(&self) -> Result<(), XrpcError> {
        if self.status.contains('\0') {
            return Err(XrpcError::invalid_request("status may not hold U+0000"));
        }
        if self.access.as_deref().is_some_and(|a| a.contains('\0')) {
            return Err(XrpcError::invalid_request("access may not hold U+0000"));
        }
        Ok(())
    }
}

/// `sha256(salt || dag_cbor(payload))`, the payload encoded as the chain
/// encodes `meta`.
pub fn commitment(salt: &[u8], payload: &Value) -> [u8; 32] {
    let cbor = proto_blue::lex_cbor::encode(&proto_blue::lex_json::json_to_lex(payload))
        .expect("an age-assurance payload encodes");
    let mut input = Vec::with_capacity(salt.len() + cbor.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(&cbor);
    proto_blue::crypto::sha256(&input)
}

/// A fresh 32-byte salt from the OS random source.
pub fn fresh_salt() -> Vec<u8> {
    proto_blue::crypto::random_bytes(32)
}

/// `s` cut to at most [`MAX_STATE_BYTES`] at a character boundary.
pub fn bounded(s: &str) -> String {
    if s.len() <= MAX_STATE_BYTES {
        return s.to_owned();
    }
    let mut end = MAX_STATE_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// What an age-assurance event does to the status's state and setter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fold<'a> {
    /// A user's attempt with its `status`.
    Attempt(&'a str),
    /// A moderator's override with its `status`.
    Override(&'a str),
    /// A purge.
    Purge,
}

/// Ozone's fold of the state and its setter: an attempt takes effect unless
/// the state was set by `admin` and is not `reset`; an override always; a
/// purge resets both.
pub fn fold_state(state: &mut String, updated_by: &mut Option<String>, f: Fold<'_>) {
    match f {
        Fold::Attempt(status) => {
            if updated_by.as_deref() != Some(BY_ADMIN) || state.as_str() == RESET {
                *state = bounded(status);
                *updated_by = Some(BY_USER.to_owned());
            }
        }
        Fold::Override(status) => {
            *state = bounded(status);
            *updated_by = Some(BY_ADMIN.to_owned());
        }
        Fold::Purge => {
            UNKNOWN.clone_into(state);
            *updated_by = None;
        }
    }
}

/// Write event `event_id`'s detail row: its payload with a fresh salt, for
/// labeler `labeler_id` and account `did`. The caller wrote the event with
/// the commitment `salt` and `payload` give.
///
/// # Errors
///
/// A database error.
pub async fn insert_detail(
    conn: &mut PgConnection,
    event_id: i64,
    labeler_id: i64,
    did: &str,
    salt: &[u8],
    payload: &Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO age_assurance_detail (event_id, labeler_id, did, salt, payload)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(event_id)
    .bind(labeler_id)
    .bind(did)
    .bind(salt)
    .bind(payload)
    .execute(conn)
    .await?;
    Ok(())
}

/// The purge's two steps after its event `purge_id`: every detail row of
/// `did` on labeler `labeler_id` deleted (payload and salt), and those
/// events' `detail_purged_by` set to the purge. Returns how many details
/// were purged.
///
/// # Errors
///
/// A database error.
pub async fn purge(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
    purge_id: i64,
) -> Result<u64, sqlx::Error> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "DELETE FROM age_assurance_detail WHERE labeler_id = $1 AND did = $2
         RETURNING event_id",
    )
    .bind(labeler_id)
    .bind(did)
    .fetch_all(&mut *conn)
    .await?;
    if ids.is_empty() {
        return Ok(0);
    }
    sqlx::query("UPDATE moderation_event SET detail_purged_by = $1 WHERE id = ANY($2)")
        .bind(purge_id)
        .bind(&ids)
        .execute(conn)
        .await?;
    Ok(ids.len() as u64)
}

/// One age-assurance event of an account, as the Age assurance card lists
/// it.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StoredEvent {
    /// The event id.
    pub id: i64,
    /// Its short type.
    pub action: String,
    /// When it was written.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Its writer.
    pub created_by: String,
    /// Its comment.
    pub comment: Option<String>,
    /// Its `meta` (an override's `status` and `access`).
    pub meta: Value,
    /// The purge that removed its detail.
    pub detail_purged_by: Option<i64>,
    /// An attempt's detail payload, while it exists.
    pub payload: Option<Value>,
}

/// The card's page of events.
pub const CARD_EVENTS: i64 = 50;

/// Account `did`'s age-assurance events on labeler `labeler_id`, newest
/// first, at most [`CARD_EVENTS`], with each attempt's detail while it
/// exists.
///
/// # Errors
///
/// A database error.
pub async fn events_of(
    conn: &mut PgConnection,
    labeler_id: i64,
    did: &str,
) -> Result<Vec<StoredEvent>, sqlx::Error> {
    sqlx::query_as(
        "SELECT e.id, e.action, e.created_at, e.created_by, e.comment, e.meta,
                e.detail_purged_by, aa.payload
         FROM moderation_event e
         LEFT JOIN age_assurance_detail aa ON aa.event_id = e.id
         WHERE e.labeler_id = $1 AND e.subject_did = $2
           AND e.action IN ('ageAssuranceEvent', 'ageAssuranceOverrideEvent',
                            'ageAssurancePurgeEvent')
         ORDER BY e.created_at DESC, e.id DESC
         LIMIT $3",
    )
    .bind(labeler_id)
    .bind(did)
    .bind(CARD_EVENTS)
    .fetch_all(conn)
    .await
}

#[cfg(test)]
mod tests;
