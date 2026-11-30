//! Link-safety rules: the values, the
//! input checks and the views of `tools.ozone.safelink.*`.
//!
//! - [`Pattern`], [`Action`], [`Reason`], [`EventType`]: the lexicon's
//!   spellings (Ozone's). A bad value is `400
//!   InvalidRequest` with Ozone's message ("Invalid safelink pattern type",
//!   "… action type", "… reason type"). As a
//!   query filter an empty string is no filter ([`filter`]), as Ozone tests
//!   filters by truthiness.
//! - [`check_url`], [`check_source`], [`check_text`]: cairn's own bounds:
//!   a URL of at most [`MAX_URL_BYTES`] bytes, a source of at most
//!   [`MAX_SOURCE_BYTES`] bytes, no U+0000 in any string.
//! - [`limit`], [`SortDirection::parse`], [`cursor`]: the query inputs;
//!   cursors are strict (a decimal `i64`; empty means none).
//! - [`RuleView`], [`EventView`]: `urlRule` and `event`; times in
//!   `toISOString` form ([`time`]).
//!
//! - `addRule`, `updateRule`, `removeRule` and cairn's replace are in
//!   [`mod@write`], `syncSource` is in [`sync`], and `queryRules` and
//!   `queryEvents` are in [`read`].
//!
//! **No message quotes the input.** Every refusal names the field and
//! the rule, never the value. Lexicon validation is hand-written per input,
//! as `xrpc::team` does.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;

use crate::error::XrpcError;

pub mod read;
pub mod sync;
pub mod write;

/// The longest stored `url`, in bytes.
pub const MAX_URL_BYTES: usize = 2000;
/// The longest `source`, in bytes (the lexicon's `maxLength`).
pub const MAX_SOURCE_BYTES: usize = 128;
/// The source a rule has when none is given.
pub const DEFAULT_SOURCE: &str = "ozone/default";
/// `limit`'s default.
pub const DEFAULT_LIMIT: i64 = 50;

macro_rules! lexicon_enum {
    ($(#[$doc:meta])* $name:ident, $message:literal, { $($(#[$vdoc:meta])* $variant:ident => $s:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vdoc])* $variant),+
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The lexicon spelling, as stored.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $s),+
                }
            }

            /// The value of a lexicon spelling.
            ///
            /// # Errors
            ///
            /// Any other string: `400 InvalidRequest` with Ozone's message.
            pub fn parse(s: &str) -> Result<Self, XrpcError> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|v| v.as_str() == s)
                    .ok_or_else(|| XrpcError::invalid_request($message))
            }
        }
    };
}

lexicon_enum!(
    /// `patternType`.
    Pattern, "Invalid safelink pattern type", {
        /// `domain`.
        Domain => "domain",
        /// `url`.
        Url => "url",
    }
);

lexicon_enum!(
    /// `actionType`.
    Action, "Invalid safelink action type", {
        /// `block`.
        Block => "block",
        /// `warn`.
        Warn => "warn",
        /// `whitelist`.
        Whitelist => "whitelist",
    }
);

lexicon_enum!(
    /// `reasonType`.
    Reason, "Invalid safelink reason type", {
        /// `csam`.
        Csam => "csam",
        /// `spam`.
        Spam => "spam",
        /// `phishing`.
        Phishing => "phishing",
        /// `none`.
        None => "none",
    }
);

lexicon_enum!(
    /// `eventType`.
    EventType, "Invalid safelink event type", {
        /// `addRule`.
        AddRule => "addRule",
        /// `updateRule`.
        UpdateRule => "updateRule",
        /// `removeRule`.
        RemoveRule => "removeRule",
    }
);

/// A query filter: absent or `""` is no filter, anything else must
/// parse.
///
/// # Errors
///
/// The value does not parse.
pub fn filter<T>(
    value: Option<&str>,
    parse: impl Fn(&str) -> Result<T, XrpcError>,
) -> Result<Option<T>, XrpcError> {
    match value {
        None | Some("") => Ok(None),
        Some(s) => parse(s).map(Some),
    }
}

/// No U+0000 in `value` (Postgres text cannot hold it).
///
/// # Errors
///
/// `400 InvalidRequest` naming `field`.
pub fn check_text(field: &'static str, value: &str) -> Result<(), XrpcError> {
    if value.contains('\0') {
        return Err(XrpcError::invalid_request(format!(
            "{field} must not contain U+0000"
        )));
    }
    Ok(())
}

/// A rule `url`: at most [`MAX_URL_BYTES`] bytes as stored, no U+0000. Not
/// checked as a URL, as in Ozone.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn check_url(url: &str) -> Result<(), XrpcError> {
    if url.len() > MAX_URL_BYTES {
        return Err(XrpcError::invalid_request("url must be at most 2000 bytes"));
    }
    check_text("url", url)
}

/// A `source`: at most [`MAX_SOURCE_BYTES`] bytes, no U+0000.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn check_source(source: &str) -> Result<(), XrpcError> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(XrpcError::invalid_request(
            "source must be at most 128 bytes",
        ));
    }
    check_text("source", source)
}

/// `limit`: 1–100, default [`DEFAULT_LIMIT`].
///
/// # Errors
///
/// Out of range: `400 InvalidRequest`.
pub fn limit(value: Option<i64>) -> Result<i64, XrpcError> {
    match value {
        None => Ok(DEFAULT_LIMIT),
        Some(n) if (1..=100).contains(&n) => Ok(n),
        Some(_) => Err(XrpcError::invalid_request("limit must be 1 to 100")),
    }
}

/// `sortDirection`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    /// Ascending id.
    Asc,
    /// Descending id (the default).
    Desc,
}

impl SortDirection {
    /// `asc` or `desc`; absent means `desc`.
    ///
    /// # Errors
    ///
    /// Any other value: `400 InvalidRequest` (a deliberate divergence from
    /// Ozone).
    pub fn parse(value: Option<&str>) -> Result<Self, XrpcError> {
        match value {
            None | Some("desc") => Ok(Self::Desc),
            Some("asc") => Ok(Self::Asc),
            Some(_) => Err(XrpcError::invalid_request(
                "sortDirection must be asc or desc",
            )),
        }
    }

    /// The SQL keyword.
    pub fn sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// A cursor: absent or `""` is none; else a decimal `i64` (a deliberate
/// divergence from Ozone's lenient `parseInt`).
///
/// # Errors
///
/// Not a decimal integer in range: `400 InvalidRequest`.
pub fn cursor(value: Option<&str>) -> Result<Option<i64>, XrpcError> {
    match value {
        None | Some("") => Ok(None),
        Some(s) => {
            let digits = s.strip_prefix('-').unwrap_or(s);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(XrpcError::invalid_request(
                    "cursor must be a decimal integer",
                ));
            }
            s.parse::<i64>()
                .map(Some)
                .map_err(|_| XrpcError::invalid_request("cursor must be a decimal integer"))
        }
    }
}

/// A time as Ozone serves it: `YYYY-MM-DDTHH:MM:SS.sssZ`.
pub fn time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn non_empty(s: Option<&str>) -> Option<String> {
    s.filter(|c| !c.is_empty()).map(str::to_owned)
}

/// One `safelink_rule` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RuleRow {
    /// The internal id (never served).
    pub id: i64,
    /// The URL or domain, as sent.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// The action.
    pub action: String,
    /// The reason.
    pub reason: String,
    /// The owning source.
    pub source: String,
    /// The creator.
    pub created_by: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
    /// The comment.
    pub comment: Option<String>,
}

/// One `safelink_event` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EventRow {
    /// The event id.
    pub id: i64,
    /// `addRule`, `updateRule` or `removeRule`.
    pub event_type: String,
    /// The URL or domain.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// The action.
    pub action: String,
    /// The reason.
    pub reason: String,
    /// The source.
    pub source: String,
    /// The creator.
    pub created_by: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// The comment.
    pub comment: Option<String>,
}

/// `tools.ozone.safelink.defs#urlRule`: no internal
/// id; `comment` only when non-empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleView {
    /// The URL or domain.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// The action.
    pub action: String,
    /// The reason.
    pub reason: String,
    /// The source.
    pub source: String,
    /// The comment, when non-empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// The creator.
    pub created_by: String,
    /// Created.
    pub created_at: String,
    /// Updated.
    pub updated_at: String,
}

impl From<&RuleRow> for RuleView {
    fn from(r: &RuleRow) -> Self {
        Self {
            url: r.url.clone(),
            pattern: r.pattern.clone(),
            action: r.action.clone(),
            reason: r.reason.clone(),
            source: r.source.clone(),
            comment: non_empty(r.comment.as_deref()),
            created_by: r.created_by.clone(),
            created_at: time(r.created_at),
            updated_at: time(r.updated_at),
        }
    }
}

/// `tools.ozone.safelink.defs#event`: `id` an
/// integer; `comment` only when non-empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventView {
    /// The event id.
    pub id: i64,
    /// The event type.
    pub event_type: String,
    /// The URL or domain.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// The action.
    pub action: String,
    /// The reason.
    pub reason: String,
    /// The source.
    pub source: String,
    /// The creator.
    pub created_by: String,
    /// Created.
    pub created_at: String,
    /// The comment, when non-empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl From<&EventRow> for EventView {
    fn from(e: &EventRow) -> Self {
        Self {
            id: e.id,
            event_type: e.event_type.clone(),
            url: e.url.clone(),
            pattern: e.pattern.clone(),
            action: e.action.clone(),
            reason: e.reason.clone(),
            source: e.source.clone(),
            created_by: e.created_by.clone(),
            created_at: time(e.created_at),
            comment: non_empty(e.comment.as_deref()),
        }
    }
}

#[cfg(test)]
mod tests;

/// The service functions in the primary's case space, as
/// the older test suites call them.
#[cfg(test)]
pub(crate) mod primary {
    use sqlx::PgPool;

    use super::read::{EventsQuery, Page, RulesQuery};
    use super::sync::{SyncInput, SyncResult};
    use super::write::{RemoveInput, ReplaceInput, RuleInput};
    use super::{EventRow, RuleRow};
    use crate::auth::roles::Grants;
    use crate::error::Error;
    use crate::model::labeler::PRIMARY;

    pub(crate) async fn add_rule(
        pool: &PgPool,
        caller: &str,
        role: Option<Grants>,
        input: &RuleInput,
    ) -> Result<EventRow, Error> {
        super::write::add_rule(pool, PRIMARY, caller, role, input).await
    }

    pub(crate) async fn update_rule(
        pool: &PgPool,
        caller: &str,
        role: Option<Grants>,
        input: &RuleInput,
    ) -> Result<EventRow, Error> {
        super::write::update_rule(pool, PRIMARY, caller, role, input).await
    }

    pub(crate) async fn remove_rule(
        pool: &PgPool,
        caller: &str,
        role: Option<Grants>,
        input: &RemoveInput,
    ) -> Result<EventRow, Error> {
        super::write::remove_rule(pool, PRIMARY, caller, role, input).await
    }

    pub(crate) async fn replace_rule(
        pool: &PgPool,
        caller: &str,
        role: Option<Grants>,
        rule_id: i64,
        input: &ReplaceInput,
    ) -> Result<[EventRow; 2], Error> {
        super::write::replace_rule(pool, PRIMARY, caller, role, rule_id, input).await
    }

    pub(crate) async fn query_rules(
        pool: &PgPool,
        role: Option<Grants>,
        q: &RulesQuery,
    ) -> Result<Page<RuleRow>, Error> {
        super::read::query_rules(pool, PRIMARY, role, q).await
    }

    pub(crate) async fn query_events(
        pool: &PgPool,
        role: Option<Grants>,
        q: &EventsQuery,
    ) -> Result<Page<EventRow>, Error> {
        super::read::query_events(pool, PRIMARY, role, q).await
    }

    pub(crate) async fn rule_by_id(
        pool: &PgPool,
        role: Option<Grants>,
        id: i64,
    ) -> Result<Option<RuleRow>, Error> {
        super::read::rule_by_id(pool, PRIMARY, role, id).await
    }

    pub(crate) async fn sync_source(
        pool: &PgPool,
        caller: &str,
        role: Option<Grants>,
        input: &SyncInput,
    ) -> Result<SyncResult, Error> {
        super::sync::sync_source(pool, PRIMARY, caller, role, input).await
    }
}
