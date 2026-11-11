//! Link-safety rule writes (–, replace,;
//! U2–U5; Q1–Q3, Q6), ported from .
//!
//! Every write runs in one [`SafelinkTx`]: the safelink lock first, then one
//! clock read, then a read of the rule at `(url, pattern)`, then the
//! `safelink_event` row, then the rule's insert, update or delete. A refusal
//! inside the transaction writes nothing.
//!
//! - [`add_rule`]: a rule of another source at the key is `400
//!   RuleSourceConflict`; one of the same source is updated and the event is
//!   `updateRule`, with `updatedAt` set.
//! - [`update_rule`]: no rule is `400 RuleNotFound`; another source is `400
//!   RuleSourceConflict`; `updatedAt` is left as it was, and a missing
//!   comment clears it.
//! - [`remove_rule`]: no rule, or a rule of another source than the input's
//!   (default `ozone/default`), is `400 RuleNotFound`.
//! - [`replace_rule`]: cairn's UI replace: a `removeRule` event with
//!   comment "Replaced via cairn", then an `addRule` event as
//!   `ozone/default`, in one transaction.
//!
//! `createdBy` is always the caller: the input's `createdBy` is checked
//! as a DID ([`RuleInput::lexicon`]) and ignored. An empty comment is stored
//! as null.
//!
//! **Check order.** The XRPC handler runs [`RuleInput::lexicon`] (the
//! lexicon's own bounds) before calling here; each function then checks the
//! role (`401 AuthenticationRequired`, Ozone's message), then the
//! `pattern`/`action`/`reason` values and cairn's own checks (URL length,
//! U+0000). So a triage write with a bad value is `401`. A URL over 2,000
//! bytes on `updateRule` or `removeRule` is `400 InvalidRequest`, where
//! Ozone answers `400 RuleNotFound` (noteN5).
//!
//! **Logs.** After commit, one `safelink_rule_changed` line per
//! event, in id order ([`log_events`]), with the event id, type, pattern,
//! action, reason, `created_at` (as served) and the caller's DID, and
//! nothing else. Every value is a bind parameter. A database error is
//! [`Error::Database`], logged by SQLSTATE only.

#[cfg(test)]
mod tests;

use serde::Deserialize;
use sqlx::{PgConnection, PgPool};

use super::{
    Action, DEFAULT_SOURCE, EventRow, EventType, MAX_SOURCE_BYTES, Pattern, Reason, RuleRow,
    check_source, check_text, check_url, time,
};
use crate::auth::roles::{Capability, Role};
use crate::db::SafelinkTx;
use crate::error::{Error, XrpcError};

/// The `safelink_rule` columns, in [`RuleRow`]'s order.
pub const RULE_COLUMNS: &str =
    "id, url, pattern, action, reason, source, created_by, created_at, updated_at, comment";
/// The `safelink_event` columns, in [`EventRow`]'s order.
pub const EVENT_COLUMNS: &str =
    "id, event_type, url, pattern, action, reason, source, created_by, created_at, comment";

/// The comment of a replace's `removeRule` event.
pub const REPLACE_COMMENT: &str = "Replaced via cairn";

/// An `addRule` or `updateRule` body (`lex/safelink/addRule.json:12-46`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuleInput {
    /// The URL or domain, stored as sent.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// `block`, `warn` or `whitelist`.
    pub action: String,
    /// `csam`, `spam`, `phishing` or `none`.
    pub reason: String,
    /// The owning source; absent means [`DEFAULT_SOURCE`].
    #[serde(default)]
    pub source: Option<String>,
    /// A comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// Checked as a DID and ignored: the author is the caller.
    #[serde(default)]
    pub created_by: Option<String>,
}

/// A `removeRule` body (`lex/safelink/removeRule.json:12-37`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoveInput {
    /// The URL or domain.
    pub url: String,
    /// `domain` or `url`.
    pub pattern: String,
    /// The rule's source; absent means [`DEFAULT_SOURCE`].
    #[serde(default)]
    pub source: Option<String>,
    /// A comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// Checked as a DID and ignored.
    #[serde(default)]
    pub created_by: Option<String>,
}

/// The new values of a replace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaceInput {
    /// The action.
    pub action: String,
    /// The reason.
    pub reason: String,
    /// A comment.
    pub comment: Option<String>,
}

/// The lexicon's bounds on `source` (`maxLength` 128) and `createdBy`
/// (`format: did`), checked before the role.
///
/// # Errors
///
/// `400 InvalidRequest`, naming the field.
pub fn lexicon_bounds(source: Option<&str>, created_by: Option<&str>) -> Result<(), XrpcError> {
    if source.is_some_and(|s| s.len() > MAX_SOURCE_BYTES) {
        return Err(XrpcError::invalid_request(
            "Input/source must not be longer than 128 characters",
        ));
    }
    if let Some(d) = created_by
        && proto_blue::syntax::Did::new(d).is_err()
    {
        return Err(XrpcError::invalid_request(
            "Input/createdBy must be a valid did",
        ));
    }
    Ok(())
}

impl RuleInput {
    /// The lexicon checks this body has beyond its JSON shape.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn lexicon(&self) -> Result<(), XrpcError> {
        lexicon_bounds(self.source.as_deref(), self.created_by.as_deref())
    }
}

impl RemoveInput {
    /// The lexicon checks this body has beyond its JSON shape.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn lexicon(&self) -> Result<(), XrpcError> {
        lexicon_bounds(self.source.as_deref(), self.created_by.as_deref())
    }
}

/// The role check, with Ozone's message for `what` (`add`, `update`,
/// `remove`, `sync`; `ozone/api/safelink/*.ts`).
///
/// # Errors
///
/// `401 AuthenticationRequired`.
pub fn require_moderator(role: Option<Role>, what: Verb) -> Result<Role, XrpcError> {
    match role {
        Some(r) if r >= Capability::SafelinkWrite.min_role() => Ok(r),
        _ => Err(XrpcError::new(
            axum::http::StatusCode::UNAUTHORIZED,
            "AuthenticationRequired",
            Some(what.refusal()),
        )),
    }
}

/// Which write a role refusal names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// `addRule`.
    Add,
    /// `updateRule`.
    Update,
    /// `removeRule`.
    Remove,
    /// `syncSource`.
    Sync,
}

impl Verb {
    fn refusal(self) -> &'static str {
        match self {
            Self::Add => "Must be a moderator to add URL rules",
            Self::Update => "Must be a moderator to update URL rules",
            Self::Remove => "Must be a moderator to remove URL rules",
            Self::Sync => "Must be a moderator to sync URL rules",
        }
    }
}

/// A checked rule value: the three lexicon values, the URL and the source.
#[derive(Debug, Clone, Copy)]
struct Checked<'a> {
    url: &'a str,
    pattern: Pattern,
    action: Action,
    reason: Reason,
    source: &'a str,
    comment: Option<&'a str>,
}

fn check_comment(comment: Option<&str>) -> Result<Option<&str>, XrpcError> {
    if let Some(c) = comment {
        check_text("comment", c)?;
    }
    // An empty comment is stored as null (`comment || null`).
    Ok(comment.filter(|c| !c.is_empty()))
}

fn check_rule(input: &RuleInput) -> Result<Checked<'_>, XrpcError> {
    let pattern = Pattern::parse(&input.pattern)?;
    let action = Action::parse(&input.action)?;
    let reason = Reason::parse(&input.reason)?;
    check_url(&input.url)?;
    let source = input.source.as_deref().unwrap_or(DEFAULT_SOURCE);
    check_source(source)?;
    let comment = check_comment(input.comment.as_deref())?;
    Ok(Checked {
        url: &input.url,
        pattern,
        action,
        reason,
        source,
        comment,
    })
}

/// The `RuleSourceConflict` message, source names in JSON string form
/// (Ozone's `JSON.stringify`).
fn source_conflict(existing: &str, source: &str, on_update: bool) -> XrpcError {
    let q = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
    let message = if on_update {
        format!(
            "A rule for this URL/domain is owned by source {}. Use that source to update it, or remove it before adding a rule from {}.",
            q(existing),
            q(source)
        )
    } else {
        format!(
            "A rule for this URL/domain is owned by source {}. Remove it before adding a rule from {}.",
            q(existing),
            q(source)
        )
    };
    XrpcError::bad_request("RuleSourceConflict", message)
}

fn rule_not_found() -> XrpcError {
    XrpcError::bad_request("RuleNotFound", "No active rule found for this URL/domain")
}

/// Labeler `labeler_id`'s rule at `(url, pattern)`,
/// optionally `FOR UPDATE`.
async fn rule_at(
    conn: &mut PgConnection,
    labeler_id: i64,
    url: &str,
    pattern: &str,
    for_update: bool,
) -> Result<Option<RuleRow>, sqlx::Error> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    sqlx::query_as(&format!(
        "SELECT {RULE_COLUMNS} FROM safelink_rule
         WHERE url = $1 AND pattern = $2 AND labeler_id = $3{lock}"
    ))
    .bind(url)
    .bind(pattern)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await
}

/// One `safelink_event` row's values.
pub(crate) struct NewEvent<'a> {
    /// The labeler whose audit log it is in.
    pub(crate) labeler_id: i64,
    pub(crate) event_type: EventType,
    pub(crate) url: &'a str,
    pub(crate) pattern: &'a str,
    pub(crate) action: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) source: &'a str,
    pub(crate) created_by: &'a str,
    pub(crate) created_at: chrono::DateTime<chrono::Utc>,
    pub(crate) comment: Option<&'a str>,
}

/// Insert one event (inside the safelink lock, U2).
pub(crate) async fn insert_event(
    conn: &mut PgConnection,
    e: &NewEvent<'_>,
) -> Result<EventRow, sqlx::Error> {
    sqlx::query_as(&format!(
        "INSERT INTO safelink_event
             (event_type, url, pattern, action, reason, source, created_by, created_at, comment,
              labeler_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING {EVENT_COLUMNS}"
    ))
    .bind(e.event_type.as_str())
    .bind(e.url)
    .bind(e.pattern)
    .bind(e.action)
    .bind(e.reason)
    .bind(e.source)
    .bind(e.created_by)
    .bind(e.created_at)
    .bind(e.comment)
    .bind(e.labeler_id)
    .fetch_one(conn)
    .await
}

/// Log one `safelink_rule_changed` line per event, in the order given (id
/// order within one write), with no URL, comment or source.
pub fn log_events(events: &[EventRow], caller: &str) {
    for e in events {
        tracing::info!(
            event = "safelink_rule_changed",
            safelink_event_id = e.id,
            event_type = %e.event_type,
            pattern = %e.pattern,
            action = %e.action,
            reason = %e.reason,
            created_at = %time(e.created_at),
            did = %caller,
        );
    }
}

/// `tools.ozone.safelink.addRule` by `caller` with `role`.
///
/// # Errors
///
/// `401`, the value checks' `400`, `400 RuleSourceConflict`, or a database
/// error; nothing is written.
pub async fn add_rule(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: Option<Role>,
    input: &RuleInput,
) -> Result<EventRow, Error> {
    require_moderator(role, Verb::Add)?;
    let c = check_rule(input)?;
    let mut tx = SafelinkTx::begin(pool).await?;
    let now = tx.db_now().await?;
    let existing = rule_at(tx.conn(), labeler_id, c.url, c.pattern.as_str(), false).await?;
    if let Some(r) = &existing
        && r.source != c.source
    {
        return Err(source_conflict(&r.source, c.source, false).into());
    }
    let event = insert_event(
        tx.conn(),
        &NewEvent {
            labeler_id,
            event_type: if existing.is_some() {
                EventType::UpdateRule
            } else {
                EventType::AddRule
            },
            url: c.url,
            pattern: c.pattern.as_str(),
            action: c.action.as_str(),
            reason: c.reason.as_str(),
            source: c.source,
            created_by: caller,
            created_at: now,
            comment: c.comment,
        },
    )
    .await?;
    if let Some(r) = existing {
        sqlx::query(
            "UPDATE safelink_rule
             SET action = $2, reason = $3, created_by = $4, comment = $5, updated_at = $6
             WHERE id = $1",
        )
        .bind(r.id)
        .bind(c.action.as_str())
        .bind(c.reason.as_str())
        .bind(caller)
        .bind(c.comment)
        .bind(now)
        .execute(tx.conn())
        .await?;
    } else {
        insert_rule(tx.conn(), labeler_id, &c, caller, now).await?;
    }
    tx.commit().await?;
    log_events(std::slice::from_ref(&event), caller);
    Ok(event)
}

async fn insert_rule(
    conn: &mut PgConnection,
    labeler_id: i64,
    c: &Checked<'_>,
    caller: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO safelink_rule
             (url, pattern, action, reason, source, created_by, created_at, updated_at, comment,
              labeler_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8, $9)",
    )
    .bind(c.url)
    .bind(c.pattern.as_str())
    .bind(c.action.as_str())
    .bind(c.reason.as_str())
    .bind(c.source)
    .bind(caller)
    .bind(now)
    .bind(c.comment)
    .bind(labeler_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// `tools.ozone.safelink.updateRule` by `caller` with `role`.
///
/// # Errors
///
/// `401`, the value checks' `400`, `400 RuleNotFound`, `400
/// RuleSourceConflict`, or a database error; nothing is written.
pub async fn update_rule(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: Option<Role>,
    input: &RuleInput,
) -> Result<EventRow, Error> {
    require_moderator(role, Verb::Update)?;
    let c = check_rule(input)?;
    let mut tx = SafelinkTx::begin(pool).await?;
    let now = tx.db_now().await?;
    let Some(r) = rule_at(tx.conn(), labeler_id, c.url, c.pattern.as_str(), true).await? else {
        return Err(rule_not_found().into());
    };
    if r.source != c.source {
        return Err(source_conflict(&r.source, c.source, true).into());
    }
    let event = insert_event(
        tx.conn(),
        &NewEvent {
            labeler_id,
            event_type: EventType::UpdateRule,
            url: &r.url,
            pattern: &r.pattern,
            action: c.action.as_str(),
            reason: c.reason.as_str(),
            source: &r.source,
            created_by: caller,
            created_at: now,
            comment: c.comment,
        },
    )
    .await?;
    // `updated_at` is not changed, as in Ozone.
    sqlx::query(
        "UPDATE safelink_rule SET action = $2, reason = $3, created_by = $4, comment = $5
         WHERE id = $1",
    )
    .bind(r.id)
    .bind(c.action.as_str())
    .bind(c.reason.as_str())
    .bind(caller)
    .bind(c.comment)
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    log_events(std::slice::from_ref(&event), caller);
    Ok(event)
}

/// `tools.ozone.safelink.removeRule` by `caller` with `role`.
///
/// # Errors
///
/// `401`, the value checks' `400`, `400 RuleNotFound`, or a database error;
/// nothing is written.
pub async fn remove_rule(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: Option<Role>,
    input: &RemoveInput,
) -> Result<EventRow, Error> {
    require_moderator(role, Verb::Remove)?;
    let pattern = Pattern::parse(&input.pattern)?;
    check_url(&input.url)?;
    let source = input.source.as_deref().unwrap_or(DEFAULT_SOURCE);
    check_source(source)?;
    let comment = check_comment(input.comment.as_deref())?;
    let mut tx = SafelinkTx::begin(pool).await?;
    let now = tx.db_now().await?;
    let r = match rule_at(tx.conn(), labeler_id, &input.url, pattern.as_str(), true).await? {
        Some(r) if r.source == source => r,
        // A source mismatch is RuleNotFound too.
        _ => return Err(rule_not_found().into()),
    };
    let event = remove_in(tx.conn(), labeler_id, &r, caller, now, comment).await?;
    tx.commit().await?;
    log_events(std::slice::from_ref(&event), caller);
    Ok(event)
}

/// Write `r`'s (labeler `labeler_id`'s) `removeRule` event and delete it.
async fn remove_in(
    conn: &mut PgConnection,
    labeler_id: i64,
    r: &RuleRow,
    caller: &str,
    now: chrono::DateTime<chrono::Utc>,
    comment: Option<&str>,
) -> Result<EventRow, sqlx::Error> {
    let event = insert_event(
        &mut *conn,
        &NewEvent {
            labeler_id,
            event_type: EventType::RemoveRule,
            url: &r.url,
            pattern: &r.pattern,
            action: &r.action,
            reason: &r.reason,
            source: &r.source,
            created_by: caller,
            created_at: now,
            comment,
        },
    )
    .await?;
    sqlx::query("DELETE FROM safelink_rule WHERE id = $1")
        .bind(r.id)
        .execute(conn)
        .await?;
    Ok(event)
}

/// cairn's replace: rule `rule_id` is removed from its source (a
/// `removeRule` event with comment [`REPLACE_COMMENT`]) and re-added as
/// [`DEFAULT_SOURCE`] with `input`'s values (an `addRule` event), in one
/// transaction under one lock and one clock read. Returns both events.
///
/// # Errors
///
/// `401`, the value checks' `400`, `400 RuleNotFound` (no rule has that id),
/// or a database error; nothing is written.
pub async fn replace_rule(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    role: Option<Role>,
    rule_id: i64,
    input: &ReplaceInput,
) -> Result<[EventRow; 2], Error> {
    require_moderator(role, Verb::Update)?;
    let action = Action::parse(&input.action)?;
    let reason = Reason::parse(&input.reason)?;
    let comment = check_comment(input.comment.as_deref())?;
    let mut tx = SafelinkTx::begin(pool).await?;
    let now = tx.db_now().await?;
    let r: RuleRow = sqlx::query_as(&format!(
        "SELECT {RULE_COLUMNS} FROM safelink_rule WHERE id = $1 AND labeler_id = $2 FOR UPDATE"
    ))
    .bind(rule_id)
    .bind(labeler_id)
    .fetch_optional(tx.conn())
    .await?
    .ok_or_else(rule_not_found)?;
    let removed = remove_in(
        tx.conn(),
        labeler_id,
        &r,
        caller,
        now,
        Some(REPLACE_COMMENT),
    )
    .await?;
    let pattern = Pattern::parse(&r.pattern)?;
    let c = Checked {
        url: &r.url,
        pattern,
        action,
        reason,
        source: DEFAULT_SOURCE,
        comment,
    };
    let added = insert_event(
        tx.conn(),
        &NewEvent {
            labeler_id,
            event_type: EventType::AddRule,
            url: c.url,
            pattern: c.pattern.as_str(),
            action: action.as_str(),
            reason: reason.as_str(),
            source: DEFAULT_SOURCE,
            created_by: caller,
            created_at: now,
            comment,
        },
    )
    .await?;
    insert_rule(tx.conn(), labeler_id, &c, caller, now).await?;
    tx.commit().await?;
    let events = [removed, added];
    log_events(&events, caller);
    Ok(events)
}
