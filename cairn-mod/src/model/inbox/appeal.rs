//! Appeal state (Ozone's).
//!
//! - **The ticket** ([`ticket`]): the subject's newest non-closed appeal
//!   report by id, else the closed one with the latest `closed_at` (null
//!   first), then id. Both appeal tokens count.
//! - **Eligibility** ([`Eligibility`]): Ozone's three facts from the newest
//!   open ticket and the latest closed one; [`Eligibility::exhausted`] for an
//!   action time.
//! - **`appealableUntil`** ([`window_end`]): the latest appealable event
//!   (a takedown, or a label with a non-blank `createLabelVals`) plus
//!   `[inbox] appeal_window_months` calendar months, a month-end rollover
//!   clamped to the month's last day (`chrono`'s `checked_add_months`), on
//!   the database clock's values. For an event from before the inbox start
//!   it decides the state and the offer but is not shown.
//! - **The closing activity** of a closed ticket: its highest-id
//!   `closeActivity` (ids follow the report-row lock in every report-layer path).
//!   [`outcome_of`] reads one activity: `denied` by `meta.appealOutcome`;
//!   else from a linked `meta.actionEventId` in the ticket's
//!   `action_event_ids`, above the ticket's event id, on the same subject:
//!   `approved` for a reverseTakedown or a label with a non-blank
//!   `negateLabelVals`, else `denied`; else none.
//! - **What was appealed, and what an approval did** ([`appealed_action`],
//!   [`Resolution`]): the type of the first event in the ticket's
//!   `action_event_ids`, when it is older than the ticket's event, on the
//!   same subject and from after the inbox start; and for an approved appeal
//!   whether its takedown was reversed or its label removed. Types only,
//!   never which label, and as in Ozone for an account or a record only: a
//!   message's takedown is never shown to its author.
//! - **The combined predicate** ([`AppealState::offered`], used by
//!   `availableActions` and matched by the inbox appeal's checks): an account
//!   or record, the window open, appeals not exhausted for the latest
//!   appealable event, and neither pending flag set (the subject's status
//!   row, and for a record its author's account row). The configured reason
//!   list has no part in it: an appeal is always accepted.
//!
//! Every read here is a plain read on the caller's connection: a pool
//! connection on the read path, the event transaction's under its
//! chain-tip lock for the inbox appeal's checks there.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, Months, Utc};
use serde_json::Value;
use sqlx::PgConnection;

use crate::model::subject::sql::account_status_sql;
use crate::model::subject::{EventMatch, ReportKey, StatusKey, SubjectType};

/// The token an inbox appeal files.
pub const INBOX_APPEAL_REASON: &str = "tools.ozone.report.defs#reasonAppeal";

/// The SQL test, on a `report` row, for an appeal report.
pub const APPEAL_REPORT_SQL: &str = "report_type IN ('tools.ozone.report.defs#reasonAppeal', \
     'com.atproto.moderation.defs#reasonAppeal')";

/// The SQL test, on a `moderation_event` row, for an appealable event.
pub const APPEALABLE_SQL: &str = "(action = 'modEventTakedown' OR (action = 'modEventLabel' \
     AND EXISTS (SELECT 1 FROM unnest(create_label_vals) v WHERE btrim(v) <> '')))";

/// An appeal ticket, as the inbox reads it (no notes).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Ticket {
    /// The report id.
    pub id: i64,
    /// Its source event.
    pub event_id: i64,
    /// The stored status.
    pub status: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
    /// Closed.
    pub closed_at: Option<DateTime<Utc>>,
    /// The events that acted on it.
    pub action_event_ids: Option<Vec<i64>>,
}

impl Ticket {
    /// Whether it is closed.
    pub fn is_closed(&self) -> bool {
        self.status == "closed"
    }
}

/// An appeal outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `approved`.
    Approved,
    /// `denied`.
    Denied,
}

impl Outcome {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }
}

/// A decision: the outcome, and for an approval by a linked event what that
/// event did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolution {
    /// The outcome.
    pub outcome: Outcome,
    /// `takedownReversed` or `labelRemoved`.
    pub action: Option<&'static str>,
}

/// Ozone's `AppealEligibility`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Eligibility {
    /// A non-closed ticket exists.
    pub has_active: bool,
    /// The latest closed ticket's `closed_at`.
    pub last_closed_at: Option<DateTime<Utc>>,
    /// The latest closed ticket has no `closed_at`.
    pub unknown_closure: bool,
}

impl Eligibility {
    /// `appealsExhausted` for an action at `action_at`.
    pub fn exhausted(&self, action_at: Option<DateTime<Utc>>) -> bool {
        self.has_active
            || self.unknown_closure
            || self
                .last_closed_at
                .is_some_and(|c| action_at.is_none_or(|a| a <= c))
    }
}

const TICKET_COLUMNS: &str =
    "id, event_id, status, created_at, updated_at, closed_at, action_event_ids";

/// The subject's newest open ticket and its latest closed one in labeler
/// `labeler_id`'s case space (appeals are reports and follow them).
///
/// # Errors
///
/// A database error.
pub async fn candidates(
    conn: &mut PgConnection,
    labeler_id: i64,
    key: &ReportKey,
) -> Result<(Option<Ticket>, Option<Ticket>), sqlx::Error> {
    let p = key.pred("");
    let open: Option<Ticket> = p
        .bind(
            sqlx::query_as(&format!(
                "SELECT {TICKET_COLUMNS} FROM report
                 WHERE labeler_id = $1 AND {APPEAL_REPORT_SQL} AND status <> 'closed' AND {}
                 ORDER BY id DESC LIMIT 1",
                p.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(&mut *conn)
        .await?;
    let closed: Option<Ticket> = p
        .bind(
            sqlx::query_as(&format!(
                "SELECT {TICKET_COLUMNS} FROM report
                 WHERE labeler_id = $1 AND {APPEAL_REPORT_SQL} AND status = 'closed' AND {}
                 ORDER BY closed_at DESC NULLS FIRST, id DESC LIMIT 1",
                p.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(&mut *conn)
        .await?;
    Ok((open, closed))
}

/// Eligibility from [`candidates`].
pub fn eligibility(open: Option<&Ticket>, closed: Option<&Ticket>) -> Eligibility {
    Eligibility {
        has_active: open.is_some(),
        last_closed_at: closed.and_then(|t| t.closed_at),
        unknown_closure: closed.is_some_and(|t| t.closed_at.is_none()),
    }
}

/// The subject's ticket (module docs).
///
/// # Errors
///
/// A database error.
pub async fn ticket(
    conn: &mut PgConnection,
    labeler_id: i64,
    key: &ReportKey,
) -> Result<Option<Ticket>, sqlx::Error> {
    let (open, closed) = candidates(conn, labeler_id, key).await?;
    Ok(open.or(closed))
}

/// `appealWindowEnd`: `t` plus `months` calendar months, a rollover clamped
/// to the month's last day.
pub fn window_end(t: DateTime<Utc>, months: u32) -> DateTime<Utc> {
    t.checked_add_months(Months::new(months)).unwrap_or(t)
}

/// Whether the window of an action at `t` is open at `now`.
pub fn window_open(t: DateTime<Utc>, months: u32, now: DateTime<Utc>) -> bool {
    window_end(t, months) > now
}

/// The time of the subject's latest appealable event, if any.
///
/// # Errors
///
/// A database error.
pub async fn latest_appealable_at(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &EventMatch,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let p = subject.pred("");
    p.bind(
        sqlx::query_scalar(&format!(
            "SELECT max(created_at) FROM moderation_event
             WHERE labeler_id = $1 AND {APPEALABLE_SQL} AND {}",
            p.render(2)
        ))
        .bind(labeler_id),
    )
    .fetch_one(conn)
    .await
}

/// The newest appealable event of labeler `labeler_id` on the subject after
/// `after` (an inbox appeal's eligibility with no `action`), if any.
///
/// # Errors
///
/// A database error.
pub async fn latest_appealable_after(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &EventMatch,
    after: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let p = subject.pred("");
    p.bind(
        sqlx::query_scalar(&format!(
            "SELECT max(created_at) FROM moderation_event
             WHERE labeler_id = $1 AND created_at > $2 AND {APPEALABLE_SQL} AND {}",
            p.render(3)
        ))
        .bind(labeler_id)
        .bind(after),
    )
    .fetch_one(conn)
    .await
}

/// The highest-id `closeActivity` of report `report_id`: `(id, meta)`.
///
/// # Errors
///
/// A database error.
pub async fn closing_activity(
    conn: &mut PgConnection,
    report_id: i64,
) -> Result<Option<(i64, Option<Value>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, meta FROM report_activity
         WHERE report_id = $1 AND activity_type = 'closeActivity'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(report_id)
    .fetch_optional(conn)
    .await
}

/// The numeric `meta.actionEventId` of an activity's meta, if any.
pub fn action_event_id(meta: Option<&Value>) -> Option<i64> {
    meta?.get("actionEventId")?.as_i64()
}

/// `action`, one list of label values, and whether the subject is an account
/// or a record, of event `$1` when it is on the subject of event `$2`: its
/// type, path and convo id.
fn same_subject_sql(vals: &str) -> String {
    format!(
        "SELECT e.action, e.{vals}, e.subject_type IN ('account', 'record')
         FROM moderation_event e
         JOIN moderation_event r ON r.id = $2
         WHERE e.id = $1 AND e.labeler_id = r.labeler_id
           AND e.subject_did = r.subject_did AND e.subject_type = r.subject_type
           AND left(e.subject_record_path, 64) = left(r.subject_record_path, 64)
           AND cairn_key_digest(e.subject_record_path) = cairn_key_digest(r.subject_record_path)
           AND e.subject_record_path = r.subject_record_path
           AND coalesce(e.subject_convo_id, '') = coalesce(r.subject_convo_id, '')"
    )
}

/// What `t` appealed, when known: `takedown` or `label` (module docs).
///
/// # Errors
///
/// A database error.
pub async fn appealed_action(
    conn: &mut PgConnection,
    t: &Ticket,
) -> Result<Option<&'static str>, sqlx::Error> {
    let first = t.action_event_ids.as_deref().and_then(<[i64]>::first);
    let Some(id) = first.copied().filter(|id| *id < t.event_id) else {
        return Ok(None);
    };
    let row: Option<(String, Vec<String>, bool)> = sqlx::query_as(&format!(
        "{} AND e.created_at >= {}",
        same_subject_sql("create_label_vals"),
        super::start::START_SQL
    ))
    .bind(id)
    .bind(t.event_id)
    .fetch_optional(conn)
    .await?;
    Ok(
        row.and_then(|(action, create, shown)| match action.as_str() {
            _ if !shown => None,
            "modEventTakedown" => Some("takedown"),
            "modEventLabel" if super::action::non_blank(&create) => Some("label"),
            _ => None,
        }),
    )
}

/// The outcome a close with `meta` gives `t` (module docs).
///
/// # Errors
///
/// A database error.
pub async fn outcome_of(
    conn: &mut PgConnection,
    t: &Ticket,
    meta: Option<&Value>,
) -> Result<Option<Outcome>, sqlx::Error> {
    Ok(resolution_of(conn, t, meta).await?.map(|r| r.outcome))
}

/// The decision a close with `meta` gives `t` (module docs).
///
/// # Errors
///
/// A database error.
pub async fn resolution_of(
    conn: &mut PgConnection,
    t: &Ticket,
    meta: Option<&Value>,
) -> Result<Option<Resolution>, sqlx::Error> {
    let denied = Resolution {
        outcome: Outcome::Denied,
        action: None,
    };
    if meta
        .and_then(|m| m.get("appealOutcome"))
        .and_then(Value::as_str)
        == Some("denied")
    {
        return Ok(Some(denied));
    }
    let Some(id) = action_event_id(meta) else {
        return Ok(None);
    };
    let linked = t.action_event_ids.as_deref().unwrap_or_default();
    if !linked.contains(&id) || id <= t.event_id {
        return Ok(None);
    }
    let row: Option<(String, Vec<String>, bool)> =
        sqlx::query_as(&same_subject_sql("negate_label_vals"))
            .bind(id)
            .bind(t.event_id)
            .fetch_optional(conn)
            .await?;
    Ok(row.map(|(action, negate, shown)| {
        let did = match action.as_str() {
            "modEventReverseTakedown" => "takedownReversed",
            "modEventLabel" if super::action::non_blank(&negate) => "labelRemoved",
            _ => return denied,
        };
        Resolution {
            outcome: Outcome::Approved,
            action: shown.then_some(did),
        }
    }))
}

/// Whether an appeal is pending by the flags on the subject: its own
/// status row, or for a record its author's account row.
///
/// # Errors
///
/// A database error.
pub async fn flag_pending(
    conn: &mut PgConnection,
    labeler_id: i64,
    key: &StatusKey,
) -> Result<bool, sqlx::Error> {
    let p = key.pred("");
    p.bind(
        sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM moderation_subject_status
                            WHERE labeler_id = $1 AND appealed IS TRUE
                              AND ((did = $2 AND {}) OR ({})))",
            account_status_sql(""),
            p.render(3)
        ))
        .bind(labeler_id)
        .bind(key.did()),
    )
    .fetch_one(conn)
    .await
}

/// A subject's derived appeal state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppealState {
    /// The ticket.
    pub ticket: Option<Ticket>,
    /// Eligibility.
    pub eligibility: Eligibility,
    /// The latest appealable event's time.
    pub latest_appealable_at: Option<DateTime<Utc>>,
    /// `appealableUntil`; `None` also when that event predates the inbox
    /// start, whose dates are not shown.
    pub appealable_until: Option<DateTime<Utc>>,
    /// The window is open at the read's "now".
    pub window_open: bool,
    /// A pending flag is set.
    pub flag_pending: bool,
    /// The subject is one an inbox appeal takes: an account or a record.
    pub appealable_kind: bool,
    /// What the ticket appealed ([`appealed_action`]).
    pub appealed_action: Option<&'static str>,
    /// The ticket's decision (a closed ticket's closing activity).
    pub resolution: Option<Resolution>,
    /// The status row's `last_appealed_at`.
    pub last_appealed_at: Option<DateTime<Utc>>,
}

impl AppealState {
    /// `state`: `pending`/`resolved` with a ticket, else `expired`/`none`.
    pub fn state(&self) -> &'static str {
        match &self.ticket {
            Some(t) if t.is_closed() => "resolved",
            Some(_) => "pending",
            None if self.latest_appealable_at.is_some() && !self.window_open => "expired",
            None => "none",
        }
    }

    /// The combined predicate (module docs): what `availableActions`
    /// offers.
    pub fn offered(&self) -> bool {
        self.window_open
            && !self.eligibility.exhausted(self.latest_appealable_at)
            && self.appealable_kind
            && !self.flag_pending
    }

    /// `availableActions`.
    pub fn available_actions(&self) -> Vec<&'static str> {
        if self.offered() {
            vec!["appeal"]
        } else {
            Vec::new()
        }
    }

    /// `appealedAt`: the status row's `last_appealed_at`, else the ticket's
    /// `created_at`; only with a ticket.
    pub fn appealed_at(&self) -> Option<DateTime<Utc>> {
        let t = self.ticket.as_ref()?;
        Some(self.last_appealed_at.unwrap_or(t.created_at))
    }

    /// `resolvedAt`: a resolved ticket's `closed_at`.
    pub fn resolved_at(&self) -> Option<DateTime<Utc>> {
        self.ticket
            .as_ref()
            .filter(|t| t.is_closed())
            .and_then(|t| t.closed_at)
    }
}

/// Derive the subject's appeal state in labeler `labeler_id`'s case space
/// at `now`. A message or conversation is never offered an appeal (the
/// inbox appeal refuses chat subjects), whatever its window.
///
/// # Errors
///
/// A database error.
pub async fn derive(
    conn: &mut PgConnection,
    labeler_id: i64,
    key: &StatusKey,
    window_months: u32,
    now: DateTime<Utc>,
) -> Result<AppealState, sqlx::Error> {
    let subject = key.to_subject();
    let (open, closed) = candidates(conn, labeler_id, &subject.report_key()).await?;
    let elig = eligibility(open.as_ref(), closed.as_ref());
    // The appeal shown is one filed at or after the inbox start; an earlier
    // one still decides eligibility.
    let mut ticket = open.or(closed);
    if let Some(t) = &ticket
        && !super::start::started_in(conn, t.created_at).await?
    {
        ticket = None;
    }
    // The inbox start does not bound what may be appealed, only whether the
    // action's date is shown.
    let latest = latest_appealable_at(conn, labeler_id, &subject.event_key()).await?;
    let until = latest.map(|t| window_end(t, window_months));
    let shown_until = match latest {
        Some(t) if super::start::started_in(conn, t).await? => until,
        _ => None,
    };
    let flag = flag_pending(conn, labeler_id, key).await?;
    let appealable_kind = match key.kind() {
        SubjectType::Account | SubjectType::Record => true,
        SubjectType::Message | SubjectType::Convo => false,
    };
    let p = key.pred("");
    let last_appealed_at: Option<DateTime<Utc>> = p
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT last_appealed_at FROM moderation_subject_status
                 WHERE labeler_id = $1 AND {}",
                p.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(&mut *conn)
        .await?
        .flatten();
    // An appeal from before the inbox start is not shown as appealed.
    let last_appealed_at = match last_appealed_at {
        Some(t) if !super::start::started_in(conn, t).await? => None,
        other => other,
    };
    let appealed_action = match &ticket {
        Some(t) => appealed_action(conn, t).await?,
        None => None,
    };
    let resolution = match ticket.as_ref().filter(|t| t.is_closed()) {
        Some(t) => match closing_activity(conn, t.id).await? {
            Some((_, meta)) => resolution_of(conn, t, meta.as_ref()).await?,
            None => None,
        },
        None => None,
    };
    Ok(AppealState {
        ticket,
        eligibility: elig,
        latest_appealable_at: latest,
        appealable_until: shown_until,
        window_open: until.is_some_and(|u| u > now),
        flag_pending: flag,
        appealable_kind,
        appealed_action,
        resolution,
        last_appealed_at,
    })
}

/// The `appealView` of `s`.
pub fn appeal_view(s: &AppealState) -> Value {
    use crate::xrpc::inbox::time::serve;
    let mut v = serde_json::json!({"state": s.state()});
    if let Some(t) = s.appealed_at() {
        v["appealedAt"] = serve(t).into();
    }
    if s.state() == "resolved" {
        if let Some(t) = s.resolved_at() {
            v["resolvedAt"] = serve(t).into();
        }
        if let Some(r) = s.resolution {
            v["outcome"] = r.outcome.as_str().into();
            if let Some(a) = r.action {
                v["resolutionAction"] = a.into();
            }
        }
    }
    if let Some(a) = s.appealed_action {
        v["appealedAction"] = a.into();
    }
    if let Some(t) = s.appealable_until {
        v["appealableUntil"] = serve(t).into();
    }
    v
}

#[cfg(test)]
mod tests;
