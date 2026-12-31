//! The notification producers (Ozone's).
//!
//! **Moderation-event producer**, inside [`crate::model::events::write_event`]
//! for every event written through the common event path, after the fold:
//!
//! 1. **standing before** ([`standing_applies`]): for a takedown or
//!    reverseTakedown on any subject, and a mute, unmute, reporter mute or
//!    reporter unmute on an account, the
//!    subject DID's standing is read before the fold, under the chain-tip
//!    lock the transaction holds, at the event's own clock read;
//! 2. **action**: with a public action type ([`super::action::action_type`]),
//!    one `subjectRef` notification to the subject DID, `actionReversed` for
//!    a reversal or label removal, else `actionTaken`, source key
//!    `moderation-event:<id>:action`;
//! 3. **standing after**: when step 1 ran and the standing differs after the
//!    fold, one `standingChanged` (`standingRef`), source key
//!    `moderation-event:<id>:standing`.
//!
//! A takedown or reversal of a message takes nothing down, so it writes no
//! action notification; one that carries strikes runs steps 1 and 3, as the
//! strikes are the account's. A conversation's writes nothing.
//!
//! Every notification's `created_at` is its event's. Acknowledge,
//! escalate, comment, tag, mute on a record, resolveAppeal and report
//! events write none.
//!
//! **Report-activity producer** ([`after_activities`]), after every
//! `closeActivity` and `reopenActivity` the report layer writes, in the same transaction.
//! Escalation, routing, claims, queue moves and notes write none. An appeal
//! approved by the very action that closes it writes none either, when that
//! action already wrote its `actionReversed` to the same author: one thing
//! happened, so the author is told once. An appeal closed later, by a link to
//! an earlier action, still writes its own.
//!
//! **Before the inbox start** (`[inbox] start_at`, [`super::start`]) neither
//! producer writes anything, and the report-activity producer writes
//! nothing for a report filed before it.
//!
//! **An Umbrae labeler notifies no one**: neither producer writes anything
//! for an event or a report whose labeler has an Umbrae id (read from the
//! labeler row, in every build). The check is here, not in the insert.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::action::{action_type, reason_for};
use super::appeal::{Outcome, Ticket, action_event_id, outcome_of};
use super::standing::{Standing, standing};
use super::store::{NewNotification, insert_notification, insert_notifications};
use crate::model::events::{Event, EventType};
use crate::model::labeler::umbrae_gate;
use crate::model::reports::closing::PENDING_CLOSURE;
use crate::model::reports::is_appeal;
use crate::model::subject::{Enforceable, SubjectKind, SubjectType};
use crate::xrpc::inbox::seen::Section;
use crate::xrpc::report::views::ActivityRow;

/// `tools.ozone.inbox.defs#subjectRef`.
pub const SUBJECT_REF: &str = "tools.ozone.inbox.defs#subjectRef";
/// `tools.ozone.inbox.defs#standingRef`.
pub const STANDING_REF: &str = "tools.ozone.inbox.defs#standingRef";
/// `tools.ozone.inbox.defs#reportRef`.
pub const REPORT_REF: &str = "tools.ozone.inbox.defs#reportRef";

/// A subject as a notification target's nested union member: `strongRef`
/// with `cid`, or `repoRef`. Only an account or a record is notified.
pub fn subject_union(subject: &Enforceable, cid: Option<&str>) -> Value {
    match subject.uri() {
        Some(uri) => json!({
            "$type": "com.atproto.repo.strongRef",
            "uri": uri,
            "cid": cid.unwrap_or_default(),
        }),
        None => json!({"$type": "com.atproto.admin.defs#repoRef", "did": subject.did()}),
    }
}

/// The notified subject of `ev`: its account or record; `None` for a
/// message or a conversation, judged by the input's kind, for which the
/// inbox writes no action.
fn notified(ev: &Event) -> Option<Enforceable> {
    ev.subject.enforceable()
}

/// Whether `ev` may only change its account's standing: a message's
/// takedown or reversal that adds or takes away strikes.
fn standing_only(ev: &Event) -> bool {
    matches!(ev.subject.kind(), SubjectKind::Message { .. })
        && matches!(ev.kind, EventType::Takedown | EventType::ReverseTakedown)
        && ev.strike_count.is_some_and(|n| n != 0)
}

/// Whether the event's type reads standing before and after (step 1).
// Every other event type leaves standing alone.
#[allow(clippy::wildcard_enum_match_arm)]
pub fn standing_applies(ev: &Event) -> bool {
    match ev.kind {
        EventType::Takedown | EventType::ReverseTakedown => true,
        // Reporter mute and unmute on an account too.
        EventType::Mute
        | EventType::Unmute
        | EventType::MuteReporter
        | EventType::UnmuteReporter => matches!(ev.subject.kind(), SubjectKind::Account),
        // An email that carries a
        // strike count.
        EventType::Email => ev.strike_count.is_some(),
        _ => false,
    }
}

/// Step 1: the DID's standing before the fold, when it applies.
///
/// # Errors
///
/// A database error.
pub async fn standing_before(
    conn: &mut PgConnection,
    ev: &Event,
    now: DateTime<Utc>,
) -> Result<Option<Standing>, sqlx::Error> {
    if !(standing_only(ev) || notified(ev).is_some() && standing_applies(ev)) {
        return Ok(None);
    }
    Ok(Some(
        standing(conn, ev.labeler_id, ev.subject.did(), now).await?,
    ))
}

/// Steps 2 and 3 for `ev`, written as `event_id` at `now`, after the fold.
/// A record event without a CID of its own (the timed reverser's) names the
/// folded status row's `status_cid`. Returns how many notifications were
/// written.
///
/// # Errors
///
/// A database error, which fails the event transaction.
pub async fn after_event(
    conn: &mut PgConnection,
    ev: &Event,
    event_id: i64,
    now: DateTime<Utc>,
    before: Option<Standing>,
    status_cid: Option<&str>,
) -> Result<usize, sqlx::Error> {
    let did = ev.subject.did();
    let mut written = 0;
    let subject = notified(ev);
    if subject.is_none() && before.is_none() {
        return Ok(0);
    }
    // An Umbrae labeler notifies no one: no author may learn of its action.
    if umbrae_gate::umbrae_id_of(conn, ev.labeler_id)
        .await?
        .is_some()
    {
        return Ok(0);
    }
    // Nothing before the inbox has started.
    if !super::start::started_in(conn, now).await? {
        return Ok(0);
    }
    if let Some(subject) = subject
        && let Some(t) = action_type(
            ev.kind.action(),
            subject.uri().is_some(),
            ev.duration_in_hours,
            &ev.create_label_vals,
            &ev.negate_label_vals,
        )
    {
        let n = NewNotification {
            labeler_id: ev.labeler_id,
            recipient: did,
            reason: reason_for(t),
            section: Section::Subjects,
            target: json!({
                "$type": SUBJECT_REF,
                "subject": subject_union(&subject, ev.subject_cid.as_deref().or(status_cid)),
                "actionType": t,
                "actionId": event_id,
            }),
            source_key: format!("moderation-event:{event_id}:action"),
            created_at: now,
        };
        written += usize::from(insert_notification(conn, &n).await?);
    }
    if let Some(before) = before {
        let after = standing(conn, ev.labeler_id, did, now).await?;
        if after != before {
            let n = NewNotification {
                labeler_id: ev.labeler_id,
                recipient: did,
                reason: "standingChanged",
                section: Section::AccountStatus,
                target: json!({
                    "$type": STANDING_REF,
                    "standing": after.as_str(),
                    "previousStanding": before.as_str(),
                }),
                source_key: format!("moderation-event:{event_id}:standing"),
                created_at: now,
            };
            written += usize::from(insert_notification(conn, &n).await?);
        }
    }
    Ok(written)
}

/// The report and source event a report-activity notification reads.
#[derive(Debug, Clone, sqlx::FromRow)]
struct ActivityReport {
    id: i64,
    labeler_id: i64,
    event_id: i64,
    status: String,
    report_type: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    closed_at: Option<DateTime<Utc>>,
    action_event_ids: Option<Vec<i64>>,
    created_by: String,
    subject_did: String,
    subject_type: SubjectType,
    subject_uri: Option<String>,
    subject_cid: Option<String>,
    closure_pending: bool,
}

/// [`after_activities`] for one activity.
///
/// # Errors
///
/// As [`after_activities`].
pub async fn after_activity(
    conn: &mut PgConnection,
    activity: &ActivityRow,
    were_pending: &[i64],
) -> Result<usize, sqlx::Error> {
    after_activities(conn, std::slice::from_ref(activity), were_pending, None).await
}

/// A change its report's reporter may be told of.
struct Notice<'a> {
    /// The report.
    report_id: i64,
    /// The activity that is the notification's source.
    activity_id: i64,
    /// Closed, or else reopened.
    close: bool,
    /// The activity's `meta`.
    meta: Option<&'a Value>,
    /// When it took effect: the notification's time.
    at: DateTime<Utc>,
}

/// The report-activity producer, after the rows `activities` are written, in
/// the same transaction. Every report-layer path writes its activities
/// through [`crate::model::reports::store::insert_activity`] (one) or
/// [`crate::model::reports::closing::write`] (many), which call this. For
/// each `closeActivity` or `reopenActivity`:
///
/// - a non-appeal report: `reportResolved` (close) or `reportReopened`
///   (reopen) to the report event's `created_by`, `reportRef {reportId,
///   subject, status}`;
/// - an appeal report, close only: `appealResolved` to the report
///   event's `created_by`, `subjectRef {subject, appealOutcome?}` with the
///   outcome of **this** activity, snapshotted now; an appeal's reopen
///   writes nothing;
/// - source key `report-activity:<activityId>:<reason>`, `created_at` the
///   activity's. Only reports whose source event is a
///   `modEventReport`. No note text is read.
///
/// A closure whose schedule has not taken effect writes nothing, the
/// report being still pending for its reporter, and nor does the reopening
/// of one: `were_pending` lists the reports closed that way before the
/// change. [`after_execution`] tells the reporters when the schedule runs.
///
/// `by_event` is the event whose own `reportAction` wrote the activities, if
/// one did: an appeal it approved is not told twice (module docs).
///
/// The statements do not grow with the activities, but for an appeal's own
/// reads. Returns how many notifications were written.
///
/// # Errors
///
/// A database error, which fails the transaction.
pub async fn after_activities(
    conn: &mut PgConnection,
    activities: &[ActivityRow],
    were_pending: &[i64],
    by_event: Option<i64>,
) -> Result<usize, sqlx::Error> {
    let notices: Vec<Notice<'_>> = activities
        .iter()
        .filter_map(|a| {
            let close = match a.activity_type.as_str() {
                "closeActivity" => true,
                "reopenActivity" if were_pending.contains(&a.report_id) => return None,
                "reopenActivity" => false,
                _ => return None,
            };
            Some(Notice {
                report_id: a.report_id,
                activity_id: a.id,
                close,
                meta: a.meta.as_ref(),
                at: a.created_at,
            })
        })
        .collect();
    notify_reporters(conn, &notices, by_event).await
}

/// The notices of reports a schedule closed, once it has run at `at`:
/// `closures` pairs each report with its latest `closeActivity`, by whose id
/// the notice goes, so a report has one however often this runs. The rest is
/// [`after_activities`]' rules. Returns how many were written.
///
/// # Errors
///
/// A database error, which fails the transaction.
pub async fn after_execution(
    conn: &mut PgConnection,
    closures: &[(i64, i64)],
    at: DateTime<Utc>,
) -> Result<usize, sqlx::Error> {
    let notices: Vec<Notice<'_>> = closures
        .iter()
        .map(|(report_id, activity_id)| Notice {
            report_id: *report_id,
            activity_id: *activity_id,
            close: true,
            meta: None,
            at,
        })
        .collect();
    notify_reporters(conn, &notices, None).await
}

/// The rules and the insert of [`after_activities`].
async fn notify_reporters(
    conn: &mut PgConnection,
    notices: &[Notice<'_>],
    by_event: Option<i64>,
) -> Result<usize, sqlx::Error> {
    if notices.is_empty() {
        return Ok(0);
    }
    let ids: Vec<i64> = notices.iter().map(|n| n.report_id).collect();
    let reports: BTreeMap<i64, ActivityReport> = sqlx::query_as::<_, ActivityReport>(&format!(
        "SELECT r.id, r.labeler_id, r.event_id, r.status, r.report_type, r.created_at, r.updated_at,
                r.closed_at, r.action_event_ids, e.created_by, e.subject_did,
                e.subject_type, e.subject_uri, e.subject_cid,
                {PENDING_CLOSURE} AS closure_pending
         FROM report r JOIN moderation_event e ON e.id = r.event_id
         WHERE r.id = ANY($1) AND e.action = 'modEventReport'"
    ))
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| (r.id, r))
    .collect();
    // A report to an Umbrae labeler notifies no one: its reporter follows it
    // through the direct report list instead.
    let mut umbrae: BTreeMap<i64, bool> = BTreeMap::new();
    for labeler_id in reports.values().map(|r| r.labeler_id) {
        if let Entry::Vacant(e) = umbrae.entry(labeler_id) {
            e.insert(umbrae_gate::umbrae_id_of(conn, labeler_id).await?.is_some());
        }
    }
    let start = super::start::start_in(conn).await?;
    let mut out = Vec::new();
    for n in notices {
        let Some(r) = reports.get(&n.report_id) else {
            continue;
        };
        if umbrae.get(&r.labeler_id) != Some(&false) {
            continue;
        }
        // Closed by a schedule that has not taken effect: nothing was
        // resolved yet.
        if n.close && r.closure_pending {
            continue;
        }
        // Nothing before the inbox has started, and nothing of a report
        // filed before it.
        if !super::start::reached(start, n.at) || !super::start::reached(start, r.created_at) {
            continue;
        }
        // With a start set, an appeal notifies only when its subject has a
        // public action (not a reversal) from after the start.
        if start.is_some() && is_appeal(&r.report_type) && !acted_after_start(conn, r).await? {
            continue;
        }
        if let Some(new) = notification(conn, r, n, by_event).await? {
            out.push(new);
        }
    }
    insert_notifications(conn, &out).await
}

/// Whether the subject of `r` has a public action (not a reversal) from
/// after the inbox's start.
async fn acted_after_start(
    conn: &mut PgConnection,
    r: &ActivityReport,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM moderation_event a
                        WHERE a.subject_did = $1 AND a.subject_type IN ('account', 'record')
                          AND a.action IN {} AND a.action <> 'modEventReverseTakedown'
                          AND a.created_at >= {}
                          AND coalesce(a.subject_uri, a.subject_did) = $2)",
        super::action::PUBLIC_EVENTS_SQL,
        super::start::START_SQL
    ))
    .bind(&r.subject_did)
    .bind(r.subject_uri.as_deref().unwrap_or(&r.subject_did))
    .fetch_one(&mut *conn)
    .await
}

/// Whether event `event_id` wrote its `actionReversed` to `recipient`.
async fn told_of_reversal(
    conn: &mut PgConnection,
    event_id: i64,
    recipient: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM inbox_notification
                        WHERE source_key = $1 AND recipient_did = $2
                          AND reason = 'actionReversed')",
    )
    .bind(format!("moderation-event:{event_id}:action"))
    .bind(recipient)
    .fetch_one(conn)
    .await
}

/// The notification `n` gives the reporter of `r`, if any.
async fn notification<'r>(
    conn: &mut PgConnection,
    r: &'r ActivityReport,
    n: &Notice<'_>,
    by_event: Option<i64>,
) -> Result<Option<NewNotification<'r>>, sqlx::Error> {
    // A chat report notifies nothing, as Ozone's report-activity producer
    // takes account and record subjects only.
    match r.subject_type {
        SubjectType::Account | SubjectType::Record => {}
        SubjectType::Message | SubjectType::Convo => return Ok(None),
    }
    let subject = match &r.subject_uri {
        Some(uri) => json!({
            "$type": "com.atproto.repo.strongRef",
            "uri": uri,
            "cid": r.subject_cid.clone().unwrap_or_default(),
        }),
        None => json!({"$type": "com.atproto.admin.defs#repoRef", "did": r.subject_did}),
    };
    let (reason, section, target) = if is_appeal(&r.report_type) {
        if !n.close {
            return Ok(None);
        }
        let ticket = Ticket {
            id: r.id,
            event_id: r.event_id,
            status: r.status.clone(),
            created_at: r.created_at,
            updated_at: r.updated_at,
            closed_at: r.closed_at,
            action_event_ids: r.action_event_ids.clone(),
        };
        let mut target = json!({"$type": SUBJECT_REF, "subject": subject});
        let outcome = outcome_of(conn, &ticket, n.meta).await?;
        // An approval's event is on the appeal's own subject (`outcome_of`).
        if let Some(event) = by_event
            && outcome == Some(Outcome::Approved)
            && action_event_id(n.meta) == Some(event)
            && told_of_reversal(conn, event, &r.created_by).await?
        {
            return Ok(None);
        }
        if let Some(o) = outcome {
            target["appealOutcome"] = o.as_str().into();
        }
        ("appealResolved", Section::Subjects, target)
    } else {
        let (reason, status) = if n.close {
            ("reportResolved", "resolved")
        } else {
            ("reportReopened", "pending")
        };
        let target = json!({
            "$type": REPORT_REF,
            "reportId": r.id,
            "subject": subject,
            "status": status,
        });
        (reason, Section::Reports, target)
    };
    Ok(Some(NewNotification {
        labeler_id: r.labeler_id,
        recipient: &r.created_by,
        reason,
        section,
        target,
        source_key: format!("report-activity:{}:{reason}", n.activity_id),
        created_at: n.at,
    }))
}

#[cfg(test)]
mod tests;
