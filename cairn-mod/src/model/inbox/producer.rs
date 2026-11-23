//! The notification producers (`ozone/inbox/producers.ts`,
//! `ozone/report/notifications.ts`).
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
//! Every notification's `created_at` is its event's. Acknowledge,
//! escalate, comment, tag, mute on a record, resolveAppeal and report
//! events write none.
//!
//! **Report-activity producer** ([`after_activity`]), after every
//! `closeActivity` and `reopenActivity` the report layer writes, in the same transaction.
//! Escalation, routing, claims, queue moves and notes write none.
//!
//! **Before the inbox start** (`[inbox] start_at`, [`super::start`]) neither
//! producer writes anything, and the report-activity producer writes
//! nothing for a report filed before it.
//!
//! **An Umbrae labeler notifies no one**: neither producer writes anything
//! for an event or a report whose labeler has an Umbrae id (read from the
//! labeler row, in every build). The check is here, not in the insert.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::action::{action_type, reason_for};
use super::appeal::{Ticket, outcome_of};
use super::standing::{Standing, standing};
use super::store::{NewNotification, insert_notification};
use crate::model::events::{Event, EventType};
use crate::model::labeler::umbrae_gate;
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
/// inbox writes nothing.
fn notified(ev: &Event) -> Option<Enforceable> {
    ev.subject.enforceable()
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
    if notified(ev).is_none() || !standing_applies(ev) {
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
    let Some(subject) = notified(ev) else {
        return Ok(0);
    };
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
    if let Some(t) = action_type(
        ev.kind.action(),
        subject.uri().is_some(),
        ev.duration_in_hours,
        &ev.create_label_vals,
        &ev.negate_label_vals,
    ) {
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
    action: String,
    created_by: String,
    subject_did: String,
    subject_type: SubjectType,
    subject_uri: Option<String>,
    subject_cid: Option<String>,
}

/// The report-activity producer, after a
/// `closeActivity` or `reopenActivity` row `activity` is written, in the
/// same transaction. Every report-layer path (`createActivity`, each `closeReports`
/// batch, `reportAction` inside its event transaction) inserts its
/// activities through [`crate::model::reports::store::insert_activity`],
/// which calls this:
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
/// Returns how many notifications were written.
///
/// # Errors
///
/// A database error, which fails the transaction.
pub async fn after_activity(
    conn: &mut PgConnection,
    activity: &ActivityRow,
) -> Result<usize, sqlx::Error> {
    let close = match activity.activity_type.as_str() {
        "closeActivity" => true,
        "reopenActivity" => false,
        _ => return Ok(0),
    };
    let r: Option<ActivityReport> = sqlx::query_as(
        "SELECT r.id, r.labeler_id, r.event_id, r.status, r.report_type, r.created_at, r.updated_at,
                r.closed_at, r.action_event_ids, e.action, e.created_by, e.subject_did,
                e.subject_type, e.subject_uri, e.subject_cid
         FROM report r JOIN moderation_event e ON e.id = r.event_id
         WHERE r.id = $1",
    )
    .bind(activity.report_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(r) = r.filter(|r| r.action == "modEventReport") else {
        return Ok(0);
    };
    // A report to an Umbrae labeler notifies no one: its reporter follows it
    // through the direct report list instead.
    if umbrae_gate::umbrae_id_of(conn, r.labeler_id)
        .await?
        .is_some()
    {
        return Ok(0);
    }
    // Nothing before the inbox has started, and nothing of a report filed
    // before it.
    if !super::start::started_in(conn, activity.created_at).await?
        || !super::start::started_in(conn, r.created_at).await?
    {
        return Ok(0);
    }
    // With a start set, an appeal notifies only when its subject has a
    // public action (not a reversal) from after the start.
    if is_appeal(&r.report_type) {
        let after_start: bool = sqlx::query_scalar(&format!(
            "SELECT NOT EXISTS (SELECT 1 FROM service_state WHERE key = $1)
                 OR EXISTS (SELECT 1 FROM moderation_event a
                            WHERE a.subject_did = $2 AND a.subject_type IN ('account', 'record')
                              AND a.action IN {} AND a.action <> 'modEventReverseTakedown'
                              AND a.created_at >= {}
                              AND coalesce(a.subject_uri, a.subject_did) = $3)",
            super::action::PUBLIC_EVENTS_SQL,
            super::start::START_SQL
        ))
        .bind(super::start::START_KEY)
        .bind(&r.subject_did)
        .bind(r.subject_uri.as_deref().unwrap_or(&r.subject_did))
        .fetch_one(&mut *conn)
        .await?;
        if !after_start {
            return Ok(0);
        }
    }
    // A chat report notifies nothing, as Ozone's report-activity producer
    // takes account and record subjects only.
    match r.subject_type {
        SubjectType::Account | SubjectType::Record => {}
        SubjectType::Message | SubjectType::Convo => return Ok(0),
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
        if !close {
            return Ok(0);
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
        if let Some(o) = outcome_of(conn, &ticket, activity.meta.as_ref()).await? {
            target["appealOutcome"] = o.as_str().into();
        }
        ("appealResolved", Section::Subjects, target)
    } else {
        let (reason, status) = if close {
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
    let n = NewNotification {
        labeler_id: r.labeler_id,
        recipient: &r.created_by,
        reason,
        section,
        target,
        source_key: format!("report-activity:{}:{reason}", activity.id),
        created_at: activity.created_at,
    };
    Ok(usize::from(insert_notification(conn, &n).await?))
}

#[cfg(test)]
mod tests;
