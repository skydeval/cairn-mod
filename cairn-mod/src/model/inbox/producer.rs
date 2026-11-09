//! The notification producers (; `ozone/inbox/producers.ts`,
//! `ozone/report/notifications.ts`; S4, S5; T2, T3).
//!
//! **Moderation-event producer**, inside [`crate::model::events::write_event`]
//! for every event written through the common event path, after the fold:
//!
//! 1. **standing before** ([`standing_applies`]): for a takedown or
//!    reverseTakedown on any subject, and a mute or unmute on an account, the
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

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::action::{action_type, reason_for};
use super::standing::{Standing, standing};
use super::store::{NewNotification, insert_notification};
use crate::model::events::{Event, EventType};
use crate::model::subject::Subject;
use crate::xrpc::inbox::seen::Section;

/// `tools.ozone.inbox.defs#subjectRef`.
pub const SUBJECT_REF: &str = "tools.ozone.inbox.defs#subjectRef";
/// `tools.ozone.inbox.defs#standingRef`.
pub const STANDING_REF: &str = "tools.ozone.inbox.defs#standingRef";
/// `tools.ozone.inbox.defs#reportRef`.
pub const REPORT_REF: &str = "tools.ozone.inbox.defs#reportRef";

/// A subject as a notification target's nested union member: `strongRef`
/// with `cid`, or `repoRef`.
pub fn subject_union(subject: &Subject, cid: Option<&str>) -> Value {
    match subject.uri() {
        Some(uri) => json!({
            "$type": "com.atproto.repo.strongRef",
            "uri": uri,
            "cid": cid.unwrap_or_default(),
        }),
        None => json!({"$type": "com.atproto.admin.defs#repoRef", "did": subject.did()}),
    }
}

/// Whether the event's type reads standing before and after (step 1).
pub fn standing_applies(ev: &Event) -> bool {
    match ev.kind {
        EventType::Takedown | EventType::ReverseTakedown => true,
        EventType::Mute | EventType::Unmute => !ev.subject.is_record(),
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
    if !standing_applies(ev) {
        return Ok(None);
    }
    Ok(Some(standing(conn, ev.subject.did(), now).await?))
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
    if let Some(t) = action_type(
        ev.kind.action(),
        ev.subject.is_record(),
        ev.duration_in_hours,
        &ev.create_label_vals,
        &ev.negate_label_vals,
    ) {
        let n = NewNotification {
            recipient: did,
            reason: reason_for(t),
            section: Section::Subjects,
            target: json!({
                "$type": SUBJECT_REF,
                "subject": subject_union(&ev.subject, ev.subject_cid.as_deref().or(status_cid)),
                "actionType": t,
                "actionId": event_id,
            }),
            source_key: format!("moderation-event:{event_id}:action"),
            created_at: now,
        };
        written += usize::from(insert_notification(conn, &n).await?);
    }
    if let Some(before) = before {
        let after = standing(conn, did, now).await?;
        if after != before {
            let n = NewNotification {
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
