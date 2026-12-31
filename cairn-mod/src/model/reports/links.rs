//! Which existing event a report may be closed with (`actionEventId`).
//!
//! Two rules, both Ozone's: [`closing_event`] for `closeReports` takes any
//! event that closes reports, an acknowledge and a comment included, and no
//! email; [`public_action`] for `closeReport` takes the actions a reporter
//! can be told of, an email included, and no acknowledge. Neither finds
//! another labeler's event, and neither says why it refused.

#![deny(clippy::wildcard_enum_match_arm)]

use sqlx::PgConnection;

use super::{ReportStatus, event_target};
use crate::model::events::EventType;
use crate::model::inbox::action::action_type_with;
use crate::model::subject::keys::EVENT_KEY_COLUMNS;
use crate::model::subject::{EventKey, ReportKey, SubjectType};

/// An event as the rules read it.
#[derive(Debug, sqlx::FromRow)]
struct Row {
    #[sqlx(flatten)]
    key: EventKey,
    action: String,
    duration_in_hours: Option<i32>,
    create_label_vals: Vec<String>,
    negate_label_vals: Vec<String>,
}

/// Event `id` of labeler `labeler_id`.
async fn event(
    conn: &mut PgConnection,
    labeler_id: i64,
    id: i64,
) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {EVENT_KEY_COLUMNS}, action, duration_in_hours, create_label_vals,
                negate_label_vals
         FROM moderation_event WHERE id = $1 AND labeler_id = $2"
    ))
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await
}

/// An event `closeReports` may link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fits {
    /// Not this one.
    No,
    /// It is the account's, or the exact record's or conversation's.
    Yes,
    /// It is the exact message's, in this conversation (`''` with none).
    Message(String),
}

/// Whether event `id` closes reports and is on the account of `key` or,
/// unless `all_owned`, on `key` itself.
///
/// # Errors
///
/// A database error.
pub async fn closing_event(
    conn: &mut PgConnection,
    labeler_id: i64,
    id: i64,
    key: &ReportKey,
    all_owned: bool,
) -> Result<Fits, sqlx::Error> {
    let Some(e) = event(conn, labeler_id, id).await? else {
        return Ok(Fits::No);
    };
    let closes = EventType::from_action(&e.action)
        .and_then(event_target)
        .is_some_and(|(to, _)| to == ReportStatus::Closed);
    if !closes || e.key.did() != key.did() {
        return Ok(Fits::No);
    }
    if e.key.kind() == SubjectType::Account {
        return Ok(Fits::Yes);
    }
    if all_owned || e.key.kind() != key.kind() {
        return Ok(Fits::No);
    }
    let (event_path, event_convo, event_message) = e.key.report_storage();
    let (path, convo, message) = key.storage();
    Ok(match key.kind() {
        SubjectType::Record if event_path == path => Fits::Yes,
        SubjectType::Convo if event_convo == convo => Fits::Yes,
        SubjectType::Message if event_message == message => {
            Fits::Message(event_convo.unwrap_or_default())
        }
        SubjectType::Account | SubjectType::Record | SubjectType::Convo | SubjectType::Message => {
            Fits::No
        }
    })
}

/// Whether event `id` is a public action, or a reversal not on a message,
/// on the subject of the report filed as event `report_event_id` (a record
/// by its URI, whatever its version) or on that subject's account.
///
/// # Errors
///
/// A database error.
pub async fn public_action(
    conn: &mut PgConnection,
    labeler_id: i64,
    id: i64,
    report_event_id: i64,
) -> Result<bool, sqlx::Error> {
    let Some(e) = event(&mut *conn, labeler_id, id).await? else {
        return Ok(false);
    };
    let Some(report) = event(conn, labeler_id, report_event_id).await? else {
        return Ok(false);
    };
    let account = e.key.kind() == SubjectType::Account;
    let same =
        e.key.kind() == report.key.kind() && e.key.report_storage() == report.key.report_storage();
    if e.key.did() != report.key.did() || !(account || same) {
        return Ok(false);
    }
    let public = action_type_with(
        &e.action,
        e.key.kind() == SubjectType::Message,
        !account,
        e.key.record_uri().is_some(),
        e.duration_in_hours,
        &e.create_label_vals,
        &e.negate_label_vals,
    )
    .is_some();
    let reversal = EventType::from_action(&e.action) == Some(EventType::ReverseTakedown);
    Ok(if reversal {
        e.key.kind() != SubjectType::Message
    } else {
        public
    })
}
