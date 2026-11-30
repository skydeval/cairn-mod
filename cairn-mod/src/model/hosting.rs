//! Hosting events (`accountEvent`, `identityEvent`, `recordEvent`): what a
//! firehose consumer reports of an account's or record's hosting, written
//! through `emitEvent` (`cases.triage`) and folded into the status's
//! hosting columns as Ozone folds them.
//!
//! - **Accepted** ([`check`]): an `accountEvent` or `identityEvent` on an
//!   account, a `recordEvent` on a record; `timestamp` required, an atproto
//!   datetime; `accountEvent.active` required; `recordEvent.op` one of
//!   `create`, `update`, `delete`; a `status` that is not empty and at most
//!   64 bytes.
//! - **Fold** ([`apply`], after the status row is written): the time is
//!   `meta.timestamp`, else the event's own time. A record `delete` sets
//!   `deleted` and `hosting_deleted_at`, an `update` `active` and
//!   `hosting_updated_at`, a `create` nothing. An `accountEvent` sets
//!   `hosting_updated_at`, its `status` when given, `hosting_deleted_at` for
//!   `deleted`, `hosting_deactivated_at` for `deactivated`, and otherwise,
//!   when the status was `deactivated` and the event is `active`, `active`
//!   and `hosting_reactivated_at`. An `identityEvent` sets
//!   `hosting_updated_at`, and a tombstone `tombstoned` and
//!   `hosting_deleted_at`.
//! - **Not a reveal basis** ([`not_hosting_sql`]): a hosting event is
//!   bookkeeping, so it never makes a kryphocron post revealable.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::error::XrpcError;
use crate::model::events::{Event, EventType, HostingMeta};
use crate::model::subject::SubjectKind;

/// The three hosting types' stored names.
pub const HOSTING_ACTIONS: [&str; 3] = ["accountEvent", "identityEvent", "recordEvent"];

/// `<alias>.action` is none of the hosting types (an alias of `""` is the
/// bare column).
pub fn not_hosting_sql(alias: &str) -> String {
    let col = if alias.is_empty() {
        "action".to_owned()
    } else {
        format!("{alias}.action")
    };
    format!("{col} NOT IN ('accountEvent', 'identityEvent', 'recordEvent')")
}

/// Whether `kind` is a hosting type.
pub fn is_hosting(kind: EventType) -> bool {
    match kind {
        EventType::Account | EventType::Identity | EventType::Record => true,
        EventType::Report
        | EventType::Acknowledge
        | EventType::Escalate
        | EventType::Takedown
        | EventType::ReverseTakedown
        | EventType::ResolveAppeal
        | EventType::Mute
        | EventType::Unmute
        | EventType::Comment
        | EventType::Tag
        | EventType::Label
        | EventType::PriorityScore
        | EventType::MuteReporter
        | EventType::UnmuteReporter
        | EventType::ScheduleTakedown
        | EventType::CancelScheduledTakedown
        | EventType::Email
        | EventType::Divert
        | EventType::AgeAssurance
        | EventType::AgeAssuranceOverride
        | EventType::AgeAssurancePurge
        | EventType::RevokeAccountCredentials => false,
    }
}

fn invalid(msg: &'static str) -> XrpcError {
    XrpcError::invalid_request(msg)
}

/// The checks of a live hosting event (module docs), before any read.
///
/// # Errors
///
/// `400 InvalidRequest`.
pub fn check(ev: &Event) -> Result<(), XrpcError> {
    if !is_hosting(ev.kind) {
        return Ok(());
    }
    let h = ev.hosting.clone().unwrap_or_default();
    let account = matches!(ev.subject.kind(), SubjectKind::Account);
    let record = matches!(ev.subject.kind(), SubjectKind::Record(_));
    let fits = if ev.kind == EventType::Record {
        record
    } else {
        account
    };
    if !fits {
        return Err(invalid("Invalid subject type"));
    }
    let Some(t) = h.timestamp.as_deref() else {
        return Err(invalid("a hosting event needs timestamp"));
    };
    if DateTime::parse_from_rfc3339(t).is_err() {
        return Err(invalid("timestamp must be a datetime"));
    }
    if ev.kind == EventType::Account && h.active.is_none() {
        return Err(invalid("an accountEvent needs active"));
    }
    if ev.kind == EventType::Record
        && !matches!(h.op.as_deref(), Some("create" | "update" | "delete"))
    {
        return Err(invalid("op must be create, update or delete"));
    }
    if h.status
        .as_deref()
        .is_some_and(|s| s.is_empty() || s.len() > 64 || s.contains('\0'))
    {
        return Err(invalid("status must be 1 to 64 bytes"));
    }
    for v in [&h.handle, &h.pds_host, &h.cid, &h.status]
        .into_iter()
        .flatten()
    {
        if v.contains('\0') {
            return Err(invalid("a hosting field may not hold U+0000"));
        }
    }
    Ok(())
}

/// The fold's time: `meta.timestamp` when it parses, else `created_at`.
fn fold_time(h: &HostingMeta, created_at: DateTime<Utc>) -> DateTime<Utc> {
    h.timestamp
        .as_deref()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map_or(created_at, |t| t.with_timezone(&Utc))
}

/// The `hosting_status` an `accountEvent` with `status` and `active` folds a
/// row holding `current` to: [`apply`]'s `CASE`, in Rust, for a writer that
/// must know before the write whether the event changes the status.
pub fn folded_account_status(current: &str, status: Option<&str>, active: bool) -> String {
    if let Some(s @ ("deleted" | "deactivated")) = status {
        return s.to_owned();
    }
    if current == "deactivated" && active {
        return "active".to_owned();
    }
    status.unwrap_or(current).to_owned()
}

/// Fold hosting event `ev` into its status row's hosting columns (module
/// docs), in the event's transaction after the row is written. Any other
/// type changes nothing.
///
/// # Errors
///
/// A database error.
pub async fn apply(
    conn: &mut PgConnection,
    ev: &Event,
    created_at: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    if !is_hosting(ev.kind) {
        return Ok(());
    }
    let h = ev.hosting.clone().unwrap_or_default();
    let t = fold_time(&h, created_at);
    let set = if ev.kind == EventType::Record {
        match h.op.as_deref() {
            Some("delete") => "hosting_status = 'deleted', hosting_deleted_at = $2",
            Some("update") => "hosting_status = 'active', hosting_updated_at = $2",
            Some(_) | None => return Ok(()),
        }
    } else if ev.kind == EventType::Account {
        "hosting_updated_at = $2,
             hosting_status = CASE
                 WHEN $3::text IN ('deleted', 'deactivated') THEN $3::text
                 WHEN hosting_status = 'deactivated' AND $4 THEN 'active'
                 ELSE coalesce($3::text, hosting_status) END,
             hosting_deleted_at = CASE WHEN $3::text = 'deleted' THEN $2
                                       ELSE hosting_deleted_at END,
             hosting_deactivated_at = CASE WHEN $3::text = 'deactivated' THEN $2
                                           ELSE hosting_deactivated_at END,
             hosting_reactivated_at = CASE
                 WHEN coalesce($3::text, '') NOT IN ('deleted', 'deactivated')
                      AND hosting_status = 'deactivated' AND $4 THEN $2
                 ELSE hosting_reactivated_at END"
    } else {
        "hosting_updated_at = $2,
         hosting_status = CASE WHEN $4 THEN 'tombstoned' ELSE hosting_status END,
         hosting_deleted_at = CASE WHEN $4 THEN $2 ELSE hosting_deleted_at END"
    };
    let flag = if ev.kind == EventType::Identity {
        h.tombstone.unwrap_or(false)
    } else {
        h.active.unwrap_or(false)
    };
    let key = ev.subject.status_key();
    let p = key.pred("");
    // `$3` (the status) and `$4` (the flag) are bound for every type, so the
    // key's numbering is one; a type whose set leaves them out still names
    // them, typed, in the condition, which they never change.
    let sql = format!(
        "UPDATE moderation_subject_status SET {set}
         WHERE labeler_id = $1 AND ($3::text IS NULL OR $3::text IS NOT NULL)
           AND $4::boolean IS NOT NULL AND {}",
        p.render(5)
    );
    p.bind(
        sqlx::query(&sql)
            .bind(ev.labeler_id)
            .bind(t)
            .bind(h.status.as_deref())
            .bind(flag),
    )
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::subject::Subject;

    fn ev(kind: EventType, subject: Subject, h: HostingMeta) -> Event {
        let mut e = Event::new(kind, subject, "did:plc:modzaaaaaaaaaaaaaaaaaaaa");
        e.hosting = Some(h);
        e
    }

    /// The Rust fold of the account status agrees with the SQL `CASE`'s
    /// branches, in its order.
    #[test]
    fn the_account_status_fold() {
        assert_eq!(
            folded_account_status("active", Some("deleted"), false),
            "deleted"
        );
        assert_eq!(
            folded_account_status("deactivated", Some("deactivated"), true),
            "deactivated"
        );
        assert_eq!(folded_account_status("deactivated", None, true), "active");
        assert_eq!(
            folded_account_status("deactivated", Some("takendown"), true),
            "active"
        );
        assert_eq!(
            folded_account_status("deactivated", None, false),
            "deactivated"
        );
        assert_eq!(
            folded_account_status("active", Some("takendown"), false),
            "takendown"
        );
        assert_eq!(folded_account_status("unknown", None, true), "unknown");
    }

    #[test]
    fn the_wire_checks() {
        let did = crate::testing::plc("hostcheck");
        let account = Subject::account(&did).unwrap();
        let ts = Some("2026-11-23T00:00:00.000Z".to_owned());
        let ok = HostingMeta {
            timestamp: ts.clone(),
            active: Some(false),
            status: Some("desynchronized".to_owned()),
            ..HostingMeta::default()
        };
        assert!(check(&ev(EventType::Account, account.clone(), ok.clone())).is_ok());
        let no_active = HostingMeta {
            active: None,
            ..ok.clone()
        };
        assert!(check(&ev(EventType::Account, account.clone(), no_active)).is_err());
        let bad_time = HostingMeta {
            timestamp: Some("yesterday".to_owned()),
            ..ok.clone()
        };
        assert!(check(&ev(EventType::Account, account.clone(), bad_time)).is_err());
        let rec = HostingMeta {
            timestamp: ts,
            op: Some("move".to_owned()),
            ..HostingMeta::default()
        };
        assert!(check(&ev(EventType::Record, account, rec)).is_err());
    }
}
