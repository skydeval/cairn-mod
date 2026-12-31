//! The inbox start time, `[inbox] start_at` (Ozone's
//! `OZONE_INBOX_START_AT`).
//!
//! `cairn serve` copies the configured time into `service_state`
//! (`inbox_start_at`) at every start ([`publish`]), and removes it when the
//! key is absent, so the readers, the producer and the appeal path, which
//! run in SQL and in the event transaction, all read one value:
//!
//! - **Before the time** the inbox has not started: every reader answers
//!   empty (every item it could show was created before the time), the
//!   producer writes no notification ([`started_in`]), and an appeal is
//!   refused ([`not_started`]).
//! - **After it**, the notifications, reports and actions created before it
//!   are left out ([`visible_sql`]). It bounds what is shown, not what may be
//!   appealed: an older action is appealable within the same window, and the
//!   answer shows neither the action nor its dates.
//!
//! With no key set nothing changes: the bound is `-infinity`.

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};

use crate::error::XrpcError;

/// The `service_state` key holding the configured start time.
pub const START_KEY: &str = "inbox_start_at";

/// The start time, as SQL (`-infinity` with none set).
pub const START_SQL: &str = "(SELECT coalesce(max((value #>> '{}')::timestamptz), '-infinity')
      FROM service_state WHERE key = 'inbox_start_at')";

/// The inbox has started (Ozone's `inboxHasStarted`): the clock is at or
/// after the start, so a future cutover stays closed even over stored rows
/// with future times.
pub const STARTED_SQL: &str =
    "clock_timestamp() >= (SELECT coalesce(max((value #>> '{}')::timestamptz), '-infinity')
      FROM service_state WHERE key = 'inbox_start_at')";

/// The inbox has started and `<col>` is at or after its start: the
/// condition every inbox read adds on the time its item was created.
pub fn visible_sql(col: &str) -> String {
    format!("({STARTED_SQL} AND {col} >= {START_SQL})")
}

/// A notification `<n>` the inbox shows (Ozone's `notificationVisibility`):
/// the inbox has started and the notification is from after its start, and
/// what it points at is too: a `reportRef`'s report (a non-appeal report the
/// recipient filed, from after the start); a `subjectRef`'s subject, with a
/// public action (no reversal) on it from after the start, and for an
/// `appealResolved` its appeal report from after the start; a
/// `standingRef` always; any other target never.
pub fn notification_visible_sql(n: &str) -> String {
    format!(
        "({started} AND {n}.created_at >= {s} AND CASE {n}.target->>'$type'
           WHEN 'tools.ozone.inbox.defs#reportRef' THEN EXISTS (
             SELECT 1 FROM report vr JOIN moderation_event ve ON ve.id = vr.event_id
             WHERE vr.id = CASE WHEN {n}.target->>'reportId' ~ '^[1-9][0-9]{{0,9}}$'
                             THEN ({n}.target->>'reportId')::bigint END
               AND vr.created_at >= {s} AND NOT (vr.{appeal})
               AND ve.created_by = {n}.recipient_did AND ve.action = 'modEventReport')
           WHEN 'tools.ozone.inbox.defs#subjectRef' THEN EXISTS (
             SELECT 1 FROM moderation_event va
             WHERE va.subject_did = {n}.recipient_did AND va.created_at >= {s}
               AND va.subject_type IN ('account', 'record')
               AND va.action IN {public} AND va.action <> 'modEventReverseTakedown'
               AND coalesce(va.subject_uri, va.subject_did)
                   = coalesce({n}.target->'subject'->>'uri', {n}.target->'subject'->>'did'))
             AND ({n}.reason <> 'appealResolved' OR EXISTS (
               SELECT 1 FROM report_activity vp JOIN report vq ON vq.id = vp.report_id
               WHERE vp.id = CASE WHEN {n}.source_key ~ '^report-activity:[1-9][0-9]{{0,9}}:appealResolved$'
                               THEN split_part({n}.source_key, ':', 2)::bigint END
                 AND vq.{appeal} AND vq.created_at >= {s}))
           WHEN 'tools.ozone.inbox.defs#standingRef' THEN true
           ELSE false
         END)",
        started = STARTED_SQL,
        s = START_SQL,
        appeal = super::appeal::APPEAL_REPORT_SQL,
        public = super::action::PUBLIC_EVENTS_SQL,
    )
}

/// [`notification_visible_sql`] only when a start is set: with none, every
/// notification is visible, as Ozone applies the rule only with `startAt`.
pub fn notification_filter_sql(n: &str) -> String {
    format!(
        "(NOT EXISTS (SELECT 1 FROM service_state WHERE key = 'inbox_start_at') OR {})",
        notification_visible_sql(n)
    )
}

/// Copy the configured start time into `service_state`, or remove it when
/// none is configured: once at `cairn serve`'s start.
///
/// # Errors
///
/// A database error.
pub async fn publish(pool: &PgPool, start: Option<DateTime<Utc>>) -> Result<(), sqlx::Error> {
    match start {
        Some(t) => {
            sqlx::query(
                "INSERT INTO service_state (key, value, updated_at)
                 VALUES ($1, to_jsonb($2::timestamptz), clock_timestamp())
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                                                 updated_at = EXCLUDED.updated_at",
            )
            .bind(START_KEY)
            .bind(t)
            .execute(pool)
            .await?;
        }
        None => {
            sqlx::query("DELETE FROM service_state WHERE key = $1")
                .bind(START_KEY)
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

/// Whether the inbox has started at `now` (the caller's clock read).
///
/// # Errors
///
/// A database error.
pub async fn started_in(conn: &mut PgConnection, now: DateTime<Utc>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(&format!("SELECT $1::timestamptz >= {START_SQL}"))
        .bind(now)
        .fetch_one(conn)
        .await
}

/// The start time, when one is set: one read for a caller that tests many
/// times against it ([`reached`]).
///
/// # Errors
///
/// A database error.
pub async fn start_in(conn: &mut PgConnection) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT max((value #>> '{}')::timestamptz) FROM service_state WHERE key = $1",
    )
    .bind(START_KEY)
    .fetch_one(conn)
    .await
}

/// Whether `t` is at or after `start` ([`start_in`]'s answer).
pub fn reached(start: Option<DateTime<Utc>>, t: DateTime<Utc>) -> bool {
    start.is_none_or(|s| t >= s)
}

/// `403 NotAppealable`: an appeal before the inbox has started (Ozone's
/// refusal).
pub fn not_started() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "NotAppealable",
        Some("The moderation inbox has not started"),
    )
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use sqlx::PgPool;

    use super::*;

    /// A start in the future: not started, and a notification written
    /// before it is not listed; with none set, everything is as before.
    #[crate::testing::cairn_test]
    async fn the_start_bounds_the_inbox(pool: PgPool) {
        let did = "did:plc:startzaaaaaaaaaaaaaaaaaa";
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO inbox_notification
                 (recipient_did, reason, section, target, source_key, created_at, labeler_id)
             VALUES ($1, 'actionTaken', 'subjects', '{}', 'start-test', $2, 1)",
        )
        .bind(did)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        let p = crate::xrpc::moderation::Params::parse(None);
        let listed = |v: serde_json::Value| v["notifications"].as_array().unwrap().len();
        let v = crate::xrpc::inbox::notifications::list(&pool, &[1], did, &p)
            .await
            .unwrap();
        assert_eq!(listed(v), 1);
        publish(&pool, Some(now + TimeDelta::hours(1)))
            .await
            .unwrap();
        let mut c = pool.acquire().await.unwrap();
        assert!(!started_in(&mut c, now).await.unwrap());
        assert!(started_in(&mut c, now + TimeDelta::hours(2)).await.unwrap());
        let start = start_in(&mut c).await.unwrap();
        assert!(!reached(start, now));
        assert!(reached(start, now + TimeDelta::hours(2)));
        let v = crate::xrpc::inbox::notifications::list(&pool, &[1], did, &p)
            .await
            .unwrap();
        assert_eq!(listed(v), 0, "made before the start");
        publish(&pool, None).await.unwrap();
        assert!(started_in(&mut c, now).await.unwrap());
        assert!(reached(start_in(&mut c).await.unwrap(), now));
    }
}
