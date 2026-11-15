//! Fixtures for the stats tests: reports at given times, closes, reopens,
//! escalations and linked events, written straight into the report layer's
//! tables as the report layer's writers leave them.

use chrono::{DateTime, NaiveDate, NaiveTime, TimeDelta, Utc};
use serde_json::json;
use sqlx::PgPool;

use crate::testing::fixtures::{EventFixture, ReportFixture, TestSubject};

/// `d` at `h:m` UTC.
pub fn at(d: NaiveDate, h: u32, m: u32) -> DateTime<Utc> {
    d.and_time(NaiveTime::from_hms_opt(h, m, 0).expect("time"))
        .and_utc()
}

/// A fixed past day.
pub fn day() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 1, 10).expect("date")
}

/// The database clock.
pub async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .expect("clock")
}

/// Today's UTC date on the database clock.
pub async fn db_today(pool: &PgPool) -> NaiveDate {
    db_now(pool).await.date_naive()
}

/// A queue, enabled.
pub async fn queue(pool: &PgPool, name: &str) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue (name, subject_types, report_types, recommended_policies,
                                   recommended_labels, created_by, created_at, updated_at,
                                   enabled)
         VALUES ($1, '{account,record}', '{tools.ozone.report.defs#reasonHarassmentTargeted}',
                 '{}', '{}', 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), clock_timestamp(), true)
         RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("queue")
}

/// A report options builder.
#[derive(Debug, Clone)]
pub struct R {
    /// The fixture.
    pub f: ReportFixture,
}

impl R {
    /// A report on `subject` created at `t` with `reason`.
    pub fn new(subject: &TestSubject, reason: &str, t: DateTime<Utc>) -> Self {
        let mut f = ReportFixture::new(subject).reason(reason);
        f.created_at = Some(t);
        Self { f }
    }

    /// In queue `q`.
    pub fn queue(mut self, q: i32) -> Self {
        self.f = self.f.queue(q);
        self
    }

    /// Muted.
    pub fn muted(mut self) -> Self {
        self.f.is_muted = true;
        self
    }

    /// By reporter `did`.
    pub fn by(mut self, did: &str) -> Self {
        self.f.reporter = did.to_owned();
        self
    }

    /// Insert; the report id.
    pub async fn insert(&self, pool: &PgPool) -> i64 {
        self.f.insert(pool).await.0
    }
}

/// Run `sql` with `$1 = id`.
pub async fn exec(pool: &PgPool, sql: &str, id: i64) {
    sqlx::query(sql).bind(id).execute(pool).await.expect("exec");
}

/// Set a report's permanent assignee and its time.
pub async fn assign(pool: &PgPool, id: i64, did: &str, t: DateTime<Utc>) {
    sqlx::query("UPDATE report SET assigned_to = $2, assigned_at = $3 WHERE id = $1")
        .bind(id)
        .bind(did)
        .bind(t)
        .execute(pool)
        .await
        .expect("assign");
}

/// Set a report's closure target.
pub async fn target(pool: &PgPool, id: i64, minutes: i32) {
    sqlx::query("UPDATE report SET priority_target_minutes = $2 WHERE id = $1")
        .bind(id)
        .bind(minutes)
        .execute(pool)
        .await
        .expect("target");
}

/// A linked event of `action` on `subject`.
pub async fn event(pool: &PgPool, action: &str, subject: &TestSubject) -> i64 {
    EventFixture::new(action, subject).insert(pool).await
}

/// One activity row at `t`.
pub async fn activity(
    pool: &PgPool,
    id: i64,
    kind: &str,
    t: DateTime<Utc>,
    meta: Option<serde_json::Value>,
) {
    sqlx::query(
        "INSERT INTO report_activity (report_id, activity_type, meta, is_automated, created_by,
                                      created_at)
         VALUES ($1, $2, $3, false, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', $4)",
    )
    .bind(id)
    .bind(kind)
    .bind(meta)
    .bind(t)
    .execute(pool)
    .await
    .expect("activity");
}

/// Close a report at `t`, linking `events` (appended), with a
/// `closeActivity` of `resolution` (`noAction` or `linked`).
pub async fn close(pool: &PgPool, id: i64, t: DateTime<Utc>, events: &[i64], resolution: &str) {
    sqlx::query(
        "UPDATE report SET status = 'closed', closed_at = $2,
                action_event_ids = coalesce(action_event_ids, '{}') || $3::bigint[]
         WHERE id = $1",
    )
    .bind(id)
    .bind(t)
    .bind(events)
    .execute(pool)
    .await
    .expect("close");
    activity(
        pool,
        id,
        "closeActivity",
        t,
        Some(json!({"resolution": resolution})),
    )
    .await;
}

/// Reopen a report at `t`.
pub async fn reopen(pool: &PgPool, id: i64, t: DateTime<Utc>) {
    exec(
        pool,
        "UPDATE report SET status = 'open', closed_at = NULL WHERE id = $1",
        id,
    )
    .await;
    activity(pool, id, "reopenActivity", t, None).await;
}

/// A minute.
pub fn minutes(n: i64) -> TimeDelta {
    TimeDelta::minutes(n)
}
