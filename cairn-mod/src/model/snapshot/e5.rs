//! The E5 failure clocks, the fallback-open predicate, the probe and the
//! request budget (the E5 fallback, the budget during an outage, the
//! request budget).
//!
//! - **Instance clock** ([`InstanceClock`]): the time of the first failed E5
//!   version query (or probe) since the last parsed E5 answer, held in
//!   memory and written to `service_state` (`e5_failing_since`) in its own
//!   statement when it changes, so a restart keeps it.
//! - **URI clock** ([`record_uri_clock`]): the same over a URI's version
//!   queries, in its `subject_record_state` row, written under the URI's
//!   lock, in the path's transaction or ([`record_uri_clock_alone`]) a short
//!   one of its own.
//! - Only E5 **version queries** and the probe move the clocks: the callers
//!   pass [`super::chain::IndexAnswer`]s, and the E5 listing has its
//!   own answer type and no path here. A `429` is a failed read like any
//!   other.
//! - **Open** ([`fallback_open`]): the instance or the URI clock set and at
//!   least 30 minutes old, `e5 = "absent"`, or a capture read.
//! - **Probe** ([`probe_once`], every 60 s while the instance clock is set,
//!   never under `e5 = "absent"`): a version query for
//!   `at://<service DID>/tools.kryphocron.feed.postPrivate/2222222222222`;
//!   any parsed answer clears the instance clock; it writes no
//!   `subject_record_state` row.
//! - **Budget:** a request has 10 s from its start ([`RequestBudget`]); E5
//!   gets at most 5 s of it while the fallback is open, 3 s on intake's
//!   capture read ([`e5_cap`]).
//!
//! **One clock.** Every clock value is the database's
//! `clock_timestamp()`, and the 30-minute comparison is against it; the
//! in-memory instance clock holds the database value.

use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;

use super::chain::{Answer, IndexAnswer, IndexSource, ReadOutcome};
use crate::db::OrderedTx;
use crate::model::subject::POST_PRIVATE;

/// How long the clocks must run before the fallback opens.
pub const OPEN_AFTER: TimeDelta = TimeDelta::minutes(30);
/// The probe interval.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(60);
/// The `service_state` key of the instance clock: `{"since"}`.
pub const INSTANCE_KEY: &str = "e5_failing_since";
/// A request's total budget.
pub const REQUEST_BUDGET: Duration = Duration::from_secs(10);
/// E5's cap while the fallback is open.
pub const E5_CAP_OPEN: Duration = Duration::from_secs(5);
/// E5's cap on report intake's capture read.
pub const E5_CAP_INTAKE: Duration = Duration::from_secs(3);

/// The probe's URI: a record in cairn's own repo that cairn never writes.
pub fn probe_uri(service_did: &str) -> String {
    format!("at://{service_did}/{POST_PRIVATE}/2222222222222")
}

/// The instance clock.
#[derive(Debug, Default)]
pub struct InstanceClock {
    since: Mutex<Option<DateTime<Utc>>>,
}

impl InstanceClock {
    /// Load the persisted clock (startup).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn load(pool: &PgPool) -> Result<Self, sqlx::Error> {
        let v: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
                .bind(INSTANCE_KEY)
                .fetch_optional(pool)
                .await?;
        let since = v
            .and_then(|v| v.get("since")?.as_str().map(str::to_owned))
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.with_timezone(&Utc));
        Ok(Self {
            since: Mutex::new(since),
        })
    }

    /// The clock: when E5 started failing, if it is.
    pub fn since(&self) -> Option<DateTime<Utc>> {
        *self.since.lock().expect("clock lock")
    }

    /// Record one E5 version-query outcome: a parsed answer clears the
    /// clock, a failure sets it if clear. Written only when it changes.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn record(&self, pool: &PgPool, parsed: bool) -> Result<(), sqlx::Error> {
        let set = self.since().is_some();
        if parsed && set {
            sqlx::query("DELETE FROM service_state WHERE key = $1")
                .bind(INSTANCE_KEY)
                .execute(pool)
                .await?;
            *self.since.lock().expect("clock lock") = None;
        } else if !parsed && !set {
            let since: DateTime<Utc> = sqlx::query_scalar(
                "INSERT INTO service_state (key, value, updated_at)
                 VALUES ($1, jsonb_build_object('since', clock_timestamp()), clock_timestamp())
                 ON CONFLICT (key) DO UPDATE SET key = EXCLUDED.key
                 RETURNING (value->>'since')::timestamptz",
            )
            .bind(INSTANCE_KEY)
            .fetch_one(pool)
            .await?;
            *self.since.lock().expect("clock lock") = Some(since);
        }
        Ok(())
    }

    /// Record every E5 answer of a chain pass.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn note(&self, pool: &PgPool, outcome: &ReadOutcome) -> Result<(), sqlx::Error> {
        for a in &outcome.answers {
            if let Answer::Index(e5) = a
                && !e5.is_token_miss()
            {
                self.record(pool, e5.is_parsed()).await?;
            }
        }
        Ok(())
    }
}

/// Record a URI's version-query outcome on its clock, in the caller's
/// transaction (which holds the URI's lock). A parsed answer clears it; a
/// failure sets it if clear (creating a row that holds only the clock,
/// which means "live state not known").
///
/// # Errors
///
/// A database error.
pub async fn record_uri_clock(
    conn: &mut PgConnection,
    uri: &str,
    did: &str,
    parsed: bool,
) -> Result<(), sqlx::Error> {
    if parsed {
        sqlx::query("UPDATE subject_record_state SET e5_failing_since = NULL WHERE uri = $1")
            .bind(uri)
            .execute(conn)
            .await?;
    } else {
        sqlx::query(
            "INSERT INTO subject_record_state (uri, did, e5_failing_since)
             VALUES ($1, $2, clock_timestamp())
             ON CONFLICT (uri) DO UPDATE SET e5_failing_since =
                 coalesce(subject_record_state.e5_failing_since, EXCLUDED.e5_failing_since)",
        )
        .bind(uri)
        .bind(did)
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// [`record_uri_clock`] in a short transaction of its own that takes the
/// URI's lock and writes nothing else (a failed read with no transaction of
/// its own: a reveal-time fetch, a worker attempt).
///
/// # Errors
///
/// A database error.
pub async fn record_uri_clock_alone(
    pool: &PgPool,
    uri: &str,
    did: &str,
    parsed: bool,
) -> Result<(), sqlx::Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(uri).await.map_err(|e| match e {
        crate::db::TxError::Db(e) => e,
        crate::db::TxError::Order(_) => sqlx::Error::Protocol("lock order".into()),
    })?;
    // No URI-clock write for a DID being purged or purged.
    if crate::purge::marked(tx.conn(), did).await? {
        return tx.rollback().await;
    }
    record_uri_clock(tx.conn(), uri, did, parsed).await?;
    tx.commit().await
}

/// The URI clock.
///
/// # Errors
///
/// A database error.
pub async fn uri_clock(
    conn: &mut PgConnection,
    uri: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let v: Option<Option<DateTime<Utc>>> =
        sqlx::query_scalar("SELECT e5_failing_since FROM subject_record_state WHERE uri = $1")
            .bind(uri)
            .fetch_optional(conn)
            .await?;
    Ok(v.flatten())
}

/// When the fallback opens (or opened) for a URI from its clocks: the
/// earlier of either clock plus 30 minutes; `None` while both are clear
/// (the worker's extra-attempt predicate uses this).
pub fn fallback_open_at(
    instance: Option<DateTime<Utc>>,
    uri: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    match (instance, uri) {
        (None, None) => None,
        (a, b) => Some(a.into_iter().chain(b).min().expect("one is set") + OPEN_AFTER),
    }
}

/// Whether the fallback is open for `uri` now (database clock).
///
/// # Errors
///
/// A database error.
pub async fn fallback_open(
    conn: &mut PgConnection,
    instance: &InstanceClock,
    uri: &str,
    e5_absent: bool,
    capture: bool,
) -> Result<bool, sqlx::Error> {
    if capture || e5_absent {
        return Ok(true);
    }
    let uri_since = uri_clock(conn, uri).await?;
    let Some(at) = fallback_open_at(instance.since(), uri_since) else {
        return Ok(false);
    };
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(conn)
        .await?;
    Ok(at <= now)
}

/// E5's cap for a read: 3 s on report intake's capture read, 5 s while the
/// fallback is otherwise open, none when closed. (The capture before a
/// takedown runs E5 and the PDS concurrently and takes neither cap.)
pub fn e5_cap(fallback_open: bool, intake_capture: bool) -> Option<Duration> {
    if intake_capture {
        Some(E5_CAP_INTAKE)
    } else if fallback_open {
        Some(E5_CAP_OPEN)
    } else {
        None
    }
}

/// A request's 10 s budget.
#[derive(Debug, Clone, Copy)]
pub struct RequestBudget {
    deadline: Instant,
}

impl RequestBudget {
    /// Start the budget now (the request's start).
    pub fn start() -> Self {
        Self {
            deadline: Instant::now() + REQUEST_BUDGET,
        }
    }

    /// The deadline.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// What is left.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// The E1 check's share: at most 5 s, within what is left.
    pub fn e1(&self) -> Duration {
        self.remaining().min(crate::model::scope::MEMBERSHIP_BUDGET)
    }
}

/// One probe, if one is due (the instance clock is set and E5 is not
/// declared absent). Returns whether it was sent and parsed.
///
/// # Errors
///
/// A database error recording the outcome.
pub async fn probe_once<I: IndexSource>(
    pool: &PgPool,
    clock: &InstanceClock,
    index: &I,
    service_did: &str,
    e5_absent: bool,
) -> Result<Option<bool>, sqlx::Error> {
    if e5_absent || clock.since().is_none() {
        return Ok(None);
    }
    let answer = tokio::time::timeout(
        REQUEST_BUDGET,
        index.get_record_versions(&probe_uri(service_did)),
    )
    .await
    .unwrap_or(IndexAnswer::Failed("probe timed out".into()));
    let parsed = answer.is_parsed();
    clock.record(pool, parsed).await?;
    Ok(Some(parsed))
}

/// Probe every 60 s, for the life of the process.
pub async fn run_probe<I: IndexSource>(
    pool: PgPool,
    clock: std::sync::Arc<InstanceClock>,
    index: std::sync::Arc<I>,
    service_did: String,
    e5_absent: bool,
) {
    loop {
        tokio::time::sleep(PROBE_INTERVAL).await;
        if let Err(e) = probe_once(&pool, &clock, &*index, &service_did, e5_absent).await {
            tracing::warn!(event = "e5_probe_record_failed", error = %crate::error::Error::from(e));
        }
    }
}

#[cfg(test)]
mod tests;
