//! The snapshot worker's retry pass, the manual re-read and the subject
//! screen's refresh.
//!
//! - **Due rows** are selected without `FOR UPDATE`: a `report_snapshot`
//!   row in `unavailable` or `not_found` whose `next_attempt_at` has come,
//!   **or** a `postPrivate` row whose fallback has opened (the earlier of
//!   the instance clock and the URI's clock, plus 30 minutes) and which has
//!   not been attempted since (`last_attempt_at` before that time). Rows
//!   whose retry has ended are never due.
//! - **The read** runs with no lock held: the ordinary source order (not a
//!   capture read), the fallback only once open, E5 at most 5 s while it is
//!   open, the whole read within [`READ_BUDGET`].
//! - **The write** takes the URI's lock, applies the read (a completed read
//!   re-evaluates the URI's rows), and books the attempt with a conditional
//!   update on the `next_attempt_at` (and `last_attempt_at`) it selected, so
//!   when two workers or a worker and a manual re-read pick one row, one
//!   attempt is counted and no retry slot is skipped. A scheduled attempt
//!   moves the row to its next slot: 1, 5, 15, 60 and 240 minutes after the
//!   report, then once a day for 30 days, then no more ([`next_slot`]). The
//!   extra attempt of an opened fallback sets only `last_attempt_at`, and
//!   the ordinary schedule continues.
//! - [`Intake::reread`] is a manual re-read (a completed read like any
//!   other, no bookkeeping); [`Refresher`] is the subject screen's read, at
//!   most once per 5 minutes per URI.
//!
//! - **A pass** starts no read once [`PASS_BUDGET`] is spent, and after one
//!   read of an account took [`SLOW_READ`] it puts the account's other due
//!   rows off for 5 minutes, unattempted and uncounted, so one account whose
//!   host hangs does not hold up the others (the takedown re-read does the
//!   same).
//!
//! **One clock.** Every due comparison and every time written
//! is the database's `clock_timestamp()`. The E5 instance clock is held in
//! memory as the database time it was set, and compared in SQL. The
//! refresher's 5-minute gate is an in-memory timer on the process clock,
//! never stored or compared with a stored time.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use tokio::time::Instant;

use crate::clients::pds::RecordSource;
use crate::db::OrderedTx;
use crate::intake::{AuthorResolver, Intake};
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{self, AppviewSource, ChainInput, IndexSource, ReadOutcome};
use crate::model::snapshot::deletion_stands;
use crate::model::snapshot::e5::{e5_cap, fallback_open};
use crate::model::subject::POST_PRIVATE;

/// A worker read's whole budget (the worker has no request; a stalled
/// source must not stall the pass).
pub const READ_BUDGET: Duration = Duration::from_secs(10);
/// The most rows one pass attempts.
pub const PASS_LIMIT: i64 = 100;
/// How long a pass goes on starting reads; the rows it does not reach stay
/// due for the next.
pub const PASS_BUDGET: Duration = Duration::from_secs(60);
/// A read that takes this long makes its account slow for the rest of the
/// pass.
pub const SLOW_READ: Duration = Duration::from_secs(5);
/// The subject screen's refresh interval per URI.
pub const REFRESH_EVERY: Duration = Duration::from_secs(5 * 60);

/// One pass's time: when it stops, and the accounts found slow in it.
#[derive(Debug)]
pub(crate) struct Pace {
    until: Instant,
    slow: HashSet<String>,
}

impl Pace {
    /// A pass that starts now.
    pub(crate) fn start() -> Self {
        Self {
            until: Instant::now() + PASS_BUDGET,
            slow: HashSet::new(),
        }
    }

    /// Whether the pass is to start no other read.
    pub(crate) fn spent(&self) -> bool {
        Instant::now() >= self.until
    }

    /// Whether a read of `did` was slow in this pass.
    pub(crate) fn is_slow(&self, did: &str) -> bool {
        self.slow.contains(did)
    }

    /// Note a read of `did` that began at `began` and has ended.
    pub(crate) fn note(&mut self, did: &str, began: Instant) {
        if began.elapsed() >= SLOW_READ {
            self.slow.insert(did.to_owned());
        }
    }
}

/// The retry offsets from the report: 1, 5, 15, 60 and 240 minutes, then
/// daily for 30 days.
fn offsets() -> impl Iterator<Item = TimeDelta> {
    [1, 5, 15, 60, 240]
        .into_iter()
        .map(TimeDelta::minutes)
        .chain((1..=30).map(TimeDelta::days))
}

/// The slot after attempt number `attempts` (1-based, the attempt just
/// made) of a row reported at `reported_at`; `None` once the retry has
/// ended.
pub fn next_slot(reported_at: DateTime<Utc>, attempts: i32) -> Option<DateTime<Utc>> {
    let n = usize::try_from(attempts).ok()?;
    offsets().nth(n).map(|o| reported_at + o)
}

/// One due row, as selected.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DueRow {
    /// The row.
    pub id: i64,
    /// Its URI.
    pub uri: String,
    /// The author.
    pub did: String,
    /// `attempts` as selected.
    pub attempts: i32,
    /// `next_attempt_at` as selected.
    pub next_attempt_at: DateTime<Utc>,
    /// `last_attempt_at` as selected (`None`: never attempted, the
    /// column's `-infinity`).
    pub last_attempt_at: Option<DateTime<Utc>>,
    /// The report's time.
    pub reported_at: DateTime<Utc>,
    /// Whether the scheduled slot has come (else the fallback's extra
    /// attempt).
    pub scheduled: bool,
}

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Rows attempted.
    pub attempted: usize,
    /// Attempts booked (others found another writer first).
    pub booked: usize,
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    /// The due rows now (module docs), oldest slot first, no lock taken.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn due_rows(&self) -> Result<Vec<DueRow>, sqlx::Error> {
        sqlx::query_as(&format!(
            "SELECT r.id, r.uri, e.subject_did AS did, r.attempts, r.next_attempt_at,
                    nullif(r.last_attempt_at, '-infinity') AS last_attempt_at,
                    e.created_at AS reported_at,
                    r.next_attempt_at <= clock_timestamp() AS scheduled
             FROM report_snapshot r
             JOIN moderation_event e ON e.id = r.event_id
             LEFT JOIN subject_record_state s ON s.uri = r.uri
             WHERE r.status IN ('unavailable', 'not_found')
               AND r.next_attempt_at <> 'infinity'
               AND (r.next_attempt_at <= clock_timestamp()
                    OR (NOT $2 AND (r.uri LIKE $3 OR {umbrae})
                        AND least($1::timestamptz, s.e5_failing_since) + interval '30 minutes'
                            <= clock_timestamp()
                        AND r.last_attempt_at
                            < least($1::timestamptz, s.e5_failing_since) + interval '30 minutes'))
             ORDER BY r.next_attempt_at, r.id
             LIMIT $4",
            umbrae = crate::model::subject::umbrae_uri_sql("r.uri")
        ))
        .bind(self.e5_clock.since())
        .bind(self.config.snapshot.e5_absent)
        .bind(format!("at://%/{POST_PRIVATE}/%"))
        .bind(PASS_LIMIT)
        .fetch_all(&self.pool)
        .await
    }

    /// An ordinary read of `uri` (no lock held) with `index`: the fallback
    /// only once open.
    ///
    /// # Errors
    ///
    /// A database error (the clocks, the deletion check).
    pub async fn ordinary_read(
        &self,
        uri: &str,
        did: &str,
        index: &I,
    ) -> Result<ReadOutcome, sqlx::Error> {
        let (open, stands, e5_sent_at) = {
            let mut c = self.pool.acquire().await?;
            let open = fallback_open(
                &mut c,
                &self.e5_clock,
                uri,
                self.config.snapshot.e5_absent,
                false,
            )
            .await?;
            let stands = deletion_stands(&mut c, uri).await?;
            (open, stands, chain::e5_send_stamp(&mut c).await?)
        };
        let (collection, rkey) = split(uri);
        let mut input = ChainInput::new(
            uri,
            did,
            collection,
            rkey,
            &self.config.snapshot.public_sources,
        );
        input.fallback_open = open;
        input.e5_absent = self.config.snapshot.e5_absent;
        input.deletion_stands = stands;
        input.deadline = Some(Instant::now() + READ_BUDGET);
        input.e5_cap = e5_cap(open, false);
        let resolver = &self.resolver;
        let resolve = async {
            resolver
                .resolve_author(did)
                .await
                .and_then(|d| d.pds_endpoint())
        };
        let mut outcome =
            chain::read_sources_resolving(&input, index, &*self.pds, &*self.appview, resolve).await;
        outcome.e5_sent_at = Some(e5_sent_at);
        self.e5_clock.note(&self.pool, &outcome).await?;
        Ok(outcome)
    }

    /// Store an ordinary read under the URI's lock and, for `row`, book its
    /// attempt. Returns whether the attempt was booked.
    async fn store_read(
        &self,
        uri: &str,
        did: &str,
        outcome: &ReadOutcome,
        row: Option<&DueRow>,
    ) -> Result<bool, crate::db::TxError> {
        let (collection, rkey) = split(uri);
        let input = ChainInput::new(
            uri,
            did,
            collection,
            rkey,
            &self.config.snapshot.public_sources,
        );
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_uri(uri).await?;
        // Nothing is written for a DID being purged or purged.
        if crate::purge::marked(tx.conn(), did).await? {
            tx.rollback().await?;
            return Ok(false);
        }
        chain::apply_read(tx.conn(), &input, outcome, false, &*self.own).await?;
        crate::outbox::rows::join_uri(&mut tx, uri, did).await?;
        let booked = match row {
            None => false,
            Some(r) if r.scheduled => {
                let next = next_slot(r.reported_at, r.attempts + 1);
                sqlx::query(
                    "UPDATE report_snapshot
                     SET attempts = attempts + 1,
                         next_attempt_at = coalesce($3, 'infinity'::timestamptz),
                         last_attempt_at = clock_timestamp()
                     WHERE id = $1 AND next_attempt_at = $2",
                )
                .bind(r.id)
                .bind(r.next_attempt_at)
                .bind(next)
                .execute(tx.conn())
                .await?
                .rows_affected()
                    == 1
            }
            Some(r) => {
                sqlx::query(
                    "UPDATE report_snapshot SET last_attempt_at = clock_timestamp()
                     WHERE id = $1 AND next_attempt_at = $2
                       AND last_attempt_at = coalesce($3, '-infinity'::timestamptz)",
                )
                .bind(r.id)
                .bind(r.next_attempt_at)
                .bind(r.last_attempt_at)
                .execute(tx.conn())
                .await?
                .rows_affected()
                    == 1
            }
        };
        tx.commit().await?;
        Ok(booked)
    }

    /// One retry pass with `index` (the background E5 class): each due row
    /// read and stored on its own.
    ///
    /// # Errors
    ///
    /// A database error selecting the rows or putting one off; a row's own
    /// failure is logged and tried again 5 minutes later.
    pub async fn retry_pass(&self, index: &I) -> Result<PassReport, sqlx::Error> {
        let rows = self.due_rows().await?;
        let mut report = PassReport::default();
        let mut pace = Pace::start();
        for row in &rows {
            if pace.spent() {
                break;
            }
            if row.scheduled && pace.is_slow(&row.did) {
                self.put_off(row).await?;
                continue;
            }
            let began = Instant::now();
            report.attempted += 1;
            let done = async {
                let outcome = self
                    .ordinary_read(&row.uri, &row.did, index)
                    .await
                    .map_err(crate::db::TxError::Db)?;
                self.store_read(&row.uri, &row.did, &outcome, Some(row))
                    .await
            };
            match done.await {
                Ok(true) => report.booked += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(event = "snapshot_retry_failed", uri = %row.uri, error = %e);
                    // Put off, or it would be first in every pass.
                    self.put_off(row).await?;
                }
            }
            pace.note(&row.did, began);
        }
        Ok(report)
    }

    /// Put a due row off for 5 minutes, no attempt counted.
    async fn put_off(&self, row: &DueRow) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE report_snapshot
             SET next_attempt_at = clock_timestamp() + interval '5 minutes'
             WHERE id = $1 AND next_attempt_at = $2
               AND next_attempt_at <= clock_timestamp()",
        )
        .bind(row.id)
        .bind(row.next_attempt_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A manual re-read of `uri`: a completed read like any other, with no
    /// retry bookkeeping.
    ///
    /// # Errors
    ///
    /// A database or lock-order error.
    pub async fn reread(&self, uri: &str, did: &str) -> Result<(), crate::db::TxError> {
        let outcome = self
            .ordinary_read(uri, did, &self.index)
            .await
            .map_err(crate::db::TxError::Db)?;
        self.store_read(uri, did, &outcome, None).await.map(|_| ())
    }

    /// The thread above a reported post: its parent and the parent's
    /// parent ([`ANCESTORS`] at most), each a post (public or kryphocron) cairn
    /// does not hold yet, read and stored as a manual re-read is, so the
    /// report screen can show the conversation that led to it. Each parent
    /// is taken from the newest stored version of the post below it; a read
    /// that fails stops the walk. Returns how many posts were read.
    ///
    /// # Errors
    ///
    /// A database or lock-order error.
    pub async fn capture_ancestors(&self, uri: &str) -> Result<usize, crate::db::TxError> {
        let mut read = 0;
        let mut below = uri.to_owned();
        for _ in 0..ANCESTORS {
            let Some(parent) = stored_parent(&self.pool, &below)
                .await
                .map_err(crate::db::TxError::Db)?
            else {
                break;
            };
            let parsed = match crate::model::subject::read_tier(&parent) {
                crate::model::subject::ReadTier::Umbrae => {
                    crate::model::subject::Subject::umbrae(&parent)
                }
                crate::model::subject::ReadTier::Public
                | crate::model::subject::ReadTier::Kryphocron => {
                    crate::model::subject::Subject::record(&parent)
                }
            };
            let Ok(subject) = parsed else {
                break;
            };
            if !held(&self.pool, &parent)
                .await
                .map_err(crate::db::TxError::Db)?
            {
                self.reread(&parent, subject.did()).await?;
                read += 1;
            }
            below = parent;
        }
        Ok(read)
    }
}

/// How many posts above a reported one [`Intake::capture_ancestors`] reads.
pub const ANCESTORS: usize = 2;

/// Whether cairn holds a version of `uri`.
async fn held(pool: &sqlx::PgPool, uri: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM subject_snapshot WHERE uri = $1)")
        .bind(uri)
        .fetch_one(pool)
        .await
}

/// The post the newest stored version of `uri` replies to: a public post or
/// a kryphocron one.
async fn stored_parent(pool: &sqlx::PgPool, uri: &str) -> Result<Option<String>, sqlx::Error> {
    let block: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT value_cbor FROM subject_snapshot WHERE uri = $1
         ORDER BY observed_at DESC, id DESC LIMIT 1",
    )
    .bind(uri)
    .fetch_optional(pool)
    .await?;
    Ok(block
        .and_then(|b| crate::model::record::decode_block(&b).ok())
        .and_then(|v| {
            // A record value keeps the URIs it was written with: an old-form
            // Umbrae parent is read in its new form.
            crate::model::context::reply_parent(&crate::model::record::value_to_json(&v))
                .map(|p| crate::model::subject::umbrae_uri::normalize_stored(p).into_owned())
        })
        .filter(|p| match crate::model::subject::read_tier(p) {
            // An Umbrae parent is read as Umbrae posts are (E5 alone); only an
            // Umbrae post is a parent, never a repost.
            crate::model::subject::ReadTier::Umbrae => {
                crate::model::subject::UmbraeUri::parse_post(p).is_some()
                    && crate::model::subject::Subject::umbrae(p).is_ok()
            }
            crate::model::subject::ReadTier::Public
            | crate::model::subject::ReadTier::Kryphocron => {
                crate::model::subject::Subject::record(p).is_ok_and(|s| {
                    s.is_kryphocron_post()
                        || matches!(
                            s.kind(),
                            crate::model::subject::SubjectKind::Record(r)
                                if r.collection() == "app.bsky.feed.post"
                        )
                })
            }
        }))
}

/// A record URI's collection and record key.
pub(crate) fn split(uri: &str) -> (&str, &str) {
    let path = uri
        .strip_prefix("at://")
        .and_then(|r| r.split_once('/'))
        .map_or("", |(_, p)| p);
    path.split_once('/').unwrap_or((path, ""))
}

/// The subject screen's refresh gate: a URI is refreshed at most once per
/// [`REFRESH_EVERY`] (an in-memory timer on the process clock).
#[derive(Debug, Default)]
pub struct Refresher {
    last: Mutex<HashMap<String, std::time::Instant>>,
}

impl Refresher {
    /// Whether `uri` may be refreshed now; if so, the gate is taken.
    pub fn take(&self, uri: &str) -> bool {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = std::time::Instant::now();
        match last.get(uri) {
            Some(t) if now.duration_since(*t) < REFRESH_EVERY => false,
            _ => {
                last.insert(uri.to_owned(), now);
                true
            }
        }
    }

    /// Refresh `uri` through `intake` when the gate allows: a manual
    /// re-read. Returns whether a read was made.
    ///
    /// # Errors
    ///
    /// As [`Intake::reread`].
    pub async fn refresh<M, I, R, A, D>(
        &self,
        intake: &Intake<M, I, R, A, D>,
        uri: &str,
        did: &str,
    ) -> Result<bool, crate::db::TxError>
    where
        M: MembershipSource,
        I: IndexSource,
        R: RecordSource,
        A: AppviewSource,
        D: AuthorResolver,
    {
        if !self.take(uri) {
            return Ok(false);
        }
        intake.reread(uri, did).await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
