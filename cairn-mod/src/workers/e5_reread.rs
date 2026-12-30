//! The E5 re-read.
//!
//! - **Due.** A `subject_record_state` row with `e5_reread_due` whose
//!   `e5_reread_next_at` has come, **or** with a negation of cairn's
//!   `!takedown` on the URI or its DID since its last attempt and at least 5
//!   minutes old. Never while E5 is down (the instance clock is set) or
//!   declared absent, and not attempted at all while cairn's `!takedown`
//!   label on the URI or its DID is active (prism holds nothing).
//! - **The attempt** settles in four steps: (1) the E5 read, outside any
//!   transaction; (2) the comparison with the stored live state, unlocked;
//!   (3) on a disagreement while `live_from_fallback` is set, a read of the
//!   author's PDS (`getRepoStatus`, `getLatestCommit`, then `getRecord`),
//!   outside any lock; (4) one transaction under the URI's lock that stores
//!   E5's answer as any path would, writes the PDS answer as the live state
//!   under the `state_at` rule (`state_at` = the PDS read's send time), and
//!   re-evaluates. A PDS read that is a failed read under cairn's own
//!   takedown cannot speak for the record: E5's live state is taken and the
//!   marker clears.
//! - **What clears.** The marker clears only when the live state stored
//!   after step 4 agrees with E5's. `e5_reread_due` clears on a parsed,
//!   non-degraded answer with the marker clear; on a `RecordNotFound` it
//!   stays set (with the marker) while the URI holds a fallback version,
//!   even when the stored state is a deletion (prism's
//!   later stale create must not bring the post back; the PDS settles it),
//!   and otherwise clears, with the marker cleared when the stored state is
//!   a deletion that E5 has served the URI since (`e5_served_since_deletion`:
//!   the two agree) and kept otherwise. A
//!   `RecordNotFound` while the URI is under cairn's takedown at prism
//!   settles nothing. The PDS check's applied deletion sets
//!   `e5_served_since_deletion` to whether the attempt's own E5 answer served
//!   the URI; the E5 answer's send time is taken on the database clock.
//! - **Backoff.** Each attempt is booked with a conditional update on the
//!   `e5_reread_next_at` and `e5_reread_last_attempt_at` it selected: the
//!   next one 1, 5, 15, 60, 240 minutes, then a day after it ([`backoff`]).
//!   Other paths that see a held disagreement bring it to at most 5
//!   minutes from now; the re-read's own do not.
//! - **A pass** starts no attempt once [`PASS_BUDGET`](super::snapshot::PASS_BUDGET)
//!   is spent; the URIs it does not reach stay due, uncounted.
//! - **The stop.** At `reread_since` + 30 days + the episode's paused time
//!   (computed at each attempt from cairn's label rows,
//!   [`crate::outbox::own_takedown::OwnTakedownRule::paused_time`]) a URI
//!   still due stops: `e5_reread_due` clears, `e5_reread_stopped_at` is
//!   set, `e5_last_state` is copied into `e5_state_at_stop`, and the marker
//!   stays. `e5_state_at_stop` says which limit was reached (`not_held`:
//!   prism's index does not hold the record; a CID: the index still
//!   disagrees with the author's PDS).
//! - [`Intake::manual_reread`] is a moderator's manual re-read: a new
//!   episode, then an ordinary read.
//!
//! **One clock.** Every due comparison and every time written
//! is the database's `clock_timestamp()`; the PDS check's `state_at` is the
//! database time just before its send.

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgConnection;
use tokio::time::Instant;
use url::Url;

use super::snapshot::{PASS_LIMIT, Pace, PassReport, READ_BUDGET, split};
use crate::clients::pds::{
    AccountRead, AccountState, AccountStep, Read, ReadFailure, RecordAnswer, RecordRef,
    RecordSource,
};
use crate::db::{OrderedTx, TxError};
use crate::intake::{AuthorResolver, Intake};
use crate::model::label_values::TAKEDOWN;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{
    self, Answer, AppviewSource, ChainInput, Episode, IndexAnswer, IndexSource, ReadOutcome,
};
use crate::model::snapshot::{
    LiveFact, LiveOutcome, LiveSource, LiveState, NewVersion, Provenance, SourceKind, Stored,
    apply_live, fallback_version_held, live_state, note_deletion_reading, reevaluate,
    served_since_deletion, store_version,
};
use crate::model::subject::{ReadTier, read_tier};
use crate::outbox::own_takedown::{Covered, Judgment, OwnTakedownCheck};

/// An episode's limit before its paused time.
pub const STOP_AFTER: TimeDelta = TimeDelta::days(30);
/// How old a negation must be before it makes the URI due.
pub const NEGATION_SETTLE_SECS: i32 = 5 * 60;
/// The backoff in minutes after the first five attempts; a day after each
/// later one.
const BACKOFF_MINUTES: [i32; 5] = [1, 5, 15, 60, 240];
/// The backoff after the sixth attempt and every later one.
const BACKOFF_DAILY_MINUTES: i32 = 24 * 60;

/// The wait after attempt number `attempts` (1-based, the attempt just
/// made): 1, 5, 15, 60, 240 minutes, then a day.
pub fn backoff(attempts: i32) -> TimeDelta {
    let m = usize::try_from(attempts - 1)
        .ok()
        .and_then(|i| BACKOFF_MINUTES.get(i).copied())
        .unwrap_or(BACKOFF_DAILY_MINUTES);
    TimeDelta::minutes(i64::from(m))
}

/// One due URI, as selected.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RereadRow {
    /// The URI.
    pub uri: String,
    /// Its author.
    pub did: String,
    /// `e5_reread_next_at` as selected (`None`: the column's `-infinity`).
    pub next_at: Option<DateTime<Utc>>,
    /// `e5_reread_last_attempt_at` as selected (`None`: never attempted).
    pub last_attempt_at: Option<DateTime<Utc>>,
}

/// What an E5 answer says about the URI's live state.
#[derive(Debug, Clone, PartialEq, Eq)]
enum E5Says {
    /// A version or `live`: this CID is current at prism, since `at`.
    Current { cid: String, at: DateTime<Utc> },
    /// `RecordNotFound`.
    NotHeld,
    /// A failed read, or a parsed answer naming no version.
    Nothing,
}

impl E5Says {
    fn of(answer: &IndexAnswer) -> Self {
        match answer {
            IndexAnswer::Versions { versions, live, .. } => match (live, versions.first()) {
                (Some(l), _) => Self::Current {
                    cid: l.cid.clone(),
                    at: l.at,
                },
                (None, Some(v)) => Self::Current {
                    cid: v.cid.clone(),
                    at: v.indexed_at,
                },
                (None, None) => Self::Nothing,
            },
            IndexAnswer::NotFound { .. } => Self::NotHeld,
            IndexAnswer::Failed(_) => Self::Nothing,
        }
    }

    /// Whether the stored live state agrees with it.
    fn agrees(&self, stored: &LiveState) -> bool {
        match self {
            Self::Current { cid, .. } => {
                stored.deleted_at.is_none() && stored.current_cid.as_deref() == Some(cid)
            }
            Self::NotHeld => stored.deleted_at.is_some(),
            Self::Nothing => false,
        }
    }
}

/// Step 3's read of the author's PDS.
#[derive(Debug, Clone)]
struct PdsCheck {
    /// The database time just before the read was sent: its `state_at`.
    fetched_at: DateTime<Utc>,
    /// The answer.
    read: Read<RecordAnswer>,
    /// The account check (`getRepoStatus`, then `getLatestCommit`), when the
    /// author's PDS was known.
    account: Option<AccountRead>,
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    /// The URIs due for an E5 re-read now (module docs), earliest first,
    /// those past `after` when it is given, no
    /// lock taken. The active-label rule is applied per URI by the pass.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn e5_reread_rows(
        &self,
        after: Option<&RereadRow>,
    ) -> Result<Vec<RereadRow>, sqlx::Error> {
        sqlx::query_as(
            "SELECT s.uri, s.did,
                    nullif(s.e5_reread_next_at, '-infinity') AS next_at,
                    nullif(s.e5_reread_last_attempt_at, '-infinity') AS last_attempt_at
             FROM subject_record_state s
             WHERE s.e5_reread_due
               AND (s.e5_reread_next_at, s.uri)
                   > (coalesce($4, '-infinity'::timestamptz), $5)
               AND (s.e5_reread_next_at <= clock_timestamp()
                    OR EXISTS (
                        SELECT 1 FROM label l
                        WHERE l.val = $1 AND l.neg
                          AND ((left(l.uri, 512) = left(s.uri, 512)
                                AND cairn_key_digest(l.uri) = cairn_key_digest(s.uri)
                                AND l.uri = s.uri)
                               OR (left(l.uri, 512) = left(s.did, 512)
                                   AND cairn_key_digest(l.uri) = cairn_key_digest(s.did)
                                   AND l.uri = s.did))
                          AND l.cts::timestamptz > s.e5_reread_last_attempt_at
                          AND l.cts::timestamptz
                              <= clock_timestamp() - $2 * interval '1 second'))
             ORDER BY s.e5_reread_next_at, s.uri
             LIMIT $3",
        )
        .bind(TAKEDOWN)
        .bind(NEGATION_SETTLE_SECS)
        .bind(PASS_LIMIT)
        .bind(after.and_then(|r| r.next_at))
        .bind(after.map_or("", |r| r.uri.as_str()))
        .fetch_all(&self.pool)
        .await
    }

    /// One E5 re-read pass with `index` (the background E5 class): nothing
    /// while E5 is down or absent; each due URI attempted on its own, unless
    /// cairn's `!takedown` on it or its DID is active.
    ///
    /// # Errors
    ///
    /// A database error selecting or booking the rows; a URI's own failure is
    /// logged and tried again after its backoff.
    pub async fn e5_reread_pass(&self, index: &I) -> Result<PassReport, sqlx::Error> {
        let mut report = PassReport::default();
        if self.config.snapshot.e5_absent || self.e5_clock.since().is_some() {
            return Ok(report);
        }
        // A row passed over (its takedown is active) stays due and first in
        // the order: read on past such rows, so they hold up no others.
        let limit = usize::try_from(PASS_LIMIT).unwrap_or(usize::MAX);
        let mut rows = self.e5_reread_rows(None).await?.into_iter();
        let mut last: Option<RereadRow> = None;
        let pace = Pace::start();
        while report.attempted < limit && !pace.spent() {
            let row = match rows.next() {
                Some(r) => r,
                None if last.is_some() => {
                    rows = self.e5_reread_rows(last.take().as_ref()).await?.into_iter();
                    continue;
                }
                None => break,
            };
            // E5 may go down during the pass: stop there.
            if self.e5_clock.since().is_some() {
                break;
            }
            last = Some(row.clone());
            let active = {
                let mut c = self.pool.acquire().await?;
                self.own
                    .takedown_label_active(&mut c, &row.uri, &row.did)
                    .await?
            };
            if active {
                continue;
            }
            // Nor is an Umbrae post read while Umbrae-post reads are off: it
            // waits, and holds up no other.
            if read_tier(&row.uri) == ReadTier::Umbrae && !index.umbrae_reads() {
                continue;
            }
            // A public record prism does not index (a
            // non-member's, or any in kryphocron_only) is never at prism,
            // so its re-read is skipped, not failed: the episode stops as
            // `not_held` at once.
            if self.skipped_not_at_prism(&row).await? {
                continue;
            }
            report.attempted += 1;
            match self.e5_reread_one(&row, index).await {
                Ok(true) => report.booked += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(event = "e5_reread_failed", uri = %row.uri, error = %e);
                    // Booked too, or it would be first in every pass.
                    let mut c = self.pool.acquire().await?;
                    book(&mut c, &row).await?;
                }
            }
        }
        Ok(report)
    }

    /// Stop `row`'s episode without an attempt when prism cannot hold the
    /// record ([`crate::model::scope::prism_may_hold`]): `e5_reread_due`
    /// clears, `e5_reread_stopped_at` is set and `e5_state_at_stop` is
    /// `not_held`, logged `e5_reread_skipped`. Returns whether it stopped.
    async fn skipped_not_at_prism(&self, row: &RereadRow) -> Result<bool, sqlx::Error> {
        let Ok(subject) = crate::model::subject::Subject::record(&row.uri) else {
            return Ok(false);
        };
        let mode = self.scope.current().mode;
        if crate::model::scope::prism_may_hold(&mode, &subject, &*self.membership).await {
            return Ok(false);
        }
        let stopped = sqlx::query(
            "UPDATE subject_record_state
             SET e5_reread_due = false, e5_reread_stopped_at = clock_timestamp(),
                 e5_state_at_stop = 'not_held'
             WHERE uri = $1 AND e5_reread_due",
        )
        .bind(&row.uri)
        .execute(&self.pool)
        .await?
        .rows_affected()
            > 0;
        if stopped {
            tracing::info!(
                event = "e5_reread_skipped",
                uri = %row.uri,
                reason = "prism does not index this record",
                "the E5 re-read is skipped: this public record is not at prism"
            );
        }
        Ok(stopped)
    }

    /// One attempt (module docs). Returns whether it was booked.
    async fn e5_reread_one(&self, row: &RereadRow, index: &I) -> Result<bool, TxError> {
        let (uri, did) = (row.uri.as_str(), row.did.as_str());
        let deadline = Instant::now() + READ_BUDGET;
        // 1. The E5 read, its send time taken first on the database clock.
        let e5_sent_at = {
            let mut c = self.pool.acquire().await?;
            chain::e5_send_stamp(&mut c).await?
        };
        // An Umbrae post's goes by `POST`, and not at all while Umbrae-post
        // reads are off.
        let umbrae = read_tier(uri) == ReadTier::Umbrae;
        let e5 = chain::e5_versions(uri, index, Some(deadline), None).await;
        if chain::is_unread(&e5) {
            return Ok(false);
        }
        if !e5.is_token_miss() {
            self.e5_clock.record(&self.pool, e5.is_parsed()).await?;
        }
        let says = E5Says::of(&e5);
        // 2. The comparison, unlocked.
        let stored = {
            let mut c = self.pool.acquire().await?;
            live_state(&mut c, uri).await?
        };
        // An Umbrae post is never read from its author's PDS.
        let disagrees = !umbrae
            && !e5.is_degraded()
            && matches!(says, E5Says::Current { .. })
            && stored
                .as_ref()
                .is_some_and(|s| s.live_from_fallback && !says.agrees(s));
        // 3. The author's PDS, on a disagreement.
        let check = if disagrees {
            Some(self.pds_check(uri, did, deadline).await?)
        } else {
            None
        };
        // 4. One transaction under the URI's lock.
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_uri(uri).await?;
        // Nothing is written for a DID being purged or purged.
        if crate::purge::marked(tx.conn(), did).await? {
            tx.rollback().await?;
            return Ok(false);
        }
        let conn = tx.conn();
        let under_prism = self.own.under_prism_takedown(conn, uri, did).await?;
        let (collection, rkey) = split(uri);
        let input = ChainInput {
            e5_reread: true,
            ..ChainInput::new(
                uri,
                did,
                collection,
                rkey,
                &self.config.snapshot.public_sources,
            )
        };
        let outcome = ReadOutcome {
            answers: vec![Answer::Index(e5.clone())],
            completed: e5.is_parsed(),
            degraded: e5.is_degraded(),
            pds_host: None,
            account: None,
            e5_sent_at: Some(e5_sent_at),
        };
        let applied = chain::apply_read(conn, &input, &outcome, false, &*self.own).await?;
        // Whether this attempt's own E5 answer served the URI (a stored
        // version or a `live` field), for its PDS check's reading.
        let served = !applied.stored.is_empty()
            || matches!(&e5, IndexAnswer::Versions { live: Some(_), .. });
        if let Some(c) = &check
            && self.apply_check(conn, &input, c, &says, served).await?
        {
            reevaluate(conn, uri).await?;
        }
        let settles =
            e5.is_parsed() && !e5.is_degraded() && !(under_prism && says == E5Says::NotHeld);
        if settles {
            settle(conn, uri, &says).await?;
        }
        let booked = book(conn, row).await?;
        self.stop_at_the_limit(conn, uri, did).await?;
        crate::outbox::rows::join_uri(&mut tx, uri, did).await?;
        tx.commit().await?;
        Ok(booked)
    }

    /// Step 3: the account check (`getRepoStatus`, then `getLatestCommit`)
    /// at the author's PDS, then `getRecord` for an active repo, outside any
    /// lock, within the attempt's budget.
    async fn pds_check(
        &self,
        uri: &str,
        did: &str,
        deadline: Instant,
    ) -> Result<PdsCheck, sqlx::Error> {
        let host = chain::within(
            Some(deadline),
            None,
            self.resolver.resolve_author(did),
            || None,
        )
        .await
        .and_then(|d| d.pds_endpoint());
        let fetched_at: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.pool)
            .await?;
        let Some(host) = host else {
            return Ok(PdsCheck {
                fetched_at,
                read: Read {
                    sent_at: Utc::now(),
                    host: Url::parse("https://unresolved.invalid").expect("static url"),
                    outcome: RecordAnswer::Failed(ReadFailure::Fetch(
                        "the author's PDS is not known".into(),
                    )),
                },
                account: None,
            });
        };
        let (collection, rkey) = split(uri);
        let record = RecordRef {
            did,
            collection,
            rkey,
        };
        let account = chain::account_check(&*self.pds, &host, did, None, Some(deadline)).await;
        let read =
            chain::read_after_check(&*self.pds, &host, &record, &account, Some(deadline)).await;
        Ok(PdsCheck {
            fetched_at,
            read,
            account: Some(account),
        })
    }

    /// Step 4's PDS part: the answer as the live state, judged by the
    /// own-takedown rule for the host it was sent to. Returns whether the
    /// live state or the versions may have changed. A deletion it applies
    /// sets `e5_served_since_deletion` to `served`, whether this attempt's
    /// own E5 answer served the URI; one not applied (older than the
    /// stored `state_at`) leaves it.
    async fn apply_check(
        &self,
        conn: &mut PgConnection,
        input: &ChainInput<'_>,
        check: &PdsCheck,
        says: &E5Says,
        served: bool,
    ) -> Result<bool, sqlx::Error> {
        let (uri, did) = (input.uri, input.did);
        let read = &check.read;
        let judgment = match &read.outcome {
            RecordAnswer::Failed(f) if !matches!(f, ReadFailure::AccountInactive(_)) => {
                Judgment::default()
            }
            _ => {
                self.own
                    .judge(conn, &read.host, Covered::Record { uri, did }, read.sent_at)
                    .await?
            }
        };
        let account_active = check.account.as_ref().is_some_and(|a| {
            a.host == read.host && a.outcome == AccountStep::State(AccountState::Active)
        });
        match &read.outcome {
            RecordAnswer::Version(v) if judgment.version_first_party(account_active) => {
                if let Stored::Version { cid, .. } =
                    store_version(conn, checked_version(input, v, Provenance::AuthorPds)).await?
                {
                    apply_live(
                        conn,
                        uri,
                        did,
                        &LiveFact::Current(cid),
                        LiveSource::PdsFetchedAt(check.fetched_at),
                        true,
                    )
                    .await?;
                }
                Ok(true)
            }
            RecordAnswer::Version(v) => {
                // Under an account row of cairn's the PDS may pass the read
                // through to its appview: asserted, and it cannot speak for
                // the record.
                store_version(conn, checked_version(input, v, Provenance::SourceAsserted)).await?;
                take_e5_state(conn, uri, says).await?;
                Ok(true)
            }
            RecordAnswer::NotFound if !judgment.holds() => {
                let live = apply_live(
                    conn,
                    uri,
                    did,
                    &LiveFact::Deleted,
                    LiveSource::PdsFetchedAt(check.fetched_at),
                    true,
                )
                .await?;
                if live == LiveOutcome::Written {
                    note_deletion_reading(conn, uri, served).await?;
                }
                Ok(true)
            }
            _ if judgment.holds() => {
                take_e5_state(conn, uri, says).await?;
                Ok(true)
            }
            RecordAnswer::Failed(ReadFailure::AccountInactive(state)) => {
                tracing::warn!(
                    event = "pds_account_inactive",
                    did,
                    uri,
                    status = state.as_str()
                );
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// The stop (module docs), under the caller's lock: a URI still due at
    /// `reread_since` + 30 days + its paused time.
    async fn stop_at_the_limit(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        did: &str,
    ) -> Result<(), sqlx::Error> {
        let row: Option<(bool, Option<DateTime<Utc>>, DateTime<Utc>)> = sqlx::query_as(
            "SELECT e5_reread_due, reread_since, clock_timestamp()
             FROM subject_record_state WHERE uri = $1",
        )
        .bind(uri)
        .fetch_optional(&mut *conn)
        .await?;
        let Some((true, Some(since), now)) = row else {
            return Ok(());
        };
        if now < since + STOP_AFTER {
            return Ok(());
        }
        let paused = self.own.paused_time(conn, uri, did, since).await?;
        if now < since + STOP_AFTER + paused {
            return Ok(());
        }
        let at_stop: Option<String> = sqlx::query_scalar(
            "UPDATE subject_record_state
             SET e5_reread_due = false, e5_reread_stopped_at = clock_timestamp(),
                 e5_state_at_stop = e5_last_state
             WHERE uri = $1
             RETURNING e5_state_at_stop",
        )
        .bind(uri)
        .fetch_one(conn)
        .await?;
        let limit = match at_stop.as_deref() {
            Some("not_held") => "index_does_not_hold",
            _ => "index_still_disagrees",
        };
        tracing::info!(event = "e5_reread_stopped", uri, limit);
        Ok(())
    }

    /// A moderator's manual re-read of `uri`: for a kryphocron post whose live
    /// state came from its PDS, or with an episode running or stopped, a new
    /// episode; then an ordinary read like any other.
    ///
    /// # Errors
    ///
    /// A database or lock-order error.
    pub async fn manual_reread(&self, uri: &str, did: &str) -> Result<(), TxError> {
        // An Umbrae post's live state never comes from a PDS: no episode,
        // only the ordinary read (E5 alone).
        if read_tier(uri) == ReadTier::Kryphocron {
            let mut tx = OrderedTx::begin(&self.pool).await?;
            tx.lock_uri(uri).await?;
            if crate::purge::marked(tx.conn(), did).await? {
                tx.rollback().await?;
                return Ok(());
            }
            let restart: Option<bool> = sqlx::query_scalar(
                "SELECT live_from_fallback OR e5_reread_due OR e5_reread_stopped_at IS NOT NULL
                 FROM subject_record_state WHERE uri = $1",
            )
            .bind(uri)
            .fetch_optional(tx.conn())
            .await?;
            if restart == Some(true) {
                chain::start_reread_episode(tx.conn(), uri, did, Episode::Manual).await?;
            }
            tx.commit().await?;
        }
        self.reread(uri, did).await
    }
}

/// A version the PDS check served. It is flagged `e5_fallback`: the PDS
/// served it while E5 disagreed, so it is "not (yet) in prism's index"
/// until E5 serves it.
fn checked_version<'a>(
    input: &'a ChainInput<'a>,
    v: &'a crate::clients::pds::Version,
    provenance: Provenance,
) -> NewVersion<'a> {
    NewVersion {
        uri: input.uri,
        did: input.did,
        given_cid: v.cid.as_deref(),
        value: &v.value.0,
        source: SourceKind::Pds,
        provenance,
        e5_fallback: true,
        source_relay: None,
        indexed_at: None,
        intake: false,
    }
}

/// The PDS cannot speak for the record (its read is a failed read under
/// cairn's own takedown): E5's live state is taken and the marker clears.
async fn take_e5_state(
    conn: &mut PgConnection,
    uri: &str,
    says: &E5Says,
) -> Result<(), sqlx::Error> {
    if let E5Says::Current { cid, at } = says {
        sqlx::query(
            "UPDATE subject_record_state
             SET current_cid = $2, deleted_at = NULL, state_at = $3, source = 'prism_index',
                 live_from_fallback = false
             WHERE uri = $1",
        )
        .bind(uri)
        .bind(cid)
        .bind(at)
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// What a parsed, final answer clears (module docs, "What clears").
async fn settle(conn: &mut PgConnection, uri: &str, says: &E5Says) -> Result<(), sqlx::Error> {
    let Some(stored) = live_state(conn, uri).await? else {
        return Ok(());
    };
    // A `RecordNotFound` settles nothing while a fallback version is held,
    // even when it agrees with a stored deletion; and
    // it agrees with a stored deletion only once E5 has served the URI since
    // the deletion was read, though with no fallback
    // version held it still clears `e5_reread_due`.
    let (fallback_version, unserved) = if *says == E5Says::NotHeld {
        (
            fallback_version_held(conn, uri).await?,
            !served_since_deletion(conn, uri).await?,
        )
    } else {
        (false, false)
    };
    let agrees = says.agrees(&stored) && !fallback_version && !unserved;
    if stored.live_from_fallback && agrees {
        sqlx::query("UPDATE subject_record_state SET live_from_fallback = false WHERE uri = $1")
            .bind(uri)
            .execute(&mut *conn)
            .await?;
    }
    let marker = stored.live_from_fallback && !agrees;
    let clear = match says {
        E5Says::Current { .. } => !marker,
        E5Says::NotHeld => !fallback_version,
        E5Says::Nothing => false,
    };
    if clear {
        sqlx::query("UPDATE subject_record_state SET e5_reread_due = false WHERE uri = $1")
            .bind(uri)
            .execute(conn)
            .await?;
    }
    Ok(())
}

/// Book the attempt on the times `row` selected; returns whether it was
/// booked (another writer may have attempted the URI first).
async fn book(conn: &mut PgConnection, row: &RereadRow) -> Result<bool, sqlx::Error> {
    let minutes: Vec<i32> = BACKOFF_MINUTES.to_vec();
    Ok(sqlx::query(
        "UPDATE subject_record_state
         SET e5_reread_attempts = e5_reread_attempts + 1,
             e5_reread_last_attempt_at = clock_timestamp(),
             e5_reread_next_at = clock_timestamp()
                 + coalesce(($4::int[])[e5_reread_attempts + 1], $5) * interval '1 minute'
         WHERE uri = $1
           AND e5_reread_next_at = coalesce($2, '-infinity'::timestamptz)
           AND e5_reread_last_attempt_at = coalesce($3, '-infinity'::timestamptz)",
    )
    .bind(&row.uri)
    .bind(row.next_at)
    .bind(row.last_attempt_at)
    .bind(&minutes)
    .bind(BACKOFF_DAILY_MINUTES)
    .execute(conn)
    .await?
    .rows_affected()
        == 1)
}

#[cfg(test)]
mod tests;
