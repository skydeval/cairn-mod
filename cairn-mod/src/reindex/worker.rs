//! The re-index check's pass of the snapshot worker: asking
//! prism (E6), then the fallback steps where prism gives no conclusion.
//!
//! **Asking prism ([`Restore`]).** Open rows not yet concluded, at most once
//! a minute per subject, never before the `nextAttemptAt` of their last
//! answer, never after 7 days, never after `refused` or a conclusion that
//! leaves only the PDS step. Each labeler asks about its own subjects
//! (the kryphocron twin for `tools.kryphocron.*` URIs, the public one for the
//! rest), in batches the client halves on a `414`. A failed read changes no
//! row; a labeler's consecutive failed rounds back off 1, 2, 4 … 60 minutes
//! (reset by a `200`, in memory), and the first failure after a success logs
//! `restore_states_unavailable`.
//!
//! **An answer** is applied in one transaction (chain-tip lock, then the
//! row): the 30 s `changedAt` guard, the cycle mark, the answer table,
//! `prism_restore_failing` once after an hour of `restoring` /
//! `failed`.
//!
//! **The fallback steps** run only for a `postPrivate` or a DID with E5
//! evidence (`e5_served_at` set, or `takedown_capture_e5` not `not_held`),
//! from the due time: the latest of `due_at` (the attempts' backoff), the
//! negation plus `restore_grace_hours`, the end of the last wait plus the
//! grace (the latest confirmed lift of the subject's or its account's row,
//! the latest negation of the DID's `!takedown`), and, after `refused`, the
//! DID check's end plus the grace; and not while a `restoring` / `active` /
//! `removing` answer is fresh. They wait while an account row of the DID
//! may be applied, while the DID's `!takedown` stands, while the subject's
//! own PDS reads fall under the own-takedown rule, and while `e5 =
//! "absent"`. Then E1 (outside `full`), E5 (the URI; a DID's profile and up
//! to 25 tracked records), and on `RecordNotFound` the PDS step. A failed
//! attempt is retried 1, 5 and 15 minutes after the first, then daily; after
//! 7 days the note is written unverified.
//!
//! **The PDS step** (also after prism's `restored` with a not-back answer):
//! the usual read order at the author's PDS; a version is a
//! `prism_not_reindexed` note, `RecordNotFound` for every probe or a
//! deactivated or gone repo ends the check, a `takendown` repo with no row
//! of cairn's that may be applied is a failed attempt.

use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgConnection;
use tokio::time::Instant;
use url::Url;

use super::{
    ASK_EVERY, ASK_FOR, EndedBy, FAILING_FOR, FRESH_FOR, NoteCause, Outcome, PROBE_RECORDS,
    STALE_MARGIN, hide_by_e5, profile_uri, write_note,
};
use crate::clients::pds::{AccountState, AccountStep, RecordAnswer, RecordRef, RecordSource};
use crate::clients::prism::e6::{E6Client, LastAnswer, RestoreState, SubjectState};
use crate::config::Mode;
use crate::db::{OrderedTx, TxError};
use crate::intake::{AuthorResolver, Intake};
use crate::model::labeler::registry::Side;
use crate::model::labels::identity::{LabelerKind, kind_for_uri};
use crate::model::scope::{E1Caller, MemberStatus, MembershipSource};
use crate::model::snapshot::chain::{AppviewSource, IndexAnswer, IndexSource};
use crate::model::subject::POST_PRIVATE;
use crate::outbox::own_takedown::{Covered, OwnTakedownCheck};
use crate::workers::snapshot::{PASS_LIMIT, split};

/// The fallback's retry steps after a failed attempt: 1, 5 and 15 minutes
/// after the first, then daily for 7 days.
const STEPS: [TimeDelta; 10] = [
    TimeDelta::minutes(1),
    TimeDelta::minutes(4),
    TimeDelta::minutes(10),
    TimeDelta::days(1),
    TimeDelta::days(1),
    TimeDelta::days(1),
    TimeDelta::days(1),
    TimeDelta::days(1),
    TimeDelta::days(1),
    TimeDelta::days(1),
];

/// One identity's poll state (in memory, reset by a restart).
#[derive(Debug, Default)]
struct Poll {
    failures: u32,
    next_at: Option<Instant>,
    failing: bool,
}

/// Who a check asks prism as: the primary's two
/// identities, or a further labeler's identity by its DID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Asker {
    /// The primary's public identity.
    Public,
    /// The primary's kryphocron twin.
    Kryphocron,
    /// Another identity, by DID.
    Did(String),
}

impl Asker {
    fn name(&self) -> &str {
        match self {
            Self::Public => "public",
            Self::Kryphocron => "kryphocron",
            Self::Did(d) => d,
        }
    }
}

/// E6 for every identity the instance asks as, with their poll state: the
/// primary pair's clients, and each further identity's
/// ([`Restore::with_identity`]), each its own bucket.
#[derive(Debug)]
pub struct Restore {
    /// The primary public identity's client (DIDs and public records).
    pub public: E6Client,
    /// The primary twin's client (`tools.kryphocron.*` records).
    pub kryphocron: E6Client,
    others: std::collections::BTreeMap<String, E6Client>,
    polls: Mutex<std::collections::HashMap<Asker, Poll>>,
}

impl Restore {
    /// E6 over the primary pair's clients.
    pub fn new(public: E6Client, kryphocron: E6Client) -> Self {
        Self {
            public,
            kryphocron,
            others: std::collections::BTreeMap::new(),
            polls: Mutex::default(),
        }
    }

    /// These clients plus identity `did`'s (a further labeler's public
    /// identity or twin, signed as it).
    pub fn with_identity(mut self, did: &str, client: E6Client) -> Self {
        self.others.insert(did.to_owned(), client);
        self
    }

    fn client(&self, asker: &Asker) -> Option<&E6Client> {
        match asker {
            Asker::Public => Some(&self.public),
            Asker::Kryphocron => Some(&self.kryphocron),
            Asker::Did(d) => self.others.get(d),
        }
    }

    fn polls(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<Asker, Poll>> {
        self.polls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `asker` may ask now (not backing off).
    fn may_ask(&self, asker: &Asker) -> bool {
        self.polls()
            .get(asker)
            .and_then(|p| p.next_at)
            .is_none_or(|t| Instant::now() >= t)
    }

    fn failed(&self, asker: &Asker, error: &str) {
        let mut polls = self.polls();
        let p = polls.entry(asker.clone()).or_default();
        p.failures += 1;
        let minutes = 1u64 << (p.failures - 1).min(6);
        p.next_at = Some(Instant::now() + std::time::Duration::from_secs(60 * minutes.min(60)));
        if !p.failing {
            p.failing = true;
            tracing::warn!(
                event = "restore_states_unavailable",
                labeler = asker.name(),
                error
            );
        }
    }

    fn succeeded(&self, asker: &Asker) {
        self.polls().remove(asker);
    }
}

/// A check row as the pass reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Row {
    id: i64,
    subject_did: String,
    subject_uri: Option<String>,
    negation_label_id: i64,
    negated_at: DateTime<Utc>,
    due_at: DateTime<Utc>,
    attempts: i32,
    pds_step: bool,
    follows_did: bool,
    prism_state: Option<String>,
    prism_last_answer: Option<String>,
    prism_changed_at: Option<DateTime<Utc>>,
    prism_next_attempt_at: Option<DateTime<Utc>>,
    prism_read_at: Option<DateTime<Utc>>,
    prism_failing_since: Option<DateTime<Utc>>,
    prism_cycle_seen: bool,
    /// The identities to ask as; empty: the subject's routed
    /// identity of the primary.
    ask_as: Vec<i64>,
}

const ROW: &str = "id, subject_did, subject_uri, negation_label_id, negated_at, due_at, attempts,
     pds_step, follows_did, prism_state, prism_last_answer, prism_changed_at,
     prism_next_attempt_at, prism_read_at, prism_failing_since, prism_cycle_seen, ask_as";

impl Row {
    fn subject(&self) -> &str {
        self.subject_uri.as_deref().unwrap_or(&self.subject_did)
    }

    /// The primary identity the subject routes to: the default asker.
    /// `None` for a URI no identity serves, which is never asked about.
    fn routed(&self) -> Option<Asker> {
        match self
            .subject_uri
            .as_deref()
            .map_or(Ok(LabelerKind::Public), kind_for_uri)
        {
            Ok(LabelerKind::Public) => Some(Asker::Public),
            Ok(LabelerKind::Kryphocron) => Some(Asker::Kryphocron),
            Err(_) => None,
        }
    }

    /// Who this check asks as: each identity of `ask_as` known to
    /// `identities`, else the routed one.
    fn askers(&self, identities: &std::collections::HashMap<i64, Asker>) -> Vec<Asker> {
        let mut out: Vec<Asker> = Vec::new();
        for id in &self.ask_as {
            if let Some(a) = identities.get(id)
                && !out.contains(a)
            {
                out.push(a.clone());
            }
        }
        if out.is_empty() {
            out.extend(self.routed());
        }
        out
    }
}

/// What one pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReindexReport {
    /// Subjects asked of prism.
    pub asked: usize,
    /// Answers applied.
    pub answered: usize,
    /// Rows ended.
    pub ended: usize,
    /// Fallback or PDS-step attempts made.
    pub attempts: usize,
}

/// What the fallback steps or the PDS step came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// A wait holds: nothing changes.
    Wait,
    /// A failed attempt: retried on the backoff.
    Failed,
    /// The check ends.
    End(Outcome, Option<NoteCause>),
}

/// The waits' facts for a row, read with no lock.
#[derive(Debug, Clone, sqlx::FromRow)]
struct Waits {
    /// An account row of the DID may still be applied.
    account_held: bool,
    /// The subject's own PDS reads fall under the own-takedown rule: its
    /// record row (a URI) or account row (a DID) may be applied or was
    /// confirmed within the settle margin.
    own_held: bool,
    /// The latest end of a wait (a confirmed lift, a DID negation).
    waits_end: Option<DateTime<Utc>>,
    /// E5 has served the subject (for a DID, its profile or a record).
    served: bool,
    /// `takedown_capture_e5` of the subject (for a DID, its profile).
    capture_e5: Option<String>,
    /// The database clock.
    now: DateTime<Utc>,
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    fn grace(&self) -> TimeDelta {
        TimeDelta::hours(i64::from(self.config.prism.restore_grace_hours))
    }

    /// One re-index pass: ask prism (when `restore` is given), then step up
    /// to [`PASS_LIMIT`] open rows, starting after the id in `after` and
    /// wrapping round, and leave `after` at the last row stepped. Open rows
    /// stay open for days (the grace, `active`, the waits), so stepping the
    /// lowest ids each pass would leave every row past the first
    /// [`PASS_LIMIT`] unstepped; the rotation reaches each in turn, and with
    /// at most [`PASS_LIMIT`] open rows every one is stepped every pass.
    ///
    /// # Errors
    ///
    /// A database error selecting the rows; a row's own failure is logged
    /// and leaves it as it was.
    pub async fn reindex_pass(
        &self,
        index: &I,
        restore: Option<&Restore>,
        after: &AtomicI64,
    ) -> Result<ReindexReport, sqlx::Error> {
        let mut report = ReindexReport::default();
        if let Some(r) = restore {
            self.ask(r, &mut report).await?;
        }
        let rows: Vec<Row> = sqlx::query_as(&format!(
            "SELECT {ROW} FROM prism_reindex_check WHERE ended_at IS NULL
             ORDER BY (id <= $2), id LIMIT $1"
        ))
        .bind(PASS_LIMIT)
        .bind(after.load(Ordering::Relaxed))
        .fetch_all(&self.pool)
        .await?;
        if let Some(last) = rows.last() {
            after.store(last.id, Ordering::Relaxed);
        }
        for row in rows {
            match self.step(index, &row).await {
                Ok((ended, attempted)) => {
                    report.ended += usize::from(ended);
                    report.attempts += usize::from(attempted);
                }
                Err(e) => tracing::warn!(
                    event = "reindex_check_failed",
                    id = row.id,
                    subject = row.subject(),
                    error = %e
                ),
            }
        }
        Ok(report)
    }

    /// Ask prism about every row that may be asked now.
    async fn ask(&self, restore: &Restore, report: &mut ReindexReport) -> Result<(), sqlx::Error> {
        let rows: Vec<Row> = sqlx::query_as(&format!(
            "SELECT {ROW} FROM prism_reindex_check
             WHERE ended_at IS NULL AND NOT follows_did AND NOT pds_step
               AND negated_at + $1 > clock_timestamp()
               AND (prism_asked_at IS NULL OR prism_asked_at <= clock_timestamp() - $2)
               AND (prism_next_attempt_at IS NULL OR prism_next_attempt_at <= clock_timestamp())
             ORDER BY prism_asked_at NULLS FIRST, id
             LIMIT 1000"
        ))
        .bind(ASK_FOR)
        .bind(ASK_EVERY)
        .fetch_all(&self.pool)
        .await?;
        // Each check asks as every identity in its `ask_as`, each through
        // its own client and bucket.
        let wanted: Vec<i64> = rows.iter().flat_map(|r| r.ask_as.iter().copied()).collect();
        let identities: std::collections::HashMap<i64, Asker> = if wanted.is_empty() {
            std::collections::HashMap::new()
        } else {
            sqlx::query_as::<_, (i64, i64, String, String)>(
                "SELECT id, labeler_id, side, did FROM labeler_identity WHERE id = ANY($1)",
            )
            .bind(&wanted)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .filter_map(|(id, labeler, side, did)| {
                // An identity whose side does not parse is not asked as.
                let a = match (
                    labeler == crate::model::labeler::PRIMARY,
                    Side::parse(&side)?,
                ) {
                    (true, Side::Kryphocron) => Asker::Kryphocron,
                    (true, Side::Public) => Asker::Public,
                    (false, _) => Asker::Did(did),
                };
                Some((id, a))
            })
            .collect()
        };
        let mut groups: std::collections::BTreeMap<Asker, Vec<&Row>> =
            std::collections::BTreeMap::new();
        for r in &rows {
            for a in r.askers(&identities) {
                groups.entry(a).or_default().push(r);
            }
        }
        // Per check, each asker's answer: `None` for a failed or missing one.
        let mut answers: std::collections::HashMap<i64, Vec<(Asker, Option<SubjectState>)>> =
            std::collections::HashMap::new();
        for (asker, mine) in &groups {
            let Some(client) = restore.client(asker) else {
                continue;
            };
            if !restore.may_ask(asker) {
                continue;
            }
            let ids: Vec<i64> = mine.iter().map(|r| r.id).collect();
            sqlx::query(
                "UPDATE prism_reindex_check SET prism_asked_at = clock_timestamp()
                 WHERE id = ANY($1)",
            )
            .bind(&ids)
            .execute(&self.pool)
            .await?;
            let subjects: Vec<String> = mine.iter().map(|r| r.subject().to_owned()).collect();
            report.asked += subjects.len();
            match client.restore_states(&subjects).await {
                Err(e) => restore.failed(asker, &e.to_string()),
                Ok(states) => {
                    restore.succeeded(asker);
                    for row in mine {
                        let s = states.iter().find(|s| s.subject == row.subject()).cloned();
                        answers.entry(row.id).or_default().push((asker.clone(), s));
                    }
                }
            }
        }
        for row in &rows {
            let Some(got) = answers.get(&row.id) else {
                continue;
            };
            let Some(s) = combine(&row.askers(&identities), got) else {
                continue;
            };
            match self.apply_answer(row, &s).await {
                Ok(ended) => {
                    report.answered += 1;
                    report.ended += usize::from(ended);
                }
                Err(e) => tracing::warn!(
                    event = "reindex_check_failed",
                    id = row.id,
                    subject = row.subject(),
                    error = %e
                ),
            }
        }
        Ok(())
    }

    /// Apply one usable answer to `asked` (the answer table), in one
    /// transaction. Returns whether the row ended.
    async fn apply_answer(&self, asked: &Row, s: &SubjectState) -> Result<bool, TxError> {
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_chain_tip().await?;
        let now = tx.db_now().await?;
        let conn = tx.after_chain_tip()?;
        let Some(r): Option<Row> = sqlx::query_as(&format!(
            "SELECT {ROW} FROM prism_reindex_check
             WHERE id = $1 AND negation_label_id = $2 AND ended_at IS NULL FOR UPDATE"
        ))
        .bind(asked.id)
        .bind(asked.negation_label_id)
        .fetch_optional(&mut *conn)
        .await?
        else {
            return Ok(false);
        };
        let terminal = matches!(s.state, RestoreState::Restored | RestoreState::Abandoned);
        // A terminal answer from a past cycle reads as "not yet".
        let not_yet = terminal && s.changed_at.is_none_or(|c| c < r.negated_at - STALE_MARGIN);
        let failing =
            s.state == RestoreState::Restoring && s.last_answer == Some(LastAnswer::Failed);
        let failing_since = failing.then(|| r.prism_failing_since.unwrap_or(now));
        if let (Some(since), Some(read)) =
            (r.prism_failing_since.filter(|_| failing), r.prism_read_at)
            && read < since + FAILING_FOR
            && now >= since + FAILING_FOR
        {
            tracing::warn!(
                event = "prism_restore_failing",
                did = %r.subject_did,
                uri = r.subject_uri.as_deref().unwrap_or_default()
            );
        }
        let mut follows = false;
        let mut pds_step = false;
        let mut end = None;
        if !not_yet {
            match (s.state, s.last_answer) {
                (RestoreState::Restored, Some(LastAnswer::Found)) => {
                    end = Some((Outcome::Restored, None));
                }
                (RestoreState::Restored, Some(LastAnswer::Deleted | LastAnswer::Gone)) => {
                    end = Some((Outcome::NothingToReindex, None));
                }
                (RestoreState::Restored, Some(LastAnswer::Refused)) if r.subject_uri.is_some() => {
                    follows = true;
                }
                (RestoreState::Restored, _) => pds_step = true,
                (RestoreState::Abandoned, _) => {
                    end = Some((Outcome::Note, Some(NoteCause::PrismAbandoned)));
                }
                (RestoreState::None, _) if r.prism_cycle_seen => {
                    end = Some((Outcome::HeldElsewhere, None));
                }
                _ => {}
            }
        }
        let cycle = r.prism_cycle_seen
            || matches!(
                s.state,
                RestoreState::Removing | RestoreState::Active | RestoreState::Restoring
            );
        sqlx::query(
            "UPDATE prism_reindex_check SET
                 prism_state = $2, prism_last_answer = $3, prism_changed_at = $4,
                 prism_updated_at = $5, prism_waiting_since = $6, prism_next_attempt_at = $7,
                 prism_read_at = $8, prism_failing_since = $9, prism_cycle_seen = $10,
                 follows_did = follows_did OR $11, pds_step = pds_step OR $12,
                 due_at = CASE WHEN $12 THEN $8 ELSE due_at END,
                 attempts = CASE WHEN $12 THEN 0 ELSE attempts END
             WHERE id = $1",
        )
        .bind(r.id)
        .bind(s.state.as_str())
        .bind(s.last_answer.map(LastAnswer::as_str))
        .bind(s.changed_at)
        .bind(s.updated_at)
        .bind(s.waiting_since)
        .bind(s.next_attempt_at)
        .bind(now)
        .bind(failing_since)
        .bind(cycle)
        .bind(follows)
        .bind(pds_step)
        .execute(&mut *conn)
        .await?;
        let ended = match end {
            Some((outcome, note)) => {
                let last = s.last_answer.map(LastAnswer::as_str);
                end_row(conn, &r, EndedBy::Prism, outcome, note, true, last).await?;
                true
            }
            None => false,
        };
        tx.commit().await?;
        Ok(ended)
    }

    /// The waits' facts for `row` (no lock).
    async fn waits(&self, conn: &mut PgConnection, row: &Row) -> Result<Waits, sqlx::Error> {
        let account = row.subject_uri.is_none();
        let probe = row
            .subject_uri
            .clone()
            .unwrap_or_else(|| profile_uri(&row.subject_did));
        let settle = TimeDelta::seconds(i64::from(self.config.enforcement.reversal_settle_secs));
        // The record arms bind the outbox record key's prefix and digest of
        // the probe URI, the label arm the URI key's of the DID; each outbox
        // scan has its own alias.
        let record = |a: &str| {
            format!(
                "{a}.kind = 'record' AND left({a}.uri, 512) = left($2, 512) \
                 AND cairn_key_digest({a}.uri) = cairn_key_digest($2) AND {a}.uri = $2"
            )
        };
        sqlx::query_as(&format!(
            "SELECT
                 EXISTS (SELECT 1 FROM enforcement_outbox oa
                         WHERE oa.kind = 'account' AND oa.did = $1 AND oa.target_kind = 'pds'
                           AND {oa_applied})
                     AS account_held,
                 EXISTS (SELECT 1 FROM enforcement_outbox oo
                         WHERE ((NOT $3 AND {oo_record})
                                OR ($3 AND oo.kind = 'account' AND oo.did = $1))
                           AND oo.target_kind = 'pds'
                           AND ({oo_applied} OR oo.pushed_confirmed_at >= $4))
                     AS own_held,
                 (SELECT max(t) FROM (
                      SELECT CASE WHEN isfinite(ow.pushed_confirmed_at)
                                  THEN ow.pushed_confirmed_at END AS t
                      FROM enforcement_outbox ow
                      WHERE ((ow.kind = 'account' AND ow.did = $1)
                             OR (NOT $3 AND {ow_record}))
                        AND ow.target_kind = 'pds'
                      UNION ALL
                      SELECT l.cts::timestamptz FROM label l
                      WHERE left(l.uri, 512) = left($1, 512)
                        AND cairn_key_digest(l.uri) = cairn_key_digest($1) AND l.uri = $1
                        AND l.val = '!takedown' AND l.neg) w)
                     AS waits_end,
                 EXISTS (SELECT 1 FROM subject_record_state
                         WHERE e5_served_at IS NOT NULL AND (uri = $2 OR ($3 AND did = $1)))
                     AS served,
                 (SELECT takedown_capture_e5 FROM subject_record_state WHERE uri = $2)
                     AS capture_e5,
                 clock_timestamp() AS now",
            oa_applied = crate::outbox::may_be_applied("oa"),
            oo_applied = crate::outbox::may_be_applied("oo"),
            oo_record = record("oo"),
            ow_record = record("ow"),
        ))
        .bind(&row.subject_did)
        .bind(&probe)
        .bind(account)
        .bind(Utc::now() - settle)
        .fetch_one(conn)
        .await
    }

    /// Whether `row` has fallback steps: a `postPrivate` or a DID,
    /// with E5 evidence.
    fn has_fallback(row: &Row, w: &Waits) -> bool {
        let kind = row
            .subject_uri
            .as_deref()
            .is_none_or(|u| split(u).0 == POST_PRIVATE);
        kind && (w.served || w.capture_e5.as_deref() != Some("not_held"))
    }

    /// One row's step. Returns (ended, attempted).
    async fn step(&self, index: &I, row: &Row) -> Result<(bool, bool), TxError> {
        let mut c = self.pool.acquire().await?;
        let w = self.waits(&mut c, row).await?;
        let did_down = self
            .own
            .takedown_labels_active(&mut c, &profile_uri(&row.subject_did), &row.subject_did)
            .await?
            .1;
        // The steps also wait while a prism-removing takedown of the
        // instance stands on the subject, so another labeler's takedown
        // is never read as "prism did not re-index".
        let removing = super::prism_removing_stands(&mut c, row.subject(), None).await?;
        let has_fallback = Self::has_fallback(row, &w);
        let grace = self.grace();
        let mut due = row.due_at.max(row.negated_at + grace);
        if let Some(end) = w.waits_end {
            due = due.max(end + grace);
        }
        if row.follows_did {
            // `refused`: follow the author DID's own check.
            type DidCheck = (
                Option<DateTime<Utc>>,
                Option<String>,
                Option<String>,
                Option<DateTime<Utc>>,
            );
            let did: Option<DidCheck> = sqlx::query_as(
                "SELECT ended_at, ended_by, outcome, prism_changed_at FROM prism_reindex_check
                 WHERE subject_did = $1 AND coalesce(subject_uri, '') = ''",
            )
            .bind(&row.subject_did)
            .fetch_optional(&mut *c)
            .await?;
            let open = did.as_ref().is_some_and(|d| d.0.is_none());
            let concluded_since = did.as_ref().is_some_and(|d| {
                d.1.as_deref() == Some("prism")
                    && matches!((d.3, row.prism_changed_at), (Some(a), Some(b)) if a >= b)
            });
            drop(c);
            if !(did_down || open || concluded_since) {
                return self
                    .end(row, EndedBy::Prism, Outcome::HeldElsewhere, None)
                    .await;
            }
            if did_down || open {
                return Ok((false, false));
            }
            let (ended_at, _, outcome, _) = did.expect("a concluded DID check");
            match outcome.as_deref() {
                Some("restored" | "nothing_to_reindex" | "not_member") if has_fallback => {
                    // Due a grace after the DID's check ended (not after the
                    // record's own negation).
                    due = row.due_at;
                    if let Some(end) = w.waits_end {
                        due = due.max(end + grace);
                    }
                    if let Some(at) = ended_at {
                        due = due.max(at + grace);
                    }
                }
                Some("held_elsewhere" | "unanswered") => {
                    return self
                        .end(row, EndedBy::Prism, Outcome::HeldElsewhere, None)
                        .await;
                }
                _ => {
                    return self
                        .end(row, EndedBy::Prism, Outcome::HeldByAccount, None)
                        .await;
                }
            }
            return self
                .fallback(index, row, &w, did_down || removing, due)
                .await;
        }
        drop(c);
        if row.pds_step {
            // prism finished without the subject: the PDS step alone, with
            // its waits but not the grace again.
            if w.account_held || w.own_held || removing || row.due_at > w.now {
                return Ok((false, false));
            }
            let s = self.pds_step(row).await;
            return self.book(row, EndedBy::Prism, s).await;
        }
        if row.negated_at + super::ASK_FOR <= w.now {
            if row.prism_state.as_deref() == Some("active") {
                return self
                    .end(row, EndedBy::Prism, Outcome::HeldElsewhere, None)
                    .await;
            }
            if !has_fallback {
                tracing::info!(
                    event = "reindex_check_unanswered",
                    did = %row.subject_did,
                    uri = row.subject_uri.as_deref().unwrap_or_default()
                );
                return self
                    .end(row, EndedBy::Fallback, Outcome::Unanswered, None)
                    .await;
            }
        }
        if !has_fallback {
            return Ok((false, false));
        }
        let fresh = matches!(
            row.prism_state.as_deref(),
            Some("restoring" | "active" | "removing")
        ) && row.prism_read_at.is_some_and(|read| {
            w.now < read.max(row.prism_next_attempt_at.unwrap_or(read)) + FRESH_FOR
        });
        if fresh {
            return Ok((false, false));
        }
        self.fallback(index, row, &w, did_down || removing, due)
            .await
    }

    /// The fallback steps, when due and not waiting.
    async fn fallback(
        &self,
        index: &I,
        row: &Row,
        w: &Waits,
        did_down: bool,
        due: DateTime<Utc>,
    ) -> Result<(bool, bool), TxError> {
        if w.account_held || did_down || w.own_held || self.config.snapshot.e5_absent {
            return Ok((false, false));
        }
        if due > w.now {
            return Ok((false, false));
        }
        let s = self.fallback_steps(index, row).await?;
        self.book(row, EndedBy::Fallback, s).await
    }

    /// E1, E5, then the PDS step.
    async fn fallback_steps(&self, index: &I, row: &Row) -> Result<Step, sqlx::Error> {
        let did = &row.subject_did;
        if self.scope.current().mode.effective() != Some(Mode::Full) {
            match self
                .membership
                .memberships(std::slice::from_ref(did), E1Caller::Background)
                .await
            {
                Ok(m) => match m.statuses.get(did) {
                    Some(MemberStatus::NotMember) => {
                        return Ok(Step::End(Outcome::NotMember, None));
                    }
                    Some(MemberStatus::Member) => {}
                    _ => return Ok(Step::Failed),
                },
                Err(_) => return Ok(Step::Failed),
            }
        }
        let probes = self.probes(row).await?;
        for p in &probes {
            match index.get_record_versions(p).await {
                IndexAnswer::Versions { versions, live, .. }
                    if !versions.is_empty() || live.is_some() =>
                {
                    self.e5_served(p, did).await?;
                    return Ok(Step::End(Outcome::Restored, None));
                }
                IndexAnswer::NotFound { degraded: false } => {}
                _ => return Ok(Step::Failed),
            }
        }
        Ok(self.pds_step(row).await)
    }

    /// E5 served `uri`: stamp it and hide its subject's notes.
    async fn e5_served(&self, uri: &str, did: &str) -> Result<(), sqlx::Error> {
        let mut c = self.pool.acquire().await?;
        sqlx::query(
            "INSERT INTO subject_record_state (uri, did, e5_served_at)
             VALUES ($1, $2, clock_timestamp())
             ON CONFLICT (uri) DO UPDATE SET e5_served_at = clock_timestamp()",
        )
        .bind(uri)
        .bind(did)
        .execute(&mut *c)
        .await?;
        hide_by_e5(&mut c, uri, did).await?;
        Ok(())
    }

    /// The probe URIs: the URI, or a DID's profile and up to 25 tracked
    /// records.
    async fn probes(&self, row: &Row) -> Result<Vec<String>, sqlx::Error> {
        if let Some(u) = &row.subject_uri {
            return Ok(vec![u.clone()]);
        }
        let profile = profile_uri(&row.subject_did);
        let mut out = vec![profile.clone()];
        out.extend(
            sqlx::query_scalar::<_, String>(
                "SELECT uri FROM subject_record_state WHERE did = $1 AND uri <> $2
                 ORDER BY uri LIMIT $3",
            )
            .bind(&row.subject_did)
            .bind(&profile)
            .bind(PROBE_RECORDS)
            .fetch_all(&self.pool)
            .await?,
        );
        Ok(out)
    }

    /// The PDS step: the usual read order for the probe URIs.
    async fn pds_step(&self, row: &Row) -> Step {
        let did = row.subject_did.as_str();
        let probes = match self.probes(row).await {
            Ok(p) => p,
            Err(_) => return Step::Failed,
        };
        let host: Option<Url> = self
            .resolver
            .resolve_author(did)
            .await
            .and_then(|d| d.pds_endpoint());
        let Some(host) = host else {
            return Step::Failed;
        };
        let account = self.pds.account_state(&host, did).await;
        match &account.outcome {
            AccountStep::State(AccountState::Active) => {}
            AccountStep::State(AccountState::Deactivated | AccountState::Gone) => {
                return Step::End(Outcome::NothingToReindex, None);
            }
            AccountStep::State(AccountState::Takendown) => {
                // Under a row of cairn's the step would still be waiting;
                // otherwise another party's takedown: a failed read.
                return match self
                    .judge(&host, Covered::Account { did }, account.sent_at)
                    .await
                {
                    Ok(true) => Step::Wait,
                    _ => Step::Failed,
                };
            }
            AccountStep::Failed(_) => return Step::Failed,
        }
        for p in &probes {
            let (collection, rkey) = split(p);
            let record = RecordRef {
                did,
                collection,
                rkey,
            };
            let read = self.pds.get_record(&host, &record, None).await;
            match read.outcome {
                RecordAnswer::Version(_) => {
                    return Step::End(Outcome::Note, Some(NoteCause::PrismNotReindexed));
                }
                RecordAnswer::NotFound => {
                    let covered = Covered::Record { uri: p, did };
                    match self.judge(&host, covered, read.sent_at).await {
                        Ok(false) => {}
                        Ok(true) => return Step::Wait,
                        Err(_) => return Step::Failed,
                    }
                }
                RecordAnswer::Failed(_) => return Step::Failed,
            }
        }
        Step::End(Outcome::NothingToReindex, None)
    }

    async fn judge(
        &self,
        host: &Url,
        covered: Covered<'_>,
        sent_at: DateTime<Utc>,
    ) -> Result<bool, sqlx::Error> {
        let mut c = self.pool.acquire().await?;
        Ok(self
            .own
            .judge(&mut c, host, covered, sent_at)
            .await?
            .holds())
    }

    /// Book a step's result on `row`.
    async fn book(&self, row: &Row, by: EndedBy, step: Step) -> Result<(bool, bool), TxError> {
        match step {
            Step::Wait => Ok((false, false)),
            Step::End(outcome, note) => {
                let ended = self.end(row, by, outcome, note).await?.0;
                Ok((ended, true))
            }
            Step::Failed => {
                let mut tx = OrderedTx::begin(&self.pool).await?;
                tx.lock_chain_tip().await?;
                let now = tx.db_now().await?;
                let conn = tx.after_chain_tip()?;
                let n = usize::try_from(row.attempts).unwrap_or(0);
                let ended = match STEPS.get(n) {
                    Some(step) => {
                        sqlx::query(
                            "UPDATE prism_reindex_check SET attempts = attempts + 1, due_at = $3
                             WHERE id = $1 AND negation_label_id = $2 AND ended_at IS NULL",
                        )
                        .bind(row.id)
                        .bind(row.negation_label_id)
                        .bind(now + *step)
                        .execute(&mut *conn)
                        .await?;
                        false
                    }
                    // The backoff ran out: the note, unverified.
                    None => {
                        let last = by_prism_answer(row, by);
                        end_row(
                            conn,
                            row,
                            by,
                            Outcome::Note,
                            Some(NoteCause::PrismNotReindexed),
                            false,
                            last.as_deref(),
                        )
                        .await?
                    }
                };
                tx.commit().await?;
                Ok((ended, true))
            }
        }
    }

    /// End `row` (with a verified note when `note` is given).
    async fn end(
        &self,
        row: &Row,
        by: EndedBy,
        outcome: Outcome,
        note: Option<NoteCause>,
    ) -> Result<(bool, bool), TxError> {
        let mut tx = OrderedTx::begin(&self.pool).await?;
        tx.lock_chain_tip().await?;
        let conn = tx.after_chain_tip()?;
        let last = by_prism_answer(row, by);
        let ended = end_row(conn, row, by, outcome, note, true, last.as_deref()).await?;
        tx.commit().await?;
        Ok((ended, false))
    }
}

/// The answer a check uses: the first answer other than
/// `none` from any identity asked, in ask order; `none` only when every
/// identity answered `none`; else no answer this round.
fn combine(askers: &[Asker], got: &[(Asker, Option<SubjectState>)]) -> Option<SubjectState> {
    let mut all_answered = true;
    let mut none = None;
    for a in askers {
        match got
            .iter()
            .find(|(g, _)| g == a)
            .and_then(|(_, s)| s.as_ref())
        {
            Some(s) if s.state != RestoreState::None => return Some(s.clone()),
            Some(s) => {
                none.get_or_insert_with(|| s.clone());
            }
            None => all_answered = false,
        }
    }
    if all_answered { none } else { None }
}

/// prism's last answer for a note: only when prism's answer led to it.
fn by_prism_answer(row: &Row, by: EndedBy) -> Option<String> {
    (by == EndedBy::Prism)
        .then(|| row.prism_last_answer.clone())
        .flatten()
}

/// End `row` if it is still the same open check, writing `note` (with
/// `verified`) in the same transaction. Returns whether it ended.
async fn end_row(
    conn: &mut PgConnection,
    row: &Row,
    by: EndedBy,
    outcome: Outcome,
    note: Option<NoteCause>,
    verified: bool,
    prism_last_answer: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let mut outcome = outcome;
    let still: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM prism_reindex_check
                        WHERE id = $1 AND negation_label_id = $2 AND ended_at IS NULL)",
    )
    .bind(row.id)
    .bind(row.negation_label_id)
    .fetch_one(&mut *conn)
    .await?;
    if !still {
        return Ok(false);
    }
    if let Some(cause) = note {
        let written = write_note(
            conn,
            &row.subject_did,
            row.subject_uri.as_deref(),
            cause,
            verified,
            prism_last_answer,
        )
        .await?;
        if !written {
            // A purging or purged DID: nothing is left to re-index.
            outcome = Outcome::NothingToReindex;
        }
    }
    sqlx::query(
        "UPDATE prism_reindex_check
         SET ended_at = clock_timestamp(), ended_by = $2, outcome = $3
         WHERE id = $1",
    )
    .bind(row.id)
    .bind(by.as_str())
    .bind(outcome.as_str())
    .execute(conn)
    .await?;
    tracing::info!(
        event = "reindex_check_ended",
        did = %row.subject_did,
        uri = row.subject_uri.as_deref().unwrap_or_default(),
        ended_by = by.as_str(),
        outcome = outcome.as_str()
    );
    Ok(true)
}
