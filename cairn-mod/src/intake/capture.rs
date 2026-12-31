//! The capture before a takedown.
//!
//! Every takedown, in every mode, first reads the subject's sources as a
//! capture read, before its event transaction and within its budget; the
//! label is never emitted before the capture has been tried.
//!
//! **What is read** ([`Intake::capture_read`]):
//!
//! - a `postPrivate`: **both** E5 and the author's PDS, whatever E5 answers.
//!   The PDS read starts once DID resolution returns, concurrently with E5,
//!   and each gets the rest of the budget (no E5 cap). Under `e5 =
//!   "absent"` only the PDS is read;
//! - an Umbrae post: E5 alone, by `POST` ([`chain::read_umbrae`]),
//!   and nothing while Umbrae-post reads are off;
//! - a public record: `public_sources` in order, as a capture read; when
//!   `"prism"` answered with a version (or a `live` field) and `"pds"` is
//!   listed, the author's PDS is read too, after `"prism"`'s answer. A source
//!   before `"prism"` that answers leaves the PDS
//!   `not_read` unless the order reached it.
//!
//! **What is applied** ([`apply_capture`], under the URI's lock): E5's answer
//! then the PDS's, by the ordinary rules ([`chain::apply_read`], the
//! own-takedown rule included). The PDS's version is flagged `e5_fallback`
//! unless E5 served that CID; when the two agree (E5 not `degraded`) the
//! `live_from_fallback` marker is cleared and no re-read is set. A PDS
//! `RecordNotFound` outside the rule while E5 served a version is a held
//! disagreement: the URI gets `e5_reread_due`. Then the URI's outcome:
//! `takedown_capture` (`captured`, `deleted`, `failed`),
//! `takedown_capture_e5` (`version`, `not_held`, `failed`, `absent`; an E5
//! `RecordNotFound` under cairn's own takedown at prism records nothing),
//! `takedown_capture_pds` (`ok`, `own_takedown`, `failed`, `not_read`), and
//! `takedown_capture_at`. While a takedown of the subject (the record, or
//! its account) stands, a `captured` or `captured_late` outcome is never
//! replaced by `failed` or `deleted`, and a `version`, `failed` or `absent`
//! E5 outcome never by `not_held`. The outcome columns are written only in
//! the takedown's own event transaction ([`record_outcome`],
//! [`record_account_outcomes`]), so a capture whose takedown never commits
//! leaves them as they were.
//!
//! **An account takedown** ([`Intake::capture_account`]) captures the
//! account's profile and every tracked record of the DID (a record with any
//! event; never an Umbrae post, whose events carry the author's DID too),
//! started in this order: the profile, records with an open or
//! escalated status row, then the rest by their latest event, newest first.
//! At most 8 E5 calls and 8 PDS reads are in flight; the first
//! `interactive_first` E5 calls take interactive prism tokens and the rest
//! the background reserve; after a `429` from the author's PDS no further
//! read is sent to it. The account check runs once for the DID. What each
//! URI read is stored in its own short transaction under its lock, before
//! the event transaction; a transaction that fails leaves that URI
//! `failed`. Each URI's outcome is written by the event transaction.
//!
//! Each URI (and the DID) is pre-added to the relay log's tracked set
//! before its read; the caller commits the returned [`PreAdd`]s with its
//! event.

use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use futures_util::StreamExt;
use futures_util::stream;
use sqlx::PgConnection;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use url::Url;

use super::{AuthorResolver, Intake, Reads, profile_uri};
use crate::clients::pds::{AccountRead, Read, ReadFailure, RecordAnswer, RecordRef, RecordSource};
use crate::config::PublicSource;
use crate::db::OrderedTx;
use crate::model::record::check_version;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{
    self, Answer, Applied, AppviewSource, ChainInput, IndexAnswer, IndexSource, PdsReason,
    ReadOutcome,
};
use crate::model::subject::ReadTier;
use crate::outbox::own_takedown::OwnTakedownCheck;
use crate::relay::PreAdd;

/// At most this many E5 calls, and PDS reads per host, in flight for an
/// account's capture.
pub const MAX_IN_FLIGHT: usize = 8;

/// `takedown_capture`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureOutcome {
    /// A source gave a version that passed the CID check.
    Captured,
    /// No version, and the author's PDS answered `RecordNotFound` outside
    /// the own-takedown rule.
    Deleted,
    /// Anything else.
    Failed,
}

impl CaptureOutcome {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Captured => "captured",
            Self::Deleted => "deleted",
            Self::Failed => "failed",
        }
    }
}

/// `takedown_capture_e5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E5Capture {
    /// A version, or `versions: []` with `live`.
    Version,
    /// A final `RecordNotFound`.
    NotHeld,
    /// A failed read, a `degraded` `RecordNotFound`, a token miss, the
    /// budget.
    Failed,
    /// `e5 = "absent"`.
    Absent,
}

impl E5Capture {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::NotHeld => "not_held",
            Self::Failed => "failed",
            Self::Absent => "absent",
        }
    }
}

/// `takedown_capture_pds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdsCapture {
    /// A version that passed the CID check, or a `RecordNotFound` outside
    /// the own-takedown rule.
    Ok,
    /// A non-version answer under the own-takedown rule.
    OwnTakedown,
    /// A timeout, a `429`, a connection error, the budget, a dropped
    /// version, or a foreign account takedown.
    Failed,
    /// A public record whose list did not call for it.
    NotRead,
}

impl PdsCapture {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::OwnTakedown => "own_takedown",
            Self::Failed => "failed",
            Self::NotRead => "not_read",
        }
    }
}

/// What a capture stored for one URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    /// The URI.
    pub uri: String,
    /// `takedown_capture` as computed for this read.
    pub outcome: CaptureOutcome,
    /// `takedown_capture_e5` for this read (`None`: recorded nothing).
    pub e5: Option<E5Capture>,
    /// `takedown_capture_pds` for this read.
    pub pds: PdsCapture,
    /// What the chain stored.
    pub applied: Applied,
}

/// An account capture's result: each URI's outcome (a URI whose
/// transaction failed is `failed` with nothing stored), and the tracked-set
/// entries for the caller to commit with its event.
#[derive(Debug)]
pub struct AccountCapture {
    /// Per URI, in start order.
    pub uris: Vec<Captured>,
    /// The pre-adds (the DID's and each URI's).
    pub pre_adds: Vec<PreAdd>,
}

fn unread(host: Option<&Url>, why: &str) -> Read<RecordAnswer> {
    Read {
        sent_at: Utc::now(),
        host: host
            .cloned()
            .unwrap_or_else(|| Url::parse("https://unresolved.invalid").expect("static url")),
        outcome: RecordAnswer::Failed(ReadFailure::Fetch(why.to_owned())),
    }
}

fn is_rate_limited(r: &Read<RecordAnswer>) -> bool {
    matches!(
        &r.outcome,
        RecordAnswer::Failed(ReadFailure::Xrpc { status: 429, .. } | ReadFailure::Status(429))
    )
}

/// The CIDs E5 served for the URI: its version's, and `live`'s.
// Every other answer serves no version.
#[allow(clippy::wildcard_enum_match_arm)]
fn e5_served(answer: &IndexAnswer) -> Vec<&str> {
    match answer {
        IndexAnswer::Versions { versions, live, .. } => versions
            .iter()
            .map(|v| v.cid.as_str())
            .chain(live.iter().map(|l| l.cid.as_str()))
            .collect(),
        _ => Vec::new(),
    }
}

/// The PDS's version CID, when it passes the CID check.
// Every other answer holds no CID.
#[allow(clippy::wildcard_enum_match_arm)]
fn pds_cid(r: &Read<RecordAnswer>) -> Option<String> {
    match &r.outcome {
        RecordAnswer::Version(v) => check_version(&v.value.0, v.cid.as_deref())
            .ok()
            .map(|c| c.cid.canonical()),
        _ => None,
    }
}

/// Why the capture's PDS read is applied as it is: E5 failed or absent →
/// the flagged fallback; E5 served the PDS's CID → an ordinary reading;
/// otherwise a flagged capture version.
fn pds_reason(e5: Option<&IndexAnswer>, pds: &Read<RecordAnswer>) -> Option<PdsReason> {
    match e5 {
        None | Some(IndexAnswer::Failed(_)) => Some(PdsReason::Fallback),
        Some(e) => {
            let served = e5_served(e);
            match pds_cid(pds) {
                Some(c) if served.iter().any(|s| super::same_cid(s, &c)) => None,
                _ => Some(PdsReason::Capture),
            }
        }
    }
}

/// A shared bound on one PDS host for an account's capture.
#[derive(Debug)]
struct HostGate {
    slots: Semaphore,
    limited: AtomicBool,
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    /// The author's PDS read for a capture: the account check (unless
    /// `known`), then `getRecord` for an active repo, bounded by `gate`.
    async fn gated_pds_read(
        &self,
        record: &RecordRef<'_>,
        deadline: Instant,
        gate: Option<&HostGate>,
        known: Option<AccountRead>,
        host: Option<Url>,
    ) -> (Read<RecordAnswer>, Option<AccountRead>) {
        let Some(h) = host else {
            return (unread(None, "the author's PDS is not known"), known);
        };
        let _permit = match gate {
            Some(g) => {
                if g.limited.load(Ordering::Relaxed) {
                    return (unread(Some(&h), "the PDS answered 429 earlier"), known);
                }
                let permit = chain::within(
                    Some(deadline),
                    None,
                    async { g.slots.acquire().await.ok() },
                    || None,
                )
                .await;
                if permit.is_none() {
                    return (unread(Some(&h), "over the request budget"), known);
                }
                permit
            }
            None => None,
        };
        if gate.is_some_and(|g| g.limited.load(Ordering::Relaxed)) {
            return (unread(Some(&h), "the PDS answered 429 earlier"), known);
        }
        let acct =
            chain::account_check(&*self.pds, &h, record.did, known.as_ref(), Some(deadline)).await;
        let r = chain::read_after_check(&*self.pds, &h, record, &acct, Some(deadline)).await;
        if let Some(g) = gate
            && is_rate_limited(&r)
        {
            g.limited.store(true, Ordering::Relaxed);
        }
        (r, Some(acct))
    }

    /// The author's PDS host: `host` when given, else resolved from the
    /// DID document (also returned) within the deadline.
    async fn resolve_host(
        &self,
        host: Option<&Url>,
        did: &str,
        deadline: Instant,
    ) -> (
        Option<Url>,
        Option<std::sync::Arc<crate::clients::did::DidDocument>>,
    ) {
        match host {
            Some(h) => (Some(h.clone()), None),
            None => {
                let d = chain::within(
                    Some(deadline),
                    None,
                    self.resolver.resolve_author(did),
                    || None,
                )
                .await;
                (d.as_ref().and_then(|d| d.pds_endpoint()), d)
            }
        }
    }

    /// One URI of an account capture: the read (interactive E5 for the
    /// first `interactive_first`, else `background`), the clock note, and
    /// its own transaction.
    #[allow(clippy::too_many_arguments)]
    async fn capture_one(
        &self,
        i: usize,
        uri: &str,
        did: &str,
        deadline: Instant,
        interactive_first: usize,
        background: &I,
        account: Option<&AccountRead>,
        host: Option<&Url>,
        gate: &HostGate,
    ) -> (usize, Captured) {
        let index = if i < interactive_first {
            &*self.index
        } else {
            background
        };
        let reads = self
            .capture_read_with(uri, did, deadline, index, account, host, Some(gate))
            .await;
        if let Err(e) = self.e5_clock.note(&self.pool, &reads.outcome).await {
            tracing::warn!(event = "capture_clock_failed", error = %crate::error::Error::from(e));
        }
        let stored = self.store_capture(&reads).await;
        (i, stored.unwrap_or_else(|| failed(uri)))
    }

    /// The capture read of `uri` by `did` (module docs), no lock held,
    /// with `index` as the E5 client (its call class), the DID's account
    /// check `account` when already made, and `gate` bounding the PDS host.
    #[allow(clippy::too_many_arguments)]
    // Every other answer is not the one looked for.
    #[allow(clippy::wildcard_enum_match_arm)]
    async fn capture_read_with(
        &self,
        uri: &str,
        did: &str,
        deadline: Instant,
        index: &I,
        account: Option<&AccountRead>,
        host: Option<&Url>,
        gate: Option<&HostGate>,
    ) -> Reads {
        let (collection, rkey) = {
            let path = uri
                .strip_prefix("at://")
                .and_then(|r| r.split_once('/'))
                .map_or("", |(_, p)| p);
            path.split_once('/').unwrap_or((path, ""))
        };
        let tier = crate::model::subject::read_tier(uri);
        let kryphocron = tier == ReadTier::Kryphocron;
        let e5_absent = self.config.snapshot.e5_absent;
        let sources = &self.config.snapshot.public_sources;
        let record = RecordRef {
            did,
            collection,
            rkey,
        };
        // The author's PDS: resolved (unless given), the account check
        // once, then `getRecord` for an active repo; bounded by the gate
        // (named methods, not closures returning futures, so the future is
        // `Send` for a spawned caller).
        let pds_read = |known: Option<AccountRead>, host: Option<Url>| {
            self.gated_pds_read(&record, deadline, gate, known, host)
        };
        let resolve_host = self.resolve_host(host, did, deadline);
        // Before the E5 request; a database error leaves it unknown, and an
        // answer with no send time counts only for its own read.
        let e5_sent_at = match self.pool.acquire().await {
            Ok(mut c) => chain::e5_send_stamp(&mut c).await.ok(),
            Err(_) => None,
        };

        let mut reads = Reads {
            uri: uri.to_owned(),
            did: did.to_owned(),
            tier,
            outcome: ReadOutcome {
                answers: Vec::new(),
                completed: false,
                degraded: false,
                pds_host: None,
                account: None,
                e5_sent_at,
            },
            doc: None,
        };
        // An Umbrae post: E5 alone, by `POST`. The resolution and PDS
        // futures above are dropped unpolled, so nothing else is sent.
        if tier == ReadTier::Umbrae {
            let mut o = chain::read_umbrae(uri, index, e5_absent, Some(deadline), None).await;
            o.e5_sent_at = e5_sent_at;
            reads.outcome = o;
            return reads;
        }
        if kryphocron {
            let e5 = async {
                if e5_absent {
                    None
                } else {
                    Some(
                        chain::within(Some(deadline), None, index.get_record_versions(uri), || {
                            IndexAnswer::Failed("over the request budget".into())
                        })
                        .await,
                    )
                }
            };
            let pds = async {
                let (h, doc) = resolve_host.await;
                let (r, acct) = pds_read(account.cloned(), h.clone()).await;
                (r, acct, h, doc)
            };
            let (e5, (r, acct, h, doc)) = tokio::join!(e5, pds);
            let reason = pds_reason(e5.as_ref(), &r);
            let o = &mut reads.outcome;
            if let Some(e) = e5 {
                o.completed |= e.is_parsed();
                o.degraded |= e.is_degraded();
                o.answers.push(Answer::Index(e));
            }
            o.completed |= !matches!(r.outcome, RecordAnswer::Failed(_));
            o.answers.push(Answer::Pds(r, reason));
            o.pds_host = h;
            o.account = acct;
            reads.doc = doc;
            return reads;
        }

        // A public record: the ordinary order as a capture read, then the
        // PDS read after a `"prism"` version.
        let mut input = ChainInput::new(uri, did, collection, rkey, sources);
        input.capture = true;
        input.fallback_open = true;
        input.e5_absent = e5_absent;
        input.deadline = Some(deadline);
        input.account = account;
        let mut doc = None;
        let resolve = async {
            let (h, d) = resolve_host.await;
            doc = d;
            h
        };
        let mut outcome =
            chain::read_sources_resolving(&input, index, &*self.pds, &*self.appview, resolve).await;
        // A `429` on this read stops the host's further reads too:
        // marked before this URI's slot frees, so no read starts after it.
        if let Some(g) = gate
            && outcome
                .answers
                .iter()
                .any(|a| matches!(a, Answer::Pds(r, _) if is_rate_limited(r)))
        {
            g.limited.store(true, Ordering::Relaxed);
        }
        let prism_version = matches!(
            outcome.answers.last(),
            Some(Answer::Index(IndexAnswer::Versions { versions, live, .. }))
                if !versions.is_empty() || live.is_some()
        );
        let pds_listed = sources.iter().any(|s| matches!(s, PublicSource::Pds));
        let pds_answered = outcome.answers.iter().any(|a| matches!(a, Answer::Pds(..)));
        if prism_version && pds_listed && !pds_answered {
            let (r, acct) = pds_read(outcome.account.clone(), outcome.pds_host.clone()).await;
            let e5 = outcome.answers.iter().find_map(|a| match a {
                Answer::Index(e) => Some(e),
                _ => None,
            });
            let reason = pds_reason(e5, &r);
            outcome.completed |= !matches!(r.outcome, RecordAnswer::Failed(_));
            outcome.account = acct;
            outcome.answers.push(Answer::Pds(r, reason));
        }
        outcome.e5_sent_at = e5_sent_at;
        reads.outcome = outcome;
        reads.doc = doc;
        reads
    }

    /// The capture read of the record `uri` by `did`, for a record
    /// takedown (module docs): interactive E5, no lock held. Its answers
    /// go to [`apply_capture`] in the takedown's event transaction, under
    /// the URI's lock. The URI and DID are pre-added to the tracked set.
    ///
    /// # Errors
    ///
    /// A database error recording the E5 answer on the instance clock.
    pub async fn capture_read(
        &self,
        uri: &str,
        did: &str,
        deadline: Instant,
    ) -> Result<(Reads, PreAdd), sqlx::Error> {
        let pre = self.tracked.pre_add(Some(uri), did);
        let reads = self
            .capture_read_with(uri, did, deadline, &self.index, None, None, None)
            .await;
        self.e5_clock.note(&self.pool, &reads.outcome).await?;
        Ok((reads, pre))
    }

    /// The URIs an account takedown captures, in start order: the profile,
    /// records with an open or escalated status row, then the rest by
    /// their latest event, newest first.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn account_capture_uris(&self, did: &str) -> Result<Vec<String>, sqlx::Error> {
        let profile = profile_uri(did);
        // Record events only (a record event's URI is set); each paired
        // with the status it folds into. An Umbrae post's events carry its
        // author's DID, and are left out: a public labeler's account
        // takedown never captures or re-reads an Umbrae post. A kryphocron
        // post cairn does not read by itself is left out too.
        let rest: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT e.subject_uri
             FROM moderation_event e
             LEFT JOIN moderation_subject_status s ON {}
             WHERE e.subject_did = $1 AND e.subject_uri IS NOT NULL AND e.subject_uri <> $2
               AND NOT {} AND {}
             GROUP BY e.subject_uri
             ORDER BY bool_or(coalesce(s.review_state IN ('open', 'escalated'), false)) DESC,
                      max(e.id) DESC",
            crate::model::subject::sql::event_status_join("s", "e"),
            crate::model::subject::umbrae_uri_sql("e.subject_uri"),
            crate::model::opened::followed_sql("e"),
        ))
        .bind(did)
        .bind(&profile)
        .fetch_all(&self.pool)
        .await?;
        // A URI outside the syntax bounds (an imported one) is not captured:
        // no PDS can serve it, and its snapshot key would not fit.
        let rest = rest.into_iter().filter(|u| within_bounds(u));
        Ok(std::iter::once(profile).chain(rest).collect())
    }

    /// The capture before an account takedown of `did` (module docs).
    /// `interactive_first` E5 calls take interactive tokens (8 for a
    /// moderator's takedown; 0 for a background caller), the rest the
    /// background reserve, through `background`, the same E5 with the
    /// background call class.
    ///
    /// # Errors
    ///
    /// A database error listing the URIs.
    pub async fn capture_account(
        &self,
        did: &str,
        deadline: Instant,
        interactive_first: usize,
        background: &I,
    ) -> Result<AccountCapture, sqlx::Error> {
        let uris = self.account_capture_uris(did).await?;
        let mut pre_adds = vec![self.tracked.pre_add(None, did)];
        pre_adds.extend(uris.iter().map(|u| self.tracked.pre_add(Some(u), did)));

        // The DID resolved and its account checked once.
        let doc = chain::within(
            Some(deadline),
            None,
            self.resolver.resolve_author(did),
            || None,
        )
        .await;
        let host = doc.as_ref().and_then(|d| d.pds_endpoint());
        let account = match &host {
            Some(h) => Some(chain::account_check(&*self.pds, h, did, None, Some(deadline)).await),
            None => None,
        };
        let gate = HostGate {
            slots: Semaphore::new(MAX_IN_FLIGHT),
            limited: AtomicBool::new(false),
        };
        let gate = &gate;
        let host = host.as_ref();
        let account = account.as_ref();

        // Built in a loop, not by a closure over `&uri`: a closure whose
        // future borrows its argument is higher-ranked over that borrow, and
        // its future then cannot be shown `Send` for a spawned caller.
        let mut tasks = Vec::with_capacity(uris.len());
        for (i, uri) in uris.iter().enumerate() {
            tasks.push(self.capture_one(
                i,
                uri,
                did,
                deadline,
                interactive_first,
                background,
                account,
                host,
                gate,
            ));
        }
        // At most 8 URIs in flight: so at most 8 E5 calls and 8 PDS reads.
        let mut done: Vec<(usize, Captured)> = stream::iter(tasks)
            .buffer_unordered(MAX_IN_FLIGHT)
            .collect()
            .await;
        done.sort_by_key(|(i, _)| *i);
        Ok(AccountCapture {
            uris: done.into_iter().map(|(_, c)| c).collect(),
            pre_adds,
        })
    }

    /// One URI's capture in its own short transaction under its lock;
    /// `None` when the transaction failed. Its outcome columns are left to
    /// the event transaction ([`record_account_outcomes`]).
    async fn store_capture(&self, reads: &Reads) -> Option<Captured> {
        let run = async {
            let mut tx = OrderedTx::begin(&self.pool).await.map_err(TxFail::Db)?;
            tx.lock_uri(&reads.uri).await.map_err(TxFail::Tx)?;
            // A capture transaction writes on behalf of the takedown,
            // so it clears the DID's purge marks first (a running purge
            // stops; a purged DID is tracked again).
            if tx.clear_purge_marks(&reads.did).await.map_err(TxFail::Tx)? {
                tracing::info!(event = "purge_stopped_by_capture", did = %reads.did);
            }
            let c = apply_capture_reads(
                tx.conn(),
                reads,
                &self.config.snapshot.public_sources,
                &*self.own,
            )
            .await
            .map_err(TxFail::Db)?;
            // The URI's row exists before the event transaction, which locks
            // it `NOWAIT` ([`record_account_outcomes`]).
            ensure_row(tx.conn(), &reads.uri, &reads.did)
                .await
                .map_err(TxFail::Db)?;
            // A snapshot transaction (no chain-tip lock): a URI whose record
            // takedown stands joins what it stored.
            crate::outbox::rows::join_uri(&mut tx, &reads.uri, &reads.did)
                .await
                .map_err(TxFail::Tx)?;
            tx.commit().await.map_err(TxFail::Db)?;
            Ok::<_, TxFail>(c)
        };
        match run.await {
            Ok(c) => Some(c),
            Err(e) => {
                let error = match e {
                    TxFail::Db(e) => crate::error::Error::from(e).to_string(),
                    TxFail::Tx(e) => e.to_string(),
                };
                tracing::warn!(event = "capture_store_failed", uri = %reads.uri, error);
                None
            }
        }
    }
}

enum TxFail {
    Db(sqlx::Error),
    Tx(crate::db::TxError),
}

fn failed(uri: &str) -> Captured {
    Captured {
        uri: uri.to_owned(),
        outcome: CaptureOutcome::Failed,
        e5: None,
        pds: PdsCapture::Failed,
        applied: Applied::default(),
    }
}

/// Whether a takedown of the URI's record stands, or (with `account`) one of
/// its account (the account's own status row, never a conversation's).
async fn takedown_stands(
    conn: &mut PgConnection,
    did: &str,
    path: &str,
    account: bool,
) -> Result<bool, sqlx::Error> {
    let key = crate::model::subject::StatusKey::new(did, path, "");
    let p = key.pred("");
    p.bind(
        sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM moderation_subject_status
                            WHERE takendown AND (({}) OR ($1 AND did = $2 AND {})))",
            p.render(3),
            crate::model::subject::sql::account_status_sql("")
        ))
        .bind(account)
        .bind(did),
    )
    .fetch_one(conn)
    .await
}

/// Whether a record URI is within the live syntax bounds: an AT-URI whose
/// authority atproto resolves, with a valid collection and record key.
fn within_bounds(uri: &str) -> bool {
    proto_blue::syntax::AtUri::new(uri).is_ok_and(|u| {
        u.collection().is_some()
            && u.rkey().is_some()
            && crate::model::subject::did_in_subject_bound(u.authority())
    })
}

/// The record path (`collection/rkey`) of an `at://` URI.
fn record_path(uri: &str) -> &str {
    uri.strip_prefix("at://")
        .and_then(|r| r.split_once('/'))
        .map_or("", |(_, p)| p)
}

/// Apply a capture read under the URI's lock (in the caller's
/// transaction), then record the URI's outcome there: for a record
/// takedown, whose event transaction this is (module docs).
///
/// # Errors
///
/// A database error.
pub async fn apply_capture<O: OwnTakedownCheck>(
    conn: &mut PgConnection,
    reads: &Reads,
    public_sources: &[PublicSource],
    own: &O,
) -> Result<Captured, sqlx::Error> {
    let c = apply_capture_reads(conn, reads, public_sources, own).await?;
    let (collection, rkey) = reads.collection_rkey();
    let stands = takedown_stands(conn, &reads.did, &format!("{collection}/{rkey}"), true).await?;
    record_outcome(conn, &reads.did, &c, stands).await?;
    Ok(c)
}

/// An account takedown's outcomes, written in its event transaction after
/// its event (a capture whose takedown never commits leaves them
/// alone). The account takedown being written is this transaction's own, so
/// the "a takedown stands" guard counts only a record takedown of the URI;
/// rows are written in URI order.
///
/// **No wait on a row.** This transaction holds the DID's
/// `tracked_account` row and the chain-tip lock, which a record transaction
/// of the same DID (a record takedown, a report, a reveal) asks for while it
/// holds the URI's row, so waiting here could deadlock. The URIs' rows are
/// first locked `FOR UPDATE NOWAIT`, in URI order: a row another transaction
/// holds fails this one with `55P03` at once, never a cycle, and the emit
/// path runs the transaction again ([`crate::error::retryable_sqlstate`]).
/// The same rows carry the takedown re-read flags written after this. Each
/// row is created by the URI's capture transaction ([`Intake::capture_account`]);
/// a URI whose capture transaction failed may have none, and is inserted
/// here.
///
/// # Errors
///
/// A database error; `55P03` when another transaction holds a row.
pub async fn record_account_outcomes(
    conn: &mut PgConnection,
    did: &str,
    captured: &[Captured],
) -> Result<(), sqlx::Error> {
    let mut sorted: Vec<&Captured> = captured.iter().collect();
    sorted.sort_by(|a, b| a.uri.cmp(&b.uri));
    let uris: Vec<String> = sorted.iter().map(|c| c.uri.clone()).collect();
    sqlx::query(
        "SELECT uri FROM subject_record_state WHERE uri = ANY($1)
         ORDER BY uri FOR UPDATE NOWAIT",
    )
    .bind(&uris)
    .execute(&mut *conn)
    .await?;
    for c in sorted {
        let stands = takedown_stands(conn, did, record_path(&c.uri), false).await?;
        record_outcome(conn, did, c, stands).await?;
    }
    Ok(())
}

/// Create `uri`'s `subject_record_state` row if absent.
async fn ensure_row(conn: &mut PgConnection, uri: &str, did: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did) VALUES ($1, $2) ON CONFLICT (uri) DO NOTHING",
    )
    .bind(uri)
    .bind(did)
    .execute(conn)
    .await?;
    Ok(())
}

/// Write one URI's `takedown_capture`, `takedown_capture_at`,
/// `takedown_capture_e5` and `takedown_capture_pds` (module docs). While
/// `stands` (another takedown of the subject stands), a `captured` or
/// `captured_late` outcome is never replaced by `failed` or `deleted`, and a
/// `version`, `failed` or `absent` E5 outcome never by `not_held`.
///
/// # Errors
///
/// A database error.
pub async fn record_outcome(
    conn: &mut PgConnection,
    did: &str,
    c: &Captured,
    stands: bool,
) -> Result<(), sqlx::Error> {
    ensure_row(conn, &c.uri, did).await?;
    sqlx::query(
        "UPDATE subject_record_state SET
             takedown_capture_at = CASE
                 WHEN $2 AND takedown_capture IN ('captured', 'captured_late')
                      AND $3 IN ('failed', 'deleted') THEN takedown_capture_at
                 ELSE clock_timestamp() END,
             takedown_capture = CASE
                 WHEN $2 AND takedown_capture IN ('captured', 'captured_late')
                      AND $3 IN ('failed', 'deleted') THEN takedown_capture
                 ELSE $3 END,
             takedown_capture_e5 = CASE
                 WHEN $4::text IS NULL THEN takedown_capture_e5
                 WHEN $2 AND $4 = 'not_held'
                      AND takedown_capture_e5 IN ('version', 'failed', 'absent')
                     THEN takedown_capture_e5
                 ELSE $4 END,
             takedown_capture_pds = $5
         WHERE uri = $1",
    )
    .bind(&c.uri)
    .bind(stands)
    .bind(c.outcome.as_str())
    .bind(c.e5.map(E5Capture::as_str))
    .bind(c.pds.as_str())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Apply a capture read under the URI's lock (in the caller's
/// transaction): the answers and the agreement and disagreement marks; the
/// URI's outcome is computed but not written (module docs).
///
/// # Errors
///
/// A database error.
// Every other answer is not the one looked for.
#[allow(clippy::wildcard_enum_match_arm)]
pub async fn apply_capture_reads<O: OwnTakedownCheck>(
    conn: &mut PgConnection,
    reads: &Reads,
    public_sources: &[PublicSource],
    own: &O,
) -> Result<Captured, sqlx::Error> {
    let input = reads.input(public_sources);
    let applied = chain::apply_read(conn, &input, &reads.outcome, false, own).await?;
    let e5 = reads.outcome.answers.iter().find_map(|a| match a {
        Answer::Index(e) => Some(e),
        _ => None,
    });
    let pds = reads.outcome.answers.iter().find_map(|a| match a {
        Answer::Pds(r, _) => Some(r),
        _ => None,
    });

    // E5's outcome.
    let e5_capture = match e5 {
        None if reads.tier == ReadTier::Kryphocron && pds.is_some() => Some(E5Capture::Absent),
        None => None,
        Some(IndexAnswer::Versions { versions, live, .. })
            if !versions.is_empty() || live.is_some() =>
        {
            Some(E5Capture::Version)
        }
        Some(IndexAnswer::NotFound { degraded: false }) => {
            if own
                .under_prism_takedown(conn, &reads.uri, &reads.did)
                .await?
            {
                None
            } else {
                Some(E5Capture::NotHeld)
            }
        }
        Some(_) => Some(E5Capture::Failed),
    };

    // The PDS's outcome.
    let pds_capture = match pds {
        None => PdsCapture::NotRead,
        Some(r) => match &r.outcome {
            RecordAnswer::Version(_) if pds_cid(r).is_some() => PdsCapture::Ok,
            RecordAnswer::Version(_) => PdsCapture::Failed,
            _ if applied.pds_own_takedown => PdsCapture::OwnTakedown,
            RecordAnswer::NotFound => PdsCapture::Ok,
            RecordAnswer::Failed(_) => PdsCapture::Failed,
        },
    };
    let pds_deleted = matches!(pds.map(|r| &r.outcome), Some(RecordAnswer::NotFound))
        && pds_capture == PdsCapture::Ok;

    // Agreement: the PDS serves the CID E5 served (E5 not degraded).
    if let (Some(e), Some(r)) = (e5, pds)
        && !e.is_degraded()
        && !applied.pds_version_asserted
        && let Some(c) = pds_cid(r)
        && e5_served(e).iter().any(|s| super::same_cid(s, &c))
    {
        sqlx::query("UPDATE subject_record_state SET live_from_fallback = false WHERE uri = $1")
            .bind(&reads.uri)
            .execute(&mut *conn)
            .await?;
    }
    // A deletion the PDS reports while E5 served a version is held.
    if pds_deleted && e5.is_some_and(|e| !e5_served(e).is_empty()) {
        crate::model::snapshot::chain::start_reread_episode(
            conn,
            &reads.uri,
            &reads.did,
            crate::model::snapshot::chain::Episode::HeldDisagreement,
        )
        .await?;
    }

    let outcome = if !applied.stored.is_empty() {
        CaptureOutcome::Captured
    } else if pds_deleted {
        CaptureOutcome::Deleted
    } else {
        CaptureOutcome::Failed
    };
    Ok(Captured {
        uri: reads.uri.clone(),
        outcome,
        e5: e5_capture,
        pds: pds_capture,
        applied,
    })
}

#[cfg(test)]
mod tests;
