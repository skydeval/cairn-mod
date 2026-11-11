//! Report intake (, "Intake capture
//! of a version E5 lacks"; `createReport`;; L51, L57, L58).
//!
//! [`Intake::file_report`] files a `modEventReport` with its snapshot:
//!
//! 1. the mode, read once, and the scope check ([`Intake::check_scope`]);
//! 2. the subject's URI and DID pre-added to the relay log's in-memory
//!    tracked set, so a commit that arrives between the read and the
//!    commit is not dropped; the entry is kept when the event commits and
//!    discarded otherwise;
//! 3. the source read ([`Intake::read`]), outside any transaction, within
//!    the request's deadline. It is a **capture read**: a failed E5
//!    read goes on to the author's PDS at once, E5 gets at most 3 s, and the
//!    account check of "Reading the author's PDS" starts beside E5 once the
//!    DID is resolved. The author's DID document is resolved beside the
//!    first E5 read. When E5 answers a version whose CID is not the
//!    reported one, the author's PDS is read too (L57: a private post, or a
//!    public record whose answer came from `"prism"` with `"pds"` listed),
//!    and a version it serves is stored `author_pds` with `e5_fallback`.
//!    An **account** subject reads its DID document, its handle and
//!    `app.bsky.actor.profile/self` through the public sources;
//! 4. the event transaction ([`Intake::commit_report`]): the per-URI lock
//!    (the record's, or the account's profile URI), the versions and live
//!    state, the chain-tip lock with the event and its fold, the DID
//!    document kept with the snapshot (`stored_did_document`, after the
//!    chain-tip lock), and, for a record, the `report_snapshot` row with
//!    its status. A completed read re-evaluates the URI's other rows.
//!
//! The scope check, the reads and the transaction each take an explicit
//! [`Report`] (subject, CID, creator), so an appeal filed through another
//! path can run them without the `createReport` handler
//! ([`crate::xrpc::create_report`]), which adds the JWT, the reason check
//! and the `AccountTakedown` rule.
//!
//! [`capture`] is the capture before a takedown, on the same sources.
//!
//! Every refusal (scope, membership, a refused event) writes no row: the
//! scope check runs before any read, and the transaction rolls back as a
//! whole.

pub mod capture;
pub mod emit;
pub mod reveal_fetch;
pub mod wording;

#[cfg(test)]
pub(crate) mod tests;

use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tokio::time::Instant;

use crate::clients::did::{self, DidDocument, DidResolver, Freshness};
use crate::clients::pds::{RecordAnswer, RecordRef, RecordSource};
use crate::config::{Config, PublicSource};
use crate::db::{OrderedTx, TxError};
use crate::error::XrpcError;
use crate::model::cid::RecordCid;
use crate::model::events::{Event, EventError, EventType, appeal, lock_for_event, write_event};
use crate::model::scope::{self, MembershipSource, ModeView, Path, ScopeHandle};
use crate::model::snapshot::chain::{
    self, Answer, AppviewSource, ChainInput, IndexAnswer, IndexSource, PdsReason, ReadOutcome,
};
use crate::model::snapshot::e5::{InstanceClock, e5_cap, fallback_open};
use crate::model::snapshot::{deletion_stands, insert_report_row};
use crate::model::subject::Subject;
use crate::outbox::own_takedown::OwnTakedownRule;
use crate::relay::TrackedSet;

pub use self::wording::SnapshotStatus;

/// An account's profile collection.
pub const PROFILE_COLLECTION: &str = "app.bsky.actor.profile";
/// The profile record's key.
pub const PROFILE_RKEY: &str = "self";

/// The URI of `did`'s `app.bsky.actor.profile/self`.
pub fn profile_uri(did: &str) -> String {
    format!("at://{did}/{PROFILE_COLLECTION}/{PROFILE_RKEY}")
}

/// Resolves a subject's author (the account, or the record's author) to its
/// DID document.
pub trait AuthorResolver: Send + Sync {
    /// The document, or `None` when it cannot be resolved now.
    fn resolve_author(&self, did: &str) -> impl Future<Output = Option<Arc<DidDocument>>> + Send;
}

impl AuthorResolver for DidResolver {
    async fn resolve_author(&self, did: &str) -> Option<Arc<DidDocument>> {
        match self.resolve(did, Freshness::Cached).await {
            Ok(d) => Some(d),
            Err(e) => {
                tracing::warn!(event = "did_resolution_failed", did, error = %e);
                None
            }
        }
    }
}

/// What intake reads with, and where it writes.
#[derive(Debug)]
pub struct Intake<M, I, R, A, D> {
    /// The database.
    pub pool: PgPool,
    /// The configuration (`[snapshot]`).
    pub config: Arc<Config>,
    /// The published mode.
    pub scope: ScopeHandle,
    /// E1.
    pub membership: Arc<M>,
    /// E5, as interactive calls.
    pub index: Arc<I>,
    /// The author's PDS and record caches.
    pub pds: Arc<R>,
    /// Public appviews.
    pub appview: Arc<A>,
    /// DID resolution.
    pub resolver: Arc<D>,
    /// The own-takedown rule.
    pub own: Arc<OwnTakedownRule>,
    /// The E5 instance clock.
    pub e5_clock: Arc<InstanceClock>,
    /// The relay log's tracked set.
    pub tracked: Arc<TrackedSet>,
}

/// A report to file.
#[derive(Debug, Clone)]
pub struct Report {
    /// The subject.
    pub subject: Subject,
    /// The reported version's CID (a record's strongRef), canonical.
    pub cid: Option<String>,
    /// The reason token (already checked against the list).
    pub reason_type: String,
    /// The reporter's text.
    pub reason: Option<String>,
    /// Who files it: the reporter, or a moderator.
    pub created_by: String,
    /// The path it takes.
    pub path: Path,
    /// `modTool`, checked before any read: its canonical
    /// DAG-CBOR, stored on the report event.
    pub mod_tool: Option<Vec<u8>>,
    /// The moderation labeler reported to: the report goes
    /// into its case space. The caller has routed the subject for it
    /// ([`crate::model::labels::Labelers::route`]) before any read.
    pub labeler_id: i64,
}

/// A filed report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filed {
    /// The event's id.
    pub event_id: i64,
    /// The event's `created_at`.
    pub created_at: DateTime<Utc>,
    /// The `report_snapshot` row's status (record subjects).
    pub snapshot: Option<SnapshotStatus>,
}

/// What [`Intake::read`] read, for [`Intake::commit_report`].
#[derive(Debug, Clone)]
pub struct Reads {
    /// The URI read: the record's, or the account's profile.
    pub uri: String,
    /// The author's DID.
    pub did: String,
    /// Whether the URI is a `postPrivate`.
    pub private: bool,
    /// The chain's answers.
    pub outcome: ReadOutcome,
    /// The author's DID document, when resolved.
    pub doc: Option<Arc<DidDocument>>,
}

impl Reads {
    fn collection_rkey(&self) -> (&str, &str) {
        let path = self
            .uri
            .strip_prefix("at://")
            .and_then(|r| r.split_once('/'))
            .map_or("", |(_, p)| p);
        path.split_once('/').unwrap_or((path, ""))
    }

    fn input<'a>(&'a self, public_sources: &'a [PublicSource]) -> ChainInput<'a> {
        let (collection, rkey) = self.collection_rkey();
        ChainInput::new(
            &self.uri,
            &self.did,
            collection,
            rkey,
            self.private,
            public_sources,
        )
    }
}

/// Whether two record CIDs name the same version, in any spelling.
fn same_cid(a: &str, b: &str) -> bool {
    match (RecordCid::parse(a), RecordCid::parse(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

fn db_error(e: sqlx::Error) -> XrpcError {
    let e = crate::error::Error::from(e);
    tracing::error!(event = "intake_failed", error = %e);
    e.to_xrpc()
}

pub(crate) fn tx_error(e: TxError) -> XrpcError {
    match e {
        TxError::Db(e) => db_error(e),
        TxError::Order(e) => {
            tracing::error!(event = "intake_failed", error = %e);
            XrpcError::internal()
        }
    }
}

fn event_error(e: EventError) -> XrpcError {
    match e {
        EventError::Refused(x) => x,
        EventError::Tx(t) => tx_error(t),
    }
}

/// Whether `subject` is tracked: it has a status row.
///
/// # Errors
///
/// A database error.
pub async fn is_tracked(pool: &PgPool, subject: &Subject) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM moderation_subject_status
                        WHERE did = $1 AND record_path = $2)",
    )
    .bind(subject.did())
    .bind(subject.status_path())
    .fetch_one(pool)
    .await
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver,
{
    /// File `report`: scope, pre-add, reads, transaction (module docs).
    /// `deadline` is the request's (10 s from its start).
    ///
    /// # Errors
    ///
    /// The scope check's refusals (`400 SubjectOutOfScope`, `503
    /// MembershipUnavailable`, `503 ScopeUnavailable`), a refused event, or
    /// `500`. None writes a row.
    pub async fn file_report(
        &self,
        report: &Report,
        deadline: Instant,
    ) -> Result<Filed, XrpcError> {
        let mode = self.scope.current().mode;
        self.check_scope(&mode, report).await?;
        let uri = report.subject.uri();
        let pre = self.tracked.pre_add(uri.as_deref(), report.subject.did());
        let reads = self
            .read(&report.subject, report.cid.as_deref(), deadline)
            .await
            .map_err(db_error)?;
        let feed = self
            .prefetch_feed(report.labeler_id, &report.subject, false)
            .await?;
        let filed = self.commit_report(report, &reads, &feed).await?;
        pre.committed();
        Ok(filed)
    }

    /// The author feed for the language tagger, fetched
    /// with no lock held, after the scope check and the reads: only for an
    /// account or its `app.bsky.actor.profile/self` whose status row (read
    /// unlocked) has no `lang:` tag, or when the event removes one
    /// (`removes_lang`). Through the hydration appviews in order, `[hydration]
    /// appview_url` (prism) then `fallback_appview_url`, the first answer
    /// kept; none answering, or no fetch, is `None` (no `lang:` tag).
    ///
    /// # Errors
    ///
    /// `500` on a database error reading the status row.
    pub async fn prefetch_feed(
        &self,
        labeler_id: i64,
        subject: &Subject,
        removes_lang: bool,
    ) -> Result<crate::model::autotag::Feed, XrpcError> {
        use crate::model::autotag::LANG;
        let feed_subject = subject
            .uri()
            .is_none_or(|u| u == profile_uri(subject.did()));
        if !feed_subject {
            return Ok(None);
        }
        if !removes_lang {
            let tags: Option<Vec<String>> = sqlx::query_scalar(
                "SELECT tags FROM moderation_subject_status
                 WHERE did = $1 AND record_path = $2 AND labeler_id = $3",
            )
            .bind(subject.did())
            .bind(subject.status_path())
            .bind(labeler_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_error)?;
            if tags.is_some_and(|t| t.iter().any(|t| t.starts_with(LANG))) {
                return Ok(None);
            }
        }
        let h = &self.config.hydration;
        let hosts = h
            .appview_url
            .iter()
            .chain(std::iter::once(&h.fallback_appview_url))
            .filter_map(|u| url::Url::parse(u.as_str()).ok());
        for host in hosts {
            if let Some(f) = self.appview.author_feed_langs(&host, subject.did()).await {
                return Ok(Some(f));
            }
        }
        tracing::info!(event = "author_feed_unavailable", did = subject.did());
        Ok(None)
    }

    /// The check for `report` under `mode` (read once by the caller).
    ///
    /// # Errors
    ///
    /// As [`scope::enforce`], or `500`.
    pub async fn check_scope(&self, mode: &ModeView, report: &Report) -> Result<(), XrpcError> {
        let tracked = is_tracked(&self.pool, &report.subject)
            .await
            .map_err(db_error)?;
        scope::enforce(
            mode,
            report.path,
            &report.subject,
            tracked,
            &*self.membership,
        )
        .await
    }

    /// The capture read for `subject` (module docs, step 3), with no lock
    /// held. Records the E5 answers on the instance clock.
    ///
    /// # Errors
    ///
    /// A database error (the deletion check, the instance clock).
    pub async fn read(
        &self,
        subject: &Subject,
        reported_cid: Option<&str>,
        deadline: Instant,
    ) -> Result<Reads, sqlx::Error> {
        self.read_as(subject, reported_cid, deadline, true).await
    }

    /// The read of [`Self::read`], as a capture read (`capture`, L58) or as
    /// an ordinary one (the subject-screen refresh): then the fallback is
    /// open only as the clocks say (), E5 has the
    /// interactive cap, and the PDS is not read beside E5 or for an answer
    /// without a version.
    async fn read_as(
        &self,
        subject: &Subject,
        reported_cid: Option<&str>,
        deadline: Instant,
        capture: bool,
    ) -> Result<Reads, sqlx::Error> {
        let did = subject.did();
        let (uri, private) = match subject.uri() {
            Some(u) => (u, subject.is_private_post()),
            None => (profile_uri(did), false),
        };
        let (open, stands, e5_sent_at) = {
            let mut c = self.pool.acquire().await?;
            let open = fallback_open(
                &mut c,
                &self.e5_clock,
                &uri,
                self.config.snapshot.e5_absent,
                capture,
            )
            .await?;
            let stands = deletion_stands(&mut c, &uri).await?;
            (open, stands, chain::e5_send_stamp(&mut c).await?)
        };
        let mut reads = Reads {
            uri,
            did: did.to_owned(),
            private,
            outcome: ReadOutcome {
                answers: Vec::new(),
                completed: false,
                degraded: false,
                pds_host: None,
                account: None,
                e5_sent_at: None,
            },
            doc: None,
        };
        let sources = &self.config.snapshot.public_sources;
        let mut doc = None;
        let outcome = {
            let mut input = reads.input(sources);
            input.capture = capture;
            input.fallback_open = open;
            input.e5_absent = self.config.snapshot.e5_absent;
            input.deletion_stands = stands;
            input.deadline = Some(deadline);
            input.e5_cap = e5_cap(open, capture);
            let resolver = &self.resolver;
            let resolve = async {
                let d = resolver.resolve_author(did).await;
                let host = d.as_ref().and_then(|d| d.pds_endpoint());
                doc = d;
                host
            };
            let mut outcome = chain::read_sources_resolving(
                &input,
                &*self.index,
                &*self.pds,
                &*self.appview,
                resolve,
            )
            .await;
            outcome.e5_sent_at = Some(e5_sent_at);
            if capture
                && subject.is_record()
                && let Some(cid) = reported_cid
            {
                self.read_lacking_version(&input, &mut outcome, cid).await;
            }
            outcome
        };
        self.e5_clock.note(&self.pool, &outcome).await?;
        reads.outcome = outcome;
        reads.doc = doc;
        Ok(reads)
    }

    /// L57: E5 answered with a version that is not the reported one, so the
    /// author's PDS is read too, in the same budget, as a flagged capture
    /// read. For a public record only when `"prism"` answered and `"pds"` is
    /// listed. A failed read changes nothing.
    async fn read_lacking_version(
        &self,
        input: &ChainInput<'_>,
        outcome: &mut ReadOutcome,
        reported: &str,
    ) {
        if outcome.answers.iter().any(|a| matches!(a, Answer::Pds(..))) {
            return;
        }
        let Some(Answer::Index(IndexAnswer::Versions { versions, .. })) = outcome.answers.last()
        else {
            return;
        };
        let Some(v) = versions.first() else {
            return;
        };
        if same_cid(&v.cid, reported) {
            return;
        }
        let pds_listed = input
            .public_sources
            .iter()
            .any(|s| matches!(s, PublicSource::Pds));
        if !input.private && !pds_listed {
            return;
        }
        let Some(host) = outcome.pds_host.clone() else {
            return;
        };
        let record = RecordRef {
            did: input.did,
            collection: input.collection,
            rkey: input.rkey,
        };
        let account = chain::account_check(
            &*self.pds,
            &host,
            input.did,
            outcome.account.as_ref(),
            input.deadline,
        )
        .await;
        let read =
            chain::read_after_check(&*self.pds, &host, &record, &account, input.deadline).await;
        outcome.account = Some(account);
        outcome.completed |= !matches!(read.outcome, RecordAnswer::Failed(_));
        outcome
            .answers
            .push(Answer::Pds(read, Some(PdsReason::Capture)));
    }

    /// The subject screen's refresh: an ordinary
    /// (not capture) read of `subject`'s sources, so a failed E5 read goes
    /// on to the author's PDS only once the fallback is open, then
    /// its answers applied under the URI's lock
    /// as on any path (versions, live state, and, for a completed read, the
    /// re-evaluation of the URI's report rows), with the DID document kept
    /// beside them. Writes no event. A DID being purged or purged is not
    /// read. Returns whether the read
    /// completed.
    ///
    /// # Errors
    ///
    /// `500` on a database error; nothing is written.
    pub async fn refresh(&self, subject: &Subject, deadline: Instant) -> Result<bool, XrpcError> {
        if crate::purge::marked(&self.pool, subject.did())
            .await
            .map_err(db_error)?
        {
            return Ok(false);
        }
        let pre = self
            .tracked
            .pre_add(subject.uri().as_deref(), subject.did());
        let reads = self
            .read_as(subject, None, deadline, false)
            .await
            .map_err(db_error)?;
        let mut tx = OrderedTx::begin(&self.pool).await.map_err(db_error)?;
        let r = async {
            tx.lock_uri(&reads.uri).await.map_err(tx_error)?;
            let input = reads.input(&self.config.snapshot.public_sources);
            chain::apply_read(tx.conn(), &input, &reads.outcome, false, &*self.own)
                .await
                .map_err(db_error)?;
            if let Some(doc) = &reads.doc {
                did::store_with_snapshot(tx.conn(), doc)
                    .await
                    .map_err(db_error)?;
            }
            Ok::<_, XrpcError>(())
        }
        .await;
        match r {
            Ok(()) => {
                tx.commit().await.map_err(db_error)?;
                pre.committed();
                Ok(reads.outcome.completed)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// : an untracked account's snapshot before a scheduled
    /// takedown's event transaction, as any punitive event on an untracked
    /// subject reads it: the capture read of its DID document, handle and
    /// profile within `deadline`, stored in its own short transaction under
    /// the profile URI's lock, with the DID document kept beside it, and
    /// committed before the caller's event transaction (which then takes no
    /// per-URI lock). Returns whether the read completed.
    ///
    /// # Errors
    ///
    /// `500` on a database error; nothing is written.
    pub async fn snapshot_account(&self, did: &str, deadline: Instant) -> Result<bool, XrpcError> {
        let subject = Subject::account(did)
            .map_err(|_| XrpcError::invalid_request("subjects must be DIDs"))?;
        let pre = self.tracked.pre_add(None, did);
        let reads = self
            .read(&subject, None, deadline)
            .await
            .map_err(db_error)?;
        let mut tx = OrderedTx::begin(&self.pool).await.map_err(db_error)?;
        let r = async {
            tx.lock_uri(&reads.uri).await.map_err(tx_error)?;
            let input = reads.input(&self.config.snapshot.public_sources);
            chain::apply_read(tx.conn(), &input, &reads.outcome, true, &*self.own)
                .await
                .map_err(db_error)?;
            if let Some(doc) = &reads.doc {
                did::store_with_snapshot(tx.conn(), doc)
                    .await
                    .map_err(db_error)?;
            }
            Ok::<_, XrpcError>(())
        }
        .await;
        match r {
            Ok(()) => {
                tx.commit().await.map_err(db_error)?;
                pre.committed();
                Ok(reads.outcome.completed)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// The event transaction (module docs, step 4).
    ///
    /// # Errors
    ///
    /// A refused event, or `500`; the transaction is rolled back.
    pub async fn commit_report(
        &self,
        report: &Report,
        reads: &Reads,
        feed: &crate::model::autotag::Feed,
    ) -> Result<Filed, XrpcError> {
        let mut tx = OrderedTx::begin(&self.pool).await.map_err(db_error)?;
        match self.write_report(&mut tx, report, reads, feed).await {
            Ok(filed) => {
                tx.commit().await.map_err(db_error)?;
                Ok(filed)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// An inbox appeal of `plan`, checked by
    /// [`crate::model::inbox::inbox_appeal::check`]: the scope row of the
    /// author's own appeal (`createReport` appeal on a tracked subject) or
    /// of one filed on the author's behalf (`emitEvent` `modEventReport`),
    /// the reads, then one event transaction: the URI's lock and versions,
    /// the chain-tip lock, step 9's checks, the `modEventReport` with
    /// `created_by` the subject DID and the appeal columns, its fold, the
    /// immediate ticket and the URI's joins. No notification is written.
    ///
    /// # Errors
    ///
    /// The scope refusals (`400 SubjectOutOfScope`, `503
    /// MembershipUnavailable`), step 9's `403`s, or `500`. None writes a row.
    pub async fn file_inbox_appeal(
        &self,
        plan: &crate::model::inbox::inbox_appeal::AppealPlan,
        reason: Option<String>,
        mod_tool: Option<Vec<u8>>,
        window_months: u32,
        service_did: &str,
        deadline: Instant,
    ) -> Result<Filed, XrpcError> {
        use crate::model::inbox::appeal::INBOX_APPEAL_REASON;
        use crate::model::inbox::inbox_appeal::{insert_ticket, under_lock};
        let is_automated = crate::model::reports::router::parse_mod_tool(
            mod_tool
                .as_deref()
                .and_then(crate::model::events::mod_tool::decode)
                .as_ref(),
        )
        .is_automated;
        let report = Report {
            subject: plan.subject.clone(),
            cid: plan.cid.clone(),
            reason_type: INBOX_APPEAL_REASON.to_owned(),
            reason,
            created_by: plan.subject.did().to_owned(),
            path: if plan.on_behalf {
                Path::ModeratorReport
            } else {
                Path::CreateReport { appeal: true }
            },
            mod_tool,
            // The labeler the checks filed it in.
            labeler_id: plan.labeler_id,
        };
        let mode = self.scope.current().mode;
        self.check_scope(&mode, &report).await?;
        let uri = report.subject.uri();
        let pre = self.tracked.pre_add(uri.as_deref(), report.subject.did());
        let reads = self
            .read(&report.subject, report.cid.as_deref(), deadline)
            .await
            .map_err(db_error)?;
        let mut tx = OrderedTx::begin(&self.pool).await.map_err(db_error)?;
        let r = async {
            tx.lock_uri(&reads.uri).await.map_err(tx_error)?;
            let input = reads.input(&self.config.snapshot.public_sources);
            chain::apply_read(tx.conn(), &input, &reads.outcome, true, &*self.own)
                .await
                .map_err(db_error)?;
            lock_for_event(&mut tx, report.subject.did())
                .await
                .map_err(event_error)?;
            under_lock(&mut tx, plan, window_months).await?;
            let mut ev = Event::new(
                EventType::Report,
                report.subject.clone(),
                &report.created_by,
            );
            ev.subject_cid = report.cid.clone();
            ev.report_type = Some(report.reason_type.clone());
            ev.comment = report.reason.clone();
            ev.mod_tool = report.mod_tool.clone();
            ev.appeal = Some(plan.columns());
            ev.labeler_id = plan.labeler_id;
            let written = write_event(&mut tx, &ev).await.map_err(event_error)?;
            insert_ticket(
                &mut tx,
                plan,
                written.event_id,
                written.created_at,
                is_automated,
                service_did,
            )
            .await
            .map_err(db_error)?;
            let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
            if let Some(doc) = &reads.doc {
                did::store_with_snapshot(conn, doc)
                    .await
                    .map_err(db_error)?;
            }
            let snapshot = match ev.subject.uri() {
                Some(uri) => {
                    let s = insert_report_row(
                        conn,
                        written.event_id,
                        &uri,
                        ev.subject_cid.as_deref(),
                        written.created_at,
                    )
                    .await
                    .map_err(db_error)?;
                    SnapshotStatus::parse(&s)
                }
                None => None,
            };
            crate::outbox::rows::join_uri(&mut tx, &reads.uri, &reads.did)
                .await
                .map_err(tx_error)?;
            Ok::<_, XrpcError>(Filed {
                event_id: written.event_id,
                created_at: written.created_at,
                snapshot,
            })
        }
        .await;
        match r {
            Ok(filed) => {
                tx.commit().await.map_err(db_error)?;
                pre.committed();
                Ok(filed)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    async fn write_report(
        &self,
        tx: &mut OrderedTx,
        report: &Report,
        reads: &Reads,
        feed: &crate::model::autotag::Feed,
    ) -> Result<Filed, XrpcError> {
        // `createReport` parses `modTool` before any read; it is stored
        // here, on the event.
        let mut ev = Event::new(
            EventType::Report,
            report.subject.clone(),
            &report.created_by,
        );
        ev.mod_tool = report.mod_tool.clone();
        ev.subject_cid = report.cid.clone();
        ev.report_type = Some(report.reason_type.clone());
        ev.comment = report.reason.clone();
        ev.labeler_id = report.labeler_id;
        let author_appeal = report.path == (Path::CreateReport { appeal: true });
        self.write_report_event(tx, &ev, reads, author_appeal, feed)
            .await
    }

    /// Step 4 for the report event `ev` (built by `createReport`, or by
    /// `emitEvent` for a moderator's report): the URI's lock, the reads
    /// applied, for an author's appeal (`author_appeal`) check 3
    /// under the chain-tip lock, the event, the DID document, the
    /// `report_snapshot` row of a record, and the URI's joins.
    pub(crate) async fn write_report_event(
        &self,
        tx: &mut OrderedTx,
        ev: &Event,
        reads: &Reads,
        author_appeal: bool,
        feed: &crate::model::autotag::Feed,
    ) -> Result<Filed, XrpcError> {
        tx.lock_uri(&reads.uri).await.map_err(tx_error)?;
        let input = reads.input(&self.config.snapshot.public_sources);
        chain::apply_read(tx.conn(), &input, &reads.outcome, true, &*self.own)
            .await
            .map_err(db_error)?;
        // An author's appeal: check 3 of under the chain-tip lock,
        // so two concurrent appeals of one subject cannot both pass.
        if author_appeal {
            lock_for_event(tx, ev.subject.did())
                .await
                .map_err(event_error)?;
            appeal::check_not_pending(tx, ev.labeler_id, &ev.subject)
                .await
                .map_err(event_error)?;
        }
        let written = write_event(tx, ev).await.map_err(event_error)?;
        // A moderator's report may carry `reportAction`; a
        // report event changes no report, but its `ids` are checked.
        emit::report_action(tx, ev, written.event_id).await?;
        //  auto-tagger: `createReport` and a moderator's
        // report (an inbox appeal does not run it).
        emit::autotag(tx, ev, &self.config, feed).await?;
        let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
        if let Some(doc) = &reads.doc {
            did::store_with_snapshot(conn, doc)
                .await
                .map_err(db_error)?;
        }
        let snapshot = match ev.subject.uri() {
            Some(uri) => {
                let s = insert_report_row(
                    conn,
                    written.event_id,
                    &uri,
                    ev.subject_cid.as_deref(),
                    written.created_at,
                )
                .await
                .map_err(db_error)?;
                SnapshotStatus::parse(&s)
            }
            None => None,
        };
        // A version stored while a takedown of the URI is in force joins its
        // blobs; on this event path after the chain-tip lock ( "Outbox
        // row lock order").
        crate::outbox::rows::join_uri(tx, &reads.uri, &reads.did)
            .await
            .map_err(tx_error)?;
        Ok(Filed {
            event_id: written.event_id,
            created_at: written.created_at,
            snapshot,
        })
    }
}
