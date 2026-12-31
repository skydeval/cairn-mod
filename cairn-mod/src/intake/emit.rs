//! The moderator event path behind `tools.ozone.moderation.emitEvent`.
//!
//! [`Intake::emit`] takes an [`Event`] whose request-shape checks, role check
//! and value checks already ran (the handler,
//! [`crate::xrpc::emit_event`]), with the caller's `subjectBlobCids` already
//! canonical in [`Event::blob_cids`]. It is a service-layer function: a
//! background caller (the scheduler) calls it with its own attribution
//! DID in `created_by`, no role check, its own [`EmitOptions`] (no cascade,
//! the background E5 class) and tells "already taken down" apart with
//! [`crate::model::events::is_already_taken_down`].
//!
//! In this order, every refusal writing no row:
//!
//! 0. **The labeler**: a public labeler's identity for the subject (`400
//!    SubjectOutOfScope`), no audience, and no Umbrae post named in the
//!    comment, tags or `reportAction` note (`400 UmbraePostUriInText`); an
//!    Umbrae labeler's refusals instead (no takedown, email, chat, age
//!    assurance or kryphocron post) and a live audience;
//! 1. **The label hold**: a takedown, reverseTakedown or label event
//!    while labels are held after a restore is `503 LabelsHeldAfterRestore`,
//!    before any read or lock; and such an event whose subject's labeler is
//!    unable to sign is `503 LabelerKeyUnavailable` or
//!    `503 LabelerKeyMismatch`;
//! 2. **scope**: the mode read once, the subject's path
//!    ([`scope::emit_path`]) and whether it is tracked;
//! 3. **the lock-free pre-check**: a takedown of a taken-down subject or a
//!    reversal of one that is not (`400 InvalidRequest`), and the
//!    `externalId` repeat (`400 DuplicateExternalId`); both run again under
//!    the chain-tip lock. The `reportAction` lock-free pre-check and the
//!    protected-tag checks go after this step, before any external read;
//! 4. **the reads**, with no lock held:
//!    - a takedown resolves the subject's PDS target first
//!      (`503 PdsResolutionUnavailable`), then captures: a record in the event
//!      transaction, an account's
//!      profile and tracked records each in its own short transaction;
//!    - any other event on an **untracked** subject, and a moderator's
//!      report, reads the subject's sources as intake does; a kryphocron or
//!      Umbrae post no report opened is read for a label, a takedown or a
//!      report only;
//!    - then, for an account or its profile, the author feed for the
//!      language tagger ([`Intake::prefetch_feed`]);
//! 5. **the event transaction**: the per-URI lock (a record event, or the
//!    URI read), the versions read, the covered set and the caller's CIDs
//!    (`400 RecordNotRead`, `400 BlobNotInRecord`), the event's own
//!    `subjectBlobCids` (a record takedown's covered set or `[]`, a record
//!    reversal's blob rows), the event and its fold. The report-row
//!    step and the auto-tagger go right after the event, before the
//!    takedown, label, outbox and cascade steps. Then by type:
//!    - **takedown**: the outbox rows by target match in every mode,
//!      the `!takedown` / `!suspend` label, the deletion of the subject's
//!      pending negations and (a `!takedown`) its re-index checks, and the
//!      takedown re-read flag of each captured URI that calls for one;
//!    - **reverseTakedown**: the reversal rows, the deferred or immediate
//!      negations in reversal order, and the re-read flags cleared;
//!    - **label**: its labels on the subject's labeler;
//!    - an account acknowledge or takedown with
//!      `acknowledgeAccountSubjects`: the cascade, when
//!      [`EmitOptions::cascade`] is set (its reports closed already, in the
//!      report-row step).
//!
//! A caller-sent event's transaction that fails in a way a new run can
//! clear (a deadlock, a serialization failure, a row a `NOWAIT` lock found
//! held) runs again, up to [`TX_ATTEMPTS`] times; when no run commits the
//! answer is `503 SubjectBusy` ([`busy_error`]), never a `500`.
//!
//! **After an outside call that cannot be undone** (an email's send, a
//! divert's uploads, a credential revocation) the event that records it runs under the recording
//! budget instead ([`RetryBudget::PostCall`]): its own deadline from its
//! first run, more runs, connection failures retried, and every run first
//! reading the call's intent row ([`crate::outside::intent`]) so a run after
//! a commit that landed unseen writes nothing twice. Its runs spent, the
//! answer is a `500` saying what happened outside, never "try again".
//!
//! Author notifications are written by [`write_event`] alone. A
//! version stored here joins its URI's applied takedowns after the event.
//! `durationInHours` 0 is permanent ([`Event::timed_hours`]).

use chrono::{DateTime, Utc};
use tokio::time::Instant;

use super::capture::{self, CaptureOutcome, Captured, apply_capture};
use super::{
    AuthorResolver, Filed, Intake, Reads, SnapshotStatus, db_error, event_error, is_chat,
    is_tracked, record_uri, tx_error,
};
use crate::clients::did;
use crate::clients::pds::RecordSource;
use crate::communication::send::{EmailRequest, INTERACTIVE_WAIT, Mailer, NotDelivered, Outcome};
use crate::db::OrderedTx;
use crate::error::XrpcError;
use crate::model::autotag::Feed;
use crate::model::events::{
    Event, EventType, appeal, check_external_id, check_taken_down, write_event,
};
use crate::model::labeler::umbrae_gate;
use crate::model::labels::{LabelError, Labelers, emit_for_event, emit_for_event_to};
use crate::model::opened::{self, Reader};
use crate::model::reports::action::Step;
use crate::model::scope::{self, MembershipSource};
use crate::model::snapshot::chain::{self, AppviewSource, IndexSource};
use crate::model::snapshot::{insert_report_row, takedown_reread};
use crate::model::subject::UmbraeUri;
use crate::outbox::rows::{self, CoveredSet, Takedown, TargetMatch, TargetResolver};
use crate::outbox::{release, restore};
use crate::outside::intent::{self, Kind, NewIntent, Outcome as Settle, Settled, Settlement};
use crate::relay::PreAdd;

/// The recording budget's deadline, taken when its first run starts.
pub const POST_CALL_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);
/// The recording budget's runs, in all.
pub const POST_CALL_ATTEMPTS: u32 = 12;

/// What a recording's earlier run left when its commit landed unseen, so a
/// retried run never records twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landed {
    /// The outside call's intent row (`outside_call_intent.id`): a landed
    /// commit left it `recorded` with its event.
    Intent(i64),
    /// A divert's follow-up takedown, which has no intent of its own: a
    /// landed commit left a `[DIVERT_SIDE_EFFECT]` takedown by the caller
    /// after the divert event `divert_event_id`.
    DivertTakedown {
        /// The divert event.
        divert_event_id: i64,
    },
}

/// Which budget an event transaction is retried under.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RetryBudget {
    /// The request's: [`TX_ATTEMPTS`] runs within its deadline (one for a
    /// scheduler's run).
    #[default]
    Request,
    /// After an irreversible outside call: [`POST_CALL_ATTEMPTS`] runs
    /// within [`POST_CALL_BUDGET`] from the first run, connection failures
    /// retried too, each run beginning from what a landed commit leaves.
    PostCall(Landed),
}

/// How an emit treats the outside calls it makes: the stop it answers to
/// (its flag and serve id) and the budget its recording runs under.
#[derive(Debug, Clone, Default)]
pub struct OutsideCalls {
    /// The stopping flag, the tracker and the serve id.
    pub stop: crate::outside::Stop,
    /// The budget of the recording of a call this caller already made (the
    /// scheduler's fired email); [`RetryBudget::Request`] otherwise.
    pub retry: RetryBudget,
    /// The host the call reached, for the `recorded` settlement (the fired
    /// email's PDS).
    pub host: Option<String>,
    /// The `recorded` settlement's detail (the fired email's outcome).
    pub detail: Option<serde_json::Value>,
    /// What an email holds while it checks and while it is recorded, and
    /// never while it waits for the send: many emails at once then leave
    /// database connections for everything else. `None`: no limit.
    pub email_db: Option<std::sync::Arc<tokio::sync::Semaphore>>,
}

impl OutsideCalls {
    /// One of [`Self::email_db`]'s permits, for as long as it is kept.
    async fn email_db_turn(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        match &self.email_db {
            // The semaphore is never closed.
            Some(s) => s.acquire().await.ok(),
            None => None,
        }
    }
}

/// How one emit runs.
#[derive(Debug)]
pub struct EmitOptions<'a, I> {
    /// The outside calls' stop and recording budget.
    pub outside: OutsideCalls,
    /// The labelers' identities (each label goes to its subject's).
    pub labelers: &'a Labelers,
    /// The request's deadline (10 s from its start).
    pub deadline: Instant,
    /// How many of an account capture's E5 calls are interactive (8 for a
    /// moderator's takedown, 0 for a background caller); the rest go
    /// through [`Self::background`].
    pub interactive_first: usize,
    /// E5 with the background call class.
    pub background: &'a I,
    /// Run the `acknowledgeAccountSubjects` cascade when the event asks for
    /// it: the account's open reports close with the event, and its open
    /// subjects are acknowledged.
    pub cascade: bool,
    /// The caller-sent event's member grants (the XRPC method and the UI's
    /// panels): the protected-tag checks run for it. `None`
    /// for a background caller, which passes them.
    pub caller: Option<crate::auth::roles::Grants>,
    /// The scheduler firing `scheduled_action` row `id` (an account
    /// takedown): the scope step is skipped (the scheduler checked
    /// scope per row on the background E1 class), the auto-tagger is not
    /// run, and the event transaction takes the row after the chain-tip lock
    /// ([`crate::model::scheduled::claim_for_fire`]) and marks it executed
    /// with the takedown.
    ///
    /// On a `modEventEmail`, the scheduler writing row `id`'s email after
    /// the fire committed: the email was already sent, so
    /// there is no send (the event's `isDelivered` is the send's outcome, as
    /// given), no feed prefetch, no scope step or re-check and no
    /// auto-tagger; the event takes the common path otherwise. `None` for
    /// every other caller.
    pub scheduled: Option<i64>,
    /// The send path a `modEventEmail` with `content` sends
    /// through. `None` (a caller that sends no email) refuses such an
    /// email with `500` before anything is written.
    pub mailer: Option<&'a dyn Mailer>,
    /// The audience (an Umbrae audience record's id) a label event's labels
    /// are restricted to: the action panel's audience field, on an Umbrae
    /// labeler only. Never part of the event, so nothing hashed changes.
    pub audience: Option<&'a str>,
    /// An Umbrae post carried as evidence on this `modEventReport` (its URI
    /// and CID): written as a `umbrae_evidence` row keyed by the event's
    /// id, in the event's own transaction. `None` for every other caller;
    /// set on any other event type it is refused before the transaction,
    /// as a bug.
    pub umbrae_evidence: Option<(UmbraeUri, Option<String>)>,
}

/// `400 UmbraePostsUnavailable`: Umbrae-post reads are off (`[prism]
/// umbrae_posts = "off"`), so no write may name an Umbrae post.
pub fn umbrae_posts_unavailable() -> XrpcError {
    XrpcError::bad_request(
        "UmbraePostsUnavailable",
        "Umbrae posts are not available on this instance",
    )
}

/// The Umbrae-post refusals, before any read, lock or write: a write that
/// names an Umbrae post (its subject or its evidence) while Umbrae-post
/// reads are off; an Umbrae subject this build cannot parse; a takedown or
/// its reversal on one (an Umbrae post is never taken down); evidence on an
/// event that is not a report, or on a report about a kryphocron or Umbrae
/// post.
pub(super) fn check_umbrae(
    ev: &Event,
    evidence: Option<&(UmbraeUri, Option<String>)>,
    reads: crate::config::UmbraePosts,
) -> Result<(), XrpcError> {
    check_umbrae_for(ev, evidence, reads, false)
}

/// [`check_umbrae`], except that `community_takedown` (a community
/// labeler's takedown, or its reversal, of a post in its community's
/// Umbrae: its `!takedown` label there) is not refused as a takedown.
pub(super) fn check_umbrae_for(
    ev: &Event,
    evidence: Option<&(UmbraeUri, Option<String>)>,
    reads: crate::config::UmbraePosts,
    community_takedown: bool,
) -> Result<(), XrpcError> {
    if evidence.is_some() && ev.kind != EventType::Report {
        tracing::error!(event = "umbrae_evidence_misused", kind = ?ev.kind);
        return Err(XrpcError::internal());
    }
    // Each opens a thread, and one event holds one thread.
    if evidence.is_some() && record_uri(&ev.subject).is_some_and(|u| opened::is_guarded(&u)) {
        tracing::error!(event = "umbrae_evidence_misused", kind = ?ev.kind);
        return Err(XrpcError::internal());
    }
    let off = reads == crate::config::UmbraePosts::Off;
    if evidence.is_some() && off {
        return Err(umbrae_posts_unavailable());
    }
    let Some(h) = ev.subject.umbrae_uri() else {
        return Ok(());
    };
    if off {
        return Err(umbrae_posts_unavailable());
    }
    if !h.is_open() {
        return Err(XrpcError::invalid_request(
            "this Umbrae post cannot be acted on here",
        ));
    }
    if matches!(ev.kind, EventType::Takedown | EventType::ReverseTakedown) && !community_takedown {
        return Err(XrpcError::invalid_request(
            "an Umbrae post is never taken down",
        ));
    }
    Ok(())
}

/// Write `evidence` for the report event `event_id`, in its transaction
/// after the event, and open the post. Both rows hold the event this
/// transaction made, so neither takes a step of the lock order.
pub(super) async fn write_umbrae_evidence(
    tx: &mut OrderedTx,
    event_id: i64,
    evidence: &(UmbraeUri, Option<String>),
) -> Result<(), XrpcError> {
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    sqlx::query("INSERT INTO umbrae_evidence (event_id, uri, cid) VALUES ($1, $2, $3)")
        .bind(event_id)
        .bind(evidence.0.as_bind())
        .bind(evidence.1.as_deref())
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    crate::model::opened::open_evidence(conn, event_id, &evidence.0, evidence.1.as_deref())
        .await
        .map_err(db_error)
}

/// A scope answer older than this (elapsed on the monotonic clock) is
/// asked again before an email's transaction (the request budget).
pub const EMAIL_RECHECK_AFTER: std::time::Duration = std::time::Duration::from_secs(10);

/// How long an email's author-feed prefetch is awaited after the send ends
/// (or after the reads, with no send); a later one is dropped.
pub const EMAIL_FEED_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether `did` has filed a report in cairn's log: a `modEventReport` it
/// created. Read from the log,
/// with no E1 call.
///
/// # Errors
///
/// A database error.
pub async fn has_reported(pool: &sqlx::PgPool, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM moderation_event
                        WHERE action = 'modEventReport' AND created_by = $1)",
    )
    .bind(did)
    .fetch_one(pool)
    .await
}

/// An emitted event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emitted {
    /// The event's id.
    pub event_id: i64,
    /// Its `created_at`.
    pub created_at: DateTime<Utc>,
    /// Some outbox row's desired state changed: the pusher has work.
    pub outbox_changed: bool,
    /// A takedown's target match (label-only or not).
    pub target: Option<TargetMatch>,
    /// The `report_snapshot` row's status (a record event that read).
    pub snapshot: Option<SnapshotStatus>,
    /// An email's send outcome, when it sent (the UI's `busy` is
    /// read from it; not a wire field).
    pub email: Option<Outcome>,
}

/// Whether events of `kind` write labels, so the restore's label hold
/// refuses them.
pub fn writes_labels(kind: EventType) -> bool {
    matches!(
        kind,
        EventType::Takedown | EventType::ReverseTakedown | EventType::Label
    )
}

/// Whether `ev` writes labels: [`writes_labels`], except that a message's
/// or a conversation's takedown or reversal writes none (a label event on a
/// conversation labels the account's DID, so it does).
pub fn event_writes_labels(ev: &Event) -> bool {
    writes_labels(ev.kind)
        && !(is_chat(&ev.subject)
            && matches!(ev.kind, EventType::Takedown | EventType::ReverseTakedown))
}

/// The texts of `ev` that public moderators read through their PDS
/// (`queryEvents`, the activity lists): its comment, its tags, and its
/// `reportAction` note.
pub(super) fn public_texts(ev: &Event) -> impl Iterator<Item = &str> {
    ev.comment
        .as_deref()
        .into_iter()
        .chain(ev.add_tags.iter().map(String::as_str))
        .chain(ev.remove_tags.iter().map(String::as_str))
        .chain(ev.report_action.as_ref().and_then(|r| r.note.as_deref()))
}

/// How many times a caller-sent event's transaction runs when it fails in a
/// way a new run can clear ([`crate::error::retryable_sqlstate`]).
pub const TX_ATTEMPTS: u32 = 6;

/// The pause before run `n + 1` of an event transaction: 20 ms, doubled
/// after each run (20, 40, 80, 160, 320 ms).
fn retry_pause(n: u32) -> std::time::Duration {
    std::time::Duration::from_millis(20 << (n - 1).min(8))
}

/// The answer once every run of a caller-sent event's transaction failed
/// in a retryable way: nothing was written.
pub fn busy_error() -> XrpcError {
    XrpcError::unavailable(
        "SubjectBusy",
        "the subject is being written by another request; try again",
    )
}

/// End one run of an event transaction: commit `result`'s work, or roll it
/// back.
async fn commit<T>(tx: OrderedTx, result: Result<T, XrpcError>) -> Result<T, XrpcError> {
    match result {
        Ok(w) => {
            tx.commit().await.map_err(db_error)?;
            Ok(w)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

fn label_error(e: LabelError) -> XrpcError {
    match e {
        LabelError::Tx(t) => tx_error(t),
        LabelError::Sign(e) => {
            tracing::error!(event = "emit_failed", error = %e);
            XrpcError::internal()
        }
        LabelError::Route(r) => r.to_xrpc(),
        LabelError::Unable { did, blocked } => blocked.to_xrpc(&did),
        LabelError::Refused(e) => e,
    }
}

/// The identity that signed a takedown's label (its `src`; a takedown
/// writes exactly one).
fn signer(labels: &[crate::model::labels::StoredLabel]) -> &str {
    labels.first().map_or("", |l| l.label.src.as_str())
}

/// The report-row step: `reportAction`'s reports and the cascade's, locked
/// after the chain-tip lock and before any label or outbox row; an `ids`
/// error fails the whole transaction.
pub(crate) async fn report_action(
    tx: &mut OrderedTx,
    ev: &Event,
    event_id: i64,
    step: Step,
) -> Result<(), XrpcError> {
    crate::model::reports::action::apply_step(tx, ev, event_id, step)
        .await
        .map(|_| ())
}

/// The tag-service step: the `report:`, `lang:` and `embed:`
/// auto-tags as one service-DID tag event, in this transaction, with the
/// author feed fetched before it ([`Intake::prefetch_feed`]; `None` gives
/// an account or profile no `lang:` tag, Ozone's failed-fetch case).
pub(crate) async fn autotag(
    tx: &mut OrderedTx,
    ev: &Event,
    config: &crate::config::Config,
    feed: &Feed,
) -> Result<(), XrpcError> {
    crate::model::autotag::run(tx, ev, config.service.did.as_str(), &config.tags, feed)
        .await
        .map(|_| ())
        .map_err(event_error)
}

/// What the prelude learned that the event's own path uses.
struct Prelude {
    /// Whether the subject is tracked.
    tracked: bool,
    /// When scope was asked (an email's scope re-check times it).
    scoped_at: Instant,
}

/// A recording whose runs are spent, or whose run met an error no run can
/// clear: the answer the runs gave, and how many ran.
struct Spent {
    error: XrpcError,
    attempts: u32,
}

/// One recording run's end.
enum RunEnd {
    /// It committed.
    Committed(Wrote),
    /// An earlier run's commit had landed: nothing written.
    Landed(Wrote),
}

/// Why one recording run failed: a begin or commit failure keeps its
/// database error, so a connection failure can be retried.
enum RunError {
    Begin(sqlx::Error),
    Commit(sqlx::Error),
    Body(XrpcError),
}

impl RunError {
    /// Why a new run may clear it, when one may: a retryable SQLSTATE, or
    /// (begin and commit only) a connection failure.
    fn retryable(&self) -> Option<&'static str> {
        match self {
            Self::Begin(e) | Self::Commit(e) => crate::error::retryable_sqlstate(e)
                .or_else(|| crate::error::unavailable_sqlstate(e)),
            Self::Body(e) => e.retryable(),
        }
    }

    fn into_xrpc(self) -> XrpcError {
        match self {
            Self::Begin(e) | Self::Commit(e) => db_error(e),
            Self::Body(e) => e,
        }
    }
}

/// The pause before run `n + 1` of a recording: [`retry_pause`] capped at
/// 1 s (20, 40, 80, 160, 320, 640 ms, then 1 s).
fn post_call_pause(n: u32) -> std::time::Duration {
    retry_pause(n).min(std::time::Duration::from_secs(1))
}

/// A `500` whose message says what happened outside: the outside effect
/// stands, so "try again" is never the answer.
pub fn outside_error(message: &'static str) -> XrpcError {
    XrpcError::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "InternalServerError",
        Some(message),
    )
}

/// The email was delivered and no event records it.
pub const EMAIL_SENT_UNRECORDED: &str = "the email was sent; no event records it";
/// The email may have been delivered and no event records it.
pub const EMAIL_UNCONFIRMED_UNRECORDED: &str =
    "the email was not confirmed sent; no event records it";

/// Whether an undelivered email's send ended before its first attempt (no
/// PDS, an endpoint that is not https, no slot, the stop): nothing can
/// have been sent.
fn before_first_attempt(r: &NotDelivered) -> bool {
    matches!(
        r,
        NotDelivered::Busy
            | NotDelivered::Stopping
            | NotDelivered::NoPds
            | NotDelivered::PdsNotHttps
    )
}

/// The `detail` of an email's settlement: whether it was delivered, and
/// the not-delivered reason's tag.
fn email_detail(outcome: Option<&Outcome>, delivered: bool) -> serde_json::Value {
    match outcome {
        Some(Outcome::NotDelivered(r)) => {
            serde_json::json!({"delivered": false, "reason": r.tag()})
        }
        Some(Outcome::Delivered) | None => serde_json::json!({"delivered": delivered}),
    }
}

/// What an earlier run's landed commit wrote: event `event_id`'s time and
/// its `report_snapshot` status, when it has one.
async fn landed_wrote(
    conn: &mut sqlx::PgConnection,
    event_id: i64,
    outbox_changed: bool,
) -> Result<Wrote, XrpcError> {
    let (created_at, status): (DateTime<Utc>, Option<String>) = sqlx::query_as(
        "SELECT e.created_at, (SELECT s.status FROM report_snapshot s WHERE s.event_id = e.id)
         FROM moderation_event e WHERE e.id = $1",
    )
    .bind(event_id)
    .fetch_one(conn)
    .await
    .map_err(db_error)?;
    Ok(Wrote {
        event_id,
        created_at,
        outbox_changed,
        snapshot: status.as_deref().and_then(SnapshotStatus::parse),
    })
}

/// What a recording run's `recorded` settlement writes besides the event.
struct Recording {
    landed: Landed,
    host: Option<String>,
    detail: serde_json::Value,
}

/// What one transaction wrote that the caller acts on.
struct Wrote {
    event_id: i64,
    created_at: DateTime<Utc>,
    outbox_changed: bool,
    snapshot: Option<SnapshotStatus>,
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver + TargetResolver,
{
    /// Emit `ev` (module docs).
    ///
    /// # Errors
    ///
    /// Every refusal of the module docs, `503 SubjectBusy`, or `500`; none
    /// writes a row (an
    /// account takedown's captures, committed before its event, excepted).
    // Event types outside the arms take the common path.
    #[allow(clippy::wildcard_enum_match_arm)]
    pub async fn emit(&self, ev: &Event, opts: &EmitOptions<'_, I>) -> Result<Emitted, XrpcError> {
        let turn = opts.outside.email_db_turn().await;
        let community_takedown = self
            .umbrae_layer(ev, opts)
            .await?
            .is_some_and(|layer| umbrae_gate::layer_takedown(ev, &layer));
        check_umbrae_for(
            ev,
            opts.umbrae_evidence.as_ref(),
            self.config.prism.umbrae_posts,
            community_takedown,
        )?;
        let Prelude { tracked, scoped_at } = self.prelude(ev, opts, true).await?;
        drop(turn);
        // A divert sends before it records: only its own path
        // ([`Self::emit_divert`]) writes one.
        if ev.kind == EventType::Divert {
            tracing::error!(event = "divert_misrouted", did = ev.subject.did());
            return Err(XrpcError::internal());
        }
        // A revocation calls the PDS before it records: only its own path
        // ([`Self::emit_revocation`]) writes one.
        if ev.kind == EventType::RevokeAccountCredentials {
            tracing::error!(event = "revocation_misrouted", did = ev.subject.did());
            return Err(XrpcError::internal());
        }

        // 4 and 5.
        // A chat subject's takedown writes the event and its fold only: no
        // capture, label or outbox row (the transaction is the common one).
        // A community labeler's takedown of an Umbrae post is its label
        // there: the common path.
        match ev.kind {
            EventType::Takedown if !is_chat(&ev.subject) && ev.subject.umbrae_uri().is_none() => {
                self.emit_takedown(ev, opts).await
            }
            EventType::Report => self.emit_report(ev, opts).await,
            EventType::Email => self.emit_email(ev, opts, tracked, scoped_at).await,
            _ => self.emit_other(ev, opts, tracked).await,
        }
    }

    /// Steps 0–3 and the protected-tag checks (module docs), every check
    /// before any read: the one prelude [`Self::emit`] runs, and a divert
    /// runs for its follow-up takedown before its uploads and again after
    /// them. `taken_down`: whether step 3 checks the takedown state (the
    /// divert's first run does not).
    // Only the reporter mutes have a reporter basis.
    #[allow(clippy::wildcard_enum_match_arm)]
    async fn prelude(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
        taken_down: bool,
    ) -> Result<Prelude, XrpcError> {
        // 0. The event's labeler must have an identity for
        // the subject (a kryphocron post needs its twin), before any read or
        // lock: `400 SubjectOutOfScope`. An Umbrae labeler has none: it
        // runs its refusals instead, and its labels are its own records. A
        // public labeler's text that public moderators read must not name an
        // Umbrae post.
        let identity = match opts.labelers.umbrae_id(ev.labeler_id) {
            Some(_) => {
                let layer = {
                    let mut c = self.pool.acquire().await.map_err(db_error)?;
                    umbrae_gate::layer_of(&mut c, ev.labeler_id)
                        .await
                        .map_err(db_error)?
                };
                umbrae_gate::admit_event_as(ev, &layer)?;
                if let Some(a) = opts.audience.filter(|_| ev.kind == EventType::Label) {
                    let mut c = self.pool.acquire().await.map_err(db_error)?;
                    if !umbrae_gate::audience_live(&mut c, ev.labeler_id, a)
                        .await
                        .map_err(db_error)?
                    {
                        return Err(umbrae_gate::unknown_audience());
                    }
                }
                None
            }
            None => {
                let identity = opts
                    .labelers
                    .route(ev.labeler_id, &ev.subject)
                    .map_err(crate::model::labels::RouteError::to_xrpc)?;
                if opts.audience.is_some() {
                    return Err(umbrae_gate::audience_not_umbrae());
                }
                umbrae_gate::check_public_text(public_texts(ev))?;
                Some(identity)
            }
        };
        // 1. The label hold, before any read or lock.
        if event_writes_labels(ev) {
            let mut c = self.pool.acquire().await.map_err(db_error)?;
            if restore::labels_held(&mut c).await.map_err(db_error)? {
                return Err(restore::held_error());
            }
            // The identity it signs as unable to sign,
            // before any read or lock (the label store checks again under
            // the chain-tip lock).
            if let Some(identity) = &identity
                && let Err(blocked) = identity.can_sign()
            {
                return Err(blocked.to_xrpc(&identity.did));
            }
        }
        // 2. Scope, with the mode read once.
        let mode = self.scope.current().mode;
        let tracked = is_tracked(&self.pool, ev.labeler_id, &ev.subject)
            .await
            .map_err(db_error)?;
        // A reporter mute is also
        // admitted, in every mode and while unscoped, on a DID that has
        // filed a report in cairn's log; the log is read first, so E1 is
        // called only when it finds none. An untracked unmute is admitted
        // the same way.
        let reporter_basis = match ev.kind {
            EventType::MuteReporter => true,
            EventType::UnmuteReporter => !tracked,
            _ => false,
        } && has_reported(&self.pool, ev.subject.did())
            .await
            .map_err(db_error)?;
        if !reporter_basis && opts.scheduled.is_none() {
            scope::enforce(
                &mode,
                scope::emit_path(ev),
                &ev.subject,
                tracked,
                &*self.membership,
            )
            .await?;
        }
        // An email's scope re-check times the scope answer from here.
        let scoped_at = Instant::now();
        // 3. The lock-free pre-check.
        self.precheck(ev, taken_down).await?;
        // A media CID on a post the caller may not read has one answer,
        // before the post is read.
        if !ev.blob_cids.is_empty() && !self.open_to_caller(ev).await? {
            return Err(rows::blob_not_in_record());
        }
        // The protected-tag checks, on a caller-sent event
        // only: after every check above, before any external read.
        if let Some(role) = opts.caller {
            let mut c = self.pool.acquire().await.map_err(db_error)?;
            crate::model::protected_tags::check(
                &mut c,
                self.config.service.did.as_str(),
                role,
                &ev.created_by,
                ev,
            )
            .await
            .map_err(|e| e.to_xrpc())?;
        }
        Ok(Prelude { tracked, scoped_at })
    }

    /// Whether the member who sends `ev` may read its subject.
    async fn open_to_caller(&self, ev: &Event) -> Result<bool, XrpcError> {
        let mut c = self.pool.acquire().await.map_err(db_error)?;
        opened::may_read(&mut c, Reader::Member(&ev.created_by), &ev.subject)
            .await
            .map_err(db_error)
    }

    /// Whether `ev`, not a report, is filed with a read of its subject: an
    /// untracked one is read. A kryphocron or Umbrae post no report opened
    /// ([`crate::model::opened`]) is read for every label and takedown, tracked
    /// or not, so that nothing about the answer says whether cairn holds it,
    /// and for no other event.
    async fn reads_subject(&self, ev: &Event, tracked: bool) -> Result<bool, XrpcError> {
        let open = {
            let mut c = self.pool.acquire().await.map_err(db_error)?;
            opened::may_read(&mut c, Reader::Worker, &ev.subject)
                .await
                .map_err(db_error)?
        };
        Ok(if open {
            !tracked
        } else {
            matches!(ev.kind, EventType::Label | EventType::Takedown)
        })
    }

    /// The Umbrae layer of `ev`'s labeler (the communities whose app names
    /// it) when `ev` is a takedown or its reversal on an Umbrae labeler;
    /// `None` otherwise (no read).
    async fn umbrae_layer(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
    ) -> Result<Option<umbrae_gate::Layer>, XrpcError> {
        if opts.labelers.umbrae_id(ev.labeler_id).is_none()
            || !matches!(ev.kind, EventType::Takedown | EventType::ReverseTakedown)
        {
            return Ok(None);
        }
        let mut c = self.pool.acquire().await.map_err(db_error)?;
        umbrae_gate::layer_of(&mut c, ev.labeler_id)
            .await
            .map(Some)
            .map_err(db_error)
    }

    /// Step 3 (module docs), with no lock; the takedown state only when
    /// `taken_down`.
    async fn precheck(&self, ev: &Event, taken_down: bool) -> Result<(), XrpcError> {
        let mut c = self.pool.acquire().await.map_err(db_error)?;
        if taken_down && matches!(ev.kind, EventType::Takedown | EventType::ReverseTakedown) {
            let key = ev.subject.status_key();
            let p = key.pred("");
            let taken: bool = p
                .bind(
                    sqlx::query_scalar(&format!(
                        "SELECT coalesce((SELECT takendown FROM moderation_subject_status
                                          WHERE labeler_id = $1 AND {}),
                                         false)",
                        p.render(2)
                    ))
                    .bind(ev.labeler_id),
                )
                .fetch_one(&mut *c)
                .await
                .map_err(db_error)?;
            check_taken_down(ev.kind, taken)?;
        }
        // `reportAction`'s lock-free `ids` check, after
        // every check before it and before the external-id check (a
        // deliberate ordering) and any external read.
        crate::model::reports::action::precheck(&mut c, ev).await?;
        check_external_id(&mut c, ev).await.map_err(event_error)
    }

    async fn autotag(&self, tx: &mut OrderedTx, ev: &Event, feed: &Feed) -> Result<(), XrpcError> {
        autotag(tx, ev, &self.config, feed).await
    }

    /// [`Intake::prefetch_feed`] for `ev`: a tag event removing a `lang:`
    /// tag fetches whatever the status row holds.
    async fn feed_for(&self, ev: &Event) -> Result<Feed, XrpcError> {
        let removes = ev.kind == EventType::Tag
            && ev
                .remove_tags
                .iter()
                .any(|t| t.starts_with(crate::model::autotag::LANG));
        self.prefetch_feed(ev.labeler_id, &ev.subject, removes)
            .await
    }

    async fn begin(&self) -> Result<OrderedTx, XrpcError> {
        OrderedTx::begin(&self.pool).await.map_err(db_error)
    }

    /// Run an event transaction, `body` on a fresh transaction each run,
    /// and commit it, then the tracked-set entries `pre` with it.
    ///
    /// A run that fails in a way a new run can clear (a deadlock, a
    /// serialization failure, a row a `NOWAIT` lock found held;
    /// [`XrpcError::retryable`]) is rolled back and run again, up to
    /// [`TX_ATTEMPTS`] runs within the request's deadline; when none
    /// commits, the answer is [`busy_error`], never a `500`. A
    /// scheduler's run (`opts.scheduled`) runs once and returns the error as
    /// it is: the scheduler leaves the row pending.
    pub(super) async fn run_tx<T, F, Fut>(
        &self,
        opts: &EmitOptions<'_, I>,
        pre: Vec<PreAdd>,
        mut body: F,
    ) -> Result<T, XrpcError>
    where
        F: FnMut(OrderedTx) -> Fut,
        Fut: Future<Output = (OrderedTx, Result<T, XrpcError>)>,
    {
        let attempts = if opts.scheduled.is_some() {
            1
        } else {
            TX_ATTEMPTS
        };
        let mut n = 1;
        loop {
            let tx = self.begin().await?;
            let (tx, r) = body(tx).await;
            match commit(tx, r).await {
                Ok(w) => {
                    for p in pre {
                        p.committed();
                    }
                    return Ok(w);
                }
                Err(e) => {
                    let Some(reason) = e.retryable() else {
                        return Err(e);
                    };
                    if attempts == 1 {
                        return Err(e);
                    }
                    let pause = retry_pause(n);
                    if n >= attempts || Instant::now() + pause > opts.deadline {
                        tracing::warn!(event = "event_tx_busy", attempts = n, reason);
                        return Err(busy_error());
                    }
                    tracing::info!(event = "event_tx_retried", attempt = n, reason);
                    tokio::time::sleep(pause).await;
                    n += 1;
                }
            }
        }
    }

    /// Record an irreversible outside call: `body` on a fresh transaction
    /// each run, under the recording budget ([`RetryBudget::PostCall`]):
    /// up to [`POST_CALL_ATTEMPTS`] runs, the deadline
    /// [`POST_CALL_BUDGET`] from the first run's start, a pause of
    /// [`post_call_pause`] before each further run, and a failure to begin
    /// or commit that a connection failure explains retried like a
    /// retryable SQLSTATE.
    ///
    /// **A retried run never records twice.** With an intent row, every run
    /// begins by locking it ([`OrderedTx::lock_intent`]): found
    /// `recorded`, an earlier run's commit landed, so this run writes
    /// nothing, logs `event_tx_commit_landed` and returns that event; found
    /// open or `unknown`, it writes the event and settles the row
    /// `recorded` in the same transaction. A divert's follow-up takedown
    /// finds its own landed commit in its body ([`Landed::DivertTakedown`]).
    ///
    /// # Errors
    ///
    /// [`Spent`]: the runs were spent on retryable failures (its error is
    /// [`busy_error`], which the caller never answers as it is), or a run
    /// met an error no run can clear.
    async fn record<F, Fut>(
        &self,
        rec: &Recording,
        pre: Vec<PreAdd>,
        mut body: F,
    ) -> Result<Wrote, Spent>
    where
        F: FnMut(OrderedTx) -> Fut,
        Fut: Future<Output = (OrderedTx, Result<Wrote, XrpcError>)>,
    {
        let deadline = Instant::now() + POST_CALL_BUDGET;
        let mut n = 1;
        loop {
            let run: Result<RunEnd, RunError> = async {
                let mut tx = OrderedTx::begin(&self.pool)
                    .await
                    .map_err(RunError::Begin)?;
                if let Landed::Intent(id) = rec.landed {
                    let (outcome, event_id) = match tx.lock_intent(id).await {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = tx.rollback().await;
                            return Err(RunError::Body(tx_error(e)));
                        }
                    };
                    if outcome.as_deref() == Some(Settle::Recorded.as_str()) {
                        let r = match event_id {
                            Some(e) => landed_wrote(tx.conn(), e, false).await,
                            None => Err(XrpcError::internal()),
                        };
                        let _ = tx.rollback().await;
                        return r.map(RunEnd::Landed).map_err(RunError::Body);
                    }
                }
                let (mut tx, r) = body(tx).await;
                let w = match r {
                    Ok(w) => w,
                    Err(e) => {
                        let _ = tx.rollback().await;
                        return Err(RunError::Body(e));
                    }
                };
                if let Landed::Intent(id) = rec.landed {
                    let s = Settlement {
                        outcome: Settle::Recorded,
                        event_id: Some(w.event_id),
                        host: rec.host.clone(),
                        detail: rec.detail.clone(),
                    };
                    // The run holds the row, open or `unknown`: it cannot
                    // miss.
                    match intent::settle_in(tx.conn(), id, &s).await {
                        Ok(true) => {}
                        Ok(false) => {
                            let _ = tx.rollback().await;
                            tracing::error!(event = "outside_call_settle_missed", intent_id = id);
                            return Err(RunError::Body(XrpcError::internal()));
                        }
                        Err(e) => {
                            let _ = tx.rollback().await;
                            return Err(RunError::Body(db_error(e)));
                        }
                    }
                }
                tx.commit().await.map_err(RunError::Commit)?;
                Ok(RunEnd::Committed(w))
            }
            .await;
            match run {
                Ok(RunEnd::Committed(w)) => {
                    for p in pre {
                        p.committed();
                    }
                    return Ok(w);
                }
                Ok(RunEnd::Landed(w)) => {
                    let intent_id = match rec.landed {
                        Landed::Intent(id) => id,
                        Landed::DivertTakedown { .. } => 0,
                    };
                    tracing::warn!(
                        event = "event_tx_commit_landed",
                        intent_id,
                        event_id = w.event_id
                    );
                    for p in pre {
                        p.committed();
                    }
                    return Ok(w);
                }
                Err(e) => {
                    let Some(reason) = e.retryable() else {
                        return Err(Spent {
                            error: e.into_xrpc(),
                            attempts: n,
                        });
                    };
                    let pause = post_call_pause(n);
                    if n >= POST_CALL_ATTEMPTS || Instant::now() + pause > deadline {
                        tracing::warn!(event = "event_tx_busy", attempts = n, reason);
                        return Err(Spent {
                            error: busy_error(),
                            attempts: n,
                        });
                    }
                    tracing::info!(event = "event_tx_retried", attempt = n, reason);
                    tokio::time::sleep(pause).await;
                    n += 1;
                }
            }
        }
    }

    /// Where takedown `ev` is enforced, before any lock: the caller's
    /// `targetServices` (absent or empty: both kinds) narrowed to what can
    /// be enforced. The subject's PDS is resolved only when a PDS target
    /// exists and the caller's set holds `pds` (otherwise the match is
    /// [`TargetMatch::NoTargets`], no PDS row); the AppView targets are
    /// every configured one when the set holds `appview`. Returns the PDS
    /// match, the AppView targets and the stored `target_services`.
    async fn takedown_targets(
        &self,
        ev: &Event,
    ) -> Result<(TargetMatch, Vec<rows::Target>, Option<String>), XrpcError> {
        let caller = rows::Services::of_caller(&ev.caller_services);
        let target = if caller.pds {
            rows::resolve_target(
                &self.config.enforcement.pds,
                &*self.resolver,
                &self.pool,
                ev.subject.did(),
            )
            .await?
        } else {
            TargetMatch::NoTargets
        };
        let configured = !self.config.enforcement.appview.is_empty();
        let eff = caller.effective(&target, configured);
        let appview = if eff.appview {
            rows::appview_targets(&self.config.enforcement.appview)
        } else {
            Vec::new()
        };
        Ok((target, appview, eff.stored(configured)))
    }

    /// A takedown: target, capture, transaction.
    async fn emit_takedown(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
    ) -> Result<Emitted, XrpcError> {
        let did = ev.subject.did();
        // Where the takedown is enforced, decided before the event row is
        // inserted and never patched after.
        let (target, appview, stored) = self.takedown_targets(ev).await?;
        let mut ev = ev.clone();
        ev.target_services = stored;
        let ev = &ev;
        let appview = &appview;
        let wrote = match record_uri(&ev.subject) {
            Some(uri) => {
                let (reads, pre) = self
                    .capture_read(&uri, did, opts.deadline)
                    .await
                    .map_err(db_error)?;
                let feed = self.feed_for(ev).await?;
                let (reads, target, feed) = (&reads, &target, &feed);
                self.run_tx(opts, vec![pre], |mut tx| async move {
                    let r = self
                        .record_takedown(&mut tx, ev, reads, target, appview, opts, feed, None)
                        .await;
                    (tx, r)
                })
                .await?
            }
            None => {
                let capture = self
                    .capture_account(did, opts.deadline, opts.interactive_first, opts.background)
                    .await
                    .map_err(db_error)?;
                let uris = capture.uris;
                // A fire does not run the auto-tagger, so
                // it fetches no feed for it.
                let feed = match opts.scheduled {
                    Some(_) => None,
                    None => self.feed_for(ev).await?,
                };
                let (uris, target, feed) = (&uris, &target, &feed);
                self.run_tx(opts, capture.pre_adds, |mut tx| async move {
                    let r = self
                        .account_takedown(&mut tx, ev, uris, target, appview, opts, feed)
                        .await;
                    (tx, r)
                })
                .await?
            }
        };
        Ok(Emitted {
            event_id: wrote.event_id,
            created_at: wrote.created_at,
            outbox_changed: wrote.outbox_changed,
            target: Some(target),
            snapshot: wrote.snapshot,
            email: None,
        })
    }

    /// A record takedown's transaction. `after_divert`: a divert's
    /// follow-up, after the divert event of that id; a run whose earlier
    /// run's commit landed unseen finds that takedown right after the
    /// per-URI lock and writes nothing.
    #[allow(clippy::too_many_arguments)]
    async fn record_takedown(
        &self,
        tx: &mut OrderedTx,
        ev: &Event,
        reads: &Reads,
        target: &TargetMatch,
        appview: &[rows::Target],
        opts: &EmitOptions<'_, I>,
        feed: &Feed,
        after_divert: Option<i64>,
    ) -> Result<Wrote, XrpcError> {
        let did = ev.subject.did();
        tx.lock_uri(&reads.uri).await.map_err(tx_error)?;
        if let Some(divert_id) = after_divert
            && let Some(event_id) = divert::landed_takedown(tx.conn(), ev, divert_id)
                .await
                .map_err(db_error)?
        {
            return landed_wrote(tx.conn(), event_id, true).await;
        }
        // The capture writes on behalf of the takedown: a running purge
        // stops.
        tx.clear_purge_marks(did).await.map_err(tx_error)?;
        let captured = apply_capture(
            tx.conn(),
            reads,
            &self.config.snapshot.public_sources,
            &*self.own,
        )
        .await
        .map_err(db_error)?;
        let covered = rows::covered_set(tx.conn(), &reads.uri)
            .await
            .map_err(db_error)?;
        rows::check_caller_cids(&ev.blob_cids, &covered)?;
        // The server's list, never the caller's.
        let mut ev = ev.clone();
        ev.blob_cids = rows::takedown_blob_cids(target, &covered);
        let written = write_event(tx, &ev).await.map_err(event_error)?;
        // The report-row step, then the auto-tagger.
        report_action(tx, &ev, written.event_id, Step::default()).await?;
        self.autotag(tx, &ev, feed).await?;
        if let Some(doc) = &reads.doc {
            let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
            did::store_with_snapshot(conn, doc)
                .await
                .map_err(db_error)?;
        }
        // Reached for a record subject only.
        let subject = ev.subject.enforceable().ok_or_else(XrpcError::internal)?;
        let written_rows = rows::write_takedown_rows(
            tx,
            target,
            appview,
            &Takedown {
                labeler_id: ev.labeler_id,
                subject: &subject,
                record_cid: ev.subject_cid.as_deref(),
                event_id: written.event_id,
                suspend: false,
                covered: &covered,
            },
        )
        .await
        .map_err(tx_error)?;
        // The CDN and video invalidations of the blob set, whatever the
        // PDS match, committed with the event (the worker sends them).
        if self.config.cdn.any_sender() && !covered.cids.is_empty() {
            let now = tx.db_now().await.map_err(db_error)?;
            let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
            crate::cdn::write_rows(
                conn,
                &self.config.cdn,
                ev.labeler_id,
                written.event_id,
                did,
                &covered.cids,
                now,
            )
            .await
            .map_err(db_error)?;
        }
        let labels = emit_for_event(tx, opts.labelers, &ev, &written)
            .await
            .map_err(label_error)?;
        release::delete_for_takedown(tx, ev.labeler_id, &subject, signer(&labels), true)
            .await
            .map_err(tx_error)?;
        crate::reindex::delete_for_takedown(tx, &subject)
            .await
            .map_err(tx_error)?;
        if takedown_reread::should_flag(
            written_rows.wrote,
            captured.outcome == CaptureOutcome::Failed,
        ) {
            takedown_reread::flag(
                tx.conn(),
                &reads.uri,
                did,
                captured.outcome == CaptureOutcome::Captured,
            )
            .await
            .map_err(db_error)?;
        }
        Ok(Wrote {
            event_id: written.event_id,
            created_at: written.created_at,
            outbox_changed: !written_rows.changed.is_empty(),
            snapshot: None,
        })
    }

    /// An account takedown's transaction (what its captures read is
    /// committed; their outcomes are written here).
    #[allow(clippy::too_many_arguments)]
    async fn account_takedown(
        &self,
        tx: &mut OrderedTx,
        ev: &Event,
        captured: &[Captured],
        target: &TargetMatch,
        appview: &[rows::Target],
        opts: &EmitOptions<'_, I>,
        feed: &Feed,
    ) -> Result<Wrote, XrpcError> {
        let did = ev.subject.did();
        // A positive duration is a suspension (`!suspend`); 0 is permanent.
        let suspend = ev.timed_hours().is_some();
        // A fire takes its row after the chain-tip lock,
        // before the clock read.
        if let Some(id) = opts.scheduled {
            crate::model::scheduled::claim_for_fire(tx, id, did)
                .await
                .map_err(event_error)?;
        }
        let written = write_event(tx, ev).await.map_err(event_error)?;
        // A fire's mark comes before the report-row step, which tells the
        // reporters of the reports its schedule closed only once it has run.
        if let Some(id) = opts.scheduled {
            crate::model::scheduled::mark_executed(tx, id, written.event_id)
                .await
                .map_err(event_error)?;
        }
        let step = Step {
            cascade: opts.cascade,
            fired: opts.scheduled,
        };
        report_action(tx, ev, written.event_id, step).await?;
        // The auto-tagger, which a fire does not run.
        if opts.scheduled.is_none() {
            self.autotag(tx, ev, feed).await?;
        }
        let empty = CoveredSet::default();
        // Reached for an account subject only.
        let subject = ev.subject.enforceable().ok_or_else(XrpcError::internal)?;
        let written_rows = rows::write_takedown_rows(
            tx,
            target,
            appview,
            &Takedown {
                labeler_id: ev.labeler_id,
                subject: &subject,
                record_cid: None,
                event_id: written.event_id,
                suspend,
                covered: &empty,
            },
        )
        .await
        .map_err(tx_error)?;
        let labels = emit_for_event(tx, opts.labelers, ev, &written)
            .await
            .map_err(label_error)?;
        release::delete_for_takedown(tx, ev.labeler_id, &subject, signer(&labels), !suspend)
            .await
            .map_err(tx_error)?;
        // A `!suspend` never ends or deletes a re-index check.
        if !suspend {
            crate::reindex::delete_for_takedown(tx, &subject)
                .await
                .map_err(tx_error)?;
        }
        // The capture outcomes, only now that this takedown is written: a
        // capture whose takedown never commits leaves them alone.
        // Their rows are locked `NOWAIT` first, so this transaction never
        // waits on one while it holds the chain tip.
        {
            let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
            capture::record_account_outcomes(conn, did, captured)
                .await
                .map_err(db_error)?;
        }
        for c in captured {
            if takedown_reread::should_flag(written_rows.wrote, c.outcome == CaptureOutcome::Failed)
            {
                let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
                takedown_reread::flag(conn, &c.uri, did, c.outcome == CaptureOutcome::Captured)
                    .await
                    .map_err(db_error)?;
            }
        }
        if ev.acknowledge_account_subjects && opts.cascade {
            appeal::acknowledge_account_subjects(tx, ev, written.event_id)
                .await
                .map_err(event_error)?;
        }
        Ok(Wrote {
            event_id: written.event_id,
            created_at: written.created_at,
            outbox_changed: !written_rows.changed.is_empty(),
            snapshot: None,
        })
    }

    /// A moderator's `modEventReport`: read as intake does, then the
    /// report's transaction (no appeal checks, as Ozone).
    async fn emit_report(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
    ) -> Result<Emitted, XrpcError> {
        let uri = record_uri(&ev.subject);
        let pre = self.tracked.pre_add(uri.as_deref(), ev.subject.did());
        let reads = self
            .reads_for(&ev.subject, ev.subject_cid.as_deref(), opts.deadline)
            .await
            .map_err(db_error)?;
        let feed = self.feed_for(ev).await?;
        let (reads, feed) = (reads.as_ref(), &feed);
        let wrote = self
            .run_tx(opts, vec![pre], |mut tx| async move {
                let r = match self
                    .write_report_event(&mut tx, ev, reads, false, feed)
                    .await
                {
                    // The evidence row beside its event, written again
                    // with it on a retried run.
                    Ok(f) => match &opts.umbrae_evidence {
                        Some(e) => write_umbrae_evidence(&mut tx, f.event_id, e)
                            .await
                            .map(|()| f),
                        None => Ok(f),
                    },
                    Err(e) => Err(e),
                }
                .map(|f: Filed| Wrote {
                    event_id: f.event_id,
                    created_at: f.created_at,
                    outbox_changed: false,
                    snapshot: f.snapshot,
                });
                (tx, r)
            })
            .await?;
        Ok(Emitted {
            event_id: wrote.event_id,
            created_at: wrote.created_at,
            outbox_changed: false,
            target: None,
            snapshot: wrote.snapshot,
            email: None,
        })
    }

    /// Every other type: a read for an untracked subject, then the
    /// transaction.
    async fn emit_other(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
        tracked: bool,
    ) -> Result<Emitted, XrpcError> {
        let (reads, pre) = if !self.reads_subject(ev, tracked).await? {
            (None, Vec::new())
        } else {
            let uri = record_uri(&ev.subject);
            let pre = self.tracked.pre_add(uri.as_deref(), ev.subject.did());
            let reads = self
                .reads_for(&ev.subject, ev.subject_cid.as_deref(), opts.deadline)
                .await
                .map_err(db_error)?;
            (reads, vec![pre])
        };
        let feed = self.feed_for(ev).await?;
        let (reads, feed) = (reads.as_ref(), &feed);
        let wrote = self
            .run_tx(opts, pre, |mut tx| async move {
                let r = self.other_tx(&mut tx, ev, reads, opts, feed).await;
                (tx, r)
            })
            .await?;
        Ok(Emitted {
            event_id: wrote.event_id,
            created_at: wrote.created_at,
            outbox_changed: wrote.outbox_changed,
            target: None,
            snapshot: wrote.snapshot,
            email: None,
        })
    }

    /// An email: an untracked subject's reads (step 4 of the module docs),
    /// the send, scope again after a long send, the event transaction
    /// (step 5), and `email_sent_unrecorded` when a sent email has no
    /// event. Steps 0–3 ran in [`Self::emit`] with no lock; the send runs
    /// in no transaction and holds no pooled connection.
    async fn emit_email(
        &self,
        ev: &Event,
        opts: &EmitOptions<'_, I>,
        tracked: bool,
        scoped_at: Instant,
    ) -> Result<Emitted, XrpcError> {
        let (reads, pre) = if !self.reads_subject(ev, tracked).await? {
            (None, Vec::new())
        } else {
            let uri = record_uri(&ev.subject);
            let pre = self.tracked.pre_add(uri.as_deref(), ev.subject.did());
            let reads = self
                .reads_for(&ev.subject, ev.subject_cid.as_deref(), opts.deadline)
                .await
                .map_err(db_error)?;
            (reads, vec![pre])
        };
        let mut ev = ev.clone();
        let mut sent = None;
        // The scheduler's email was sent before this call; it
        // runs no auto-tagger, so it fetches no feed either.
        let scheduler = opts.scheduled.is_some();
        // Step 4's last part: the author-feed prefetch, started now and
        // run beside the send; it cannot refuse the request (a failed one is
        // no feed), and one not done 10 s after the send ends is dropped
        // (no `lang:` tag), so the transaction makes no network call.
        let fetch_ev = ev.clone();
        let mut feed_fut = Box::pin(async move {
            if scheduler {
                None
            } else {
                self.feed_for(&fetch_ev).await.ok().flatten()
            }
        });
        let mut feed: Option<Feed> = None;
        // The intent row of this request's send, or of the scheduler's
        // fired send (its recording's budget, from the caller).
        let mut intent_id = match opts.outside.retry {
            RetryBudget::PostCall(Landed::Intent(id)) => Some(id),
            RetryBudget::PostCall(Landed::DivertTakedown { .. }) | RetryBudget::Request => None,
        };
        if ev.sends_email() && !scheduler {
            let Some(mailer) = opts.mailer else {
                tracing::error!(event = "email_sender_missing", did = ev.subject.did());
                return Err(XrpcError::internal());
            };
            // The stopping flag, then the intent row, immediately before
            // the send: refused, nothing is sent and no row written.
            opts.outside.stop.refuse()?;
            let id = intent::insert(
                &self.pool,
                opts.outside.stop.serve_id(),
                &NewIntent {
                    kind: Kind::Email,
                    labeler_id: ev.labeler_id,
                    subject_did: ev.subject.did(),
                    subject_uri: None,
                    host: None,
                    created_by: &ev.created_by,
                },
            )
            .await
            .map_err(|e| {
                tracing::error!(event = "outside_call_intent_failed", kind = "email",
                                did = ev.subject.did(), error = %crate::error::Error::from(e));
                XrpcError::unavailable("Unavailable", "nothing was sent; try again")
            })?;
            intent_id = Some(id);
            let send = mailer.send(EmailRequest {
                recipient_did: ev.subject.did(),
                subject: ev.email_subject_line.as_deref().unwrap_or_default(),
                content: ev.email_content.as_deref().unwrap_or_default(),
                wait: INTERACTIVE_WAIT,
                resolved: reads.as_ref().and_then(|r| r.doc.clone()),
            });
            tokio::pin!(send);
            let s = loop {
                tokio::select! {
                    s = &mut send => break s,
                    f = &mut feed_fut, if feed.is_none() => feed = Some(f),
                }
            };
            // Only a confirmed send is delivered.
            ev.email_is_delivered = s.outcome.is_delivered();
            sent = Some(s);
        }
        let feed: Feed = match feed {
            Some(f) => f,
            None => tokio::time::timeout(EMAIL_FEED_WAIT, &mut feed_fut)
                .await
                .unwrap_or_default(),
        };
        let result: Result<Wrote, Spent> = async {
            // Scope again: a scope answer the request relied on (a punitive
            // email, or an untracked subject) is asked again when it is older
            // than the request budget. It only refuses, never widens: the
            // subject keeps its tracked state. An account is always admitted,
            // so for an email's account this never refuses; the check is
            // kept so every subject takes the same path.
            let used_scope = scope::emit_path(&ev) == scope::Path::Punitive || !tracked;
            if !scheduler && used_scope && scoped_at.elapsed() > EMAIL_RECHECK_AFTER {
                let mode = self.scope.current().mode;
                scope::enforce(
                    &mode,
                    scope::emit_path(&ev),
                    &ev.subject,
                    tracked,
                    &*self.membership,
                )
                .await
                .map_err(|error| Spent { error, attempts: 0 })?;
            }
            // Taken before the recording budget starts.
            let _turn = opts.outside.email_db_turn().await;
            let (ev, reads, feed) = (&ev, reads.as_ref(), &feed);
            let body = |mut tx: OrderedTx| async move {
                let r = self.other_tx(&mut tx, ev, reads, opts, feed).await;
                (tx, r)
            };
            match intent_id {
                // After a send (this request's, or the fired one the
                // scheduler made): the recording budget, the row settled
                // `recorded` with the event.
                Some(id) => {
                    let (host, detail) = match &sent {
                        Some(s) => (
                            s.host.clone(),
                            email_detail(Some(&s.outcome), ev.email_is_delivered),
                        ),
                        None => (
                            opts.outside.host.clone(),
                            opts.outside
                                .detail
                                .clone()
                                .unwrap_or_else(|| email_detail(None, ev.email_is_delivered)),
                        ),
                    };
                    let rec = Recording {
                        landed: Landed::Intent(id),
                        host,
                        detail,
                    };
                    self.record(&rec, pre, body).await
                }
                None => self
                    .run_tx(opts, pre, body)
                    .await
                    .map_err(|error| Spent { error, attempts: 0 }),
            }
        }
        .await;
        let emitted = |wrote: Wrote, email: Option<Outcome>| Emitted {
            event_id: wrote.event_id,
            created_at: wrote.created_at,
            outbox_changed: wrote.outbox_changed,
            target: None,
            snapshot: wrote.snapshot,
            email,
        };
        let spent = match result {
            Ok(wrote) => return Ok(emitted(wrote, sent.map(|s| s.outcome))),
            Err(spent) => spent,
        };
        // The scheduler's fired email settles its own row (its `lost`).
        let (Some(id), Some(s)) = (intent_id, sent.as_ref()) else {
            return Err(spent.error);
        };
        // The email may have gone out and no event records it. The
        // row is settled first; a row already `recorded` is the last run's
        // commit, landed unseen.
        let delivered = s.outcome.is_delivered();
        let detail = serde_json::json!({
            "error": spent.error.body().error,
            "attempts": spent.attempts,
            "delivered": delivered,
        });
        let outcome = match &s.outcome {
            Outcome::Delivered => Settle::Unrecorded,
            Outcome::NotDelivered(r) if before_first_attempt(r) => Settle::NotSent,
            Outcome::NotDelivered(_) => Settle::Unknown,
        };
        let mut settlement = Settlement::of(outcome, detail);
        settlement.host.clone_from(&s.host);
        if let Settled::Missed {
            outcome: Some(found),
            event_id: Some(e),
        } = intent::settle(&self.pool, id, &settlement).await
            && found == Settle::Recorded.as_str()
        {
            let mut c = self.pool.acquire().await.map_err(db_error)?;
            let wrote = landed_wrote(&mut c, e, false).await?;
            return Ok(emitted(wrote, Some(s.outcome.clone())));
        }
        match outcome {
            Settle::Unrecorded => {
                tracing::error!(
                    event = "email_sent_unrecorded",
                    intent_id = id,
                    did = ev.subject.did(),
                    host = s.host.as_deref().unwrap_or(""),
                    error = %spent.error.body().error,
                    attempts = spent.attempts,
                );
                Err(outside_error(EMAIL_SENT_UNRECORDED))
            }
            Settle::Unknown => {
                tracing::error!(
                    event = "email_unconfirmed_unrecorded",
                    intent_id = id,
                    did = ev.subject.did(),
                    host = s.host.as_deref().unwrap_or(""),
                    error = %spent.error.body().error,
                    attempts = spent.attempts,
                );
                Err(outside_error(EMAIL_UNCONFIRMED_UNRECORDED))
            }
            Settle::NotSent | Settle::Recorded => Err(spent.error),
        }
    }

    // Event types outside the arms write nothing more.
    #[allow(clippy::wildcard_enum_match_arm)]
    async fn other_tx(
        &self,
        tx: &mut OrderedTx,
        ev: &Event,
        reads: Option<&Reads>,
        opts: &EmitOptions<'_, I>,
        feed: &Feed,
    ) -> Result<Wrote, XrpcError> {
        let uri = record_uri(&ev.subject);
        let mut ev = ev.clone();
        // The per-URI lock: the URI read (a record, or an account's
        // profile), else a record subject's.
        if let Some(r) = reads {
            tx.lock_uri(&r.uri).await.map_err(tx_error)?;
            let input = r.input(&self.config.snapshot.public_sources);
            chain::apply_read(tx.conn(), &input, &r.outcome, true, &*self.own)
                .await
                .map_err(db_error)?;
        } else if let Some(u) = &uri {
            tx.lock_uri(u).await.map_err(tx_error)?;
        }
        if let Some(u) = &uri
            && !ev.blob_cids.is_empty()
        {
            let covered = rows::covered_set(tx.conn(), u).await.map_err(db_error)?;
            rows::check_caller_cids(&ev.blob_cids, &covered)?;
        }
        // A record reversal's list is its blob rows', read before the
        // event is written.
        release::set_reversal_cids(tx.conn(), &mut ev)
            .await
            .map_err(db_error)?;
        let written = write_event(tx, &ev).await.map_err(event_error)?;
        // The report-row step, then the auto-tagger,
        // which the scheduler's email does not run.
        let step = Step {
            cascade: opts.cascade,
            fired: None,
        };
        report_action(tx, &ev, written.event_id, step).await?;
        if opts.scheduled.is_none() {
            self.autotag(tx, &ev, feed).await?;
        }
        let mut snapshot = None;
        if let Some(r) = reads {
            let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
            if let Some(doc) = &r.doc {
                did::store_with_snapshot(&mut *conn, doc)
                    .await
                    .map_err(db_error)?;
            }
            // An untracked record's event is filed with its snapshot status
            // and retried like a report's.
            if let Some(u) = &uri {
                let s = insert_report_row(
                    conn,
                    written.event_id,
                    u,
                    ev.subject_cid.as_deref(),
                    written.created_at,
                )
                .await
                .map_err(db_error)?;
                snapshot = SnapshotStatus::parse(&s);
            }
            rows::join_uri(tx, &r.uri, &r.did).await.map_err(tx_error)?;
        }
        let mut outbox_changed = false;
        match ev.kind {
            EventType::Label => {
                emit_for_event_to(tx, opts.labelers, &ev, &written, opts.audience)
                    .await
                    .map_err(label_error)?;
            }
            // A community labeler's takedown of an Umbrae post, or its
            // reversal: its `!takedown` label there (the prelude refused
            // every other takedown of an Umbrae post).
            EventType::Takedown | EventType::ReverseTakedown
                if ev.subject.umbrae_uri().is_some() =>
            {
                emit_for_event_to(tx, opts.labelers, &ev, &written, None)
                    .await
                    .map_err(label_error)?;
            }
            // A chat subject's reversal lifts nothing: no push, no label.
            EventType::ReverseTakedown => {
                if let Some(e) = ev.subject.enforceable() {
                    let reversed = release::after_reversal(tx, opts.labelers, &ev, &e, &written)
                        .await
                        .map_err(label_error)?;
                    outbox_changed = !reversed.changed.is_empty();
                }
            }
            // The cascade for any subject that is not a record, and for a chat
            // subject's takedown, which takes this path.
            EventType::Acknowledge | EventType::Takedown
                if ev.acknowledge_account_subjects && opts.cascade && uri.is_none() =>
            {
                appeal::acknowledge_account_subjects(tx, &ev, written.event_id)
                    .await
                    .map_err(event_error)?;
            }
            _ => {}
        }
        Ok(Wrote {
            event_id: written.event_id,
            created_at: written.created_at,
            outbox_changed,
            snapshot,
        })
    }
}

mod divert;
mod revoke;
pub use self::divert::{DIVERT_SIDE_EFFECT, divert_not_configured};
pub use self::revoke::{CREDENTIALS_REVOKED_UNRECORDED, account_target, pds_not_configured};

#[cfg(test)]
mod tests;
