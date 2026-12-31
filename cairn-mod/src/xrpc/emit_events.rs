//! `tools.ozone.moderation.emitEvents`: one event on up to 100 subjects.
//!
//! It is a loop over [`super::emit_event`]'s path: each subject is one
//! ordinary `emitEvent`, with every check, transaction, lock and
//! `reportAction` of its own. Nothing is atomic across subjects: one that
//! fails is listed in `failedEvents` and the others go on.
//!
//! **Refused whole**, in this order, with nothing written: the service JWT
//! and membership; a body over the limit; an unknown field; a `createdBy`
//! that is not the caller; no subject, more than [`MAX_SUBJECTS`], or one
//! named twice (its CID is not compared, and an entry that does not parse is
//! left for its own turn); a type outside [`keys_of`]; then what the event
//! alone decides, checked on a stand-in account: the permission (but a
//! takedown's, a reversal's, an email's and a credential revocation's, which
//! are judged per subject), a label value's characters, a protected tag, and
//! `emitEvent`'s value checks.
//!
//! **Running.** One task on the stop's tracker runs the list, so a client
//! that leaves does not cut it short. Entries are grouped by account; a group
//! runs in order, one at a time. [`Permits`] bounds how many run at once in
//! the whole process, so that many large requests don't use up the database
//! pool. An entry that could not finish within the proxies' timeout is not
//! started ([`NOT_ATTEMPTED`]).

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures_util::future::join_all;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use super::create_report::parse_subject;
use super::emit_event::{
    EMIT_JSON_LIMIT, EmitRoute, admit_read, authorize_live, check_values, event_of, run_emit_with,
};
use super::input::{read_json, unknown_field};
use super::moderation::{event_rows_by_ids, event_views};
use crate::auth::privacy::Privacy;
use crate::auth::roles::Grants;
use crate::clients::pds::RecordSource;
use crate::error::{Error, XrpcError};
use crate::intake::AuthorResolver;
use crate::intake::emit::{outside_error, pds_not_configured};
use crate::model::events::{
    EVENT_TYPE_PREFIX, EventType, LABEL_VALUE_FORBIDDEN, check_taken_down, is_already_taken_down,
};
use crate::model::opened::Reader;
use crate::model::protected_tags;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::Subject;
use crate::outbox::rows::TargetResolver;

/// The method's NSID.
pub const EMIT_EVENTS: &str = "tools.ozone.moderation.emitEvents";

/// The most subjects one request names (the lexicon's).
pub const MAX_SUBJECTS: usize = 100;

/// Entries run at once in the process, emails aside.
pub const AT_ONCE: usize = 8;

/// Email entries run at once in the process: the send path's own slots pace
/// the sends.
pub const EMAILS_AT_ONCE: usize = 100;

/// Email entries that use the database at once in the process: beside
/// [`AT_ONCE`] others, no more than the pool holds. An email waiting for its
/// send is not one of them.
pub const EMAILS_IN_DB: usize = 2;

/// When the last entry must have ended, from the request's start: the
/// proxies' 200 s read timeout less a margin.
pub const RUN_FOR: Duration = Duration::from_secs(150);

/// The `errorName` of an entry that was not started.
pub const NOT_ATTEMPTED: &str = "NotAttempted";

const OUT_OF_TIME: &str = "not attempted: the request ran out of time. Nothing was written for \
     this subject; send it again.";

/// How many entries run at once, over every request on every labeler's
/// origin, and for how long one request runs. Clones share one count.
#[derive(Debug, Clone)]
pub struct Permits {
    pub(super) entries: Arc<Semaphore>,
    pub(super) emails: Arc<Semaphore>,
    pub(super) email_db: Arc<Semaphore>,
    pub(super) run_for: Duration,
}

impl Default for Permits {
    fn default() -> Self {
        Self {
            entries: Arc::new(Semaphore::new(AT_ONCE)),
            emails: Arc::new(Semaphore::new(EMAILS_AT_ONCE)),
            email_db: Arc::new(Semaphore::new(EMAILS_IN_DB)),
            run_for: RUN_FOR,
        }
    }
}

impl Permits {
    fn of(&self, kind: EventType) -> &Semaphore {
        if kind == EventType::Email {
            &self.emails
        } else {
            &self.entries
        }
    }
}

/// The route's state: `emitEvent`'s, and the process's permits.
#[derive(Debug)]
pub struct BulkRoute<M, I, R, A, D> {
    /// `emitEvent`'s state on the same origin.
    pub emit: EmitRoute<M, I, R, A, D>,
    /// Shared by every origin.
    pub permits: Permits,
}

impl<M, I, R, A, D> Clone for BulkRoute<M, I, R, A, D> {
    fn clone(&self) -> Self {
        Self {
            emit: self.emit.clone(),
            permits: self.permits.clone(),
        }
    }
}

/// The `emitEvents` route, to merge beside `emitEvent`'s.
pub fn routes<M, I, R, A, D>(route: BulkRoute<M, I, R, A, D>) -> Router
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    Router::new()
        .route(
            &format!("/xrpc/{EMIT_EVENTS}"),
            post(emit_events::<M, I, R, A, D>),
        )
        .with_state(route)
}

async fn emit_events<M, I, R, A, D>(
    State(st): State<BulkRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    match handle(st, &headers, &body).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The event types it takes, by `$type`, and the fields each may carry: those
/// cairn acts on. `None` for any other type.
fn keys_of(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind.strip_prefix(EVENT_TYPE_PREFIX)? {
        "modEventTakedown" => &[
            "comment",
            "durationInHours",
            "acknowledgeAccountSubjects",
            "policies",
            "severityLevel",
            "targetServices",
            "strikeCount",
            "strikeExpiresAt",
        ],
        "modEventReverseTakedown" => &[
            "comment",
            "policies",
            "severityLevel",
            "strikeCount",
            "strikeExpiresAt",
        ],
        "modEventAcknowledge" => &["comment", "acknowledgeAccountSubjects"],
        "modEventLabel" => &[
            "comment",
            "createLabelVals",
            "negateLabelVals",
            "durationInHours",
        ],
        "modEventTag" => &["add", "remove", "comment", "durationInHours"],
        "modEventReport" => &["reportType", "comment"],
        "modEventResolveAppeal" | "revokeAccountCredentialsEvent" => &["comment"],
        "modEventEmail" => &[
            "subjectLine",
            "content",
            "comment",
            "policies",
            "severityLevel",
            "strikeCount",
            "strikeExpiresAt",
            "isDelivered",
        ],
        _ => return None,
    })
}

/// The longest one entry of `kind` can take, in seconds: a takedown or its
/// reversal resolves its PDS (5), reads (10) and writes (2); a revocation
/// waits on the member's server; an email on the send path's slots, its
/// attempts and its recording; the rest read and write.
// The types this method does not take fall under the common bound.
#[allow(clippy::wildcard_enum_match_arm)]
fn bound(kind: EventType) -> Duration {
    Duration::from_secs(match kind {
        EventType::Takedown | EventType::ReverseTakedown => 17,
        EventType::RevokeAccountCredentials => 57,
        EventType::Email => 146,
        _ => 12,
    })
}

/// Whether the permission for `kind` is judged per subject: a feed
/// generator's takedown needs more than another record's.
fn judged_per_subject(kind: EventType) -> bool {
    matches!(
        kind,
        EventType::Takedown
            | EventType::ReverseTakedown
            | EventType::Email
            | EventType::RevokeAccountCredentials
    )
}

/// One entry of `subjects`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    subject: Value,
    #[serde(default)]
    subject_blob_cids: Option<Vec<String>>,
    #[serde(default)]
    external_id: Option<String>,
    #[serde(default)]
    report_action: Option<Value>,
}

const ENTRY_KEYS: [&str; 4] = ["subject", "subjectBlobCids", "externalId", "reportAction"];

fn unknown(at: &str, k: &str) -> XrpcError {
    XrpcError::invalid_request(format!("{at}: unknown field {k}"))
}

fn read_entries(v: Option<&Value>) -> Result<Vec<Entry>, XrpcError> {
    let list = v
        .and_then(Value::as_array)
        .ok_or_else(|| XrpcError::invalid_request("subjects must be an array"))?;
    list.iter()
        .enumerate()
        .map(|(i, v)| {
            let bad = || XrpcError::invalid_request(format!("subjects[{i}] is malformed"));
            let o = v.as_object().ok_or_else(bad)?;
            if let Some(k) = unknown_field(o, &ENTRY_KEYS) {
                return Err(unknown(&format!("subjects[{i}]"), k));
            }
            if !o.get("subject").is_some_and(Value::is_object) {
                return Err(bad());
            }
            Entry::deserialize(v).map_err(|_| bad())
        })
        .collect()
}

/// An entry that wrote nothing cairn can name, as `failedEvents` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Failed {
    error: String,
    name: Option<String>,
}

impl Failed {
    fn not_attempted() -> Self {
        Self {
            error: OUT_OF_TIME.to_owned(),
            name: Some(NOT_ATTEMPTED.to_owned()),
        }
    }
}

impl From<XrpcError> for Failed {
    /// `emitEvent`'s error, three of its names spelled as Ozone's bulk method
    /// spells them. A `500` has no name; one that says what was done outside
    /// cairn (an email sent, a credential revoked) keeps its text, so nobody
    /// sends it twice.
    fn from(e: XrpcError) -> Self {
        let b = e.body();
        if e.status() == StatusCode::INTERNAL_SERVER_ERROR {
            let error = b.message.as_deref();
            let error = error.filter(|_| b != XrpcError::internal().body());
            return Self {
                error: error.unwrap_or("Internal error").to_owned(),
                name: None,
            };
        }
        let not_down = check_taken_down(EventType::ReverseTakedown, false).err();
        let name = if is_already_taken_down(&e) {
            "AlreadyTakendown"
        } else if not_down.as_ref() == Some(&e) {
            "NotTakendown"
        } else if e == pds_not_configured() {
            "InvalidConfiguration"
        } else {
            b.error.as_ref()
        };
        Self {
            error: b.message.as_deref().unwrap_or(name).to_owned(),
            name: Some(name.to_owned()),
        }
    }
}

/// One request's work, shared by its groups.
struct Run<M, I, R, A, D> {
    st: BulkRoute<M, I, R, A, D>,
    kind: EventType,
    event: Value,
    mod_tool: Option<Value>,
    caller: String,
    role: Option<Grants>,
    /// No entry starts after this.
    cutoff: Instant,
}

/// An entry ready for its turn.
struct Turn {
    at: usize,
    entry: Entry,
    subject: Subject,
    cid: Option<String>,
}

impl<M, I, R, A, D> Run<M, I, R, A, D>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    /// One entry, as one `emitEvent`: its event's id.
    async fn one(&self, t: Turn) -> Result<i64, Failed> {
        let emit = &self.st.emit;
        let mut ev = event_of(self.event.clone(), t.subject, t.cid, &self.caller)?;
        ev.external_id = t.entry.external_id;
        // The origin's labeler's case space, as on `emitEvent`.
        ev.labeler_id = emit.app.origin.labeler_id;
        let role = admit_read(
            emit,
            self.role,
            &mut ev,
            &t.entry.subject_blob_cids.unwrap_or_default(),
            self.mod_tool.as_ref(),
            t.entry.report_action.as_ref(),
        )?;
        let _permit = tokio::time::timeout_at(self.cutoff, self.st.permits.of(self.kind).acquire())
            .await
            .map_err(|_| Failed::not_attempted())?
            .map_err(|_| XrpcError::internal())?;
        if Instant::now() > self.cutoff {
            return Err(Failed::not_attempted());
        }
        emit.app.stop.refuse()?;
        let deadline = RequestBudget::start().deadline();
        let email_db = (self.kind == EventType::Email).then(|| self.st.permits.email_db.clone());
        let emitted = run_emit_with(emit.clone(), ev, role, deadline, None, email_db).await?;
        Ok(emitted.event_id)
    }

    /// One account's entries, in the request's order.
    async fn group(self: Arc<Self>, turns: Vec<Turn>) -> Vec<(usize, Result<i64, Failed>)> {
        let mut out = Vec::with_capacity(turns.len());
        for t in turns {
            let at = t.at;
            out.push((at, self.one(t).await));
        }
        out
    }
}

/// The handler (module docs).
pub(crate) async fn handle<M, I, R, A, D>(
    st: BulkRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Value, XrpcError>
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let start = Instant::now();
    let app = &st.emit.app;
    let caller = super::caller(app, headers, EMIT_EVENTS).await?;
    let o: Map<String, Value> = read_json(body, EMIT_JSON_LIMIT)?;
    if let Some(k) = unknown_field(&o, &["event", "subjects", "createdBy", "modTool"]) {
        return Err(unknown("Input", k));
    }
    let event = o
        .get("event")
        .and_then(Value::as_object)
        .ok_or_else(|| XrpcError::invalid_request("event must be an event object"))?;
    let kind = event.get("$type").and_then(Value::as_str).unwrap_or("");
    let keys = keys_of(kind);
    if let Some(k) = keys.and_then(|keys| unknown_field(event, keys)) {
        return Err(unknown("event", k));
    }
    let entries = read_entries(o.get("subjects"))?;
    if o.get("createdBy").and_then(Value::as_str) != Some(caller.did.as_str()) {
        return Err(XrpcError::invalid_request(
            "createdBy is required and must be your own DID",
        ));
    }
    if entries.is_empty() {
        return Err(XrpcError::bad_request(
            "EmptySubjects",
            "Subjects array must not be empty",
        ));
    }
    if entries.len() > MAX_SUBJECTS {
        return Err(XrpcError::invalid_request(
            "subjects must not have more than 100 elements",
        ));
    }
    let subjects: Vec<_> = entries.iter().map(|e| parse_subject(&e.subject)).collect();
    let mut seen = HashSet::new();
    if !subjects.iter().flatten().all(|(s, _)| seen.insert(s)) {
        return Err(XrpcError::bad_request(
            "DuplicateSubjects",
            "Subjects array contains duplicates",
        ));
    }
    if keys.is_none() {
        return Err(XrpcError::bad_request(
            "UnsupportedEvent",
            "Unsupported bulk event type",
        ));
    }
    let event = Value::Object(event.clone());
    let mod_tool = o.get("modTool").filter(|t| !t.is_null()).cloned();
    let kind = check_event(&st, &caller, &event, mod_tool.as_ref()).await?;

    // The caller's own JSON, echoed for an entry that fails.
    let echoed: Vec<Value> = entries.iter().map(|e| e.subject.clone()).collect();
    let mut done: Vec<Option<Result<i64, Failed>>> = vec![None; entries.len()];
    let mut groups: Vec<(String, Vec<Turn>)> = Vec::new();
    for (at, (entry, parsed)) in entries.into_iter().zip(subjects).enumerate() {
        match parsed {
            Err(e) => done[at] = Some(Err(e.into())),
            Ok((subject, cid)) => {
                let did = subject.did().to_owned();
                let turn = Turn {
                    at,
                    entry,
                    subject,
                    cid,
                };
                match groups.iter_mut().find(|(d, _)| *d == did) {
                    Some((_, g)) => g.push(turn),
                    None => groups.push((did, vec![turn])),
                }
            }
        }
    }
    let (pool, stop) = (app.pool.clone(), app.stop.clone());
    let run = Arc::new(Run {
        kind,
        event,
        mod_tool,
        caller: caller.did.clone(),
        role: caller.role,
        cutoff: start + st.permits.run_for.saturating_sub(bound(kind)),
        st,
    });
    let ran = stop
        .spawn(join_all(
            groups.into_iter().map(|(_, g)| run.clone().group(g)),
        ))
        .await
        .map_err(|e| {
            tracing::error!(event = "emit_events_task_failed", error = %e);
            XrpcError::internal()
        })?;
    for (at, r) in ran.into_iter().flatten() {
        done[at] = Some(r);
    }
    let mut ids = Vec::new();
    let mut failed = Vec::new();
    for (r, subject) in done.into_iter().zip(echoed) {
        match r {
            Some(Ok(id)) => ids.push(id),
            Some(Err(f)) => {
                let mut v = json!({"error": f.error, "subject": subject});
                if let Some(n) = f.name {
                    v["errorName"] = n.into();
                }
                failed.push(v);
            }
            None => return Err(XrpcError::internal()),
        }
    }
    tracing::info!(
        event = "emit_events_done",
        kind = ?kind,
        written = ids.len(),
        failed = failed.len()
    );
    let read = async {
        let rows = event_rows_by_ids(&pool, &ids).await?;
        event_views(
            &pool,
            Reader::Member(&caller.did),
            &rows,
            Privacy::of(caller.role),
        )
        .await
    };
    let events = if ids.is_empty() {
        Vec::new()
    } else {
        read.await.map_err(|e| {
            tracing::error!(event = "emit_events_read_failed", error = %Error::from(e));
            outside_error(
                "the events were written but could not be read back; check the history before \
                 you send them again",
            )
        })?
    };
    Ok(json!({"events": events, "failedEvents": failed}))
}

/// What the event alone decides, on a stand-in account subject (the
/// caller's): its type, when it may be sent.
async fn check_event<M, I, R, A, D>(
    st: &BulkRoute<M, I, R, A, D>,
    caller: &super::Caller,
    event: &Value,
    mod_tool: Option<&Value>,
) -> Result<EventType, XrpcError> {
    let emit = &st.emit;
    let subject = Subject::account(&caller.did)?;
    let mut ev = event_of(event.clone(), subject, None, &caller.did)?;
    ev.labeler_id = emit.app.origin.labeler_id;
    if !judged_per_subject(ev.kind) {
        authorize_live(caller.role, &ev)?;
    }
    if let Some(l) = ev
        .create_label_vals
        .iter()
        .chain(&ev.negate_label_vals)
        .find(|l| l.contains(LABEL_VALUE_FORBIDDEN))
    {
        return Err(XrpcError::bad_request(
            "InvalidLabel",
            format!("Invalid label: {l}"),
        ));
    }
    // The tags of a subject are its own; which tags an event may change is not.
    if ev.kind == EventType::Tag
        && let Some(role) = caller.role
    {
        let read = async {
            let mut c = emit.app.pool.acquire().await?;
            let service = emit.intake.config.service.did.as_str();
            protected_tags::check(&mut c, service, role, &caller.did, &ev).await
        };
        read.await.map_err(|e| e.to_xrpc())?;
    }
    check_values(
        &mut ev,
        &[],
        mod_tool,
        &emit.reasons.get(),
        &emit.label_values.get(),
    )?;
    Ok(ev.kind)
}
