//! Horizon's member methods on the direct surface, `/direct/xrpc/`:
//! reports to Umbrae labelers, and reports about Umbrae posts to public
//! ones. Merged beside [`super::direct::router`], on the primary's public
//! origin only.
//!
//! - **`POST tools.cairn.report.createDirectReport`** `{labeler, subject,
//!   reasonType, reason?}`. `labeler` is an Umbrae id or a public labeler's
//!   DID; `subject` a `com.atproto.admin.defs#repoRef`, a
//!   `com.atproto.repo.strongRef` or a
//!   `tools.cairn.moderation.defs#umbraePostRef`. To an active Umbrae
//!   moderation labeler: a report on its own case space (a
//!   `tools.kryphocron.*` subject is `400 SubjectOutOfScope`). To an active
//!   public moderation labeler: an Umbrae post, filed on its author's
//!   account with the post as evidence
//!   ([`crate::intake::Intake::file_umbrae_account_report`]); anything else
//!   (an account, a public record, a kryphocron post) is filed as
//!   `createReport` files it, a kryphocron post to the labeler's kryphocron
//!   twin, with a reason of up to 20,000 bytes. An account or a public
//!   record to a public labeler open to anyone needs no membership, as
//!   through a PDS. A
//!   `reason` naming an Umbrae post is `400 UmbraePostUriInText`. An unknown
//!   id, a labels-only, draft or retired labeler all get one answer, `400
//!   InvalidRequest` "labeler not available". A `umbraePostRef` while
//!   Umbrae-post reads are off is `400 UmbraePostsUnavailable`.
//! - **`POST tools.cairn.report.getMyDirectReports`** `{cursor?, limit?}`
//!   (`limit` 1–100, default 50): the caller's own reports (the
//!   `modEventReport`s they created) on Umbrae labelers, and on public
//!   labelers where the report carries an Umbrae post, newest first. Each
//!   has `labeler`, `subject` (an Umbrae post's `umbraePostRef`, never its
//!   author's account), `state` (`open` until its report is closed) and
//!   `updatedAt`. With Umbrae labelers off, Umbrae entries are left out.
//!
//! **Auth.** The member's own service JWT, from their PDS's
//! `getServiceAuth`: `aud` exactly `[service] did` (bare), `lxm` the
//! method, the reporter its `iss`. Every refusal is `401
//! AuthenticationRequired`.
//!
//! **Membership first.** Except for an account or a public record to a
//! public labeler open to anyone, the caller's community membership is
//! asked of prism (E1, in every mode) before the body is parsed. A
//! non-member gets `400 InvalidRequest` "labeler not available" from
//! `createDirectReport` whatever else the body names, and `{reports: []}` from
//! `getMyDirectReports`. When E1 cannot answer, `createDirectReport` is
//! `503 MembershipUnavailable` and `getMyDirectReports` is `{reports:
//! []}`.
//!
//! **A community's members.** A community labeler takes reports from its
//! community's members alone, and only prism knows who they are. Once the
//! labeler is found, `createDirectReport` asks prism's
//! `checkCommunityMembership` for the labeler and the caller: no is `403
//! NotCommunityMember`, and no answer (prism down, a timeout, no method, any
//! error) is `503 MembershipUnavailable`, with nothing stored either way. A
//! report to any other labeler asks nothing more. `getMyDirectReports` asks
//! once for each community labeler the caller has reported to, and leaves
//! out the entries of each one whose answer is not yes.
//!
//! **CORS.** A browser call is allowed from any origin (web clients such
//! as Horizon, Zenith and their previews): every answer carries
//! `Access-Control-Allow-Origin: *`, and a preflight (`OPTIONS`) is answered
//! for `POST` with the `Authorization` and `Content-Type` headers. The calls
//! carry a bearer service token and no cookie, so the origin grants nothing.
//! `[service] horizon_origins` is read but does not limit these
//! routes. Every answer is `Cache-Control: no-store`.
//!
//! Lines about these methods are at `DEBUG` with the numeric labeler id
//! only.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;
use super::compat::{subject_lex, time};
use super::create_report::{MAX_REASON_BYTES, account_takedown, reporter_taken_down, subject_json};
use super::direct::{body_json, not_available, umbrae_on};
use super::input::{DEFAULT_JSON_LIMIT, route_body_limit};
use super::labeler_team::{authorization, no_store};
use crate::auth::service::AudForm;
use crate::clients::pds::RecordSource;
use crate::config::{Config, UmbraePosts};
use crate::error::{Error, XrpcError};
use crate::intake::emit::{EmitOptions, umbrae_posts_unavailable};
use crate::intake::umbrae_report::UmbraeReport;
use crate::intake::{AuthorResolver, Intake};
use crate::model::cid::RecordCid;
use crate::model::events::{APPEAL_REASONS, Event, EventType};
use crate::model::labeler::registry::{Entry, Kind, Side};
use crate::model::labeler::{reporting, umbrae_gate};
use crate::model::reports::check_no_nul;
use crate::model::reports::closing::PENDING_CLOSURE;
use crate::model::scope::{E1Caller, MEMBERSHIP_BUDGET, MembershipSource};
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::snapshot::e5::RequestBudget;
use crate::model::subject::keys::event_key_columns;
use crate::model::subject::{EventKey, Subject, UmbraeUri, is_umbrae_uri};
use crate::outbox::rows::TargetResolver;

/// `tools.cairn.report.createDirectReport`.
pub const CREATE_DIRECT_REPORT: &str = "tools.cairn.report.createDirectReport";
/// `tools.cairn.report.getMyDirectReports`.
pub const GET_MY_DIRECT_REPORTS: &str = "tools.cairn.report.getMyDirectReports";
/// An Umbrae post's subject reference.
pub const UMBRAE_POST_REF: &str = "tools.cairn.moderation.defs#umbraePostRef";

/// `getMyDirectReports`' default page.
pub const DEFAULT_MINE: i64 = 50;
/// `getMyDirectReports`' largest page.
pub const MAX_MINE: i64 = 100;

const STRONG_REF: &str = "com.atproto.repo.strongRef";
const REPO_REF: &str = "com.atproto.admin.defs#repoRef";

/// The routes' state.
#[derive(Debug)]
pub struct DirectReportRoute<M, I, R, A, D> {
    /// The primary's XRPC state (the verifier, the pool, the registry).
    pub app: AppState,
    /// The intake (E1, the reads, the event path).
    pub intake: Arc<Intake<M, I, R, A, D>>,
    /// E5 on the background reserve, for the event path's options.
    pub background: Arc<I>,
}

impl<M, I, R, A, D> Clone for DirectReportRoute<M, I, R, A, D> {
    fn clone(&self) -> Self {
        Self {
            app: self.app.clone(),
            intake: self.intake.clone(),
            background: self.background.clone(),
        }
    }
}

/// The member methods' routes, for the primary's public origin only.
pub fn routes<M, I, R, A, D>(route: DirectReportRoute<M, I, R, A, D>) -> Router
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
    R: RecordSource + 'static,
    A: AppviewSource + 'static,
    D: AuthorResolver + TargetResolver + 'static,
{
    let path = |nsid: &str| format!("/direct/xrpc/{nsid}");
    Router::new()
        .route(
            &path(CREATE_DIRECT_REPORT),
            post(create_direct_report::<M, I, R, A, D>).options(preflight::<M, I, R, A, D>),
        )
        .route(
            &path(GET_MY_DIRECT_REPORTS),
            post(get_my_direct_reports::<M, I, R, A, D>).options(preflight::<M, I, R, A, D>),
        )
        .layer(route_body_limit(DEFAULT_JSON_LIMIT))
        .with_state(route)
}

// --- CORS -------------------------------------------------------------------

/// `r` with `no-store` and the CORS header for any origin. These calls carry
/// a bearer service token and no cookie, so the origin grants nothing.
pub(crate) fn finish(_config: &Config, _headers: &HeaderMap, r: Response) -> Response {
    let mut r = no_store(r);
    r.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    r
}

/// `OPTIONS`: a CORS preflight.
async fn preflight<M, I, R, A, D>(
    State(st): State<DirectReportRoute<M, I, R, A, D>>,
    headers: HeaderMap,
) -> Response {
    preflight_answer(&st.app.config, &headers)
}

/// A CORS preflight's answer, for any origin: `POST` with the
/// `Authorization` and `Content-Type` headers.
pub(crate) fn preflight_answer(config: &Config, headers: &HeaderMap) -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    let h = r.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type"),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
    finish(config, headers, r)
}

// --- auth and membership ----------------------------------------------------

/// The member's service JWT for `nsid`, addressed to `[service] did`
/// exactly: the reporter's DID.
pub(crate) async fn member(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<String, XrpcError> {
    let v = st
        .auth
        .verify_header_to(authorization(headers), nsid, st.config.service.did.as_str())
        .await
        .map_err(|_| XrpcError::authentication_required())?;
    if v.aud_form != AudForm::Bare {
        return Err(XrpcError::authentication_required());
    }
    Ok(v.iss)
}

/// A caller's community membership, as E1 answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Membership {
    /// A member (or one being re-indexed).
    Member,
    /// Not a member.
    NotMember,
    /// E1 failed, took too long, or left the DID out.
    Unknown,
}

/// `did`'s membership, from E1 on the interactive class within
/// [`MEMBERSHIP_BUDGET`].
pub async fn membership<M: MembershipSource>(source: &M, did: &str) -> Membership {
    let dids = [did.to_owned()];
    match tokio::time::timeout(
        MEMBERSHIP_BUDGET,
        source.memberships(&dids, E1Caller::Request),
    )
    .await
    {
        Ok(Ok(m)) => match m.statuses.get(did) {
            Some(s) if s.is_member() => Membership::Member,
            Some(_) => Membership::NotMember,
            None => Membership::Unknown,
        },
        _ => Membership::Unknown,
    }
}

/// `did`'s membership of the community that the community labeler
/// `labeler` (its Umbrae id) serves, from prism's
/// `checkCommunityMembership` within [`MEMBERSHIP_BUDGET`]. A failed read
/// or a timeout is [`Membership::Unknown`].
pub async fn community_membership<M: MembershipSource>(
    source: &M,
    labeler: &str,
    did: &str,
) -> Membership {
    match tokio::time::timeout(MEMBERSHIP_BUDGET, source.community_member(labeler, did)).await {
        Ok(Ok(true)) => Membership::Member,
        Ok(Ok(false)) => Membership::NotMember,
        _ => Membership::Unknown,
    }
}

/// `403 NotCommunityMember`: a report to a community labeler from an
/// account prism does not count among the community's members.
pub fn not_community_member() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "NotCommunityMember",
        Some("only the community's members report to this labeler"),
    )
}

/// Whether labeler `labeler_id` is a community labeler.
async fn is_community(pool: &sqlx::PgPool, labeler_id: i64) -> Result<bool, XrpcError> {
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let mut c = pool.acquire().await.map_err(db)?;
    umbrae_gate::community_of(&mut c, labeler_id)
        .await
        .map(|c| c.is_some())
        .map_err(db)
}

pub(crate) fn membership_unavailable() -> XrpcError {
    XrpcError::unavailable(
        "MembershipUnavailable",
        "membership could not be checked; try again",
    )
}

/// `400 UmbraePostReportDirect`: a PDS-proxied report naming an Umbrae post.
pub fn umbrae_post_report_direct() -> XrpcError {
    XrpcError::bad_request(
        "UmbraePostReportDirect",
        "an Umbrae post is reported to this service directly, not through a PDS",
    )
}

/// Whether a report's `subject` names an Umbrae post: a
/// `umbraePostRef`, or any reference whose `uri` is in the Umbrae family.
pub fn names_umbrae_post(subject: &Value) -> bool {
    subject.get("$type").and_then(Value::as_str) == Some(UMBRAE_POST_REF)
        || subject
            .get("uri")
            .and_then(Value::as_str)
            .is_some_and(is_umbrae_uri)
}

// --- createDirectReport -----------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Input {
    labeler: String,
    subject: Value,
    reason_type: String,
    #[serde(default)]
    reason: Option<String>,
}

/// A direct call's subject.
#[derive(Debug, Clone)]
pub(crate) enum DirectSubject {
    /// An account or a public record (with its CID).
    Plain(Subject, Option<String>),
    /// An Umbrae post (with the CID the member named): its subject too.
    Umbrae(UmbraeUri, Option<String>, Subject),
}

impl DirectSubject {
    /// The subject and the CID named.
    pub(crate) fn subject(&self) -> (&Subject, Option<&str>) {
        match self {
            Self::Plain(s, c) | Self::Umbrae(_, c, s) => (s, c.as_deref()),
        }
    }

    /// As the answers render it.
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Self::Plain(s, c) => subject_json(s, c.as_deref()),
            Self::Umbrae(h, c, _) => umbrae_ref(h, c.as_deref()),
        }
    }
}

/// A `umbraePostRef`: the URI (its canonical text) and, when known, the CID.
fn umbrae_ref(uri: impl serde::Serialize, cid: Option<&str>) -> Value {
    let mut v = json!({"$type": UMBRAE_POST_REF, "uri": uri});
    if let Some(c) = cid {
        v["cid"] = Value::String(c.to_owned());
    }
    v
}

/// The subject: one of the three references, each with the live bounds. A
/// `umbraePostRef` while Umbrae-post reads are off is refused first.
pub(crate) fn parse_subject(v: &Value, reads: UmbraePosts) -> Result<DirectSubject, XrpcError> {
    let field = |k: &str| v.get(k).and_then(Value::as_str);
    match field("$type") {
        Some(UMBRAE_POST_REF) => {
            if reads == UmbraePosts::Off {
                return Err(umbrae_posts_unavailable());
            }
            let uri = field("uri")
                .ok_or_else(|| XrpcError::invalid_request("subject.uri is required"))?;
            let cid = field("cid")
                .map(|c| {
                    RecordCid::parse(c)
                        .map(|c| c.canonical())
                        .map_err(|_| XrpcError::invalid_request("subject.cid is not a record CID"))
                })
                .transpose()?;
            let subject = Subject::umbrae(uri).map_err(XrpcError::from)?;
            let umbrae = subject
                .umbrae_uri()
                .cloned()
                .ok_or_else(XrpcError::internal)?;
            Ok(DirectSubject::Umbrae(umbrae, cid, subject))
        }
        Some(STRONG_REF | REPO_REF) => {
            if names_umbrae_post(v) {
                return Err(XrpcError::invalid_request(
                    "an Umbrae post is reported as an umbraePostRef",
                ));
            }
            let (s, c) = super::create_report::parse_subject(v)?;
            Ok(DirectSubject::Plain(s, c))
        }
        _ => Err(XrpcError::invalid_request(
            "subject must be a repoRef, a strongRef or an umbraePostRef",
        )),
    }
}

/// The labeler a direct report names, when it takes one: an active Umbrae
/// moderation labeler by its Umbrae id (while Umbrae labelers are on), or
/// an active public moderation labeler by its public DID. A moderation
/// labeler's Umbrae twin has the labeler's public DID as its Umbrae id: a
/// report on an Umbrae post (`umbrae_post`) naming that DID goes to the twin when
/// it is on, and any other report to the public labeler.
fn reportable(st: &AppState, labeler: &str, umbrae_post: bool) -> Option<Entry> {
    let on = umbrae_on(st);
    let named: Vec<std::sync::Arc<crate::model::labeler::registry::Labeler>> = st
        .registry
        .labelers()
        .into_iter()
        .filter(|l| {
            let named = match l.umbrae_id.as_deref() {
                Some(u) => on && u == labeler,
                None => !l.hidden && l.identity(Side::Public).is_some_and(|i| i.did == labeler),
            };
            named && l.kind == Kind::Moderation && l.state == "active"
        })
        .collect();
    let umbrae = named.iter().find(|l| umbrae_gate::is_umbrae(l));
    let public = named.iter().find(|l| !umbrae_gate::is_umbrae(l));
    let pick = match (umbrae, public) {
        // The same DID twice: the public labeler and its twin.
        (Some(t), Some(p)) => {
            if umbrae_post {
                t
            } else {
                p
            }
        }
        (Some(l), None) | (None, Some(l)) => l,
        (None, None) => return None,
    };
    st.registry.entry(pick.id)
}

async fn create<M, I, R, A, D>(
    route: &DirectReportRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver + TargetResolver,
{
    let budget = RequestBudget::start();
    let st = &route.app;
    let reporter = member(st, headers, CREATE_DIRECT_REPORT).await?;
    // Read loosely, only to tell an open report apart; the body is parsed for
    // real after the membership check.
    let raw: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    // An account or a public record to a public labeler open to anyone takes
    // anyone's report, as `createReport` through a PDS does. Everything else
    // (an Umbrae or kryphocron post, an Umbrae labeler, a labeler set to
    // community-only reporting, an id that names nothing) needs prism's
    // membership first, before the subject is read, so a non-member learns
    // nothing from the answer.
    let raw_subject = &raw["subject"];
    let open_subject = matches!(
        raw_subject.get("$type").and_then(Value::as_str),
        Some(STRONG_REF | REPO_REF)
    ) && !names_umbrae_post(raw_subject);
    let open_entry = match (open_subject, raw["labeler"].as_str()) {
        (true, Some(named)) => reportable(st, named, false).filter(|e| {
            let l = e.labeler.get();
            !umbrae_gate::is_umbrae(&l) && reporting::check(&l.reporting, None).is_ok()
        }),
        _ => None,
    };
    let open = open_entry.is_some();
    if !open {
        match membership(&*route.intake.membership, &reporter).await {
            Membership::Member => {}
            Membership::NotMember => return Err(not_available()),
            Membership::Unknown => return Err(membership_unavailable()),
        }
    }
    let input: Input = body_json(body)?;
    if let Some(r) = &input.reason {
        if r.len() > MAX_REASON_BYTES {
            return Err(XrpcError::invalid_request("reason is too long"));
        }
        check_no_nul("reason", r)?;
    }
    let subject = parse_subject(&input.subject, st.config.prism.umbrae_posts)?;
    if open
        && let DirectSubject::Plain(s, _) = &subject
        && s.is_kryphocron_post()
    {
        // A kryphocron post is a member's report.
        match membership(&*route.intake.membership, &reporter).await {
            Membership::Member => {}
            Membership::NotMember => return Err(not_available()),
            Membership::Unknown => return Err(membership_unavailable()),
        }
    }
    let umbrae = matches!(subject, DirectSubject::Umbrae(..));
    let entry = match open_entry {
        Some(e) => e,
        None => reportable(st, &input.labeler, umbrae).ok_or_else(not_available)?,
    };
    let labeler = entry.labeler.get();
    // A community labeler takes reports from its community's members alone,
    // by prism's answer, asked before anything else about the report. An
    // unknown answer refuses: nothing is stored without a yes.
    if is_community(&st.pool, labeler.id).await? {
        match community_membership(&*route.intake.membership, &input.labeler, &reporter).await {
            Membership::Member => {}
            Membership::NotMember => return Err(not_community_member()),
            Membership::Unknown => return Err(membership_unavailable()),
        }
    }
    if APPEAL_REASONS.contains(&input.reason_type.as_str()) {
        return Err(XrpcError::bad_request(
            "InvalidReasonType",
            "this reason type is not accepted here",
        ));
    }
    entry.reasons.get().check(&input.reason_type)?;
    // An account, a public record or a kryphocron post to a public moderation
    // labeler: filed exactly as `createReport` through the reporter's PDS
    // files it (a kryphocron post routed to the labeler's kryphocron twin, or
    // `400 SubjectOutOfScope` without one), with the longer reason this
    // route allows.
    if let DirectSubject::Plain(s, cid) = &subject
        && !umbrae_gate::is_umbrae(&labeler)
    {
        st.chat_gate.check(s)?;
        st.labelers
            .route(labeler.id, s)
            .map_err(crate::model::labels::RouteError::to_xrpc)?;
        if let Some(r) = &input.reason {
            umbrae_gate::check_public_text([r.as_str()])?;
        }
        if reporter_taken_down(&st.pool, labeler.id, &reporter)
            .await
            .map_err(|e| Error::from(e).to_xrpc())?
        {
            return Err(account_takedown());
        }
        let report = crate::intake::Report {
            subject: s.clone(),
            cid: cid.clone(),
            reason_type: input.reason_type.clone(),
            reason: input.reason.clone(),
            created_by: reporter.clone(),
            path: crate::model::scope::Path::CreateReport { appeal: false },
            mod_tool: None,
            mod_tool_json: None,
            labeler_id: labeler.id,
        };
        let filed = route.intake.file_report(&report, budget.deadline()).await?;
        tracing::debug!(
            event = "direct_report_filed",
            labeler_id = labeler.id,
            event_id = filed.event_id
        );
        let mut out = json!({
            "id": filed.event_id,
            "labeler": input.labeler,
            "reasonType": input.reason_type,
            "subject": subject.to_json(),
            "reportedBy": reporter,
            "createdAt": time(filed.created_at),
        });
        if let Some(r) = input.reason {
            out["reason"] = Value::String(r);
        }
        return Ok(out);
    }
    let emitted = if umbrae_gate::is_umbrae(&labeler) {
        let (s, cid) = subject.subject();
        let mut ev = Event::new(EventType::Report, s.clone(), &reporter);
        ev.labeler_id = labeler.id;
        ev.report_type = Some(input.reason_type.clone());
        ev.comment.clone_from(&input.reason);
        ev.subject_cid = cid.map(str::to_owned);
        let opts = EmitOptions {
            outside: Default::default(),
            labelers: &st.labelers,
            deadline: budget.deadline(),
            interactive_first: 0,
            background: &*route.background,
            cascade: false,
            caller: None,
            scheduled: None,
            mailer: None,
            audience: None,
            umbrae_evidence: None,
        };
        route.intake.emit(&ev, &opts).await?
    } else {
        // Every other subject to a public labeler was filed above.
        let DirectSubject::Umbrae(umbrae, cid, _) = &subject else {
            return Err(XrpcError::internal());
        };
        // The public labeler's moderators read the reason through their PDS.
        if let Some(r) = &input.reason {
            umbrae_gate::check_public_text([r.as_str()])?;
        }
        if reporter_taken_down(&st.pool, labeler.id, &reporter)
            .await
            .map_err(|e| Error::from(e).to_xrpc())?
        {
            return Err(account_takedown());
        }
        let report = UmbraeReport {
            labeler_id: labeler.id,
            umbrae: umbrae.clone(),
            cid: cid.clone(),
            reporter: reporter.clone(),
            reason_type: input.reason_type.clone(),
            reason: input.reason.clone(),
        };
        route
            .intake
            .file_umbrae_account_report(
                &report,
                &st.labelers,
                &*route.background,
                budget.deadline(),
            )
            .await?
    };
    tracing::debug!(
        event = "direct_report_filed",
        labeler_id = labeler.id,
        event_id = emitted.event_id
    );
    let mut out = json!({
        "id": emitted.event_id,
        "labeler": input.labeler,
        "reasonType": input.reason_type,
        "subject": subject.to_json(),
        "reportedBy": reporter,
        "createdAt": time(emitted.created_at),
    });
    if let Some(r) = input.reason {
        out["reason"] = Value::String(r);
    }
    Ok(out)
}

/// `POST /direct/xrpc/tools.cairn.report.createDirectReport`.
pub async fn create_direct_report<M, I, R, A, D>(
    State(route): State<DirectReportRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver + TargetResolver,
{
    let r = match create(&route, &headers, &body).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    };
    finish(&route.app.config, &headers, r)
}

// --- getMyDirectReports -----------------------------------------------------

#[derive(Debug, Deserialize)]
struct MineInput {
    cursor: Option<String>,
    limit: Option<i64>,
}

#[derive(Debug, sqlx::FromRow)]
struct MineRow {
    id: i64,
    umbrae_id: Option<String>,
    public_did: Option<String>,
    report_type: Option<String>,
    created_at: DateTime<Utc>,
    status: Option<String>,
    updated_at: Option<DateTime<Utc>>,
    umbrae_uri: Option<String>,
    umbrae_cid: Option<String>,
    #[sqlx(flatten)]
    key: EventKey,
    meta: Value,
    subject_cid: Option<String>,
    /// Closed by a schedule that has not taken effect: still open here.
    closure_pending: bool,
}

impl MineRow {
    fn subject(&self) -> Value {
        if let Some(uri) = &self.umbrae_uri {
            return umbrae_ref(uri, self.umbrae_cid.as_deref());
        }
        let s = self.key.view_subject(&self.meta);
        match s.umbrae_uri() {
            Some(h) => umbrae_ref(h, self.subject_cid.as_deref()),
            None => subject_lex(&s, self.subject_cid.as_deref()),
        }
    }

    fn to_json(&self) -> Option<Value> {
        let labeler = self.umbrae_id.as_ref().or(self.public_did.as_ref())?;
        let state = if self.status.as_deref() == Some("closed") && !self.closure_pending {
            "closed"
        } else {
            "open"
        };
        Some(json!({
            "id": self.id,
            "labeler": labeler,
            "reasonType": self.report_type,
            "subject": self.subject(),
            "state": state,
            "createdAt": time(self.created_at),
            "updatedAt": time(self.updated_at.unwrap_or(self.created_at)),
        }))
    }
}

/// The caller `did`'s direct reports (module docs), newest first, a page of
/// `limit` after the event id `before`; Umbrae entries only when `umbrae`.
///
/// # Errors
///
/// A database error.
async fn my_reports(
    pool: &sqlx::PgPool,
    did: &str,
    umbrae: bool,
    left_out: &[i64],
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<MineRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT e.id, l.umbrae_id,
                (SELECT i.did FROM labeler_identity i
                 WHERE i.labeler_id = l.id AND i.side = 'public') AS public_did,
                e.report_type, e.created_at, r.status, r.updated_at,
                h.uri AS umbrae_uri, h.cid AS umbrae_cid, {}, e.meta, e.subject_cid,
                coalesce({PENDING_CLOSURE}, false) AS closure_pending
         FROM moderation_event e
         JOIN labeler l ON l.id = e.labeler_id
         LEFT JOIN report r ON r.event_id = e.id
         LEFT JOIN umbrae_evidence h ON h.event_id = e.id
         WHERE e.action = 'modEventReport' AND e.created_by = $1
           AND l.state <> 'deleted' AND NOT {}
           AND ((l.umbrae_id IS NOT NULL AND $2) OR (l.umbrae_id IS NULL AND h.event_id IS NOT NULL))
           AND ($3::bigint IS NULL OR e.id < $3)
           AND NOT (l.id = ANY($5::bigint[]))
         ORDER BY e.id DESC LIMIT $4",
        event_key_columns("e"),
        umbrae_gate::unloadable_sql("l"),
    ))
    .bind(did)
    .bind(umbrae)
    .bind(before)
    .bind(limit)
    .bind(left_out)
    .fetch_all(pool)
    .await
}

/// The community labelers whose entries the caller `did` does not see: each
/// community labeler it has reported to, unless prism answers that it is a
/// member of that community. Each is asked once, side by side; an unknown
/// answer leaves the labeler's entries out.
///
/// # Errors
///
/// A database error.
async fn communities_left_out<M: MembershipSource>(
    pool: &sqlx::PgPool,
    source: &M,
    did: &str,
) -> Result<Vec<i64>, sqlx::Error> {
    let labelers: Vec<(i64, String)> = sqlx::query_as(
        "SELECT DISTINCT l.id, l.umbrae_id
         FROM moderation_event e
         JOIN labeler l ON l.id = e.labeler_id
         WHERE e.action = 'modEventReport' AND e.created_by = $1
           AND l.state <> 'deleted' AND l.umbrae_id IS NOT NULL
           AND l.umbrae_community_app IS NOT NULL
         ORDER BY l.id",
    )
    .bind(did)
    .fetch_all(pool)
    .await?;
    let answers = futures_util::future::join_all(
        labelers
            .iter()
            .map(|(_, umbrae_id)| community_membership(source, umbrae_id, did)),
    )
    .await;
    Ok(labelers
        .iter()
        .zip(answers)
        .filter(|(_, m)| *m != Membership::Member)
        .map(|((id, _), _)| *id)
        .collect())
}

async fn mine<M, I, R, A, D>(
    route: &DirectReportRoute<M, I, R, A, D>,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<Value, XrpcError>
where
    M: MembershipSource,
{
    let st = &route.app;
    let did = member(st, headers, GET_MY_DIRECT_REPORTS).await?;
    // Membership first: a non-member, an ex-member, or a caller whose
    // membership cannot be checked, has no entries.
    if membership(&*route.intake.membership, &did).await != Membership::Member {
        return Ok(json!({"reports": []}));
    }
    let input: MineInput = body_json(body)?;
    let limit = input.limit.unwrap_or(DEFAULT_MINE);
    if !(1..=MAX_MINE).contains(&limit) {
        return Err(XrpcError::invalid_request(
            "limit must be between 1 and 100",
        ));
    }
    let before = input
        .cursor
        .as_deref()
        .map(|c| {
            c.parse::<i64>()
                .ok()
                .filter(|n| *n > 0 && c.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| XrpcError::invalid_request("cursor is not a report cursor"))
        })
        .transpose()?;
    let umbrae = umbrae_on(st);
    let db = |e: sqlx::Error| Error::from(e).to_xrpc();
    let left_out = if umbrae {
        communities_left_out(&st.pool, &*route.intake.membership, &did)
            .await
            .map_err(db)?
    } else {
        Vec::new()
    };
    let mut rows = my_reports(&st.pool, &did, umbrae, &left_out, before, limit + 1)
        .await
        .map_err(db)?;
    let more = i64::try_from(rows.len()).is_ok_and(|n| n > limit);
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let reports: Vec<Value> = rows.iter().filter_map(MineRow::to_json).collect();
    tracing::debug!(event = "direct_reports_listed", reports = reports.len());
    let mut out = json!({ "reports": reports });
    if more && let Some(last) = rows.last() {
        out["cursor"] = Value::String(last.id.to_string());
    }
    Ok(out)
}

/// `POST /direct/xrpc/tools.cairn.report.getMyDirectReports`.
pub async fn get_my_direct_reports<M, I, R, A, D>(
    State(route): State<DirectReportRoute<M, I, R, A, D>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    M: MembershipSource,
{
    let r = match mine(&route, &headers, &body).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    };
    finish(&route.app.config, &headers, r)
}

#[cfg(test)]
#[path = "direct_report_tests.rs"]
mod tests;
