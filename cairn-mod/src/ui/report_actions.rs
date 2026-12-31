//! The report detail's action form and No-action, following the stock UI's report page.
//!
//! **The action form** is the subject screen's action panel
//! ([`super::actions::ActionPanelTemplate`]) posting to `POST
//! /ui/reports/{id}/action`, with, in every report-status event's form, a
//! scope ("this report", "all eligible reports on the subject, appeals
//! included", "reports of these types" with their types), a "note to the
//! reporter"
//! (`reportAction.note`), and, on a record report, "apply to the account"
//! in every form. It is shown for `open`, `assigned` and `escalated` reports
//! only. The event goes through the same service layer as `emitEvent`
//! ([`super::service::UiService::emit`]), whose role, value and
//! `reportAction` checks apply. The steps, in order, each stopping the
//! sequence on failure and named in the refusal:
//!
//! 1. the event. A report-status event (acknowledge, takedown, label,
//!    comment, escalate, reverseTakedown, resolveAppeal) on the report's own
//!    subject carries `reportAction` as the stock UI builds it: `ids` =
//!    this report unless the scope is "all" or "types" and the event is an
//!    escalate or a resolveAppeal, plus `all` or `types` by the scope, and
//!    the note. Applied to the account, the account-level event carries
//!    none. Mute, unmute and tag are sent bare. cairn's label panel sends
//!    one event (the current version), so the stock UI's per-CID rule (the
//!    `reportAction` and the follow-ups on the first event only) has a
//!    single event to apply to;
//! 2. right after each event: after a resolveAppeal, an acknowledge on the
//!    same subject; after an account-level event from a record report, an
//!    automated `noteActivity` naming the event (cairn has no per-event
//!    page, so the note names its id where the stock UI links it);
//! 3. on an appeal report, the follow-up resolveAppeal on the appeal's
//!    subject (the report's subject; the action's comment, or
//!    `[RESOLVING_APPEAL]`), with its own step 2. It runs on the record
//!    path only after a label or a reverseTakedown, on the account path
//!    after a label, reverseTakedown, acknowledge or takedown, and never
//!    after an escalate, a comment or a resolveAppeal sent from the form;
//! 4. on an appeal report, on the account path only, after those, a
//!    `closeActivity` on this report, skipped when it is already closed.
//!
//! A resolveAppeal sent from the form changes no ticket: the screen
//! says so and points to No-action. On the account path its notice does not
//! say it answered the report's appeal, which stays pending on the record.
//!
//! **The labeler's settings** may fill in which reports the label, takedown
//! and reversal forms close, and close others as no action after the event
//! ([`super::closing_defaults`]). Then an event applied to the account closes
//! reports too, as the form says.
//!
//! **No-action** (`POST /ui/reports/{id}/no-action`, for `open`, `assigned`
//! and `escalated`; needs `cases.triage`): on an appeal report it first sends the resolveAppeal
//! (the note as its comment, or `[RESOLVING_APPEAL]`) and its acknowledge;
//! then, by its scope, a `closeActivity` on this report, or `closeReports`
//! on the subject (with the types for "types") and always this report,
//! assigned, escalated or claimed though it may be, reporting "no reports
//! were closed" when none was, and saying so when this one was left out
//! because someone else had closed it. Its default scope is the
//! stock expression: "types" when the
//! report's queue lists report types and [`default_report_types`] includes
//! the report's own type, else "this report". Its resolveAppeal is the
//! moderator's event: cairn's `createdBy` is always the caller, where the
//! stock UI attributes it to the service DID.

#![deny(clippy::wildcard_enum_match_arm)]

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::actions::build;
use super::closing_defaults;
use super::report::{back_with, posted_for};

use super::service::UiService;
use super::session::Session;
use super::{UiState, no_store, page};
use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::reports::action::ReportActionSpec;
use crate::model::reports::store::ReportRef;
use crate::model::reports::{ActivityType, ReportStatus, is_appeal};
use crate::model::subject::{Subject, SubjectKind};
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};
use crate::xrpc::report::close::{CloseRequest, close_reports_as};
use crate::xrpc::report::views::ReportRow;

/// The report-status event types (Ozone's): the events
/// the form sends with `reportAction`.
pub const STATUS_EVENTS: [EventType; 7] = [
    EventType::Acknowledge,
    EventType::Takedown,
    EventType::Label,
    EventType::Comment,
    EventType::Escalate,
    EventType::ReverseTakedown,
    EventType::ResolveAppeal,
];

/// The follow-up resolveAppeal's comment when the action has none
/// (Ozone's).
pub const RESOLVING_APPEAL: &str = "[RESOLVING_APPEAL]";

/// The automated note after an account-level action from a record report
/// (Ozone's), before the event's id.
pub const ACCOUNT_LEVEL_NOTE: &str =
    "Account-level actions were taken as a result of actioning this report.";

/// Said when the strike follow-ups of a written action stop on an error.
pub const FOLLOW_UP_FAILED: &str = "The action was applied, but what its strikes bring about was \
     not finished. Look at the account's strikes and standing before you act on it again.";

/// What the report's forms add to the subject screen's action panel; plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportForm {
    /// The form target.
    pub path: String,
    /// The list's filters (the redirect back).
    pub back: String,
    /// The default types, comma-separated.
    pub types: String,
    /// A report on a subject other than the account (a record, a message or
    /// a conversation): the form offers "apply to the account".
    pub not_account: bool,
    /// The note-to-the-reporter warning on a kryphocron post's report
    /// ([`super::report::PUBLIC_NOTE_WARNING`]), or empty.
    pub reporter_warning: String,
    /// Where the label, takedown and reversal forms ask what the labeler's
    /// settings close ([`super::closing_defaults`]), or empty.
    pub closing_url: String,
}

/// `getDefaultReportTypes` (Ozone's): for an
/// appeal report, the queue's non-appeal types plus its own; else the
/// queue's types, or its own when the queue lists none.
pub fn default_report_types(report_type: &str, queue_types: &[String]) -> Vec<String> {
    if is_appeal(report_type) {
        let mut v: Vec<String> = Vec::new();
        for t in queue_types.iter().filter(|t| !is_appeal(t)) {
            if !v.contains(t) {
                v.push(t.clone());
            }
        }
        if !v.iter().any(|t| t == report_type) {
            v.push(report_type.to_owned());
        }
        return v;
    }
    if !queue_types.is_empty() {
        return queue_types.to_vec();
    }
    vec![report_type.to_owned()]
}

/// No-action's default scope, the stock expression: `types` when the queue lists report types
/// and the default types include the report's own, else `this`.
pub fn no_action_scope(report_type: &str, queue_types: &[String]) -> &'static str {
    if !queue_types.is_empty()
        && default_report_types(report_type, queue_types)
            .iter()
            .any(|t| t == report_type)
    {
        "types"
    } else {
        "this"
    }
}

/// The report's queue's report types (none for an unmatched report).
///
/// # Errors
///
/// A database error.
pub async fn queue_types(pool: &sqlx::PgPool, r: &ReportRow) -> Result<Vec<String>, sqlx::Error> {
    if r.queue_id <= 0 {
        return Ok(Vec::new());
    }
    Ok(
        sqlx::query_scalar("SELECT report_types FROM report_queue WHERE id = $1")
            .bind(r.queue_id)
            .fetch_optional(pool)
            .await?
            .unwrap_or_default(),
    )
}

/// The action form is offered (Ozone's).
pub fn actionable(status: &str) -> bool {
    matches!(
        ReportStatus::parse(status),
        Some(ReportStatus::Open | ReportStatus::Assigned | ReportStatus::Escalated)
    )
}

/// A step that failed: its name and the refusal.
struct Failed {
    step: &'static str,
    error: XrpcError,
}

fn failed(step: &'static str) -> impl FnOnce(XrpcError) -> Failed {
    move |error| Failed { step, error }
}

/// The refusal of a failed step: its status, the step and the error.
fn step_refusal(f: &Failed, done: &[&'static str]) -> Response {
    let b = f.error.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref());
    let before = if done.is_empty() {
        "nothing before it was sent".to_owned()
    } else {
        format!("already done: {}", done.join("; "))
    };
    no_store(page(
        f.error.status(),
        "refused",
        &format!(
            "The step \"{}\" failed ({before}): {}: {msg}",
            f.step, b.error
        ),
    ))
}

/// One run of the stock UI's sequence for one report.
struct Run<'a> {
    st: &'a UiState,
    s: &'a Session,
    svc: &'a Arc<dyn UiService>,
    r: &'a ReportRow,
    /// The report's own subject.
    subject: Subject,
    /// The version a record event names, or empty.
    cid: String,
    /// The steps done so far.
    done: Vec<&'static str>,
    /// The label form's audience (an Umbrae labeler's), for a label event.
    audience: Option<String>,
}

impl Run<'_> {
    /// Emit `ev` on the session's labeler, the report's.
    async fn emit(
        &mut self,
        step: &'static str,
        mut ev: Event,
        blobs: Vec<String>,
    ) -> Result<i64, Failed> {
        ev.labeler_id = self.s.labeler_id;
        let audience = self
            .audience
            .clone()
            .filter(|_| ev.kind == EventType::Label);
        let id = self
            .svc
            .emit_to(self.s.role, ev, blobs, audience)
            .await
            .map_err(failed(step))?;
        self.done.push(step);
        Ok(id)
    }

    /// The stock UI's `onSubmit`: the event, then step 2.
    async fn submit(
        &mut self,
        step: &'static str,
        ev: Event,
        blobs: Vec<String>,
    ) -> Result<i64, Failed> {
        let kind = ev.kind;
        let subject = ev.subject.clone();
        let cid = ev.subject_cid.clone();
        let id = self.emit(step, ev, blobs).await?;
        if kind == EventType::ResolveAppeal {
            let mut ack = Event::new(EventType::Acknowledge, subject.clone(), &self.s.did);
            ack.subject_cid = cid;
            self.emit(
                "the acknowledge after the appeal resolution",
                ack,
                Vec::new(),
            )
            .await?;
        }
        if !is_account(&self.subject) && is_account(&subject) {
            let req = ActivityRequest {
                report: ReportRef::Id(self.r.id),
                activity: ActivityType::Note,
                internal_note: Some(format!("{ACCOUNT_LEVEL_NOTE} (event {id})")),
                public_note: None,
                is_automated: true,
                meta: None,
            };
            create_activity_as(&self.st.pool, self.s.labeler_id, &req, &self.s.did)
                .await
                .map_err(failed("the account-level note"))?;
            self.done.push("the account-level note");
        }
        Ok(id)
    }

    /// `resolveAppealForReport`: a resolveAppeal on the appeal's subject,
    /// through [`Self::submit`].
    async fn resolve_appeal(&mut self, comment: Option<&str>) -> Result<(), Failed> {
        let mut ev = Event::new(EventType::ResolveAppeal, self.subject.clone(), &self.s.did);
        if matches!(self.subject.kind(), SubjectKind::Record(_)) && !self.cid.is_empty() {
            ev.subject_cid = Some(self.cid.clone());
        }
        ev.comment = Some(
            comment
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .unwrap_or(RESOLVING_APPEAL)
                .to_owned(),
        );
        self.submit("the appeal resolution", ev, Vec::new()).await?;
        Ok(())
    }

    /// A `closeActivity` on this report, skipped when it is already closed.
    async fn close_this(&mut self, note: Option<String>) -> Result<(), Failed> {
        let step = "closing this report";
        let status: Option<String> = sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
            .bind(self.r.id)
            .fetch_optional(&self.st.pool)
            .await
            .map_err(|e| Failed {
                step,
                error: crate::error::Error::from(e).to_xrpc(),
            })?;
        if status.as_deref() == Some("closed") {
            return Ok(());
        }
        let req = ActivityRequest {
            report: ReportRef::Id(self.r.id),
            activity: ActivityType::Close,
            internal_note: note,
            public_note: None,
            is_automated: false,
            meta: None,
        };
        match create_activity_as(&self.st.pool, self.s.labeler_id, &req, &self.s.did).await {
            Ok(_) => {}
            // A concurrent close by another member.
            Err(e) if e.body().error == "AlreadyInTargetState" => {}
            Err(e) => return Err(Failed { step, error: e }),
        }
        self.done.push(step);
        Ok(())
    }
}

/// The report `id` of the session's labeler and its subject, or the
/// refusal (another labeler's report, or one in a queue strict access
/// hides from the member, is not found, as on the report screen).
async fn report_and_subject(
    st: &UiState,
    s: &Session,
    id: i64,
) -> Result<(ReportRow, Subject), Response> {
    let r = match super::report::visible_report(&st.pool, s, id).await {
        Ok(Some((r, _))) => r,
        Ok(None) => {
            return Err(no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                &format!("NotFound: Report not found: {id}"),
            )));
        }
        Err(e) => return Err(e.into_response()),
    };
    let subject = r.key.to_subject();
    Ok((r, subject))
}

/// Whether `s` is an account subject.
fn is_account(s: &Subject) -> bool {
    matches!(s.kind(), SubjectKind::Account)
}

fn no_service() -> Response {
    no_store(page(
        StatusCode::SERVICE_UNAVAILABLE,
        "refused",
        "Events cannot be written here.",
    ))
}

/// `POST /ui/reports/{id}/action` (CSRF): the action form.
pub async fn action(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    perform(&st, &s, &f, id, None).await
}

/// The Resolve section's part in [`perform`] ([`super::resolve`]): the note
/// to the reporter, and that the report is closed even when the event is
/// the account's; or, for an outcome done alongside the one that closes
/// it (`close` false), that the event leaves the report alone.
#[derive(Debug, Clone, Default)]
pub(crate) struct Resolving {
    /// The note to the reporter.
    pub note: Option<String>,
    /// This event closes the report.
    pub close: bool,
}

/// The action form's sequence for report `id` from fields `f` (module
/// docs), every event on the session's labeler; with `resolving`, applied
/// to the account, the event's `reportAction` closes this report with it.
pub(crate) async fn perform(
    st: &UiState,
    s: &Session,
    f: &super::actions::Fields,
    id: i64,
    resolving: Option<Resolving>,
) -> Response {
    let (st, s) = (st.clone(), s.clone());
    let f = f.clone();
    let (r, report_subject) = match report_and_subject(&st, &s, id).await {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let Some(svc) = st.service.clone() else {
        return no_service();
    };
    let to_account = !is_account(&report_subject) && f.on("apply_account");
    let subject = if to_account {
        match Subject::account(report_subject.did()) {
            Ok(a) => a,
            Err(_) => return XrpcError::internal().into_response(),
        }
    } else {
        report_subject.clone()
    };
    let cid = f.get("cid").to_owned();
    let mut fields = f
        .clone()
        .with("subject", &subject.to_param())
        .with("convo", subject.convo_param().unwrap_or_default());
    if to_account {
        fields = fields.with("cid", "");
    }
    let (mut ev, blobs) = match build(&fields, &s.did) {
        Ok(x) => x,
        Err(m) => return no_store(page(StatusCode::BAD_REQUEST, "refused", m)),
    };
    let blobs = if to_account { Vec::new() } else { blobs };
    // The report is the session labeler's, and so is every event on it.
    ev.labeler_id = s.labeler_id;
    // The policy, severity and strike rules of the panel,
    // and its account follow-ups after the event.
    let follow = match super::strikes::prepare(&st, &fields, &mut ev).await {
        Ok(Ok(x)) => x,
        Ok(Err(m)) => return no_store(page(StatusCode::BAD_REQUEST, "refused", m)),
        Err(e) => return e.into_response(),
    };
    let kind = ev.kind;
    let status_event = STATUS_EVENTS.contains(&kind);
    let closes = resolving.as_ref().is_none_or(|r| r.close);
    // What the labeler's settings filled in, when the form shows it.
    let mut others = None;
    let by_settings = status_event && closes && f.text(closing_defaults::KEY).is_some();
    if by_settings {
        let act = closing_defaults::Act {
            kind,
            to_account,
            hours: ev.duration_in_hours,
            policy: ev.policies.first().map(String::as_str),
        };
        let note = f.text("reporter_note");
        match closing_defaults::choice(&st, &s, &r, &report_subject, act, &f, note).await {
            Ok(Ok(c)) => {
                ev.report_action = c.action;
                others = c.others;
            }
            Ok(Err(m)) => return closing_defaults::refusal(m),
            Err(e) => return crate::error::Error::from(e).into_response(),
        }
    } else if status_event && !to_account && closes {
        let scope = f.get("scope");
        let mut ra = ReportActionSpec::default();
        if scope == "this" || !matches!(kind, EventType::Escalate | EventType::ResolveAppeal) {
            ra.ids = vec![r.id];
        }
        if scope == "all" {
            ra.all = true;
        } else if scope == "types" {
            ra.types = f.list("types");
        }
        ra.note = f.text("reporter_note");
        if !(ra.ids.is_empty() && ra.types.is_empty() && !ra.all) {
            ev.report_action = Some(ra);
        }
    }
    if to_account
        && !by_settings
        && let Some(res) = &resolving
        && res.close
    {
        ev.report_action = Some(ReportActionSpec {
            ids: vec![r.id],
            subjects: vec![report_subject.clone()],
            note: res.note.clone(),
            ..Default::default()
        });
    }
    let comment = ev.comment.clone();
    let mut run = Run {
        st: &st,
        s: &s,
        svc: &svc,
        r: &r,
        subject: report_subject,
        cid,
        done: Vec::new(),
        audience: f.text("audience"),
    };
    let appeal = is_appeal(&r.report_type);
    let sent = ev.clone();
    let result = async {
        let event_id = run.submit("the event", ev, blobs).await?;
        if status_event && appeal && kind != EventType::ResolveAppeal {
            let follow = if to_account {
                matches!(
                    kind,
                    EventType::Label
                        | EventType::ReverseTakedown
                        | EventType::Acknowledge
                        | EventType::Takedown
                )
            } else {
                matches!(kind, EventType::Label | EventType::ReverseTakedown)
            };
            if follow {
                run.resolve_appeal(comment.as_deref()).await?;
                if to_account {
                    run.close_this(None).await?;
                }
            }
        }
        Ok::<_, Failed>(event_id)
    }
    .await;
    let umbrae = crate::model::labeler::umbrae_gate::is_umbrae_id(&st.pool, s.labeler_id).await;
    let event_id = match result {
        Ok(event_id) => event_id,
        Err(fail) => {
            crate::labeler_log!(umbrae, INFO, event = "ui_report_action_failed", report = id, step = fail.step, by = %s.did);
            return step_refusal(&fail, &run.done);
        }
    };
    crate::labeler_log!(umbrae, INFO, event = "ui_report_action", report = id, action = kind.action(), by = %s.did);
    let emitter = super::strikes::UiEmitter {
        svc: svc.as_ref(),
        role: s.role,
    };
    let mut steps = match super::strikes::follow_up(&st, &emitter, &sent, follow).await {
        Ok(mut steps) => {
            super::strikes::cancel_scheduled_with(&st.pool, s.role, &s.did, &f, &sent, &mut steps)
                .await;
            steps
        }
        Err(e) => {
            crate::labeler_log!(umbrae, ERROR, event = "ui_strike_follow_up_failed", report = id, error = %e);
            let mut steps = super::strikes::Steps::default();
            steps.say(FOLLOW_UP_FAILED);
            steps.failed = true;
            steps
        }
    };
    // The event stands whatever becomes of the others, and the page says so.
    let mut closed_others = 0;
    if let Some(req) = others {
        match close_reports_as(&st.pool, s.labeler_id, &req, &s.did).await {
            Ok(ids) => {
                closed_others = ids.len();
                if !steps.lines.is_empty() {
                    steps.say(format!(
                        "Other reports closed as no action: {closed_others}."
                    ));
                }
            }
            Err(e) => {
                let b = e.body();
                steps.say(format!(
                    "The action was applied. Closing the other reports as no action failed: {}",
                    b.message.as_deref().unwrap_or(b.error.as_ref())
                ));
                steps.failed = true;
            }
        }
    }
    if !steps.lines.is_empty() {
        let back = super::registry::advance_of(&f).unwrap_or_else(|| format!("/ui/reports/{id}"));
        return super::strikes::steps_page(event_id, &steps, &s.csrf, &back);
    }
    let notice = match (kind, to_account) {
        (EventType::ResolveAppeal, false) => Some("resolved"),
        (EventType::ResolveAppeal, true) => Some("resolved-account"),
        _ => None,
    };
    // A resolveAppeal from the form leaves the report as it was, and its
    // notice says what is left to do, so it stays on the report.
    match (notice, super::registry::advance_of(&f)) {
        (None, Some(to)) if closed_others > 0 => no_store(super::see_other(
            &super::nav::with_outcome(&to, &super::nav::others_closed(closed_others)),
        )),
        (None, Some(to)) => super::registry::advance_to(&to),
        (None, None) if closed_others > 0 => {
            back_with(id, f.get("back"), Some("others"), Some(closed_others))
        }
        _ => back_with(id, f.get("back"), notice, None),
    }
}

/// `POST /ui/reports/{id}/no-action` (CSRF): No-action.
pub async fn no_action(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Some(r) = super::report::no_triage(&s) {
        return r;
    }
    let (r, subject) = match report_and_subject(&st, &s, id).await {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let Some(svc) = st.service.clone() else {
        return no_service();
    };
    let note = f.text("note");
    let scope = f.get("scope").to_owned();
    let types = f.list("types");
    let mut run = Run {
        st: &st,
        s: &s,
        svc: &svc,
        r: &r,
        subject: subject.clone(),
        cid: f.get("cid").to_owned(),
        done: Vec::new(),
        audience: None,
    };
    let result = async {
        if is_appeal(&r.report_type) {
            run.resolve_appeal(note.as_deref()).await?;
        }
        if scope == "this" {
            run.close_this(note.clone()).await?;
            return Ok::<_, Failed>(None);
        }
        let req = CloseRequest {
            key: subject.report_key(),
            include_all_owned: false,
            // This report too, assigned or not: it is the one on screen.
            report_id: Some(id),
            action_event_id: None,
            report_types: if scope == "types" {
                types.clone()
            } else {
                Vec::new()
            },
            excluded_report_types: Vec::new(),
            internal_note: note.clone(),
            is_automated: false,
            meta: None,
        };
        let closed = close_reports_as(&st.pool, s.labeler_id, &req, &s.did)
            .await
            .map_err(failed("closing the reports"))?;
        run.done.push("closing the reports");
        Ok(Some(closed))
    }
    .await;
    let umbrae = crate::model::labeler::umbrae_gate::is_umbrae_id(&st.pool, s.labeler_id).await;
    let closed = match result {
        Ok(c) => c,
        Err(fail) => {
            crate::labeler_log!(umbrae, INFO, event = "ui_report_no_action_failed", report = id, step = fail.step, by = %s.did);
            return step_refusal(&fail, &run.done);
        }
    };
    crate::labeler_log!(umbrae, INFO, event = "ui_report_no_action", report = id, by = %s.did);
    let back = f.get("back");
    // Done with this report: on to the form's next case, when it names one.
    // A scope that left this report open stays, to say so.
    if closed.as_ref().is_none_or(|ids| ids.contains(&id))
        && let Some(to) = super::registry::advance_of(&f)
    {
        return super::registry::advance_to(&to);
    }
    match closed {
        None => back_with(id, back, None, None),
        Some(ids) if ids.is_empty() => back_with(
            id,
            back,
            Some(if scope == "types" {
                "none-closed-types"
            } else {
                "none-closed"
            }),
            None,
        ),
        Some(ids) if !ids.contains(&id) => back_with(id, back, Some("skipped"), Some(ids.len())),
        Some(ids) => back_with(id, back, Some("closed"), Some(ids.len())),
    }
}
