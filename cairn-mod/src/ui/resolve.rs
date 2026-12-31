//! The Resolve section: one submit that does what was decided about a
//! report and closes it, linked to the action, so the reporter's inbox
//! (`tools.ozone.inbox.getReport`, [`crate::xrpc::inbox::reports`]) says
//! `resolved` with the right outcome.
//!
//! **Where:** the report screen's Resolve card (a card of
//! [`super::layout::REPORT`], right after Post, while the report is open,
//! assigned or escalated and is not an appeal), posting to `POST
//! /ui/reports/{id}/resolve`; and the Subject screen, above the action
//! panels, while the subject has open reports in the selected labeler's
//! case space that are not appeals, listing them (all ticked) and posting
//! to [`SUBJECT_RESOLVE_PATH`]. Both list and close only reports in
//! queues the member may see ([`QueueAccess`]), as the report screen opens
//! only those. Appeals keep their own flow (the report
//! screen's resolveAppeal and No-action).
//!
//! **The outcomes** ([`Outcome`]), each shown only when the member's role
//! may perform it, each with what the reporter will see:
//!
//! - **No action taken:** an acknowledge (`noAction`);
//! - **Post removed:** a permanent takedown of the record, on a record only
//!   (`contentRemoved`);
//! - **Account suspended:** a takedown of the account for the length picked
//!   (1, 3, 7, 14, 30 or 90 days, or hours typed), `accountSuspended`;
//! - **Account taken down:** a permanent takedown of the account
//!   (`accountTakedown`);
//! - **Labeled:** the labels picked, on the subject (`labelApplied`).
//!
//! **Several at once:** the outcomes are checkboxes, so a decision can be,
//! say, the post removed and the account suspended. No action taken goes
//! alone, and a suspension and a permanent takedown exclude each other. The
//! most serious outcome ticked ([`Outcome::rank`]) is the primary: it runs
//! first, carries the severity (so the strikes are counted once) and closes
//! the reports, so the reporter sees it. The others then run without the
//! severity and without touching the reports.
//!
//! **How:** each outcome becomes the fields of the existing action form and
//! goes down its path: on the report screen
//! `report_actions::perform` (scope "this report"; an account outcome
//! from a record report is the form's "apply to the account"), on the
//! Subject screen `actions::emit_panel`. So the policy and
//! severity checks, strikes and their threshold follow-ups
//! ([`super::strikes`]) and enforcement are the equivalent action's. The
//! reports close with the event, through its `reportAction` (`ids`, with the
//! note to the reporter, and the reports' subject when the event is the
//! account's): both happen or neither does, so when someone else closed one
//! of them first, nothing is done and the refusal says so. The internal
//! comment is the event's comment. On the report screen the labeler's
//! settings may fill in more reports to close with the primary outcome
//! ([`super::closing_defaults`]).

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use super::actions::{ActionPanel, Closing, DURATION_CUSTOM, Fields, LabelChoice, pick_duration};
use super::report_actions::{Resolving, actionable, perform};
use super::session::Session;
use super::subject::parse_subject_in;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, signed_in};
use crate::auth::roles::{self, Grants};
use crate::error::Error;
use crate::model::events::EventType;
use crate::model::queues::QueueAccess;
use crate::model::reports::is_appeal;
use crate::model::subject::{Pred, Subject, SubjectKind, sql};

/// The Subject screen's Resolve target.
pub const SUBJECT_RESOLVE_PATH: &str = "/ui/subject/resolve";

/// What was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing done.
    NoAction,
    /// The record taken down.
    PostRemoved,
    /// The account taken down for a while.
    Suspended,
    /// The account taken down for good.
    TakenDown,
    /// Labels applied.
    Labeled,
}

impl Outcome {
    /// Every outcome, in the order shown.
    pub const ALL: [Self; 5] = [
        Self::NoAction,
        Self::PostRemoved,
        Self::Suspended,
        Self::TakenDown,
        Self::Labeled,
    ];

    /// The form value.
    pub fn value(self) -> &'static str {
        match self {
            Self::NoAction => "no_action",
            Self::PostRemoved => "post_removed",
            Self::Suspended => "account_suspended",
            Self::TakenDown => "account_takedown",
            Self::Labeled => "labeled",
        }
    }

    /// The outcome a form value names.
    pub fn parse(v: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.value() == v)
    }

    /// Its name.
    pub fn title(self) -> &'static str {
        match self {
            Self::NoAction => "No action taken",
            Self::PostRemoved => "Post removed",
            Self::Suspended => "Account suspended",
            Self::TakenDown => "Account taken down",
            Self::Labeled => "Labeled",
        }
    }

    /// What happens, and what the reporter sees.
    pub fn hint(self) -> &'static str {
        match self {
            Self::NoAction => {
                "Marks the subject reviewed and closes the report; nothing else changes. \
                 The reporter sees: resolved, no action taken."
            }
            Self::PostRemoved => {
                "Takes the post down for good. The reporter sees: resolved, content removed."
            }
            Self::Suspended => {
                "Takes the whole account down for the length picked; it comes back after. \
                 The reporter sees: resolved, account suspended."
            }
            Self::TakenDown => {
                "Takes the whole account down for good. \
                 The reporter sees: resolved, account taken down."
            }
            Self::Labeled => {
                "Applies the labels picked to the subject. \
                 The reporter sees: resolved, label applied (not which label)."
            }
        }
    }

    /// Its name and hint on `subject`: a chat subject's takedown is only
    /// recorded.
    fn words(self, subject: &Subject) -> (&'static str, &'static str) {
        if self == Self::PostRemoved {
            match subject.kind() {
                SubjectKind::Message { .. } => {
                    return (
                        "Message taken down",
                        "Records the decision, with any strikes; the message stays where it is. \
                         The reporter sees: resolved, action taken.",
                    );
                }
                SubjectKind::Convo { .. } => {
                    return (
                        "Conversation taken down",
                        "Records the decision, with any strikes; the conversation stays where it is. \
                         The reporter sees: resolved, content removed.",
                    );
                }
                SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Umbrae(_) => {}
            }
        }
        (self.title(), self.hint())
    }

    /// An account outcome (its event is the account's).
    pub fn is_account(self) -> bool {
        matches!(self, Self::Suspended | Self::TakenDown)
    }

    /// How serious it is: of several ticked, the highest is the primary.
    pub fn rank(self) -> u8 {
        match self {
            Self::NoAction => 0,
            Self::Labeled => 1,
            Self::PostRemoved => 2,
            Self::Suspended => 3,
            Self::TakenDown => 4,
        }
    }
}

/// The outcomes ticked, most serious first, or the refusal: none, No
/// action with another, a suspension with a permanent takedown.
fn ticked(values: &[String]) -> Result<Vec<Outcome>, &'static str> {
    let mut v: Vec<Outcome> = Vec::new();
    for x in values {
        let o = Outcome::parse(x).ok_or("Pick an outcome.")?;
        if !v.contains(&o) {
            v.push(o);
        }
    }
    if v.is_empty() {
        return Err("Pick an outcome.");
    }
    if v.len() > 1 && v.contains(&Outcome::NoAction) {
        return Err("No action taken goes alone: untick it or the other outcomes.");
    }
    if v.contains(&Outcome::Suspended) && v.contains(&Outcome::TakenDown) {
        return Err("Pick either a suspension or a permanent takedown, not both.");
    }
    v.sort_by_key(|o| std::cmp::Reverse(o.rank()));
    Ok(v)
}

/// The primary of the outcomes ticked; `None` when they don't go together.
pub(crate) fn primary_of(values: &[String]) -> Option<Outcome> {
    ticked(values).ok()?.first().copied()
}

/// An outcome done alongside the primary: its event carries no severity
/// (the primary's strikes are the decision's).
fn side_fields(f: Fields) -> Fields {
    f.with("severity", "")
}

/// One outcome offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeChoice {
    /// The form value.
    pub value: &'static str,
    /// Its name.
    pub title: &'static str,
    /// Its hint.
    pub hint: &'static str,
}

/// One report the Subject screen's section lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportChoice {
    /// Its id.
    pub id: i64,
    /// Its reason, short.
    pub reason: String,
    /// Its status.
    pub status: String,
    /// The reporter.
    pub reporter: String,
}

/// The section; plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolveCard {
    /// The form target.
    pub path: String,
    /// The CSRF token.
    pub csrf: String,
    /// The page subject (a DID, a record at-URI or a synthetic chat URI).
    pub subject: String,
    /// A message's convo id, or empty.
    pub convo: String,
    /// The version a record event names, or empty.
    pub cid: String,
    /// The report list's filters (the report screen's redirect back), or
    /// empty.
    pub back: String,
    /// On the report screen (a layout card with its handle).
    pub in_layout: bool,
    /// The Subject screen's reports, all ticked.
    pub reports: Vec<ReportChoice>,
    /// The outcomes the member may pick.
    pub outcomes: Vec<OutcomeChoice>,
    /// The labels the Labeled outcome offers.
    pub label_choices: Vec<LabelChoice>,
    /// The instance policies (a takedown outcome's picker).
    pub policies: Vec<String>,
    /// The instance severity levels.
    pub severities: Vec<String>,
    /// The note-to-the-reporter warning on a kryphocron post, or empty.
    pub reporter_warning: String,
    /// Where the card asks what else closes by the labeler's settings
    /// ([`super::closing_defaults`]), or empty.
    pub closing_url: String,
}

/// The section's template.
#[derive(Template)]
#[template(path = "resolve_card.html")]
pub struct ResolveTemplate<'a> {
    /// The section.
    pub card: &'a ResolveCard,
}

impl ResolveTemplate<'_> {
    /// Rendered, or empty when it fails (never expected: the template is
    /// type-checked).
    pub fn html(&self) -> String {
        self.render().unwrap_or_default()
    }
}

/// The outcomes a member holding `role` may pick on `subject`, given its
/// panel.
pub fn outcomes(role: Grants, subject: &Subject, panel: &ActionPanel) -> Vec<OutcomeChoice> {
    // An Umbrae labeler takes no account down.
    let account_ok = !panel.umbrae
        && Subject::account(subject.did())
            .is_ok_and(|a| roles::authorize_takedown(Some(role), &a).is_ok());
    Outcome::ALL
        .into_iter()
        .filter(|o| match o {
            Outcome::NoAction => panel.may(EventType::Acknowledge.action()),
            // A record's takedown, or a chat subject's (the event and its
            // status only).
            Outcome::PostRemoved => {
                matches!(
                    subject.kind(),
                    SubjectKind::Record(_)
                        | SubjectKind::Message { .. }
                        | SubjectKind::Convo { .. }
                ) && panel.can_takedown
            }
            Outcome::Suspended | Outcome::TakenDown => account_ok,
            Outcome::Labeled => panel.can_label && !panel.label_choices.is_empty(),
        })
        .map(|o| {
            let (title, hint) = o.words(subject);
            OutcomeChoice {
                value: o.value(),
                title,
                hint,
            }
        })
        .collect()
}

/// The non-closed reports on `subject` in labeler `labeler_id`'s case space
/// that are not appeals and are in a queue `access` lets the member see
/// (as the report screen opens only those), ascending: `(id, report_type,
/// status, reporter)`.
pub(crate) async fn open_reports(
    pool: &PgPool,
    labeler_id: i64,
    access: &QueueAccess,
    subject: &Subject,
) -> Result<Vec<(i64, String, String, String)>, sqlx::Error> {
    // On an account, every report whose stored kind is the account's,
    // which takes a conversation's with convo id '' (it routes and renders
    // as the account's); closed by id. Else the subject's report key.
    let which = match subject.kind() {
        SubjectKind::Account => Pred::sql("did = ")
            .and_text(subject.did())
            .and(Pred::sql(sql::account_kind_report_sql(""))),
        SubjectKind::Record(_)
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => subject.report_key().pred(""),
    };
    let rows: Vec<(i64, String, String, String, i32)> = which
        .bind(
            sqlx::query_as(&format!(
                "SELECT id, report_type, status, reporter_did, queue_id FROM report
                 WHERE labeler_id = $1 AND {} AND status <> 'closed'
                 ORDER BY id",
                which.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .filter(|r| !is_appeal(&r.1) && access.can_access(r.4))
        .map(|(id, t, status, reporter, _)| (id, t, status, reporter))
        .collect())
}

/// The section's parts that are the same on both screens, or `None` when
/// it is not offered (a labels-only labeler, a kryphocron post of a labeler
/// with no twin).
fn base_card(
    role: Grants,
    csrf: &str,
    subject: &Subject,
    panel: &ActionPanel,
) -> Option<ResolveCard> {
    if !panel.open() {
        return None;
    }
    Some(ResolveCard {
        csrf: csrf.to_owned(),
        subject: subject.to_param(),
        convo: subject.convo_param().unwrap_or_default().to_owned(),
        cid: panel.cid.clone(),
        outcomes: outcomes(role, subject, panel),
        label_choices: panel.label_choices.clone(),
        policies: panel.policies.clone(),
        severities: panel.severities.clone(),
        reporter_warning: if subject.is_kryphocron_post() {
            super::report::PUBLIC_NOTE_WARNING.to_owned()
        } else {
            String::new()
        },
        ..ResolveCard::default()
    })
}

/// The report screen's section for report `id` (`back` the list's
/// filters), as [`card_for`] builds it there; plain data.
pub fn report_card(
    role: Grants,
    csrf: &str,
    subject: &Subject,
    panel: &ActionPanel,
    id: i64,
    back: &str,
) -> Option<ResolveCard> {
    let mut card = base_card(role, csrf, subject, panel)?;
    card.path = format!("{}/{id}/resolve", super::reports::REPORTS_PATH);
    back.clone_into(&mut card.back);
    card.in_layout = true;
    Some(card)
}

/// The section for `subject` from its gathered `panel`, or `None` when it
/// is not offered (a labels-only labeler, a kryphocron post of a labeler with
/// no twin; on the Subject screen, no open report that is not an appeal).
/// `report` is the report screen's `(id, back)`.
///
/// # Errors
///
/// A database error.
pub async fn card_for(
    pool: &PgPool,
    s: &Session,
    subject: &Subject,
    panel: &ActionPanel,
    report: Option<(i64, &str)>,
) -> Result<Option<ResolveCard>, sqlx::Error> {
    if let Some((id, back)) = report {
        return Ok(report_card(s.role, &s.csrf, subject, panel, id, back));
    }
    let Some(mut card) = base_card(s.role, &s.csrf, subject, panel) else {
        return Ok(None);
    };
    let access = QueueAccess::for_caller(pool, &s.did, s.role).await?;
    card.reports = open_reports(pool, s.labeler_id, &access, subject)
        .await?
        .into_iter()
        .map(|(id, t, status, reporter)| ReportChoice {
            id,
            reason: t.rsplit('#').next().unwrap_or(&t).to_owned(),
            status,
            reporter,
        })
        .collect();
    if card.reports.is_empty() {
        return Ok(None);
    }
    SUBJECT_RESOLVE_PATH.clone_into(&mut card.path);
    Ok(Some(card))
}

/// The action form's fields for outcome `o` from the Resolve form `f`: the
/// event type, its duration, and (`account`) the account as the subject;
/// `Err` a fixed refusal.
fn outcome_fields(f: &Fields, o: Outcome) -> Result<Fields, &'static str> {
    let f = f.clone();
    Ok(match o {
        Outcome::NoAction => f.with("action", "modEventAcknowledge").with("cascade", ""),
        Outcome::PostRemoved | Outcome::TakenDown => f
            .with("action", "modEventTakedown")
            .with("duration", "")
            .with(DURATION_CUSTOM, ""),
        Outcome::Suspended => {
            let hours = pick_duration(f.get("suspend_duration"), f.get("suspend_custom"))
                .trim()
                .parse::<i32>()
                .ok()
                .filter(|h| *h > 0)
                .ok_or("Pick how long the suspension lasts, in whole hours above 0.")?;
            f.with("action", "modEventTakedown")
                .with("duration", &hours.to_string())
                .with(DURATION_CUSTOM, "")
        }
        Outcome::Labeled => {
            if f.list_all("create").is_empty() {
                return Err("Pick a label to apply.");
            }
            f.with("action", "modEventLabel")
        }
    })
}

fn refused(m: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", m))
}

/// The picked outcomes, most serious first, each checked against the ones
/// offered on `subject`, with each one's action fields (all checked before
/// anything is sent).
async fn picked(
    st: &UiState,
    s: &Session,
    subject: &Subject,
    f: &Fields,
) -> Result<Vec<(Outcome, Fields)>, Response> {
    let picked = ticked(&f.all("outcome")).map_err(refused)?;
    let panel = async {
        let mut conn = st.pool.acquire().await?;
        ActionPanel::offer(&mut conn, s, subject).await
    }
    .await
    .map_err(|e| Error::from(e).into_response())?;
    let offered = outcomes(s.role, subject, &panel);
    let mut out = Vec::new();
    for o in picked {
        if !offered.iter().any(|c| c.value == o.value()) {
            return Err(refused("That outcome is not offered here."));
        }
        out.push((o, outcome_fields(f, o).map_err(refused)?));
    }
    Ok(out)
}

/// `POST /ui/reports/{id}/resolve` (CSRF): the report screen's Resolve.
pub async fn report_resolve(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match super::report::posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    resolve_report(&st, &s, id, &f).await
}

/// The report screen's Resolve of report `id` from fields `f`, as `POST
/// /ui/reports/{id}/resolve` does after its session and CSRF checks: every
/// outcome down the action form's path ([`perform`]), which goes on to the
/// form's checked `return_to` ([`super::registry::advance`]) when it names
/// one.
pub(crate) async fn resolve_report(st: &UiState, s: &Session, id: i64, f: &Fields) -> Response {
    let r = match super::report::visible_report(&st.pool, s, id).await {
        Ok(Some((r, _))) => r,
        Ok(None) => return refused(&format!("NotFound: Report not found: {id}")),
        Err(e) => return e.into_response(),
    };
    if !actionable(&r.status) || is_appeal(&r.report_type) {
        return refused("This report cannot be resolved here.");
    }
    let subject = r.key.to_subject();
    let account_subject = matches!(subject.kind(), SubjectKind::Account);
    let picked = match picked(st, s, &subject, f).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut answer = None;
    for (i, (o, fields)) in picked.into_iter().enumerate() {
        let primary = i == 0;
        // The primary closes what the labeler's settings filled in, when they
        // did ([`super::closing_defaults`]); else this report.
        let fields = if primary && f.text(super::closing_defaults::KEY).is_some() {
            fields
        } else {
            fields
                .with("scope", "this")
                .with(super::closing_defaults::KEY, "")
        };
        let fields = fields.with(
            "apply_account",
            if o.is_account() && !account_subject {
                "on"
            } else {
                ""
            },
        );
        let fields = if primary { fields } else { side_fields(fields) };
        tracing::info!(event = "ui_report_resolve", report = id, outcome = o.value(), primary, by = %s.did);
        let r = perform(
            st,
            s,
            &fields,
            id,
            Some(Resolving {
                note: f.text("reporter_note"),
                close: primary,
            }),
        )
        .await;
        if let Some(r) = after(primary, r, &mut answer) {
            return r;
        }
    }
    answer.unwrap_or_else(|| refused("Pick an outcome."))
}

/// One outcome's answer: the primary's is kept (a redirect back, or its
/// strike follow-ups' page) unless it refused; a side outcome's must be a
/// redirect. `Some` is the refusal to show, stopping the rest.
fn after(primary: bool, r: Response, answer: &mut Option<Response>) -> Option<Response> {
    let st = r.status();
    let passed = st.is_redirection() || (primary && st.is_success());
    if !passed {
        return Some(r);
    }
    if primary {
        *answer = Some(r);
    }
    None
}

/// `POST /ui/subject/resolve` (CSRF): the Subject screen's Resolve, over
/// the ticked reports.
pub async fn subject_resolve(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let Some(subject) = parse_subject_in(f.get("subject"), Some(f.get("convo"))) else {
        return refused("Not a DID or a record at-URI.");
    };
    let s = match super::layer::for_subject(&st.pool, &s, &subject).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    let picked = match picked(&st, &s, &subject, &f).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let open = match QueueAccess::for_caller(&st.pool, &s.did, s.role).await {
        Ok(access) => match open_reports(&st.pool, s.labeler_id, &access, &subject).await {
            Ok(o) => o,
            Err(e) => return Error::from(e).into_response(),
        },
        Err(e) => return Error::from(e).into_response(),
    };
    let ticked: Vec<i64> = f
        .all("report")
        .iter()
        .filter_map(|v| v.parse::<i64>().ok())
        .filter(|id| open.iter().any(|r| r.0 == *id))
        .collect();
    if ticked.is_empty() {
        return refused("Tick at least one open report to resolve.");
    }
    let mut answer = None;
    for (i, (o, fields)) in picked.into_iter().enumerate() {
        let primary = i == 0;
        let fields = if o.is_account() && !matches!(subject.kind(), SubjectKind::Account) {
            fields
                .with("subject", subject.did())
                .with("convo", "")
                .with("cid", "")
        } else {
            fields
        };
        tracing::info!(event = "ui_subject_resolve", outcome = o.value(), primary, reports = ticked.len(), by = %s.did);
        let r = if primary {
            let closing = Closing {
                subject: subject.clone(),
                ids: ticked.clone(),
                note: f.text("reporter_note"),
                // On to the next case when the form names where, else back
                // to the subject's screen.
                back: super::registry::advance_of(&f)
                    .unwrap_or_else(|| super::nav::subject_link(&subject)),
            };
            super::actions::emit_panel(&st, &s, &fields, Some(closing)).await
        } else {
            super::actions::emit_panel(&st, &s, &side_fields(fields), None).await
        };
        if let Some(r) = after(primary, r, &mut answer) {
            return r;
        }
    }
    answer.unwrap_or_else(|| refused("Pick an outcome."))
}
