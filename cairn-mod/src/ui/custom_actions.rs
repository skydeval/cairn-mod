//! Custom actions on the report screen: a team's own lists of steps
//! ([`crate::model::custom_actions`]), offered on the reports they fit,
//! previewed, and run in order by the server.
//!
//! - **The section** ([`section`]) lists the actions offered to this member
//!   on this report, each a link to its preview.
//! - **The preview** (`GET /ui/reports/{id}/custom-action?action=<id>`) says
//!   for every step whether it will run or be skipped and what it does, and
//!   checks everything that can be checked first. One failed check, and it
//!   offers no Run button. It writes nothing and shows nothing a post says.
//! - **The run** (`POST /ui/custom-actions/run`, CSRF) takes the preview's
//!   digest. If the action, the subject, the steps to skip or the member's
//!   own last work on the subject changed since, the preview is shown again
//!   and nothing runs; so a refreshed results page repeats nothing. One run
//!   at a time per member and report.
//!
//! **It gives nobody a permission.** The steps run as the member, through
//! the paths their own buttons use, with every check those make. Before each
//! step the member's grants on the report's labeler are read again (not the
//! session's labeler, which changes when they switch in another tab), and
//! the run ends when they are gone or signed out.
//!
//! Each step is its own transaction: what was done stays done. A failure
//! ends the run, unless the step is a tag or label that says
//! `continueOnError` and the failure was not a permission one. No step
//! starts after [`RUN_FOR`], or once the server is stopping.
//!
//! Actions run on account and record reports only, kryphocron posts among
//! them, since the report opened the post. Never on an Umbrae or chat report.

#![deny(clippy::wildcard_enum_match_arm)]

pub mod editor;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use tokio::time::Instant;

use super::actions::Fields;
use super::report::{posted_for, visible_report};
use super::reports::REPORTS_PATH;
use super::service::UiService;
use super::session::{self, Session};
use super::status::StatusView;
use super::verification::{Ext, VerificationUi};
use super::{UiState, no_store, page, render, signed_in};
use crate::auth::roles::{self, Grants, Permission};
use crate::error::{Error, XrpcError};
use crate::model::custom_actions::{
    self, CustomAction, Marks, Place, Reports, SETTING_KEY, State as Conditions, StepKind,
    condition_error,
};
use crate::model::events::{Event, EventType, mod_tool};
use crate::model::inbox::policies::name_to_key;
use crate::model::opened::{self, Reader};
use crate::model::queues::QueueAccess;
use crate::model::reports::action::{self, ReportActionSpec};
use crate::model::reports::closing::{Ahead, Current, Row};
use crate::model::reports::store::ReportRef;
use crate::model::reports::{ActivityType, ReportAction, ReportStatus, event_target, transition};
use crate::model::subject::{Subject, SubjectKind, sql};
use crate::model::{no_action, protected_tags, settings};
use crate::verification::record::DEFAULT_BADGE;
use crate::verification::write::GrantInput;
use crate::xrpc::emit_event::event_of;
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};
use crate::xrpc::report::close::{CloseRequest, close_reports_as};
use crate::xrpc::report::views::ReportRow;

/// The run's form target.
pub const RUN_PATH: &str = "/ui/custom-actions/run";
/// How long after its start a run still begins a step.
pub const RUN_FOR: Duration = Duration::from_secs(60);
/// The report ids a preview lists for one step; the rest are counted.
const IDS_SHOWN: usize = 20;

const CHANGED: &str = "Something changed since this preview was made: the action, the subject, or \
     your own last work on it. Nothing ran. Read the preview again before you run it.";

// ---------------------------------------------------------------------------
// What is offered
// ---------------------------------------------------------------------------

/// The labeler's custom actions; `Err` with the reason when what is stored
/// is not valid.
pub(super) async fn stored(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
) -> Result<Result<Vec<CustomAction>, String>, sqlx::Error> {
    Ok(
        match settings::instance_value(conn, labeler_id, service_did, SETTING_KEY).await? {
            None => Ok(Vec::new()),
            Some(v) => custom_actions::read(&v),
        },
    )
}

/// The report's subject as an action sees it.
struct Facts {
    subject: Subject,
    account: Subject,
    /// The record's version, when one is known.
    cid: Option<String>,
    collection: Option<String>,
    state: Conditions,
}

impl Facts {
    /// `None` for a subject no custom action runs on.
    async fn read(
        conn: &mut PgConnection,
        s: &Session,
        subject: Subject,
    ) -> Result<Option<Self>, sqlx::Error> {
        let (uri, collection) = match subject.kind() {
            SubjectKind::Account => (None, None),
            SubjectKind::Record(r) => (
                Some(format!("at://{}/{}", subject.did(), r.path())),
                Some(r.collection().to_owned()),
            ),
            SubjectKind::Message { .. } | SubjectKind::Convo { .. } | SubjectKind::Umbrae(_) => {
                return Ok(None);
            }
        };
        if !opened::may_read(&mut *conn, Reader::Member(&s.did), &subject).await? {
            return Ok(None);
        }
        let Ok(account) = Subject::account(subject.did()) else {
            return Ok(None);
        };
        let cid: Option<String> = match &uri {
            Some(uri) => {
                sqlx::query_scalar(
                    "SELECT coalesce(
                         (SELECT current_cid FROM subject_record_state WHERE uri = $1),
                         (SELECT cid FROM subject_snapshot WHERE uri = $1
                          ORDER BY observed_at DESC, id DESC LIMIT 1))",
                )
                .bind(uri)
                .fetch_one(&mut *conn)
                .await?
            }
            None => None,
        };
        let of_account = marks(conn, s.labeler_id, &account, None).await?;
        let of_subject = match uri {
            Some(_) => marks(conn, s.labeler_id, &subject, cid.as_deref()).await?,
            None => of_account.clone(),
        };
        Ok(Some(Self {
            subject,
            account,
            cid,
            collection,
            state: Conditions {
                subject: of_subject,
                account: of_account,
            },
        }))
    }

    /// Why `a` is not offered to `s` on report `r`.
    fn refusal(&self, s: &Session, r: &ReportRow, a: &CustomAction) -> Option<String> {
        let place = Place {
            role: s.role.token.token(),
            did: &s.did,
            queue_id: if r.queue_id > 0 {
                i64::from(r.queue_id)
            } else {
                custom_actions::UNMATCHED
            },
            report_type: &r.report_type,
            collection: self.collection.as_deref(),
        };
        if let Some(why) = a.unavailable(&place) {
            return Some(why.to_owned());
        }
        condition_error(&a.when, &self.state)
            .map(|why| format!("This custom action does not fit now: {why}."))
    }
}

/// `subject`'s tags, appeal mark and labels in force on labeler
/// `labeler_id`; a record's label of another version than `cid` is not one
/// of them.
async fn marks(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
    cid: Option<&str>,
) -> Result<Marks, sqlx::Error> {
    let key = subject.status_key().pred("");
    let row: Option<(Vec<String>, bool)> = key
        .bind(
            sqlx::query_as(&format!(
                "SELECT tags, coalesce(appealed, false) FROM moderation_subject_status
                 WHERE labeler_id = $1 AND {}",
                key.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(&mut *conn)
        .await?;
    let (tags, appealed) = row.unwrap_or_default();
    let on = crate::model::labels::keys::uri_sql("l", &subject.to_param());
    let labels = on
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT DISTINCT val FROM (
                     SELECT DISTINCT ON (l.src, l.cid, l.val) l.cid, l.val, l.neg, l.exp
                     FROM label l JOIN labeler_identity i ON i.did = l.src
                     WHERE i.labeler_id = $1 AND {}
                     ORDER BY l.src, l.cid, l.val, l.id DESC
                 ) latest
                 WHERE NOT neg AND (exp IS NULL OR {} > clock_timestamp())
                   AND cid IN ('', $2)
                 ORDER BY val",
                on.render(3),
                crate::model::labels::store::exp_time_sql("exp")
            ))
            .bind(labeler_id)
            .bind(cid.unwrap_or_default()),
        )
        .fetch_all(&mut *conn)
        .await?;
    Ok(Marks {
        tags,
        labels,
        appealed,
    })
}

/// One offered action.
struct Offer {
    name: String,
    help: String,
    href: String,
}

#[derive(Template)]
#[template(path = "custom_actions_section.html")]
struct SectionTemplate {
    offers: Vec<Offer>,
}

/// The report screen's section: the actions offered to `s` on report `r`, or
/// nothing when none is.
///
/// # Errors
///
/// A database error.
pub(super) async fn section(st: &UiState, s: &Session, r: &ReportRow) -> Result<String, Error> {
    let mut conn = st.pool.acquire().await?;
    // What is wrong with a stored setting is shown where it is edited.
    let Ok(actions) = stored(&mut conn, s.labeler_id, &st.service_did).await? else {
        return Ok(String::new());
    };
    if actions.is_empty() {
        return Ok(String::new());
    }
    let Some(facts) = Facts::read(&mut conn, s, r.key.to_subject()).await? else {
        return Ok(String::new());
    };
    let offers: Vec<Offer> = actions
        .into_iter()
        .filter(|a| facts.refusal(s, r, a).is_none())
        .map(|a| Offer {
            href: preview_link(r.id, &a.id),
            help: a.help_text.or(a.description).unwrap_or_default(),
            name: a.name,
        })
        .collect();
    if offers.is_empty() {
        return Ok(String::new());
    }
    SectionTemplate { offers }
        .render()
        .map_err(|_| XrpcError::internal().into())
}

fn preview_link(report: i64, action: &str) -> String {
    super::nav::href(
        format!("{REPORTS_PATH}/{report}/custom-action"),
        "action",
        action,
    )
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

/// What a step will do.
enum Op {
    Event(Box<Event>),
    Activity(ActivityRequest),
    Close(CloseRequest),
    Verify(Subject),
}

/// One step, worked out for this report.
struct Planned {
    id: String,
    title: String,
    lines: Vec<String>,
    /// Why it is skipped.
    skip: Option<String>,
    /// Why it can't run.
    problem: Option<String>,
    continue_on_error: bool,
    op: Op,
}

/// An action worked out for one member and report.
struct Plan {
    action: CustomAction,
    report: i64,
    subject: Subject,
    /// The subject carries the no-action tag.
    marked: bool,
    steps: Vec<Planned>,
    digest: String,
}

impl Plan {
    fn runs(&self) -> bool {
        self.steps.iter().all(|p| p.problem.is_none())
    }
}

fn hours(n: i64) -> String {
    format!("{n} hour{}", if n == 1 { "" } else { "s" })
}

/// `ids` as `access` may see them: a long list cut short, and of reports in
/// a queue the member may not open only that there are some.
async fn report_list(
    conn: &mut PgConnection,
    access: &QueueAccess,
    ids: &[i64],
) -> Result<String, sqlx::Error> {
    let seen: Vec<i64> = if access.hidden().is_empty() {
        ids.to_vec()
    } else {
        sqlx::query_scalar(
            "SELECT id FROM report WHERE id = ANY($1) AND NOT (queue_id = ANY($2)) ORDER BY id",
        )
        .bind(ids)
        .bind(access.hidden())
        .fetch_all(conn)
        .await?
    };
    let mut parts: Vec<String> = seen
        .iter()
        .take(IDS_SHOWN)
        .map(|i| format!("#{i}"))
        .collect();
    if seen.len() > IDS_SHOWN {
        parts.push(format!("{} more", seen.len() - IDS_SHOWN));
    }
    if seen.len() < ids.len() {
        parts.push("some in queues you can't open".to_owned());
    }
    Ok(parts.join(", "))
}

/// What a refusal says.
fn words(e: &XrpcError) -> String {
    let b = e.body();
    b.message.as_deref().unwrap_or(b.error.as_ref()).to_owned()
}

/// The name and the details of an event step.
fn describe(event: &Value, on: &str) -> (String, Vec<String>) {
    let list = |k: &str| {
        event[k]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut lines = Vec::new();
    let mut line = |label: &str, v: String| {
        if !v.is_empty() {
            lines.push(format!("{label}: {v}"));
        }
    };
    let kind = event["$type"]
        .as_str()
        .and_then(|t| t.split_once('#'))
        .map_or("", |(_, k)| k);
    let hours_of = event["durationInHours"].as_f64();
    #[allow(clippy::cast_possible_truncation)]
    let lasts = hours_of.map(|h| hours(h as i64));
    let title = match kind {
        "modEventTag" => {
            line("Add tags", list("add"));
            line("Remove tags", list("remove"));
            line("Lasts", lasts.unwrap_or_default());
            format!("Tag {on}")
        }
        "modEventLabel" => {
            line("Add labels", list("createLabelVals"));
            line("Remove labels", list("negateLabelVals"));
            line("Lasts", lasts.unwrap_or_default());
            format!("Label {on}")
        }
        "modEventTakedown" => {
            line(
                "Lasts",
                lasts.unwrap_or_else(|| "until someone reverses it".to_owned()),
            );
            line("Policies", list("policies"));
            line(
                "Severity",
                event["severityLevel"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            );
            line("Only at", list("targetServices"));
            #[allow(clippy::cast_possible_truncation)]
            let strikes = event["strikeCount"].as_f64().unwrap_or(0.0) as i64;
            line(
                "Strikes",
                format!(
                    "{strikes}, used as the action has them. No strike threshold is applied, so \
                     this takedown is no longer or shorter for the account's other strikes"
                ),
            );
            line(
                "Strikes expire",
                event["strikeExpiresAt"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            );
            format!("Take down {on}")
        }
        "modEventAcknowledge" => format!("Acknowledge {on}"),
        "modEventEscalate" => format!("Escalate {on}"),
        "modEventResolveAppeal" => format!("Resolve the appeal on {on}"),
        _ if event["sticky"] == true => format!("Add a pinned comment on {on}"),
        _ => format!("Comment on {on}"),
    };
    line(
        "Comment",
        event["comment"].as_str().unwrap_or_default().to_owned(),
    );
    (title, lines)
}

/// Works out an action's steps for one member and report.
struct Planner<'a> {
    st: &'a UiState,
    svc: &'a Arc<dyn UiService>,
    verification: Option<&'a VerificationUi>,
    s: &'a Session,
    r: &'a ReportRow,
    facts: &'a Facts,
    access: &'a QueueAccess,
}

impl Planner<'_> {
    fn on(&self, account: bool) -> (&Subject, String) {
        if account {
            let a = &self.facts.account;
            (a, format!("the account {}", a.did()))
        } else {
            let what = match self.facts.collection {
                None => "the account",
                Some(_) => "the reported record",
            };
            (&self.facts.subject, what.to_owned())
        }
    }

    /// The event of a step, with its `reportAction`.
    fn event(
        &self,
        account: bool,
        event: &Value,
        reports: Option<&Reports>,
        ahead: &Ahead,
    ) -> Result<Event, XrpcError> {
        let (subject, _) = self.on(account);
        let cid = self.facts.cid.clone().filter(|_| !account);
        let mut ev = event_of(event.clone(), subject.clone(), cid, &self.s.did)?;
        ev.labeler_id = self.s.labeler_id;
        ev.report_action = reports.map(|r| match r {
            Reports::Current { note } => ReportActionSpec {
                ids: vec![self.r.id],
                note: note.clone(),
                ..Default::default()
            },
            Reports::Matching {
                types,
                include_current,
                note,
            } => {
                let current = *include_current
                    && ahead.status() != ReportStatus::Closed
                    && types.contains(&self.r.report_type)
                    && *subject == self.facts.subject;
                ReportActionSpec {
                    ids: if current { vec![self.r.id] } else { Vec::new() },
                    types: types.clone(),
                    note: note.clone(),
                    ..Default::default()
                }
            }
        });
        Ok(ev)
    }

    /// Everything the event's own path would refuse that can be told now.
    async fn event_problem(
        &self,
        ev: &Event,
        reports: Option<&Reports>,
    ) -> Result<Option<String>, Error> {
        if let Err(e) = self.svc.check(self.s.role, ev.clone(), Vec::new()) {
            return Ok(Some(words(&e)));
        }
        if reports.is_some() {
            if let Err(e) = roles::require(Some(self.s.role), Permission::CasesTriage) {
                return Ok(Some(words(&e)));
            }
            // From a record's report, an account event may close it, not
            // escalate it.
            let closes = matches!(
                ev.kind,
                EventType::Label
                    | EventType::Takedown
                    | EventType::Acknowledge
                    | EventType::Comment
            );
            if matches!(reports, Some(Reports::Current { .. }))
                && ev.subject != self.facts.subject
                && !closes
            {
                return Ok(Some(
                    "This report is on a record, and this step escalates the account.".to_owned(),
                ));
            }
        }
        let mut conn = self.st.pool.acquire().await?;
        let did = &self.st.service_did;
        if let Err(e) = protected_tags::check(&mut conn, did, self.s.role, &self.s.did, ev).await {
            let x = e.to_xrpc();
            return if x.status().is_server_error() {
                Err(e)
            } else {
                Ok(Some(words(&x)))
            };
        }
        if ev.kind != EventType::Takedown {
            return Ok(None);
        }
        let severity = ev.severity_level.as_deref().filter(|v| !v.is_empty());
        if ev.policies.is_empty() {
            return Ok(severity.map(|_| "A severity level needs a policy.".to_owned()));
        }
        let known = settings::policy_list(&mut conn, self.s.labeler_id, did).await?;
        for p in &ev.policies {
            let Some(policy) = known.get(p).or_else(|| known.get(&name_to_key(p))) else {
                return Ok(Some(format!("There is no policy \"{p}\" on this labeler.")));
            };
            if let Some(v) = severity
                && policy["severityLevels"].get(v).is_none()
            {
                return Ok(Some(format!(
                    "The policy \"{p}\" has no severity level \"{v}\"."
                )));
            }
        }
        Ok(None)
    }

    /// What a step does to reports, as a line: `ids` will become `to`.
    /// `later`: one filed before the run is reached too.
    async fn reports_line(
        &self,
        ids: &[i64],
        to: ReportStatus,
        later: bool,
    ) -> Result<String, Error> {
        let mut conn = self.st.pool.acquire().await?;
        let list = report_list(&mut conn, self.access, ids).await?;
        let does = if to == ReportStatus::Closed {
            "Closes"
        } else {
            "Escalates"
        };
        Ok(match (ids.is_empty(), later) {
            (true, false) => format!("{does} no report"),
            (true, true) => {
                format!("{does} no report now, but any that fits and comes in before you press Run")
            }
            (false, false) => format!("{does} reports: {list}"),
            (false, true) => {
                format!(
                    "{does} reports: {list}, and any other that fits and comes in before you press Run"
                )
            }
        })
    }

    /// One step, after what the steps before it do to reports (`ahead`, which
    /// it adds to). A step to be skipped is described and not checked.
    async fn step(&self, step: &custom_actions::Step, ahead: &mut Ahead) -> Result<Planned, Error> {
        let skip = condition_error(&step.when, &self.facts.state);
        let run = skip.is_none();
        let mut problem = None;
        let mut go_on = false;
        let (title, lines, op) = match &step.kind {
            StepKind::Event {
                account,
                event,
                reports,
                continue_on_error,
            } => {
                go_on = *continue_on_error;
                let (title, mut lines) = describe(event, &self.on(*account).1);
                let ev = self.event(*account, event, reports.as_ref(), ahead);
                let ev = match ev {
                    Ok(ev) => ev,
                    Err(e) => {
                        problem = run.then(|| words(&e));
                        Event::new(EventType::Comment, self.facts.subject.clone(), &self.s.did)
                    }
                };
                if run && problem.is_none() {
                    problem = self.event_problem(&ev, reports.as_ref()).await?;
                }
                if let Some(r) = reports {
                    let note = match r {
                        Reports::Current { note } | Reports::Matching { note, .. } => note,
                    };
                    if run
                        && problem.is_none()
                        && let Some((to, _)) = event_target(ev.kind)
                    {
                        let reached = {
                            let mut conn = self.st.pool.acquire().await?;
                            action::reach(&mut conn, &ev, ahead).await?
                        };
                        match reached {
                            Ok(ids) => {
                                let later = matches!(r, Reports::Matching { .. });
                                lines.push(self.reports_line(&ids, to, later).await?);
                                ahead.after(&ids, to);
                            }
                            Err(_) if ahead.status() == ReportStatus::Closed => {
                                problem = Some(closed_words(ahead).to_owned());
                            }
                            Err(e) => problem = Some(words(&e)),
                        }
                    }
                    if let Some(n) = note {
                        lines.push(format!("Note to the reporter: {n}"));
                    }
                }
                (title, lines, Op::Event(Box::new(ev)))
            }
            StepKind::Activity {
                activity,
                internal_note,
                public_note,
            } => {
                problem = self.triage_problem(run);
                let kind = activity["$type"].as_str().unwrap_or_default();
                let activity = ActivityType::parse_caller(kind)?;
                if run && problem.is_none() {
                    match transition(ahead.status(), ReportAction::Activity(activity)) {
                        Ok(Some(t)) => ahead.after(&[self.r.id], t.to),
                        Ok(None) => {}
                        Err(_) if ahead.status() == ReportStatus::Closed => {
                            problem = Some(closed_words(ahead).to_owned());
                        }
                        Err(e) => problem = Some(words(&e.to_xrpc())),
                    }
                }
                let title = match activity {
                    ActivityType::Close => "Close this report with no action",
                    ActivityType::Reopen => "Open this report again",
                    ActivityType::Escalation => "Escalate this report",
                    ActivityType::Queue
                    | ActivityType::Assignment
                    | ActivityType::Note
                    | ActivityType::Unassignment => "Add a note to this report",
                };
                let mut lines = Vec::new();
                if let Some(n) = internal_note {
                    lines.push(format!("Note for the team: {n}"));
                }
                if let Some(n) = public_note {
                    lines.push(format!("Note to the reporter: {n}"));
                }
                let op = Op::Activity(ActivityRequest {
                    report: ReportRef::Id(self.r.id),
                    activity,
                    internal_note: internal_note.clone(),
                    public_note: public_note.clone(),
                    is_automated: false,
                    meta: None,
                });
                (title.to_owned(), lines, op)
            }
            StepKind::CloseReports {
                account,
                types,
                internal_note,
            } => {
                problem = self.triage_problem(run);
                let (subject, on) = self.on(*account);
                let req = CloseRequest {
                    key: subject.report_key(),
                    include_all_owned: false,
                    report_id: None,
                    action_event_id: None,
                    report_types: types.clone(),
                    excluded_report_types: Vec::new(),
                    internal_note: internal_note.clone(),
                    is_automated: false,
                    meta: None,
                };
                let mut lines = vec![format!("Types: {}", types.join(", "))];
                if run {
                    let ids = {
                        let mut conn = self.st.pool.acquire().await?;
                        req.reach(&mut conn, self.s.labeler_id, ahead).await?
                    };
                    let to = ReportStatus::Closed;
                    lines.push(self.reports_line(&ids, to, true).await?);
                    ahead.after(&ids, to);
                }
                if let Some(n) = internal_note {
                    lines.push(format!("Note for the team: {n}"));
                }
                (
                    format!("Close open reports on {on} with no action"),
                    lines,
                    Op::Close(req),
                )
            }
            StepKind::Verify => {
                if run
                    && let Err(e) =
                        verifiable(self.verification, self.s.role, &self.facts.account).await
                {
                    problem = Some(words(&e));
                }
                (
                    format!("Verify {}", self.on(true).1),
                    Vec::new(),
                    Op::Verify(self.facts.account.clone()),
                )
            }
        };
        Ok(Planned {
            id: step.id.clone(),
            title,
            lines,
            skip,
            problem,
            continue_on_error: go_on,
            op,
        })
    }

    fn triage_problem(&self, run: bool) -> Option<String> {
        roles::require(Some(self.s.role), Permission::CasesTriage)
            .err()
            .filter(|_| run)
            .map(|e| words(&e))
    }
}

/// Why a step can't act on the report, which is closed by then.
fn closed_words(ahead: &Ahead) -> &'static str {
    if ahead.was_closed() {
        "This report is closed."
    } else {
        "A step before this one closes the report, so this step would fail."
    }
}

/// The verifier and the current profile a grant of `account` needs.
async fn verifiable(
    ui: Option<&VerificationUi>,
    role: Grants,
    account: &Subject,
) -> Result<(Arc<crate::verification::Verifier>, GrantInput), XrpcError> {
    roles::require(Some(role), Permission::VerificationManage)?;
    let refuse = |m: &'static str| XrpcError::invalid_request(m);
    let (Some(ui), Some(verifier)) = (ui, ui.and_then(|v| v.verifier.current())) else {
        return Err(refuse(
            "No verifier is set up. Set one up in Configure, Verification.",
        ));
    };
    let Some(p) = ui.profiles.current(account.did()).await else {
        return Err(refuse("The account's profile can't be read now."));
    };
    let handle = p
        .handle
        .filter(|h| !h.is_empty() && h != super::handles::INVALID)
        .ok_or_else(|| refuse("The account has no valid handle."))?;
    Ok((
        verifier,
        GrantInput {
            subject: account.did().to_owned(),
            handle,
            display_name: p.display_name,
            created_at: None,
        },
    ))
}

/// What the preview showed: the action, the steps to skip, the subject and
/// its version, and the member's own latest work on it.
async fn digest(
    conn: &mut PgConnection,
    s: &Session,
    r: &ReportRow,
    facts: &Facts,
    a: &CustomAction,
    steps: &[Planned],
) -> Result<String, sqlx::Error> {
    let mut last = Vec::new();
    for subject in [&facts.subject, &facts.account] {
        let on = sql::events_by_param_sql("", subject);
        let id: Option<i64> = on
            .bind(
                sqlx::query_scalar(&format!(
                    "SELECT max(id) FROM moderation_event
                     WHERE labeler_id = $1 AND created_by = $2 AND {}",
                    on.render(3)
                ))
                .bind(s.labeler_id)
                .bind(&s.did),
            )
            .fetch_one(&mut *conn)
            .await?;
        last.push(id);
    }
    let activity: Option<i64> = sqlx::query_scalar(
        "SELECT max(id) FROM report_activity WHERE report_id = $1 AND created_by = $2",
    )
    .bind(r.id)
    .bind(&s.did)
    .fetch_one(&mut *conn)
    .await?;
    let skips: Vec<bool> = steps.iter().map(|p| p.skip.is_some()).collect();
    let v = json!([
        a.raw,
        skips,
        facts.subject.to_param(),
        facts.cid,
        last,
        activity
    ]);
    Ok(hex::encode(Sha256::digest(v.to_string().as_bytes())))
}

fn refused(status: StatusCode, msg: &str) -> Response {
    no_store(page(status, "refused", msg))
}

/// Report `r` before the first step.
async fn ahead_of(pool: &sqlx::PgPool, r: &ReportRow) -> Result<Ahead, sqlx::Error> {
    let claimed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM moderator_assignment WHERE report_id = $1 AND end_at IS NULL)",
    )
    .bind(r.id)
    .fetch_one(pool)
    .await?;
    Ok(Ahead::new(Current {
        row: Row {
            id: r.id,
            status: r.status.clone(),
            report_type: r.report_type.clone(),
            closure_pending: false,
        },
        key: r.key.clone(),
        claimed,
    }))
}

/// Action `action` worked out for `s` on report `r`, or the refusal.
async fn plan(
    st: &UiState,
    ext: &Ext,
    s: &Session,
    r: &ReportRow,
    action: &str,
) -> Result<Plan, Response> {
    let failed = |e: Error| e.into_response();
    let db = |e: sqlx::Error| Error::from(e).into_response();
    let Some(svc) = &st.service else {
        return Err(refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Events cannot be written here.",
        ));
    };
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let facts = Facts::read(&mut conn, s, r.key.to_subject())
        .await
        .map_err(db)?;
    let Some(facts) = facts else {
        return Err(refused(
            StatusCode::BAD_REQUEST,
            "Custom actions run on reports of accounts and records only.",
        ));
    };
    let actions = stored(&mut conn, s.labeler_id, &st.service_did)
        .await
        .map_err(db)?
        .map_err(|_| {
            refused(
                StatusCode::BAD_REQUEST,
                "This labeler's custom actions are not valid, so none runs. Configure, Custom \
                 actions says what is wrong.",
            )
        })?;
    drop(conn);
    let Some(a) = actions.into_iter().find(|a| a.id == action) else {
        return Err(refused(
            StatusCode::NOT_FOUND,
            "There is no such custom action on this labeler.",
        ));
    };
    if let Some(why) = facts.refusal(s, r, &a) {
        return Err(refused(StatusCode::BAD_REQUEST, &why));
    }
    let access = QueueAccess::for_caller(&st.pool, &s.did, s.role)
        .await
        .map_err(db)?;
    let mut ahead = ahead_of(&st.pool, r).await.map_err(db)?;
    let planner = Planner {
        st,
        svc,
        verification: ext.as_ref().map(|e| &***e),
        s,
        r,
        facts: &facts,
        access: &access,
    };
    let mut steps = Vec::new();
    for step in &a.steps {
        steps.push(planner.step(step, &mut ahead).await.map_err(failed)?);
    }
    let mut conn = st.pool.acquire().await.map_err(db)?;
    let digest = digest(&mut conn, s, r, &facts, &a, &steps)
        .await
        .map_err(db)?;
    let rows = no_action::labeler_rows(&mut *conn, s.labeler_id, &s.did)
        .await
        .map_err(db)?;
    let marked = no_action::marked(&mut *conn, &rows, &[&facts.subject])
        .await
        .map_err(db)?
        .contains(&true);
    Ok(Plan {
        action: a,
        report: r.id,
        subject: facts.subject,
        marked,
        steps,
        digest,
    })
}

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

/// One step on the page.
struct StepView {
    id: String,
    title: String,
    lines: Vec<String>,
    /// Its state, in words.
    state: &'static str,
    /// The pill's tone.
    tone: &'static str,
    /// Why, or what came of it.
    note: String,
}

#[derive(Template)]
#[template(path = "custom_action.html")]
struct PageTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    name: &'a str,
    help: &'a str,
    id: &'a str,
    report: i64,
    report_href: String,
    /// The subject, and the link to its screen.
    subject: String,
    subject_href: String,
    /// A banner, or empty.
    notice: &'a str,
    /// The no-action warning, or empty.
    warning: &'a str,
    /// After a run: what came of it.
    summary: &'a str,
    /// The run's history, or empty.
    batch_href: String,
    /// The preview may be run.
    runs: bool,
    digest: &'a str,
    run_path: &'static str,
    steps: Vec<StepView>,
}

/// What a finished run shows above its steps.
struct Finished {
    summary: String,
    batch_href: String,
}

async fn show(
    st: &UiState,
    s: &Session,
    p: &Plan,
    code: StatusCode,
    notice: &str,
    steps: Vec<StepView>,
    finished: Option<&Finished>,
) -> Response {
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        code,
        &PageTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            name: &p.action.name,
            help: p
                .action
                .help_text
                .as_deref()
                .or(p.action.description.as_deref())
                .unwrap_or_default(),
            id: &p.action.id,
            report: p.report,
            report_href: format!("{REPORTS_PATH}/{}", p.report),
            subject: p.subject.to_param(),
            subject_href: super::nav::subject_link(&p.subject),
            notice,
            warning: if p.marked { no_action::WARNING } else { "" },
            summary: finished.map_or("", |f| &f.summary),
            batch_href: finished.map(|f| f.batch_href.clone()).unwrap_or_default(),
            runs: finished.is_none() && p.runs(),
            digest: &p.digest,
            run_path: RUN_PATH,
            steps,
        },
    ))
}

async fn show_preview(
    st: &UiState,
    s: &Session,
    p: &Plan,
    code: StatusCode,
    notice: &str,
) -> Response {
    let steps = p
        .steps
        .iter()
        .map(|x| {
            let (state, tone, note) = match (&x.problem, &x.skip) {
                (Some(why), _) => ("Can't run", "red", why.clone()),
                (None, Some(why)) => ("Will skip", "", format!("Skipped because {why}.")),
                (None, None) => ("Will run", "fine", String::new()),
            };
            StepView {
                id: x.id.clone(),
                title: x.title.clone(),
                lines: x.lines.clone(),
                state,
                tone,
                note,
            }
        })
        .collect();
    show(st, s, p, code, notice, steps, None).await
}

/// The preview's query.
#[derive(Debug, Deserialize)]
pub struct PreviewQuery {
    #[serde(default)]
    action: String,
}

fn report_not_found(id: i64) -> Response {
    refused(
        StatusCode::BAD_REQUEST,
        &format!("NotFound: Report not found: {id}"),
    )
}

/// `GET /ui/reports/{id}/custom-action?action=<id>`.
pub async fn preview(
    State(st): State<UiState>,
    ext: Ext,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<PreviewQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let s = match super::layer::for_report(&st.pool, &s, id).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    let r = match visible_report(&st.pool, &s, id).await {
        Ok(Some((r, _))) => r,
        Ok(None) => return report_not_found(id),
        Err(e) => return e.into_response(),
    };
    match plan(&st, &ext, &s, &r, &q.action).await {
        Ok(p) => show_preview(&st, &s, &p, StatusCode::OK, "").await,
        Err(r) => r,
    }
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

/// How a step ended.
enum Ended {
    Done(String),
    Failed(String),
    Skipped(String),
    NotRun(String),
}

/// One run.
struct Run {
    st: UiState,
    svc: Arc<dyn UiService>,
    verification: Option<Arc<VerificationUi>>,
    s: Session,
    report: i64,
    action: String,
    batch: String,
    until: Instant,
}

/// A run's id: `custom-action:<action>:<ms>-<uuid>`.
fn batch_id(action: &str) -> String {
    let mut b = proto_blue::crypto::random_bytes(16);
    // A version 4 UUID.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(&b);
    format!(
        "custom-action:{action}:{}-{}-{}-{}-{}-{}",
        Utc::now().timestamp_millis(),
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

impl Run {
    /// The tool's name and meta for step `step`.
    fn tool(&self, step: &str) -> (String, Map<String, Value>) {
        let mut meta = Map::new();
        for (k, v) in [
            ("batchId", self.batch.as_str()),
            ("workflowId", &self.action),
            ("stepId", step),
            ("operationId", step),
        ] {
            meta.insert(k.to_owned(), v.into());
        }
        meta.insert("reportId".to_owned(), self.report.into());
        (format!("cairn-ui/custom-action/{}", self.action), meta)
    }

    /// [`Self::tool`]'s meta as an activity carries it.
    fn meta(&self, step: &str) -> Map<String, Value> {
        let (name, mut meta) = self.tool(step);
        meta.insert("source".to_owned(), name.into());
        meta
    }

    /// The member's grants for the next step; `Err` with the reason when no
    /// further step starts.
    async fn grants(&self) -> Result<Grants, String> {
        if self.svc.stop().is_stopping() {
            return Err("The server is stopping.".to_owned());
        }
        if Instant::now() >= self.until {
            return Err(format!(
                "The run took longer than {} seconds.",
                RUN_FOR.as_secs()
            ));
        }
        let read = async {
            if !session::alive(&self.st.pool, &self.s).await? {
                return Ok(Err("You signed out."));
            }
            let mut conn = self.st.pool.acquire().await?;
            let g = roles::grants_on(&mut conn, &self.s.did, self.s.labeler_id).await?;
            Ok::<_, sqlx::Error>(g.ok_or("You no longer have a role on this labeler."))
        };
        match read.await {
            Ok(g) => g.map_err(str::to_owned),
            Err(e) => {
                tracing::error!(event = "ui_custom_action_grants_failed", error = %e);
                Err("Your role could not be read again.".to_owned())
            }
        }
    }

    /// Step `p` with `role`; what it did.
    async fn step(&self, p: &Planned, role: Grants) -> Result<String, XrpcError> {
        let triage = || roles::require(Some(role), Permission::CasesTriage);
        let (pool, labeler, did) = (&self.st.pool, self.s.labeler_id, &self.s.did);
        match &p.op {
            Op::Event(ev) => {
                if ev.report_action.is_some() {
                    triage()?;
                }
                let mut ev = ev.clone();
                let (name, meta) = self.tool(&p.id);
                let tool = mod_tool::parse(&json!({"name": name, "meta": meta}))?;
                ev.mod_tool = Some(tool.into_bytes());
                let id = self.svc.emit(role, *ev, Vec::new()).await?;
                Ok(format!("Event #{id}."))
            }
            Op::Activity(req) => {
                triage()?;
                let mut req = req.clone();
                req.meta = Some(self.meta(&p.id));
                create_activity_as(pool, labeler, &req, did).await?;
                Ok("Written on the report.".to_owned())
            }
            Op::Close(req) => {
                triage()?;
                let mut req = req.clone();
                req.meta = Some(self.meta(&p.id));
                let ids = close_reports_as(pool, labeler, &req, did).await?;
                if ids.is_empty() {
                    return Ok("No open report matched.".to_owned());
                }
                // They are closed: a failure to name them is not the step's.
                let list = async {
                    let access = QueueAccess::for_caller(pool, did, role).await?;
                    report_list(&mut *pool.acquire().await?, &access, &ids).await
                };
                Ok(list.await.map_or_else(
                    |_| "Closed the reports.".to_owned(),
                    |list| format!("Closed reports: {list}."),
                ))
            }
            Op::Verify(account) => {
                let (v, item) = verifiable(self.verification.as_deref(), role, account).await?;
                let done = v
                    .award(did, labeler, DEFAULT_BADGE, std::slice::from_ref(&item))
                    .await
                    .map_err(|e| e.to_xrpc())?;
                if !done.granted.is_empty() {
                    return Ok("Verified.".to_owned());
                }
                if !done.skipped.is_empty() {
                    return Ok("It was verified already; nothing was written.".to_owned());
                }
                let why = done
                    .failed
                    .first()
                    .map_or("The verification was not written.", |(_, w)| w.as_str());
                Err(XrpcError::invalid_request(why.to_owned()))
            }
        }
    }

    /// Every step in order.
    async fn go(&self, steps: &[Planned]) -> Vec<Ended> {
        let mut out = Vec::new();
        let mut over: Option<String> = None;
        for p in steps {
            if let Some(why) = &p.skip {
                out.push(Ended::Skipped(format!("Skipped because {why}.")));
                continue;
            }
            if let Some(why) = &over {
                out.push(Ended::NotRun(why.clone()));
                continue;
            }
            let role = match self.grants().await {
                Ok(g) => g,
                Err(why) => {
                    out.push(Ended::NotRun(why.clone()));
                    over = Some(why);
                    continue;
                }
            };
            match self.step(p, role).await {
                Ok(done) => out.push(Ended::Done(done)),
                Err(e) => {
                    let denied =
                        [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN].contains(&e.status());
                    if denied || !p.continue_on_error {
                        over = Some("A step before it failed.".to_owned());
                    }
                    out.push(Ended::Failed(words(&e)));
                }
            }
        }
        out
    }
}

/// `POST /ui/custom-actions/run` (CSRF): `report`, `action` and the
/// preview's `digest`.
pub async fn run(State(st): State<UiState>, ext: Ext, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(id) = Fields::parse(&body).get("report").parse::<i64>() else {
        return refused(StatusCode::BAD_REQUEST, "The form names no report.");
    };
    let (s, f) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let r = match visible_report(&st.pool, &s, id).await {
        Ok(Some((r, _))) => r,
        Ok(None) => return report_not_found(id),
        Err(e) => return e.into_response(),
    };
    // Taken before the digest is compared, so a second press waits for
    // nothing and finds what the first one wrote.
    let Some(running) = st.refresh_gate.start(&format!("{} {id}", s.did)) else {
        return refused(
            StatusCode::CONFLICT,
            "You are already running a custom action on this report. Wait for it to finish, then \
             open the report again.",
        );
    };
    let p = match plan(&st, &ext, &s, &r, f.get("action")).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if p.digest != f.get("digest") {
        return show_preview(&st, &s, &p, StatusCode::CONFLICT, CHANGED).await;
    }
    if !p.runs() {
        return show_preview(&st, &s, &p, StatusCode::CONFLICT, "Nothing ran.").await;
    }
    let Some(svc) = st.service.clone() else {
        return refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Events cannot be written here.",
        );
    };
    let stop = svc.stop();
    if let Err(e) = stop.refuse() {
        return super::report::refusal(&e);
    }
    let run = Run {
        st: st.clone(),
        svc,
        verification: ext.map(|e| e.0),
        s: s.clone(),
        report: id,
        action: p.action.id.clone(),
        batch: batch_id(&p.action.id),
        until: Instant::now() + RUN_FOR,
    };
    // In a task of its own, so that closing the page does not cut it short.
    let done = stop
        .spawn(async move {
            let _running = running;
            let ended = run.go(&p.steps).await;
            let count = |f: fn(&Ended) -> bool| ended.iter().filter(|e| f(e)).count();
            let failed = count(|e| matches!(e, Ended::Failed(_)));
            let not_run = count(|e| matches!(e, Ended::NotRun(_)));
            tracing::info!(
                event = "ui_custom_action_run",
                action = %run.action,
                did = %run.s.did,
                report = run.report,
                done = count(|e| matches!(e, Ended::Done(_))),
                failed,
                skipped = count(|e| matches!(e, Ended::Skipped(_))),
                not_run,
            );
            (p, run.batch, ended, failed, not_run)
        })
        .await;
    let Ok((p, batch, ended, failed, not_run)) = done else {
        return XrpcError::internal().into_response();
    };
    let summary = match (failed, not_run) {
        (0, 0) => "Finished. Every step that was to run is done.",
        (_, 0) => "Finished with errors. The steps marked Done were not undone.",
        _ => "Stopped before the end. The steps marked Done were not undone.",
    };
    let wrote = p
        .steps
        .iter()
        .zip(&ended)
        .any(|(p, e)| matches!((&p.op, e), (Op::Event(_), Ended::Done(_))));
    let finished = Finished {
        summary: summary.to_owned(),
        batch_href: if wrote {
            format!("{}/{batch}", super::activity::BATCH_PATH)
        } else {
            String::new()
        },
    };
    let steps = p
        .steps
        .iter()
        .zip(ended)
        .map(|(x, e)| {
            let (state, tone, note) = match e {
                Ended::Done(n) => ("Done", "fine", n),
                Ended::Failed(n) => ("Failed", "red", n),
                Ended::Skipped(n) => ("Skipped", "", n),
                Ended::NotRun(n) => ("Not run", "", n),
            };
            StepView {
                id: x.id.clone(),
                title: x.title.clone(),
                lines: Vec::new(),
                state,
                tone,
                note,
            }
        })
        .collect();
    show(&st, &s, &p, StatusCode::OK, "", steps, Some(&finished)).await
}
