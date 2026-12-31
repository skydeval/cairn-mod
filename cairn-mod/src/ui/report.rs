//! The report detail screen, over
//! the same service layer as the report XRPC methods.
//!
//! `GET /ui/reports/{id}`, every role; a report in a queue hidden from the
//! member by strict access is "not found", as `getReport` answers. The
//! screen shows:
//!
//! - **header badges**: reason, status, priority,
//!   muted, automated, queue; the reporter and the reporter's comment;
//! - **the subject panel**: the subject screen's panels
//!   ([`super::subject::SubjectPanelTemplate`], refreshed as there) and its
//!   Context section, unchanged. A report opens the kryphocron or Umbrae
//!   post it names and the posts above it ([`crate::model::opened`]); the
//!   thread shown is the one this report opened. Strict access never decides
//!   it;
//! - **claim / unclaim**: a permanent claim for oneself (an admin may pick
//!   an active member), `report.assignModerator`'s checks and transaction;
//!   unclaim on any active permanent claim, anyone's
//!   (`report.unassignModerator`); a claim by a DID that is no longer an
//!   active member is marked "claimed by a former member";
//! - **viewers**: other members' active temporary claims, polled every 30 s
//!   (`GET …/viewers`). Once the page has loaded, an htmx `POST …/view`
//!   with the CSRF token makes the viewer's own temporary claim (never the
//!   `GET`); any failure of it shows nothing;
//! - **the activity timeline** (`listActivities`, newest first) with an
//!   internal-note and a public-note form (`noteActivity`), and Escalate
//!   (open or assigned) and Re-open (closed only), each with
//!   an optional internal note (`createActivity`);
//! - **the action form and No-action** for `open`, `assigned` and
//!   `escalated` reports ([`super::report_actions`]), with the notice a
//!   redirect after them names by code ([`notice_text`]);
//! - **reassign queue** (`reassignQueue`; the member's visible live enabled
//!   queues, or Unmatched), offered while the report is not closed;
//! - **previous and next** report in the list the member came from (the
//!   list's filters ride on the query string);
//! - **the Post card** at the top: the subject as a client shows it
//!   ([`super::preview`]), a kryphocron post decoded, with the posts it replies
//!   to above it and the reported version when it was edited since;
//! - **a card layout**: each top-level card (Post, Summary, Actions, Claim,
//!   Activity, Reassign, Subject details) is dragged by its handle into the
//!   order the member prefers, saved per member ([`super::layout`];
//!   `POST …/layout`, `POST …/layout/reset`). The action and activity forms
//!   sit in closed drawers (`details.drawer`, each with a stable id that
//!   the live script keeps open across a swap).
//!
//! **Note warnings.** On a kryphocron post's report, whose content the
//! screen shows decoded, the internal-note inputs and the routing comment
//! carry [`NOTE_WARNING`] and the public-note input [`PUBLIC_NOTE_WARNING`].
//! No filter.
//!
//! **Permissions.** Every write to the ticket (claims, the viewer's own
//! included, notes, Escalate, Re-open, No-action, reassign) needs
//! `cases.triage`, as its XRPC method does; without it the screen is read
//! only but for the action form, whose events have their own checks.
//!
//! Every state-changing form carries the CSRF token; a written change
//! redirects back to the screen, a refusal answers its status with the
//! service layer's error name and message.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sqlx::PgPool;

use super::actions::{ActionPanel, ActionPanelTemplate, Fields};
use super::report_actions::{
    ReportForm, actionable, default_report_types, no_action_scope, queue_types,
};
use super::reports::{
    REPORTS_PATH, ReportsForm, active_members, queue_label, queue_names, visible_queues,
};
use super::screens::{failed, href, when};
use super::session::Session;
use super::status::StatusView;
use super::subject::{SubjectPanelTemplate, TRIGGER_OPEN, refresh_url, view_for};
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::Permission;
use crate::error::{Error, XrpcError};
use crate::model::opened::{self, Reader};
use crate::model::queues::QueueAccess;
use crate::model::reports::store::ReportRef;
use crate::model::reports::{ActivityType, ReportStatus, check_no_nul};
use crate::model::subject::SubjectKind;
use crate::xrpc::moderation::{Params, cursor};
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as, list_activity_rows};
use crate::xrpc::report::claims::{check_claim, claim_as, unclaim_as};
use crate::xrpc::report::moves::reassign_as;
use crate::xrpc::report::reads::query_report_rows;
use crate::xrpc::report::views::{ActivityRow, ReportRow, report_by_id};

/// The note warning on internal notes and routing comments on a
/// kryphocron post's report, word for word.
pub const NOTE_WARNING: &str = "Stored and visible to all team members, triage included.";
/// The public-note and note-to-the-reporter warning, word for word.
pub const PUBLIC_NOTE_WARNING: &str = "Stored and visible to all team members, triage included. \
     The reporter may be shown this note; do not quote kryphocron content.";
/// The claim mark for a DID that is no longer an active member.
pub const CLAIMED_BY_FORMER: &str = "claimed by a former member";
/// The viewers line's poll, as the stock UI's interval.
pub const VIEWERS_TRIGGER: &str = "every 30s";
/// Activities the timeline shows per page.
pub const ACTIVITY_PAGE: i64 = 50;

/// The detail's query: the list's filters (for previous and next) and the
/// timeline's page cursor.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DetailQuery {
    /// The list's filters.
    #[serde(flatten)]
    pub list: ReportsForm,
    /// The activity timeline's cursor.
    pub activities: String,
    /// A notice code after an action or No-action ([`notice_text`]).
    pub notice: String,
    /// The number of reports No-action closed.
    pub closed: String,
}

/// One activity on the timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityLine {
    /// The activity id.
    pub id: i64,
    /// When.
    pub at: String,
    /// The short type (`note`, `close`, …).
    pub kind: String,
    /// "open → closed", or empty for a note.
    pub change: String,
    /// The creator.
    pub by: String,
    /// Automated.
    pub automated: bool,
    /// The internal note, or empty.
    pub internal_note: String,
    /// The public note, or empty.
    pub public_note: String,
    /// The meta as JSON, or empty.
    pub meta: String,
}

/// A member an admin may claim the report for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberOption {
    /// The DID.
    pub did: String,
    /// The handle, or empty.
    pub handle: String,
}

/// A queue the report may be moved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveOption {
    /// The id (`-1`: Unmatched).
    pub id: i32,
    /// The name.
    pub name: String,
}

/// What the report screen offers on a report by its status; plain data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Offers {
    /// The action form, Resolve and No-action (open, assigned, escalated).
    pub actionable: bool,
    /// Escalate (open or assigned).
    pub can_escalate: bool,
    /// Re-open (closed).
    pub can_reopen: bool,
    /// Reassign (not closed).
    pub can_move: bool,
}

impl Offers {
    /// The offers on a report of `status`.
    pub fn of_status(status: &str) -> Self {
        let s = ReportStatus::parse(status);
        Self {
            actionable: actionable(status),
            can_escalate: matches!(s, Some(ReportStatus::Open | ReportStatus::Assigned)),
            can_reopen: s == Some(ReportStatus::Closed),
            can_move: s != Some(ReportStatus::Closed),
        }
    }

    /// The offers on `r`.
    pub fn of(r: &ReportRow) -> Self {
        Self::of_status(&r.status)
    }
}

/// Everything the detail shows; plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportDetail {
    /// The report id.
    pub id: i64,
    /// The status.
    pub status: String,
    /// The reason token.
    pub reason: String,
    /// The priority.
    pub priority: String,
    /// Muted at creation.
    pub muted: bool,
    /// From automated tooling.
    pub automated: bool,
    /// The queue as a row shows it.
    pub queue: String,
    /// The reporter.
    pub reporter: String,
    /// The reporter's comment, or empty.
    pub comment: String,
    /// The moment of the video a report points at.
    pub moment: Option<super::moment::Moment>,
    /// The DID or at-URI.
    pub subject: String,
    /// When reported.
    pub created: String,
    /// Last updated.
    pub updated: String,
    /// The note sent with a linked action, or empty.
    pub action_note: String,
    /// The linked action event ids.
    pub actions: Vec<i64>,
    /// The active permanent claim's DID, or empty.
    pub claimed_by: String,
    /// That DID is no longer an active member.
    pub claimed_by_former: bool,
    /// The member is an admin (the claim's member select).
    pub admin: bool,
    /// The members an admin may claim for.
    pub members: Vec<MemberOption>,
    /// The other members' active temporary claims.
    pub viewers: Vec<String>,
    /// The member's role holds `cases.triage`: without it no form that
    /// writes to the ticket is offered.
    pub can_triage: bool,
    /// Escalate is offered.
    pub can_escalate: bool,
    /// Re-open is offered.
    pub can_reopen: bool,
    /// Reassign is offered (not closed).
    pub can_move: bool,
    /// The queues it may move to.
    pub moves: Vec<MoveOption>,
    /// The timeline, newest first.
    pub activities: Vec<ActivityLine>,
    /// The timeline's next page, or empty.
    pub older: String,
    /// [`NOTE_WARNING`] on a kryphocron post's report, or empty.
    pub note_warning: String,
    /// [`PUBLIC_NOTE_WARNING`] on a kryphocron post's report, or empty.
    pub public_warning: String,
    /// The previous report in the list, or empty.
    pub prev: String,
    /// The next report in the list, or empty.
    pub next: String,
    /// The list's link.
    pub list: String,
    /// The list's filters as a query string (carried by every form).
    pub back: String,
    /// The CSRF token.
    pub csrf: String,
    /// The action form and No-action are offered (open, assigned,
    /// escalated).
    pub actionable: bool,
    /// No-action's default scope (`this` or `types`).
    pub no_action_scope: &'static str,
    /// The default report types, comma-separated.
    pub types: String,
    /// The version a record event names, or empty (none is known, or the
    /// post is closed).
    pub cid: String,
    /// The notice after an action or No-action, or empty.
    pub notice: String,
    /// The "What the reporter sees" line ([`reporter_sees`]).
    pub sees: String,
}

/// The "What the reporter sees" line, from the reporter-status
/// derivations: the reporter's `pending`/`resolved` and, resolved,
/// the `resolution` outcome and public action; for an appeal report, what
/// the author sees when it is the subject's current ticket, else that it is
/// an earlier one; for an appeal filed by someone other than the author
/// (a moderator's `emitEvent` appeal), where its notification goes. No note
/// text is read.
///
/// # Errors
///
/// A database error.
pub async fn reporter_sees(
    pool: &PgPool,
    labeler_id: i64,
    src: &str,
    r: &ReportRow,
) -> Result<String, Error> {
    use crate::model::inbox::appeal::{closing_activity, outcome_of, ticket};
    if crate::model::reports::is_appeal(&r.report_type) {
        let mut c = pool.acquire().await?;
        let current = ticket(&mut c, labeler_id, &r.key).await?;
        let mut line = match current {
            Some(t) if t.id == r.id && t.is_closed() => {
                let outcome = match closing_activity(&mut c, t.id).await? {
                    Some((_, meta)) => outcome_of(&mut c, &t, meta.as_ref()).await?,
                    None => None,
                };
                format!(
                    "What the author sees: resolved ({}).",
                    outcome.map_or("unknown", |o| o.as_str())
                )
            }
            Some(t) if t.id == r.id => "What the author sees: pending.".to_owned(),
            _ => "An earlier appeal ticket, not the subject's current one; the author's inbox \
                  shows the current ticket."
                .to_owned(),
        };
        if r.reporter_did != r.key.did() {
            line.push_str(&format!(
                " Its notification goes to the filing moderator, {}.",
                r.reporter_did
            ));
        }
        return Ok(line);
    }
    let p = Params::from_pairs(vec![("id".to_owned(), r.id.to_string())]);
    let v = match crate::xrpc::inbox::reports::get(pool, labeler_id, src, &r.reporter_did, &p).await
    {
        Ok(v) => v,
        Err(Error::Xrpc(_)) => {
            return Ok("The reporter's inbox does not list this report.".to_owned());
        }
        Err(e) => return Err(e),
    };
    let Some(res) = v.get("resolution") else {
        return Ok(format!(
            "What the reporter sees: {}.",
            v["report"]["status"].as_str().unwrap_or("pending")
        ));
    };
    let mut line = format!(
        "What the reporter sees: resolved, {}",
        res["outcome"].as_str().unwrap_or("other")
    );
    if let Some(a) = res["actionTaken"].as_str() {
        line.push_str(&format!(" ({a}"));
        if let Some(s) = res["scope"].as_str() {
            line.push_str(&format!(", scope {s}"));
        }
        line.push(')');
    }
    line.push('.');
    Ok(line)
}

/// The viewers line (the 30 s poll's swap target).
#[derive(Template)]
#[template(path = "report_viewers.html")]
pub struct ViewersTemplate<'a> {
    /// The report.
    pub id: i64,
    /// The other members' temporary claims.
    pub viewers: &'a [String],
    /// The poll.
    pub trigger: &'a str,
}

/// The report detail screen.
#[derive(Template)]
#[template(path = "report.html")]
pub struct ReportTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out form).
    pub csrf: &'a str,
    /// The detail.
    pub r: &'a ReportDetail,
    /// The viewers line, rendered.
    pub viewers: &'a str,
    /// The subject panel, rendered.
    pub panel: &'a str,
    /// The Context or Kryphocron posts section, rendered, or empty.
    pub reveal: &'a str,
    /// The action form, rendered, or empty.
    pub actions: &'a str,
    /// The Resolve card ([`super::resolve`]), rendered, or empty.
    pub resolve: &'a str,
    /// The Post card ([`super::preview`]), rendered.
    pub preview: &'a str,
    /// The custom actions offered here ([`super::custom_actions`]),
    /// rendered, or empty.
    pub custom: &'a str,
    /// The member's order of the cards ([`super::layout::REPORT`]).
    pub cards: &'a [super::layout::Card],
}

/// The active permanent claim's DID on report `id`.
async fn permanent_claim(pool: &PgPool, id: i64) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT did FROM moderator_assignment
         WHERE report_id = $1 AND end_at IS NULL ORDER BY id LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// The other members' active temporary claims on report `id` of labeler
/// `labeler_id` (the database clock).
///
/// # Errors
///
/// A database error.
pub async fn viewers(
    pool: &PgPool,
    labeler_id: i64,
    id: i64,
    me: &str,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT did FROM moderator_assignment
         WHERE report_id = $1 AND did <> $2 AND labeler_id = $3
           AND end_at IS NOT NULL AND end_at > clock_timestamp()
         ORDER BY did",
    )
    .bind(id)
    .bind(me)
    .bind(labeler_id)
    .fetch_all(pool)
    .await
}

fn short(activity_type: &str) -> String {
    activity_type
        .strip_suffix("Activity")
        .unwrap_or(activity_type)
        .to_owned()
}

/// A timeline line.
pub fn activity_line(a: &ActivityRow) -> ActivityLine {
    let kind = ActivityType::from_stored(&a.activity_type);
    let target = match kind {
        Some(ActivityType::Unassignment) => a
            .meta
            .as_ref()
            .and_then(|m| m.get("nextStatus"))
            .and_then(|n| n.as_str())
            .map(str::to_owned),
        Some(k) => k.target().map(|t| t.as_str().to_owned()),
        None => None,
    };
    let change = match (&a.previous_status, target) {
        (Some(p), Some(t)) => format!("{p} → {t}"),
        _ => String::new(),
    };
    ActivityLine {
        id: a.id,
        at: when(Some(a.created_at)),
        kind: short(&a.activity_type),
        change,
        by: a.created_by.clone(),
        automated: a.is_automated,
        internal_note: a.internal_note.clone().unwrap_or_default(),
        public_note: a.public_note.clone().unwrap_or_default(),
        meta: a
            .meta
            .as_ref()
            .filter(|m| !m.is_null())
            .map(ToString::to_string)
            .unwrap_or_default(),
    }
}

/// The detail link of report `id` with the list's filters.
pub fn detail_link(id: i64, list: &ReportsForm) -> String {
    list.link(&format!("{REPORTS_PATH}/{id}"))
}

/// The report before and after `r` in the list `list` selects for `me` in
/// labeler `labeler_id`'s case space: `(previous, next)` ids, by the list's
/// sort, `id` breaking ties.
///
/// # Errors
///
/// A bad filter or a database error.
pub async fn neighbours(
    pool: &PgPool,
    labeler_id: i64,
    r: &ReportRow,
    list: &ReportsForm,
    me: &str,
) -> Result<(Option<i64>, Option<i64>), Error> {
    let at = if list.by_updated() {
        r.updated_at
    } else {
        r.created_at
    };
    let c = cursor(Some(at), r.id);
    let one = |asc: bool| {
        let mut p = list.filters(me);
        p.push(("limit".to_owned(), "1".to_owned()));
        p.push(("cursor".to_owned(), c.clone()));
        if asc {
            p.push(("sortDirection".to_owned(), "asc".to_owned()));
        }
        Params::from_pairs(p)
    };
    let (before, _) = query_report_rows(pool, labeler_id, &one(true)).await?;
    let (after, _) = query_report_rows(pool, labeler_id, &one(false)).await?;
    Ok((before.first().map(|x| x.id), after.first().map(|x| x.id)))
}

/// The report `id` the member may see: `None` when it is missing, another
/// labeler's than the session's, or in a queue strict access
/// hides from them (`getReport`'s `NotFound`). The screen and every post
/// to it take the report through here.
pub(crate) async fn visible_report(
    pool: &PgPool,
    s: &Session,
    id: i64,
) -> Result<Option<(ReportRow, QueueAccess)>, Error> {
    let report = report_by_id(pool, s.labeler_id, id).await?;
    let access = QueueAccess::for_caller(pool, &s.did, s.role).await?;
    Ok(report
        .filter(|r| access.can_access(r.queue_id))
        .map(|r| (r, access)))
}

/// The refusal for a post about report `id` that the member may not see
/// ([`visible_report`]), as its page refuses it; `None` when they may.
async fn hidden(pool: &PgPool, s: &Session, id: i64) -> Option<Response> {
    match visible_report(pool, s, id).await {
        Ok(Some(_)) => None,
        Ok(None) => Some(not_found(id)),
        Err(e) => Some(e.into_response()),
    }
}

/// The refusal for a post that writes to a report's ticket (claims, notes,
/// escalate, re-open, No-action, reassign) from a member whose role lacks
/// `cases.triage`, as the report XRPC methods refuse it; `None` when it has
/// it.
pub(crate) fn no_triage(s: &Session) -> Option<Response> {
    if s.role.has(Permission::CasesTriage) {
        return None;
    }
    Some(no_store(page(
        StatusCode::FORBIDDEN,
        "refused",
        "Working on a report needs the cases.triage permission, which your role does not have.",
    )))
}

fn not_found(id: i64) -> Response {
    no_store(page(
        StatusCode::BAD_REQUEST,
        "refused",
        &format!("NotFound: Report not found: {id}"),
    ))
}

/// Gather the detail of `r` for session `s`.
///
/// # Errors
///
/// A bad filter or a database error.
pub async fn gather(
    st: &UiState,
    s: &Session,
    r: &ReportRow,
    access: &QueueAccess,
    q: &DetailQuery,
) -> Result<ReportDetail, Error> {
    let pool = &st.pool;
    let status = ReportStatus::parse(&r.status);
    let names = queue_names(pool, &[r.queue_id]).await?;
    let claimed = permanent_claim(pool, r.id).await?;
    let former = match &claimed {
        Some(d) => !active_members(pool, s.labeler_id, std::slice::from_ref(d))
            .await?
            .contains(d),
        None => false,
    };
    let admin = s.role.has(Permission::ReportsAdmin);
    let members = if admin {
        crate::xrpc::team::all_members(pool, s.labeler_id)
            .await?
            .into_iter()
            .filter(|m| !m.disabled && m.did != st.service_did)
            .map(|m| MemberOption {
                did: m.did,
                handle: m.handle.unwrap_or_default(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut ap = vec![
        ("reportId".to_owned(), r.id.to_string()),
        ("limit".to_owned(), ACTIVITY_PAGE.to_string()),
    ];
    if !q.activities.is_empty() {
        ap.push(("cursor".to_owned(), q.activities.clone()));
    }
    let (acts, older) = list_activity_rows(pool, s.labeler_id, &Params::from_pairs(ap)).await?;
    let back = href("", &q.list.pairs()).trim_start_matches('?').to_owned();
    let older = older
        .map(|c| {
            let mut pairs = q.list.pairs();
            pairs.push(("activities", &c));
            href(&format!("{REPORTS_PATH}/{}", r.id), &pairs)
        })
        .unwrap_or_default();
    let subject = r.key.to_subject();
    let revealed = subject.is_kryphocron_post();
    let mut moves = Vec::new();
    if status != Some(ReportStatus::Closed) {
        moves.push(MoveOption {
            id: -1,
            name: "Unmatched".to_owned(),
        });
        for qr in visible_queues(pool, s.labeler_id, access).await? {
            if qr.enabled && qr.id != r.queue_id {
                moves.push(MoveOption {
                    id: qr.id,
                    name: qr.name,
                });
            }
        }
        moves.retain(|m| m.id != r.queue_id);
    }
    let (prev, next) = neighbours(pool, s.labeler_id, r, &q.list, &s.did).await?;
    let queue_types = queue_types(pool, r).await?;
    let mut conn = pool.acquire().await?;
    let open = opened::may_read(&mut conn, Reader::Member(&s.did), &subject).await?;
    let cid: Option<String> = match super::subject::record_uri(&subject).filter(|_| open) {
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
    let moment = super::moment::of_events(&mut conn, &[r.event_id])
        .await?
        .remove(&r.event_id);
    drop(conn);
    let offers = Offers::of(r);
    Ok(ReportDetail {
        sees: reporter_sees(pool, s.labeler_id, &st.service_did, r).await?,
        actionable: offers.actionable,
        no_action_scope: no_action_scope(&r.report_type, &queue_types),
        types: default_report_types(&r.report_type, &queue_types).join(", "),
        cid: cid.unwrap_or_default(),
        notice: notice_text(&q.notice, &q.closed, &r.status),
        id: r.id,
        status: r.status.clone(),
        reason: r.report_type.clone(),
        priority: r.priority_level.clone().unwrap_or_default(),
        muted: r.is_muted,
        automated: r.is_automated,
        queue: queue_label(&names, r.queue_id),
        reporter: r.reporter_did.clone(),
        comment: r.comment.clone().unwrap_or_default(),
        moment,
        subject: r.key.to_param(),
        created: when(Some(r.created_at)),
        updated: when(Some(r.updated_at)),
        action_note: r.action_note.clone().unwrap_or_default(),
        actions: r.action_event_ids.clone().unwrap_or_default(),
        claimed_by: claimed.unwrap_or_default(),
        claimed_by_former: former,
        admin,
        members,
        viewers: viewers(pool, s.labeler_id, r.id, &s.did).await?,
        can_triage: s.role.has(Permission::CasesTriage),
        can_escalate: offers.can_escalate,
        can_reopen: offers.can_reopen,
        can_move: offers.can_move,
        moves,
        activities: acts.iter().map(activity_line).collect(),
        older,
        note_warning: if revealed { NOTE_WARNING } else { "" }.to_owned(),
        public_warning: if revealed { PUBLIC_NOTE_WARNING } else { "" }.to_owned(),
        prev: prev.map(|i| detail_link(i, &q.list)).unwrap_or_default(),
        next: next.map(|i| detail_link(i, &q.list)).unwrap_or_default(),
        list: q.list.link(REPORTS_PATH),
        back,
        csrf: s.csrf.clone(),
    })
}

/// `GET /ui/reports/{id}`.
pub async fn report(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<DetailQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let s = match super::layer::for_report(&st.pool, &s, id).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    let (r, access) = match visible_report(&st.pool, &s, id).await {
        Ok(Some(x)) => x,
        Ok(None) => return not_found(id),
        Err(e) => return e.into_response(),
    };
    let detail = match gather(&st, &s, &r, &access, &q).await {
        Ok(d) => d,
        Err(e) => return failed(e),
    };
    let subject = r.key.to_subject();
    let view = match view_for(&st, &s, &subject).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let refresh = refresh_url(&view);
    let rendered = (|| -> Result<(String, String), askama::Error> {
        let panel = SubjectPanelTemplate {
            view: &view,
            refresh: &refresh,
            trigger: TRIGGER_OPEN,
        }
        .render()?;
        let viewers = ViewersTemplate {
            id,
            viewers: &detail.viewers,
            trigger: VIEWERS_TRIGGER,
        }
        .render()?;
        Ok((panel, viewers))
    })();
    let Ok((panel, viewers)) = rendered else {
        return XrpcError::internal().into_response();
    };
    let reveal = match super::context::section_for(&st.pool, &s, &subject, Some(r.event_id)).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let mut resolve = String::new();
    let actions = if detail.actionable {
        let action_panel = match ActionPanel::gather(&st.pool, &st.panel, &s, &subject).await {
            Ok(p) => p,
            Err(e) => return Error::from(e).into_response(),
        };
        let closing_url = match super::closing_defaults::url(&st, &s, &r).await {
            Ok(u) => u,
            Err(e) => return Error::from(e).into_response(),
        };
        // The Resolve card ([`super::resolve`]), not for an appeal report.
        if !crate::model::reports::is_appeal(&r.report_type) {
            match super::resolve::card_for(
                &st.pool,
                &s,
                &subject,
                &action_panel,
                Some((id, &detail.back)),
            )
            .await
            {
                Ok(Some(mut card)) => {
                    card.closing_url.clone_from(&closing_url);
                    resolve = super::resolve::ResolveTemplate { card: &card }.html();
                }
                Ok(None) => {}
                Err(e) => return Error::from(e).into_response(),
            }
        }
        let form = ReportForm {
            path: format!("{REPORTS_PATH}/{id}/action"),
            back: detail.back.clone(),
            types: detail.types.clone(),
            not_account: !matches!(subject.kind(), SubjectKind::Account),
            reporter_warning: detail.public_warning.clone(),
            closing_url,
        };
        let Ok(a) = (ActionPanelTemplate {
            panel: &action_panel,
            report: Some(&form),
        })
        .render() else {
            return XrpcError::internal().into_response();
        };
        a
    } else {
        String::new()
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    // The Post card: the version the report names, beside the latest.
    let reported_cid: Option<String> = match sqlx::query_scalar::<_, Option<String>>(
        "SELECT reported_cid FROM report_snapshot WHERE event_id = $1",
    )
    .bind(r.event_id)
    .fetch_optional(&st.pool)
    .await
    {
        Ok(c) => c.flatten(),
        Err(e) => return Error::from(e).into_response(),
    };
    let preview = match super::preview::render_for(
        &st.pool,
        &subject,
        &view,
        Some(super::preview::Reported {
            event: r.event_id,
            cid: reported_cid.as_deref(),
        }),
        &s.did,
        st.panel.horizon_url.as_deref(),
        true,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let custom = match super::custom_actions::section(&st, &s, &r).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let cards = match super::layout::order(&st.pool, &s.did, &super::layout::REPORT).await {
        Ok(c) => c,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &ReportTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            r: &detail,
            viewers: &viewers,
            panel: &panel,
            reveal: &reveal,
            actions: &actions,
            resolve: &resolve,
            preview: &preview,
            custom: &custom,
            cards: &cards,
        },
    ))
}

/// `POST /ui/reports/{id}/layout` (CSRF): the member's new order of the
/// screen's cards, from a drag and drop ([`super::layout::reorder`], [`super::layout::save`]);
/// back to the screen.
pub async fn layout_order(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    match super::layout::post_order(&st.pool, &headers, &body, &super::layout::REPORT).await {
        Ok(f) => back_to(id, f.get("back")),
        Err(r) => r,
    }
}

/// `POST /ui/reports/{id}/layout/reset` (CSRF): the member's layout back
/// to the default order ([`super::layout::reset`]); back to the
/// screen.
pub async fn layout_reset(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    match super::layout::post_reset(&st.pool, &headers, &body, &super::layout::REPORT).await {
        Ok(f) => back_to(id, f.get("back")),
        Err(r) => r,
    }
}

/// The line a notice code names (the redirect after an action or
/// No-action carries the code, never text); `closed` is the count closed,
/// `status` the report's status now.
pub fn notice_text(code: &str, closed: &str, status: &str) -> String {
    let n: usize = closed.parse().unwrap_or(0);
    let reports = |n: usize| if n == 1 { "report" } else { "reports" };
    match code {
        "resolved" => format!(
            "The appeal is answered and the subject acknowledged. A resolveAppeal changes no \
             report ticket, so this report stays {status}; close it with No-action."
        ),
        "resolved-account" => format!(
            "The account-level resolveAppeal and acknowledge were sent. They answer no appeal on \
             the reported record, which stays pending, and change no report ticket, so this \
             report stays {status}; close it with No-action."
        ),
        "closed" => format!("Closed {n} {} as no-action.", reports(n)),
        "others" => format!(
            "The action was applied, and {n} other {} closed as no action.",
            reports(n)
        ),
        "none-closed" => "No reports were closed for this subject.".to_owned(),
        "none-closed-types" => "No open reports matched the selected types. Choose different \
             types or close this report only."
            .to_owned(),
        "skipped" => format!(
            "Closed {n} {} as no-action. This report was not among them: it changed in the \
             meantime and is now {status}.",
            reports(n)
        ),
        _ => String::new(),
    }
}

/// The list's filters in a form's `back` field, as a query string of the
/// list's own keys only (anything else is dropped).
fn clean_back(back: &str) -> String {
    let form: ReportsForm = {
        let mut f = ReportsForm::default();
        for (k, v) in url::form_urlencoded::parse(back.as_bytes()) {
            let v = v.into_owned();
            match k.as_ref() {
                "status" => f.status = v,
                "queue" => f.queue = v,
                "reason" => f.reason = v,
                "subject_type" => f.subject_type = v,
                "collection" => f.collection = v,
                "account" => f.account = v,
                "mine" => f.mine = v,
                "muted" => f.muted = v,
                "sort" => f.sort = v,
                _ => {}
            }
        }
        f
    };
    href("", &form.pairs()).trim_start_matches('?').to_owned()
}

/// Back to the detail of `id`, with the list's filters `back`, a notice
/// code and the count No-action closed.
pub(crate) fn back_with(
    id: i64,
    back: &str,
    notice: Option<&str>,
    closed: Option<usize>,
) -> Response {
    let mut q = clean_back(back);
    let mut push = |k: &str, v: &str| {
        if !q.is_empty() {
            q.push('&');
        }
        q.push_str(k);
        q.push('=');
        q.push_str(v);
    };
    if let Some(n) = notice {
        push("notice", n);
    }
    if let Some(c) = closed {
        push("closed", &c.to_string());
    }
    let to = if q.is_empty() {
        format!("{REPORTS_PATH}/{id}")
    } else {
        format!("{REPORTS_PATH}/{id}?{q}")
    };
    no_store(see_other(&to))
}

/// A refusal: its status, error name and message.
pub fn refusal(e: &XrpcError) -> Response {
    let b = e.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref());
    no_store(page(e.status(), "refused", &format!("{}: {msg}", b.error)))
}

/// Back to the detail of `id`, with the list's filters `back`.
fn back_to(id: i64, back: &str) -> Response {
    back_with(id, back, None, None)
}

/// After a written change from form `f` on report `id`: on to the form's
/// checked `return_to` ([`super::registry::advance`]), else back to the
/// detail.
pub(crate) fn onward(id: i64, f: &Fields) -> Response {
    match super::registry::advance_of(f) {
        Some(to) => super::registry::advance_to(&to),
        None => back_to(id, f.get("back")),
    }
}

/// A signed-in POST with its CSRF token checked: the session and fields.
pub(crate) async fn posted(
    st: &UiState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<(Session, Fields), Response> {
    let s = signed_in(&st.pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    Ok((s, Fields::parse(body)))
}

/// [`posted`] for a request about report `id`: the session seated on the
/// report's layer of its labeler ([`super::layer::for_report`]).
pub(crate) async fn posted_for(
    st: &UiState,
    headers: &HeaderMap,
    body: &Bytes,
    id: i64,
) -> Result<(Session, Fields), Response> {
    let (s, f) = posted(st, headers, body).await?;
    match super::layer::for_report(&st.pool, &s, id).await {
        Ok(s) => Ok((s, f)),
        Err(e) => Err(Error::from(e).into_response()),
    }
}

/// `POST /ui/reports/{id}/claim` (CSRF): a permanent claim for the member,
/// or, for an admin, for the member chosen (`did`).
pub async fn claim(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Some(r) = no_triage(&s) {
        return r;
    }
    if let Some(r) = hidden(&st.pool, &s, id).await {
        return r;
    }
    let r = async {
        let c = check_claim(
            &st.pool,
            s.labeler_id,
            &s.did,
            s.role,
            id,
            f.text("did"),
            None,
            true,
        )
        .await?;
        claim_as(&st.pool, &c, &s.did, st.panel.report_claim_minutes).await
    }
    .await;
    match r {
        Ok(_) => {
            tracing::info!(event = "ui_report_claimed", report = id, by = %s.did);
            onward(id, &f)
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/reports/{id}/unclaim` (CSRF): end the active claim, anyone's.
pub async fn unclaim(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Some(r) = no_triage(&s) {
        return r;
    }
    if let Some(r) = hidden(&st.pool, &s, id).await {
        return r;
    }
    match unclaim_as(&st.pool, s.labeler_id, id, &s.did).await {
        Ok(_) => {
            tracing::info!(event = "ui_report_unclaimed", report = id, by = %s.did);
            onward(id, &f)
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/reports/{id}/view` (CSRF, htmx after the page loads): the
/// viewer's temporary claim. Any failure of the claim itself answers `204`
/// as a success does, so the page shows nothing (as the stock UI's
/// `.catch(() => {})`).
pub async fn view(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, _) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    // A report the member may not see or not act on: no claim, the same
    // answer.
    if !s.role.has(Permission::CasesTriage) || hidden(&st.pool, &s, id).await.is_some() {
        return no_store(StatusCode::NO_CONTENT.into_response());
    }
    let r = async {
        let c = check_claim(
            &st.pool,
            s.labeler_id,
            &s.did,
            s.role,
            id,
            None,
            None,
            false,
        )
        .await?;
        claim_as(&st.pool, &c, &s.did, st.panel.report_claim_minutes).await
    }
    .await;
    if let Err(e) = r {
        tracing::debug!(event = "ui_report_view_claim_failed", report = id, error = %e.body().error);
    }
    no_store(StatusCode::NO_CONTENT.into_response())
}

/// `GET /ui/reports/{id}/viewers`: the viewers line (the 30 s poll).
pub async fn viewers_partial(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let s = match super::layer::for_report(&st.pool, &s, id).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    if let Some(r) = hidden(&st.pool, &s, id).await {
        return r;
    }
    match viewers(&st.pool, s.labeler_id, id, &s.did).await {
        Ok(v) => no_store(render(
            StatusCode::OK,
            &ViewersTemplate {
                id,
                viewers: &v,
                trigger: VIEWERS_TRIGGER,
            },
        )),
        Err(e) => Error::from(e).into_response(),
    }
}

/// `POST /ui/reports/{id}/activity` (CSRF): `kind` `note` (with
/// `internal_note` and/or `public_note`), `escalate` or `reopen` (with an
/// optional `internal_note`), through `createActivity`'s checks and
/// transaction.
pub async fn activity(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Some(r) = no_triage(&s) {
        return r;
    }
    if let Some(r) = hidden(&st.pool, &s, id).await {
        return r;
    }
    let activity = match f.get("kind") {
        "note" => ActivityType::Note,
        "escalate" => ActivityType::Escalation,
        "reopen" => ActivityType::Reopen,
        _ => {
            return no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                "Unknown activity.",
            ));
        }
    };
    let internal_note = f.text("internal_note");
    let public_note = if activity == ActivityType::Note {
        f.text("public_note")
    } else {
        None
    };
    if activity == ActivityType::Note && internal_note.is_none() && public_note.is_none() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "A note needs text.",
        ));
    }
    let checked = internal_note
        .as_deref()
        .map_or(Ok(()), |n| check_no_nul("internalNote", n))
        .and_then(|()| {
            public_note
                .as_deref()
                .map_or(Ok(()), |n| check_no_nul("publicNote", n))
        });
    if let Err(e) = checked {
        return refusal(&e);
    }
    let req = ActivityRequest {
        report: ReportRef::Id(id),
        activity,
        internal_note,
        public_note,
        is_automated: false,
        meta: None,
    };
    match create_activity_as(&st.pool, s.labeler_id, &req, &s.did).await {
        Ok(_) => {
            tracing::info!(event = "ui_report_activity", report = id, activity = activity.as_str(), by = %s.did);
            onward(id, &f)
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/reports/{id}/reassign` (CSRF): `queue` (an id or `-1`) and an
/// optional `comment`, through `reassignQueue`'s checks and transaction.
pub async fn reassign(
    State(st): State<UiState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let (s, f) = match posted_for(&st, &headers, &body, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Some(r) = no_triage(&s) {
        return r;
    }
    if let Some(r) = hidden(&st.pool, &s, id).await {
        return r;
    }
    let Ok(to) = f.get("queue").parse::<i32>() else {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "Choose a queue."));
    };
    let comment = f.text("comment");
    match reassign_as(&st.pool, s.labeler_id, id, to, comment.as_deref(), &s.did).await {
        Ok(()) => {
            tracing::info!(event = "ui_report_reassigned", report = id, to, by = %s.did);
            back_to(id, f.get("back"))
        }
        Err(e) => refusal(&e),
    }
}
