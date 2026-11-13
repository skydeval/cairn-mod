//! The Queues screen, over the
//! same service layer as `tools.ozone.queue.*`.
//!
//! `GET /ui/queues`, every role: the member's visible live queues
//! (`listQueues`' rows, strict access applied), each with its criteria,
//! enabled state, strict flag and active members, and today's figures from
//! its `queueView.stats` (pending, past target, inbound, closed, "Updated
//! hh:mm"; none when the queue has no row today) with a link to its
//! analytics detail.
//!
//! Moderator+ get the forms: create (`createQueue`), edit and disable or
//! enable (`updateQueue`), delete with an optional target queue
//! (`deleteQueue`), "route reports" over an id range (`routeReports`), and
//! join and leave for themselves (`queue.assignModerator` and
//! `unassignModerator`; joining a strict queue is an admin's, so a
//! moderator gets no join control there). Admins also get the strict flag
//! and member management (add or remove another member). Triage sees the
//! list only; the server checks every role again in any case.
//!
//! **D2.** The collection picker offers the moderable collections (
//!) and marks those the current effective mode does not admit
//! ([`NOT_ADMITTED`]); a listed queue whose collection the mode does not
//! admit (or that is no moderable collection, since any NSID is accepted)
//! carries the same mark. Unscoped, nothing is marked: there is no mode to
//! judge by. A mode change never disables a queue.
//!
//! Every form carries the CSRF token; a written change redirects back to
//! the screen, a refusal answers its status with the error name and
//! message.

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::report::{posted, refusal};
use super::reports::{active_members, visible_queues};
use super::status::StatusView;
use super::{UiState, nav, no_store, page, render, see_other, see_other_at, signed_in};
use crate::auth::roles::{Grants, Permission};
use crate::config::Mode;
use crate::error::Error;
use crate::model::queues::QueueAccess;
use crate::model::subject::{POST_PRIVATE, PUBLIC_MODERABLE, moderable_collection};
use crate::xrpc::moderation::Params;
use crate::xrpc::report::membership::{join_as, leave_as, membership_rows};
use crate::xrpc::report::moves::{delete_queue_as, route_reports_as};
use crate::xrpc::report::queues::{NewQueue, QueueUpdate, create_queue_as, update_queue_as};
use crate::xrpc::report::views::QueueRow;

/// Where the screen is served.
pub const QUEUES_PATH: &str = "/ui/queues";
/// The D2 mark, word for word.
pub const NOT_ADMITTED: &str = "not admitted in the current mode; existing reports still route";

/// A collection in the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionOption {
    /// The NSID.
    pub nsid: &'static str,
    /// [`NOT_ADMITTED`], or empty.
    pub mark: &'static str,
}

/// One member of a queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMember {
    /// The DID.
    pub did: String,
    /// No longer an active team member.
    pub former: bool,
}

/// One queue as the screen lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueLine {
    /// The id.
    pub id: i32,
    /// The name.
    pub name: String,
    /// The description, or empty.
    pub description: String,
    /// Subject types, comma-separated.
    pub subject_types: String,
    /// The collection, or empty (any).
    pub collection: String,
    /// [`NOT_ADMITTED`] for the collection, or empty.
    pub collection_mark: &'static str,
    /// Reasons, comma-separated (empty: any).
    pub report_types: String,
    /// Reporter tags, comma-separated.
    pub reporter_tags: String,
    /// Account tags, comma-separated.
    pub account_tags: String,
    /// Recommended labels, comma-separated.
    pub recommended_labels: String,
    /// Enabled.
    pub enabled: bool,
    /// Strict access.
    pub strict: bool,
    /// The active members.
    pub members: Vec<QueueMember>,
    /// The viewer is an active member.
    pub joined: bool,
    /// The viewer may join it (moderator+, not strict unless admin).
    pub can_join: bool,
    /// Today's figures from `queueView.stats`, when the
    /// queue has a row today.
    pub figures: Option<QueueFigures>,
    /// The queue's analytics detail.
    pub detail: String,
}

/// A queue's live figures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueFigures {
    /// Pending now.
    pub pending: String,
    /// Pending past target.
    pub overdue: String,
    /// Inbound today.
    pub inbound: String,
    /// Closed today.
    pub closed: String,
    /// "Updated hh:mm UTC".
    pub updated: String,
}

impl QueueFigures {
    /// The figures of today's row.
    pub fn of(r: &crate::stats::view::StatRow) -> Self {
        use super::analytics::count;
        Self {
            pending: count(r.pending_count),
            overdue: count(r.closure_target_overdue_count),
            inbound: count(r.inbound_count),
            closed: count(r.closed_count),
            updated: format!("Updated {} UTC", r.computed_at.format("%H:%M")),
        }
    }
}

/// The Queues screen.
#[derive(Template)]
#[template(path = "queues.html")]
pub struct QueuesTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// Moderator+: the forms.
    pub edit: bool,
    /// Admin: the strict flag and member management.
    pub admin: bool,
    /// The queues.
    pub queues: &'a [QueueLine],
    /// The collection picker.
    pub collections: &'a [CollectionOption],
    /// The active team members (an admin's member select).
    pub team: &'a [String],
}

/// Whether the effective mode `mode` admits records of `nsid`: a
/// moderable collection within the mode's collections. `None` (unscoped)
/// admits everything, as there is nothing to judge by.
pub fn admitted(mode: Option<Mode>, nsid: &str) -> bool {
    let Some(mode) = mode else {
        return true;
    };
    match moderable_collection(nsid) {
        Err(_) => false,
        Ok(_) => mode != Mode::KryphocronOnly || nsid == POST_PRIVATE,
    }
}

fn mark(mode: Option<Mode>, nsid: &str) -> &'static str {
    if admitted(mode, nsid) {
        ""
    } else {
        NOT_ADMITTED
    }
}

/// The picker's collections with their marks.
pub fn collection_options(mode: Option<Mode>) -> Vec<CollectionOption> {
    std::iter::once(POST_PRIVATE)
        .chain(PUBLIC_MODERABLE)
        .map(|nsid| CollectionOption {
            nsid,
            mark: mark(mode, nsid),
        })
        .collect()
}

async fn lines(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    queues: Vec<QueueRow>,
    me: &str,
    role: Grants,
    mode: Option<Mode>,
) -> Result<Vec<QueueLine>, Error> {
    let ids: Vec<String> = queues.iter().map(|q| q.id.to_string()).collect();
    let mut members: Vec<(i32, String)> = Vec::new();
    let mut cursor: Option<String> = None;
    if !ids.is_empty() {
        loop {
            let mut p: Vec<(String, String)> = ids
                .iter()
                .map(|i| ("queueIds".to_owned(), i.clone()))
                .collect();
            p.push(("limit".to_owned(), "100".to_owned()));
            if let Some(c) = &cursor {
                p.push(("cursor".to_owned(), c.clone()));
            }
            let (rows, next) = membership_rows(pool, labeler_id, &Params::from_pairs(p)).await?;
            members.extend(
                rows.into_iter()
                    .filter_map(|a| a.queue_id.map(|q| (q, a.did))),
            );
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
    }
    let dids: Vec<String> = members.iter().map(|(_, d)| d.clone()).collect();
    let active = active_members(pool, labeler_id, &dids).await?;
    let qids: Vec<i32> = queues.iter().map(|q| q.id).collect();
    let stats = crate::stats::read::queues_today(pool, labeler_id, &qids).await?;
    let edit = role.has(Permission::ReportsManage);
    let strict_ok = role.has(Permission::ReportsAdmin);
    Ok(queues
        .into_iter()
        .map(|q| {
            let mut ms: Vec<QueueMember> = members
                .iter()
                .filter(|(id, _)| *id == q.id)
                .map(|(_, d)| QueueMember {
                    did: d.clone(),
                    former: !active.contains(d),
                })
                .collect();
            ms.sort_by(|a, b| a.did.cmp(&b.did));
            ms.dedup();
            let joined = ms.iter().any(|m| m.did == me);
            QueueLine {
                figures: stats
                    .iter()
                    .find(|r| r.group.queue_id == Some(q.id))
                    .map(QueueFigures::of),
                detail: format!(
                    "{}?group=queue&queue={}",
                    super::analytics::DETAIL_PATH,
                    q.id
                ),
                can_join: edit && !joined && q.enabled && (!q.strict_access || strict_ok),
                joined,
                members: ms,
                id: q.id,
                name: q.name,
                description: q.description.unwrap_or_default(),
                subject_types: q.subject_types.join(", "),
                collection_mark: q.collection.as_deref().map_or("", |c| mark(mode, c)),
                collection: q.collection.unwrap_or_default(),
                report_types: q.report_types.join(", "),
                reporter_tags: q.reporter_tags.join(", "),
                account_tags: q.account_tags.join(", "),
                recommended_labels: q.recommended_labels.join(", "),
                enabled: q.enabled,
                strict: q.strict_access,
            }
        })
        .collect())
}

/// `GET /ui/queues`.
pub async fn queues(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mode = st.status.scope.current().mode.effective();
    let r = async {
        let access = QueueAccess::for_caller(&st.pool, &s.did, s.role).await?;
        let rows = visible_queues(&st.pool, s.labeler_id, &access).await?;
        let lines = lines(&st.pool, s.labeler_id, rows, &s.did, s.role, mode).await?;
        let team: Vec<String> = if s.role.has(Permission::ReportsAdmin) {
            crate::xrpc::team::all_members(&st.pool, s.labeler_id)
                .await?
                .into_iter()
                .filter(|m| !m.disabled && m.did != st.service_did)
                .map(|m| m.did)
                .collect()
        } else {
            Vec::new()
        };
        Ok::<_, Error>((lines, team))
    }
    .await;
    let (lines, team) = match r {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &QueuesTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            edit: s.role.has(Permission::ReportsManage),
            admin: s.role.has(Permission::ReportsAdmin),
            queues: &lines,
            collections: &collection_options(mode),
            team: &team,
        },
    ))
}

/// Back to the screen, at the section `anchor` (without script; live editing
/// swaps the section in place).
fn back(anchor: &str) -> Response {
    no_store(see_other_at(QUEUES_PATH, anchor))
}

/// Back to queue `id`'s card.
fn back_to(id: i32) -> Response {
    back(&format!("queue-{id}"))
}

fn bad(msg: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", msg))
}

/// A comma-separated list field.
fn list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `POST /ui/queues/create` (CSRF, moderator+; strict needs admin):
/// `name`, `subject_type` (repeated), `collection`, `report_types`,
/// `reporter_tags`, `account_tags`, `recommended_labels` (comma lists),
/// `description`, `strict`.
pub async fn create(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let q = NewQueue {
        name: f.get("name").trim().to_owned(),
        subject_types: f.all("subject_type"),
        collection: f.text("collection"),
        report_types: list(f.get("report_types")),
        reporter_tags: list(f.get("reporter_tags")),
        account_tags: list(f.get("account_tags")),
        description: f.text("description"),
        recommended_policies: Vec::new(),
        recommended_labels: list(f.get("recommended_labels")),
        strict_access: f.on("strict"),
    };
    if q.name.is_empty() {
        return bad("A queue needs a name.");
    }
    match create_queue_as(&st.pool, s.labeler_id, &q, &s.did, s.role).await {
        Ok(row) => {
            tracing::info!(event = "ui_queue_created", queue = row.id, by = %s.did);
            back_to(row.id)
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/queues/update` (CSRF, moderator+): `queue`, and the fields to
/// change: `name`, `description`, `recommended_labels`, `enabled`
/// (`true`/`false`), `strict` (`true`/`false`, admin only). An empty
/// field is left unchanged.
pub async fn update(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(queue_id) = f.get("queue").parse::<i32>() else {
        return bad("Choose a queue.");
    };
    let flag = |k: &str| match f.get(k) {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    let u = QueueUpdate {
        queue_id,
        name: f.text("name"),
        enabled: flag("enabled"),
        strict_access: flag("strict"),
        description: f.text("description"),
        recommended_policies: None,
        recommended_labels: f.text("recommended_labels").map(|v| list(&v)),
    };
    match update_queue_as(&st.pool, s.labeler_id, &u, &s.did, s.role).await {
        Ok(_) => {
            tracing::info!(event = "ui_queue_updated", queue = queue_id, by = %s.did);
            // Other cards name the queue too (their move lists).
            if super::live::renamed(f.get("name"), f.get("was")) {
                super::live::navigate(back_to(queue_id))
            } else {
                back_to(queue_id)
            }
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/queues/delete` (CSRF, moderator+): `queue` and an optional
/// `target` (a queue id, or `-1` for unmatched).
pub async fn delete(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(queue_id) = f.get("queue").parse::<i32>() else {
        return bad("Choose a queue.");
    };
    let target = match f.get("target") {
        "" => None,
        t => match t.parse::<i32>() {
            Ok(t) => Some(t),
            Err(_) => return bad("The target must be a queue."),
        },
    };
    match delete_queue_as(&st.pool, s.labeler_id, queue_id, target, &s.did, s.role).await {
        Ok(moved) => {
            tracing::info!(event = "ui_queue_deleted", queue = queue_id, moved, by = %s.did);
            no_store(see_other(&nav::with_outcome(QUEUES_PATH, "deleted")))
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/queues/route` (CSRF, moderator+): `start` and `end` report
/// ids.
pub async fn route(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (Ok(start), Ok(end)) = (
        f.get("start").trim().parse::<i64>(),
        f.get("end").trim().parse::<i64>(),
    ) else {
        return bad("The range is two report ids.");
    };
    match route_reports_as(&st.pool, s.labeler_id, start, end, s.role, &st.service_did).await {
        Ok(r) => {
            tracing::info!(event = "ui_reports_routed", start, end, assigned = r.assigned, unmatched = r.unmatched, by = %s.did);
            back("route-reports")
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/queues/join` (CSRF): `queue`, and `did` (another member: admin
/// only; default the member).
pub async fn join(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(queue_id) = f.get("queue").parse::<i32>() else {
        return bad("Choose a queue.");
    };
    let did = f.text("did").unwrap_or_else(|| s.did.clone());
    match join_as(&st.pool, s.labeler_id, &s.did, s.role, queue_id, &did).await {
        Ok(_) => {
            tracing::info!(event = "ui_queue_joined", queue = queue_id, member = %did, by = %s.did);
            back_to(queue_id)
        }
        Err(e) => refusal(&e),
    }
}

/// `POST /ui/queues/leave` (CSRF): `queue`, and `did` (another member:
/// admin only; default the member).
pub async fn leave(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(queue_id) = f.get("queue").parse::<i32>() else {
        return bad("Choose a queue.");
    };
    let did = f.text("did").unwrap_or_else(|| s.did.clone());
    match leave_as(&st.pool, s.labeler_id, &s.did, s.role, queue_id, &did).await {
        Ok(()) => {
            tracing::info!(event = "ui_queue_left", queue = queue_id, member = %did, by = %s.did);
            back_to(queue_id)
        }
        Err(e) => refusal(&e),
    }
}
