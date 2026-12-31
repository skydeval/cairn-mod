//! The author inbox (Ozone's):
//! `tools.ozone.inbox.listActionedSubjects` and `getActionedSubject`.
//! It supersedes an earlier partial form.
//!
//! - **Whose subjects:** status rows `(did, record_path)` with `did` the
//!   viewer that have at least one public event on exactly that subject
//!   other than a reverseTakedown. A subject only reported, acknowledged or
//!   commented on is not listed.
//! - **`subjectView`** ([`Subject::base_view`]): `src`, `subject` (`strongRef` with the
//!   status row's `record_cid`, or `repoRef`), `createdAt` (the first public
//!   non-reversal event), `updatedAt` (the latest of the newest public event,
//!   reversals included, the status row's `updated_at`, and the appeal
//!   ticket's `updated_at`, appeal time and resolution time), `isRead`
//!   (`updatedAt` at or before the `subjects` watermark, at ms), the
//!   `enforcement`, `appeal`, `availableActions`
//!   ([`crate::model::inbox::appeal`]), and in the list `latestAction` and
//!   `actionCount`.
//! - **Actions** ([`actions`]): each public event as an `actionView`; a
//!   takedown's `scope` from its own `target_services` (`app` when set
//!   and lacking `pds`, else `network`); a label's `scope: app` and its
//!   values without `!takedown`/`!suspend`; `expiresAt` only for a positive
//!   `durationInHours`. Reversals are not listed: a reverseTakedown
//!   stamps the newest open takedown, a negated value the newest earlier
//!   open application of that value (a several-value action takes the
//!   latest). The list pairs within the newest 50 public events; the detail
//!   over the whole history.
//! - **Enforcement:** `takendown` / `suspended` / `removed` / `labeled` /
//!   `none` by precedence; active labels are the latest row per `(uri, cid,
//!   val)` in the subject's labeler ([`crate::model::labels::active_rows`]),
//!   not negated and unexpired, minus `!takedown`/`!suspend`. A kryphocron
//!   post's values go to its author and a member's preview only, which is
//!   who reads this endpoint. `scope` is `app` for `labeled`, else the
//!   newest unreversed takedown's, absent when no listed action is one (it
//!   predates the inbox start). A message is never `removed`: its takedown is
//!   a recorded decision, listed as `actionTaken` with no `scope`.
//! - **The list** ([`list_page`]): filters `all`, `pending` (the ticket is
//!   not closed), `resolved` (it is), `unread`; sort `updatedAt` (computed)
//!   or `createdAt`, either direction, tie-break the status row id; keyset
//!   paging in SQL over a per-subject `LATERAL` aggregate of the viewer's
//!   status rows (bounded by one DID).
//!
//! Read-time "now" is one database clock read per request. Nothing
//! here writes a row or calls out.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashMap;

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder};

use super::seen::{Section, watermarks};
use super::time::{is_read, ms_sql, serve};
use super::{InboxLabeler, access, cursor, ids, internal, list_scope};
use crate::error::{Error, XrpcError};
use crate::model::inbox::action::{ACTION_TAKEN, PUBLIC_EVENTS_SQL, action_type_with};
use crate::model::inbox::appeal::{self, APPEAL_REPORT_SQL, AppealState};
use crate::model::inbox::standing::Enforcement;
use crate::model::inbox::start;
use crate::model::subject::{self as subj, StatusKey, SubjectKind, SubjectType, sql};
use crate::xrpc::AppState;
use crate::xrpc::compat::{self, STATUS_COLUMNS, STATUS_FROM, StatusRow};
use crate::xrpc::moderation::Params;

/// `tools.ozone.inbox.listActionedSubjects`.
pub const LIST_ACTIONED_SUBJECTS: &str = "tools.ozone.inbox.listActionedSubjects";
/// `tools.ozone.inbox.getActionedSubject`.
pub const GET_ACTIONED_SUBJECT: &str = "tools.ozone.inbox.getActionedSubject";

/// The public events a list item pairs within (Ozone's).
pub const LIST_EVENTS: i64 = 50;

/// Label values never shown as labels (they are the takedown itself).
pub(super) const ENFORCEMENT_VALUES: [&str; 2] = ["!takedown", "!suspend"];

/// What a subject view is read against: one labeler's case space.
#[derive(Debug, Clone)]
pub struct Ctx<'a> {
    /// The labeler (`src` is its public DID).
    pub labeler: InboxLabeler,
    /// The service DID, which owns the instance-scope settings (the
    /// policy list).
    pub service_did: &'a str,
    /// `[inbox] appeal_window_months`.
    pub window_months: u32,
    /// The request's one database clock read.
    pub now: DateTime<Utc>,
    /// `[inbox] policy_default_url`.
    pub policy_default_url: &'a str,
}

impl<'a> Ctx<'a> {
    /// The context of `st`'s origin labeler at `now`.
    pub fn of(st: &'a AppState, now: DateTime<Utc>) -> Self {
        Self {
            labeler: InboxLabeler::origin(st),
            service_did: st.config.service.did.as_str(),
            window_months: st.config.inbox.appeal_window_months,
            now,
            policy_default_url: st.config.inbox.policy_default_url.as_str(),
        }
    }

    /// This context for labeler `l`.
    pub fn with(&self, l: &InboxLabeler) -> Self {
        Self {
            labeler: l.clone(),
            ..self.clone()
        }
    }
}

/// One public event on a subject.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PublicEvent {
    /// The event id.
    pub id: i64,
    /// Its short action name.
    pub action: String,
    /// Created label values.
    pub create_label_vals: Vec<String>,
    /// Negated label values.
    pub negate_label_vals: Vec<String>,
    /// `durationInHours`.
    pub duration_in_hours: Option<i32>,
    /// `target_services` (a takedown's).
    pub target_services: Option<String>,
    /// Its time.
    pub created_at: DateTime<Utc>,
    /// A takedown's policies, stored comma-joined.
    #[sqlx(default)]
    pub policies: Option<String>,
}

/// One listed action, before it is a view.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    /// The event id.
    pub id: i64,
    /// The public action type.
    pub kind: &'static str,
    /// Its time.
    pub created_at: DateTime<Utc>,
    /// A timed takedown's end.
    pub expires_at: Option<DateTime<Utc>>,
    /// A label action's values.
    pub labels: Vec<String>,
    /// A takedown's scope; `None` for every other action. A message's is
    /// read to pair its reversal and never served ([`action_view`]).
    pub takedown_scope: Option<&'static str>,
    /// When it was reversed.
    pub reversed_at: Option<DateTime<Utc>>,
    /// A takedown's stored comma-joined policies string, resolved into
    /// [`Self::policies`] against the instance list.
    pub policies_joined: Option<String>,
    /// A takedown's resolved `policyView`s (empty: omitted).
    pub policies: Vec<Value>,
}

fn visible(vals: &[String]) -> Vec<String> {
    vals.iter()
        .filter(|v| !v.trim().is_empty() && !ENFORCEMENT_VALUES.contains(&v.as_str()))
        .cloned()
        .collect()
}

/// A takedown's scope from its `target_services`.
pub fn takedown_scope(target_services: Option<&str>) -> &'static str {
    match target_services {
        Some(t) if !t.split(',').any(|s| s.trim() == "pds") => "app",
        _ => "network",
    }
}

/// The listed actions of a subject from its public events (oldest first),
/// with reversals paired (module docs).
pub fn actions(events: &[PublicEvent], subject: SubjectType) -> Vec<Action> {
    let (account, message) = (
        subject == SubjectType::Account,
        subject == SubjectType::Message,
    );
    let mut out: Vec<Action> = Vec::new();
    // Per label value: the index of the newest open application.
    let mut open_label: HashMap<String, usize> = HashMap::new();
    for e in events {
        match e.action.as_str() {
            "modEventReverseTakedown" => {
                if let Some(a) = out
                    .iter_mut()
                    .rev()
                    .find(|a| a.takedown_scope.is_some() && a.reversed_at.is_none())
                {
                    a.reversed_at = Some(e.created_at);
                }
            }
            "modEventLabel" => {
                let created = visible(&e.create_label_vals);
                let negated = visible(&e.negate_label_vals);
                for v in &negated {
                    if let Some(i) = open_label.remove(v) {
                        let a = &mut out[i];
                        a.reversed_at =
                            Some(a.reversed_at.map_or(e.created_at, |t| t.max(e.created_at)));
                    }
                }
                // Shown values only: an event naming only `!takedown` or
                // `!suspend` is the takedown's own and is not listed.
                let (kind, labels) = if !created.is_empty() {
                    for v in &created {
                        open_label.insert(v.clone(), out.len());
                    }
                    ("labelApplied", created)
                } else if !negated.is_empty() {
                    ("labelRemoved", negated)
                } else {
                    continue;
                };
                out.push(Action {
                    id: e.id,
                    kind,
                    created_at: e.created_at,
                    expires_at: None,
                    labels,
                    takedown_scope: None,
                    reversed_at: None,
                    policies_joined: None,
                    policies: Vec::new(),
                });
            }
            other => {
                let Some(kind) = action_type_with(
                    other,
                    message,
                    !account,
                    !account,
                    e.duration_in_hours,
                    &[],
                    &[],
                ) else {
                    continue;
                };
                let takedown = other == "modEventTakedown";
                out.push(Action {
                    id: e.id,
                    kind,
                    created_at: e.created_at,
                    expires_at: takedown
                        .then_some(e.duration_in_hours)
                        .flatten()
                        .filter(|d| *d > 0)
                        .map(|d| e.created_at + TimeDelta::hours(i64::from(d))),
                    labels: Vec::new(),
                    takedown_scope: takedown.then(|| takedown_scope(e.target_services.as_deref())),
                    reversed_at: None,
                    policies_joined: if takedown { e.policies.clone() } else { None },
                    policies: Vec::new(),
                });
            }
        }
    }
    out
}

/// An `actionView`.
pub fn action_view(a: &Action) -> Value {
    let mut v = json!({"id": a.id, "type": a.kind, "createdAt": serve(a.created_at)});
    if a.kind == ACTION_TAKEN {
        // Nothing was removed anywhere.
    } else if let Some(s) = a.takedown_scope {
        v["scope"] = s.into();
    } else if a.kind.starts_with("label") {
        v["scope"] = "app".into();
        v["labels"] = json!(a.labels);
    }
    if let Some(t) = a.expires_at {
        v["expiresAt"] = serve(t).into();
    }
    if let Some(t) = a.reversed_at {
        v["reversedAt"] = serve(t).into();
    }
    if !a.policies.is_empty() {
        v["policies"] = json!(a.policies);
    }
    v
}

/// What the inbox computes for one subject.
#[derive(Debug, Clone)]
pub struct Subject {
    /// The status row.
    pub status: StatusRow,
    /// The listed actions, oldest first.
    pub actions: Vec<Action>,
    /// The first listed action's time; with none ([`appealed_subject`]) the
    /// status row's, or the appeal's when that row predates the inbox start.
    pub created_at: DateTime<Utc>,
    /// The newest shown public event's time, reversals included (the status
    /// row's update with none).
    pub newest_event: DateTime<Utc>,
    /// The `enforcementView`.
    pub enforcement: Value,
    /// The appeal state.
    pub appeal: AppealState,
}

impl Subject {
    /// `updatedAt` (module docs).
    pub fn updated_at(&self) -> DateTime<Utc> {
        let t = self.appeal.ticket.as_ref();
        [
            Some(self.newest_event),
            Some(self.status.updated_at),
            t.map(|t| t.updated_at),
            self.appeal.appealed_at(),
            t.and_then(|t| t.closed_at),
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(self.status.updated_at)
    }

    /// The view's common fields, `isRead` against `watermark`, the subject
    /// with `cid` in place of the status row's when given.
    pub fn base_view(
        &self,
        src: &str,
        watermark: Option<DateTime<Utc>>,
        cid: Option<&str>,
    ) -> Value {
        let s = &self.status;
        json!({
            "src": src,
            "subject": compat::subject_ref(&s.key, cid.or(s.record_cid.as_deref())),
            "enforcement": self.enforcement,
            "appeal": appeal::appeal_view(&self.appeal),
            "availableActions": self.appeal.available_actions(),
            "isRead": is_read(self.updated_at(), watermark),
            "createdAt": serve(self.created_at),
            "updatedAt": serve(self.updated_at()),
        })
    }

    /// The list's `subjectView`.
    pub fn list_view(&self, src: &str, watermark: Option<DateTime<Utc>>) -> Value {
        let mut v = self.base_view(src, watermark, None);
        if let Some(a) = self.actions.last() {
            v["latestAction"] = action_view(a);
        }
        v["actionCount"] = self.actions.len().into();
        v
    }
}

/// The events of `subject` the inbox reads: its event key, and for a
/// message only the events that carry a convo id (the column compared as
/// stored, as Ozone's inbox compares it).
fn subject_events(subject: &subj::Subject) -> subj::Pred {
    let p = subject.event_key().pred("");
    match subject.kind() {
        SubjectKind::Message { .. } => p.and(subj::Pred::sql("subject_convo_id IS NOT NULL")),
        SubjectKind::Account
        | SubjectKind::Record(_)
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => p,
    }
}

/// The subject's public events in labeler `labeler_id`'s case space, oldest
/// first: the newest `limit` of them, or all with `None`.
///
/// # Errors
///
/// A database error.
pub async fn public_events(
    pool: &PgPool,
    labeler_id: i64,
    subject: &subj::Subject,
    limit: Option<i64>,
) -> Result<Vec<PublicEvent>, sqlx::Error> {
    let p = subject_events(subject);
    let mut events: Vec<PublicEvent> = p
        .bind(
            sqlx::query_as(&format!(
                "SELECT id, action, create_label_vals, negate_label_vals, duration_in_hours,
                        target_services, created_at, policies
                 FROM moderation_event
                 WHERE labeler_id = $1 AND action IN {PUBLIC_EVENTS_SQL} AND {} AND {}
                 ORDER BY created_at DESC, id DESC LIMIT $2",
                start::visible_sql("created_at"),
                p.render(3)
            ))
            .bind(labeler_id)
            .bind(limit.unwrap_or(i64::MAX)),
        )
        .fetch_all(pool)
        .await?;
    events.reverse();
    Ok(events)
}

/// The number of listed actions over the whole history (`actionCount` is
/// exact), in labeler `labeler_id`'s case space.
async fn action_count(
    pool: &PgPool,
    labeler_id: i64,
    subject: &subj::Subject,
) -> Result<i64, sqlx::Error> {
    let p = subject_events(subject);
    p.bind(
        sqlx::query_scalar(&format!(
            "SELECT count(*) FROM moderation_event
             WHERE labeler_id = $1 AND action IN {PUBLIC_EVENTS_SQL}
               AND action <> 'modEventReverseTakedown'
               AND (action <> 'modEventLabel'
                    OR EXISTS (SELECT 1 FROM unnest(create_label_vals || negate_label_vals) v
                               WHERE btrim(v) <> '' AND v NOT IN ('!takedown', '!suspend')))
               AND {} AND {}",
            start::visible_sql("created_at"),
            p.render(2)
        ))
        .bind(labeler_id),
    )
    .fetch_one(pool)
    .await
}

/// The subject's `enforcementView`.
async fn enforcement(
    pool: &PgPool,
    ctx: &Ctx<'_>,
    status: &StatusRow,
    acts: &[Action],
) -> Result<Value, sqlx::Error> {
    // An account's labels are on its DID; a record's, and a message's, on
    // its URI (a message's synthetic one). The list holds no conversation.
    let subject = status.key.to_subject();
    let account = match subject.kind() {
        SubjectKind::Account | SubjectKind::Convo { .. } => true,
        SubjectKind::Record(_) | SubjectKind::Message { .. } | SubjectKind::Umbrae(_) => false,
    };
    let mut conn = pool.acquire().await?;
    let labels = ctx
        .labeler
        .active_labels(&mut conn, &subject.to_param(), ctx.now)
        .await?;
    drop(conn);
    // A message's takedown is a recorded decision: the message is still up.
    let in_force = if matches!(subject.kind(), SubjectKind::Message { .. }) {
        Enforcement::None
    } else {
        Enforcement::of(status.takendown, status.suspend_until, ctx.now)
    };
    let state = if in_force != Enforcement::None {
        if account {
            in_force.as_str()
        } else {
            "removed"
        }
    } else if !labels.is_empty() {
        "labeled"
    } else {
        "none"
    };
    let takedown = acts
        .iter()
        .rev()
        .find(|a| a.takedown_scope.is_some() && a.reversed_at.is_none())
        .and_then(|a| a.takedown_scope);
    let mut e = json!({"state": state});
    match state {
        "labeled" => e["scope"] = "app".into(),
        "none" => {}
        _ => {
            if let Some(scope) = takedown {
                e["scope"] = scope.into();
            }
        }
    }
    if !labels.is_empty() {
        e["labels"] = json!(labels);
    }
    if let Some(t) = in_force.expires_at() {
        e["expiresAt"] = serve(t).into();
    }
    Ok(e)
}

/// Load and compute one subject from `events` (oldest first); `None` when
/// it has no listed action.
///
/// # Errors
///
/// A database error.
pub async fn load_subject(
    pool: &PgPool,
    ctx: &Ctx<'_>,
    status: StatusRow,
    events: &[PublicEvent],
) -> Result<Option<Subject>, sqlx::Error> {
    let s = compute(pool, ctx, status, events, false).await?;
    Ok(Some(s).filter(|s| !s.actions.is_empty()))
}

/// The subject computed from `events` (oldest first), listed action or not.
/// `hide_status_time`: with no action, not even the status row's time dates it.
async fn compute(
    pool: &PgPool,
    ctx: &Ctx<'_>,
    status: StatusRow,
    events: &[PublicEvent],
    hide_status_time: bool,
) -> Result<Subject, sqlx::Error> {
    let mut acts = actions(events, status.key.kind());
    // A takedown's policies, resolved against the
    // instance list; strings that resolve to nothing are not served.
    if acts.iter().any(|a| a.policies_joined.is_some()) {
        let mut conn = pool.acquire().await?;
        let list =
            crate::model::settings::policy_list(&mut conn, ctx.labeler.id, ctx.service_did).await?;
        for a in &mut acts {
            a.policies = crate::model::inbox::policies::policy_views(
                &list,
                a.policies_joined.as_deref(),
                ctx.policy_default_url,
            );
        }
    }
    let newest_event = events.last().map_or(status.updated_at, |e| e.created_at);
    let enforcement = enforcement(pool, ctx, &status, &acts).await?;
    let mut conn = pool.acquire().await?;
    let appeal = appeal::derive(
        &mut conn,
        ctx.labeler.id,
        &status.key,
        ctx.window_months,
        ctx.now,
    )
    .await?;
    let created_at = match (acts.first(), &appeal.ticket) {
        (Some(a), _) => a.created_at,
        (None, _)
            if !hide_status_time && start::started_in(&mut conn, status.created_at).await? =>
        {
            status.created_at
        }
        (None, Some(t)) => t.created_at,
        (None, None) => ctx.now,
    };
    Ok(Subject {
        status,
        actions: acts,
        created_at,
        newest_event,
        enforcement,
        appeal,
    })
}

/// The SQL of the viewer's actioned subjects with their sort values: `id`,
/// `labeler_id`, `created` (first public non-reversal event of the status
/// row's labeler), `updated` (module docs) and `ticket_status`, each status
/// row read in its own labeler's case space. It ends at the
/// labeler filter, `= ANY(`.
fn listed_sql() -> String {
    // Account and record statuses only, each paired with its own account
    // and record events (an empty-convo conversation's events fold into the
    // account's status but do not list it), and with its appeal ticket.
    format!(
        "SELECT s.id, s.labeler_id, x.created,
                GREATEST(x.newest, s.updated_at, t.updated_at,
                         CASE WHEN t.id IS NOT NULL THEN coalesce(s.last_appealed_at, t.created_at) END,
                         t.closed_at) AS updated,
                t.status AS ticket_status
         FROM moderation_subject_status s
         JOIN LATERAL (
             SELECT min(e.created_at) FILTER (WHERE e.action <> 'modEventReverseTakedown') AS created,
                    max(e.created_at) AS newest
             FROM moderation_event e
             WHERE {} AND e.subject_type IN ('account', 'record')
               AND e.labeler_id = s.labeler_id
               AND e.action IN {PUBLIC_EVENTS_SQL} AND {}
         ) x ON x.created IS NOT NULL
         LEFT JOIN LATERAL (
             SELECT r.id, r.status, r.created_at, r.updated_at, r.closed_at FROM report r
             WHERE {} AND r.labeler_id = s.labeler_id AND {}
             ORDER BY (r.status = 'closed'), CASE WHEN r.status <> 'closed' THEN r.id END DESC,
                      r.closed_at DESC NULLS FIRST, r.id DESC
             LIMIT 1
         ) t ON true
         WHERE {} AND s.labeler_id = ANY(",
        sql::status_event_join("s", "e"),
        start::visible_sql("e.created_at"),
        sql::inbox_ticket_join("s", "r"),
        start::visible_sql("r.created_at"),
        sql::account_or_record_status_sql("s")
    )
}

#[derive(sqlx::FromRow)]
struct Listed {
    id: i64,
    labeler_id: i64,
    created: DateTime<Utc>,
    updated: DateTime<Utc>,
}

/// The `listActionedSubjects` answer for `did` over the labelers of
/// `scope`: one newest-first stream by the sort field,
/// ties broken by labeler id then status row id, each item read in its own
/// labeler's context and naming its public DID as `src`. `ctx` gives the
/// request's values; its labeler is replaced by each item's.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn list_page(
    pool: &PgPool,
    ctx: &Ctx<'_>,
    scope: &[InboxLabeler],
    did: &str,
    p: &Params,
) -> Result<Value, Error> {
    let limit = p.limit(50, 100)?;
    let filter = p.one("filter").unwrap_or("all");
    if !matches!(filter, "all" | "pending" | "resolved" | "unread") {
        return Err(XrpcError::invalid_request("Invalid filter").into());
    }
    let col = match p.one("sortField").unwrap_or("updatedAt") {
        "updatedAt" => "updated",
        "createdAt" => "created",
        _ => return Err(XrpcError::invalid_request("Invalid sortField").into()),
    };
    let asc = match p.one("sortDirection").unwrap_or("desc") {
        "desc" => false,
        "asc" => true,
        _ => return Err(XrpcError::invalid_request("Invalid sortDirection").into()),
    };
    let after = p.one("cursor").map(cursor::decode_in).transpose()?;
    let w = watermarks(pool, did).await?.get(Section::Subjects);
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT q.id, q.labeler_id, q.created, q.updated FROM ({}",
        listed_sql()
    ));
    qb.push_bind(ids(scope))
        .push(") AND s.did = ")
        .push_bind(did.to_owned())
        .push(") q WHERE true");
    match filter {
        "pending" => {
            qb.push(" AND q.ticket_status IS NOT NULL AND q.ticket_status <> 'closed'");
        }
        "resolved" => {
            qb.push(" AND q.ticket_status = 'closed'");
        }
        "unread" => {
            if let Some(w) = w {
                qb.push(format!(" AND {} > ", ms_sql("q.updated")))
                    .push_bind(w);
            }
        }
        _ => {}
    }
    let (cmp, dir) = if asc { (">", "ASC") } else { ("<", "DESC") };
    if let Some((t, labeler, id)) = after {
        qb.push(format!(" AND (q.{col}, q.labeler_id, q.id) {cmp} ("))
            .push_bind(t)
            .push(", ")
            .push_bind(labeler)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(format!(
        " ORDER BY q.{col} {dir}, q.labeler_id {dir}, q.id {dir} LIMIT "
    ))
    .push_bind(limit + 1);
    let mut rows: Vec<Listed> = qb.build_query_as().fetch_all(pool).await?;
    let more = rows.len() as i64 > limit;
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let mut subjects = Vec::with_capacity(rows.len());
    for r in &rows {
        let Some(l) = scope.iter().find(|l| l.id == r.labeler_id) else {
            continue;
        };
        let ctx = ctx.with(l);
        let status: StatusRow = sqlx::query_as(&format!(
            "SELECT {STATUS_COLUMNS} FROM {STATUS_FROM} WHERE s.id = $1"
        ))
        .bind(r.id)
        .fetch_one(pool)
        .await?;
        let subject = status.key.to_subject();
        let events = public_events(pool, l.id, &subject, Some(LIST_EVENTS)).await?;
        if let Some(mut s) = load_subject(pool, &ctx, status, &events).await? {
            // The list's own values: the first action over the whole history.
            s.created_at = r.created;
            let mut v = s.list_view(&l.public, w);
            v["actionCount"] = action_count(pool, l.id, &subject).await?.into();
            v["updatedAt"] = serve(r.updated).into();
            v["isRead"] = is_read(r.updated, w).into();
            subjects.push(v);
        }
    }
    let mut body = json!({"subjects": subjects});
    if more && let Some(last) = rows.last() {
        let t = if col == "updated" {
            last.updated
        } else {
            last.created
        };
        body["cursor"] = cursor::encode_in(t, last.labeler_id, last.id).into();
    }
    Ok(body)
}

/// `GET /xrpc/tools.ozone.inbox.listActionedSubjects`.
pub async fn list_actioned_subjects(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let v = match access::viewer(&st, &headers, LIST_ACTIONED_SUBJECTS, &p).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let now = match compat::db_now(&st.pool).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    let scope = list_scope(&st, &v);
    match list_page(&st.pool, &Ctx::of(&st, now), &scope, &v.did, &p).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// `400 NotFound` for a subject that is not the viewer's or has no action.
pub fn not_found() -> XrpcError {
    XrpcError::bad_request(
        "NotFound",
        "No subject was found, or the authenticated account does not own the subject",
    )
}

/// Parse `getActionedSubject`'s `subject` for `viewer`: the status key
/// `(did, path, '')` of the viewer's DID or of an at-URI of the viewer's (a
/// message's synthetic URI names a message status with convo id `''`).
///
/// # Errors
///
/// `400 NotFound` (another account's subject, a malformed one).
pub fn parse_own_subject(subject: &str, viewer: &str) -> Result<StatusKey, XrpcError> {
    let (did, path) = if subject.starts_with("did:") {
        (subject.to_owned(), String::new())
    } else {
        let (d, c, r) = compat::split_uri(subject).ok_or_else(not_found)?;
        (d.to_owned(), format!("{c}/{r}"))
    };
    if did != viewer {
        return Err(not_found());
    }
    Ok(StatusKey::new(&did, &path, ""))
}

/// The whole history of `key`'s subject in `ctx`'s labeler, computed;
/// `None` when it has no status row there or no listed action.
///
/// # Errors
///
/// A database error.
pub async fn full_subject(
    pool: &PgPool,
    ctx: &Ctx<'_>,
    key: &StatusKey,
) -> Result<Option<Subject>, sqlx::Error> {
    let Some(status) = compat::status_row(pool, ctx.labeler.id, key).await? else {
        return Ok(None);
    };
    let events = public_events(pool, ctx.labeler.id, &status.key.to_subject(), None).await?;
    load_subject(pool, ctx, status, &events).await
}

/// [`full_subject`] for an appeal's answer: also a subject with no listed
/// action, since the actions appealed may all predate the inbox start. `None`
/// only without a status row. `tag_only`: the appeal rests on a tag, which the
/// status row's time would date.
///
/// # Errors
///
/// A database error.
pub async fn appealed_subject(
    pool: &PgPool,
    ctx: &Ctx<'_>,
    key: &StatusKey,
    tag_only: bool,
) -> Result<Option<Subject>, sqlx::Error> {
    let Some(status) = compat::status_row(pool, ctx.labeler.id, key).await? else {
        return Ok(None);
    };
    let events = public_events(pool, ctx.labeler.id, &status.key.to_subject(), None).await?;
    compute(pool, ctx, status, &events, tag_only)
        .await
        .map(Some)
}

/// The `getActionedSubject` answer for `viewer`.
///
/// # Errors
///
/// `400 NotFound`; a bad parameter; a database error.
pub async fn detail(
    pool: &PgPool,
    ctx: &Ctx<'_>,
    viewer: &str,
    p: &Params,
) -> Result<Value, Error> {
    let limit = p.limit(50, 100)? as usize;
    let subject = p
        .one("subject")
        .ok_or_else(|| XrpcError::invalid_request("subject is required"))?;
    let key = parse_own_subject(subject, viewer)?;
    let s = full_subject(pool, ctx, &key).await?.ok_or_else(not_found)?;
    let core = s.status.key.to_subject();
    let w = watermarks(pool, viewer).await?.get(Section::Subjects);
    // Newest first; the cursor is `<createdAt>::<id>` of the last one sent.
    let mut page: Vec<&Action> = s.actions.iter().rev().collect();
    if let Some(c) = p.one("cursor") {
        let (t, id) = cursor::decode(c)?;
        page.retain(|a| (a.created_at, a.id) < (t, id));
    }
    let more = page.len() > limit;
    page.truncate(limit);
    let mut v = s.base_view(&ctx.labeler.public, w, None);
    v["actions"] = json!(page.iter().map(|a| action_view(a)).collect::<Vec<_>>());
    if more && let Some(last) = page.last() {
        v["cursor"] = cursor::encode(last.created_at, last.id).into();
    }
    // A record subject carries its record, an account who it is.
    match core.kind() {
        SubjectKind::Record(_) => {
            let uri = core.to_param();
            let cid = s.status.record_cid.as_deref();
            if let Some(r) = super::record::record(pool, &uri, cid).await? {
                v["record"] = r;
            }
        }
        SubjectKind::Account => {
            if let Some(a) = super::record::account(pool, core.did()).await? {
                v["account"] = a;
            }
        }
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } | SubjectKind::Umbrae(_) => {}
    }
    if let Some(r) = reports_summary(pool, ctx.labeler.id, &core.report_key()).await? {
        v["reports"] = r;
    }
    Ok(v)
}

/// The `reportsSummary` of the subject's non-appeal reports in labeler
/// `labeler_id` (Ozone's): distinct reason types and the
/// first and last report days, truncated to midnight UTC; `None` when never
/// reported. No ids, counts or reporters.
///
/// # Errors
///
/// A database error.
pub async fn reports_summary(
    pool: &PgPool,
    labeler_id: i64,
    key: &subj::ReportKey,
) -> Result<Option<Value>, sqlx::Error> {
    type Row = (
        Option<Vec<String>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    );
    let p = key.pred("");
    let (types, first, last): Row = p
        .bind(
            sqlx::query_as(&format!(
                "SELECT array_agg(DISTINCT report_type ORDER BY report_type),
                        date_trunc('day', min(created_at), 'UTC'),
                        date_trunc('day', max(created_at), 'UTC')
                 FROM report WHERE labeler_id = $1 AND NOT ({APPEAL_REPORT_SQL}) AND {} AND {}",
                start::visible_sql("created_at"),
                p.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_one(pool)
        .await?;
    Ok(match (types, first, last) {
        (Some(t), Some(f), Some(l)) => Some(json!({
            "reasonTypes": t,
            "firstReportedOn": serve(f),
            "lastReportedOn": serve(l),
        })),
        _ => None,
    })
}

/// `GET /xrpc/tools.ozone.inbox.getActionedSubject`.
pub async fn get_actioned_subject(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = Params::parse(q.as_deref());
    let v = match access::viewer(&st, &headers, GET_ACTIONED_SUBJECT, &p).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let now = match compat::db_now(&st.pool).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    match detail(&st.pool, &Ctx::of(&st, now), &v.did, &p).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: i64, action: &str, create: &[&str], negate: &[&str], d: Option<i32>) -> PublicEvent {
        PublicEvent {
            id,
            action: action.to_owned(),
            create_label_vals: create.iter().map(|s| (*s).to_owned()).collect(),
            negate_label_vals: negate.iter().map(|s| (*s).to_owned()).collect(),
            duration_in_hours: d,
            target_services: None,
            policies: None,
            created_at: DateTime::from_timestamp(1_700_000_000 + id * 60, 0).unwrap(),
        }
    }

    #[test]
    fn reversals_pair_per_value_and_are_not_listed() {
        let mut label_only = ev(3, "modEventTakedown", &[], &[], Some(24));
        label_only.target_services = Some("appview".into());
        let events = [
            ev(1, "modEventTakedown", &[], &[], None),
            ev(2, "modEventReverseTakedown", &[], &[], None),
            label_only,
            ev(4, "modEventLabel", &["spam", "rude"], &[], None),
            ev(5, "modEventLabel", &[], &["spam"], None),
            ev(6, "modEventLabel", &["!takedown"], &[], None),
            ev(7, "modEventLabel", &[], &["rude"], None),
            ev(8, "modEventTakedown", &[], &[], Some(0)),
        ];
        let a = actions(&events, SubjectType::Account);
        let kinds: Vec<_> = a.iter().map(|x| (x.id, x.kind)).collect();
        assert_eq!(
            kinds,
            [
                (1, "accountTakedown"),
                (3, "accountSuspended"),
                (4, "labelApplied"),
                (5, "labelRemoved"),
                (7, "labelRemoved"),
                (8, "accountTakedown"),
            ]
        );
        assert_eq!(a[0].reversed_at, Some(events[1].created_at));
        assert_eq!(a[0].takedown_scope, Some("network"));
        assert_eq!(a[1].takedown_scope, Some("app"));
        assert_eq!(a[1].reversed_at, None);
        assert_eq!(
            a[1].expires_at,
            Some(events[2].created_at + TimeDelta::hours(24))
        );
        // A two-value action takes the later of its values' negations.
        assert_eq!(a[2].reversed_at, Some(events[6].created_at));
        assert_eq!(a[3].labels, ["spam"]);
        assert_eq!(a[5].expires_at, None, "0 hours is permanent");
        let record = actions(&events[..1], SubjectType::Record);
        assert_eq!(record[0].kind, "contentRemoved");
        // A message's: paired with its reversal, served with no scope.
        let message = actions(&events[..2], SubjectType::Message);
        assert_eq!(message.len(), 1);
        assert_eq!(message[0].reversed_at, Some(events[1].created_at));
        let v = action_view(&message[0]);
        assert_eq!(v["type"], "actionTaken");
        assert!(v.get("scope").is_none());
        assert_eq!(takedown_scope(Some("appview,pds")), "network");
        let v = action_view(&a[1]);
        assert_eq!(v["scope"], "app");
        assert!(v.get("labels").is_none());
        assert_eq!(action_view(&a[2])["labels"], json!(["spam", "rude"]));
    }
}
