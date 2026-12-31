//! Inbox appeals, `tools.ozone.inbox.appealActionedSubject`:
//! the checks, the queue and the rows. The
//! handler is [`crate::xrpc::inbox::appeal`].
//!
//! **Input** ([`AppealInput::parse`]): `subject` (`repoRef` or
//! `strongRef`); `action`, a closed union of `#actionRef {id}`, `#labelRef
//! {val}` and `#takedownRef {}` (any other `$type` is `400 InvalidRequest`);
//! `reason` (at most 2000 graphemes and 20,000 bytes); `labelRef.val` at
//! most 128 bytes; U+0000 refused in either; `modTool` as the report layer stores it. All
//! before any transaction, writing nothing.
//!
//! **Checks**, in order, each refusing with no row ([`check`]), once the
//! inbox has started ([`super::start`], which bounds what the inbox shows and
//! not what may be appealed); the configured reason list is not asked, since
//! an appeal is always accepted: (1) the subject parses and its collection is
//! moderable; (2) the action resolves (an `actionRef`'s event; a `labelRef`'s
//! newest label event on the subject creating `val`, never
//! `!takedown`/`!suspend`; a `takedownRef`'s newest takedown, only while in
//! force: the status row `takendown` and no later reversal), an unresolved
//! reference being `403 NotAppealable`; (3) a non-member must be the event's
//! subject DID, the event must be appealable, and its window open (`403
//! AppealWindowExpired`); (4) the subjects agree, and a non-member is the
//! subject's DID; (5) the subject has a status row and, with no action
//! named, something to appeal: an appealable event, a public action the inbox
//! shows, an older public action and active enforcement, or, on an account
//! with none of these, a tag of `[inbox] appealable_tags` it holds now
//! ([`AppealPlan::tag_only`]); (6) the queue
//! ([`select_queue`], outside any transaction); (6a) a lock-free pre-check of
//! the eligibility decided under the chain-tip lock.
//!
//! **Under the chain-tip lock** ([`under_lock`]): a `takedownRef`'s
//! takedown is re-checked in force; Ozone's ticket history
//! ([`super::appeal::Eligibility::exhausted`]) and the pending flags
//! decide `403 AlreadyAppealed`; an appeal that rests on a tag needs the
//! account to hold one still, and after a closed appeal a listed tag it holds
//! that was added since counts as a new action. No answer names a tag. Then the caller writes the
//! `modEventReport` with the appeal columns, and [`insert_ticket`] the
//! report row at once: queue and status from step 6, `action_event_ids`
//! the resolved event, `created_at`/`updated_at` the event's, `queued_at` a
//! clock read, and the router's routing note.

#![deny(clippy::wildcard_enum_match_arm)]

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgConnection;

use super::action::PUBLIC_EVENTS_SQL;
use super::appeal::{
    APPEAL_REPORT_SQL, INBOX_APPEAL_REASON, candidates, eligibility, flag_pending,
    latest_appealable_after, latest_appealable_at, window_open,
};
use crate::config::InboxConfig;
use crate::db::OrderedTx;
use crate::error::XrpcError;
use crate::model::events::{AppealColumns, mod_tool};
use crate::model::reports::check_no_nul;
use crate::model::reports::router::{
    Assignment, enabled_queues, insert_routing_note, load_account_tags, resolve_assignment,
};
use crate::model::subject::keys::EVENT_KEY_COLUMNS;
use crate::model::subject::{EventKey, Subject, SubjectKind, SubjectType};
use crate::xrpc::inbox::InboxLabeler;

/// The lexicon of the method, the prefix of its action `$type`s.
pub const NSID: &str = "tools.ozone.inbox.appealActionedSubject";

/// The lexicon's grapheme bound on `reason` (`maxGraphemes`).
pub const MAX_REASON_GRAPHEMES: usize = 2000;
/// The lexicon's byte bound on `reason`.
pub const MAX_REASON_BYTES: usize = 20_000;
/// The bound on `labelRef.val`: `com.atproto.label.defs#label.val`'s.
pub const MAX_LABEL_BYTES: usize = 128;

/// `403 NotAppealable`.
pub fn not_appealable() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "NotAppealable",
        Some("The subject cannot be appealed"),
    )
}

/// `403 AppealWindowExpired`.
pub fn window_expired() -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "AppealWindowExpired",
        Some("The appeal window for this action has closed"),
    )
}

/// `403 AlreadyAppealed`, with Ozone's two messages.
pub fn already_appealed(active: bool) -> XrpcError {
    XrpcError::new(
        StatusCode::FORBIDDEN,
        "AlreadyAppealed",
        Some(if active {
            "Awaiting decision on previous appeal"
        } else {
            "No new appealable action since the previous appeal"
        }),
    )
}

/// The action reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionRef {
    /// `#actionRef {id}`.
    Action(i64),
    /// `#labelRef {val}`.
    Label(String),
    /// `#takedownRef {}`.
    Takedown,
}

impl ActionRef {
    /// The full input `$type`, stored in `appeal_action_type`.
    pub fn lexicon_type(&self) -> String {
        let name = match self {
            Self::Action(_) => "actionRef",
            Self::Label(_) => "labelRef",
            Self::Takedown => "takedownRef",
        };
        format!("{NSID}#{name}")
    }
}

/// A checked input.
#[derive(Debug, Clone)]
pub struct AppealInput {
    /// The input subject and its CID; `None` for a well-formed subject
    /// outside the moderable collections (step 1 refuses it).
    pub subject: Option<(Subject, Option<String>)>,
    /// The action reference.
    pub action: Option<ActionRef>,
    /// The caller's reason.
    pub reason: Option<String>,
    /// `modTool`'s stored bytes.
    pub mod_tool: Option<Vec<u8>>,
}

impl AppealInput {
    /// The input checks (module docs).
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn parse(body: &Value) -> Result<Self, XrpcError> {
        let bad = |m: &'static str| XrpcError::invalid_request(m);
        let o = body
            .as_object()
            .ok_or_else(|| bad("the body must be an object"))?;
        let subject_v = o.get("subject").ok_or_else(|| bad("subject is required"))?;
        // A subject outside the moderable collections, and a message or a
        // conversation (chat subjects take no inbox appeal), reach step 1's
        // refusal.
        let subject = match crate::xrpc::create_report::parse_subject(subject_v) {
            Ok(s) if appealable_kind(&s.0) => Some(s),
            Ok(_) => None,
            Err(e) if e.body().error == "UnknownCollection" => None,
            Err(e) => return Err(e),
        };
        let action = match o.get("action") {
            None | Some(Value::Null) => None,
            Some(a) => Some(parse_action(a)?),
        };
        let reason = match o.get("reason") {
            None | Some(Value::Null) => None,
            Some(Value::String(r)) => {
                if r.len() > MAX_REASON_BYTES
                    || unicode_segmentation::UnicodeSegmentation::graphemes(r.as_str(), true)
                        .count()
                        > MAX_REASON_GRAPHEMES
                {
                    return Err(bad("reason is too long"));
                }
                check_no_nul("reason", r)?;
                Some(r.clone())
            }
            Some(_) => return Err(bad("reason must be a string")),
        };
        let mod_tool = match o.get("modTool") {
            None | Some(Value::Null) => None,
            Some(t) => Some(mod_tool::parse(t)?.into_bytes()),
        };
        Ok(Self {
            subject,
            action,
            reason,
            mod_tool,
        })
    }
}

fn parse_action(a: &Value) -> Result<ActionRef, XrpcError> {
    let bad = |m: &'static str| XrpcError::invalid_request(m);
    let ty = a
        .get("$type")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("action.$type is required"))?;
    let name = ty
        .strip_prefix(NSID)
        .unwrap_or(ty)
        .strip_prefix('#')
        .ok_or_else(|| bad("action has an unknown $type"))?;
    match name {
        "actionRef" => {
            let id = a
                .get("id")
                .and_then(Value::as_i64)
                .filter(|i| *i >= 1)
                .ok_or_else(|| bad("actionRef.id must be a positive integer"))?;
            Ok(ActionRef::Action(id))
        }
        "labelRef" => {
            let val = a
                .get("val")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| bad("labelRef.val is required"))?;
            if val.len() > MAX_LABEL_BYTES {
                return Err(bad("labelRef.val is too long"));
            }
            check_no_nul("labelRef.val", val)?;
            Ok(ActionRef::Label(val.to_owned()))
        }
        "takedownRef" => Ok(ActionRef::Takedown),
        _ => Err(bad("action has an unknown $type")),
    }
}

/// Whether `s` is a kind an inbox appeal takes: an account or a record. An
/// Umbrae post has no author items, so no appeal.
pub fn appealable_kind(s: &Subject) -> bool {
    match s.kind() {
        SubjectKind::Account | SubjectKind::Record(_) => true,
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } | SubjectKind::Umbrae(_) => false,
    }
}

/// The resolved event of step 2.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Resolved {
    /// The event id.
    pub id: i64,
    /// Its short action name.
    pub action: String,
    /// Its subject.
    #[sqlx(flatten)]
    pub key: EventKey,
    /// Its subject CID.
    pub subject_cid: Option<String>,
    /// Its created values.
    pub create_label_vals: Vec<String>,
    /// Its time.
    pub created_at: DateTime<Utc>,
}

impl Resolved {
    /// Whether it is appealable.
    pub fn appealable(&self) -> bool {
        self.action == "modEventTakedown"
            || (self.action == "modEventLabel"
                && self.create_label_vals.iter().any(|v| !v.trim().is_empty()))
    }
}

fn resolved_sql() -> String {
    format!(
        "SELECT id, action, {EVENT_KEY_COLUMNS}, subject_cid, create_label_vals, created_at \
         FROM moderation_event"
    )
}

/// Whether takedown `id` of labeler `labeler_id` on `(did, path)` is still
/// in force: its status row there is `takendown` and no reverseTakedown of
/// that labeler on the subject has a higher id.
///
/// # Errors
///
/// A database error.
pub async fn in_force(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
    id: i64,
) -> Result<bool, sqlx::Error> {
    let status = subject.status_key().pred("");
    let events = subject.event_key().pred("");
    let sql = format!(
        "SELECT coalesce((SELECT takendown FROM moderation_subject_status
                          WHERE labeler_id = $1 AND {}), false)
            AND NOT EXISTS (SELECT 1 FROM moderation_event
                            WHERE action = 'modEventReverseTakedown' AND id > $2
                              AND labeler_id = $1 AND {})",
        status.render(3),
        events.render(3 + status.params())
    );
    let q = status.bind(sqlx::query_scalar(&sql).bind(labeler_id).bind(id));
    events.bind(q).fetch_one(conn).await
}

/// Step 2: resolve `action` on the input subject `(did, path)` in labeler
/// `labeler_id`'s case space (another labeler's event resolves to nothing).
/// "Newest" is the highest id: ids are drawn under the chain-tip lock, so
/// they follow the one database clock's order.
///
/// # Errors
///
/// A database error.
pub async fn resolve(
    conn: &mut PgConnection,
    labeler_id: i64,
    action: &ActionRef,
    subject: &Subject,
) -> Result<Option<Resolved>, sqlx::Error> {
    let resolved = resolved_sql();
    let events = subject.event_key().pred("");
    match action {
        ActionRef::Action(id) => {
            sqlx::query_as(&format!("{resolved} WHERE id = $1 AND labeler_id = $2"))
                .bind(id)
                .bind(labeler_id)
                .fetch_optional(conn)
                .await
        }
        ActionRef::Label(v) if v == "!takedown" || v == "!suspend" => Ok(None),
        ActionRef::Label(v) => {
            events
                .bind(
                    sqlx::query_as(&format!(
                        "{resolved} WHERE action = 'modEventLabel' AND $1 = ANY(create_label_vals)
                           AND labeler_id = $2 AND {}
                         ORDER BY id DESC LIMIT 1",
                        events.render(3)
                    ))
                    .bind(v)
                    .bind(labeler_id),
                )
                .fetch_optional(conn)
                .await
        }
        ActionRef::Takedown => {
            let t: Option<Resolved> = events
                .bind(
                    sqlx::query_as(&format!(
                        "{resolved} WHERE action = 'modEventTakedown' AND labeler_id = $1 AND {}
                         ORDER BY id DESC LIMIT 1",
                        events.render(2)
                    ))
                    .bind(labeler_id),
                )
                .fetch_optional(&mut *conn)
                .await?;
            match t {
                Some(t) if in_force(conn, labeler_id, subject, t.id).await? => Ok(Some(t)),
                _ => Ok(None),
            }
        }
    }
}

/// What the checks decided: the appeal to file.
#[derive(Debug, Clone)]
pub struct AppealPlan {
    /// The labeler whose case space the appeal is filed in.
    pub labeler_id: i64,
    /// The appealed subject.
    pub subject: Subject,
    /// Its CID (the resolved event's, else the input's).
    pub cid: Option<String>,
    /// The resolved event.
    pub resolved: Option<Resolved>,
    /// The action reference given.
    pub action: Option<ActionRef>,
    /// The caller.
    pub caller: String,
    /// Whether the caller files on the author's behalf.
    pub on_behalf: bool,
    /// The queue.
    pub assignment: Assignment,
    /// It rests on a tag of `[inbox] appealable_tags` alone.
    pub tag_only: bool,
}

impl AppealPlan {
    /// The event's appeal columns.
    pub fn columns(&self) -> AppealColumns {
        AppealColumns {
            action_type: self.action.as_ref().map(ActionRef::lexicon_type),
            action_id: match &self.action {
                Some(ActionRef::Action(id)) => Some(*id),
                _ => None,
            },
            label: match &self.action {
                Some(ActionRef::Label(v)) => Some(v.clone()),
                _ => None,
            },
            submitted_by: self.on_behalf.then(|| self.caller.clone()),
        }
    }
}

/// Step 5 with no action named: whether `subject` has something to appeal in
/// `labeler`'s case space (Ozone's rule): an appealable event of any date, a
/// public action the inbox shows, or an older public action while the subject
/// is `enforced` or carries a label.
async fn has_something_to_appeal(
    conn: &mut PgConnection,
    labeler: &InboxLabeler,
    subject: &Subject,
    enforced: bool,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let events = subject.event_key();
    if latest_appealable_at(conn, labeler.id, &events)
        .await?
        .is_some()
    {
        return Ok(true);
    }
    let p = events.pred("");
    let (public, shown): (bool, bool) = p
        .bind(
            sqlx::query_as(&format!(
                "SELECT count(*) > 0,
                        coalesce(bool_or(action <> 'modEventReverseTakedown' AND {}), false)
                 FROM moderation_event
                 WHERE action IN {PUBLIC_EVENTS_SQL} AND labeler_id = $1 AND {}",
                super::start::visible_sql("created_at"),
                p.render(2)
            ))
            .bind(labeler.id),
        )
        .fetch_one(&mut *conn)
        .await?;
    if shown || !public {
        return Ok(shown);
    }
    Ok(enforced
        || !labeler
            .active_labels(conn, &subject.to_param(), now)
            .await?
            .is_empty())
}

/// The tags of `listed` that account `subject` holds now in labeler
/// `labeler_id`; none for any other subject.
async fn held_tags(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
    listed: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    if listed.is_empty() || !matches!(subject.kind(), SubjectKind::Account) {
        return Ok(Vec::new());
    }
    let p = subject.status_key().pred("");
    let held: Option<Vec<String>> = p
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT tags FROM moderation_subject_status WHERE labeler_id = $1 AND {}",
                p.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(conn)
        .await?;
    let held = held.unwrap_or_default();
    Ok(listed
        .iter()
        .filter(|t| held.contains(t))
        .cloned()
        .collect())
}

/// The newest tag event of labeler `labeler_id` on `subject` after `after`
/// that added one of `tags` and did not also remove it.
async fn latest_tagged_after(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
    tags: &[String],
    after: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    if tags.is_empty() {
        return Ok(None);
    }
    let p = subject.event_key().pred("");
    p.bind(
        sqlx::query_scalar(&format!(
            "SELECT max(created_at) FROM moderation_event
             WHERE labeler_id = $1 AND created_at > $2 AND action = 'modEventTag'
               AND EXISTS (SELECT 1 FROM unnest($3::text[]) t
                           WHERE t = ANY(added_tags) AND NOT t = ANY(removed_tags))
               AND {}",
            p.render(4)
        ))
        .bind(labeler_id)
        .bind(after)
        .bind(tags),
    )
    .fetch_one(conn)
    .await
}

/// Steps 1–6a (module docs), in `labeler`'s case space. `member` is whether
/// the caller is an active member; `now` the request's database clock read.
///
/// # Errors
///
/// `403 NotAppealable`, `403 AppealWindowExpired`, `403 AlreadyAppealed`,
/// `400` input errors, or `500`. None writes a row.
#[allow(clippy::too_many_arguments)]
pub async fn check(
    pool: &sqlx::PgPool,
    labeler: &InboxLabeler,
    input: &AppealInput,
    caller: &str,
    member: bool,
    rules: &InboxConfig,
    now: DateTime<Utc>,
) -> Result<AppealPlan, XrpcError> {
    let db = |e: sqlx::Error| crate::error::Error::from(e).to_xrpc();
    let labeler_id = labeler.id;
    let mut c = pool.acquire().await.map_err(db)?;
    // 0. The inbox has started (`[inbox] start_at`).
    if !super::start::started_in(&mut c, now).await.map_err(db)? {
        return Err(super::start::not_started());
    }
    // 1. The subject, in a moderable collection.
    let (input_subject, input_cid) = input.subject.clone().ok_or_else(not_appealable)?;
    // 2. Resolve.
    let resolved = match &input.action {
        Some(a) => Some(
            resolve(&mut c, labeler_id, a, &input_subject)
                .await
                .map_err(db)?
                .ok_or_else(not_appealable)?,
        ),
        None => None,
    };
    // 3. The resolved event.
    if let Some(r) = &resolved {
        if !member && r.key.did() != caller {
            return Err(not_appealable());
        }
        if !r.appealable() {
            return Err(not_appealable());
        }
        if !window_open(r.created_at, rules.appeal_window_months, now) {
            return Err(window_expired());
        }
    }
    // 4. The appealed subject.
    let (subject, cid) = match &resolved {
        Some(r) => {
            // The resolved event is on the input subject: its type, path
            // and convo id, and never a chat subject.
            let resolved_subject = r.key.to_subject();
            if r.key.event_match() != input_subject.event_key()
                || !appealable_kind(&resolved_subject)
            {
                return Err(not_appealable());
            }
            (resolved_subject, r.subject_cid.clone().or(input_cid))
        }
        None => (input_subject, input_cid),
    };
    if !member && subject.did() != caller {
        return Err(not_appealable());
    }
    // 5. A status row, and with no action named something to appeal.
    let status = subject.status_key().pred("");
    let enforced: Option<bool> = status
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT takendown OR coalesce(suspend_until > $2, false)
                 FROM moderation_subject_status WHERE labeler_id = $1 AND {}",
                status.render(3)
            ))
            .bind(labeler_id)
            .bind(now),
        )
        .fetch_optional(&mut *c)
        .await
        .map_err(db)?;
    let enforced = enforced.ok_or_else(not_appealable)?;
    let tag_only = resolved.is_none()
        && !has_something_to_appeal(&mut c, labeler, &subject, enforced, now)
            .await
            .map_err(db)?;
    // 6. The queue, outside any transaction.
    let assignment = select_queue(
        &mut c,
        labeler_id,
        &subject,
        resolved.as_ref(),
        input.action.as_ref(),
    )
    .await
    .map_err(db)?;
    // 6a. The lock-free pre-check of the eligibility decided under the
    // chain-tip lock, the tag's included.
    eligible(
        &mut c,
        labeler_id,
        &subject,
        resolved.as_ref().map(|r| r.created_at),
        tag_only,
        rules,
        now,
    )
    .await?;
    Ok(AppealPlan {
        labeler_id,
        on_behalf: caller != subject.did(),
        subject,
        cid,
        resolved,
        action: input.action.clone(),
        caller: caller.to_owned(),
        assignment,
        tag_only,
    })
}

/// An appeal's eligibility on `conn` (lock-free in step 6a, then again
/// under the chain-tip lock): Ozone's ticket history for the resolved
/// action's time, or with no action the newest appealable event after the
/// last close still in its window, the adding of a listed tag the account
/// holds now included; then the pending flags. With `tag_only` such a tag
/// must be held now.
///
/// # Errors
///
/// `403 NotAppealable`, `403 AlreadyAppealed`, or `500`.
pub async fn eligible(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
    action_at: Option<DateTime<Utc>>,
    tag_only: bool,
    rules: &InboxConfig,
    now: DateTime<Utc>,
) -> Result<(), XrpcError> {
    let db = |e: sqlx::Error| crate::error::Error::from(e).to_xrpc();
    let (open, closed) = candidates(conn, labeler_id, &subject.report_key())
        .await
        .map_err(db)?;
    let e = eligibility(open.as_ref(), closed.as_ref());
    let tags = if action_at.is_none() {
        held_tags(conn, labeler_id, subject, &rules.appealable_tags)
            .await
            .map_err(db)?
    } else {
        Vec::new()
    };
    if tag_only && tags.is_empty() {
        return Err(not_appealable());
    }
    let mut at = action_at;
    if at.is_none()
        && !e.has_active
        && let Some(last) = e.last_closed_at
    {
        let action = latest_appealable_after(conn, labeler_id, &subject.event_key(), last)
            .await
            .map_err(db)?;
        let tagged = latest_tagged_after(conn, labeler_id, subject, &tags, last)
            .await
            .map_err(db)?;
        at = action
            .max(tagged)
            .filter(|t| window_open(*t, rules.appeal_window_months, now));
    }
    if e.exhausted(at) {
        return Err(already_appealed(e.has_active));
    }
    if flag_pending(conn, labeler_id, &subject.status_key())
        .await
        .map_err(db)?
    {
        return Err(already_appealed(true));
    }
    Ok(())
}

/// Step 6 (module docs), as Ozone's.
///
/// # Errors
///
/// A database error.
pub async fn select_queue(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
    resolved: Option<&Resolved>,
    action: Option<&ActionRef>,
) -> Result<Assignment, sqlx::Error> {
    let did = subject.did();
    if let Some(r) = resolved {
        let key = subject.report_key();
        let p = key.pred("");
        let queues: Vec<i32> = p
            .bind(
                sqlx::query_scalar(&format!(
                    "SELECT queue_id FROM report
                     WHERE NOT ({APPEAL_REPORT_SQL}) AND $1 = ANY(action_event_ids)
                       AND labeler_id = $2 AND {}",
                    p.render(3)
                ))
                .bind(r.id)
                .bind(labeler_id),
            )
            .fetch_all(&mut *conn)
            .await?;
        if let Some(first) = queues.first()
            && *first > 0
            && queues.iter().all(|q| q == first)
        {
            return Ok(Assignment {
                queue_id: *first,
                routing_note: None,
            });
        }
    }
    let queues = enabled_queues(&mut *conn, labeler_id).await?;
    if let Some(ActionRef::Label(val)) = action {
        let mut matching = queues
            .iter()
            .filter(|q| q.recommended_labels.iter().any(|l| l == val));
        if let (Some(q), None) = (matching.next(), matching.next()) {
            return Ok(Assignment {
                queue_id: q.id,
                routing_note: None,
            });
        }
    }
    // The router's matcher: the subject DID's account tags as both the reporter's
    // and the account's, also on behalf (Ozone passes the subject DID).
    let tags = load_account_tags(&mut *conn, labeler_id, &queues, &[did]).await?;
    let none = Vec::new();
    let mine = tags.get(did).unwrap_or(&none);
    let (kind, collection) = match subject.kind() {
        SubjectKind::Record(r) => (SubjectType::Record, Some(r.collection().to_owned())),
        SubjectKind::Umbrae(h) => (SubjectType::Record, Some(h.collection().to_owned())),
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => {
            (SubjectType::Account, None)
        }
    };
    Ok(resolve_assignment(
        kind.queue_name(),
        collection.as_deref(),
        INBOX_APPEAL_REASON,
        &queues,
        None,
        mine,
        mine,
    ))
}

/// The checks under the chain-tip lock (module docs).
///
/// # Errors
///
/// `403 NotAppealable` (a `takedownRef`'s takedown no longer in force, or the
/// tag the appeal rests on gone),
/// `403 AlreadyAppealed`, or `500`.
pub async fn under_lock(
    tx: &mut OrderedTx,
    plan: &AppealPlan,
    rules: &InboxConfig,
) -> Result<(), XrpcError> {
    let db = |e: sqlx::Error| crate::error::Error::from(e).to_xrpc();
    let now = tx.db_now().await.map_err(db)?;
    let conn = tx
        .after_chain_tip()
        .map_err(|e| crate::intake::tx_error(e.into()))?;
    if let (Some(ActionRef::Takedown), Some(r)) = (&plan.action, &plan.resolved)
        && !in_force(conn, plan.labeler_id, &r.key.to_subject(), r.id)
            .await
            .map_err(db)?
    {
        return Err(not_appealable());
    }
    eligible(
        conn,
        plan.labeler_id,
        &plan.subject,
        plan.resolved.as_ref().map(|r| r.created_at),
        plan.tag_only,
        rules,
        now,
    )
    .await
}

/// The immediate ticket (module docs) for the appeal event `event_id` at
/// `created_at`; `is_automated` from its `modTool` (`parseModTool`); the
/// routing note by `service_did`.
///
/// # Errors
///
/// A database error.
pub async fn insert_ticket(
    tx: &mut OrderedTx,
    plan: &AppealPlan,
    event_id: i64,
    created_at: DateTime<Utc>,
    is_automated: bool,
    service_did: &str,
) -> Result<i64, sqlx::Error> {
    let queued = plan.assignment.queued();
    let queued_at: Option<DateTime<Utc>> = if queued {
        Some(
            sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(tx.conn())
                .await?,
        )
    } else {
        None
    };
    let account = Subject::from_stored(
        SubjectType::Account,
        plan.subject.did(),
        "",
        None,
        None,
        None,
    );
    // The event's reporter flag, or the report layer's subject mute.
    let reporter_muted: Option<bool> =
        sqlx::query_scalar("SELECT reporter_muted FROM moderation_event WHERE id = $1")
            .bind(event_id)
            .fetch_one(tx.conn())
            .await?;
    let is_muted = reporter_muted == Some(true)
        || crate::model::events::muted_now(tx.conn(), plan.labeler_id, &account).await?;
    // The report priority, from the settings read now.
    let pair =
        crate::model::settings::priority_pair(tx.conn(), plan.labeler_id, service_did).await?;
    let level = pair.resolve(INBOX_APPEAL_REASON);
    let (record_path, convo_id, message_id) = plan.subject.report_key().storage();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO report
             (event_id, queue_id, queued_at, action_event_ids, is_muted, is_automated, status,
              report_type, did, record_path, reporter_did, created_at, updated_at,
              priority_level, priority_score, priority_target_minutes, labeler_id,
              convo_id, subject_message_id)
         VALUES ($1, $2, $3, $4, $5, $11, $6, $7, $8, $9, $8, $10, $10, $12, $13, $14, $15,
                 $16, $17)
         RETURNING id",
    )
    .bind(event_id)
    .bind(plan.assignment.queue_id)
    .bind(queued_at)
    .bind(plan.resolved.as_ref().map(|r| vec![r.id]))
    .bind(is_muted)
    .bind(if queued { "queued" } else { "open" })
    .bind(INBOX_APPEAL_REASON)
    .bind(plan.subject.did())
    .bind(&record_path)
    .bind(created_at)
    .bind(is_automated)
    .bind(level.map(|l| l.id.clone()))
    .bind(level.map(|l| l.score))
    .bind(level.map(|l| l.target_minutes))
    .bind(plan.labeler_id)
    .bind(convo_id)
    .bind(message_id)
    .fetch_one(tx.conn())
    .await?;
    if let Some(note) = &plan.assignment.routing_note {
        insert_routing_note(tx.conn(), id, note, created_at, service_did).await?;
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_checks() {
        use serde_json::json;
        let subject = json!({"$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"});
        let ok = AppealInput::parse(&json!({
            "subject": subject,
            "action": {"$type": format!("{NSID}#actionRef"), "id": 7},
            "reason": "please",
        }))
        .unwrap();
        assert_eq!(ok.action, Some(ActionRef::Action(7)));
        // Graphemes, not chars: 1000 five-char family emoji are 1000.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}".repeat(1000);
        assert!(AppealInput::parse(&json!({"subject": subject, "reason": family})).is_ok());
        assert_eq!(
            ActionRef::Label("x".into()).lexicon_type(),
            format!("{NSID}#labelRef")
        );
        for bad in [
            json!({"subject": subject, "action": {"$type": format!("{NSID}#otherRef")}}),
            json!({"subject": subject, "action": {"$type": format!("{NSID}#actionRef"), "id": 0}}),
            json!({"subject": subject, "action": {"$type": format!("{NSID}#labelRef"), "val": "x".repeat(129)}}),
            json!({"subject": subject, "action": {"$type": format!("{NSID}#labelRef"), "val": "a\u{0}"}}),
            json!({"subject": subject, "reason": "r\u{0}"}),
            json!({"subject": subject, "reason": "é".repeat(2001)}),
            json!({"action": {"$type": format!("{NSID}#takedownRef")}}),
        ] {
            let e = AppealInput::parse(&bad).unwrap_err();
            assert_eq!(e.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        // A collection outside the moderable set reaches step 1's refusal.
        let other = AppealInput::parse(&json!({"subject": {
            "$type": "com.atproto.repo.strongRef",
            "uri": "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.nearhorizon.feed.post/1",
            "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}}))
        .unwrap();
        assert!(other.subject.is_none());
    }
}
