//! The queue router's batch: one batch turns up to [`BATCH_SIZE`] new `modEventReport`
//! events into `report` rows, each routed to a queue or to `-1`.
//!
//! Ported from Ozone's queue service (`insertReportsFromEvents`,
//! `resolveAssignment`, `parseModTool`, `hasTagCriteria`,
//! `getQueueRoutingNote`, `findMatchingQueue`). In one report-layer transaction
//! ([`materialize_batch`]):
//!
//! 1. lock the `report_router_cursor` row;
//! 2. read the next report events above the cursor, by ascending id, each
//!    with its `isMuted` (below);
//! 3. load the enabled, live queues and, only when a queue has tag criteria
//!    and non-empty subject and report types, the account status-row tags
//!    of the batch's reporters and subjects;
//! 4. resolve each event's queue and build its row;
//! 5. insert the rows `ON CONFLICT (event_id) DO NOTHING`, with Ozone's
//!    routing note for each new row routed by tag criteria;
//! 6. advance the cursor to the batch's highest event id.
//!
//! **Per labeler**: the router reads the event log once
//! and routes each event into its own labeler's case space: the report row
//! carries the event's `labeler_id`, and steps 3–4 (queues, tags, priority
//! settings) and the mute derivation read that labeler's rows only.
//!
//! **Routing never depends on content**: the router reads the event's
//! subject (DID, collection), its reason, `modTool.meta`, and account status
//! tags; it reads no snapshot table.
//!
//! **Times**. `created_at` is the event's. `queued_at` and
//! `updated_at` are the transaction's one database clock read
//! ([`OrderedTx::report_now`]) after the cursor lock, not the
//! router process's own clock.
//!
//! **`isMuted`**: true when the latest `modEventMute` or
//! `modEventUnmute` on the subject's account `(did, '')` below the report
//! event's id is a mute whose `created_at + durationInHours` is later than
//! the report event's `created_at` (a zero-hour mute is not, as the
//! fold reads it).
//!
//! **A row that cannot be built** (an Umbrae post whose stored URI the
//! running build cannot parse) is skipped: `event = "report_router_skipped"`
//! with its id, counted in [`SKIPPED_METRIC`], and the cursor still advances
//! past it. Any other
//! error fails the batch, which the caller rolls back.
//!
//! **Router notes**: the text is
//! `getQueueRoutingNote`'s (Ozone's); the note is a
//! `noteActivity` by the service DID, automated, with no previous status and
//! null `meta`, stamped with the batch's report time.

#![deny(clippy::wildcard_enum_match_arm)]

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

use crate::db::{OrderedTx, TxError};
use crate::model::events::mod_tool;
use crate::model::settings::PriorityPair;
use crate::model::subject::keys::event_key_columns;
use crate::model::subject::{EventKey, SubjectKind, sql};
use crate::xrpc::report::views::{QUEUE_COLUMNS, QueueRow};

/// The most events one batch reads (the batch of Ozone's queue router).
pub const BATCH_SIZE: i64 = 100;
/// The reason of a report event that stored none (Ozone's default).
pub const REASON_OTHER: &str = "com.atproto.moderation.defs#reasonOther";
/// The counter of report events the router skipped.
pub const SKIPPED_METRIC: &str = "cairn_report_router_skipped_total";

/// What a `modTool` says about routing (`parseModTool`): an explicit queue
/// and the automated flag. `modTool.meta` is caller input.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ToolRouting {
    /// `meta.queueId`, when it is a number.
    pub queue_id: Option<i64>,
    /// `meta.isAutomated === true`.
    pub is_automated: bool,
}

/// `parseModTool` over a decoded `modTool`.
pub(crate) fn parse_mod_tool(tool: Option<&Value>) -> ToolRouting {
    let meta = tool.and_then(|t| t.get("meta"));
    ToolRouting {
        queue_id: meta.and_then(|m| m.get("queueId")).and_then(Value::as_i64),
        is_automated: meta.and_then(|m| m.get("isAutomated")) == Some(&Value::Bool(true)),
    }
}

/// `hasTagCriteria`: the queue requires tags on the reporter or the
/// reported account.
pub(crate) fn has_tag_criteria(q: &QueueRow) -> bool {
    !q.reporter_tags.is_empty() || !q.account_tags.is_empty()
}

fn js_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

/// `getQueueRoutingNote`: the tag values that matched `q`, or `None` when
/// none did.
pub(crate) fn routing_note(
    q: &QueueRow,
    reporter_tags: &[String],
    account_tags: &[String],
) -> Option<String> {
    let criteria: Vec<String> = [
        ("reporterTags", &q.reporter_tags, reporter_tags),
        ("accountTags", &q.account_tags, account_tags),
    ]
    .into_iter()
    .filter_map(|(field, required, actual)| {
        let matched: Vec<&String> = required.iter().filter(|t| actual.contains(t)).collect();
        (!matched.is_empty()).then(|| {
            format!(
                "{field}: {}",
                serde_json::to_string(&matched).unwrap_or_default()
            )
        })
    })
    .collect();
    if criteria.is_empty() {
        return None;
    }
    Some(format!(
        "Automatically routed to queue {} (ID {}). Matched {}.",
        js_string(&q.name),
        q.id,
        criteria.join("; ")
    ))
}

/// `findMatchingQueue`: among the enabled, live queues that match, one with
/// tag criteria beats one without, then the lowest id. The collection test
/// applies to record reports only.
pub(crate) fn find_matching_queue<'a>(
    queues: &'a [QueueRow],
    queue_kind: &str,
    collection: Option<&str>,
    report_type: Option<&str>,
    reporter_tags: &[String],
    account_tags: &[String],
) -> Option<&'a QueueRow> {
    let mut matched: Option<&QueueRow> = None;
    for q in queues {
        if !q.enabled || q.deleted_at.is_some() {
            continue;
        }
        let subject_type_match = q.subject_types.iter().any(|t| t == queue_kind);
        let collection_match = match (&q.collection, queue_kind == "record") {
            (Some(c), true) => collection == Some(c.as_str()),
            _ => true,
        };
        let report_type_match = report_type.is_some_and(|r| q.report_types.iter().any(|t| t == r));
        let reporter_tags_match =
            q.reporter_tags.is_empty() || q.reporter_tags.iter().any(|t| reporter_tags.contains(t));
        let account_tags_match =
            q.account_tags.is_empty() || q.account_tags.iter().any(|t| account_tags.contains(t));
        let tagged = has_tag_criteria(q);
        let better = match matched {
            None => true,
            Some(m) => {
                let matched_tagged = has_tag_criteria(m);
                (tagged && !matched_tagged) || (tagged == matched_tagged && q.id < m.id)
            }
        };
        if subject_type_match
            && collection_match
            && report_type_match
            && reporter_tags_match
            && account_tags_match
            && better
        {
            matched = Some(q);
        }
    }
    matched
}

/// Where a report goes (`ResolvedAssignment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// A queue id, or `-1`.
    pub queue_id: i32,
    /// The routing note of a match by tag criteria.
    pub routing_note: Option<String>,
}

impl Assignment {
    /// Whether a queue matched (status `queued`, else `open`).
    pub fn queued(&self) -> bool {
        self.queue_id != -1
    }
}

/// `resolveAssignment`: an explicit queue id wins when it names one of
/// `queues` (enabled, live), else the report is unmatched with no fallback
/// to matching; otherwise [`find_matching_queue`].
pub(crate) fn resolve_assignment(
    queue_kind: &str,
    collection: Option<&str>,
    report_type: &str,
    queues: &[QueueRow],
    explicit_queue_id: Option<i64>,
    reporter_tags: &[String],
    account_tags: &[String],
) -> Assignment {
    if let Some(id) = explicit_queue_id {
        let found = queues
            .iter()
            .find(|q| i64::from(q.id) == id && q.enabled && q.deleted_at.is_none());
        return Assignment {
            queue_id: found.map_or(-1, |q| q.id),
            routing_note: None,
        };
    }
    match find_matching_queue(
        queues,
        queue_kind,
        collection,
        Some(report_type),
        reporter_tags,
        account_tags,
    ) {
        Some(q) => Assignment {
            queue_id: q.id,
            routing_note: routing_note(q, reporter_tags, account_tags),
        },
        None => Assignment {
            queue_id: -1,
            routing_note: None,
        },
    }
}

/// A report event as the router reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct ReportEvent {
    /// The event id.
    pub id: i64,
    /// The labeler whose case space the event is in.
    pub labeler_id: i64,
    /// The reporter.
    pub created_by: String,
    /// The event's subject.
    #[sqlx(flatten)]
    pub key: EventKey,
    /// The reason.
    pub report_type: Option<String>,
    /// The stored `modTool`.
    pub mod_tool: Option<Vec<u8>>,
    /// A `modTool` kept as sent.
    pub mod_tool_json: Option<Value>,
    /// The event's time.
    pub created_at: DateTime<Utc>,
    /// `isMuted` at the event.
    pub is_muted: bool,
}

/// A report row to insert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NewReport {
    /// The report event.
    pub event_id: i64,
    /// The event's labeler: the report lands in its case space.
    pub labeler_id: i64,
    /// The destination.
    pub assignment: Assignment,
    /// The reason.
    pub report_type: String,
    /// From `modTool.meta.isAutomated`.
    pub is_automated: bool,
    /// Muted at the event.
    pub is_muted: bool,
    /// The subject DID.
    pub did: String,
    /// A record's `collection/rkey`; `''` for every other kind.
    pub record_path: String,
    /// A message's or conversation's convo id as the event holds it; null
    /// for an account or a record.
    pub convo_id: Option<String>,
    /// A message's id.
    pub subject_message_id: Option<String>,
    /// The reporter.
    pub reporter_did: String,
    /// The event's time.
    pub created_at: DateTime<Utc>,
    /// The report priority level, stamped by the caller
    /// from the instance settings read once per batch.
    pub priority: Option<crate::model::settings::PriorityLevel>,
}

/// The tags of an account status row, by DID.
pub(crate) type AccountTags = HashMap<String, Vec<String>>;

/// The row for `ev`, routed against `queues`; `None` only for an Umbrae
/// post whose stored URI cannot be parsed. Every other stored subject is
/// read as stored, so its report is never skipped. The routing type is Ozone's
/// `subjectTypeFromEvent`: a message `message`, a conversation
/// `conversation` (one with convo id `''`, whose status is the account's,
/// `account`), a record `record`, else `account`.
pub(crate) fn build_row(
    ev: &ReportEvent,
    queues: &[QueueRow],
    tags: &AccountTags,
) -> Option<NewReport> {
    let subject = ev.key.to_subject();
    let (queue_kind, collection) = match subject.kind() {
        SubjectKind::Record(r) => ("record", Some(r.collection().to_owned())),
        // An Umbrae post or repost (a stored path that is a whole URI) routes
        // as a record of its Umbrae collection, keyed by its author and full
        // URI as the event is; one this build cannot parse is skipped.
        SubjectKind::Umbrae(h) if h.is_open() => ("record", Some(h.collection().to_owned())),
        SubjectKind::Umbrae(_) => return None,
        SubjectKind::Message { .. } => ("message", None),
        SubjectKind::Convo { convo_id } if convo_id.is_empty() => ("account", None),
        SubjectKind::Convo { .. } => ("conversation", None),
        SubjectKind::Account => ("account", None),
    };
    let (record_path, convo_id, subject_message_id) = ev.key.report_storage();
    let report_type = ev
        .report_type
        .clone()
        .unwrap_or_else(|| REASON_OTHER.to_owned());
    // An undecodable stored modTool (an edited row, which the chain
    // reports) routes as if there were none.
    let tool = mod_tool::view(ev.mod_tool.as_deref(), ev.mod_tool_json.as_ref());
    let routing = parse_mod_tool(tool.as_ref());
    let none = Vec::new();
    let assignment = resolve_assignment(
        queue_kind,
        collection.as_deref(),
        &report_type,
        queues,
        routing.queue_id,
        tags.get(&ev.created_by).unwrap_or(&none),
        tags.get(ev.key.did()).unwrap_or(&none),
    );
    Some(NewReport {
        event_id: ev.id,
        labeler_id: ev.labeler_id,
        assignment,
        report_type,
        is_automated: routing.is_automated,
        is_muted: ev.is_muted,
        did: ev.key.did().to_owned(),
        record_path,
        convo_id,
        subject_message_id,
        reporter_did: ev.created_by.clone(),
        created_at: ev.created_at,
        priority: None,
    })
}

/// Labeler `labeler_id`'s enabled, live queues (routing rules
/// are per labeler).
///
/// # Errors
///
/// A database error.
pub(crate) async fn enabled_queues(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<QueueRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {QUEUE_COLUMNS} FROM report_queue
         WHERE enabled AND deleted_at IS NULL AND labeler_id = $1 ORDER BY created_at, id"
    ))
    .bind(labeler_id)
    .fetch_all(conn)
    .await
}

/// `loadAccountTags`: the account status-row tags of `dids` in labeler
/// `labeler_id`'s case space, read only when some queue has tag criteria and
/// non-empty subject and report types.
///
/// # Errors
///
/// A database error.
pub(crate) async fn load_account_tags(
    conn: &mut PgConnection,
    labeler_id: i64,
    queues: &[QueueRow],
    dids: &[&str],
) -> Result<AccountTags, sqlx::Error> {
    let uses_tags = queues
        .iter()
        .any(|q| has_tag_criteria(q) && !q.subject_types.is_empty() && !q.report_types.is_empty());
    if !uses_tags || dids.is_empty() {
        return Ok(AccountTags::new());
    }
    let mut list: Vec<&str> = dids.to_vec();
    list.sort_unstable();
    list.dedup();
    let rows: Vec<(String, Vec<String>)> = sqlx::query_as(&format!(
        "SELECT did, tags FROM moderation_subject_status
         WHERE did = ANY($1) AND {} AND labeler_id = $2",
        sql::account_status_sql("")
    ))
    .bind(&list)
    .bind(labeler_id)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Insert `row` (`ON CONFLICT (event_id) DO NOTHING`) and its routing note,
/// stamped `now` and by `service_did`. Returns the new report's id, `None`
/// when the event already had one.
///
/// # Errors
///
/// A database error.
pub(crate) async fn insert_row(
    conn: &mut PgConnection,
    row: &NewReport,
    now: DateTime<Utc>,
    service_did: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let queued = row.assignment.queued();
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO report
             (event_id, queue_id, queued_at, is_muted, is_automated, status, report_type,
              did, record_path, reporter_did, created_at, updated_at, priority_level,
              priority_score, priority_target_minutes, labeler_id, convo_id, subject_message_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
         ON CONFLICT (event_id) DO NOTHING
         RETURNING id",
    )
    .bind(row.event_id)
    .bind(row.assignment.queue_id)
    .bind(queued.then_some(now))
    .bind(row.is_muted)
    .bind(row.is_automated)
    .bind(if queued { "queued" } else { "open" })
    .bind(&row.report_type)
    .bind(&row.did)
    .bind(&row.record_path)
    .bind(&row.reporter_did)
    .bind(row.created_at)
    .bind(now)
    .bind(row.priority.as_ref().map(|p| p.id.clone()))
    .bind(row.priority.as_ref().map(|p| p.score))
    .bind(row.priority.as_ref().map(|p| p.target_minutes))
    .bind(row.labeler_id)
    .bind(&row.convo_id)
    .bind(&row.subject_message_id)
    .fetch_optional(&mut *conn)
    .await?;
    if let (Some(id), Some(note)) = (id, &row.assignment.routing_note) {
        insert_routing_note(conn, id, note, now, service_did).await?;
    }
    Ok(id)
}

/// `insertRoutingNotes` for one report (in its report's labeler).
///
/// # Errors
///
/// A database error.
pub(crate) async fn insert_routing_note(
    conn: &mut PgConnection,
    report_id: i64,
    note: &str,
    now: DateTime<Utc>,
    service_did: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO report_activity
             (report_id, activity_type, previous_status, internal_note, public_note, meta,
              is_automated, created_by, created_at, labeler_id)
         VALUES ($1, 'noteActivity', NULL, $2, NULL, NULL, true, $3, $4,
                 (SELECT labeler_id FROM report WHERE id = $1))",
    )
    .bind(report_id)
    .bind(note)
    .bind(service_did)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// What one batch did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchOutcome {
    /// Report events read.
    pub processed: usize,
    /// New report rows.
    pub inserted: usize,
    /// Of the built rows, those routed to a queue.
    pub assigned: usize,
    /// Of the built rows, those left at `-1`.
    pub unmatched: usize,
    /// Events skipped by the skip rule.
    pub skipped: usize,
    /// The cursor after the batch.
    pub cursor: i64,
}

async fn read_events(
    conn: &mut PgConnection,
    cursor: i64,
) -> Result<Vec<ReportEvent>, sqlx::Error> {
    // The subject mute is the account status's: the last mute or unmute
    // among the events that fold into it (the account's own, and a
    // conversation's with convo id '').
    sqlx::query_as(&format!(
        "SELECT e.id, e.labeler_id, e.created_by, {}, e.report_type, e.mod_tool,
                e.mod_tool_json, e.created_at,
                -- A muted reporter's report, from the
                -- event's own flag, or the subject-mute derivation.
                coalesce(e.reporter_muted, false) OR coalesce((
                    SELECT m.action = 'modEventMute'
                           AND m.created_at
                               + make_interval(hours => coalesce(m.duration_in_hours, 0))
                               > e.created_at
                    FROM moderation_event m
                    WHERE m.subject_did = e.subject_did AND {}
                      AND m.labeler_id = e.labeler_id
                      AND m.action IN ('modEventMute', 'modEventUnmute') AND m.id < e.id
                    ORDER BY m.id DESC LIMIT 1
                ), false) AS is_muted
         FROM moderation_event e
         WHERE e.action = 'modEventReport' AND e.id > $1
         ORDER BY e.id LIMIT $2",
        event_key_columns("e"),
        sql::account_status_events_sql("m")
    ))
    .bind(cursor)
    .bind(BATCH_SIZE)
    .fetch_all(conn)
    .await
}

/// One batch, in `tx` (a fresh report-layer transaction). The caller
/// commits, or rolls back on an error.
///
/// # Errors
///
/// A lock-order refusal or a database error.
pub async fn materialize_batch(
    tx: &mut OrderedTx,
    service_did: &str,
) -> Result<BatchOutcome, TxError> {
    let cursor = tx.lock_router_cursor().await?;
    let events = read_events(tx.conn(), cursor).await?;
    let mut out = BatchOutcome {
        processed: events.len(),
        cursor,
        ..BatchOutcome::default()
    };
    let Some(last) = events.last().map(|e| e.id) else {
        return Ok(out);
    };
    let now = tx.report_now().await?;
    // Each event routes into its own labeler's queues, by that labeler's
    // tags and priority settings, each read once per
    // batch.
    let mut by_labeler: HashMap<i64, (Vec<QueueRow>, AccountTags, PriorityPair)> = HashMap::new();
    for ev in &events {
        if by_labeler.contains_key(&ev.labeler_id) {
            continue;
        }
        let l = ev.labeler_id;
        let queues = enabled_queues(tx.conn(), l).await?;
        let dids: Vec<&str> = events
            .iter()
            .filter(|e| e.labeler_id == l)
            .flat_map(|e| [e.created_by.as_str(), e.key.did()])
            .collect();
        let tags = load_account_tags(tx.conn(), l, &queues, &dids).await?;
        // The priority settings.
        let priorities = crate::model::settings::priority_pair(tx.conn(), l, service_did).await?;
        by_labeler.insert(l, (queues, tags, priorities));
    }
    // `/metrics` is on the public origin: a skip on an Umbrae labeler is
    // logged at DEBUG and not counted.
    let umbrae: std::collections::HashSet<i64> =
        sqlx::query_scalar::<_, i64>("SELECT id FROM labeler WHERE umbrae_id IS NOT NULL")
            .fetch_all(tx.conn())
            .await?
            .into_iter()
            .collect();
    for ev in &events {
        let (queues, tags, priorities) = &by_labeler[&ev.labeler_id];
        let Some(mut row) = build_row(ev, queues, tags) else {
            if umbrae.contains(&ev.labeler_id) {
                tracing::debug!(
                    event = "report_router_skipped",
                    event_id = ev.id,
                    labeler_id = ev.labeler_id
                );
            } else {
                tracing::warn!(event = "report_router_skipped", event_id = ev.id);
                metrics::counter!(SKIPPED_METRIC).increment(1);
            }
            out.skipped += 1;
            continue;
        };
        row.priority = priorities.resolve(&row.report_type).cloned();
        if row.assignment.queued() {
            out.assigned += 1;
        } else {
            out.unmatched += 1;
        }
        if insert_row(tx.conn(), &row, now, service_did)
            .await?
            .is_some()
        {
            out.inserted += 1;
        }
    }
    sqlx::query(
        "UPDATE service_state SET value = jsonb_build_object('event_id', $1::bigint),
                                  updated_at = $2
         WHERE key = 'report_router_cursor'",
    )
    .bind(last)
    .bind(now)
    .execute(tx.conn())
    .await?;
    out.cursor = last;
    Ok(out)
}

/// [`materialize_batch`] in its own transaction, committed; rolled back on
/// an error.
///
/// # Errors
///
/// A lock-order refusal or a database error; nothing is written.
pub async fn run_batch(pool: &PgPool, service_did: &str) -> Result<BatchOutcome, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    match materialize_batch(&mut tx, service_did).await {
        Ok(out) => {
            tx.commit().await?;
            Ok(out)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}
