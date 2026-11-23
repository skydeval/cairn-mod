//! The report layer: `report_queue`, `report`, `report_activity`,
//! `moderator_assignment` and `report_stat`, ids kept.
//!
//! - **Queues**: a queue created with the admin password (`admin_token`) is
//!   the operator's; the JSON lists become arrays, a null or missing list
//!   `'{}'`, a missing `strictAccess` `false`; soft-deleted queues kept.
//! - **Reports**: a null `queueId` (not yet routed) is `-1`, Ozone's own
//!   reading, with `report_queue_unassigned`; a null reporter is its event's
//!   `createdBy`; a report whose message id is `''` follows its event's
//!   mapping (the conversation's when its convo id is not empty, else the
//!   account's).
//! - **Activities**: the `tools.ozone.report.defs#` prefix dropped; a type
//!   outside cairn's list is a `noteActivity` carrying the original in
//!   `meta.ozoneActivityType`.
//! - **Statistics**: the group key built as Ozone's `groupKey`; of two rows
//!   for one day and group, the latest computation is kept and the other
//!   held.

use std::collections::HashMap;

use serde_json::{Value, json};

use super::super::items::DataItem;
use super::super::nulls::{CopyTable, Src, col};
use super::super::read::{Col, SrcRow, Ty, select, strings};
use super::super::refusal::Refusal;
use super::util::{Stream, int4, ints, opt_time_field};
use super::{Ctx, Out};
use crate::db::copy::{Batch, Field as F};
use crate::model::labeler::PRIMARY;

const Q: &str = "report_queue";
const R: &str = "report";
const A: &str = "report_activity";
const M: &str = "moderator_assignment";
const S: &str = "report_stat";

/// `report_queue`'s `COPY`.
pub const QUEUE_COPY: CopyTable = CopyTable {
    table: "report_queue",
    columns: &[
        col("id", Src::Direct(Q, "id"), true),
        col("labeler_id", Src::Const, true),
        col("name", Src::Direct(Q, "name"), true),
        col("subject_types", Src::Direct(Q, "subjectTypes"), true),
        col("collection", Src::Direct(Q, "collection"), false),
        col("report_types", Src::Direct(Q, "reportTypes"), true),
        col("reporter_tags", Src::Direct(Q, "reporterTags"), true),
        col("account_tags", Src::Direct(Q, "accountTags"), true),
        col("description", Src::Direct(Q, "description"), false),
        col(
            "recommended_policies",
            Src::Direct(Q, "recommendedPolicies"),
            true,
        ),
        col(
            "recommended_labels",
            Src::Direct(Q, "recommendedLabels"),
            true,
        ),
        col("created_by", Src::Direct(Q, "createdBy"), true),
        col("created_at", Src::Direct(Q, "createdAt"), true),
        col("updated_at", Src::Direct(Q, "updatedAt"), true),
        col("enabled", Src::Direct(Q, "enabled"), true),
        col("strict_access", Src::Direct(Q, "strictAccess"), true),
        col("deleted_at", Src::Direct(Q, "deletedAt"), false),
    ],
};

const QUEUE_COLS: &[Col] = &[
    ("id", Ty::Int),
    ("name", Ty::Text),
    ("subjectTypes", Ty::Json),
    ("collection", Ty::Text),
    ("reportTypes", Ty::Json),
    ("reporterTags", Ty::Json),
    ("accountTags", Ty::Json),
    ("description", Ty::Text),
    ("recommendedPolicies", Ty::Json),
    ("recommendedLabels", Ty::Json),
    ("createdBy", Ty::Text),
    ("createdAt", Ty::Text),
    ("updatedAt", Ty::Text),
    ("enabled", Ty::Bool),
    ("strictAccess", Ty::Bool),
    ("deletedAt", Ty::Text),
];

/// Copy the queues.
///
/// # Errors
///
/// A source row no Ozone writer produces, or a failed read or write.
pub async fn queues(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let sql = select(&ctx.shape, Q, QUEUE_COLS, "ORDER BY t.id");
    let mut s = Stream::open(ctx.src, "imp_queue", Q, sql).await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(Q, rows.len() as u64);
        let mut batch = Batch::new(QUEUE_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(Q, row);
            let id = r.req_int("id", &"a queue")?;
            let key = format!("queue {id}");
            let created_by = r.req_text("createdBy", &key)?;
            let created_by = if created_by == "admin_token" {
                items.push(DataItem::transformed(
                    Q,
                    id,
                    "queue_admin_token_operator",
                    json!({}),
                ));
                "operator".to_owned()
            } else {
                created_by
            };
            let id4 = int4(Some(id), &key)?.unwrap_or_default();
            batch.push(&[
                F::Int4(id4),
                F::Int8(PRIMARY),
                F::Text(r.req_text("name", &key)?),
                F::TextArray(strings(r.json("subjectTypes")?.as_ref())),
                F::text_opt(r.text("collection")?),
                F::TextArray(strings(r.json("reportTypes")?.as_ref())),
                F::TextArray(strings(r.json("reporterTags")?.as_ref())),
                F::TextArray(strings(r.json("accountTags")?.as_ref())),
                F::text_opt(r.text("description")?),
                F::TextArray(strings(r.json("recommendedPolicies")?.as_ref())),
                F::TextArray(strings(r.json("recommendedLabels")?.as_ref())),
                F::Text(created_by),
                F::Timestamptz(r.req_time("createdAt", &key)?),
                F::Timestamptz(r.req_time("updatedAt", &key)?),
                F::Bool(r.boolean("enabled")?.unwrap_or(true)),
                F::Bool(r.boolean("strictAccess")?.unwrap_or(false)),
                opt_time_field(&r, "deletedAt", Q, &id.to_string(), &mut items)?,
            ]);
        }
        out.copy(&QUEUE_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

/// `report`'s `COPY`.
pub const REPORT_COPY: CopyTable = CopyTable {
    table: "report",
    columns: &[
        col("id", Src::Direct(R, "id"), true),
        col("labeler_id", Src::Const, true),
        col("event_id", Src::Direct(R, "eventId"), true),
        col("queue_id", Src::Direct(R, "queueId"), true),
        col("queued_at", Src::Direct(R, "queuedAt"), false),
        col("action_event_ids", Src::Direct(R, "actionEventIds"), false),
        col("action_note", Src::Direct(R, "actionNote"), false),
        col("is_muted", Src::Direct(R, "isMuted"), true),
        col("is_automated", Src::Direct(R, "isAutomated"), true),
        col("status", Src::Direct(R, "status"), true),
        col("report_type", Src::Direct(R, "reportType"), true),
        col("priority_level", Src::Direct(R, "priorityLevel"), false),
        col("priority_score", Src::Direct(R, "priorityScore"), false),
        col(
            "priority_target_minutes",
            Src::Direct(R, "priorityTargetMinutes"),
            false,
        ),
        col("did", Src::Direct(R, "did"), true),
        col("record_path", Src::Direct(R, "recordPath"), true),
        col(
            "reporter_did",
            Src::Derived(
                "report_reporter_did",
                &[(R, "reporterDid"), ("moderation_event", "createdBy")],
            ),
            true,
        ),
        col("created_at", Src::Direct(R, "createdAt"), true),
        col("updated_at", Src::Direct(R, "updatedAt"), true),
        col("closed_at", Src::Direct(R, "closedAt"), false),
        col("assigned_to", Src::Direct(R, "assignedTo"), false),
        col("assigned_at", Src::Direct(R, "assignedAt"), false),
        col("convo_id", Src::Direct(R, "subjectConvoId"), false),
        col(
            "subject_message_id",
            Src::Direct(R, "subjectMessageId"),
            false,
        ),
    ],
};

const REPORT_COLS: &[Col] = &[
    ("id", Ty::Int),
    ("eventId", Ty::Int),
    ("queueId", Ty::Int),
    ("queuedAt", Ty::Text),
    ("actionEventIds", Ty::Json),
    ("actionNote", Ty::Text),
    ("isMuted", Ty::Bool),
    ("isAutomated", Ty::Bool),
    ("status", Ty::Text),
    ("reportType", Ty::Text),
    ("priorityLevel", Ty::Text),
    ("priorityScore", Ty::Int),
    ("priorityTargetMinutes", Ty::Int),
    ("did", Ty::Text),
    ("recordPath", Ty::Text),
    ("reporterDid", Ty::Text),
    ("createdAt", Ty::Text),
    ("updatedAt", Ty::Text),
    ("closedAt", Ty::Text),
    ("assignedTo", Ty::Text),
    ("assignedAt", Ty::Text),
    ("subjectConvoId", Ty::Text),
    ("subjectMessageId", Ty::Text),
];

/// The report statuses cairn stores.
const STATUSES: [&str; 5] = ["open", "queued", "assigned", "escalated", "closed"];

/// The report's chat subject, by its event's mapping: a message id of `''`
/// is no message, and the report is the conversation's (a non-empty convo
/// id) or the account's. Returns the message id and convo id to store, and
/// the item, if any.
pub fn report_chat_subject(
    message_id: Option<String>,
    convo_id: Option<String>,
) -> (Option<String>, Option<String>, Option<&'static str>) {
    match message_id.as_deref() {
        Some("") => match convo_id.as_deref() {
            Some(c) if !c.is_empty() => (None, convo_id, Some("message_ref_empty_id")),
            _ => (None, None, Some("chat_ref_as_account")),
        },
        _ => (message_id, convo_id, None),
    }
}

/// The `createdBy` of each event id, from the source.
async fn creators(ctx: &mut Ctx<'_>, ids: &[i64]) -> Result<HashMap<i64, String>, Refusal> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id::bigint, \"createdBy\"::text FROM moderation_event WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(&mut *ctx.src)
    .await
    .map_err(|e| Refusal::source_read(&e, "moderation_event"))?;
    Ok(rows.into_iter().collect())
}

/// Copy the reports.
///
/// # Errors
///
/// A source row no Ozone writer produces, or a failed read or write.
pub async fn reports(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let sql = select(&ctx.shape, R, REPORT_COLS, "ORDER BY t.id");
    let mut s = Stream::open(ctx.src, "imp_report", R, sql).await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(R, rows.len() as u64);
        // The lookups: the reporters of the rows that have none.
        let mut missing = Vec::new();
        for row in &rows {
            let r = SrcRow::new(R, row);
            if r.text("reporterDid")?.is_none() {
                missing.push(r.req_int("eventId", &"a report")?);
            }
        }
        let by = creators(ctx, &missing).await?;
        let mut batch = Batch::new(REPORT_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(R, row);
            let id = r.req_int("id", &"a report")?;
            let key = format!("report {id}");
            let sid = id.to_string();
            let event_id = r.req_int("eventId", &key)?;
            let queue_id = match r.int("queueId")? {
                Some(q) => q,
                None => {
                    items.push(DataItem::transformed(
                        R,
                        id,
                        "report_queue_unassigned",
                        json!({}),
                    ));
                    -1
                }
            };
            let status = r.req_text("status", &key)?;
            if !STATUSES.contains(&status.as_str()) {
                return Err(Refusal::SourceInvalid(format!(
                    "{key}: status {status:?} is not one Ozone writes"
                )));
            }
            let reporter = match r.text("reporterDid")? {
                Some(d) => d,
                None => {
                    let d = by.get(&event_id).cloned().ok_or_else(|| {
                        Refusal::SourceInvalid(format!(
                            "{key}: no reporter, and its event {event_id} is not in the source"
                        ))
                    })?;
                    items.push(DataItem::transformed(
                        R,
                        id,
                        "report_reporter_filled",
                        json!({}),
                    ));
                    d
                }
            };
            let (message_id, convo_id, chat) =
                report_chat_subject(r.text("subjectMessageId")?, r.text("subjectConvoId")?);
            if let Some(reason) = chat {
                items.push(DataItem::transformed(R, id, reason, json!({})));
            }
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Int8(event_id),
                F::Int4(int4(Some(queue_id), &key)?.unwrap_or(-1)),
                opt_time_field(&r, "queuedAt", R, &sid, &mut items)?,
                ints(r.json("actionEventIds")?.as_ref(), &key)?.map_or(F::Null, F::Int8Array),
                F::text_opt(r.text("actionNote")?),
                F::Bool(r.boolean("isMuted")?.unwrap_or(false)),
                F::Bool(r.boolean("isAutomated")?.unwrap_or(false)),
                F::Text(status),
                F::Text(r.req_text("reportType", &key)?),
                F::text_opt(r.text("priorityLevel")?),
                F::int4_opt(int4(r.int("priorityScore")?, &key)?),
                F::int4_opt(int4(r.int("priorityTargetMinutes")?, &key)?),
                F::Text(r.req_text("did", &key)?),
                F::Text(r.text("recordPath")?.unwrap_or_default()),
                F::Text(reporter),
                F::Timestamptz(r.req_time("createdAt", &key)?),
                F::Timestamptz(r.req_time("updatedAt", &key)?),
                opt_time_field(&r, "closedAt", R, &sid, &mut items)?,
                F::text_opt(r.text("assignedTo")?),
                opt_time_field(&r, "assignedAt", R, &sid, &mut items)?,
                F::text_opt(convo_id),
                F::text_opt(message_id),
            ]);
        }
        out.copy(&REPORT_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

/// `report_activity`'s `COPY`.
pub const ACTIVITY_COPY: CopyTable = CopyTable {
    table: "report_activity",
    columns: &[
        col("id", Src::Direct(A, "id"), true),
        col("labeler_id", Src::Const, true),
        col("report_id", Src::Direct(A, "reportId"), true),
        col("activity_type", Src::Direct(A, "activityType"), true),
        col("previous_status", Src::Direct(A, "previousStatus"), false),
        col("internal_note", Src::Direct(A, "internalNote"), false),
        col("public_note", Src::Direct(A, "publicNote"), false),
        col("meta", Src::Direct(A, "meta"), false),
        col("is_automated", Src::Direct(A, "isAutomated"), true),
        col("created_by", Src::Direct(A, "createdBy"), true),
        col("created_at", Src::Direct(A, "createdAt"), true),
    ],
};

const ACTIVITY_COLS: &[Col] = &[
    ("id", Ty::Int),
    ("reportId", Ty::Int),
    ("activityType", Ty::Text),
    ("previousStatus", Ty::Text),
    ("internalNote", Ty::Text),
    ("publicNote", Ty::Text),
    ("meta", Ty::Json),
    ("isAutomated", Ty::Bool),
    ("createdBy", Ty::Text),
    ("createdAt", Ty::Text),
];

/// The activity types cairn stores.
const ACTIVITY_TYPES: [&str; 7] = [
    "queueActivity",
    "assignmentActivity",
    "escalationActivity",
    "closeActivity",
    "reopenActivity",
    "noteActivity",
    "unassignmentActivity",
];

/// An activity's stored type and `meta`: the prefix dropped; a type outside
/// cairn's list as `noteActivity` with the original in
/// `meta.ozoneActivityType`. `Err` names a `meta` that is neither an
/// object nor null on such a row.
#[allow(clippy::result_unit_err)]
pub fn activity_type(t: &str, meta: Option<Value>) -> Result<(String, Option<Value>, bool), ()> {
    let short = t.strip_prefix("tools.ozone.report.defs#").unwrap_or(t);
    if ACTIVITY_TYPES.contains(&short) {
        return Ok((short.to_owned(), meta, false));
    }
    let meta = match meta {
        None | Some(Value::Null) => json!({"ozoneActivityType": t}),
        Some(Value::Object(mut m)) => {
            m.insert("ozoneActivityType".into(), Value::String(t.to_owned()));
            Value::Object(m)
        }
        Some(_) => return Err(()),
    };
    Ok(("noteActivity".to_owned(), Some(meta), true))
}

/// Copy the activities.
///
/// # Errors
///
/// A source row no Ozone writer produces, or a failed read or write.
pub async fn activities(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let sql = select(&ctx.shape, A, ACTIVITY_COLS, "ORDER BY t.id");
    let mut s = Stream::open(ctx.src, "imp_activity", A, sql).await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(A, rows.len() as u64);
        let mut batch = Batch::new(ACTIVITY_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(A, row);
            let id = r.req_int("id", &"an activity")?;
            let key = format!("report activity {id}");
            let t = r.req_text("activityType", &key)?;
            let (t, meta, mapped) = activity_type(&t, r.json("meta")?).map_err(|()| {
                Refusal::SourceInvalid(format!(
                    "{key}: an activity type cairn does not store, with a meta that is not an object"
                ))
            })?;
            if mapped {
                items.push(DataItem::transformed(
                    A,
                    id,
                    "report_activity_type_mapped",
                    json!({}),
                ));
            }
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Int8(r.req_int("reportId", &key)?),
                F::Text(t),
                F::text_opt(r.text("previousStatus")?),
                F::text_opt(r.text("internalNote")?),
                F::text_opt(r.text("publicNote")?),
                F::jsonb_opt(meta.filter(|m| !m.is_null())),
                F::Bool(r.boolean("isAutomated")?.unwrap_or(false)),
                F::Text(r.req_text("createdBy", &key)?),
                F::Timestamptz(r.req_time("createdAt", &key)?),
            ]);
        }
        out.copy(&ACTIVITY_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

/// `moderator_assignment`'s `COPY`.
pub const ASSIGNMENT_COPY: CopyTable = CopyTable {
    table: "moderator_assignment",
    columns: &[
        col("id", Src::Direct(M, "id"), true),
        col("labeler_id", Src::Const, true),
        col("did", Src::Direct(M, "did"), true),
        col("report_id", Src::Direct(M, "reportId"), false),
        col("queue_id", Src::Direct(M, "queueId"), false),
        col("start_at", Src::Direct(M, "startAt"), true),
        col("end_at", Src::Direct(M, "endAt"), false),
    ],
};

const ASSIGNMENT_COLS: &[Col] = &[
    ("id", Ty::Int),
    ("did", Ty::Text),
    ("reportId", Ty::Int),
    ("queueId", Ty::Int),
    ("startAt", Ty::Text),
    ("endAt", Ty::Text),
];

/// Copy the assignments, ended ones included.
///
/// # Errors
///
/// A source row no Ozone writer produces, or a failed read or write.
pub async fn assignments(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let sql = select(&ctx.shape, M, ASSIGNMENT_COLS, "ORDER BY t.id");
    let mut s = Stream::open(ctx.src, "imp_assignment", M, sql).await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(M, rows.len() as u64);
        let mut batch = Batch::new(ASSIGNMENT_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(M, row);
            let id = r.req_int("id", &"an assignment")?;
            let key = format!("assignment {id}");
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Text(r.req_text("did", &key)?),
                F::int8_opt(r.int("reportId")?),
                F::int4_opt(int4(r.int("queueId")?, &key)?),
                F::Timestamptz(r.req_time("startAt", &key)?),
                opt_time_field(&r, "endAt", M, &id.to_string(), &mut items)?,
            ]);
        }
        out.copy(&ASSIGNMENT_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

/// `report_stat`'s `COPY`.
pub const STAT_COPY: CopyTable = CopyTable {
    table: "report_stat",
    columns: &[
        col("id", Src::Direct(S, "id"), true),
        col("labeler_id", Src::Const, true),
        col("date", Src::Direct(S, "date"), true),
        col(
            "group_key",
            Src::Derived(
                "report_stat_group_key",
                &[(S, "queueId"), (S, "moderatorDid"), (S, "reportTypes")],
            ),
            true,
        ),
        col("queue_id", Src::Direct(S, "queueId"), false),
        col("moderator_did", Src::Direct(S, "moderatorDid"), false),
        col("report_types", Src::Direct(S, "reportTypes"), false),
        col("inbound_count", Src::Direct(S, "inboundCount"), false),
        col("pending_count", Src::Direct(S, "pendingCount"), false),
        col(
            "closure_target_overdue_count",
            Src::Direct(S, "closureTargetOverdueCount"),
            false,
        ),
        col(
            "closure_target_met_count",
            Src::Direct(S, "closureTargetMetCount"),
            false,
        ),
        col(
            "closure_target_missed_count",
            Src::Direct(S, "closureTargetMissedCount"),
            false,
        ),
        col("closed_count", Src::Direct(S, "closedCount"), false),
        col("actioned_count", Src::Direct(S, "actionedCount"), false),
        col(
            "acknowledged_count",
            Src::Direct(S, "acknowledgedCount"),
            false,
        ),
        col("escalated_count", Src::Direct(S, "escalatedCount"), false),
        col(
            "label_action_count",
            Src::Direct(S, "labelActionCount"),
            false,
        ),
        col("tag_action_count", Src::Direct(S, "tagActionCount"), false),
        col(
            "takedown_action_count",
            Src::Direct(S, "takedownActionCount"),
            false,
        ),
        col("aht_sample_count", Src::Direct(S, "ahtSampleCount"), false),
        col(
            "resolution_sample_count",
            Src::Direct(S, "resolutionSampleCount"),
            false,
        ),
        col("aht_duration_sec", Src::Direct(S, "ahtDurationSec"), false),
        col(
            "resolution_duration_sec",
            Src::Direct(S, "resolutionDurationSec"),
            false,
        ),
        col("action_rate", Src::Direct(S, "actionRate"), false),
        col(
            "avg_handling_time_sec",
            Src::Direct(S, "avgHandlingTimeSec"),
            false,
        ),
        col(
            "avg_resolution_time_sec",
            Src::Direct(S, "avgResolutionTimeSec"),
            false,
        ),
        col("computed_at", Src::Direct(S, "computedAt"), true),
        col("finalized", Src::Const, true),
    ],
};

/// The `int` count columns, in [`STAT_COPY`]'s order after `report_types`
/// (the two duration sums are `bigint` and come after the sample counts).
const STAT_INTS: [&str; 13] = [
    "inboundCount",
    "pendingCount",
    "closureTargetOverdueCount",
    "closureTargetMetCount",
    "closureTargetMissedCount",
    "closedCount",
    "actionedCount",
    "acknowledgedCount",
    "escalatedCount",
    "labelActionCount",
    "tagActionCount",
    "takedownActionCount",
    "ahtSampleCount",
];

const STAT_COLS: &[Col] = &[
    ("id", Ty::Int),
    ("date", Ty::Text),
    ("queueId", Ty::Int),
    ("moderatorDid", Ty::Text),
    ("reportTypes", Ty::Json),
    ("inboundCount", Ty::Int),
    ("pendingCount", Ty::Int),
    ("closureTargetOverdueCount", Ty::Int),
    ("closureTargetMetCount", Ty::Int),
    ("closureTargetMissedCount", Ty::Int),
    ("closedCount", Ty::Int),
    ("actionedCount", Ty::Int),
    ("acknowledgedCount", Ty::Int),
    ("escalatedCount", Ty::Int),
    ("labelActionCount", Ty::Int),
    ("tagActionCount", Ty::Int),
    ("takedownActionCount", Ty::Int),
    ("ahtSampleCount", Ty::Int),
    ("resolutionSampleCount", Ty::Int),
    ("ahtDurationSec", Ty::Int),
    ("resolutionDurationSec", Ty::Int),
    ("actionRate", Ty::Int),
    ("avgHandlingTimeSec", Ty::Int),
    ("avgResolutionTimeSec", Ty::Int),
    ("computedAt", Ty::Text),
];

/// The group key of a stat row, as Ozone's `groupKey` (the types list as
/// compact JSON). `Err` for a `reportTypes` that is neither null nor a list
/// of strings.
#[allow(clippy::result_unit_err)]
pub fn stat_group_key(
    queue_id: Option<i64>,
    moderator: Option<&str>,
    types: Option<&Value>,
) -> Result<String, ()> {
    let report_types = match types {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) => Some(
            a.iter()
                .map(|v| v.as_str().map(str::to_owned).ok_or(()))
                .collect::<Result<Vec<_>, _>>()?,
        ),
        Some(_) => return Err(()),
    };
    let queue_id = queue_id.map(i32::try_from).transpose().map_err(|_| ())?;
    Ok(crate::stats::groups::Group {
        queue_id,
        moderator_did: moderator.map(str::to_owned),
        report_types,
    }
    .key())
}

/// Copy the statistics: per day and group, the row with the latest
/// `computedAt` (as a time), then the highest id, is kept; each other is
/// held. The choice is made over the source in the select, so both passes
/// make it the same way.
///
/// # Errors
///
/// A row whose date or types Ozone never writes, or a failed read or write.
pub async fn stats(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let rest = "ORDER BY t.id";
    let sql = select(&ctx.shape, S, STAT_COLS, rest).map(|inner| {
        // The rank over (date, group), the time parsed by the server.
        format!(
            "SELECT k.*, row_number() OVER (
                 PARTITION BY k.\"date\", k.\"queueId\", k.\"moderatorDid\", k.\"reportTypes\"
                 ORDER BY k.\"computedAt\"::timestamptz DESC, k.id DESC) AS keep_rank
             FROM ({inner}) k ORDER BY k.\"date\", k.id"
        )
    });
    let mut s = Stream::open(ctx.src, "imp_stat", S, sql).await?;
    let today = ctx.s.date_naive();
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(S, rows.len() as u64);
        let mut batch = Batch::new(STAT_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(S, row);
            let id = r.req_int("id", &"a stat row")?;
            let key = format!("report_stat {id}");
            let rank = r.int("keep_rank")?.unwrap_or(1);
            if rank > 1 {
                items.push(DataItem::held(
                    S,
                    id,
                    "report_stat_duplicate",
                    json!({}),
                    r.to_json(STAT_COLS)?,
                ));
                out.tally.skipped(S, 1);
                continue;
            }
            let date_text = r.req_text("date", &key)?;
            let date = super::super::read::ozone_date(&date_text).ok_or_else(|| {
                Refusal::SourceInvalid(format!("{key}: date is not a calendar date"))
            })?;
            let moderator = r.text("moderatorDid")?;
            let types = r.json("reportTypes")?;
            let group = stat_group_key(r.int("queueId")?, moderator.as_deref(), types.as_ref())
                .map_err(|()| {
                    Refusal::SourceInvalid(format!(
                        "{key}: reportTypes is neither null nor a list of strings"
                    ))
                })?;
            let mut fields = vec![
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Date(date),
                F::Text(group),
                F::int4_opt(int4(r.int("queueId")?, &key)?),
                F::text_opt(moderator),
                match &types {
                    Some(Value::Array(_)) => F::TextArray(strings(types.as_ref())),
                    _ => F::Null,
                },
            ];
            for c in STAT_INTS {
                fields.push(F::int4_opt(int4(r.int(c)?, &key)?));
            }
            fields.push(F::int4_opt(int4(r.int("resolutionSampleCount")?, &key)?));
            fields.push(F::int8_opt(r.int("ahtDurationSec")?));
            fields.push(F::int8_opt(r.int("resolutionDurationSec")?));
            fields.push(F::int4_opt(int4(r.int("actionRate")?, &key)?));
            fields.push(F::int4_opt(int4(r.int("avgHandlingTimeSec")?, &key)?));
            fields.push(F::int4_opt(int4(r.int("avgResolutionTimeSec")?, &key)?));
            fields.push(F::Timestamptz(r.req_time("computedAt", &key)?));
            fields.push(F::Bool(date < today));
            batch.push(&fields);
        }
        out.copy(&STAT_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_message_id_follows_the_event() {
        assert_eq!(
            report_chat_subject(Some(String::new()), Some("c".into())),
            (None, Some("c".into()), Some("message_ref_empty_id"))
        );
        assert_eq!(
            report_chat_subject(Some(String::new()), Some(String::new())),
            (None, None, Some("chat_ref_as_account"))
        );
        assert_eq!(
            report_chat_subject(Some("m".into()), None),
            (Some("m".into()), None, None)
        );
        assert_eq!(report_chat_subject(None, None), (None, None, None));
    }

    #[test]
    fn activity_types_are_stored_without_the_prefix() {
        let (t, m, mapped) = activity_type("tools.ozone.report.defs#closeActivity", None).unwrap();
        assert_eq!((t.as_str(), m, mapped), ("closeActivity", None, false));
        let (t, m, mapped) = activity_type(
            "tools.ozone.report.defs#internalNoteActivity",
            Some(json!({"a": 1})),
        )
        .unwrap();
        assert_eq!(t, "noteActivity");
        assert!(mapped);
        assert_eq!(
            m.unwrap()["ozoneActivityType"],
            "tools.ozone.report.defs#internalNoteActivity"
        );
        assert!(activity_type("x", Some(json!([1]))).is_err());
    }

    #[test]
    fn the_group_key_is_ozones() {
        assert_eq!(stat_group_key(None, None, None).unwrap(), "null|null|null");
        assert_eq!(
            stat_group_key(Some(3), Some("did:plc:m"), Some(&json!(["a", "b"]))).unwrap(),
            "3|did:plc:m|[\"a\",\"b\"]"
        );
        assert!(stat_group_key(None, None, Some(&json!([1]))).is_err());
        assert!(stat_group_key(None, None, Some(&json!("a"))).is_err());
    }
}
