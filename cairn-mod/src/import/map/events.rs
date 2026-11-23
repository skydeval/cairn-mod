//! `moderation_event`, in id order, each row chained at the primary's tip
//! with its own time and actor; never through the live event writer. Each
//! batch's `ageAssuranceEvent` details follow it, each with a fresh salt
//! kept only until the batch's detail `COPY` ends.
//!
//! The row as stored: `meta` keys with a column of their own move to it,
//! every other key stays as it is; `meta` that is null or not an object is
//! `{}` with `meta_null`; `targetServices` stays in `meta` and is also
//! stored by the live rule; `legacyRefId` and the unused `reversed*`
//! columns go into `meta`.

use serde_json::{Map, Value, json};

use super::super::items::DataItem;
use super::super::nulls::{CopyTable, Src, col};
use super::super::read::{Col, SrcRow, Ty, label_vals, select, strings};
use super::super::refusal::Refusal;
use super::util::{Stream, int4, opt_time};
use super::{Ctx, Out, map_subject};
use crate::db::audit::{ImportedEvent, NewEvent};
use crate::db::copy::{Batch, Field};
use crate::model::events::EventType;
use crate::model::labeler::PRIMARY;
use crate::outbox::rows::{Services, TargetKind};

const T: &str = "moderation_event";

/// The columns read.
pub const COLS: &[Col] = &[
    ("id", Ty::Int),
    ("action", Ty::Text),
    ("subjectType", Ty::Text),
    ("subjectDid", Ty::Text),
    ("subjectUri", Ty::Text),
    ("subjectCid", Ty::Text),
    ("subjectBlobCids", Ty::Json),
    ("subjectMessageId", Ty::Text),
    ("subjectConvoId", Ty::Text),
    ("comment", Ty::Text),
    ("meta", Ty::Json),
    ("createLabelVals", Ty::Text),
    ("negateLabelVals", Ty::Text),
    ("addedTags", Ty::Json),
    ("removedTags", Ty::Json),
    ("durationInHours", Ty::Int),
    ("expiresAt", Ty::Text),
    ("externalId", Ty::Text),
    ("severityLevel", Ty::Text),
    ("strikeCount", Ty::Int),
    ("strikeExpiresAt", Ty::Text),
    ("modTool", Ty::Json),
    ("legacyRefId", Ty::Int),
    ("reversedAt", Ty::Text),
    ("reversedBy", Ty::Text),
    ("reversedReason", Ty::Text),
    ("createdAt", Ty::Text),
    ("createdBy", Ty::Text),
];

const E: &str = "moderation_event";

/// The event `COPY`'s columns, as [`crate::db::audit::IMPORTED_EVENT_COLUMNS`]
/// lists them, with their sources.
pub const COPY: CopyTable = CopyTable {
    table: "moderation_event",
    columns: &[
        col("id", Src::Direct(E, "id"), true),
        col("labeler_id", Src::Const, true),
        col("action", Src::Direct(E, "action"), true),
        col(
            "subject_type",
            Src::Derived("event_subject", &[(E, "subjectType")]),
            true,
        ),
        col("subject_did", Src::Direct(E, "subjectDid"), true),
        col(
            "subject_record_path",
            Src::Derived("subject_record_path", &[(E, "subjectUri")]),
            true,
        ),
        col("subject_uri", Src::Direct(E, "subjectUri"), false),
        col("subject_cid", Src::Direct(E, "subjectCid"), false),
        col("subject_blob_cids", Src::Direct(E, "subjectBlobCids"), true),
        col("create_label_vals", Src::Direct(E, "createLabelVals"), true),
        col("negate_label_vals", Src::Direct(E, "negateLabelVals"), true),
        col("added_tags", Src::Direct(E, "addedTags"), true),
        col("removed_tags", Src::Direct(E, "removedTags"), true),
        col("comment", Src::Direct(E, "comment"), false),
        col(
            "report_type",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "duration_in_hours",
            Src::Direct(E, "durationInHours"),
            false,
        ),
        col("expires_at", Src::Direct(E, "expiresAt"), false),
        col("external_id", Src::Direct(E, "externalId"), false),
        col(
            "meta",
            Src::Derived(
                "event_meta",
                &[
                    (E, "meta"),
                    (E, "legacyRefId"),
                    (E, "reversedAt"),
                    (E, "reversedBy"),
                    (E, "reversedReason"),
                ],
            ),
            true,
        ),
        col("created_by", Src::Direct(E, "createdBy"), true),
        col("created_at", Src::Direct(E, "createdAt"), true),
        col("chain_seq", Src::Const, true),
        col("prev_hash", Src::Const, true),
        col("hash", Src::Const, true),
        col("mod_tool", Src::Direct(E, "modTool"), false),
        col(
            "appeal_action_type",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "appeal_action_id",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "appeal_label",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "appeal_submitted_by",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "target_services",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col("severity_level", Src::Direct(E, "severityLevel"), false),
        col("strike_count", Src::Direct(E, "strikeCount"), false),
        col(
            "strike_expires_at",
            Src::Direct(E, "strikeExpiresAt"),
            false,
        ),
        col(
            "policies",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "priority_score",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "reporter_muted",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "execute_at",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "execute_after",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "execute_until",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "email_subject_line",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "email_content",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col(
            "email_is_delivered",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
        col("mod_tool_name", Src::Direct(E, "modTool"), false),
        col("mod_tool_batch_id", Src::Direct(E, "modTool"), false),
        col(
            "subject_message_id",
            Src::Direct(E, "subjectMessageId"),
            false,
        ),
        col("subject_convo_id", Src::Direct(E, "subjectConvoId"), false),
        col("mod_tool_json", Src::Direct(E, "modTool"), false),
        col(
            "detail_commitment",
            Src::Derived("event_meta", &[(E, "meta")]),
            false,
        ),
    ],
};

/// The detail rows' `COPY`.
pub const DETAIL_COPY: CopyTable = CopyTable {
    table: "age_assurance_detail",
    columns: &[
        col("event_id", Src::Direct(E, "id"), true),
        col("labeler_id", Src::Const, true),
        col("did", Src::Direct(E, "subjectDid"), true),
        col("salt", Src::Const, true),
        col("payload", Src::Derived("event_meta", &[(E, "meta")]), true),
    ],
};

/// The `meta` keys of an `ageAssuranceEvent` that go to its detail row.
const AGE_KEYS: [&str; 8] = [
    "status",
    "createdAt",
    "attemptId",
    "access",
    "initIp",
    "initUa",
    "completeIp",
    "completeUa",
];

/// What the event pass found that later passes use.
#[derive(Debug, Clone, Default)]
pub struct Found {
    /// The highest event id.
    pub max_id: Option<i64>,
    /// Every value an event's `createLabelVals` names.
    pub created_values: std::collections::BTreeSet<String>,
}

fn s_of(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::to_owned)
}

fn take(meta: &mut Map<String, Value>, k: &str) -> Option<Value> {
    meta.remove(k)
}

/// One source row mapped: the event, its age-assurance detail payload (when
/// it is one) and its items.
pub struct Mapped {
    /// The event.
    pub event: ImportedEvent,
    /// Its detail payload.
    pub detail: Option<Value>,
    /// Its items.
    pub items: Vec<DataItem>,
}

/// Map one source row.
///
/// # Errors
///
/// `ImportUnknownEventType`, or `ImportSourceInvalid` for a row no Ozone
/// writer produces.
pub fn map_row(
    r: &SrcRow<'_>,
    appview_configured: bool,
    pds_configured: bool,
) -> Result<Mapped, Refusal> {
    let id = r.req_int("id", &"?")?;
    let key = format!("moderation_event {id}");
    let sid = id.to_string();
    let mut items = Vec::new();
    let action_full = r.req_text("action", &id)?;
    let action = super::fragment(&action_full).to_owned();
    let ty = EventType::from_action(&action)
        .ok_or_else(|| Refusal::UnknownEventType(action_full.clone()))?;
    let subject_type = r.req_text("subjectType", &id)?;
    let did = r.req_text("subjectDid", &id)?;
    let uri = r.text("subjectUri")?;
    let msg = r.text("subjectMessageId")?;
    let convo = r.text("subjectConvoId")?;
    let subject = map_subject(
        &subject_type,
        &did,
        uri.as_deref(),
        msg.as_deref(),
        convo.as_deref(),
        &key,
    )?;
    for (reason, detail) in &subject.items {
        items.push(DataItem::noted(T, &sid, *reason, detail.clone()));
    }
    // `meta`: an object, else `{}` with an item.
    let mut meta = match r.json("meta")? {
        Some(Value::Object(m)) => m,
        None => {
            items.push(DataItem::transformed(
                T,
                &sid,
                "meta_null",
                json!({"type": "sql_null"}),
            ));
            Map::new()
        }
        Some(other) => {
            let kind = match other {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            items.push(DataItem::transformed(
                T,
                &sid,
                "meta_null",
                json!({"type": kind}),
            ));
            Map::new()
        }
    };
    if let Some(t) = &subject.ozone_type {
        meta.insert("ozoneSubjectType".into(), Value::String(t.clone()));
    }
    // The keys with columns of their own.
    let report_type = match meta.get("reportType") {
        Some(v) if ty == EventType::Report => {
            let v = v.clone();
            meta.remove("reportType");
            s_of(Some(&v))
        }
        Some(_) => {
            items.push(DataItem::noted(
                T,
                &sid,
                "report_type_on_non_report",
                json!({}),
            ));
            None
        }
        None => None,
    };
    let reporter_muted = take(&mut meta, "isReporterMuted")
        .and_then(|v| v.as_bool())
        .filter(|b| *b)
        .map(|_| true);
    let appeal_action_type = s_of(take(&mut meta, "appealActionType").as_ref());
    let appeal_action_id = take(&mut meta, "appealActionId").and_then(|v| v.as_i64());
    let appeal_label = s_of(take(&mut meta, "appealLabel").as_ref());
    let appeal_submitted_by = s_of(take(&mut meta, "appealSubmittedBy").as_ref());
    let policies = match take(&mut meta, "policies") {
        Some(Value::String(s)) => Some(s),
        Some(Value::Array(a)) => Some(
            a.iter()
                .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_owned))
                .collect::<Vec<_>>()
                .join(","),
        ),
        _ => None,
    };
    let priority_score = int4(
        take(&mut meta, "priorityScore").and_then(|v| v.as_i64()),
        &key,
    )?;
    let mut time_key = |meta: &mut Map<String, Value>, k: &str| {
        let v = s_of(take(meta, k).as_ref());
        match v.as_deref().map(super::super::read::ozone_time) {
            Some(Some(t)) => Some(t),
            Some(None) => {
                items.push(DataItem::transformed(
                    T,
                    &sid,
                    "time_unparsed",
                    json!({"column": k}),
                ));
                None
            }
            None => None,
        }
    };
    let execute_at = time_key(&mut meta, "executeAt");
    let execute_after = time_key(&mut meta, "executeAfter");
    let execute_until = time_key(&mut meta, "executeUntil");
    let (email_subject_line, email_content, email_is_delivered) = if ty == EventType::Email {
        (
            s_of(take(&mut meta, "subjectLine").as_ref()),
            s_of(take(&mut meta, "content").as_ref()).filter(|c| !c.is_empty()),
            take(&mut meta, "isDelivered").and_then(|v| v.as_bool()),
        )
    } else {
        (None, None, None)
    };
    // `targetServices` stays in `meta`; the column by the live rule.
    let target_services = (ty == EventType::Takedown).then(|| {
        let m = Value::Object(meta.clone());
        let caller = Services {
            pds: super::super::kinds::allows_kind(&m, TargetKind::Pds),
            appview: super::super::kinds::allows_kind(&m, TargetKind::Appview),
        };
        Services {
            pds: caller.pds && pds_configured,
            appview: caller.appview && appview_configured,
        }
        .stored(appview_configured)
    });
    let target_services = target_services.flatten();
    // An age-assurance attempt's fields go to its detail row.
    let detail = (ty == EventType::AgeAssurance).then(|| {
        let mut payload = Map::new();
        for k in AGE_KEYS {
            if let Some(v) = meta.remove(k) {
                payload.insert(k.to_owned(), v);
            }
        }
        Value::Object(payload)
    });
    if let Some(n) = r.int("legacyRefId")? {
        meta.insert("legacyRefId".into(), Value::from(n));
    }
    let mut reversed = false;
    for (c, k) in [
        ("reversedAt", "ozoneReversedAt"),
        ("reversedBy", "ozoneReversedBy"),
        ("reversedReason", "ozoneReversedReason"),
    ] {
        if let Some(v) = r.text(c)? {
            meta.insert(k.into(), Value::String(v));
            reversed = true;
        }
    }
    if reversed {
        items.push(DataItem::transformed(
            T,
            &sid,
            "event_reversed_kept",
            json!({}),
        ));
    }
    // `modTool`: canonical DAG-CBOR, else kept as JSON.
    let (mod_tool, mod_tool_json) = match r.json("modTool")? {
        None | Some(Value::Null) => (None, None),
        Some(v) => match crate::model::events::mod_tool::parse(&v) {
            Ok(t) => (Some(t.into_bytes()), None),
            Err(_) => (None, Some(v)),
        },
    };
    let expires_at = opt_time(r, "expiresAt", T, &sid, &mut items)?;
    let strike_expires_at = opt_time(r, "strikeExpiresAt", T, &sid, &mut items)?;
    let created_at = r.req_time("createdAt", &id)?;
    let event = NewEvent {
        action,
        subject_type: subject.kind.to_owned(),
        subject_did: subject.did.clone(),
        subject_record_path: subject.record_path.clone(),
        subject_uri: subject.uri.clone(),
        subject_cid: r.text("subjectCid")?,
        subject_blob_cids: strings(r.json("subjectBlobCids")?.as_ref()),
        create_label_vals: label_vals(r.text("createLabelVals")?.as_deref()),
        negate_label_vals: label_vals(r.text("negateLabelVals")?.as_deref()),
        added_tags: strings(r.json("addedTags")?.as_ref()),
        removed_tags: strings(r.json("removedTags")?.as_ref()),
        comment: r.text("comment")?,
        report_type,
        duration_in_hours: int4(r.int("durationInHours")?, &key)?,
        expires_at,
        external_id: r.text("externalId")?,
        meta: Value::Object(meta),
        created_by: r.req_text("createdBy", &id)?,
        mod_tool,
        appeal_action_type,
        appeal_action_id,
        appeal_label,
        appeal_submitted_by,
        target_services,
        severity_level: r.text("severityLevel")?,
        strike_count: int4(r.int("strikeCount")?, &key)?,
        strike_expires_at,
        policies,
        priority_score,
        reporter_muted,
        execute_at,
        execute_after,
        execute_until,
        email_subject_line,
        email_content,
        email_is_delivered,
        labeler_id: None,
        subject_message_id: subject.message_id.clone(),
        subject_convo_id: subject.convo_id.clone(),
        mod_tool_json,
        detail_commitment: None,
    };
    Ok(Mapped {
        event: ImportedEvent {
            id,
            created_at,
            event,
        },
        detail,
        items,
    })
}

/// The `external_id_duplicate` items: one per group of events sharing
/// Ozone's key `(action, externalId, subjectDid)`, naming the ids.
async fn external_id_duplicates(ctx: &mut Ctx<'_>) -> Result<Vec<DataItem>, Refusal> {
    if !ctx.shape.has_column(T, "externalId") {
        return Ok(Vec::new());
    }
    let groups: Vec<Vec<i64>> = sqlx::query_scalar(
        "SELECT array_agg(id::bigint ORDER BY id) FROM moderation_event
         WHERE \"externalId\" IS NOT NULL
         GROUP BY action, \"externalId\", \"subjectDid\" HAVING count(*) > 1
         ORDER BY min(id)",
    )
    .fetch_all(&mut *ctx.src)
    .await
    .map_err(|e| Refusal::source_read(&e, T))?;
    Ok(groups
        .into_iter()
        .map(|ids| DataItem::noted(T, ids[0], "external_id_duplicate", json!({"ids": ids})))
        .collect())
}

/// The event pass.
///
/// # Errors
///
/// A refusal of [`map_row`], or a failed read or write.
pub async fn run(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<Found, Refusal> {
    let mut found = Found::default();
    let appview_configured = !ctx.config.enforcement.appview.is_empty();
    let pds_configured = !ctx.config.enforcement.pds.is_empty();
    let sql = select(&ctx.shape, T, COLS, "ORDER BY t.id");
    let mut stream = Stream::open(ctx.src, "import_events", T, sql).await?;
    loop {
        let rows = stream.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(T, rows.len() as u64);
        let mut events = Vec::with_capacity(rows.len());
        let mut details = Batch::new(DETAIL_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let m = map_row(&SrcRow::new(T, row), appview_configured, pds_configured)?;
            let mut ev = m.event;
            if let Some(payload) = m.detail {
                // A fresh salt per event, drawn as its commitment is made
                // and kept only until this batch's detail `COPY` ends.
                let salt = crate::model::age_assurance::fresh_salt();
                ev.event.detail_commitment =
                    Some(crate::model::age_assurance::commitment(&salt, &payload).to_vec());
                details.push(&[
                    Field::Int8(ev.id),
                    Field::Int8(PRIMARY),
                    Field::Text(ev.event.subject_did.clone()),
                    Field::Bytes(salt),
                    Field::Jsonb(payload),
                ]);
            }
            found.max_id = Some(ev.id);
            found
                .created_values
                .extend(ev.event.create_label_vals.iter().cloned());
            items.extend(m.items);
            events.push(ev);
        }
        out.events(&events).await?;
        out.copy(&DETAIL_COPY, details).await?;
        out.items(items).await?;
    }
    stream.close(ctx.src).await?;
    let dups = external_id_duplicates(ctx).await?;
    out.items(dups).await?;
    Ok(found)
}
