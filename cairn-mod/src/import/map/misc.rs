//! The configuration and side tables, ids kept: settings, sets, templates,
//! safelink rules and events, scheduled actions, expiring tags, the inbox
//! tables and verifications.
//!
//! - **Settings** are validated by cairn's validator against the source's
//!   own instance row of the priority pair's other key, so both passes and
//!   any row order give Ozone's final state's answer; a refusal is
//!   `ImportSettingInvalid`.
//! - **Templates** with a null time take the other, else the snapshot time.
//! - **Safelink**: the safelink lock is taken on the import's connection
//!   before its rows.
//! - **Scheduled actions**: `eventData` rebuilt through the fire's own
//!   reader, its `modTool` also stored as bytes; unknown keys are an item; a
//!   null `eventData` is kept null with an item.
//! - **Verifications**: a row no valid repo could hold is held whole.

use serde_json::{Value, json};

use super::super::items::DataItem;
use super::super::nulls::{CopyTable, Src, col};
use super::super::read::{Col, SrcRow, Ty, select};
use super::super::refusal::Refusal;
use super::util::{Stream, int4, opt_time_field};
use super::{Ctx, Out};
use crate::db::copy::{Batch, Field as F};
use crate::model::labeler::PRIMARY;

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

const SETTING: &str = "setting";

/// `setting`'s `COPY`.
pub const SETTING_COPY: CopyTable = CopyTable {
    table: "setting",
    columns: &[
        col("id", Src::Direct(SETTING, "id"), true),
        col("labeler_id", Src::Const, true),
        col("key", Src::Direct(SETTING, "key"), true),
        col("did", Src::Direct(SETTING, "did"), true),
        col("value", Src::Direct(SETTING, "value"), true),
        col("description", Src::Direct(SETTING, "description"), true),
        col("manager_role", Src::Direct(SETTING, "managerRole"), false),
        col("scope", Src::Direct(SETTING, "scope"), true),
        col("created_by", Src::Direct(SETTING, "createdBy"), true),
        col(
            "last_updated_by",
            Src::Direct(SETTING, "lastUpdatedBy"),
            true,
        ),
        col("created_at", Src::Direct(SETTING, "createdAt"), true),
        col("updated_at", Src::Direct(SETTING, "updatedAt"), true),
    ],
};

const SETTING_COLS: &[Col] = &[
    ("id", Ty::Int),
    ("key", Ty::Text),
    ("did", Ty::Text),
    ("value", Ty::Json),
    ("description", Ty::Text),
    ("managerRole", Ty::Text),
    ("scope", Ty::Text),
    ("createdBy", Ty::Text),
    ("lastUpdatedBy", Ty::Text),
    ("createdAt", Ty::Text),
    ("updatedAt", Ty::Text),
];

use crate::model::settings::{PRIORITY_LEVELS, REPORT_PRIORITY_LEVELS};

/// The partner key of the priority pair, if `key` is one of it.
fn partner_of(key: &str) -> Option<&'static str> {
    match key {
        PRIORITY_LEVELS => Some(REPORT_PRIORITY_LEVELS),
        REPORT_PRIORITY_LEVELS => Some(PRIORITY_LEVELS),
        _ => None,
    }
}

/// The source snapshot's instance value of `key` (scope `instance`, the
/// service DID).
async fn source_instance_value(ctx: &mut Ctx<'_>, key: &str) -> Result<Option<Value>, Refusal> {
    sqlx::query_scalar(
        "SELECT value FROM setting
         WHERE scope = 'instance' AND did = $1 AND key = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&ctx.service_did)
    .bind(key)
    .fetch_optional(&mut *ctx.src)
    .await
    .map_err(|e| Refusal::source_read(&e, SETTING))
}

/// Copy the settings, each instance row validated as cairn validates it.
///
/// # Errors
///
/// `ImportSettingInvalid`, or a failed read or write.
pub async fn settings(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let sql = select(&ctx.shape, SETTING, SETTING_COLS, "ORDER BY t.id");
    let mut s = Stream::open(ctx.src, "imp_setting", SETTING, sql).await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(SETTING, rows.len() as u64);
        let mut batch = Batch::new(SETTING_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(SETTING, row);
            let id = r.req_int("id", &"a setting")?;
            let key_name = format!("setting {id}");
            let key = r.req_text("key", &key_name)?;
            let value = r
                .json("value")?
                .ok_or_else(|| Refusal::SourceInvalid(format!("{key_name}: its value is null")))?;
            let scope = r.req_text("scope", &key_name)?;
            let manager = r.text("managerRole")?;
            if scope == "instance" {
                let partner = match partner_of(&key) {
                    Some(p) => source_instance_value(ctx, p).await?,
                    None => None,
                };
                crate::model::settings::validate_with(
                    &key,
                    &value,
                    manager.as_deref(),
                    partner.as_ref(),
                )
                .map_err(|e| {
                    Refusal::SettingInvalid(format!(
                        "the source's instance setting {key} (id {id}) is one cairn refuses: {e}"
                    ))
                })?;
            }
            batch.push(&[
                F::Int4(int4(Some(id), &key_name)?.unwrap_or_default()),
                F::Int8(PRIMARY),
                F::Text(key),
                F::Text(r.req_text("did", &key_name)?),
                F::Jsonb(value),
                F::Text(r.text("description")?.unwrap_or_default()),
                F::text_opt(manager),
                F::Text(scope),
                F::Text(r.req_text("createdBy", &key_name)?),
                F::Text(r.req_text("lastUpdatedBy", &key_name)?),
                F::Timestamptz(r.req_time("createdAt", &key_name)?),
                F::Timestamptz(r.req_time("updatedAt", &key_name)?),
            ]);
        }
        out.copy(&SETTING_COPY, batch).await?;
    }
    s.close(ctx.src).await
}

// ---------------------------------------------------------------------------
// Sets
// ---------------------------------------------------------------------------

/// `set_detail`'s `COPY`.
pub const SET_DETAIL_COPY: CopyTable = CopyTable {
    table: "set_detail",
    columns: &[
        col("id", Src::Direct("set_detail", "id"), true),
        col("labeler_id", Src::Const, true),
        col("name", Src::Direct("set_detail", "name"), true),
        col(
            "description",
            Src::Direct("set_detail", "description"),
            false,
        ),
        col("created_at", Src::Direct("set_detail", "createdAt"), true),
        col("updated_at", Src::Direct("set_detail", "updatedAt"), true),
    ],
};

/// `set_value`'s `COPY`.
pub const SET_VALUE_COPY: CopyTable = CopyTable {
    table: "set_value",
    columns: &[
        col("id", Src::Direct("set_value", "id"), true),
        col("labeler_id", Src::Const, true),
        col("set_id", Src::Direct("set_value", "setId"), true),
        col("value", Src::Direct("set_value", "value"), true),
        col("created_at", Src::Direct("set_value", "createdAt"), true),
    ],
};

/// Copy the sets and their values.
///
/// # Errors
///
/// A failed read or write.
pub async fn sets(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    const T: &str = "set_detail";
    let cols: &[Col] = &[
        ("id", Ty::Int),
        ("name", Ty::Text),
        ("description", Ty::Text),
        ("createdAt", Ty::Text),
        ("updatedAt", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_set",
        T,
        select(&ctx.shape, T, cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(T, rows.len() as u64);
        let mut batch = Batch::new(SET_DETAIL_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(T, row);
            let id = r.req_int("id", &"a set")?;
            let k = format!("set {id}");
            batch.push(&[
                F::Int4(int4(Some(id), &k)?.unwrap_or_default()),
                F::Int8(PRIMARY),
                F::Text(r.req_text("name", &k)?),
                F::text_opt(r.text("description")?),
                F::Timestamptz(r.req_time("createdAt", &k)?),
                F::Timestamptz(r.req_time("updatedAt", &k)?),
            ]);
        }
        out.copy(&SET_DETAIL_COPY, batch).await?;
    }
    s.close(ctx.src).await?;

    const V: &str = "set_value";
    let cols: &[Col] = &[
        ("id", Ty::Int),
        ("setId", Ty::Int),
        ("value", Ty::Text),
        ("createdAt", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_setv",
        V,
        select(&ctx.shape, V, cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(V, rows.len() as u64);
        let mut batch = Batch::new(SET_VALUE_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(V, row);
            let id = r.req_int("id", &"a set value")?;
            let k = format!("set value {id}");
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Int4(int4(Some(r.req_int("setId", &k)?), &k)?.unwrap_or_default()),
                F::Text(r.req_text("value", &k)?),
                F::Timestamptz(r.req_time("createdAt", &k)?),
            ]);
        }
        out.copy(&SET_VALUE_COPY, batch).await?;
    }
    s.close(ctx.src).await
}

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

const TPL: &str = "communication_template";

/// `communication_template`'s `COPY`.
pub const TEMPLATE_COPY: CopyTable = CopyTable {
    table: "communication_template",
    columns: &[
        col("id", Src::Direct(TPL, "id"), true),
        col("labeler_id", Src::Const, true),
        col("name", Src::Direct(TPL, "name"), true),
        col(
            "content_markdown",
            Src::Direct(TPL, "contentMarkdown"),
            true,
        ),
        col("subject", Src::Direct(TPL, "subject"), false),
        col("lang", Src::Direct(TPL, "lang"), false),
        col("disabled", Src::Direct(TPL, "disabled"), true),
        col(
            "created_at",
            Src::Derived("template_times", &[(TPL, "createdAt"), (TPL, "updatedAt")]),
            true,
        ),
        col(
            "updated_at",
            Src::Derived("template_times", &[(TPL, "updatedAt"), (TPL, "createdAt")]),
            true,
        ),
        col("last_updated_by", Src::Direct(TPL, "lastUpdatedBy"), true),
    ],
};

/// Copy the templates.
///
/// # Errors
///
/// A failed read or write.
pub async fn templates(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let cols: &[Col] = &[
        ("id", Ty::Int),
        ("name", Ty::Text),
        ("contentMarkdown", Ty::Text),
        ("subject", Ty::Text),
        ("lang", Ty::Text),
        ("disabled", Ty::Bool),
        ("createdAt", Ty::Text),
        ("updatedAt", Ty::Text),
        ("lastUpdatedBy", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_tpl",
        TPL,
        select(&ctx.shape, TPL, cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(TPL, rows.len() as u64);
        let mut batch = Batch::new(TEMPLATE_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(TPL, row);
            let id = r.req_int("id", &"a template")?;
            let k = format!("template {id}");
            let sid = id.to_string();
            let created = super::util::opt_time(&r, "createdAt", TPL, &sid, &mut items)?;
            let updated = super::util::opt_time(&r, "updatedAt", TPL, &sid, &mut items)?;
            let (c, u) = match (created, updated) {
                (Some(c), Some(u)) => (c, u),
                (c, u) => {
                    items.push(DataItem::transformed(
                        TPL,
                        id,
                        "template_time_filled",
                        json!({"createdAt": c.is_none(), "updatedAt": u.is_none()}),
                    ));
                    let c2 = c.or(u).unwrap_or(ctx.s);
                    let u2 = u.or(c).unwrap_or(ctx.s);
                    (c2, u2)
                }
            };
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Text(r.req_text("name", &k)?),
                F::Text(r.req_text("contentMarkdown", &k)?),
                F::text_opt(r.text("subject")?),
                F::text_opt(r.text("lang")?),
                F::Bool(r.boolean("disabled")?.unwrap_or(false)),
                F::Timestamptz(c),
                F::Timestamptz(u),
                F::Text(r.req_text("lastUpdatedBy", &k)?),
            ]);
        }
        out.copy(&TEMPLATE_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

// ---------------------------------------------------------------------------
// Safelink
// ---------------------------------------------------------------------------

const RULE: &str = "safelink_rule";
const SEV: &str = "safelink_event";

/// `safelink_rule`'s `COPY`.
pub const SAFELINK_RULE_COPY: CopyTable = CopyTable {
    table: "safelink_rule",
    columns: &[
        col("id", Src::Direct(RULE, "id"), true),
        col("labeler_id", Src::Const, true),
        col("url", Src::Direct(RULE, "url"), true),
        col("pattern", Src::Direct(RULE, "pattern"), true),
        col("action", Src::Direct(RULE, "action"), true),
        col("reason", Src::Direct(RULE, "reason"), true),
        col("source", Src::Direct(RULE, "source"), true),
        col("created_by", Src::Direct(RULE, "createdBy"), true),
        col("created_at", Src::Direct(RULE, "createdAt"), true),
        col("updated_at", Src::Direct(RULE, "updatedAt"), true),
        col("comment", Src::Direct(RULE, "comment"), false),
    ],
};

/// `safelink_event`'s `COPY`.
pub const SAFELINK_EVENT_COPY: CopyTable = CopyTable {
    table: "safelink_event",
    columns: &[
        col("id", Src::Direct(SEV, "id"), true),
        col("labeler_id", Src::Const, true),
        col("event_type", Src::Direct(SEV, "eventType"), true),
        col("url", Src::Direct(SEV, "url"), true),
        col("pattern", Src::Direct(SEV, "pattern"), true),
        col("action", Src::Direct(SEV, "action"), true),
        col("reason", Src::Direct(SEV, "reason"), true),
        col("source", Src::Direct(SEV, "source"), true),
        col("created_by", Src::Direct(SEV, "createdBy"), true),
        col("created_at", Src::Direct(SEV, "createdAt"), true),
        col("comment", Src::Direct(SEV, "comment"), false),
    ],
};

/// Ozone's safelink enum values are its lexicon's `#` names; cairn stores
/// the short form.
fn short(v: String) -> String {
    match v.rsplit_once('#') {
        Some((_, f)) => f.to_owned(),
        None => v,
    }
}

/// Copy the safelink rules and events, under the safelink lock.
///
/// # Errors
///
/// A failed read or write.
pub async fn safelink(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    if let Some(conn) = out.conn()? {
        sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
            .bind(crate::db::locks::SAFELINK_CLASS)
            .bind(crate::db::locks::SAFELINK_KEY)
            .execute(conn)
            .await
            .map_err(|e| Refusal::target(&e))?;
    }
    let rule_cols: &[Col] = &[
        ("id", Ty::Int),
        ("url", Ty::Text),
        ("pattern", Ty::Text),
        ("action", Ty::Text),
        ("reason", Ty::Text),
        ("source", Ty::Text),
        ("createdBy", Ty::Text),
        ("createdAt", Ty::Text),
        ("updatedAt", Ty::Text),
        ("comment", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_slrule",
        RULE,
        select(&ctx.shape, RULE, rule_cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(RULE, rows.len() as u64);
        let mut batch = Batch::new(SAFELINK_RULE_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(RULE, row);
            let id = r.req_int("id", &"a safelink rule")?;
            let k = format!("safelink rule {id}");
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Text(r.req_text("url", &k)?),
                F::Text(short(r.req_text("pattern", &k)?)),
                F::Text(short(r.req_text("action", &k)?)),
                F::Text(short(r.req_text("reason", &k)?)),
                F::Text(
                    r.text("source")?
                        .unwrap_or_else(|| "ozone/default".to_owned()),
                ),
                F::Text(r.req_text("createdBy", &k)?),
                F::Timestamptz(r.req_time("createdAt", &k)?),
                F::Timestamptz(r.req_time("updatedAt", &k)?),
                F::text_opt(r.text("comment")?),
            ]);
        }
        out.copy(&SAFELINK_RULE_COPY, batch).await?;
    }
    s.close(ctx.src).await?;

    let ev_cols: &[Col] = &[
        ("id", Ty::Int),
        ("eventType", Ty::Text),
        ("url", Ty::Text),
        ("pattern", Ty::Text),
        ("action", Ty::Text),
        ("reason", Ty::Text),
        ("source", Ty::Text),
        ("createdBy", Ty::Text),
        ("createdAt", Ty::Text),
        ("comment", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_slev",
        SEV,
        select(&ctx.shape, SEV, ev_cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(SEV, rows.len() as u64);
        let mut batch = Batch::new(SAFELINK_EVENT_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(SEV, row);
            let id = r.req_int("id", &"a safelink event")?;
            let k = format!("safelink event {id}");
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Text(short(r.req_text("eventType", &k)?)),
                F::Text(r.req_text("url", &k)?),
                F::Text(short(r.req_text("pattern", &k)?)),
                F::Text(short(r.req_text("action", &k)?)),
                F::Text(short(r.req_text("reason", &k)?)),
                F::Text(
                    r.text("source")?
                        .unwrap_or_else(|| "ozone/default".to_owned()),
                ),
                F::Text(r.req_text("createdBy", &k)?),
                F::Timestamptz(r.req_time("createdAt", &k)?),
                F::text_opt(r.text("comment")?),
            ]);
        }
        out.copy(&SAFELINK_EVENT_COPY, batch).await?;
    }
    s.close(ctx.src).await
}

// ---------------------------------------------------------------------------
// Scheduled actions
// ---------------------------------------------------------------------------

const SCH: &str = "scheduled_action";

/// `scheduled_action`'s `COPY`.
pub const SCHEDULED_COPY: CopyTable = CopyTable {
    table: "scheduled_action",
    columns: &[
        col("id", Src::Direct(SCH, "id"), true),
        col("labeler_id", Src::Const, true),
        col("action", Src::Direct(SCH, "action"), true),
        col("event_data", Src::Direct(SCH, "eventData"), false),
        col("mod_tool", Src::Direct(SCH, "eventData"), false),
        col("did", Src::Direct(SCH, "did"), true),
        col("execute_at", Src::Direct(SCH, "executeAt"), false),
        col("execute_after", Src::Direct(SCH, "executeAfter"), false),
        col("execute_until", Src::Direct(SCH, "executeUntil"), false),
        col(
            "randomize_execution",
            Src::Direct(SCH, "randomizeExecution"),
            true,
        ),
        col("created_by", Src::Direct(SCH, "createdBy"), true),
        col("created_at", Src::Direct(SCH, "createdAt"), true),
        col("updated_at", Src::Direct(SCH, "updatedAt"), true),
        col("status", Src::Direct(SCH, "status"), true),
        col(
            "last_executed_at",
            Src::Direct(SCH, "lastExecutedAt"),
            false,
        ),
        col(
            "last_failure_reason",
            Src::Direct(SCH, "lastFailureReason"),
            false,
        ),
        col(
            "execution_event_id",
            Src::Direct(SCH, "executionEventId"),
            false,
        ),
        col("report_event_id", Src::Direct(SCH, "eventData"), false),
    ],
};

/// The keys a scheduled takedown's `eventData` holds.
const EVENT_DATA_KEYS: [&str; 12] = [
    "$type",
    "comment",
    "durationInHours",
    "acknowledgeAccountSubjects",
    "policies",
    "severityLevel",
    "strikeCount",
    "strikeExpiresAt",
    "emailSubject",
    "emailContent",
    "modTool",
    // Kept in its own column.
    "reportEventId",
];

/// The scheduling event of a stored `eventData` that closed reports.
fn report_event_id(v: &Value) -> Option<i64> {
    v.get("reportEventId")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
}

/// A stored `eventData` rebuilt through the fire's reader: the rebuilt
/// value, its `modTool` bytes, and the unknown keys it dropped.
pub fn rebuild_event_data(v: &Value) -> (Value, Option<Vec<u8>>, Vec<String>) {
    let unknown: Vec<String> = v
        .as_object()
        .map(|m| {
            m.keys()
                .filter(|k| !EVENT_DATA_KEYS.contains(&k.as_str()))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let tool = v
        .get("modTool")
        .and_then(|t| crate::model::events::mod_tool::parse(t).ok())
        .map(|t| t.bytes().to_vec());
    let action = crate::model::scheduled::TakedownAction::from_event_data(v, tool.clone());
    (action.event_data(), tool, unknown)
}

/// Copy the scheduled actions.
///
/// # Errors
///
/// A row of an action cairn does not store, or a failed read or write.
pub async fn scheduled(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let cols: &[Col] = &[
        ("id", Ty::Int),
        ("action", Ty::Text),
        ("eventData", Ty::Json),
        ("did", Ty::Text),
        ("executeAt", Ty::Text),
        ("executeAfter", Ty::Text),
        ("executeUntil", Ty::Text),
        ("randomizeExecution", Ty::Bool),
        ("createdBy", Ty::Text),
        ("createdAt", Ty::Text),
        ("updatedAt", Ty::Text),
        ("status", Ty::Text),
        ("lastExecutedAt", Ty::Text),
        ("lastFailureReason", Ty::Text),
        ("executionEventId", Ty::Int),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_sched",
        SCH,
        select(&ctx.shape, SCH, cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(SCH, rows.len() as u64);
        let mut batch = Batch::new(SCHEDULED_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(SCH, row);
            let id = r.req_int("id", &"a scheduled action")?;
            let k = format!("scheduled action {id}");
            let sid = id.to_string();
            let action = r.req_text("action", &k)?;
            if action != "takedown" {
                return Err(Refusal::SourceInvalid(format!(
                    "{k}: the action {action:?} is not one cairn schedules"
                )));
            }
            let status = r.req_text("status", &k)?;
            if !["pending", "executed", "cancelled", "failed"].contains(&status.as_str()) {
                return Err(Refusal::SourceInvalid(format!(
                    "{k}: status {status:?} is not one Ozone writes"
                )));
            }
            let (data, tool, report_event) = match r.json("eventData")? {
                None | Some(Value::Null) => {
                    items.push(DataItem::noted(
                        SCH,
                        id,
                        "scheduled_event_data_null",
                        json!({}),
                    ));
                    (None, None, None)
                }
                Some(v) => {
                    let (rebuilt, tool, unknown) = rebuild_event_data(&v);
                    if !unknown.is_empty() {
                        items.push(DataItem::transformed(
                            SCH,
                            id,
                            "scheduled_event_data_unknown_keys",
                            json!({"keys": unknown}),
                        ));
                    }
                    (Some(rebuilt), tool, report_event_id(&v))
                }
            };
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Text(action),
                F::jsonb_opt(data),
                F::bytes_opt(tool),
                F::Text(r.req_text("did", &k)?),
                opt_time_field(&r, "executeAt", SCH, &sid, &mut items)?,
                opt_time_field(&r, "executeAfter", SCH, &sid, &mut items)?,
                opt_time_field(&r, "executeUntil", SCH, &sid, &mut items)?,
                F::Bool(r.boolean("randomizeExecution")?.unwrap_or(false)),
                F::Text(r.req_text("createdBy", &k)?),
                F::Timestamptz(r.req_time("createdAt", &k)?),
                F::Timestamptz(r.req_time("updatedAt", &k)?),
                F::Text(status),
                opt_time_field(&r, "lastExecutedAt", SCH, &sid, &mut items)?,
                F::text_opt(r.text("lastFailureReason")?),
                F::int8_opt(r.int("executionEventId")?),
                F::int8_opt(report_event),
            ]);
        }
        out.copy(&SCHEDULED_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

// ---------------------------------------------------------------------------
// Expiring tags
// ---------------------------------------------------------------------------

const TAG: &str = "expiring_tag";

/// `expiring_tag`'s `COPY`.
pub const EXPIRING_TAG_COPY: CopyTable = CopyTable {
    table: "expiring_tag",
    columns: &[
        col("id", Src::Direct(TAG, "id"), true),
        col("labeler_id", Src::Const, true),
        col("event_id", Src::Direct(TAG, "eventId"), true),
        col("did", Src::Direct(TAG, "did"), true),
        col("record_path", Src::Direct(TAG, "recordPath"), true),
        col("convo_id", Src::Direct(TAG, "convoId"), true),
        col("tag", Src::Direct(TAG, "tag"), true),
        col("expires_at", Src::Direct(TAG, "expiresAt"), true),
        col("created_by", Src::Direct(TAG, "createdBy"), true),
    ],
};

/// Copy the expiring tags, expired ones included (the first serve's tag
/// pass removes them).
///
/// # Errors
///
/// A failed read or write.
pub async fn expiring_tags(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let cols: &[Col] = &[
        ("id", Ty::Int),
        ("eventId", Ty::Int),
        ("did", Ty::Text),
        ("recordPath", Ty::Text),
        ("convoId", Ty::Text),
        ("tag", Ty::Text),
        ("expiresAt", Ty::Text),
        ("createdBy", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_tag",
        TAG,
        select(&ctx.shape, TAG, cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(TAG, rows.len() as u64);
        let mut batch = Batch::new(EXPIRING_TAG_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(TAG, row);
            let id = r.req_int("id", &"an expiring tag")?;
            let k = format!("expiring tag {id}");
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Int8(r.req_int("eventId", &k)?),
                F::Text(r.req_text("did", &k)?),
                F::Text(r.text("recordPath")?.unwrap_or_default()),
                F::Text(r.text("convoId")?.unwrap_or_default()),
                F::Text(r.req_text("tag", &k)?),
                F::Timestamptz(r.req_time("expiresAt", &k)?),
                F::Text(r.req_text("createdBy", &k)?),
            ]);
        }
        out.copy(&EXPIRING_TAG_COPY, batch).await?;
    }
    s.close(ctx.src).await
}

// ---------------------------------------------------------------------------
// Inbox
// ---------------------------------------------------------------------------

const NOTE: &str = "inbox_notification";
const PREF: &str = "inbox_notification_preference";
const SEEN: &str = "inbox_seen";

/// `inbox_notification`'s `COPY`.
pub const INBOX_NOTIFICATION_COPY: CopyTable = CopyTable {
    table: "inbox_notification",
    columns: &[
        col("id", Src::Direct(NOTE, "id"), true),
        col("labeler_id", Src::Const, true),
        col("recipient_did", Src::Direct(NOTE, "recipientDid"), true),
        col("reason", Src::Direct(NOTE, "reason"), true),
        col("section", Src::Direct(NOTE, "section"), true),
        col("target", Src::Direct(NOTE, "target"), true),
        col("source_key", Src::Direct(NOTE, "sourceKey"), true),
        col("created_at", Src::Direct(NOTE, "createdAt"), true),
    ],
};

/// `inbox_notification_preference`'s `COPY`.
pub const INBOX_PREFERENCE_COPY: CopyTable = CopyTable {
    table: "inbox_notification_preference",
    columns: &[
        col("did", Src::Direct(PREF, "did"), true),
        col("reports", Src::Direct(PREF, "reports"), false),
        col("account", Src::Direct(PREF, "account"), false),
        col("labels", Src::Direct(PREF, "labels"), false),
    ],
};

/// `inbox_seen`'s `COPY`.
pub const INBOX_SEEN_COPY: CopyTable = CopyTable {
    table: "inbox_seen",
    columns: &[
        col("did", Src::Direct(SEEN, "did"), true),
        col("section", Src::Direct(SEEN, "section"), true),
        col("seen_at", Src::Direct(SEEN, "seenAt"), true),
    ],
};

/// Copy the inbox: notifications with their ids, keys and targets;
/// preferences, each null category taking Ozone's `push`; seen markers.
///
/// # Errors
///
/// A failed read or write.
pub async fn inbox(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let cols: &[Col] = &[
        ("id", Ty::Int),
        ("recipientDid", Ty::Text),
        ("reason", Ty::Text),
        ("section", Ty::Text),
        ("target", Ty::Json),
        ("sourceKey", Ty::Text),
        ("createdAt", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_note",
        NOTE,
        select(&ctx.shape, NOTE, cols, "ORDER BY t.id"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(NOTE, rows.len() as u64);
        let mut batch = Batch::new(INBOX_NOTIFICATION_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(NOTE, row);
            let id = r.req_int("id", &"a notification")?;
            let k = format!("notification {id}");
            batch.push(&[
                F::Int8(id),
                F::Int8(PRIMARY),
                F::Text(r.req_text("recipientDid", &k)?),
                F::Text(short(r.req_text("reason", &k)?)),
                F::Text(short(r.req_text("section", &k)?)),
                F::Jsonb(
                    r.json("target")?.ok_or_else(|| {
                        Refusal::SourceInvalid(format!("{k}: its target is null"))
                    })?,
                ),
                F::Text(r.req_text("sourceKey", &k)?),
                F::Timestamptz(r.req_time("createdAt", &k)?),
            ]);
        }
        out.copy(&INBOX_NOTIFICATION_COPY, batch).await?;
    }
    s.close(ctx.src).await?;

    let cols: &[Col] = &[
        ("did", Ty::Text),
        ("push", Ty::Bool),
        ("reports", Ty::Bool),
        ("account", Ty::Bool),
        ("labels", Ty::Bool),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_pref",
        PREF,
        select(&ctx.shape, PREF, cols, "ORDER BY t.did"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(PREF, rows.len() as u64);
        let mut batch = Batch::new(INBOX_PREFERENCE_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(PREF, row);
            let did = r.req_text("did", &"a preference")?;
            let push = r.boolean("push")?.unwrap_or(true);
            batch.push(&[
                F::Text(did),
                F::Bool(r.boolean("reports")?.unwrap_or(push)),
                F::Bool(r.boolean("account")?.unwrap_or(push)),
                F::Bool(r.boolean("labels")?.unwrap_or(push)),
            ]);
        }
        out.copy(&INBOX_PREFERENCE_COPY, batch).await?;
    }
    s.close(ctx.src).await?;

    let cols: &[Col] = &[
        ("did", Ty::Text),
        ("section", Ty::Text),
        ("seenAt", Ty::Text),
    ];
    let mut s = Stream::open(
        ctx.src,
        "imp_seen",
        SEEN,
        select(&ctx.shape, SEEN, cols, "ORDER BY t.did, t.section"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(SEEN, rows.len() as u64);
        let mut batch = Batch::new(INBOX_SEEN_COPY.columns.len());
        for row in &rows {
            let r = SrcRow::new(SEEN, row);
            let k = "a seen marker";
            batch.push(&[
                F::Text(r.req_text("did", &k)?),
                F::Text(short(r.req_text("section", &k)?)),
                F::Timestamptz(r.req_time("seenAt", &k)?),
            ]);
        }
        out.copy(&INBOX_SEEN_COPY, batch).await?;
    }
    s.close(ctx.src).await
}

// ---------------------------------------------------------------------------
// Verifications
// ---------------------------------------------------------------------------

const VER: &str = "verification";

/// `verification`'s `COPY` (`granted_by` and `acted_via` left null).
pub const VERIFICATION_COPY: CopyTable = CopyTable {
    table: "verification",
    columns: &[
        col("uri", Src::Direct(VER, "uri"), true),
        col("cid", Src::Direct(VER, "cid"), true),
        col("issuer", Src::Direct(VER, "issuer"), true),
        col("subject", Src::Direct(VER, "subject"), true),
        col("handle", Src::Direct(VER, "handle"), true),
        col("display_name", Src::Direct(VER, "displayName"), true),
        col("created_at", Src::Direct(VER, "createdAt"), true),
        col("revoke_reason", Src::Direct(VER, "revokeReason"), false),
        col("revoked_by", Src::Direct(VER, "revokedBy"), false),
        col("revoked_at", Src::Direct(VER, "revokedAt"), false),
        col("updated_at", Src::Direct(VER, "updatedAt"), true),
    ],
};

const VER_COLS: &[Col] = &[
    ("uri", Ty::Text),
    ("cid", Ty::Text),
    ("issuer", Ty::Text),
    ("subject", Ty::Text),
    ("handle", Ty::Text),
    ("displayName", Ty::Text),
    ("createdAt", Ty::Text),
    ("revokeReason", Ty::Text),
    ("revokedBy", Ty::Text),
    ("revokedAt", Ty::Text),
    ("updatedAt", Ty::Text),
];

/// The verification record collection.
const VERIFICATION_COLLECTION: &str = "app.bsky.graph.verification";
/// The longest `createdAt` a strict row holds.
const MAX_CREATED_AT_BYTES: usize = 64;

/// Whether `rkey` is an atproto record key.
pub fn record_key_ok(rkey: &str) -> bool {
    (1..=512).contains(&rkey.len())
        && rkey != "."
        && rkey != ".."
        && rkey
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:~-".contains(&b))
}

/// Why a verification row is one no valid repo could hold, if it is: its
/// URI is not `at://<issuer>/app.bsky.graph.verification/<rkey>`, its key
/// is no record key, or its `createdAt` is no datetime within 64 bytes.
pub fn unindexable(uri: &str, issuer: &str, created_at: &str) -> Option<&'static str> {
    let Some(rest) = uri.strip_prefix("at://") else {
        return Some("uri");
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 3 || parts[0] != issuer || !issuer.starts_with("did:") {
        return Some("uri");
    }
    if parts[1] != VERIFICATION_COLLECTION {
        return Some("collection");
    }
    if !record_key_ok(parts[2]) {
        return Some("record_key");
    }
    if created_at.len() > MAX_CREATED_AT_BYTES
        || chrono::DateTime::parse_from_rfc3339(created_at).is_err()
    {
        return Some("created_at");
    }
    None
}

/// Copy the verifications, holding any no valid repo could hold; in listed
/// mode, a row of an issuer neither the verifier nor listed is kept with an
/// item.
///
/// # Errors
///
/// A failed read or write.
pub async fn verifications(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let listed: Option<(String, Vec<String>)> = ctx.config.verification.as_ref().and_then(|v| {
        (!v.issuers_to_index.is_empty()).then(|| {
            (
                v.did.as_str().to_owned(),
                v.issuers_to_index
                    .iter()
                    .map(|d| d.as_str().to_owned())
                    .collect(),
            )
        })
    });
    let mut s = Stream::open(
        ctx.src,
        "imp_ver",
        VER,
        select(&ctx.shape, VER, VER_COLS, "ORDER BY t.uri"),
    )
    .await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(VER, rows.len() as u64);
        let mut batch = Batch::new(VERIFICATION_COPY.columns.len());
        let mut items = Vec::new();
        for row in &rows {
            let r = SrcRow::new(VER, row);
            let uri = r.req_text("uri", &"a verification")?;
            let k = "a verification row";
            let issuer = r.req_text("issuer", &k)?;
            let created_at = r.req_text("createdAt", &k)?;
            if let Some(why) = unindexable(&uri, &issuer, &created_at) {
                items.push(DataItem::held(
                    VER,
                    &uri,
                    "verification_unindexable",
                    json!({"test": why, "uri_bytes": uri.len()}),
                    r.to_json(VER_COLS)?,
                ));
                out.tally.skipped(VER, 1);
                continue;
            }
            if let Some((verifier, list)) = &listed
                && issuer != *verifier
                && !list.contains(&issuer)
            {
                items.push(DataItem::noted(
                    VER,
                    &uri,
                    "verification_issuer_unindexed",
                    json!({}),
                ));
            }
            batch.push(&[
                F::Text(uri),
                F::Text(r.req_text("cid", &k)?),
                F::Text(issuer),
                F::Text(r.req_text("subject", &k)?),
                F::Text(r.req_text("handle", &k)?),
                F::Text(r.req_text("displayName", &k)?),
                F::Text(created_at),
                F::text_opt(r.text("revokeReason")?),
                F::text_opt(r.text("revokedBy")?),
                F::text_opt(r.text("revokedAt")?),
                F::Text(r.req_text("updatedAt", &k)?),
            ]);
        }
        out.copy(&VERIFICATION_COPY, batch).await?;
        out.items(items).await?;
    }
    s.close(ctx.src).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_rows_are_held_only_when_no_repo_could_hold_them() {
        let ok = "at://did:plc:i/app.bsky.graph.verification/3kabc";
        assert_eq!(
            unindexable(ok, "did:plc:i", "2026-01-01T00:00:00.000Z"),
            None
        );
        assert_eq!(
            unindexable(ok, "did:plc:other", "2026-01-01T00:00:00.000Z"),
            Some("uri")
        );
        let long = format!(
            "at://did:plc:i/app.bsky.graph.verification/{}",
            "a".repeat(513)
        );
        assert_eq!(
            unindexable(&long, "did:plc:i", "2026-01-01T00:00:00.000Z"),
            Some("record_key")
        );
        assert_eq!(
            unindexable(ok, "did:plc:i", "yesterday"),
            Some("created_at")
        );
        assert!(!record_key_ok("..") && record_key_ok("self"));
    }

    #[test]
    fn event_data_is_rebuilt_and_unknown_keys_named() {
        let v = json!({"$type": "tools.ozone.moderation.scheduleAction#takedown",
                       "comment": "c", "durationInHours": 0, "extra": 1});
        let (rebuilt, tool, unknown) = rebuild_event_data(&v);
        assert_eq!(unknown, ["extra"]);
        assert!(tool.is_none());
        assert_eq!(rebuilt["comment"], "c");
        assert!(rebuilt.get("durationInHours").is_none());
    }

    #[test]
    fn a_schedules_closing_event_is_read_and_is_no_unknown_key() {
        let v = json!({"$type": "tools.ozone.moderation.scheduleAction#takedown",
                       "comment": "c", "reportEventId": 42});
        assert_eq!(report_event_id(&v), Some(42));
        let (rebuilt, _, unknown) = rebuild_event_data(&v);
        assert!(unknown.is_empty(), "{unknown:?}");
        assert!(rebuilt.get("reportEventId").is_none());
        for bad in [
            json!({}),
            json!({"reportEventId": "42"}),
            json!({"reportEventId": 0}),
        ] {
            assert_eq!(report_event_id(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_priority_pair_names_its_partner() {
        assert_eq!(partner_of(PRIORITY_LEVELS), Some(REPORT_PRIORITY_LEVELS));
        assert_eq!(partner_of(REPORT_PRIORITY_LEVELS), Some(PRIORITY_LEVELS));
        assert_eq!(partner_of("tools.ozone.setting.protectedTags"), None);
        assert_eq!(short("tools.ozone.safelink.defs#block".into()), "block");
    }
}
