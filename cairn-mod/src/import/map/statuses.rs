//! `moderation_subject_status`, copied with its ids, and its consistency
//! checks, each an item and never a change to the row. The checks read the
//! source snapshot only, by the same queries in both passes:
//!
//! - **the walk**: the statuses in status-key order beside the events'
//!   aggregates in the same order (Ozone's status key of each event,
//!   computed in SQL), merged, so each status meets its events' latest
//!   takedown and reversal without a lookup per row;
//! - `takendown` with no active `!takedown`/`!suspend` label of the service
//!   DID on the subject (not for chat statuses), or, for an account status
//!   whose latest takedown is a conversation event with convo id `''`,
//!   `empty_convo_takedown`;
//! - `suspendUntil` set while the latest takedown has no duration;
//! - a status with no event.
//!
//! The walk is also what the outbox's record rows and its account check
//! read ([`Walk`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::super::items::DataItem;
use super::super::nulls::{CopyTable, Src, col};
use super::super::read::{Col, SrcRow, Ty, ozone_time, select_list, strings};
use super::super::refusal::Refusal;
use super::super::source::ident;
use super::util::{Stream, int4, opt_time};
use super::{CHAT_MESSAGE, Ctx, Out, col_or_null, status_key_sql};
use crate::db::copy::{Batch, Field};
use crate::model::labeler::PRIMARY;

const T: &str = "moderation_subject_status";
const S_: &str = "moderation_subject_status";

/// The columns read.
pub const COLS: &[Col] = &[
    ("id", Ty::Int),
    ("did", Ty::Text),
    ("recordPath", Ty::Text),
    ("convoId", Ty::Text),
    ("blobCids", Ty::Json),
    ("recordCid", Ty::Text),
    ("reviewState", Ty::Text),
    ("comment", Ty::Text),
    ("muteUntil", Ty::Text),
    ("muteReportingUntil", Ty::Text),
    ("suspendUntil", Ty::Text),
    ("lastReviewedAt", Ty::Text),
    ("lastReviewedBy", Ty::Text),
    ("lastReportedAt", Ty::Text),
    ("lastAppealedAt", Ty::Text),
    ("takendown", Ty::Bool),
    ("appealed", Ty::Bool),
    ("tags", Ty::Json),
    ("priorityScore", Ty::Int),
    ("hostingStatus", Ty::Text),
    ("hostingDeletedAt", Ty::Text),
    ("hostingUpdatedAt", Ty::Text),
    ("hostingCreatedAt", Ty::Text),
    ("hostingDeactivatedAt", Ty::Text),
    ("hostingReactivatedAt", Ty::Text),
    ("ageAssuranceState", Ty::Text),
    ("ageAssuranceUpdatedBy", Ty::Text),
    ("createdAt", Ty::Text),
    ("updatedAt", Ty::Text),
];

/// The status `COPY`.
pub const COPY: CopyTable = CopyTable {
    table: "moderation_subject_status",
    columns: &[
        col("id", Src::Direct(S_, "id"), true),
        col("labeler_id", Src::Const, true),
        col("did", Src::Direct(S_, "did"), true),
        col("record_path", Src::Direct(S_, "recordPath"), true),
        col("convo_id", Src::Direct(S_, "convoId"), true),
        col("record_cid", Src::Direct(S_, "recordCid"), false),
        col("blob_cids", Src::Direct(S_, "blobCids"), true),
        col("review_state", Src::Direct(S_, "reviewState"), true),
        col("comment", Src::Direct(S_, "comment"), false),
        col("mute_until", Src::Direct(S_, "muteUntil"), false),
        col(
            "mute_reporting_until",
            Src::Direct(S_, "muteReportingUntil"),
            false,
        ),
        col("suspend_until", Src::Direct(S_, "suspendUntil"), false),
        col("last_reviewed_by", Src::Direct(S_, "lastReviewedBy"), false),
        col("last_reviewed_at", Src::Direct(S_, "lastReviewedAt"), false),
        col("last_reported_at", Src::Direct(S_, "lastReportedAt"), false),
        col("last_appealed_at", Src::Direct(S_, "lastAppealedAt"), false),
        col("takendown", Src::Direct(S_, "takendown"), true),
        col("appealed", Src::Direct(S_, "appealed"), false),
        col("tags", Src::Direct(S_, "tags"), true),
        col("priority_score", Src::Direct(S_, "priorityScore"), true),
        col("hosting_status", Src::Direct(S_, "hostingStatus"), true),
        col(
            "hosting_deleted_at",
            Src::Direct(S_, "hostingDeletedAt"),
            false,
        ),
        col(
            "hosting_updated_at",
            Src::Direct(S_, "hostingUpdatedAt"),
            false,
        ),
        col(
            "hosting_created_at",
            Src::Direct(S_, "hostingCreatedAt"),
            false,
        ),
        col(
            "hosting_deactivated_at",
            Src::Direct(S_, "hostingDeactivatedAt"),
            false,
        ),
        col(
            "hosting_reactivated_at",
            Src::Direct(S_, "hostingReactivatedAt"),
            false,
        ),
        col(
            "age_assurance_state",
            Src::Direct(S_, "ageAssuranceState"),
            true,
        ),
        col(
            "age_assurance_updated_by",
            Src::Direct(S_, "ageAssuranceUpdatedBy"),
            false,
        ),
        col("created_at", Src::Direct(S_, "createdAt"), true),
        col("updated_at", Src::Direct(S_, "updatedAt"), true),
    ],
};

/// A status key: `(did, record_path, convo_id)`, compared as bytes, as
/// the walk's `COLLATE "C"` orders it.
pub type Key = (String, String, String);

/// The events of one status key, aggregated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agg {
    /// The key.
    pub key: Key,
    /// The latest event's id.
    pub last_id: i64,
    /// The latest takedown's id.
    pub takedown_id: Option<i64>,
    /// The latest reversal's id.
    pub reversal_id: Option<i64>,
}

/// The latest takedown event of a status, as the checks read it.
#[derive(Debug, Clone, PartialEq)]
pub struct Takedown {
    /// Its id.
    pub id: i64,
    /// `subjectType`.
    pub subject_type: String,
    /// `subjectUri`.
    pub uri: Option<String>,
    /// `subjectCid`.
    pub cid: Option<String>,
    /// `subjectMessageId`.
    pub message_id: Option<String>,
    /// `subjectConvoId`.
    pub convo_id: Option<String>,
    /// `durationInHours`.
    pub hours: Option<i64>,
    /// `meta` (for `targetServices`).
    pub meta: Value,
    /// `createdBy`.
    pub created_by: String,
}

impl Takedown {
    /// The kind the subject mapping gives the event.
    pub fn mapped_kind(&self, did: &str) -> &'static str {
        super::map_subject(
            &self.subject_type,
            did,
            self.uri.as_deref(),
            self.message_id.as_deref(),
            self.convo_id.as_deref(),
            "takedown",
        )
        .map_or("account", |s| s.kind)
    }

    /// Whether it is a conversation event with convo id `''`.
    pub fn empty_convo(&self) -> bool {
        super::fragment(&self.subject_type) == "convoRef" && self.convo_id.as_deref() == Some("")
    }
}

/// One status of the walk.
#[derive(Debug, Clone)]
pub struct Walked {
    /// Its id.
    pub id: i64,
    /// Its key.
    pub key: Key,
    /// `takendown`.
    pub takendown: bool,
    /// `recordCid`.
    pub record_cid: Option<String>,
    /// `suspendUntil` as stored.
    pub suspend_until: Option<String>,
    /// Its events' aggregate.
    pub agg: Option<Agg>,
    /// Its latest takedown.
    pub takedown: Option<Takedown>,
}

impl Walked {
    /// An account status: no path and no convo id.
    pub fn is_account(&self) -> bool {
        self.key.1.is_empty() && self.key.2.is_empty()
    }

    /// A record status: a path that is not a message's.
    pub fn is_record(&self) -> bool {
        !self.key.1.is_empty() && !self.key.1.starts_with(&format!("{CHAT_MESSAGE}/"))
    }

    /// A message or conversation status.
    pub fn is_chat(&self) -> bool {
        !self.is_account() && !self.is_record()
    }

    /// Whether its latest takedown has no later reversal.
    pub fn takedown_in_force(&self) -> bool {
        self.agg
            .as_ref()
            .is_some_and(|a| match (a.takedown_id, a.reversal_id) {
                (Some(t), Some(r)) => t > r,
                (Some(_), None) => true,
                _ => false,
            })
    }

    /// The record's URI: its latest takedown's as stored, else built.
    pub fn record_uri(&self) -> String {
        self.takedown
            .as_ref()
            .and_then(|t| t.uri.clone())
            .unwrap_or_else(|| format!("at://{}/{}", self.key.0, self.key.1))
    }
}

/// The walk: statuses in key order beside their events' aggregates.
pub struct Walk {
    statuses: Stream,
    aggs: Stream,
    buf: VecDeque<Agg>,
    aggs_done: bool,
    status_cols: &'static [Col],
}

impl Walk {
    /// Open the walk's two cursors, `name` prefixing theirs. `cols` are the
    /// status columns read beside the key (at least [`WALK_COLS`]).
    ///
    /// # Errors
    ///
    /// A declare failed.
    pub async fn open(
        ctx: &mut Ctx<'_>,
        name: &str,
        cols: &'static [Col],
    ) -> Result<Self, Refusal> {
        let shape = &ctx.shape;
        let order = if shape.has_column(T, "convoId") {
            "ORDER BY t.did COLLATE \"C\", t.\"recordPath\" COLLATE \"C\", t.\"convoId\" COLLATE \"C\""
        } else {
            "ORDER BY t.did COLLATE \"C\", t.\"recordPath\" COLLATE \"C\""
        };
        let statuses_sql = shape.has_table(T).then(|| {
            format!(
                "SELECT {} FROM {} t {order}",
                select_list(shape, T, "t", cols),
                ident(T)
            )
        });
        let msg = col_or_null(shape, "moderation_event", "e", "subjectMessageId");
        let convo = col_or_null(shape, "moderation_event", "e", "subjectConvoId");
        let uri = col_or_null(shape, "moderation_event", "e", "subjectUri");
        let (kd, kp, kc) = status_key_sql(&uri, &msg, &convo);
        let aggs_sql = format!(
            "SELECT kd, kp, kc, max(id)::bigint AS last_id,
                    (max(id) FILTER (WHERE action LIKE '%#modEventTakedown'))::bigint AS td_id,
                    (max(id) FILTER (WHERE action LIKE '%#modEventReverseTakedown'))::bigint AS rev_id
             FROM (SELECT e.id, e.action, {kd} AS kd, {kp} AS kp, {kc} AS kc
                   FROM moderation_event e) k
             GROUP BY kd, kp, kc
             ORDER BY kd COLLATE \"C\", kp COLLATE \"C\", kc COLLATE \"C\""
        );
        let statuses = Stream::open(ctx.src, &format!("{name}_s"), T, statuses_sql).await?;
        let aggs = Stream::open(
            ctx.src,
            &format!("{name}_a"),
            "moderation_event",
            Some(aggs_sql),
        )
        .await?;
        Ok(Self {
            statuses,
            aggs,
            buf: VecDeque::new(),
            aggs_done: false,
            status_cols: cols,
        })
    }

    /// The next batch of statuses, each with its aggregate and latest
    /// takedown, and the raw rows (for the copy). Empty when done.
    ///
    /// # Errors
    ///
    /// A failed read, or two statuses with one key.
    pub async fn next(
        &mut self,
        ctx: &mut Ctx<'_>,
    ) -> Result<Vec<(Walked, sqlx::postgres::PgRow)>, Refusal> {
        let rows = self.statuses.next(ctx.src).await?;
        let mut out = Vec::with_capacity(rows.len());
        let mut last: Option<Key> = None;
        for row in rows {
            let r = SrcRow::new(T, &row);
            let id = r.req_int("id", &"?")?;
            let key: Key = (
                r.req_text("did", &id)?,
                r.text("recordPath")?.unwrap_or_default(),
                r.text("convoId")?.unwrap_or_default(),
            );
            if last.as_ref() == Some(&key) {
                return Err(Refusal::SourceInvalid(format!(
                    "moderation_subject_status {id}: a second status with the key of the one before it"
                )));
            }
            last = Some(key.clone());
            let agg = self.agg_for(ctx, &key).await?;
            let w = Walked {
                id,
                key,
                takendown: r.boolean("takendown")?.unwrap_or(false),
                record_cid: r.text("recordCid")?,
                suspend_until: r.text("suspendUntil")?,
                agg,
                takedown: None,
            };
            let _ = self.status_cols;
            out.push((w, row));
        }
        // The latest takedowns, by primary key.
        let ids: Vec<i64> = out
            .iter()
            .filter_map(|(w, _)| w.agg.as_ref().and_then(|a| a.takedown_id))
            .collect();
        let tds = takedowns(ctx, &ids).await?;
        for (w, _) in &mut out {
            if let Some(t) = w.agg.as_ref().and_then(|a| a.takedown_id) {
                w.takedown = tds.get(&t).cloned();
            }
        }
        Ok(out)
    }

    async fn agg_for(&mut self, ctx: &mut Ctx<'_>, key: &Key) -> Result<Option<Agg>, Refusal> {
        loop {
            while let Some(front) = self.buf.front() {
                match front.key.cmp(key) {
                    std::cmp::Ordering::Less => {
                        self.buf.pop_front();
                    }
                    std::cmp::Ordering::Equal => return Ok(self.buf.pop_front()),
                    std::cmp::Ordering::Greater => return Ok(None),
                }
            }
            if self.aggs_done {
                return Ok(None);
            }
            let rows = self.aggs.next(ctx.src).await?;
            if rows.is_empty() {
                self.aggs_done = true;
                continue;
            }
            for row in &rows {
                let r = SrcRow::new("moderation_event", row);
                self.buf.push_back(Agg {
                    key: (
                        r.text("kd")?.unwrap_or_default(),
                        r.text("kp")?.unwrap_or_default(),
                        r.text("kc")?.unwrap_or_default(),
                    ),
                    last_id: r.int("last_id")?.unwrap_or_default(),
                    takedown_id: r.int("td_id")?,
                    reversal_id: r.int("rev_id")?,
                });
            }
        }
    }

    /// Close both cursors.
    ///
    /// # Errors
    ///
    /// A close failed.
    pub async fn close(self, ctx: &mut Ctx<'_>) -> Result<(), Refusal> {
        self.statuses.close(ctx.src).await?;
        self.aggs.close(ctx.src).await
    }
}

/// The columns the walk reads beside the key, for its other callers.
pub const WALK_COLS: &[Col] = &[
    ("id", Ty::Int),
    ("did", Ty::Text),
    ("recordPath", Ty::Text),
    ("convoId", Ty::Text),
    ("recordCid", Ty::Text),
    ("suspendUntil", Ty::Text),
    ("takendown", Ty::Bool),
];

/// The takedown events `ids`, by id.
///
/// # Errors
///
/// A failed read.
pub async fn takedowns(ctx: &mut Ctx<'_>, ids: &[i64]) -> Result<BTreeMap<i64, Takedown>, Refusal> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let shape = &ctx.shape;
    let cols: &[Col] = &[
        ("id", Ty::Int),
        ("subjectType", Ty::Text),
        ("subjectUri", Ty::Text),
        ("subjectCid", Ty::Text),
        ("subjectMessageId", Ty::Text),
        ("subjectConvoId", Ty::Text),
        ("durationInHours", Ty::Int),
        ("meta", Ty::Json),
        ("createdBy", Ty::Text),
    ];
    let sql = format!(
        "SELECT {} FROM moderation_event t WHERE t.id = ANY($1::bigint[])",
        select_list(shape, "moderation_event", "t", cols)
    );
    let rows = sqlx::query(&sql)
        .bind(ids)
        .fetch_all(&mut *ctx.src)
        .await
        .map_err(|e| Refusal::source_read(&e, "moderation_event"))?;
    let mut out = BTreeMap::new();
    for row in &rows {
        let r = SrcRow::new("moderation_event", row);
        let id = r.req_int("id", &"?")?;
        out.insert(
            id,
            Takedown {
                id,
                subject_type: r.text("subjectType")?.unwrap_or_default(),
                uri: r.text("subjectUri")?,
                cid: r.text("subjectCid")?,
                message_id: r.text("subjectMessageId")?,
                convo_id: r.text("subjectConvoId")?,
                hours: r.int("durationInHours")?,
                meta: r.json("meta")?.unwrap_or(Value::Null),
                created_by: r.text("createdBy")?.unwrap_or_default(),
            },
        );
    }
    Ok(out)
}

/// Of `uris`, those with an active `!takedown` or `!suspend` label of the
/// service DID at `s`: the latest row per `(uri, cid, val)` by id, not a
/// negation, with no `exp` or one after `s` (parsed as a time).
///
/// # Errors
///
/// A failed read.
pub async fn actively_taken_down(
    ctx: &mut Ctx<'_>,
    uris: &[String],
) -> Result<BTreeSet<String>, Refusal> {
    if uris.is_empty() || !ctx.shape.has_table("label") {
        return Ok(BTreeSet::new());
    }
    let exp = if ctx.shape.has_column("label", "exp") {
        "l.exp::text"
    } else {
        "NULL::text"
    };
    let sql = format!(
        "SELECT uri::text, exp FROM (
             SELECT DISTINCT ON (l.uri, l.cid, l.val) l.uri, l.neg, {exp} AS exp
             FROM label l
             WHERE l.src = $1 AND l.uri = ANY($2::text[]) AND l.val IN ('!takedown', '!suspend')
             ORDER BY l.uri, l.cid, l.val, l.id DESC) x
         WHERE NOT neg"
    );
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(&sql)
        .bind(&ctx.service_did)
        .bind(uris)
        .fetch_all(&mut *ctx.src)
        .await
        .map_err(|e| Refusal::source_read(&e, "label"))?;
    let s = ctx.s;
    Ok(rows
        .into_iter()
        .filter(|(_, exp)| {
            exp.as_deref()
                .is_none_or(|e| ozone_time(e).is_none_or(|t| t > s))
        })
        .map(|(u, _)| u)
        .collect())
}

/// `#reviewOpen` → `open`, and so on.
fn review_state(v: &str) -> Option<&'static str> {
    match super::fragment(v) {
        "reviewOpen" => Some("open"),
        "reviewEscalated" => Some("escalated"),
        "reviewClosed" => Some("closed"),
        "reviewNone" => Some("none"),
        _ => None,
    }
}

/// A bounded open value: cut at 64 bytes on a character boundary.
fn bounded(v: String, column: &'static str, id: &str, items: &mut Vec<DataItem>) -> String {
    if v.len() <= 64 {
        return v;
    }
    items.push(DataItem::transformed(
        T,
        id,
        "status_value_truncated",
        json!({"column": column, "bytes": v.len()}),
    ));
    crate::model::age_assurance::bounded(&v)
}

/// The status pass.
///
/// # Errors
///
/// A refusal for a row no Ozone writer produces, or a failed read or write.
pub async fn run(ctx: &mut Ctx<'_>, out: &mut Out<'_>) -> Result<(), Refusal> {
    let mut walk = Walk::open(ctx, "import_statuses", COLS).await?;
    loop {
        let batch = walk.next(ctx).await?;
        if batch.is_empty() {
            break;
        }
        out.tally.read(T, batch.len() as u64);
        // The label lookups of this batch's taken-down subjects.
        let uris: Vec<String> = batch
            .iter()
            .filter(|(w, _)| w.takendown && !w.is_chat())
            .map(|(w, _)| {
                if w.is_account() {
                    w.key.0.clone()
                } else {
                    w.record_uri()
                }
            })
            .collect();
        let active = actively_taken_down(ctx, &uris).await?;
        let mut copy = Batch::new(COPY.columns.len());
        let mut items = Vec::new();
        for (w, row) in &batch {
            let r = SrcRow::new(T, row);
            let sid = w.id.to_string();
            let review = r.text("reviewState")?.unwrap_or_default();
            let Some(review) = review_state(&review) else {
                return Err(Refusal::SourceInvalid(format!(
                    "moderation_subject_status {}: review state {review:?}",
                    w.id
                )));
            };
            // The checks.
            if w.agg.is_none() {
                items.push(DataItem::noted(T, &sid, "status_without_event", json!({})));
            }
            if w.takendown && !w.is_chat() {
                let empty_convo =
                    w.is_account() && w.takedown.as_ref().is_some_and(Takedown::empty_convo);
                let subject = if w.is_account() {
                    w.key.0.clone()
                } else {
                    w.record_uri()
                };
                if empty_convo {
                    items.push(DataItem::noted(
                        T,
                        &sid,
                        "empty_convo_takedown",
                        json!({"event": w.takedown.as_ref().map(|t| t.id)}),
                    ));
                } else if !active.contains(&subject) {
                    items.push(DataItem::noted(
                        T,
                        &sid,
                        "takendown_without_label",
                        json!({}),
                    ));
                }
            }
            if w.suspend_until.is_some() && w.takedown.as_ref().is_some_and(|t| t.hours.is_none()) {
                items.push(DataItem::noted(
                    T,
                    &sid,
                    "suspend_until_without_duration",
                    json!({}),
                ));
            }
            let time = |c: &str, items: &mut Vec<DataItem>| -> Result<Field, Refusal> {
                Ok(Field::time_opt(opt_time(&r, c, T, &sid, items)?))
            };
            let hosting = bounded(
                r.text("hostingStatus")?.unwrap_or_else(|| "unknown".into()),
                "hostingStatus",
                &sid,
                &mut items,
            );
            let age = bounded(
                r.text("ageAssuranceState")?
                    .unwrap_or_else(|| "unknown".into()),
                "ageAssuranceState",
                &sid,
                &mut items,
            );
            let age_by = r.text("ageAssuranceUpdatedBy")?.map(|v| {
                if v != "admin" && v != "user" {
                    items.push(DataItem::noted(
                        T,
                        &sid,
                        "age_assurance_updated_by_unknown_value",
                        json!({"bytes": v.len()}),
                    ));
                }
                v
            });
            let age_by = age_by.map(|v| bounded(v, "ageAssuranceUpdatedBy", &sid, &mut items));
            let fields = vec![
                Field::Int8(w.id),
                Field::Int8(PRIMARY),
                Field::Text(w.key.0.clone()),
                Field::Text(w.key.1.clone()),
                Field::Text(w.key.2.clone()),
                Field::text_opt(w.record_cid.clone()),
                Field::TextArray(strings(r.json("blobCids")?.as_ref())),
                Field::Text(review.to_owned()),
                Field::text_opt(r.text("comment")?),
                time("muteUntil", &mut items)?,
                time("muteReportingUntil", &mut items)?,
                time("suspendUntil", &mut items)?,
                Field::text_opt(r.text("lastReviewedBy")?),
                time("lastReviewedAt", &mut items)?,
                time("lastReportedAt", &mut items)?,
                time("lastAppealedAt", &mut items)?,
                Field::Bool(w.takendown),
                Field::bool_opt(r.boolean("appealed")?),
                Field::TextArray(strings(r.json("tags")?.as_ref())),
                Field::Int4(int4(r.int("priorityScore")?, &sid)?.unwrap_or(0)),
                Field::Text(hosting),
                time("hostingDeletedAt", &mut items)?,
                time("hostingUpdatedAt", &mut items)?,
                time("hostingCreatedAt", &mut items)?,
                time("hostingDeactivatedAt", &mut items)?,
                time("hostingReactivatedAt", &mut items)?,
                Field::Text(age),
                Field::text_opt(age_by),
                Field::Timestamptz(r.req_time("createdAt", &w.id)?),
                Field::Timestamptz(r.req_time("updatedAt", &w.id)?),
            ];
            copy.push(&fields);
        }
        out.copy(&COPY, copy).await?;
        out.items(items).await?;
    }
    walk.close(ctx).await?;
    Ok(())
}

/// A time compared with `s`, for callers that hold Ozone's text.
pub fn after(text: Option<&str>, s: DateTime<Utc>) -> bool {
    text.and_then(ozone_time).is_some_and(|t| t > s)
}
