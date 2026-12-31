//! The audit chain, in Postgres.
//!
//! `moderation_event` and `kryphocron_view` rows each carry a link in one hash
//! chain: `hash = sha256(prev_hash || dag_cbor(row content))`, the content
//! excluding `id`, `chain_seq`, `prev_hash` and `hash`, genesis `[0; 32]`.
//! The content map names its table, so a row of one table can never stand in
//! for a row of the other. Optional columns that are null are left out of
//! the map, so absent and empty hash differently. Times are integer
//! microseconds since the epoch (Postgres's own precision).
//!
//! Two more link types: `config_change` (labeler, identity,
//! key, definition, role and publish changes) and `label_action`
//! (labels-only label writes).
//!
//! **One chain per labeler.** Each labeler has its
//! own chain, with its own genesis, so a labeler's log never shares links
//! with another's and deleting one labeler (and its chain) leaves every
//! other chain verifying. A row's chain is:
//!
//! - `moderation_event`, `label_action`: its `labeler_id`;
//! - `config_change`: its `labeler_id`, or the primary's chain for an
//!   instance-wide change (`labeler_id` null: roles, wire defaults);
//! - `kryphocron_view`: the primary's chain (a reveal names no labeler).
//!
//! The hashed content is unchanged by this (the primary's events still omit
//! `labeler_id`); only which row is a link's predecessor changed.
//! `chain_seq` stays one sequence across every table and chain: it orders
//! each chain (a chain's rows are its rows in `chain_seq` order, with gaps
//! where other chains' rows sit) and keeps its per-table uniqueness.
//!
//! Every append holds the chain-tip lock ([`OrderedTx::lock_chain_tip`])
//! before it reads its chain's tip and the next `chain_seq`. That lock is
//! one lock for every chain: it serializes each labeler's appends (what a
//! chain needs) and also the other invariants the lock order builds on,
//! so it is not split per chain. [`verify`] recomputes every chain and
//! reports every broken link per labeler; nothing is repaired.
//!
//! Databases written before the split hold one global chain; the re-link
//! ([`relink_per_labeler`]) rewrites them once, after checking the global
//! chain.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use proto_blue::lex_data::LexValue;
use sqlx::{PgConnection, PgPool, Row};

use super::txn::{OrderedTx, TxError};

/// The genesis `prev_hash`.
pub const GENESIS: [u8; 32] = [0; 32];

/// A new `moderation_event` row (everything but the id, the time and the
/// chain columns).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewEvent {
    /// The event type's short name (`modEventTakedown`, …).
    pub action: String,
    /// `account` or `record`.
    pub subject_type: String,
    /// The subject DID.
    pub subject_did: String,
    /// `''` for an account, else `collection/rkey`.
    pub subject_record_path: String,
    /// The record URI.
    pub subject_uri: Option<String>,
    /// The subject CID.
    pub subject_cid: Option<String>,
    /// Canonical blob CIDs.
    pub subject_blob_cids: Vec<String>,
    /// Label values created.
    pub create_label_vals: Vec<String>,
    /// Label values negated.
    pub negate_label_vals: Vec<String>,
    /// Tags added.
    pub added_tags: Vec<String>,
    /// Tags removed.
    pub removed_tags: Vec<String>,
    /// The comment.
    pub comment: Option<String>,
    /// A report's reason type.
    pub report_type: Option<String>,
    /// The duration.
    pub duration_in_hours: Option<i32>,
    /// The expiry.
    pub expires_at: Option<DateTime<Utc>>,
    /// The external id.
    pub external_id: Option<String>,
    /// Type-specific fields. Never holds `modTool`.
    pub meta: serde_json::Value,
    /// The creator.
    pub created_by: String,
    /// `modTool` as canonical DAG-CBOR bytes, from
    /// [`crate::model::events::mod_tool::parse`]; `None` when the caller sent
    /// none.
    pub mod_tool: Option<Vec<u8>>,
    /// An inbox appeal's action reference `$type`.
    pub appeal_action_type: Option<String>,
    /// An inbox appeal's `actionRef.id`.
    pub appeal_action_id: Option<i64>,
    /// An inbox appeal's `labelRef.val`.
    pub appeal_label: Option<String>,
    /// The member who filed an inbox appeal on the author's behalf.
    pub appeal_submitted_by: Option<String>,
    /// Where a takedown was enforced: `None` is `network`
    /// (an outbox row was written), `appview` a label-only takedown.
    pub target_services: Option<String>,
    /// A takedown's or reversal's severity level.
    pub severity_level: Option<String>,
    /// The strike count (0 included).
    pub strike_count: Option<i32>,
    /// When the strikes expire.
    pub strike_expires_at: Option<DateTime<Utc>>,
    /// A takedown's policies, comma-joined.
    pub policies: Option<String>,
    /// A priority score event's `score`.
    pub priority_score: Option<i32>,
    /// `Some(true)` for a muted reporter's report, else null.
    pub reporter_muted: Option<bool>,
    /// A `scheduleTakedownEvent`'s `executeAt`.
    pub execute_at: Option<DateTime<Utc>>,
    /// Its `executeAfter`.
    pub execute_after: Option<DateTime<Utc>>,
    /// Its `executeUntil`.
    pub execute_until: Option<DateTime<Utc>>,
    /// An email's subject line (`""` kept).
    pub email_subject_line: Option<String>,
    /// An email's content, only when non-empty.
    pub email_content: Option<String>,
    /// Whether the email was delivered.
    pub email_is_delivered: Option<bool>,
    /// The event's labeler; `None` is the primary (1).
    /// Hashed only when it is not 1, so every row written before the column
    /// existed hashes as it did.
    pub labeler_id: Option<i64>,
    /// A message subject's id.
    pub subject_message_id: Option<String>,
    /// A conversation's convo id, or a message's (possibly `""`).
    pub subject_convo_id: Option<String>,
    /// A `modTool` kept losslessly, when its canonical DAG-CBOR form is
    /// refused (`mod_tool` is then `None`).
    pub mod_tool_json: Option<serde_json::Value>,
    /// An age-assurance event's detail commitment.
    pub detail_commitment: Option<Vec<u8>>,
}

/// The `service_state` key of the first event id whose `meta` is hashed as
/// [`canonical_json`] (`metaJson`); every event below it keeps the lenient
/// `meta` form it was written with. Absent until the first event write of a
/// binary that knows it, which writes it first: `{"event_id": N}`.
pub const META_HASH_CANONICAL_KEY: &str = "meta_hash_canonical_from";

/// The cutoff of [`META_HASH_CANONICAL_KEY`], if written.
async fn canonical_from(conn: &mut PgConnection) -> Result<Option<i64>, sqlx::Error> {
    let v: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(META_HASH_CANONICAL_KEY)
            .fetch_optional(conn)
            .await?;
    Ok(v.and_then(|v| v.get("event_id").and_then(serde_json::Value::as_i64)))
}

/// Write the cutoff when it is absent, at one past the highest event id, so
/// every event written from now on is at or above it. The caller holds the
/// chain-tip lock, which every event insert holds, so no event lands between
/// the read and the insert.
///
/// # Errors
///
/// A database error.
pub async fn ensure_canonical_from(conn: &mut PgConnection) -> Result<i64, sqlx::Error> {
    if let Some(n) = canonical_from(&mut *conn).await? {
        return Ok(n);
    }
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         SELECT $1, jsonb_build_object('event_id', coalesce(max(id), 0) + 1), clock_timestamp()
         FROM moderation_event
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(META_HASH_CANONICAL_KEY)
    .execute(&mut *conn)
    .await?;
    Ok(canonical_from(conn).await?.unwrap_or(1))
}

/// A new `kryphocron_view` row.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewKryphocronView {
    /// The moderator.
    pub moderator_did: String,
    /// The revealed record.
    pub subject_uri: String,
    /// The revealed version.
    pub cid: String,
    /// `record`, `account` or `context`.
    pub basis: String,
    /// The anchor of a context reveal.
    pub anchor_uri: Option<String>,
    /// The relation of a context reveal.
    pub relation: Option<String>,
    /// The moderator's rationale.
    pub rationale: String,
}

/// A new `config_change` row.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewConfigChange {
    /// The labeler, or `None` for an instance-wide change.
    pub labeler_id: Option<i64>,
    /// The actor's DID, or `operator`.
    pub actor: String,
    /// What changed (`imported`, `definition_added`, …).
    pub kind: String,
    /// The details, holding no secret.
    pub body: serde_json::Value,
}

/// A new `label_action` row.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewLabelAction {
    /// The labels-only labeler.
    pub labeler_id: i64,
    /// The subject DID.
    pub subject_did: String,
    /// The record URI, `None` for an account.
    pub subject_uri: Option<String>,
    /// The label value.
    pub identifier: String,
    /// Whether the write negates.
    pub neg: bool,
    /// The expiry.
    pub exp: Option<DateTime<Utc>>,
    /// The source that caused it (`manual`, `request:<id>`, `rule:<id>`).
    pub source: String,
    /// A member DID, or `request:<id>` / `rule:<id>`.
    pub actor: String,
    /// The label row written.
    pub label_id: i64,
}

/// An appended row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    /// The row id.
    pub id: i64,
    /// Its place in the chain.
    pub chain_seq: i64,
    /// Its time (the transaction's one clock read).
    pub created_at: DateTime<Utc>,
}

fn s(v: &str) -> LexValue {
    LexValue::String(v.to_owned())
}

fn strings(v: &[String]) -> LexValue {
    LexValue::Array(v.iter().map(|x| s(x)).collect())
}

fn micros(t: DateTime<Utc>) -> LexValue {
    LexValue::Integer(t.timestamp_micros())
}

fn put_opt(m: &mut BTreeMap<String, LexValue>, k: &str, v: Option<LexValue>) {
    if let Some(v) = v {
        m.insert(k.to_owned(), v);
    }
}

/// The hashed content of an event row. `canonical` is whether its id is at
/// or above the cutoff ([`META_HASH_CANONICAL_KEY`]): then `meta` is hashed
/// as the string `metaJson` ([`canonical_json`]) in place of the lenient
/// `meta` map.
pub(crate) fn event_content(e: &NewEvent, created_at: DateTime<Utc>, canonical: bool) -> LexValue {
    let mut m = BTreeMap::new();
    m.insert("table".into(), s("moderation_event"));
    m.insert("action".into(), s(&e.action));
    m.insert("subject_type".into(), s(&e.subject_type));
    m.insert("subject_did".into(), s(&e.subject_did));
    m.insert("subject_record_path".into(), s(&e.subject_record_path));
    put_opt(&mut m, "subject_uri", e.subject_uri.as_deref().map(s));
    put_opt(&mut m, "subject_cid", e.subject_cid.as_deref().map(s));
    m.insert("subject_blob_cids".into(), strings(&e.subject_blob_cids));
    m.insert("create_label_vals".into(), strings(&e.create_label_vals));
    m.insert("negate_label_vals".into(), strings(&e.negate_label_vals));
    m.insert("added_tags".into(), strings(&e.added_tags));
    m.insert("removed_tags".into(), strings(&e.removed_tags));
    put_opt(&mut m, "comment", e.comment.as_deref().map(s));
    put_opt(&mut m, "report_type", e.report_type.as_deref().map(s));
    put_opt(
        &mut m,
        "duration_in_hours",
        e.duration_in_hours.map(|d| LexValue::Integer(i64::from(d))),
    );
    put_opt(&mut m, "expires_at", e.expires_at.map(micros));
    put_opt(&mut m, "external_id", e.external_id.as_deref().map(s));
    if canonical {
        m.insert(
            "metaJson".into(),
            LexValue::String(canonical_json(&normalize_meta(&e.meta))),
        );
    } else {
        m.insert(
            "meta".into(),
            proto_blue::lex_json::json_to_lex(&normalize_meta(&e.meta)),
        );
    }
    m.insert("created_by".into(), s(&e.created_by));
    m.insert("created_at".into(), micros(created_at));
    // The stored bytes as a byte string, only when set, so
    // every row written before it hashes as it did.
    put_opt(&mut m, "modTool", e.mod_tool.clone().map(LexValue::Bytes));
    // Each only when set, as `modTool`.
    put_opt(
        &mut m,
        "appeal_action_type",
        e.appeal_action_type.as_deref().map(s),
    );
    put_opt(
        &mut m,
        "appeal_action_id",
        e.appeal_action_id.map(LexValue::Integer),
    );
    put_opt(&mut m, "appeal_label", e.appeal_label.as_deref().map(s));
    put_opt(
        &mut m,
        "appeal_submitted_by",
        e.appeal_submitted_by.as_deref().map(s),
    );
    put_opt(
        &mut m,
        "target_services",
        e.target_services.as_deref().map(s),
    );
    // Each only when set, as the appeal columns.
    put_opt(&mut m, "severity_level", e.severity_level.as_deref().map(s));
    put_opt(
        &mut m,
        "strike_count",
        e.strike_count.map(|n| LexValue::Integer(i64::from(n))),
    );
    put_opt(&mut m, "strike_expires_at", e.strike_expires_at.map(micros));
    put_opt(&mut m, "policies", e.policies.as_deref().map(s));
    put_opt(
        &mut m,
        "priority_score",
        e.priority_score.map(|n| LexValue::Integer(i64::from(n))),
    );
    put_opt(
        &mut m,
        "reporter_muted",
        e.reporter_muted.map(LexValue::Bool),
    );
    // Each only when set, as the strike columns.
    put_opt(&mut m, "execute_at", e.execute_at.map(micros));
    put_opt(&mut m, "execute_after", e.execute_after.map(micros));
    put_opt(&mut m, "execute_until", e.execute_until.map(micros));
    // Each only when set.
    put_opt(
        &mut m,
        "email_subject_line",
        e.email_subject_line.as_deref().map(s),
    );
    put_opt(&mut m, "email_content", e.email_content.as_deref().map(s));
    put_opt(
        &mut m,
        "email_is_delivered",
        e.email_is_delivered.map(LexValue::Bool),
    );
    // The labeler, only when it is not the primary.
    put_opt(
        &mut m,
        "labeler_id",
        e.labeler_id
            .filter(|id| *id != crate::model::labeler::PRIMARY)
            .map(LexValue::Integer),
    );
    // Each only when set, so every row written before the column hashes as
    // it did.
    put_opt(
        &mut m,
        "subjectMessageId",
        e.subject_message_id.as_deref().map(s),
    );
    put_opt(
        &mut m,
        "subjectConvoId",
        e.subject_convo_id.as_deref().map(s),
    );
    put_opt(
        &mut m,
        "modToolJson",
        e.mod_tool_json
            .as_ref()
            .map(|v| LexValue::String(canonical_json(v))),
    );
    put_opt(
        &mut m,
        "detailCommitment",
        e.detail_commitment.clone().map(LexValue::Bytes),
    );
    LexValue::Map(m)
}

fn view_content(v: &NewKryphocronView, created_at: DateTime<Utc>) -> LexValue {
    let mut m = BTreeMap::new();
    // The tag every existing link was hashed with: changing it would break
    // the chain, so it stays as written.
    m.insert("table".into(), s("private_view"));
    m.insert("moderator_did".into(), s(&v.moderator_did));
    m.insert("subject_uri".into(), s(&v.subject_uri));
    m.insert("cid".into(), s(&v.cid));
    m.insert("basis".into(), s(&v.basis));
    put_opt(&mut m, "anchor_uri", v.anchor_uri.as_deref().map(s));
    put_opt(&mut m, "relation", v.relation.as_deref().map(s));
    m.insert("rationale".into(), s(&v.rationale));
    m.insert("created_at".into(), micros(created_at));
    LexValue::Map(m)
}

pub(crate) fn config_change_content(c: &NewConfigChange, created_at: DateTime<Utc>) -> LexValue {
    let mut m = BTreeMap::new();
    m.insert("table".into(), s("config_change"));
    put_opt(&mut m, "labeler_id", c.labeler_id.map(LexValue::Integer));
    m.insert("actor".into(), s(&c.actor));
    m.insert("kind".into(), s(&c.kind));
    m.insert(
        "body".into(),
        proto_blue::lex_json::json_to_lex(&normalize_meta(&c.body)),
    );
    m.insert("created_at".into(), micros(created_at));
    LexValue::Map(m)
}

fn label_action_content(a: &NewLabelAction, created_at: DateTime<Utc>) -> LexValue {
    let mut m = BTreeMap::new();
    m.insert("table".into(), s("label_action"));
    m.insert("labeler_id".into(), LexValue::Integer(a.labeler_id));
    m.insert("subject_did".into(), s(&a.subject_did));
    put_opt(&mut m, "subject_uri", a.subject_uri.as_deref().map(s));
    m.insert("identifier".into(), s(&a.identifier));
    m.insert("neg".into(), LexValue::Bool(a.neg));
    put_opt(&mut m, "exp", a.exp.map(micros));
    m.insert("source".into(), s(&a.source));
    m.insert("actor".into(), s(&a.actor));
    m.insert("label_id".into(), LexValue::Integer(a.label_id));
    m.insert("created_at".into(), micros(created_at));
    LexValue::Map(m)
}

/// The largest magnitude written as an integer by [`canonical_json`]: 2^53.
const CANONICAL_INT_MAX: f64 = 9_007_199_254_740_992.0;

/// One canonical text of a JSON value, computed from the value and never
/// from how it was written, with no whitespace:
///
/// - `null`, `true`, `false`;
/// - a string as `"…"` with `"` as `\"`, `\` as `\\`, U+0000 to U+001F as
///   `\u00` and two lowercase hex digits, and every other character as its
///   UTF-8 bytes;
/// - an array as its items joined by `,` in `[…]`;
/// - an object as its members sorted by the UTF-8 bytes of their keys,
///   each `"key":value`, joined by `,` in `{…}`;
/// - a number that is an integer (a `u64` or `i64` number, or an `f64`
///   with no fractional part) of magnitude at most 2^53 as its decimal
///   digits, `-` for a negative value and no sign on zero; any other as its
///   `f64` value in Rust's shortest exponent form (`1.5e-7`).
///
/// The hashed form of an event's `meta` (`metaJson`) and `mod_tool_json`
/// (`modToolJson`): any text that parses to the same value hashes the same,
/// so the live writer, the import and `verify` agree whatever text the bytes
/// travelled in. It rests on a correctly rounded float parse (serde_json's
/// `float_roundtrip` feature).
pub fn canonical_json(v: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::String(s) => write_canonical_string(s, out),
        Value::Number(n) => write_canonical_number(n, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // A map may keep insertion order (another crate turns on
            // serde_json's `preserve_order`), so the keys are sorted here.
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, v)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

fn write_canonical_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_canonical_number(n: &serde_json::Number, out: &mut String) {
    const LIMIT: u64 = 1 << 53;
    // An integer past 2^53 goes through its nearest f64, as a float does.
    let integer = n.as_u64().map(|u| (u <= LIMIT, u.to_string())).or_else(|| {
        n.as_i64()
            .map(|i| (i.unsigned_abs() <= LIMIT, i.to_string()))
    });
    if let Some((true, digits)) = integer {
        out.push_str(&digits);
        return;
    }
    let x = n.as_f64().unwrap_or(0.0);
    if integer.is_none() && x.fract() == 0.0 && x.abs() <= CANONICAL_INT_MAX {
        // An integer-valued float within 2^53 is exact as an i64; -0.0 is 0.
        let i = x as i64;
        out.push_str(&i.to_string());
    } else {
        out.push_str(&format!("{x:e}"));
    }
}

/// `{}` for a null meta, so an absent meta and the column default agree.
fn normalize_meta(meta: &serde_json::Value) -> serde_json::Value {
    if meta.is_null() {
        serde_json::json!({})
    } else {
        meta.clone()
    }
}

/// `sha256(prev_hash || dag_cbor(content))`.
pub(crate) fn link_hash(prev: &[u8; 32], content: &LexValue) -> [u8; 32] {
    let cbor = proto_blue::lex_cbor::encode(content).expect("audit content encodes");
    let mut input = Vec::with_capacity(32 + cbor.len());
    input.extend_from_slice(prev);
    input.extend_from_slice(&cbor);
    proto_blue::crypto::sha256(&input)
}

/// The chain an instance-wide `config_change` row (`labeler_id` null) and
/// every `kryphocron_view` row are on: the primary's.
pub const SHARED_CHAIN: i64 = crate::model::labeler::PRIMARY;

/// The chain of a `config_change` row with `labeler_id`.
fn config_change_chain(labeler_id: Option<i64>) -> i64 {
    labeler_id.unwrap_or(SHARED_CHAIN)
}

/// The tip of the chain of labeler `chain` and the next `chain_seq`: the
/// chain's latest link's hash ([`GENESIS`] for an empty chain), and one past
/// the latest `chain_seq` of every table.
async fn tip(conn: &mut PgConnection, chain: i64) -> Result<(i64, [u8; 32]), sqlx::Error> {
    let seq: i64 = sqlx::query_scalar(
        "SELECT coalesce(max(chain_seq), 0) FROM (
             (SELECT chain_seq FROM moderation_event ORDER BY chain_seq DESC LIMIT 1)
             UNION ALL
             (SELECT chain_seq FROM kryphocron_view ORDER BY chain_seq DESC LIMIT 1)
             UNION ALL
             (SELECT chain_seq FROM config_change ORDER BY chain_seq DESC LIMIT 1)
             UNION ALL
             (SELECT chain_seq FROM label_action ORDER BY chain_seq DESC LIMIT 1)
         ) t",
    )
    .fetch_one(&mut *conn)
    .await?;
    // `kryphocron_view` rows are on the shared chain only.
    let row: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT hash FROM (
             (SELECT chain_seq, hash FROM moderation_event WHERE labeler_id = $1
              ORDER BY chain_seq DESC LIMIT 1)
             UNION ALL
             (SELECT chain_seq, hash FROM kryphocron_view WHERE $1 = $2
              ORDER BY chain_seq DESC LIMIT 1)
             UNION ALL
             (SELECT chain_seq, hash FROM config_change WHERE coalesce(labeler_id, $2) = $1
              ORDER BY chain_seq DESC LIMIT 1)
             UNION ALL
             (SELECT chain_seq, hash FROM label_action WHERE labeler_id = $1
              ORDER BY chain_seq DESC LIMIT 1)
         ) t ORDER BY chain_seq DESC LIMIT 1",
    )
    .bind(chain)
    .bind(SHARED_CHAIN)
    .fetch_optional(&mut *conn)
    .await?;
    Ok((
        seq + 1,
        row.and_then(|h| h.try_into().ok()).unwrap_or(GENESIS),
    ))
}

/// Append a `moderation_event` row at the tip of its labeler's chain. The
/// transaction must hold the chain-tip lock; the row's `created_at` is the
/// transaction's [`OrderedTx::db_now`].
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn append_event(tx: &mut OrderedTx, e: &NewEvent) -> Result<Appended, TxError> {
    tx.after_chain_tip()?;
    let created_at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let chain = e.labeler_id.unwrap_or(crate::model::labeler::PRIMARY);
    let (chain_seq, prev) = tip(conn, chain).await?;
    // Every event this binary writes is at or above the cutoff, which is
    // written first when absent.
    ensure_canonical_from(&mut *conn).await?;
    let hash = link_hash(&prev, &event_content(e, created_at, true));
    // `modTool` as JSON (decoded from its stored bytes, or kept losslessly),
    // bound as `jsonb` so the database derives the batch id with Ozone's
    // `->>`; the name column is cut in Rust, by the one function every
    // writer of it calls.
    let tool_json = e
        .mod_tool
        .as_deref()
        .and_then(crate::model::events::mod_tool::decode)
        .or_else(|| e.mod_tool_json.clone());
    let tool_name = tool_json
        .as_ref()
        .and_then(crate::model::events::mod_tool::index_name_of);
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO moderation_event
             (action, subject_type, subject_did, subject_record_path, subject_uri, subject_cid,
              subject_blob_cids, create_label_vals, negate_label_vals, added_tags, removed_tags,
              comment, report_type, duration_in_hours, expires_at, external_id, meta,
              created_by, created_at, chain_seq, prev_hash, hash, mod_tool,
              appeal_action_type, appeal_action_id, appeal_label, appeal_submitted_by,
              target_services, severity_level, strike_count, strike_expires_at, policies,
              priority_score, reporter_muted, execute_at, execute_after, execute_until,
              email_subject_line, email_content, email_is_delivered,
              mod_tool_name, mod_tool_batch_id, labeler_id,
              subject_message_id, subject_convo_id, mod_tool_json, detail_commitment)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                 $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32,
                 $33, $34, $35, $36, $37, $38, $39, $40,
                 $47, ($41::jsonb -> 'meta' ->> 'batchId'),
                 coalesce($42::bigint, 1), $43, $44, $45, $46)
         RETURNING id",
    )
    .bind(&e.action)
    .bind(&e.subject_type)
    .bind(&e.subject_did)
    .bind(&e.subject_record_path)
    .bind(&e.subject_uri)
    .bind(&e.subject_cid)
    .bind(&e.subject_blob_cids)
    .bind(&e.create_label_vals)
    .bind(&e.negate_label_vals)
    .bind(&e.added_tags)
    .bind(&e.removed_tags)
    .bind(&e.comment)
    .bind(&e.report_type)
    .bind(e.duration_in_hours)
    .bind(e.expires_at)
    .bind(&e.external_id)
    .bind(normalize_meta(&e.meta))
    .bind(&e.created_by)
    .bind(created_at)
    .bind(chain_seq)
    .bind(&prev[..])
    .bind(&hash[..])
    .bind(&e.mod_tool)
    .bind(&e.appeal_action_type)
    .bind(e.appeal_action_id)
    .bind(&e.appeal_label)
    .bind(&e.appeal_submitted_by)
    .bind(&e.target_services)
    .bind(&e.severity_level)
    .bind(e.strike_count)
    .bind(e.strike_expires_at)
    .bind(&e.policies)
    .bind(e.priority_score)
    .bind(e.reporter_muted)
    .bind(e.execute_at)
    .bind(e.execute_after)
    .bind(e.execute_until)
    .bind(&e.email_subject_line)
    .bind(&e.email_content)
    .bind(e.email_is_delivered)
    .bind(tool_json)
    .bind(e.labeler_id)
    .bind(&e.subject_message_id)
    .bind(&e.subject_convo_id)
    .bind(&e.mod_tool_json)
    .bind(&e.detail_commitment)
    .bind(tool_name)
    .fetch_one(&mut *conn)
    .await?;
    Ok(Appended {
        id,
        chain_seq,
        created_at,
    })
}

/// The `service_state` key of the derived `modTool` columns' back-fill:
/// `null` before it starts, `{"after": <id>}` while it
/// runs, `{"done": true}` once every older row is filled.
pub const MOD_TOOL_BACKFILL_KEY: &str = "mod_tool_backfill";

/// The back-fill's batch size, in rows.
pub const MOD_TOOL_BACKFILL_BATCH: i64 = 500;

/// Back-fill `mod_tool_name` and `mod_tool_batch_id` on the rows written
/// before those columns existed: bounded primary-key batches, each decoding the
/// stored `mod_tool` bytes and updating both columns with the same
/// expressions the insert uses, its progress kept under
/// [`MOD_TOOL_BACKFILL_KEY`], so an interrupted run resumes and a finished
/// one is a single read. Neither column is chained. Returns the rows
/// filled.
///
/// # Errors
///
/// A database error.
pub async fn backfill_mod_tool(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut filled = 0u64;
    loop {
        let state: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
                .bind(MOD_TOOL_BACKFILL_KEY)
                .fetch_optional(pool)
                .await?;
        let state = state.unwrap_or(serde_json::Value::Null);
        if state.get("done").and_then(serde_json::Value::as_bool) == Some(true) {
            return Ok(filled);
        }
        let after = state
            .get("after")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let mut tx = crate::db::begin(pool).await?;
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT id, mod_tool FROM moderation_event
             WHERE id > $1 AND mod_tool IS NOT NULL AND mod_tool_name IS NULL
             ORDER BY id LIMIT $2",
        )
        .bind(after)
        .bind(MOD_TOOL_BACKFILL_BATCH)
        .fetch_all(&mut *tx)
        .await?;
        let next = if let Some((last, _)) = rows.last() {
            for (id, bytes) in &rows {
                let json = crate::model::events::mod_tool::decode(bytes);
                let name = json
                    .as_ref()
                    .and_then(crate::model::events::mod_tool::index_name_of);
                sqlx::query(
                    "UPDATE moderation_event
                     SET mod_tool_name = $3,
                         mod_tool_batch_id = ($2::jsonb -> 'meta' ->> 'batchId')
                     WHERE id = $1",
                )
                .bind(id)
                .bind(json)
                .bind(name)
                .execute(&mut *tx)
                .await?;
            }
            filled += rows.len() as u64;
            serde_json::json!({"after": last})
        } else {
            serde_json::json!({"done": true})
        };
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, $2, clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
                                             updated_at = EXCLUDED.updated_at",
        )
        .bind(MOD_TOOL_BACKFILL_KEY)
        .bind(next)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
}

/// Append a `kryphocron_view` row at the tip of the shared chain
/// ([`SHARED_CHAIN`]), as [`append_event`].
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn append_kryphocron_view(
    tx: &mut OrderedTx,
    v: &NewKryphocronView,
) -> Result<Appended, TxError> {
    tx.after_chain_tip()?;
    let created_at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let (chain_seq, prev) = tip(conn, SHARED_CHAIN).await?;
    let hash = link_hash(&prev, &view_content(v, created_at));
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO kryphocron_view
             (moderator_did, subject_uri, cid, basis, anchor_uri, relation, rationale,
              created_at, chain_seq, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&v.moderator_did)
    .bind(&v.subject_uri)
    .bind(&v.cid)
    .bind(&v.basis)
    .bind(&v.anchor_uri)
    .bind(&v.relation)
    .bind(&v.rationale)
    .bind(created_at)
    .bind(chain_seq)
    .bind(&prev[..])
    .bind(&hash[..])
    .fetch_one(&mut *conn)
    .await?;
    Ok(Appended {
        id,
        chain_seq,
        created_at,
    })
}

/// Append a `config_change` row at the tip of its labeler's
/// chain (the shared chain for an instance-wide change), as
/// [`append_event`].
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn append_config_change(
    tx: &mut OrderedTx,
    c: &NewConfigChange,
) -> Result<Appended, TxError> {
    tx.after_chain_tip()?;
    let created_at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let (chain_seq, prev) = tip(conn, config_change_chain(c.labeler_id)).await?;
    let hash = link_hash(&prev, &config_change_content(c, created_at));
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO config_change
             (labeler_id, actor, kind, body, created_at, chain_seq, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id",
    )
    .bind(c.labeler_id)
    .bind(&c.actor)
    .bind(&c.kind)
    .bind(normalize_meta(&c.body))
    .bind(created_at)
    .bind(chain_seq)
    .bind(&prev[..])
    .bind(&hash[..])
    .fetch_one(&mut *conn)
    .await?;
    Ok(Appended {
        id,
        chain_seq,
        created_at,
    })
}

/// A chain's tip: the next `chain_seq` and the hash the next link chains
/// to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tip {
    /// The next `chain_seq` (one past the latest of every table).
    pub next_seq: i64,
    /// The chain's latest link's hash ([`GENESIS`] for an empty chain).
    pub prev_hash: [u8; 32],
}

/// The [`Tip`] of labeler `chain`'s chain.
///
/// # Errors
///
/// A database error.
pub(crate) async fn chain_tip(conn: &mut PgConnection, chain: i64) -> Result<Tip, sqlx::Error> {
    let (next_seq, prev_hash) = tip(conn, chain).await?;
    Ok(Tip {
        next_seq,
        prev_hash,
    })
}

/// One row's chain columns: `(chain_seq, prev_hash, hash)`.
pub type ChainLink = (i64, [u8; 32], [u8; 32]);

/// One historical event the import writes: its kept id and time, and its
/// content.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportedEvent {
    /// The source's id, kept.
    pub id: i64,
    /// Its own `created_at`.
    pub created_at: DateTime<Utc>,
    /// The row; `labeler_id` `None` (the primary).
    pub event: NewEvent,
}

/// The columns of the import's `COPY moderation_event`, in the order
/// `imported_event_row` encodes them.
pub const IMPORTED_EVENT_COLUMNS: &[&str] = &[
    "id",
    "labeler_id",
    "action",
    "subject_type",
    "subject_did",
    "subject_record_path",
    "subject_uri",
    "subject_cid",
    "subject_blob_cids",
    "create_label_vals",
    "negate_label_vals",
    "added_tags",
    "removed_tags",
    "comment",
    "report_type",
    "duration_in_hours",
    "expires_at",
    "external_id",
    "meta",
    "created_by",
    "created_at",
    "chain_seq",
    "prev_hash",
    "hash",
    "mod_tool",
    "appeal_action_type",
    "appeal_action_id",
    "appeal_label",
    "appeal_submitted_by",
    "target_services",
    "severity_level",
    "strike_count",
    "strike_expires_at",
    "policies",
    "priority_score",
    "reporter_muted",
    "execute_at",
    "execute_after",
    "execute_until",
    "email_subject_line",
    "email_content",
    "email_is_delivered",
    "mod_tool_name",
    "mod_tool_batch_id",
    "subject_message_id",
    "subject_convo_id",
    "mod_tool_json",
    "detail_commitment",
];

/// `->>` of a JSON value, as the live insert derives `mod_tool_batch_id`.
fn json_text(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

/// One imported event's `COPY` row, with its chain columns.
fn imported_event_row(
    r: &ImportedEvent,
    chain_seq: i64,
    prev: &[u8; 32],
    hash: &[u8; 32],
) -> Vec<super::copy::Field> {
    use super::copy::Field as F;
    let e = &r.event;
    let tool_json = e
        .mod_tool
        .as_deref()
        .and_then(crate::model::events::mod_tool::decode)
        .or_else(|| e.mod_tool_json.clone());
    let tool_name = tool_json
        .as_ref()
        .and_then(crate::model::events::mod_tool::index_name_of);
    let batch_id = json_text(
        tool_json
            .as_ref()
            .and_then(|t| t.get("meta"))
            .and_then(|m| m.get("batchId")),
    );
    vec![
        F::Int8(r.id),
        F::Int8(e.labeler_id.unwrap_or(crate::model::labeler::PRIMARY)),
        F::Text(e.action.clone()),
        F::Text(e.subject_type.clone()),
        F::Text(e.subject_did.clone()),
        F::Text(e.subject_record_path.clone()),
        F::text_opt(e.subject_uri.clone()),
        F::text_opt(e.subject_cid.clone()),
        F::TextArray(e.subject_blob_cids.clone()),
        F::TextArray(e.create_label_vals.clone()),
        F::TextArray(e.negate_label_vals.clone()),
        F::TextArray(e.added_tags.clone()),
        F::TextArray(e.removed_tags.clone()),
        F::text_opt(e.comment.clone()),
        F::text_opt(e.report_type.clone()),
        F::int4_opt(e.duration_in_hours),
        F::time_opt(e.expires_at),
        F::text_opt(e.external_id.clone()),
        F::Jsonb(normalize_meta(&e.meta)),
        F::Text(e.created_by.clone()),
        F::Timestamptz(r.created_at),
        F::Int8(chain_seq),
        F::Bytes(prev.to_vec()),
        F::Bytes(hash.to_vec()),
        F::bytes_opt(e.mod_tool.clone()),
        F::text_opt(e.appeal_action_type.clone()),
        F::int8_opt(e.appeal_action_id),
        F::text_opt(e.appeal_label.clone()),
        F::text_opt(e.appeal_submitted_by.clone()),
        F::text_opt(e.target_services.clone()),
        F::text_opt(e.severity_level.clone()),
        F::int4_opt(e.strike_count),
        F::time_opt(e.strike_expires_at),
        F::text_opt(e.policies.clone()),
        F::int4_opt(e.priority_score),
        F::bool_opt(e.reporter_muted),
        F::time_opt(e.execute_at),
        F::time_opt(e.execute_after),
        F::time_opt(e.execute_until),
        F::text_opt(e.email_subject_line.clone()),
        F::text_opt(e.email_content.clone()),
        F::bool_opt(e.email_is_delivered),
        F::text_opt(tool_name),
        F::text_opt(batch_id),
        F::text_opt(e.subject_message_id.clone()),
        F::text_opt(e.subject_convo_id.clone()),
        F::jsonb_opt(e.mod_tool_json.clone()),
        F::bytes_opt(e.detail_commitment.clone()),
    ]
}

/// The chain hashes of `rows` from `start`, in order: each row's
/// `(chain_seq, prev_hash, hash)`, and the tip after the last. An event at
/// or above `cutoff` hashes its `meta` canonically.
pub fn chain_imported(start: Tip, cutoff: i64, rows: &[ImportedEvent]) -> (Vec<ChainLink>, Tip) {
    let mut tip = start;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let hash = link_hash(
            &tip.prev_hash,
            &event_content(&r.event, r.created_at, r.id >= cutoff),
        );
        out.push((tip.next_seq, tip.prev_hash, hash));
        tip = Tip {
            next_seq: tip.next_seq + 1,
            prev_hash: hash,
        };
    }
    (out, tip)
}

/// Append historical events, in id order, at the primary's chain from
/// `start`, with one `COPY` through the chain-tip proof: each row's
/// `chain_seq` is the tip's next, its hash links its own `created_at` and
/// `created_by`, and the cutoff is its caller's (it reads neither the tip
/// nor the cutoff itself). Returns the tip after the last row.
///
/// # Errors
///
/// A database error.
pub(crate) async fn append_imported(
    held: &mut super::txn::ChainTipConn<'_>,
    start: Tip,
    cutoff: i64,
    rows: &[ImportedEvent],
) -> Result<Tip, sqlx::Error> {
    let (links, end) = chain_imported(start, cutoff, rows);
    let mut batch = super::copy::Batch::new(IMPORTED_EVENT_COLUMNS.len());
    for (r, (seq, prev, hash)) in rows.iter().zip(&links) {
        batch.push(&imported_event_row(r, *seq, prev, hash));
    }
    super::copy::copy_in(
        held.conn(),
        "moderation_event",
        IMPORTED_EVENT_COLUMNS,
        batch,
    )
    .await?;
    Ok(end)
}

/// Append a `config_change` row at the tip of its labeler's chain, at the
/// given time (the import's rows are dated by the import, not by a clock
/// read of the transaction's), through the chain-tip proof.
///
/// # Errors
///
/// A database error.
pub(crate) async fn append_config_change_at(
    held: &mut super::txn::ChainTipConn<'_>,
    c: &NewConfigChange,
    at: DateTime<Utc>,
) -> Result<Appended, sqlx::Error> {
    let conn = held.conn();
    let (chain_seq, prev) = tip(&mut *conn, config_change_chain(c.labeler_id)).await?;
    let hash = link_hash(&prev, &config_change_content(c, at));
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO config_change
             (labeler_id, actor, kind, body, created_at, chain_seq, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id",
    )
    .bind(c.labeler_id)
    .bind(&c.actor)
    .bind(&c.kind)
    .bind(normalize_meta(&c.body))
    .bind(at)
    .bind(chain_seq)
    .bind(&prev[..])
    .bind(&hash[..])
    .fetch_one(&mut *conn)
    .await?;
    Ok(Appended {
        id,
        chain_seq,
        created_at: at,
    })
}

/// Append a `label_action` row at the tip of its labeler's
/// chain, as [`append_event`].
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn append_label_action(
    tx: &mut OrderedTx,
    a: &NewLabelAction,
) -> Result<Appended, TxError> {
    tx.after_chain_tip()?;
    let created_at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let (chain_seq, prev) = tip(conn, a.labeler_id).await?;
    let hash = link_hash(&prev, &label_action_content(a, created_at));
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO label_action
             (labeler_id, subject_did, subject_uri, identifier, neg, exp, source, actor,
              label_id, created_at, chain_seq, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         RETURNING id",
    )
    .bind(a.labeler_id)
    .bind(&a.subject_did)
    .bind(&a.subject_uri)
    .bind(&a.identifier)
    .bind(a.neg)
    .bind(a.exp)
    .bind(&a.source)
    .bind(&a.actor)
    .bind(a.label_id)
    .bind(created_at)
    .bind(chain_seq)
    .bind(&prev[..])
    .bind(&hash[..])
    .fetch_one(&mut *conn)
    .await?;
    Ok(Appended {
        id,
        chain_seq,
        created_at,
    })
}

/// Which table a chain row is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTable {
    /// `moderation_event`.
    Event,
    /// `kryphocron_view`.
    KryphocronView,
    /// `config_change`.
    ConfigChange,
    /// `label_action`.
    LabelAction,
}

impl ChainTable {
    /// The table name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Event => "moderation_event",
            Self::KryphocronView => "kryphocron_view",
            Self::ConfigChange => "config_change",
            Self::LabelAction => "label_action",
        }
    }
}

/// What is wrong with a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFault {
    /// `prev_hash` is not the previous row's `hash`.
    PrevMismatch,
    /// `hash` does not match the row's content.
    HashMismatch,
    /// An age-assurance event's detail row does not match its
    /// `detail_commitment` (the payload or salt was edited).
    DetailMismatch,
    /// An age-assurance event has a `detail_commitment` but neither its
    /// detail row nor a purge that removed it.
    DetailMissing,
}

/// A broken link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenLink {
    /// The table.
    pub table: ChainTable,
    /// The row id.
    pub id: i64,
    /// Its `chain_seq`.
    pub chain_seq: i64,
    /// The chain it is on (its labeler).
    pub labeler_id: i64,
    /// The fault.
    pub fault: LinkFault,
}

/// One labeler's chain, as [`verify`] found it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainReport {
    /// Rows walked.
    pub rows: u64,
    /// Broken links.
    pub broken: usize,
}

/// The result of [`verify`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// Rows walked, every chain.
    pub rows: u64,
    /// Every broken link, in `chain_seq` order.
    pub broken: Vec<BrokenLink>,
    /// Each labeler's chain that holds a row, by labeler id.
    pub chains: BTreeMap<i64, ChainReport>,
    /// Age-assurance events whose details a purge removed: expected, and
    /// not a broken link.
    pub purged_details: u64,
}

impl VerifyReport {
    /// Whether every chain is intact.
    pub fn is_clean(&self) -> bool {
        self.broken.is_empty()
    }
}

const PAGE: i64 = 1000;

/// Recompute every labeler's chain across every link table
/// (`moderation_event`, `kryphocron_view`, `config_change`, `label_action`),
/// each in `chain_seq` order from its own genesis. A row's link is checked
/// against the previous row **of its chain**'s stored hash, so one edited
/// row is reported alone and the rest of its chain still checks, and no
/// chain's rows bear on another's.
///
/// # Errors
///
/// A database error.
pub async fn verify(pool: &PgPool) -> Result<VerifyReport, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    verify_in(&mut conn).await
}

/// [`verify`] on one connection, inside the caller's transaction when it has
/// one (the import verifies its whole chain before it commits).
///
/// # Errors
///
/// A database error.
pub async fn verify_in(conn: &mut PgConnection) -> Result<VerifyReport, sqlx::Error> {
    let mut report = VerifyReport::default();
    let mut prev: BTreeMap<i64, [u8; 32]> = BTreeMap::new();
    let mut after = 0_i64;
    // The pages are autocommit reads while serve may be writing, so while
    // the cutoff is absent it is read again on every page (absent means
    // every event read so far is below it), and once more before a break
    // is reported at an event, which a cutoff written meanwhile may cover.
    let mut cutoff = canonical_from(&mut *conn).await?;
    loop {
        if cutoff.is_none() {
            cutoff = canonical_from(&mut *conn).await?;
        }
        let links = page(&mut *conn, after, cutoff).await?;
        if links.is_empty() {
            break;
        }
        for mut l in links {
            after = l.chain_seq;
            let expected = prev.get(&l.chain).copied().unwrap_or(GENESIS);
            let mut faults = l.faults(&expected);
            if faults.contains(&LinkFault::HashMismatch) && cutoff.is_none() && l.event.is_some() {
                cutoff = canonical_from(&mut *conn).await?;
                if let (Some(n), Some((e, at))) = (cutoff, &l.event)
                    && l.id >= n
                {
                    l.content = event_content(e, *at, true);
                    faults = l.faults(&expected);
                }
            }
            let chain = report.chains.entry(l.chain).or_default();
            chain.rows += 1;
            chain.broken += faults.len();
            report.rows += 1;
            report
                .broken
                .extend(faults.into_iter().map(|fault| BrokenLink {
                    table: l.table,
                    id: l.id,
                    chain_seq: l.chain_seq,
                    labeler_id: l.chain,
                    fault,
                }));
            prev.insert(l.chain, l.stored_hash());
        }
    }
    verify_details(&mut *conn, &mut report).await?;
    Ok(report)
}

/// The side table against the chain: every event with a
/// `detail_commitment` whose detail row exists is recomputed as
/// `sha256(salt || dag_cbor(payload))`, a mismatch reported at that event;
/// one with `detail_purged_by` set and no row is expected (counted in
/// [`VerifyReport::purged_details`]); one with neither is reported. The
/// broken links are kept in `chain_seq` order.
async fn verify_details(
    conn: &mut PgConnection,
    report: &mut VerifyReport,
) -> Result<(), sqlx::Error> {
    #[derive(sqlx::FromRow)]
    struct DetailLink {
        id: i64,
        chain_seq: i64,
        labeler_id: Option<i64>,
        detail_commitment: Vec<u8>,
        detail_purged_by: Option<i64>,
        salt: Option<Vec<u8>>,
        payload: Option<serde_json::Value>,
    }
    let mut after = 0_i64;
    let mut found = false;
    loop {
        let rows: Vec<DetailLink> = sqlx::query_as(
            "SELECT e.id, e.chain_seq, e.labeler_id, e.detail_commitment, e.detail_purged_by,
                        aa.salt, aa.payload
                 FROM moderation_event e
                 LEFT JOIN age_assurance_detail aa ON aa.event_id = e.id
                 WHERE e.detail_commitment IS NOT NULL AND e.id > $1
                 ORDER BY e.id LIMIT $2",
        )
        .bind(after)
        .bind(PAGE)
        .fetch_all(&mut *conn)
        .await?;
        let Some(last) = rows.last() else {
            break;
        };
        after = last.id;
        for r in rows {
            let fault = match (&r.salt, &r.payload) {
                (Some(salt), Some(payload)) => {
                    let want = crate::model::age_assurance::commitment(salt, payload);
                    (want.as_slice() != r.detail_commitment.as_slice())
                        .then_some(LinkFault::DetailMismatch)
                }
                _ if r.detail_purged_by.is_some() => {
                    report.purged_details += 1;
                    None
                }
                _ => Some(LinkFault::DetailMissing),
            };
            if let Some(fault) = fault {
                let chain = r.labeler_id.unwrap_or(crate::model::labeler::PRIMARY);
                report.chains.entry(chain).or_default().broken += 1;
                report.broken.push(BrokenLink {
                    table: ChainTable::Event,
                    id: r.id,
                    chain_seq: r.chain_seq,
                    labeler_id: chain,
                    fault,
                });
                found = true;
            }
        }
    }
    if found {
        report.broken.sort_by_key(|b| b.chain_seq);
    }
    Ok(())
}

/// The `service_state` key of the one-time re-link into per-labeler chains
/// ([`relink_per_labeler`]): `{"pending": true}` until it has run (written
/// by migration 0026 when the database held chain rows), then `{"done":
/// true, …}`.
pub const PER_LABELER_KEY: &str = "audit_chain_per_labeler";

/// Why the re-link did not run.
#[derive(Debug, thiserror::Error)]
pub enum RelinkError {
    /// The stored rows do not verify as the one global chain they were
    /// written as, so they are not re-linked: re-hashing them would hide
    /// the break. Nothing was changed.
    #[error(
        "the audit chain does not verify as the one chain it was written as ({broken} broken \
         link(s) in {rows} rows; run cairn admin audit verify with the previous binary to see \
         them); nothing was re-linked"
    )]
    Broken {
        /// Rows walked.
        rows: u64,
        /// Broken links.
        broken: usize,
    },
    /// A database or lock-order error; nothing was changed.
    #[error(transparent)]
    Tx(#[from] TxError),
}

impl From<sqlx::Error> for RelinkError {
    fn from(e: sqlx::Error) -> Self {
        Self::Tx(TxError::Db(e))
    }
}

impl From<super::txn::LockOrderError> for RelinkError {
    fn from(e: super::txn::LockOrderError) -> Self {
        Self::Tx(TxError::Order(e))
    }
}

/// One table's rewritten links in a re-link page: ids, new `prev_hash`,
/// new `hash`.
type Relinks = (Vec<i64>, Vec<Vec<u8>>, Vec<Vec<u8>>);

/// What [`relink_per_labeler`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relinked {
    /// Rows walked.
    pub rows: u64,
    /// Rows whose `prev_hash` and `hash` were rewritten (a row of the
    /// primary's chain before any other chain's first row keeps its link).
    pub changed: u64,
    /// Chains found.
    pub chains: usize,
}

/// Re-link a database written as one global chain into one chain per
/// labeler, once: only while [`PER_LABELER_KEY`]
/// is pending. One transaction under the chain-tip lock, so no append runs
/// beside it:
///
/// 1. every row is walked in `chain_seq` order and checked as the global
///    chain it was written as (each link against the previous row of any
///    table, from [`GENESIS`]); one broken link refuses the whole re-link
///    ([`RelinkError::Broken`]) and the transaction is rolled back;
/// 2. each row's link is recomputed on its own chain (module docs):
///    `prev_hash` the previous row of that chain (its genesis for the
///    first), `hash` over the row's content as stored, which does not
///    change (the primary's events still omit `labeler_id`);
/// 3. the key is set to done.
///
/// It is idempotent: once done it is a single read. `cairn migrate` runs it
/// after the sqlx files, and `cairn serve` before it serves (a database the
/// old binary went on writing after migration 0026 is still one global
/// chain, and is re-linked then). Every global fingerprint changes once.
///
/// Returns `None` when there was nothing to do.
///
/// # Errors
///
/// [`RelinkError`]; nothing is changed then.
pub async fn relink_per_labeler(pool: &PgPool) -> Result<Option<Relinked>, RelinkError> {
    let pending = |v: Option<serde_json::Value>| {
        v.and_then(|v| v.get("pending").and_then(serde_json::Value::as_bool)) == Some(true)
    };
    let state: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(PER_LABELER_KEY)
            .fetch_optional(pool)
            .await?;
    if !pending(state) {
        return Ok(None);
    }
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let conn = tx.after_chain_tip()?;
    let state: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1 FOR UPDATE")
            .bind(PER_LABELER_KEY)
            .fetch_optional(&mut *conn)
            .await?;
    if !pending(state) {
        tx.rollback().await?;
        return Ok(None);
    }
    let mut global = GENESIS;
    let mut chains: BTreeMap<i64, [u8; 32]> = BTreeMap::new();
    let (mut rows, mut broken, mut changed) = (0_u64, 0_usize, 0_u64);
    let mut after = 0_i64;
    // Under the chain-tip lock, so no event write changes it meanwhile.
    let cutoff = canonical_from(&mut *conn).await?;
    loop {
        let links = page(&mut *conn, after, cutoff).await?;
        if links.is_empty() {
            break;
        }
        // Per table: (ids, new prev_hash, new hash).
        let mut updates: BTreeMap<&'static str, Relinks> = BTreeMap::new();
        for l in links {
            after = l.chain_seq;
            rows += 1;
            broken += l.faults(&global).len();
            global = l.stored_hash();
            let prev = chains.get(&l.chain).copied().unwrap_or(GENESIS);
            let hash = link_hash(&prev, &l.content);
            chains.insert(l.chain, hash);
            if l.stored_prev.as_slice() != prev || l.stored_hash.as_slice() != hash {
                changed += 1;
                let u = updates.entry(l.table.name()).or_default();
                u.0.push(l.id);
                u.1.push(prev.to_vec());
                u.2.push(hash.to_vec());
            }
        }
        // Rolled back with everything else if a later page is broken.
        for (table, (ids, prevs, hashes)) in updates {
            sqlx::query(&format!(
                "UPDATE {table} t SET prev_hash = u.p, hash = u.h
                 FROM unnest($1::bigint[], $2::bytea[], $3::bytea[]) AS u(id, p, h)
                 WHERE t.id = u.id"
            ))
            .bind(&ids)
            .bind(&prevs)
            .bind(&hashes)
            .execute(&mut *conn)
            .await?;
        }
    }
    if broken > 0 {
        tx.rollback().await?;
        return Err(RelinkError::Broken { rows, broken });
    }
    sqlx::query(
        "UPDATE service_state SET value = $2, updated_at = clock_timestamp() WHERE key = $1",
    )
    .bind(PER_LABELER_KEY)
    .bind(
        serde_json::json!({"done": true, "rows": rows, "relinked": changed,
                             "chains": chains.len()}),
    )
    .execute(&mut *conn)
    .await?;
    tx.commit().await?;
    Ok(Some(Relinked {
        rows,
        changed,
        chains: chains.len(),
    }))
}

/// The links above `chain_seq` `after`, at most [`PAGE`], in `chain_seq`
/// order across every table; events at or above `canonical_from` hashed
/// with `metaJson`.
async fn page(
    conn: &mut PgConnection,
    after: i64,
    canonical_from: Option<i64>,
) -> Result<Vec<Link>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT 'e' AS t, id, chain_seq, prev_hash, hash,
                    action, subject_type, subject_did, subject_record_path, subject_uri,
                    subject_cid, subject_blob_cids, create_label_vals, negate_label_vals,
                    added_tags, removed_tags, comment, report_type, duration_in_hours,
                    expires_at, external_id, meta, created_by, created_at,
                    NULL::text AS moderator_did, NULL::text AS v_subject_uri, NULL::text AS cid,
                    NULL::text AS basis, NULL::text AS anchor_uri, NULL::text AS relation,
                    NULL::text AS rationale, mod_tool, appeal_action_type, appeal_action_id,
                    appeal_label, appeal_submitted_by, target_services, severity_level,
                    strike_count, strike_expires_at, policies, priority_score, reporter_muted,
                    execute_at, execute_after, execute_until,
                    email_subject_line, email_content, email_is_delivered,
                    labeler_id AS e_labeler_id, subject_message_id, subject_convo_id,
                    mod_tool_json, detail_commitment
             FROM moderation_event WHERE chain_seq > $1
             UNION ALL
             SELECT 'v', id, chain_seq, prev_hash, hash,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, created_at,
                    moderator_did, subject_uri, cid, basis, anchor_uri, relation, rationale,
                    NULL::bytea, NULL::text, NULL::bigint, NULL::text, NULL::text, NULL::text,
                    NULL::text, NULL::int, NULL::timestamptz, NULL::text, NULL::int,
                    NULL::boolean, NULL::timestamptz, NULL::timestamptz, NULL::timestamptz,
                    NULL::text, NULL::text, NULL::boolean, NULL::bigint, NULL::text, NULL::text,
                    NULL::jsonb, NULL::bytea
             FROM kryphocron_view WHERE chain_seq > $1
             ORDER BY chain_seq LIMIT $2",
    )
    .bind(after)
    .bind(PAGE)
    .fetch_all(&mut *conn)
    .await?;
    let mut links = Vec::with_capacity(rows.len());
    for row in &rows {
        let kind: String = row.try_get("t")?;
        let id: i64 = row.try_get("id")?;
        let chain_seq: i64 = row.try_get("chain_seq")?;
        let stored_prev: Vec<u8> = row.try_get("prev_hash")?;
        let stored_hash: Vec<u8> = row.try_get("hash")?;
        let created_at: DateTime<Utc> = row.try_get("created_at")?;
        let mut event = None;
        let (table, chain, content) = if kind == "e" {
            let e = NewEvent {
                action: row.try_get("action")?,
                subject_type: row.try_get("subject_type")?,
                subject_did: row.try_get("subject_did")?,
                subject_record_path: row.try_get("subject_record_path")?,
                subject_uri: row.try_get("subject_uri")?,
                subject_cid: row.try_get("subject_cid")?,
                subject_blob_cids: row.try_get("subject_blob_cids")?,
                create_label_vals: row.try_get("create_label_vals")?,
                negate_label_vals: row.try_get("negate_label_vals")?,
                added_tags: row.try_get("added_tags")?,
                removed_tags: row.try_get("removed_tags")?,
                comment: row.try_get("comment")?,
                report_type: row.try_get("report_type")?,
                duration_in_hours: row.try_get("duration_in_hours")?,
                expires_at: row.try_get("expires_at")?,
                external_id: row.try_get("external_id")?,
                meta: row.try_get("meta")?,
                created_by: row.try_get("created_by")?,
                mod_tool: row.try_get("mod_tool")?,
                appeal_action_type: row.try_get("appeal_action_type")?,
                appeal_action_id: row.try_get("appeal_action_id")?,
                appeal_label: row.try_get("appeal_label")?,
                appeal_submitted_by: row.try_get("appeal_submitted_by")?,
                target_services: row.try_get("target_services")?,
                severity_level: row.try_get("severity_level")?,
                strike_count: row.try_get("strike_count")?,
                strike_expires_at: row.try_get("strike_expires_at")?,
                policies: row.try_get("policies")?,
                priority_score: row.try_get("priority_score")?,
                reporter_muted: row.try_get("reporter_muted")?,
                execute_at: row.try_get("execute_at")?,
                execute_after: row.try_get("execute_after")?,
                execute_until: row.try_get("execute_until")?,
                email_subject_line: row.try_get("email_subject_line")?,
                email_content: row.try_get("email_content")?,
                email_is_delivered: row.try_get("email_is_delivered")?,
                labeler_id: row.try_get("e_labeler_id")?,
                subject_message_id: row.try_get("subject_message_id")?,
                subject_convo_id: row.try_get("subject_convo_id")?,
                mod_tool_json: row.try_get("mod_tool_json")?,
                detail_commitment: row.try_get("detail_commitment")?,
            };
            let chain = e.labeler_id.unwrap_or(crate::model::labeler::PRIMARY);
            let content = event_content(&e, created_at, canonical_from.is_some_and(|n| id >= n));
            event = Some((e, created_at));
            (ChainTable::Event, chain, content)
        } else {
            let v = NewKryphocronView {
                moderator_did: row.try_get("moderator_did")?,
                subject_uri: row.try_get("v_subject_uri")?,
                cid: row.try_get("cid")?,
                basis: row.try_get("basis")?,
                anchor_uri: row.try_get("anchor_uri")?,
                relation: row.try_get("relation")?,
                rationale: row.try_get("rationale")?,
            };
            (
                ChainTable::KryphocronView,
                SHARED_CHAIN,
                view_content(&v, created_at),
            )
        };
        links.push(Link {
            table,
            id,
            chain_seq,
            chain,
            stored_prev,
            stored_hash,
            content,
            event,
        });
    }
    // The two newer link tables, each its own page above `after`;
    // the first PAGE of the merge lies within every table's first PAGE.
    links.extend(config_change_links(&mut *conn, after).await?);
    links.extend(label_action_links(&mut *conn, after).await?);
    links.sort_by_key(|l| l.chain_seq);
    links.truncate(usize::try_from(PAGE).unwrap_or(usize::MAX));
    Ok(links)
}

/// One stored link, its content recomputed from its row.
struct Link {
    table: ChainTable,
    id: i64,
    chain_seq: i64,
    /// The chain it is on: its labeler (module docs).
    chain: i64,
    stored_prev: Vec<u8>,
    stored_hash: Vec<u8>,
    content: LexValue,
    /// An event row as read, so its content can be recomputed with the
    /// canonical `meta` when a cutoff written meanwhile covers it.
    event: Option<(NewEvent, DateTime<Utc>)>,
}

impl Link {
    /// What is wrong with this link, its predecessor's stored hash being
    /// `expected`.
    fn faults(&self, expected: &[u8; 32]) -> Vec<LinkFault> {
        let mut out = Vec::new();
        if self.stored_prev.as_slice() != expected {
            out.push(LinkFault::PrevMismatch);
        }
        let stored_prev: [u8; 32] = self.stored_prev.clone().try_into().unwrap_or(GENESIS);
        if link_hash(&stored_prev, &self.content).as_slice() != self.stored_hash.as_slice() {
            out.push(LinkFault::HashMismatch);
        }
        out
    }

    /// Its stored hash, as the next link's expected predecessor.
    fn stored_hash(&self) -> [u8; 32] {
        self.stored_hash.clone().try_into().unwrap_or(GENESIS)
    }
}

/// `config_change` rows above `after`, at most [`PAGE`], in chain order.
async fn config_change_links(
    conn: &mut PgConnection,
    after: i64,
) -> Result<Vec<Link>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, chain_seq, prev_hash, hash, labeler_id, actor, kind, body, created_at
         FROM config_change WHERE chain_seq > $1 ORDER BY chain_seq LIMIT $2",
    )
    .bind(after)
    .bind(PAGE)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            let c = NewConfigChange {
                labeler_id: row.try_get("labeler_id")?,
                actor: row.try_get("actor")?,
                kind: row.try_get("kind")?,
                body: row.try_get("body")?,
            };
            Ok(Link {
                table: ChainTable::ConfigChange,
                id: row.try_get("id")?,
                chain_seq: row.try_get("chain_seq")?,
                chain: config_change_chain(c.labeler_id),
                stored_prev: row.try_get("prev_hash")?,
                stored_hash: row.try_get("hash")?,
                content: config_change_content(&c, row.try_get("created_at")?),
                event: None,
            })
        })
        .collect()
}

/// `label_action` rows above `after`, at most [`PAGE`], in chain order.
async fn label_action_links(conn: &mut PgConnection, after: i64) -> Result<Vec<Link>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, chain_seq, prev_hash, hash, labeler_id, subject_did, subject_uri,
                identifier, neg, exp, source, actor, label_id, created_at
         FROM label_action WHERE chain_seq > $1 ORDER BY chain_seq LIMIT $2",
    )
    .bind(after)
    .bind(PAGE)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            let a = NewLabelAction {
                labeler_id: row.try_get("labeler_id")?,
                subject_did: row.try_get("subject_did")?,
                subject_uri: row.try_get("subject_uri")?,
                identifier: row.try_get("identifier")?,
                neg: row.try_get("neg")?,
                exp: row.try_get("exp")?,
                source: row.try_get("source")?,
                actor: row.try_get("actor")?,
                label_id: row.try_get("label_id")?,
            };
            Ok(Link {
                table: ChainTable::LabelAction,
                id: row.try_get("id")?,
                chain_seq: row.try_get("chain_seq")?,
                chain: a.labeler_id,
                stored_prev: row.try_get("prev_hash")?,
                stored_hash: row.try_get("hash")?,
                content: label_action_content(&a, row.try_get("created_at")?),
                event: None,
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "audit_json_tests.rs"]
mod json_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// A row with every optional field set, at a fixed time.
    fn full_event() -> (NewEvent, DateTime<Utc>) {
        let t = DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap();
        (
            NewEvent {
                action: "modEventTakedown".into(),
                subject_type: "record".into(),
                subject_did: "did:plc:a".into(),
                subject_record_path: "app.bsky.feed.post/1".into(),
                subject_uri: Some("at://did:plc:a/app.bsky.feed.post/1".into()),
                subject_cid: Some("bafyreicid".into()),
                subject_blob_cids: vec!["bafkblob".into()],
                create_label_vals: vec!["spam".into()],
                negate_label_vals: vec!["nsfw".into()],
                added_tags: vec!["t1".into()],
                removed_tags: vec!["t2".into()],
                comment: Some("why".into()),
                report_type: Some("com.atproto.moderation.defs#reasonSpam".into()),
                duration_in_hours: Some(24),
                expires_at: Some(t + chrono::TimeDelta::hours(24)),
                external_id: Some("ext".into()),
                meta: serde_json::json!({"sticky": true, "n": 3}),
                created_by: "did:plc:mod".into(),
                mod_tool: None,
                ..NewEvent::default()
            },
            t,
        )
    }

    async fn write(pool: &PgPool, ev: &crate::model::events::Event) -> i64 {
        let mut tx = OrderedTx::begin(pool).await.unwrap();
        if let Some(uri) = ev.subject.storage().uri {
            tx.lock_uri(&uri).await.unwrap();
        }
        let w = crate::model::events::write_event(&mut tx, ev)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        w.event_id
    }

    /// Rows with the appeal and target columns verify, an
    /// edit of a stored `appeal_action_id` or `target_services` is reported,
    /// and `modEventView` carries the fields only when set.
    #[crate::testing::cairn_test]
    async fn appeal_and_target_columns_chain_and_view(pool: PgPool) {
        use crate::model::events::{AppealColumns, Event, EventType, TARGET_APPVIEW};
        use crate::model::subject::Subject;
        let account = Subject::account("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        let plain = write(
            &pool,
            &Event::new(
                EventType::Takedown,
                account.clone(),
                "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            ),
        )
        .await;
        let mut label_only = Event::new(
            EventType::Takedown,
            Subject::record("at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1").unwrap(),
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        label_only.target_services = Some(TARGET_APPVIEW.to_owned());
        let label_only = write(&pool, &label_only).await;
        let mut appeal = Event::new(
            EventType::Report,
            account.clone(),
            "did:plc:authorzaaaaaaaaaaaaaaaaa",
        );
        appeal.report_type = Some("tools.ozone.report.defs#reasonAppeal".into());
        appeal.appeal = Some(AppealColumns {
            action_type: Some("tools.ozone.inbox.appealActionedSubject#actionRef".into()),
            action_id: Some(plain),
            label: None,
            submitted_by: Some("did:plc:memberzaaaaaaaaaaaaaaaaa".into()),
        });
        let appeal = write(&pool, &appeal).await;
        // A non-takedown never stores target_services, whatever it carries.
        let mut ack = Event::new(
            EventType::Acknowledge,
            account,
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        ack.target_services = Some(TARGET_APPVIEW.to_owned());
        let ack = write(&pool, &ack).await;
        let stored: Option<String> =
            sqlx::query_scalar("SELECT target_services FROM moderation_event WHERE id = $1")
                .bind(ack)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, None);
        assert!(verify(&pool).await.unwrap().is_clean());

        let rows = crate::xrpc::moderation::event_rows_by_ids(&pool, &[plain, label_only, appeal])
            .await
            .unwrap();
        let views = crate::xrpc::moderation::event_views(
            &pool,
            crate::model::opened::Reader::Worker,
            &rows,
            crate::auth::privacy::Privacy::Shown,
        )
        .await
        .unwrap();
        assert!(views[0]["event"].get("targetServices").is_none());
        assert_eq!(
            views[1]["event"]["targetServices"],
            serde_json::json!(["appview"])
        );
        let e = &views[2]["event"];
        assert_eq!(e["appealActionId"], plain);
        assert_eq!(
            e["appealActionType"],
            "tools.ozone.inbox.appealActionedSubject#actionRef"
        );
        assert_eq!(e["appealSubmittedBy"], "did:plc:memberzaaaaaaaaaaaaaaaaa");
        assert!(e.get("appealLabel").is_none());

        for (sql, id) in [
            (
                "UPDATE moderation_event SET appeal_action_id = appeal_action_id + 1 WHERE id = $1",
                appeal,
            ),
            (
                "UPDATE moderation_event SET target_services = NULL WHERE id = $1",
                label_only,
            ),
        ] {
            sqlx::query(sql).bind(id).execute(&pool).await.unwrap();
            let report = verify(&pool).await.unwrap();
            assert!(
                report
                    .broken
                    .iter()
                    .any(|b| b.id == id && b.fault == LinkFault::HashMismatch),
                "{sql}: {report:?}"
            );
        }
    }

    /// Email rows verify beside older
    /// rows; an in-place edit of `email_content` or `email_is_delivered` is
    /// reported; the view serves `subjectLine` (`""` kept), `content` only
    /// when stored, `isDelivered`, policies from the stored string and the
    /// strike fields.
    #[crate::testing::cairn_test]
    async fn email_columns_chain_and_view(pool: PgPool) {
        use crate::model::events::{Event, EventType};
        use crate::model::subject::Subject;
        let account = Subject::account("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        let older = write(
            &pool,
            &Event::new(
                EventType::Comment,
                account.clone(),
                "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            ),
        )
        .await;
        let mut sent = Event::new(
            EventType::Email,
            account.clone(),
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        sent.email_subject_line = Some("Hello".into());
        sent.email_content = Some("<p>Body</p>".into());
        sent.email_is_delivered = true;
        sent.comment = Some("internal".into());
        sent.policies = vec!["spam".into(), "harassment".into()];
        sent.severity_level = Some("sev-1".into());
        sent.strike_count = Some(1);
        let sent = write(&pool, &sent).await;
        // Logged only: empty subject line, no content stored.
        let mut logged = Event::new(
            EventType::Email,
            account,
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        logged.email_subject_line = Some(String::new());
        logged.email_content = Some(String::new());
        let logged = write(&pool, &logged).await;
        assert!(verify(&pool).await.unwrap().is_clean());

        let stored: (Option<String>, Option<String>, Option<bool>, Option<String>) =
            sqlx::query_as(
                "SELECT email_subject_line, email_content, email_is_delivered, policies
                 FROM moderation_event WHERE id = $1",
            )
            .bind(logged)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, (Some(String::new()), None, Some(false), None));
        // A non-email row stores none of them.
        let none: (Option<String>, Option<bool>) = sqlx::query_as(
            "SELECT email_subject_line, email_is_delivered FROM moderation_event WHERE id = $1",
        )
        .bind(older)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(none, (None, None));

        let rows = crate::xrpc::moderation::event_rows_by_ids(&pool, &[sent, logged])
            .await
            .unwrap();
        let views = crate::xrpc::moderation::event_views(
            &pool,
            crate::model::opened::Reader::Worker,
            &rows,
            crate::auth::privacy::Privacy::Shown,
        )
        .await
        .unwrap();
        let e = &views[0]["event"];
        assert_eq!(e["$type"], "tools.ozone.moderation.defs#modEventEmail");
        assert_eq!(e["subjectLine"], "Hello");
        assert_eq!(e["content"], "<p>Body</p>");
        assert_eq!(e["isDelivered"], true);
        assert_eq!(e["comment"], "internal");
        assert_eq!(e["policies"], serde_json::json!(["spam", "harassment"]));
        assert_eq!(e["severityLevel"], "sev-1");
        assert_eq!(e["strikeCount"], 1);
        let e = &views[1]["event"];
        assert_eq!(e["subjectLine"], "");
        assert!(e.get("content").is_none());
        assert_eq!(e["isDelivered"], false);
        assert!(e.get("policies").is_none());

        for sql in [
            "UPDATE moderation_event SET email_content = 'altered' WHERE id = $1",
            "UPDATE moderation_event SET email_is_delivered = false WHERE id = $1",
        ] {
            sqlx::query(
                "UPDATE moderation_event SET email_content = '<p>Body</p>',
                        email_is_delivered = true WHERE id = $1",
            )
            .bind(sent)
            .execute(&pool)
            .await
            .unwrap();
            assert!(verify(&pool).await.unwrap().is_clean(), "{sql}: restored");
            sqlx::query(sql).bind(sent).execute(&pool).await.unwrap();
            let report = verify(&pool).await.unwrap();
            assert!(
                report
                    .broken
                    .iter()
                    .any(|b| b.id == sent && b.fault == LinkFault::HashMismatch),
                "{sql}: {report:?}"
            );
        }
    }

    /// The schedule and email columns, as the appeal columns: in the content
    /// only when set, so a row written before either migration hashes as it
    /// did (the pinned hashes below have every one of them null).
    #[test]
    fn schedule_and_email_columns_are_in_the_content_only_when_set() {
        let (e, t) = full_event();
        let base = link_hash(&GENESIS, &event_content(&e, t, false));
        type Set = fn(&mut NewEvent);
        let variants: [(&str, Set); 6] = [
            ("execute_at", |e| {
                e.execute_at = DateTime::from_timestamp_millis(1_790_000_000_000);
            }),
            ("execute_after", |e| {
                e.execute_after = DateTime::from_timestamp_millis(1_790_000_000_000);
            }),
            ("execute_until", |e| {
                e.execute_until = DateTime::from_timestamp_millis(1_790_000_000_000);
            }),
            ("email_subject_line", |e| {
                e.email_subject_line = Some(String::new());
            }),
            ("email_content", |e| e.email_content = Some("x".into())),
            ("email_is_delivered", |e| e.email_is_delivered = Some(false)),
        ];
        for (key, set) in variants {
            let LexValue::Map(m) = event_content(&e, t, false) else {
                panic!("a map")
            };
            assert!(!m.contains_key(key), "{key} absent when null");
            let mut with = e.clone();
            set(&mut with);
            let LexValue::Map(m) = event_content(&with, t, false) else {
                panic!("a map")
            };
            assert!(m.contains_key(key), "{key} present when set");
            assert_ne!(
                link_hash(&GENESIS, &event_content(&with, t, false)),
                base,
                "{key}"
            );
        }
    }

    /// The merged insert, verify and content agree on every chained column:
    /// a `scheduleTakedownEvent` row and an email row, written
    /// through `append_event` beside an older-shaped row, verify clean; an
    /// edit of either row's column is reported on that row alone.
    #[crate::testing::cairn_test]
    async fn schedule_and_email_rows_chain_together(pool: PgPool) {
        use crate::model::events::{Event, EventType};
        use crate::model::subject::Subject;
        let account = Subject::account("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        let older = write(
            &pool,
            &Event::new(
                EventType::Comment,
                account.clone(),
                "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            ),
        )
        .await;
        let mut sched = Event::new(
            EventType::ScheduleTakedown,
            account.clone(),
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        sched.schedule.execute_after = DateTime::from_timestamp_millis(1_790_000_000_000);
        sched.schedule.execute_until = DateTime::from_timestamp_millis(1_790_000_360_000);
        let sched = write(&pool, &sched).await;
        let mut email = Event::new(
            EventType::Email,
            account,
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        email.email_subject_line = Some("Hi".into());
        email.email_content = Some("Body".into());
        email.email_is_delivered = true;
        let email = write(&pool, &email).await;
        let clean = verify(&pool).await.unwrap();
        assert!(clean.is_clean(), "{clean:?}");
        assert_eq!(clean.rows, 3);
        for (sql, id) in [
            (
                "UPDATE moderation_event SET execute_until = execute_until + interval '1 ms'
                 WHERE id = $1",
                sched,
            ),
            (
                "UPDATE moderation_event SET email_subject_line = 'Hj' WHERE id = $1",
                email,
            ),
        ] {
            sqlx::query(sql).bind(id).execute(&pool).await.unwrap();
            let report = verify(&pool).await.unwrap();
            assert!(
                report
                    .broken
                    .iter()
                    .any(|b| b.id == id && b.fault == LinkFault::HashMismatch),
                "{sql}: {report:?}"
            );
            assert!(
                report.broken.iter().all(|b| b.id != older),
                "the older row still verifies: {report:?}"
            );
        }
    }

    /// The five appeal and target columns: each is in the content only when set, so a
    /// row without them hashes as before (the pinned hashes below), and each
    /// value changes the hash.
    #[test]
    fn appeal_and_target_columns_are_in_the_content_only_when_set() {
        let (e, t) = full_event();
        let base = link_hash(&GENESIS, &event_content(&e, t, false));
        type Set = fn(&mut NewEvent);
        let variants: [(&str, Set); 5] = [
            ("appeal_action_type", |e| {
                e.appeal_action_type =
                    Some("tools.ozone.inbox.appealActionedSubject#actionRef".into());
            }),
            ("appeal_action_id", |e| e.appeal_action_id = Some(7)),
            ("appeal_label", |e| e.appeal_label = Some("spam".into())),
            ("appeal_submitted_by", |e| {
                e.appeal_submitted_by = Some("did:plc:memberzaaaaaaaaaaaaaaaaa".into());
            }),
            ("target_services", |e| {
                e.target_services = Some("appview".into());
            }),
        ];
        for (key, set) in variants {
            let LexValue::Map(m) = event_content(&e, t, false) else {
                panic!("a map")
            };
            assert!(!m.contains_key(key), "{key} absent when null");
            let mut with = e.clone();
            set(&mut with);
            let LexValue::Map(m) = event_content(&with, t, false) else {
                panic!("a map")
            };
            assert!(m.contains_key(key), "{key} present when set");
            assert_ne!(
                link_hash(&GENESIS, &event_content(&with, t, false)),
                base,
                "{key}"
            );
        }
    }

    #[test]
    fn mod_tool_is_in_the_content_only_when_set() {
        let (mut e, t) = full_event();
        let LexValue::Map(m) = event_content(&e, t, false) else {
            panic!("a map")
        };
        assert!(!m.contains_key("modTool"));
        let without = link_hash(&GENESIS, &event_content(&e, t, false));
        e.mod_tool = Some(vec![0xa1, 0x61, 0x61, 0x01]);
        let LexValue::Map(m) = event_content(&e, t, false) else {
            panic!("a map")
        };
        assert_eq!(
            m.get("modTool"),
            Some(&LexValue::Bytes(vec![0xa1, 0x61, 0x61, 0x01]))
        );
        let with = link_hash(&GENESIS, &event_content(&e, t, false));
        assert_ne!(with, without);
        e.mod_tool = Some(vec![0xa1, 0x61, 0x61, 0x02]);
        assert_ne!(link_hash(&GENESIS, &event_content(&e, t, false)), with);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A row without `mod_tool` hashes exactly as before the column. The
    /// expected values were computed by this code before `mod_tool` existed.
    #[test]
    fn pre_mod_tool_hashes_are_unchanged() {
        let (e, t) = full_event();
        let full = link_hash(&GENESIS, &event_content(&e, t, false));
        let bare = NewEvent {
            action: "modEventComment".into(),
            subject_type: "account".into(),
            subject_did: "did:plc:a".into(),
            created_by: "did:plc:mod".into(),
            ..NewEvent::default()
        };
        let bare = link_hash(&full, &event_content(&bare, t, false));
        assert_eq!(
            hex(&full),
            "21a51b05c8d031144feabddac4391ddabca056cefb3992c8e562a369d206a3e9"
        );
        assert_eq!(
            hex(&bare),
            "76135f540e6abffbdc2db41bb0c4ff198bb11ae9ef5481e775792fdac43e1512"
        );
    }

    /// The event's labeler is in the hashed content only
    /// when it is not the primary, so a primary event hashes exactly as
    /// before the column (the values above), and any other labeler's does not.
    #[test]
    fn the_primary_labeler_leaves_the_hash_unchanged() {
        let (mut e, t) = full_event();
        let before = link_hash(&GENESIS, &event_content(&e, t, false));
        e.labeler_id = Some(crate::model::labeler::PRIMARY);
        assert_eq!(link_hash(&GENESIS, &event_content(&e, t, false)), before);
        e.labeler_id = Some(2);
        let LexValue::Map(m) = event_content(&e, t, false) else {
            panic!("a map");
        };
        assert_eq!(m.get("labeler_id"), Some(&LexValue::Integer(2)));
        assert_ne!(link_hash(&GENESIS, &event_content(&e, t, false)), before);
    }

    /// Moving an event into another labeler's
    /// case space by hand, either way, breaks `audit verify` on that row.
    #[crate::testing::cairn_test]
    async fn a_hand_edited_labeler_breaks_the_chain(pool: PgPool) {
        use crate::model::events::{Event, EventType};
        use crate::model::subject::Subject;
        sqlx::query(
            "INSERT INTO labeler (id, slug, display_name, kind, state, created_at, created_by)
             VALUES (2, 'eu', 'EU', 'moderation', 'active', clock_timestamp(), 'operator')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let primary = write(
            &pool,
            &Event::new(
                EventType::Comment,
                Subject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
                "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            ),
        )
        .await;
        let mut other = Event::new(
            EventType::Comment,
            Subject::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        );
        other.labeler_id = 2;
        let second = write(&pool, &other).await;
        let stored: Vec<i64> =
            sqlx::query_scalar("SELECT labeler_id FROM moderation_event ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(stored, [1, 2]);
        assert!(verify(&pool).await.unwrap().is_clean());
        for (id, to) in [(primary, 2_i64), (second, 1)] {
            sqlx::query("UPDATE moderation_event SET labeler_id = $2 WHERE id = $1")
                .bind(id)
                .bind(to)
                .execute(&pool)
                .await
                .unwrap();
            // The row's content changed, and it now sits on another
            // labeler's chain, so that chain breaks too.
            let report = verify(&pool).await.unwrap();
            assert!(
                report
                    .broken
                    .iter()
                    .any(|b| (b.id, b.fault) == (id, LinkFault::HashMismatch)),
                "{report:?}"
            );
            sqlx::query("UPDATE moderation_event SET labeler_id = $2 WHERE id = $1")
                .bind(id)
                .bind(if to == 2 { 1_i64 } else { 2 })
                .execute(&pool)
                .await
                .unwrap();
            assert!(verify(&pool).await.unwrap().is_clean());
        }
    }

    async fn append_change(pool: &PgPool, c: &NewConfigChange) -> Appended {
        let mut tx = OrderedTx::begin(pool).await.unwrap();
        tx.lock_chain_tip().await.unwrap();
        let a = append_config_change(&mut tx, c).await.unwrap();
        tx.commit().await.unwrap();
        a
    }

    async fn append_action(pool: &PgPool, a: &NewLabelAction) -> Appended {
        let mut tx = OrderedTx::begin(pool).await.unwrap();
        tx.lock_chain_tip().await.unwrap();
        let out = append_label_action(&mut tx, a).await.unwrap();
        tx.commit().await.unwrap();
        out
    }

    /// `config_change` and `label_action` rows
    /// are chain links beside events and reveals: the tip reads them, the
    /// verify scan walks them in `chain_seq` order, and an edit of either is
    /// reported on that row alone.
    #[crate::testing::cairn_test]
    async fn link_tables_join_the_one_chain(pool: PgPool) {
        use crate::model::events::{Event, EventType};
        use crate::model::subject::Subject;
        let account = Subject::account("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        let older = write(
            &pool,
            &Event::new(
                EventType::Comment,
                account.clone(),
                "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            ),
        )
        .await;
        let change = append_change(
            &pool,
            &NewConfigChange {
                labeler_id: Some(1),
                actor: "operator".into(),
                kind: "imported".into(),
                body: serde_json::json!({"definitions": 22, "source": "default"}),
            },
        )
        .await;
        let instance = append_change(
            &pool,
            &NewConfigChange {
                labeler_id: None,
                actor: "did:plc:ownerzaaaaaaaaaaaaaaaaaa".into(),
                kind: "role_created".into(),
                body: serde_json::Value::Null,
            },
        )
        .await;
        let action = append_action(
            &pool,
            &NewLabelAction {
                labeler_id: 1,
                subject_did: "did:plc:authorzaaaaaaaaaaaaaaaaa".into(),
                subject_uri: None,
                identifier: "she-her".into(),
                neg: false,
                exp: None,
                source: "manual".into(),
                actor: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
                label_id: 7,
            },
        )
        .await;
        let after = write(
            &pool,
            &Event::new(
                EventType::Comment,
                account,
                "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            ),
        )
        .await;
        assert_eq!(
            (change.chain_seq, instance.chain_seq, action.chain_seq),
            (2, 3, 4),
            "each link follows the tip of every table"
        );
        let after_seq: i64 =
            sqlx::query_scalar("SELECT chain_seq FROM moderation_event WHERE id = $1")
                .bind(after)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(after_seq, 5);
        let clean = verify(&pool).await.unwrap();
        assert!(clean.is_clean(), "{clean:?}");
        assert_eq!(clean.rows, 5);

        for (sql, id, table) in [
            (
                "UPDATE config_change SET body = '{\"definitions\": 23, \"source\": \"default\"}'
                 WHERE id = $1",
                change.id,
                ChainTable::ConfigChange,
            ),
            (
                "UPDATE config_change SET labeler_id = 1 WHERE id = $1",
                instance.id,
                ChainTable::ConfigChange,
            ),
            (
                "UPDATE label_action SET identifier = 'he-him' WHERE id = $1",
                action.id,
                ChainTable::LabelAction,
            ),
        ] {
            sqlx::query(sql).bind(id).execute(&pool).await.unwrap();
            let report = verify(&pool).await.unwrap();
            assert!(
                report
                    .broken
                    .iter()
                    .any(|b| b.id == id && b.table == table && b.fault == LinkFault::HashMismatch),
                "{sql}: {report:?}"
            );
            assert!(
                report
                    .broken
                    .iter()
                    .all(|b| b.id != older || b.table != ChainTable::Event),
                "the older event still verifies: {report:?}"
            );
        }
    }

    /// The verify scan pages across tables: more links than one page, the
    /// tables interleaved, verify clean and every row walked once.
    #[crate::testing::cairn_test]
    async fn verify_pages_across_the_link_tables(pool: PgPool) {
        let n = PAGE + 5;
        for i in 0..n {
            append_change(
                &pool,
                &NewConfigChange {
                    labeler_id: Some(1),
                    actor: "operator".into(),
                    kind: "definition_edited".into(),
                    body: serde_json::json!({"i": i}),
                },
            )
            .await;
            if i % 100 == 0 {
                append_action(
                    &pool,
                    &NewLabelAction {
                        labeler_id: 1,
                        subject_did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
                        identifier: "x".into(),
                        source: "manual".into(),
                        actor: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
                        label_id: i,
                        ..NewLabelAction::default()
                    },
                )
                .await;
            }
        }
        let report = verify(&pool).await.unwrap();
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.rows, u64::try_from(n + 11).unwrap());
    }

    async fn labeler_2(pool: &PgPool) {
        sqlx::query(
            "INSERT INTO labeler (id, slug, display_name, kind, state, created_at, created_by)
             VALUES (2, 'eu', 'EU', 'moderation', 'active', clock_timestamp(), 'operator')",
        )
        .execute(pool)
        .await
        .unwrap();
    }

    /// Rows of every link table on labelers 1 and 2, interleaved: an
    /// instance-wide change and a reveal (the shared chain) among them.
    async fn two_chains(pool: &PgPool) {
        use crate::model::events::{Event, EventType};
        use crate::model::subject::Subject;
        labeler_2(pool).await;
        for i in 0..3_i64 {
            for labeler in [1, 2] {
                // One subject per labeler: before the contract step a status
                // row is unique per subject across labelers.
                let subject = if labeler == 1 {
                    "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"
                } else {
                    "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa"
                };
                let mut e = Event::new(
                    EventType::Comment,
                    Subject::account(subject).unwrap(),
                    "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
                );
                e.labeler_id = labeler;
                write(pool, &e).await;
                append_change(
                    pool,
                    &NewConfigChange {
                        labeler_id: Some(labeler),
                        actor: "operator".into(),
                        kind: "definition_edited".into(),
                        body: serde_json::json!({"i": i}),
                    },
                )
                .await;
                append_action(
                    pool,
                    &NewLabelAction {
                        labeler_id: labeler,
                        subject_did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
                        identifier: "x".into(),
                        source: "manual".into(),
                        actor: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
                        label_id: i,
                        ..NewLabelAction::default()
                    },
                )
                .await;
            }
            append_change(
                pool,
                &NewConfigChange {
                    labeler_id: None,
                    actor: "operator".into(),
                    kind: "role_created".into(),
                    body: serde_json::json!({"i": i}),
                },
            )
            .await;
            let mut tx = OrderedTx::begin(pool).await.unwrap();
            tx.lock_chain_tip().await.unwrap();
            append_kryphocron_view(
                &mut tx,
                &NewKryphocronView {
                    moderator_did: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
                    subject_uri: format!(
                        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/{i}"
                    ),
                    cid: "bafyreicid".into(),
                    basis: "record".into(),
                    rationale: "why".into(),
                    ..NewKryphocronView::default()
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
    }

    /// Every chain row's `(table, id, labeler chain, prev_hash)` in
    /// `chain_seq` order.
    async fn links_of(pool: &PgPool) -> Vec<(String, i64, i64, Vec<u8>)> {
        sqlx::query_as(
            "SELECT t, id, chain, prev_hash FROM (
                 SELECT 'e' AS t, id, labeler_id AS chain, prev_hash, chain_seq
                 FROM moderation_event
                 UNION ALL SELECT 'v', id, 1, prev_hash, chain_seq FROM kryphocron_view
                 UNION ALL SELECT 'c', id, coalesce(labeler_id, 1), prev_hash, chain_seq
                 FROM config_change
                 UNION ALL SELECT 'a', id, labeler_id, prev_hash, chain_seq FROM label_action
             ) x ORDER BY chain_seq",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// Each labeler's chain starts at its own genesis and links only
    /// its own rows (an instance-wide change and a reveal on the primary's);
    /// verify reports per labeler; and removing every row of labeler 2 leaves
    /// the primary's chain verifying, untouched.
    #[crate::testing::cairn_test]
    async fn each_labeler_has_its_own_chain(pool: PgPool) {
        two_chains(&pool).await;
        let links = links_of(&pool).await;
        for chain in [1_i64, 2] {
            let first = links.iter().find(|l| l.2 == chain).unwrap();
            assert_eq!(first.3, GENESIS.to_vec(), "chain {chain} starts at genesis");
        }
        let report = verify(&pool).await.unwrap();
        assert!(report.is_clean(), "{report:?}");
        // Labeler 1: 3 events, 3 + 3 changes, 3 actions, 3 reveals.
        assert_eq!(
            report.chains[&1],
            ChainReport {
                rows: 15,
                broken: 0
            }
        );
        assert_eq!(report.chains[&2], ChainReport { rows: 9, broken: 0 });

        let hashes = |pool: PgPool| async move {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT hash FROM moderation_event WHERE labeler_id = 1 ORDER BY id",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
        };
        let before = hashes(pool.clone()).await;
        for sql in [
            "DELETE FROM moderation_event WHERE labeler_id = 2",
            "DELETE FROM config_change WHERE labeler_id = 2",
            "DELETE FROM label_action WHERE labeler_id = 2",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        let report = verify(&pool).await.unwrap();
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.chains.keys().copied().collect::<Vec<_>>(), [1]);
        assert_eq!(hashes(pool.clone()).await, before);
        // An edit on labeler 1 is still found.
        sqlx::query(
            "UPDATE label_action SET identifier = 'y' WHERE labeler_id = 1 AND label_id = 1",
        )
        .execute(&pool)
        .await
        .unwrap();
        let report = verify(&pool).await.unwrap();
        assert_eq!(report.chains[&1].broken, 1, "{report:?}");
        assert!(report.broken.iter().all(|b| b.labeler_id == 1));
    }

    /// Rewrite every row as the one global chain the binary before the split
    /// wrote.
    async fn globalize(pool: &PgPool) {
        let mut conn = pool.acquire().await.unwrap();
        let mut prev = GENESIS;
        let mut after = 0;
        let cutoff = canonical_from(&mut conn).await.unwrap();
        loop {
            let links = page(&mut conn, after, cutoff).await.unwrap();
            if links.is_empty() {
                break;
            }
            for l in links {
                after = l.chain_seq;
                let hash = link_hash(&prev, &l.content);
                sqlx::query(&format!(
                    "UPDATE {} SET prev_hash = $2, hash = $3 WHERE id = $1",
                    l.table.name()
                ))
                .bind(l.id)
                .bind(&prev[..])
                .bind(&hash[..])
                .execute(&mut *conn)
                .await
                .unwrap();
                prev = hash;
            }
        }
    }

    async fn set_pending(pool: &PgPool) {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, '{\"pending\": true}', clock_timestamp())
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(PER_LABELER_KEY)
        .execute(pool)
        .await
        .unwrap();
    }

    /// Every chain row's content columns (everything but `prev_hash` and
    /// `hash`), as JSON, in a fixed order.
    async fn contents(pool: &PgPool) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        for t in [
            "moderation_event",
            "kryphocron_view",
            "config_change",
            "label_action",
        ] {
            out.extend(
                sqlx::query_scalar::<_, serde_json::Value>(&format!(
                    "SELECT to_jsonb(t) - 'prev_hash' - 'hash' FROM {t} t ORDER BY id"
                ))
                .fetch_all(pool)
                .await
                .unwrap(),
            );
        }
        out
    }

    /// The re-link: a database written as one
    /// global chain, rows of two labelers interleaved, is refused while one
    /// link is broken (nothing changes, the key stays pending), and once
    /// intact is re-linked: every row's content is as it was, every chain
    /// starts at genesis and verifies, the key is done, and a second run is
    /// a no-op.
    #[crate::testing::cairn_test]
    async fn the_relink_checks_the_global_chain_then_splits_it(pool: PgPool) {
        two_chains(&pool).await;
        globalize(&pool).await;
        // As one global chain, only the primary's first row starts at genesis
        // and the per-labeler verify fails.
        assert!(!verify(&pool).await.unwrap().is_clean());
        set_pending(&pool).await;
        let content = contents(&pool).await;

        // A broken global link refuses the whole re-link.
        sqlx::query(
            "UPDATE label_action SET identifier = 'y' WHERE labeler_id = 2 AND label_id = 1",
        )
        .execute(&pool)
        .await
        .unwrap();
        let before = links_of(&pool).await;
        match relink_per_labeler(&pool).await {
            Err(RelinkError::Broken { rows, broken }) => {
                assert_eq!((rows, broken), (24, 1));
            }
            other => panic!("not refused: {other:?}"),
        }
        assert_eq!(links_of(&pool).await, before, "nothing re-linked");
        let state: serde_json::Value =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
                .bind(PER_LABELER_KEY)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state, serde_json::json!({"pending": true}));
        sqlx::query(
            "UPDATE label_action SET identifier = 'x' WHERE labeler_id = 2 AND label_id = 1",
        )
        .execute(&pool)
        .await
        .unwrap();

        let done = relink_per_labeler(&pool).await.unwrap().unwrap();
        assert_eq!((done.rows, done.chains), (24, 2));
        assert_eq!(
            contents(&pool).await,
            content,
            "every row's content as it was"
        );
        let report = verify(&pool).await.unwrap();
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.chains[&1].rows, 15);
        assert_eq!(report.chains[&2].rows, 9);
        let links = links_of(&pool).await;
        for chain in [1_i64, 2] {
            let first = links.iter().find(|l| l.2 == chain).unwrap();
            assert_eq!(first.3, GENESIS.to_vec());
        }
        let state: serde_json::Value =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
                .bind(PER_LABELER_KEY)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state["done"], true);
        assert!(relink_per_labeler(&pool).await.unwrap().is_none());
        // New appends land on the per-labeler chains.
        append_change(
            &pool,
            &NewConfigChange {
                labeler_id: Some(2),
                actor: "operator".into(),
                kind: "definition_edited".into(),
                body: serde_json::json!({}),
            },
        )
        .await;
        assert!(verify(&pool).await.unwrap().is_clean());
    }
}
