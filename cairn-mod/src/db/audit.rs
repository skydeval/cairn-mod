//! The audit chain, cairn's audit log to
//! Postgres.
//!
//! `moderation_event` and `private_view` rows each carry a link in one hash
//! chain: `hash = sha256(prev_hash || dag_cbor(row content))`, the content
//! excluding `id`, `chain_seq`, `prev_hash` and `hash`, genesis `[0; 32]`.
//! The content map names its table, so a row of one table can never stand in
//! for a row of the other. Optional columns that are null are left out of
//! the map, so absent and empty hash differently. Times are integer
//! microseconds since the epoch (Postgres's own precision).
//!
//! Rows from both tables join one chain from different transactions, so each
//! append holds the chain-tip lock ([`OrderedTx::lock_chain_tip`]) before it
//! reads the tip. `chain_seq` orders the chain across both tables.
//! [`verify`] recomputes it and reports every broken link; nothing is
//! repaired.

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
}

/// A new `private_view` row.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewPrivateView {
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

fn event_content(e: &NewEvent, created_at: DateTime<Utc>) -> LexValue {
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
    m.insert(
        "meta".into(),
        proto_blue::lex_json::json_to_lex(&normalize_meta(&e.meta)),
    );
    m.insert("created_by".into(), s(&e.created_by));
    m.insert("created_at".into(), micros(created_at));
    // : the stored bytes as a byte string, only when set, so
    // every row written before it hashes as it did.
    put_opt(&mut m, "modTool", e.mod_tool.clone().map(LexValue::Bytes));
    LexValue::Map(m)
}

fn view_content(v: &NewPrivateView, created_at: DateTime<Utc>) -> LexValue {
    let mut m = BTreeMap::new();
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

/// `{}` for a null meta, so an absent meta and the column default agree.
fn normalize_meta(meta: &serde_json::Value) -> serde_json::Value {
    if meta.is_null() {
        serde_json::json!({})
    } else {
        meta.clone()
    }
}

/// `sha256(prev_hash || dag_cbor(content))`.
fn link_hash(prev: &[u8; 32], content: &LexValue) -> [u8; 32] {
    let cbor = proto_blue::lex_cbor::encode(content).expect("audit content encodes");
    let mut input = Vec::with_capacity(32 + cbor.len());
    input.extend_from_slice(prev);
    input.extend_from_slice(&cbor);
    proto_blue::crypto::sha256(&input)
}

/// The chain tip: the latest link's `(chain_seq, hash)` across both tables.
async fn tip(conn: &mut PgConnection) -> Result<(i64, [u8; 32]), sqlx::Error> {
    let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT chain_seq, hash FROM (
             (SELECT chain_seq, hash FROM moderation_event ORDER BY chain_seq DESC LIMIT 1)
             UNION ALL
             (SELECT chain_seq, hash FROM private_view ORDER BY chain_seq DESC LIMIT 1)
         ) t ORDER BY chain_seq DESC LIMIT 1",
    )
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        None => (0, GENESIS),
        Some((seq, hash)) => (seq, hash.try_into().unwrap_or(GENESIS)),
    })
}

/// Append a `moderation_event` row at the chain tip. The transaction must
/// hold the chain-tip lock; the row's `created_at` is the transaction's
/// [`OrderedTx::db_now`].
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn append_event(tx: &mut OrderedTx, e: &NewEvent) -> Result<Appended, TxError> {
    tx.after_chain_tip()?;
    let created_at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let (seq, prev) = tip(conn).await?;
    let hash = link_hash(&prev, &event_content(e, created_at));
    let chain_seq = seq + 1;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO moderation_event
             (action, subject_type, subject_did, subject_record_path, subject_uri, subject_cid,
              subject_blob_cids, create_label_vals, negate_label_vals, added_tags, removed_tags,
              comment, report_type, duration_in_hours, expires_at, external_id, meta,
              created_by, created_at, chain_seq, prev_hash, hash, mod_tool)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                 $18, $19, $20, $21, $22, $23)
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
    .fetch_one(&mut *conn)
    .await?;
    Ok(Appended {
        id,
        chain_seq,
        created_at,
    })
}

/// Append a `private_view` row at the chain tip, as [`append_event`].
///
/// # Errors
///
/// The chain-tip lock is not held, or a database error.
pub async fn append_private_view(
    tx: &mut OrderedTx,
    v: &NewPrivateView,
) -> Result<Appended, TxError> {
    tx.after_chain_tip()?;
    let created_at = tx.db_now().await?;
    let conn = tx.after_chain_tip()?;
    let (seq, prev) = tip(conn).await?;
    let hash = link_hash(&prev, &view_content(v, created_at));
    let chain_seq = seq + 1;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO private_view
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

/// Which table a chain row is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTable {
    /// `moderation_event`.
    Event,
    /// `private_view`.
    PrivateView,
}

impl ChainTable {
    /// The table name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Event => "moderation_event",
            Self::PrivateView => "private_view",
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
    /// The fault.
    pub fault: LinkFault,
}

/// The result of [`verify`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// Rows walked.
    pub rows: u64,
    /// Every broken link, in chain order.
    pub broken: Vec<BrokenLink>,
}

impl VerifyReport {
    /// Whether the chain is intact.
    pub fn is_clean(&self) -> bool {
        self.broken.is_empty()
    }
}

const PAGE: i64 = 1000;

/// Recompute the whole chain across both tables, in `chain_seq` order. A
/// row's link is checked against the previous row's **stored** hash, so one
/// edited row is reported alone and the rest of the chain still checks.
///
/// # Errors
///
/// A database error.
pub async fn verify(pool: &PgPool) -> Result<VerifyReport, sqlx::Error> {
    let mut report = VerifyReport::default();
    let mut prev = GENESIS;
    let mut after = 0_i64;
    loop {
        let rows = sqlx::query(
            "SELECT 'e' AS t, id, chain_seq, prev_hash, hash,
                    action, subject_type, subject_did, subject_record_path, subject_uri,
                    subject_cid, subject_blob_cids, create_label_vals, negate_label_vals,
                    added_tags, removed_tags, comment, report_type, duration_in_hours,
                    expires_at, external_id, meta, created_by, created_at,
                    NULL::text AS moderator_did, NULL::text AS v_subject_uri, NULL::text AS cid,
                    NULL::text AS basis, NULL::text AS anchor_uri, NULL::text AS relation,
                    NULL::text AS rationale, mod_tool
             FROM moderation_event WHERE chain_seq > $1
             UNION ALL
             SELECT 'v', id, chain_seq, prev_hash, hash,
                    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
                    NULL, NULL, NULL, NULL, NULL, NULL, created_at,
                    moderator_did, subject_uri, cid, basis, anchor_uri, relation, rationale,
                    NULL::bytea
             FROM private_view WHERE chain_seq > $1
             ORDER BY chain_seq LIMIT $2",
        )
        .bind(after)
        .bind(PAGE)
        .fetch_all(pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in &rows {
            let kind: String = row.try_get("t")?;
            let id: i64 = row.try_get("id")?;
            let chain_seq: i64 = row.try_get("chain_seq")?;
            let stored_prev: Vec<u8> = row.try_get("prev_hash")?;
            let stored_hash: Vec<u8> = row.try_get("hash")?;
            let created_at: DateTime<Utc> = row.try_get("created_at")?;
            let (table, content) = if kind == "e" {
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
                };
                (ChainTable::Event, event_content(&e, created_at))
            } else {
                let v = NewPrivateView {
                    moderator_did: row.try_get("moderator_did")?,
                    subject_uri: row.try_get("v_subject_uri")?,
                    cid: row.try_get("cid")?,
                    basis: row.try_get("basis")?,
                    anchor_uri: row.try_get("anchor_uri")?,
                    relation: row.try_get("relation")?,
                    rationale: row.try_get("rationale")?,
                };
                (ChainTable::PrivateView, view_content(&v, created_at))
            };
            report.rows += 1;
            if stored_prev.as_slice() != prev {
                report.broken.push(BrokenLink {
                    table,
                    id,
                    chain_seq,
                    fault: LinkFault::PrevMismatch,
                });
            }
            let stored_prev_arr: [u8; 32] = stored_prev.try_into().unwrap_or(GENESIS);
            if link_hash(&stored_prev_arr, &content).as_slice() != stored_hash.as_slice() {
                report.broken.push(BrokenLink {
                    table,
                    id,
                    chain_seq,
                    fault: LinkFault::HashMismatch,
                });
            }
            prev = stored_hash.try_into().unwrap_or(GENESIS);
            after = chain_seq;
        }
    }
    Ok(report)
}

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
            },
            t,
        )
    }

    #[test]
    fn mod_tool_is_in_the_content_only_when_set() {
        let (mut e, t) = full_event();
        let LexValue::Map(m) = event_content(&e, t) else {
            panic!("a map")
        };
        assert!(!m.contains_key("modTool"));
        let without = link_hash(&GENESIS, &event_content(&e, t));
        e.mod_tool = Some(vec![0xa1, 0x61, 0x61, 0x01]);
        let LexValue::Map(m) = event_content(&e, t) else {
            panic!("a map")
        };
        assert_eq!(
            m.get("modTool"),
            Some(&LexValue::Bytes(vec![0xa1, 0x61, 0x61, 0x01]))
        );
        let with = link_hash(&GENESIS, &event_content(&e, t));
        assert_ne!(with, without);
        e.mod_tool = Some(vec![0xa1, 0x61, 0x61, 0x02]);
        assert_ne!(link_hash(&GENESIS, &event_content(&e, t)), with);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A row without `mod_tool` hashes exactly as before . The
    /// expected values were computed by this code before `mod_tool` existed.
    #[test]
    fn pre_2b_hashes_are_unchanged() {
        let (e, t) = full_event();
        let full = link_hash(&GENESIS, &event_content(&e, t));
        let bare = NewEvent {
            action: "modEventComment".into(),
            subject_type: "account".into(),
            subject_did: "did:plc:a".into(),
            created_by: "did:plc:mod".into(),
            ..NewEvent::default()
        };
        let bare = link_hash(&full, &event_content(&bare, t));
        assert_eq!(
            hex(&full),
            "21a51b05c8d031144feabddac4391ddabca056cefb3992c8e562a369d206a3e9"
        );
        assert_eq!(
            hex(&bare),
            "76135f540e6abffbdc2db41bb0c4ff198bb11ae9ef5481e775792fdac43e1512"
        );
    }
}
