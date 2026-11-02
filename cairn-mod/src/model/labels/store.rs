//! The `label` table: emission and negation inside an
//! event transaction, the active-label predicate, and `queryLabels`.
//!
//! **Only here.** Every label row is inserted by [`insert`], which is private
//! to this module and refuses unless the transaction holds the chain-tip
//! lock, so label ids become visible in id order ( commit-order
//! invariant). The entry points are [`emit_for_event`] (an event's labels,
//! after [`crate::model::events::write_event`]) and [`negate_active`] (for
//! the negation release,).
//!
//! **Active.** A value on a subject is active at a `(src, uri, cid, val)`
//! when the latest row for that key is not a negation and its `exp`, if any,
//! is later than now on the database clock ( S13, there). Inside
//! an event transaction "now" is the event's `created_at`; a read outside one
//! uses `clock_timestamp()`.
//!
//! **Times.** A label's `cts` is the event's `created_at` and its `exp`
//! `created_at + durationInHours`, both as RFC 3339 UTC with milliseconds,
//! stored as the exact signed strings.

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use sqlx::PgConnection;

use super::{Label, LabelSignError, sign_label};
use crate::auth::key::SigningKey;
use crate::db::txn::{LockOrderError, OrderedTx, TxError};
use crate::error::XrpcError;
use crate::model::events::{Event, EventType, Written};
use crate::model::label_values::{SUSPEND, TAKEDOWN};

/// The service's label signer: its DID (`src`) and `#atproto_label` key.
#[derive(Debug, Clone, Copy)]
pub struct Labeler<'a> {
    /// The service DID, every label's `src`.
    pub src: &'a str,
    /// The label key.
    pub key: &'a SigningKey,
}

/// A label write failure.
#[derive(Debug, thiserror::Error)]
pub enum LabelError {
    /// A lock-order or database failure.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// The label could not be signed.
    #[error(transparent)]
    Sign(#[from] LabelSignError),
}

impl From<sqlx::Error> for LabelError {
    fn from(e: sqlx::Error) -> Self {
        Self::Tx(TxError::Db(e))
    }
}

impl From<LockOrderError> for LabelError {
    fn from(e: LockOrderError) -> Self {
        Self::Tx(TxError::Order(e))
    }
}

/// A stored label row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLabel {
    /// The row id: the `subscribeLabels` sequence.
    pub id: i64,
    /// The signed label.
    pub label: Label,
    /// The event that wrote it.
    pub event_id: Option<i64>,
}

/// The label time format: RFC 3339 UTC with milliseconds.
pub fn label_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The one insert into `label`.
async fn insert(
    tx: &mut OrderedTx,
    labeler: Labeler<'_>,
    mut label: Label,
    event_id: Option<i64>,
) -> Result<StoredLabel, LabelError> {
    let conn = tx.after_chain_tip()?;
    label.src = labeler.src.to_owned();
    label.ver = 1;
    let sig = sign_label(labeler.key, &label)?;
    label.sig = Some(sig);
    // `seq`: one more than the labeler's highest (1 for its first label).
    // The chain-tip lock serializes every insert, so no two take the same
    // number and a rolled-back insert leaves no gap.
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO label (src, seq, uri, cid, val, neg, cts, exp, sig, event_id)
         VALUES ($1, (SELECT coalesce(max(seq), 0) + 1 FROM label WHERE src = $1),
                 $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id",
    )
    .bind(&label.src)
    .bind(&label.uri)
    .bind(label.cid.clone().unwrap_or_default())
    .bind(&label.val)
    .bind(label.neg)
    .bind(&label.cts)
    .bind(&label.exp)
    .bind(&sig[..])
    .bind(event_id)
    .fetch_one(&mut *conn)
    .await?;
    // Delivered at commit, to the sequencer.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(super::sequencer::CHANNEL)
        .bind(id.to_string())
        .execute(&mut *conn)
        .await?;
    Ok(StoredLabel {
        id,
        label,
        event_id,
    })
}

/// The active `(cid, val)` pairs on `uri` among `vals` (all values when
/// `vals` is empty), judged at `now` (or the database clock when `None`).
/// `cid` is `None` for a label without one.
///
/// # Errors
///
/// A database error.
pub async fn active_rows(
    conn: &mut PgConnection,
    src: &str,
    uri: &str,
    vals: &[&str],
    now: Option<DateTime<Utc>>,
) -> Result<Vec<(Option<String>, String)>, sqlx::Error> {
    let vals: Vec<String> = vals.iter().map(|v| (*v).to_owned()).collect();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT cid, val FROM (
             SELECT DISTINCT ON (cid, val) cid, val, neg, exp
             FROM label
             WHERE src = $1 AND uri = $2 AND (cardinality($3::text[]) = 0 OR val = ANY($3))
             ORDER BY cid, val, id DESC
         ) latest
         WHERE NOT neg
           AND (exp IS NULL OR exp::timestamptz > coalesce($4, clock_timestamp()))
         ORDER BY val, cid",
    )
    .bind(src)
    .bind(uri)
    .bind(&vals)
    .bind(now)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(cid, val)| ((!cid.is_empty()).then_some(cid), val))
        .collect())
}

/// Whether `val` is active on `uri` at any CID, on the database clock now.
///
/// # Errors
///
/// A database error.
pub async fn is_active(
    conn: &mut PgConnection,
    src: &str,
    uri: &str,
    val: &str,
) -> Result<bool, sqlx::Error> {
    Ok(!active_rows(conn, src, uri, &[val], None).await?.is_empty())
}

/// Negate every active row of each of `vals` on `uri`, each at its own CID
///, stamped `cts`. Returns the negation rows written (none when
/// nothing was active). The transaction must hold the chain-tip lock.
///
/// # Errors
///
/// The chain-tip lock is not held; a signing or database error.
pub async fn negate_active(
    tx: &mut OrderedTx,
    labeler: Labeler<'_>,
    uri: &str,
    vals: &[&str],
    now: DateTime<Utc>,
    event_id: Option<i64>,
) -> Result<Vec<StoredLabel>, LabelError> {
    let conn = tx.after_chain_tip()?;
    let rows = active_rows(conn, labeler.src, uri, vals, Some(now)).await?;
    let mut out = Vec::with_capacity(rows.len());
    for (cid, val) in rows {
        let label = Label {
            ver: 1,
            src: String::new(),
            uri: uri.to_owned(),
            cid,
            val,
            neg: true,
            cts: label_time(now),
            exp: None,
            sig: None,
        };
        out.push(insert(tx, labeler, label, event_id).await?);
    }
    Ok(out)
}

/// Write the labels of an event just written by
/// [`crate::model::events::write_event`] in the same transaction:
///
/// - takedown: an account gets `!takedown` on the DID, or `!suspend` when a
///   duration is given, with no `cid` and no `exp`; a record gets
///   `!takedown` on the URI at the strongRef CID;
/// - reverseTakedown: every active `!takedown` (and, for an account,
///   `!suspend`) row on the subject is negated at its own CID;
/// - label: each created value at the subject's CID (none for an account),
///   with `exp = created_at + durationInHours` when a duration is given;
///   each negated value negates every active row of it on the subject, at
///   its own CID, or, when none is active, is written once at the event's
///   CID (as Ozone writes it).
///
/// Other types write no labels. The caller checks the values first
/// ([`crate::model::label_values::LabelValues::check_event`]); the deferred
/// negations of are the caller's choice of not
/// calling this for a reversal.
///
/// # Errors
///
/// The chain-tip lock is not held; a signing or database error.
pub async fn emit_for_event(
    tx: &mut OrderedTx,
    labeler: Labeler<'_>,
    ev: &Event,
    written: &Written,
) -> Result<Vec<StoredLabel>, LabelError> {
    tx.after_chain_tip()?;
    let now = written.created_at;
    let uri = ev.subject.label_uri();
    let cid = if ev.subject.is_record() {
        ev.subject_cid.clone()
    } else {
        None
    };
    let id = Some(written.event_id);
    let new = |val: &str, cid: Option<String>, exp: Option<String>| Label {
        ver: 1,
        src: String::new(),
        uri: uri.clone(),
        cid,
        val: val.to_owned(),
        neg: false,
        cts: label_time(now),
        exp,
        sig: None,
    };
    let mut out = Vec::new();
    match ev.kind {
        EventType::Takedown => {
            let val = if !ev.subject.is_record() && ev.duration_in_hours.is_some() {
                SUSPEND
            } else {
                TAKEDOWN
            };
            out.push(insert(tx, labeler, new(val, cid, None), id).await?);
        }
        EventType::ReverseTakedown => {
            let vals: &[&str] = if ev.subject.is_record() {
                &[TAKEDOWN]
            } else {
                &[TAKEDOWN, SUSPEND]
            };
            out.extend(negate_active(tx, labeler, &uri, vals, now, id).await?);
        }
        EventType::Label => {
            let exp = ev
                .duration_in_hours
                .map(|h| label_time(now + TimeDelta::hours(i64::from(h))));
            for val in &ev.create_label_vals {
                out.push(insert(tx, labeler, new(val, cid.clone(), exp.clone()), id).await?);
            }
            for val in &ev.negate_label_vals {
                let negated = negate_active(tx, labeler, &uri, &[val.as_str()], now, id).await?;
                if negated.is_empty() {
                    let mut n = new(val, cid.clone(), None);
                    n.neg = true;
                    out.push(insert(tx, labeler, n, id).await?);
                } else {
                    out.extend(negated);
                }
            }
        }
        _ => {}
    }
    Ok(out)
}

/// The most labels one `queryLabels` page returns.
pub const QUERY_MAX: i64 = 250;
/// The default page size.
pub const QUERY_DEFAULT: i64 = 50;

/// `com.atproto.label.queryLabels` parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryLabels {
    /// Exact URIs or DIDs, or one with a single trailing `*` (a prefix).
    pub uri_patterns: Vec<String>,
    /// Only these labelers, when non-empty.
    pub sources: Vec<String>,
    /// Page size, 1..=250 (default 50).
    pub limit: Option<i64>,
    /// The last row id of the previous page.
    pub cursor: Option<String>,
}

impl QueryLabels {
    /// Parse a query string (`uriPatterns` and `sources` repeat).
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest` for a bad `limit` or `cursor`.
    pub fn from_query(query: &str) -> Result<Self, XrpcError> {
        let mut q = Self::default();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            match &*k {
                "uriPatterns" => q.uri_patterns.push(v.into_owned()),
                "sources" => q.sources.push(v.into_owned()),
                "limit" => {
                    q.limit = Some(
                        v.parse()
                            .map_err(|_| XrpcError::invalid_request("limit must be an integer"))?,
                    );
                }
                "cursor" => q.cursor = Some(v.into_owned()),
                _ => {}
            }
        }
        Ok(q)
    }
}

/// A `queryLabels` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryLabelsPage {
    /// The latest row per `(src, uri, cid, val)` matching, in id order.
    pub labels: Vec<StoredLabel>,
    /// The cursor for the next page, when this page is full.
    pub cursor: Option<String>,
}

fn like_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `com.atproto.label.queryLabels`: the latest row per
/// `(src, uri, cid, val)` whose URI matches a pattern, negations and expired
/// labels included (a consumer needs them to drop what it holds), in id
/// order. A pattern is an exact URI or DID, or ends in a single `*`, which
/// matches any URI with the prefix before it.
///
/// # Errors
///
/// `400 InvalidRequest` for no patterns, a `*` anywhere but the end, a
/// limit outside 1..=250 or a bad cursor; a database error as
/// `500`.
pub async fn query_labels(
    conn: &mut PgConnection,
    q: &QueryLabels,
) -> Result<QueryLabelsPage, XrpcError> {
    if q.uri_patterns.is_empty() {
        return Err(XrpcError::invalid_request("uriPatterns is required"));
    }
    let limit = q.limit.unwrap_or(QUERY_DEFAULT);
    if !(1..=QUERY_MAX).contains(&limit) {
        return Err(XrpcError::invalid_request(
            "limit must be between 1 and 250",
        ));
    }
    let after: i64 = match &q.cursor {
        None => 0,
        Some(c) => c
            .parse()
            .map_err(|_| XrpcError::invalid_request("bad cursor"))?,
    };
    let mut exact = Vec::new();
    let mut prefixes = Vec::new();
    for p in &q.uri_patterns {
        match p.find('*') {
            None => exact.push(p.clone()),
            Some(i) if i == p.len() - 1 => prefixes.push(format!("{}%", like_escape(&p[..i]))),
            Some(_) => {
                return Err(XrpcError::invalid_request(
                    "a pattern may hold one '*', at its end",
                ));
            }
        }
    }
    type Row = (
        i64,
        String,
        String,
        String,
        String,
        bool,
        String,
        Option<String>,
        Vec<u8>,
        Option<i64>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT l.id, l.src, l.uri, l.cid, l.val, l.neg, l.cts, l.exp, l.sig, l.event_id
         FROM label l
         WHERE l.id > $1
           AND (l.uri = ANY($2) OR l.uri LIKE ANY($3))
           AND (cardinality($4::text[]) = 0 OR l.src = ANY($4))
           AND NOT EXISTS (
               SELECT 1 FROM label n
               WHERE n.src = l.src AND n.uri = l.uri AND n.cid = l.cid AND n.val = l.val
                 AND n.id > l.id)
         ORDER BY l.id
         LIMIT $5",
    )
    .bind(after)
    .bind(&exact)
    .bind(&prefixes)
    .bind(&q.sources)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(|e| {
        tracing::error!(event = "query_labels_failed", error = %crate::error::Error::from(e));
        XrpcError::internal()
    })?;
    let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) == limit;
    let labels: Vec<StoredLabel> = rows
        .into_iter()
        .map(|r| StoredLabel {
            id: r.0,
            label: Label {
                ver: 1,
                src: r.1,
                uri: r.2,
                cid: (!r.3.is_empty()).then_some(r.3),
                val: r.4,
                neg: r.5,
                cts: r.6,
                exp: r.7,
                sig: r.8.try_into().ok(),
            },
            event_id: r.9,
        })
        .collect();
    let cursor = if full {
        labels.last().map(|l| l.id.to_string())
    } else {
        None
    };
    Ok(QueryLabelsPage { labels, cursor })
}

/// A label as `com.atproto.label.defs#label` JSON (`sig` as `$bytes`).
pub fn label_json(label: &Label) -> serde_json::Value {
    use base64::Engine;
    let mut m = serde_json::Map::new();
    m.insert("ver".into(), label.ver.into());
    m.insert("src".into(), label.src.clone().into());
    m.insert("uri".into(), label.uri.clone().into());
    if let Some(cid) = &label.cid {
        m.insert("cid".into(), cid.clone().into());
    }
    m.insert("val".into(), label.val.clone().into());
    if label.neg {
        m.insert("neg".into(), true.into());
    }
    m.insert("cts".into(), label.cts.clone().into());
    if let Some(exp) = &label.exp {
        m.insert("exp".into(), exp.clone().into());
    }
    if let Some(sig) = &label.sig {
        let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(sig);
        m.insert("sig".into(), serde_json::json!({ "$bytes": b64 }));
    }
    serde_json::Value::Object(m)
}

/// The `queryLabels` output body.
pub fn query_labels_json(page: &QueryLabelsPage) -> serde_json::Value {
    let labels: Vec<serde_json::Value> = page.labels.iter().map(|l| label_json(&l.label)).collect();
    let mut body = serde_json::json!({ "labels": labels });
    if let Some(c) = &page.cursor {
        body["cursor"] = c.clone().into();
    }
    body
}
