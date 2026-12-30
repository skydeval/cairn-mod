//! The `label` table: emission and negation inside an
//! event transaction, the active-label predicate, and `queryLabels`.
//!
//! **Only here.** Every label row is inserted by `insert`, which is private
//! to this module and refuses unless the transaction holds the chain-tip
//! lock, so label ids become visible in id order (the commit-order
//! invariant). The entry points are [`emit_for_event`] (an event's labels,
//! after [`crate::model::events::write_event`]) and [`negate_active`] (for
//! the negation release).
//!
//! **Active.** A value on a subject is active at a `(src, uri, cid, val)`
//! when the latest row for that key is not a negation and its `exp`, if any,
//! is later than now on the database clock. Inside
//! an event transaction "now" is the event's `created_at`; a read outside one
//! uses `clock_timestamp()`.
//!
//! **Times.** A label's `cts` is the event's `created_at` and its `exp`
//! `created_at + durationInHours`, both as RFC 3339 UTC with milliseconds,
//! stored as the exact signed strings.

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use sqlx::PgConnection;

use super::identity::Labelers;
use super::{Label, LabelSignError, sign_label};
use crate::auth::key::SigningKey;
use crate::db::txn::{LockOrderError, OrderedTx, TxError};
use crate::error::XrpcError;
use crate::model::events::{Event, EventType, Written};
use crate::model::label_values::{SUSPEND, TAKEDOWN};
use crate::model::labeler::keyring::{Blocked, KeyRing};
use crate::model::subject::Enforceable;

/// One labeler's signer: its DID (`src`) and `#atproto_label` key. The write
/// entry points take every labeler and route each label to its subject's
/// ([`super::identity::kind_for_uri`]).
#[derive(Debug, Clone, Copy)]
pub struct Labeler<'a> {
    /// The labeler's DID, every one of its labels' `src`.
    pub src: &'a str,
    /// The label key.
    pub key: &'a SigningKey,
    /// The key ring, when attached: its key for `src`
    /// signs, and its verdict refuses a write while `src` cannot sign.
    pub ring: Option<&'a KeyRing>,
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
    /// The acting labeler has no identity for the subject.
    #[error(transparent)]
    Route(#[from] super::identity::RouteError),
    /// The labeler is unable to sign: nothing is written.
    #[error("the labeler {did} is unable to sign: {}", blocked.why())]
    Unable {
        /// The labeler's DID.
        did: String,
        /// Why.
        blocked: Blocked,
    },
    /// An Umbrae labeler's label was refused (an unknown audience), or its
    /// record failed its check: nothing is written.
    #[error("{0}")]
    Refused(XrpcError),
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
    /// The row id: an internal key, never served by a label endpoint.
    pub id: i64,
    /// Its position in its labeler's (`label.src`'s) gap-free sequence: the
    /// `subscribeLabels` seq and `queryLabels` cursor.
    pub seq: i64,
    /// The signed label.
    pub label: Label,
    /// The event that wrote it.
    pub event_id: Option<i64>,
}

/// The label time format: RFC 3339 UTC with milliseconds.
pub fn label_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// SQL: the label column `col` (`exp`) as a time. A year past 9999, which
/// cairn once signed and an Ozone import may bring, is written `+NNNNN-…`:
/// Postgres does not read it, and it counts as never reached.
pub fn exp_time_sql(col: &str) -> String {
    format!("(CASE WHEN {col} LIKE '+%' THEN 'infinity' ELSE {col} END)::timestamptz")
}

/// The one insert into `label`.
pub(super) async fn insert(
    tx: &mut OrderedTx,
    labeler: Labeler<'_>,
    mut label: Label,
    event_id: Option<i64>,
) -> Result<StoredLabel, LabelError> {
    let conn = tx.after_chain_tip()?;
    // The ring's verdict, under the chain-tip lock: an
    // identity unable to sign writes nothing.
    let ring_key = match labeler.ring.map(|r| r.signer(labeler.src)) {
        Some(Err(blocked)) => {
            return Err(LabelError::Unable {
                did: labeler.src.to_owned(),
                blocked,
            });
        }
        Some(Ok(k)) => k,
        None => None,
    };
    let key = ring_key.as_deref().unwrap_or(labeler.key);
    label.src = labeler.src.to_owned();
    label.ver = 1;
    let sig = sign_label(key, &label)?;
    label.sig = Some(sig);
    // `seq`: one more than the labeler's highest (1 for its first label).
    // The chain-tip lock serializes every insert, so no two take the same
    // number and a rolled-back insert leaves no gap.
    let (id, seq): (i64, i64) = sqlx::query_as(
        "INSERT INTO label (src, seq, uri, cid, val, neg, cts, exp, sig, event_id)
         VALUES ($1, (SELECT coalesce(max(seq), 0) + 1 FROM label WHERE src = $1),
                 $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id, seq",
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
    // Delivered at commit, to the sequencer: `<seq> <src>`, enough
    // to route it to its labeler's consumers.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(super::sequencer::CHANNEL)
        .bind(format!("{seq} {}", label.src))
        .execute(&mut *conn)
        .await?;
    Ok(StoredLabel {
        id,
        seq,
        label,
        event_id,
    })
}

/// Write one labels-only label: `val` on `uri` with no
/// `cid` and no `exp` (a labels-only label never carries one), stamped
/// `now`, negating when `neg`, signed and sequenced by `labeler`. No event
/// wrote it. The transaction must hold the chain-tip lock (the insert
/// comes after it, so the commit-order invariant holds).
///
/// # Errors
///
/// The chain-tip lock is not held; the labeler is unable to sign; a signing
/// or database error.
pub(super) async fn write_plain(
    tx: &mut OrderedTx,
    labeler: Labeler<'_>,
    uri: &str,
    val: &str,
    neg: bool,
    now: DateTime<Utc>,
) -> Result<StoredLabel, LabelError> {
    let label = Label {
        ver: 1,
        src: String::new(),
        uri: uri.to_owned(),
        cid: None,
        val: val.to_owned(),
        neg,
        cts: label_time(now),
        exp: None,
        sig: None,
    };
    insert(tx, labeler, label, None).await
}

/// The active `(cid, val)` pairs on `uri` among `vals` (all values when
/// `vals` is empty), judged at `now` (or the database clock when `None`).
/// `cid` is `None` for a label without one. `src` is `uri`'s labeler's DID
/// ([`Labelers::did_for_uri`] or
/// [`super::identity::labeler_did`]); the other labeler holds no row on it.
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
    let key = super::keys::key_sql("", src, uri);
    let rows: Vec<(String, String)> = key
        .bind(
            sqlx::query_as(&format!(
                "SELECT cid, val FROM (
                     SELECT DISTINCT ON (cid, val) cid, val, neg, exp
                     FROM label
                     WHERE (cardinality($1::text[]) = 0 OR val = ANY($1)) AND {}
                     ORDER BY cid, val, id DESC
                 ) latest
                 WHERE NOT neg
                   AND (exp IS NULL OR {} > coalesce($2, clock_timestamp()))
                 ORDER BY val, cid",
                key.render(3),
                exp_time_sql("exp")
            ))
            .bind(&vals)
            .bind(now),
        )
        .fetch_all(conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(cid, val)| ((!cid.is_empty()).then_some(cid), val))
        .collect())
}

/// One `(cid, val)` of a subject's current label state: its latest row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentLabel {
    /// The CID it pins, if any.
    pub cid: Option<String>,
    /// The value.
    pub val: String,
    /// The latest row is a negation.
    pub neg: bool,
    /// The latest row's `cts`, as signed.
    pub cts: String,
    /// The latest row's `exp`, as signed.
    pub exp: Option<String>,
    /// Not negated and not expired, on the database clock now.
    pub active: bool,
}

/// `uri`'s current label state on the labeler `src`: the latest row per
/// `(cid, val)`, active or not, with `exp`, by value then CID. `src` is
/// `uri`'s labeler's DID.
///
/// # Errors
///
/// A database error.
pub async fn current_labels(
    conn: &mut PgConnection,
    src: &str,
    uri: &str,
) -> Result<Vec<CurrentLabel>, sqlx::Error> {
    let key = super::keys::key_sql("", src, uri);
    let rows: Vec<(String, String, bool, String, Option<String>, bool)> = key
        .bind(sqlx::query_as(&format!(
            "SELECT cid, val, neg, cts, exp,
                    NOT neg AND (exp IS NULL OR {} > clock_timestamp())
             FROM (
                 SELECT DISTINCT ON (cid, val) cid, val, neg, cts, exp
                 FROM label
                 WHERE {}
                 ORDER BY cid, val, id DESC
             ) latest
             ORDER BY val, cid",
            exp_time_sql("exp"),
            key.render(1)
        )))
        .fetch_all(conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(cid, val, neg, cts, exp, active)| CurrentLabel {
            cid: (!cid.is_empty()).then_some(cid),
            val,
            neg,
            cts,
            exp,
            active,
        })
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

/// Negate every active row of each of `vals` on `uri`, each at its own CID,
/// stamped `cts`, on labeler `labeler_id`'s identity for `uri`
/// (the rows it negates are that identity's, since every row
/// has the acting labeler's identity for its subject as `src`). Returns the
/// negation rows written (none when nothing was active). The transaction
/// must hold the chain-tip lock.
///
/// # Errors
///
/// The chain-tip lock is not held; the labeler has no identity for `uri`; a
/// signing or database error.
pub async fn negate_active(
    tx: &mut OrderedTx,
    labelers: &Labelers,
    labeler_id: i64,
    uri: &str,
    vals: &[&str],
    now: DateTime<Utc>,
    event_id: Option<i64>,
) -> Result<Vec<StoredLabel>, LabelError> {
    let identity = labelers.route_uri(labeler_id, uri)?;
    negate_on(tx, identity.labeler(), uri, vals, now, event_id).await
}

async fn negate_on(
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
///   positive duration is given (0 is permanent), with no
///   `cid` and no `exp`; a record gets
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
/// negations of a reversal are the caller's choice of not
/// calling this for a reversal.
///
/// Every label is signed and sequenced by the event's labeler's identity for
/// the subject (the routing function): its kryphocron twin for a
/// `tools.kryphocron.*` record, its public identity for any other record and
/// every account. A blob is never a label subject: a label event naming
/// blobs labels the record, so it routes with the record.
///
/// An Umbrae labeler's labels are its own records instead
/// ([`emit_for_event_to`]); none is written here.
///
/// # Errors
///
/// The chain-tip lock is not held; the labeler has no identity for the
/// subject; a signing or database error.
pub async fn emit_for_event(
    tx: &mut OrderedTx,
    labelers: &Labelers,
    ev: &Event,
    written: &Written,
) -> Result<Vec<StoredLabel>, LabelError> {
    emit_for_event_to(tx, labelers, ev, written, None).await
}

/// [`emit_for_event`] with the audience the event's labels are restricted
/// to (`Intake::emit` passes [`crate::intake::emit::EmitOptions::audience`];
/// every other caller none). An Umbrae labeler's event writes its labels as
/// its own records, never into `label`, unsigned and unsequenced; an audience
/// on any other labeler's event is refused.
///
/// # Errors
///
/// As [`emit_for_event`]; an unknown audience, or an audience on a public
/// labeler's event.
pub async fn emit_for_event_to(
    tx: &mut OrderedTx,
    labelers: &Labelers,
    ev: &Event,
    written: &Written,
    audience: Option<&str>,
) -> Result<Vec<StoredLabel>, LabelError> {
    tx.after_chain_tip()?;
    if let Some(id) = labelers.umbrae_id(ev.labeler_id) {
        crate::model::labeler::umbrae_gate::emit_labels(tx, &id, ev, written, audience).await?;
        return Ok(Vec::new());
    }
    if audience.is_some() {
        return Err(LabelError::Refused(
            crate::model::labeler::umbrae_gate::audience_not_umbrae(),
        ));
    }
    // A message is no label subject (its label events are refused before
    // here); a conversation labels its DID.
    let Some(uri) = ev.subject.label_target() else {
        return Ok(Vec::new());
    };
    let identity = labelers.route(ev.labeler_id, &ev.subject)?;
    let labeler = identity.labeler();
    let now = written.created_at;
    let enforceable = ev.subject.enforceable();
    let cid = match &enforceable {
        Some(Enforceable::Record { .. }) => ev.subject_cid.clone(),
        Some(Enforceable::Account { .. }) | None => None,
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
        // A conversation's takedown and its reversal write no label.
        EventType::Takedown => {
            // `durationInHours` 0 is permanent: `!takedown`.
            let val = match &enforceable {
                None => return Ok(out),
                Some(Enforceable::Account { .. }) if ev.timed_hours().is_some() => SUSPEND,
                Some(Enforceable::Account { .. } | Enforceable::Record { .. }) => TAKEDOWN,
            };
            out.push(insert(tx, labeler, new(val, cid, None), id).await?);
        }
        EventType::ReverseTakedown => {
            let vals: &[&str] = match &enforceable {
                None => return Ok(out),
                Some(Enforceable::Record { .. }) => &[TAKEDOWN],
                Some(Enforceable::Account { .. }) => &[TAKEDOWN, SUSPEND],
            };
            out.extend(negate_on(tx, labeler, &uri, vals, now, id).await?);
        }
        EventType::Label => {
            let exp = ev
                .timed_hours()
                .map(|h| label_time(now + TimeDelta::hours(i64::from(h))));
            for val in &ev.create_label_vals {
                out.push(insert(tx, labeler, new(val, cid.clone(), exp.clone()), id).await?);
            }
            for val in &ev.negate_label_vals {
                let negated = negate_on(tx, labeler, &uri, &[val.as_str()], now, id).await?;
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
    /// The last `seq` of the previous page.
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
    /// The latest row per `(src, uri, cid, val)` matching, in `seq` order.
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

/// The columns of a full label row, in [`from_row`]'s order.
pub(super) type LabelRow = (
    i64,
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

/// A [`StoredLabel`] from `id, seq, src, uri, cid, val, neg, cts, exp, sig,
/// event_id`.
pub(super) fn from_row(r: LabelRow) -> StoredLabel {
    StoredLabel {
        id: r.0,
        seq: r.1,
        label: Label {
            ver: 1,
            src: r.2,
            uri: r.3,
            cid: (!r.4.is_empty()).then_some(r.4),
            val: r.5,
            neg: r.6,
            cts: r.7,
            exp: r.8,
            sig: r.9.try_into().ok(),
        },
        event_id: r.10,
    }
}

/// `com.atproto.label.queryLabels` of **one labeler**, `src`
/// (the request origin's): the latest row per `(src, uri, cid, val)`
/// of that labeler whose URI matches a pattern, negations and expired labels
/// included (a consumer needs them to drop what it holds), in `seq` order. A
/// `sources` list only narrows: naming the other labeler returns nothing. A
/// pattern is an exact URI or DID, or ends in a single `*`, which matches
/// any URI with the prefix before it. The cursor is the labeler's `seq`.
///
/// # Errors
///
/// `400 InvalidRequest` for no patterns, a `*` anywhere but the end, a
/// limit outside 1..=250 or a bad cursor; a database error as
/// `500`.
pub async fn query_labels(
    conn: &mut PgConnection,
    src: &str,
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
    // The URI arms are built only when their list is non-empty; the page is
    // served by `(src, seq)` in stream order, the arms filtering it.
    let mut qb: sqlx::QueryBuilder<sqlx::Postgres> = sqlx::QueryBuilder::new(
        "SELECT l.id, l.seq, l.src, l.uri, l.cid, l.val, l.neg, l.cts, l.exp, l.sig, l.event_id
         FROM label l
         WHERE l.src = ",
    );
    qb.push_bind(src)
        .push(" AND l.seq > ")
        .push_bind(after)
        .push(" AND (");
    if !exact.is_empty() {
        qb.push("(");
        super::keys::push_uri_any(&mut qb, "l", &exact);
        qb.push(")");
    }
    if !prefixes.is_empty() {
        if !exact.is_empty() {
            qb.push(" OR ");
        }
        qb.push("l.uri LIKE ANY(").push_bind(prefixes).push(")");
    }
    qb.push(") AND (cardinality(")
        .push_bind(q.sources.clone())
        .push("::text[]) = 0 OR l.src = ANY(")
        .push_bind(q.sources.clone())
        .push(")) AND NOT EXISTS (SELECT 1 FROM label n WHERE ")
        .push(super::keys::LATEST_JOIN_SQL)
        .push(" AND n.id > l.id) ORDER BY l.seq LIMIT ")
        .push_bind(limit);
    let rows: Vec<LabelRow> = qb.build_query_as().fetch_all(conn).await.map_err(|e| {
        tracing::error!(event = "query_labels_failed", error = %crate::error::Error::from(e));
        XrpcError::internal()
    })?;
    let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) == limit;
    let labels: Vec<StoredLabel> = rows.into_iter().map(from_row).collect();
    let cursor = if full {
        labels.last().map(|l| l.seq.to_string())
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

/// One historical label row the import writes: its kept id (also its
/// `seq`), the signed label exactly as stored, and the event matched to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedLabel {
    /// The source's id, kept as `id` and `seq`.
    pub id: i64,
    /// The label, `sig` set (the source's, or the re-sign's).
    pub label: Label,
    /// `signed_by_key`.
    pub signed_by_key: Option<i64>,
    /// The matched event.
    pub event_id: Option<i64>,
}

/// The columns of the import's `COPY label`, in [`copy_imported`]'s order.
pub(crate) const IMPORTED_LABEL_COLUMNS: &[&str] = &[
    "id",
    "seq",
    "src",
    "uri",
    "cid",
    "val",
    "neg",
    "cts",
    "exp",
    "sig",
    "signed_by_key",
    "event_id",
];

/// Encode a batch of historical label rows into one `COPY label` stream and
/// send it through the chain-tip proof: no signing (the caller re-signed what
/// needed it), no `NOTIFY`, the given ids and `seq`s.
///
/// # Errors
///
/// A row has no signature (a caller's bug: the import signs every row), or
/// a database error.
pub(crate) async fn copy_imported(
    held: &mut crate::db::txn::ChainTipConn<'_>,
    rows: &[ImportedLabel],
) -> Result<u64, LabelError> {
    use crate::db::copy::{Batch, Field as F};
    let mut batch = Batch::new(IMPORTED_LABEL_COLUMNS.len());
    for r in rows {
        let sig = r.label.sig.ok_or(LabelSignError::Unsigned)?;
        batch.push(&[
            F::Int8(r.id),
            F::Int8(r.id),
            F::Text(r.label.src.clone()),
            F::Text(r.label.uri.clone()),
            F::Text(r.label.cid.clone().unwrap_or_default()),
            F::Text(r.label.val.clone()),
            F::Bool(r.label.neg),
            F::Text(r.label.cts.clone()),
            F::text_opt(r.label.exp.clone()),
            F::Bytes(sig.to_vec()),
            F::int8_opt(r.signed_by_key),
            F::int8_opt(r.event_id),
        ]);
    }
    Ok(crate::db::copy::copy_in(held.conn(), "label", IMPORTED_LABEL_COLUMNS, batch).await?)
}
