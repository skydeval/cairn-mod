//! The `verification` table and the verifier's `service_state` keys.
//!
//! - **The rows** are the instance's, Ozone's columns plus `granted_by` and
//!   `acted_via` (null for indexed and imported rows) and `badge` (null for
//!   a stock verification record, the badge id for a badge record; the
//!   collection follows from it). Every time column is
//!   text, as Ozone stores and compares it; `updated_at` is the time cairn
//!   writes the row, RFC 3339 UTC with milliseconds, on every write.
//! - **A grant or a revocation made in cairn** writes its row and a
//!   `config_change` row (`verification_granted`, `verification_revoked`;
//!   `{uri, subject}`) on the acting labeler's chain, in one transaction.
//!   Rows the listener or the reconcile write carry no audit row.
//! - **The keys:** `verification_cursor` (the jetstream `time_us`, a JSON
//!   integer, set when the listener first starts and moved forward only), `verification_write_route` (the write
//!   path last found to work, or not), `verification_reconcile_after` (the
//!   last issuer whose listing a reconcile run completed),
//!   `verification_reconcile` (the last run and the repos it could not
//!   list) and `verification_trust_note` (the operator's note).

use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, QueryBuilder};

use super::record::Fields;
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::txn::{OrderedTx, TxError};
use crate::error::Error;

/// The audit kind of a grant made in cairn.
pub const GRANTED: &str = "verification_granted";
/// The audit kind of a revocation made in cairn.
pub const REVOKED: &str = "verification_revoked";
/// The audit kind of a change to the trust note.
pub const NOTE_CHANGED: &str = "verification_note_changed";

/// `service_state` key: the jetstream cursor.
pub const CURSOR_KEY: &str = "verification_cursor";
/// `service_state` key: the write path's last answer.
pub const ROUTE_KEY: &str = "verification_write_route";
/// `service_state` key: where the next reconcile run starts.
pub const AFTER_KEY: &str = "verification_reconcile_after";
/// `service_state` key: the last reconcile run.
pub const RECONCILE_KEY: &str = "verification_reconcile";
/// `service_state` key: the operator's note on who trusts the verifier.
pub const NOTE_KEY: &str = "verification_trust_note";

/// The database's clock as the rows store a time.
const NOW_TEXT: &str =
    "to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')";

/// The columns of [`Row`], in its order.
const COLUMNS: &str = "v.uri, v.cid, v.issuer, v.subject, v.handle, v.display_name, v.created_at,
                       v.revoke_reason, v.revoked_by, v.revoked_at, v.updated_at, v.granted_by,
                       v.acted_via, v.badge";

/// One `verification` row.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Row {
    /// The record's URI.
    pub uri: String,
    /// The record's CID.
    pub cid: String,
    /// Who issued it (the repo it is in).
    pub issuer: String,
    /// The verified account.
    pub subject: String,
    /// The handle at the time of verifying.
    pub handle: String,
    /// The display name at the time of verifying.
    pub display_name: String,
    /// The record's `createdAt`, verbatim.
    pub created_at: String,
    /// Why it was revoked.
    pub revoke_reason: Option<String>,
    /// Who revoked it.
    pub revoked_by: Option<String>,
    /// When it was revoked.
    pub revoked_at: Option<String>,
    /// When cairn last wrote the row.
    pub updated_at: String,
    /// The member who granted it in cairn.
    pub granted_by: Option<String>,
    /// The labeler the last member to act on it acted on.
    pub acted_via: Option<i64>,
    /// The badge id of a badge record; `None` for a stock verification
    /// record (the default badge).
    pub badge: Option<String>,
}

impl Row {
    /// The badge the row's record awards (the default one for a stock
    /// record).
    pub fn badge_id(&self) -> &str {
        self.badge
            .as_deref()
            .unwrap_or(super::record::DEFAULT_BADGE)
    }
}

fn tx_error(e: TxError) -> Error {
    match e {
        TxError::Db(e) => Error::Database(e),
        TxError::Order(e) => Error::Config(e.to_string()),
    }
}

/// Whether the database refused what the statement would store (SQLSTATE
/// class `22`, a value it cannot hold; `23`, a constraint; `54`, a limit),
/// and not because it is down, busy or in conflict: the same statement
/// would be refused again.
pub(crate) fn refused(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|d| d.code())
        .is_some_and(|c| ["22", "23", "54"].iter().any(|class| c.starts_with(class)))
}

/// Whether `issuer` already validly holds `badge` (`None`: the stock
/// verification) of `subject` in cairn's table: an unrevoked row of that
/// badge whose handle and display name are the subject's current ones.
/// Read per grant item, with no lock.
///
/// # Errors
///
/// A database error.
pub async fn already_verified(
    pool: &PgPool,
    issuer: &str,
    subject: &str,
    handle: &str,
    display_name: &str,
    badge: Option<&str>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM verification v
                        WHERE v.issuer = $1 AND v.subject = $2 AND v.revoked_at IS NULL
                          AND v.handle = $3 AND v.display_name = $4
                          AND coalesce(v.badge, '') = coalesce($5, ''))",
    )
    .bind(issuer)
    .bind(subject)
    .bind(handle)
    .bind(display_name)
    .bind(badge)
    .fetch_one(pool)
    .await
}

/// A grant written at the verifier's repo, to record.
#[derive(Debug, Clone)]
pub struct Granted<'a> {
    /// The record's URI.
    pub uri: &'a str,
    /// Its CID.
    pub cid: &'a str,
    /// The verifier.
    pub issuer: &'a str,
    /// The record's fields.
    pub fields: &'a Fields,
    /// The member.
    pub by: &'a str,
    /// The labeler the member acted on.
    pub acted_via: i64,
}

/// Record a grant: its row (a row the listener wrote first gains the
/// member and the labeler) and its audit row on the acting labeler's
/// chain, in one transaction.
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn record_grant(pool: &PgPool, g: &Granted<'_>) -> Result<Row, Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    let row: Row = sqlx::query_as(&format!(
        "INSERT INTO verification AS v (uri, cid, issuer, subject, handle, display_name, created_at,
                                        updated_at, granted_by, acted_via, badge)
         VALUES ($1, $2, $3, $4, $5, $6, $7, {NOW_TEXT}, $8, $9, $10)
         ON CONFLICT (uri) DO UPDATE
           SET granted_by = coalesce(v.granted_by, EXCLUDED.granted_by),
               acted_via = EXCLUDED.acted_via, updated_at = EXCLUDED.updated_at
         RETURNING {COLUMNS}"
    ))
    .bind(g.uri)
    .bind(g.cid)
    .bind(g.issuer)
    .bind(&g.fields.subject)
    .bind(&g.fields.handle)
    .bind(&g.fields.display_name)
    .bind(&g.fields.created_at)
    .bind(g.by)
    .bind(g.acted_via)
    .bind(&g.fields.badge)
    .fetch_one(&mut *conn)
    .await?;
    let mut body = json!({"uri": g.uri, "subject": g.fields.subject});
    if let Some(b) = &g.fields.badge {
        body["badge"] = json!(b);
    }
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(g.acted_via),
            actor: g.by.to_owned(),
            kind: GRANTED.to_owned(),
            body,
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(row)
}

/// Record a revocation made in cairn: the row marked revoked by `by` (when
/// it is held and not revoked yet; the latest acting labeler on it) and the
/// audit row on `acted_via`'s chain, in one transaction.
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn record_revocation(
    pool: &PgPool,
    uri: &str,
    by: &str,
    reason: Option<&str>,
    acted_via: i64,
) -> Result<(), Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    let marked: Option<String> = sqlx::query_scalar(&format!(
        "UPDATE verification SET revoked_at = {NOW_TEXT}, updated_at = {NOW_TEXT},
                                 revoked_by = $2, revoke_reason = $3, acted_via = $4
         WHERE uri = $1 AND revoked_at IS NULL
         RETURNING subject"
    ))
    .bind(uri)
    .bind(by)
    .bind(reason)
    .bind(acted_via)
    .fetch_optional(&mut *conn)
    .await?;
    let subject = match marked {
        Some(s) => Some(s),
        None => {
            sqlx::query_scalar("SELECT subject FROM verification WHERE uri = $1")
                .bind(uri)
                .fetch_optional(&mut *conn)
                .await?
        }
    };
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(acted_via),
            actor: by.to_owned(),
            kind: REVOKED.to_owned(),
            body: json!({"uri": uri, "subject": subject}),
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(())
}

/// An indexed record (the listener's create, the reconcile's addition):
/// inserted unless a row with its URI exists. Whether it was inserted.
///
/// # Errors
///
/// A database error.
pub async fn insert_indexed(
    pool: &PgPool,
    uri: &str,
    cid: &str,
    issuer: &str,
    f: &Fields,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(&format!(
        "INSERT INTO verification (uri, cid, issuer, subject, handle, display_name, created_at,
                                   updated_at, badge)
         VALUES ($1, $2, $3, $4, $5, $6, $7, {NOW_TEXT}, $8)
         ON CONFLICT (uri) DO NOTHING"
    ))
    .bind(uri)
    .bind(cid)
    .bind(issuer)
    .bind(&f.subject)
    .bind(&f.handle)
    .bind(&f.display_name)
    .bind(&f.created_at)
    .bind(&f.badge)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// A record gone from its repo (a delete frame, or the reconcile not
/// finding it): the row marked revoked unless it already is, `revoked_by`
/// the record's DID (only its issuer can delete it), at the time cairn
/// processes it, with no reason. Whether a row changed.
///
/// # Errors
///
/// A database error.
pub async fn revoke_indexed(pool: &PgPool, uri: &str, by: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(&format!(
        "UPDATE verification SET revoked_at = {NOW_TEXT}, updated_at = {NOW_TEXT},
                                 revoked_by = $2, revoke_reason = NULL
         WHERE uri = $1 AND revoked_at IS NULL"
    ))
    .bind(uri)
    .bind(by)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The URIs of `issuer`'s unrevoked rows.
///
/// # Errors
///
/// A database error.
pub async fn unrevoked_of(pool: &PgPool, issuer: &str) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT uri FROM verification WHERE issuer = $1 AND revoked_at IS NULL")
        .bind(issuer)
        .fetch_all(pool)
        .await
}

/// Up to `limit` issuers holding at least one row, in `issuer` order after
/// `after` (`""`: from the start): a loose index scan, one probe of
/// `verification_issuer_idx` per issuer however many rows it has.
///
/// # Errors
///
/// A database error.
pub async fn issuers_after(
    pool: &PgPool,
    after: &str,
    limit: i64,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH RECURSIVE t(issuer) AS (
             (SELECT va.issuer FROM verification va WHERE va.issuer > $1
              ORDER BY va.issuer LIMIT 1)
             UNION ALL
             SELECT (SELECT vr.issuer FROM verification vr WHERE vr.issuer > t.issuer
                     ORDER BY vr.issuer LIMIT 1)
             FROM t WHERE t.issuer IS NOT NULL)
         SELECT issuer FROM t WHERE issuer IS NOT NULL LIMIT $2",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// How many issuers hold a row, counted up to `cap` (the loose index scan).
///
/// # Errors
///
/// A database error.
pub async fn issuer_count(pool: &PgPool, cap: i64) -> Result<i64, sqlx::Error> {
    Ok(i64::try_from(issuers_after(pool, "", cap).await?.len()).unwrap_or(cap))
}

/// `listVerifications`' filters.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Only these issuers.
    pub issuers: Vec<String>,
    /// Only these subjects.
    pub subjects: Vec<String>,
    /// `createdAt >=` this (text, as Ozone compares).
    pub created_after: Option<String>,
    /// `createdAt <=` this.
    pub created_before: Option<String>,
    /// Revoked (`Some(true)`), not revoked, or both.
    pub is_revoked: Option<bool>,
    /// Only rows acted on through this labeler (cairn's UI).
    pub acted_via: Option<i64>,
    /// Only stock verification records (Ozone's wire, which carries no
    /// badge).
    pub stock_only: bool,
    /// Only rows of this badge id (`verified` is the stock records).
    pub badge: Option<String>,
    /// Oldest first (Ozone's `sortDirection: asc`).
    pub ascending: bool,
    /// After this row: `(createdAt, uri)`.
    pub after: Option<(String, String)>,
    /// The page size.
    pub limit: i64,
}

/// A page of rows in `(created_at, uri)` order, and the next page's cursor
/// position (the last row's) when the page is full.
///
/// # Errors
///
/// A database error.
pub async fn list(
    pool: &PgPool,
    f: &Filter,
) -> Result<(Vec<Row>, Option<(String, String)>), sqlx::Error> {
    let mut q: QueryBuilder<Postgres> =
        QueryBuilder::new(format!("SELECT {COLUMNS} FROM verification v WHERE true"));
    if !f.issuers.is_empty() {
        q.push(" AND v.issuer = ANY(")
            .push_bind(f.issuers.clone())
            .push(")");
    }
    if !f.subjects.is_empty() {
        q.push(" AND v.subject = ANY(")
            .push_bind(f.subjects.clone())
            .push(")");
    }
    match f.is_revoked {
        Some(true) => {
            q.push(" AND v.revoked_at IS NOT NULL");
        }
        Some(false) => {
            q.push(" AND v.revoked_at IS NULL");
        }
        None => {}
    }
    if let Some(a) = &f.created_after {
        q.push(" AND v.created_at >= ").push_bind(a.clone());
    }
    if let Some(b) = &f.created_before {
        q.push(" AND v.created_at <= ").push_bind(b.clone());
    }
    if let Some(l) = f.acted_via {
        q.push(" AND v.acted_via = ").push_bind(l);
    }
    if f.stock_only {
        q.push(" AND v.badge IS NULL");
    }
    if let Some(b) = &f.badge {
        if b == super::record::DEFAULT_BADGE {
            q.push(" AND v.badge IS NULL");
        } else {
            q.push(" AND v.badge = ").push_bind(b.clone());
        }
    }
    let dir = if f.ascending { "ASC" } else { "DESC" };
    if let Some((c, u)) = &f.after {
        q.push(if f.ascending {
            " AND (v.created_at, v.uri) > ("
        } else {
            " AND (v.created_at, v.uri) < ("
        })
        .push_bind(c.clone())
        .push(", ")
        .push_bind(u.clone())
        .push(")");
    }
    q.push(format!(" ORDER BY v.created_at {dir}, v.uri {dir} LIMIT "))
        .push_bind(f.limit);
    let rows = q.build_query_as::<Row>().fetch_all(pool).await?;
    let next = (i64::try_from(rows.len()).unwrap_or(0) == f.limit)
        .then(|| rows.last().map(|r| (r.created_at.clone(), r.uri.clone())))
        .flatten();
    Ok((rows, next))
}

/// One row by its URI.
///
/// # Errors
///
/// A database error.
pub async fn by_uri(pool: &PgPool, uri: &str) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM verification v WHERE v.uri = $1"
    ))
    .bind(uri)
    .fetch_optional(pool)
    .await
}

/// A `service_state` value.
///
/// # Errors
///
/// A database error.
pub async fn state(pool: &PgPool, key: &str) -> Result<Option<Value>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
}

/// Set a `service_state` value.
///
/// # Errors
///
/// A database error.
pub async fn set_state(pool: &PgPool, key: &str, value: &Value) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(key)
    .bind(value)
    .execute(pool)
    .await
    .map(|_| ())
}

/// The stored jetstream cursor.
///
/// # Errors
///
/// A database error.
pub async fn cursor(pool: &PgPool) -> Result<Option<i64>, sqlx::Error> {
    Ok(state(pool, CURSOR_KEY).await?.and_then(|v| v.as_i64()))
}

/// The stored jetstream cursor, `start` stored as it first when there is
/// none.
///
/// # Errors
///
/// A database error.
pub async fn cursor_or_start(pool: &PgPool, start: i64) -> Result<i64, sqlx::Error> {
    if let Some(c) = cursor(pool).await? {
        return Ok(c);
    }
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
         WHERE jsonb_typeof(service_state.value) <> 'number'",
    )
    .bind(CURSOR_KEY)
    .bind(json!(start))
    .execute(pool)
    .await?;
    // Another cairn may have stored one first: its position is the one kept.
    Ok(cursor(pool).await?.unwrap_or(start))
}

/// Move the jetstream cursor to `time_us`, never back.
///
/// # Errors
///
/// A database error.
pub async fn advance_cursor(pool: &PgPool, time_us: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
         WHERE jsonb_typeof(service_state.value) <> 'number'
            OR (service_state.value #>> '{}')::numeric < (EXCLUDED.value #>> '{}')::numeric",
    )
    .bind(CURSOR_KEY)
    .bind(json!(time_us))
    .execute(pool)
    .await
    .map(|_| ())
}

/// The operator's trust note (empty when none).
///
/// # Errors
///
/// A database error.
pub async fn trust_note(pool: &PgPool) -> Result<String, sqlx::Error> {
    Ok(state(pool, NOTE_KEY)
        .await?
        .and_then(|v| v["note"].as_str().map(str::to_owned))
        .unwrap_or_default())
}

/// Replace the trust note, with its audit row (instance-wide).
///
/// # Errors
///
/// A database error; nothing was written.
pub async fn set_trust_note(pool: &PgPool, by: &str, note: &str) -> Result<(), Error> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await.map_err(tx_error)?;
    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
    )
    .bind(NOTE_KEY)
    .bind(json!({"note": note}))
    .execute(&mut *conn)
    .await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: None,
            actor: by.to_owned(),
            kind: NOTE_CHANGED.to_owned(),
            body: json!({"note": note}),
        },
    )
    .await
    .map_err(tx_error)?;
    tx.commit().await?;
    Ok(())
}
