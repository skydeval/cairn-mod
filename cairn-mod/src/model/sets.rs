//! Named value sets, ported from
//! Ozone's set service. CRUD only: no server path reads set values.
//!
//! Every lookup by name and its write run in one transaction that locks the
//! set row `FOR UPDATE`, so a concurrent `deleteSet` cannot turn `addValues`
//! into a foreign-key error. Cursors are cairn's opaque strings, base64url
//! of `<sort value>\0<id>`, so pages never skip or repeat. Times are the
//! database clock. Writes are not audit-chained; each logs `event =
//! "set_changed"` with the caller's DID.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder};

use crate::error::{Error, XrpcError};
use crate::xrpc::compat::time;

/// A set with its live size.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SetRow {
    /// The row id.
    pub id: i32,
    /// The name.
    pub name: String,
    /// The description.
    pub description: Option<String>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
    /// The number of values.
    pub set_size: i64,
}

const SET_COLUMNS: &str = "s.id, s.name, s.description, s.created_at, s.updated_at, \
     (SELECT count(*) FROM set_value v WHERE v.set_id = s.id) AS set_size";

/// `tools.ozone.set.defs#setView` (`description` omitted when empty).
pub fn set_view(s: &SetRow) -> Value {
    let mut v = json!({
        "name": s.name,
        "setSize": s.set_size,
        "createdAt": time(s.created_at),
        "updatedAt": time(s.updated_at),
    });
    if let Some(d) = s.description.as_deref().filter(|d| !d.is_empty()) {
        v["description"] = d.into();
    }
    v
}

fn set_not_found() -> XrpcError {
    XrpcError::bad_request("SetNotFound", "Set not found")
}

fn bad_cursor() -> XrpcError {
    XrpcError::invalid_request("Malformed cursor")
}

/// An opaque cursor for `(sort value, id)`.
pub fn pack_cursor(value: &str, id: i64) -> String {
    URL_SAFE_NO_PAD.encode(format!("{value}\0{id}"))
}

/// The parts of an opaque cursor.
///
/// # Errors
///
/// `400 InvalidRequest` ("Malformed cursor").
pub fn unpack_cursor(c: &str) -> Result<(String, i64), XrpcError> {
    let raw = URL_SAFE_NO_PAD.decode(c).map_err(|_| bad_cursor())?;
    let text = String::from_utf8(raw).map_err(|_| bad_cursor())?;
    let (v, id) = text.rsplit_once('\0').ok_or_else(bad_cursor)?;
    Ok((v.to_owned(), id.parse().map_err(|_| bad_cursor())?))
}

fn micros_of(s: &str) -> Result<DateTime<Utc>, XrpcError> {
    s.parse::<i64>()
        .ok()
        .and_then(DateTime::from_timestamp_micros)
        .ok_or_else(bad_cursor)
}

fn like_prefix(p: &str) -> String {
    format!(
        "{}%",
        p.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

async fn now(conn: &mut PgConnection) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(conn)
        .await
}

async fn locked(
    conn: &mut PgConnection,
    labeler_id: i64,
    name: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM set_detail WHERE labeler_id = $2 AND name = $1 FOR UPDATE")
        .bind(name)
        .bind(labeler_id)
        .fetch_optional(conn)
        .await
}

/// One set of labeler `labeler_id` by name, with its size (sets are
/// per labeler).
///
/// # Errors
///
/// A database error.
pub async fn get(
    conn: &mut PgConnection,
    labeler_id: i64,
    name: &str,
) -> Result<Option<SetRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {SET_COLUMNS} FROM set_detail s WHERE s.labeler_id = $2 AND s.name = $1"
    ))
    .bind(name)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await
}

/// The sort of `querySets`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    /// By name.
    Name,
    /// By creation.
    CreatedAt,
    /// By last change.
    UpdatedAt,
}

impl SortBy {
    /// Parse the lexicon value.
    pub fn parse(s: Option<&str>) -> Result<Self, XrpcError> {
        match s {
            None | Some("name") => Ok(Self::Name),
            Some("createdAt") => Ok(Self::CreatedAt),
            Some("updatedAt") => Ok(Self::UpdatedAt),
            Some(_) => Err(XrpcError::invalid_request(
                "sortBy must be name, createdAt or updatedAt",
            )),
        }
    }

    fn column(self) -> &'static str {
        match self {
            Self::Name => "s.name",
            Self::CreatedAt => "s.created_at",
            Self::UpdatedAt => "s.updated_at",
        }
    }
}

/// `querySets` over labeler `labeler_id`'s sets: a page and the next cursor
/// (whenever the page is non-empty).
///
/// # Errors
///
/// `400 InvalidRequest` (a malformed cursor); a database error.
pub async fn query(
    pool: &PgPool,
    labeler_id: i64,
    limit: i64,
    cursor: Option<&str>,
    name_prefix: Option<&str>,
    sort: SortBy,
    asc: bool,
) -> Result<(Vec<SetRow>, Option<String>), Error> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {SET_COLUMNS} FROM set_detail s WHERE s.labeler_id = "
    ));
    qb.push_bind(labeler_id);
    if let Some(p) = name_prefix.filter(|p| !p.is_empty()) {
        qb.push(" AND s.name LIKE ").push_bind(like_prefix(p));
    }
    let col = sort.column();
    let (cmp, dir) = if asc { (">", "ASC") } else { ("<", "DESC") };
    if let Some(c) = cursor.filter(|c| !c.is_empty()) {
        let (v, id) = unpack_cursor(c)?;
        let id = i32::try_from(id).map_err(|_| bad_cursor())?;
        qb.push(format!(" AND ({col}, s.id) {cmp} ("));
        match sort {
            SortBy::Name => qb.push_bind(v),
            _ => qb.push_bind(micros_of(&v)?),
        };
        qb.push(", ").push_bind(id).push(")");
    }
    qb.push(format!(" ORDER BY {col} {dir}, s.id {dir} LIMIT "))
        .push_bind(limit);
    let rows: Vec<SetRow> = qb.build_query_as().fetch_all(pool).await?;
    let next = rows.last().map(|r| {
        let v = match sort {
            SortBy::Name => r.name.clone(),
            SortBy::CreatedAt => r.created_at.timestamp_micros().to_string(),
            SortBy::UpdatedAt => r.updated_at.timestamp_micros().to_string(),
        };
        pack_cursor(&v, i64::from(r.id))
    });
    Ok((rows, next))
}

/// `getValues`: the set, a page of its values in insertion order, and the
/// next cursor.
///
/// # Errors
///
/// `400 SetNotFound`, `400 InvalidRequest`; a database error.
pub async fn values(
    pool: &PgPool,
    labeler_id: i64,
    name: &str,
    limit: i64,
    cursor: Option<&str>,
) -> Result<(SetRow, Vec<String>, Option<String>), Error> {
    let mut conn = pool.acquire().await?;
    let set = get(&mut conn, labeler_id, name)
        .await?
        .ok_or_else(set_not_found)?;
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new("SELECT value, created_at, id FROM set_value WHERE set_id = ");
    qb.push_bind(set.id);
    if let Some(c) = cursor.filter(|c| !c.is_empty()) {
        let (t, id) = unpack_cursor(c)?;
        qb.push(" AND (created_at, id) > (")
            .push_bind(micros_of(&t)?)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(" ORDER BY created_at, id LIMIT ").push_bind(limit);
    let rows: Vec<(String, DateTime<Utc>, i64)> = qb.build_query_as().fetch_all(&mut *conn).await?;
    let next = rows
        .last()
        .map(|(_, t, id)| pack_cursor(&t.timestamp_micros().to_string(), *id));
    Ok((set, rows.into_iter().map(|(v, _, _)| v).collect(), next))
}

/// `upsertSet`: insert, or on an existing name bump `updated_at` and, when
/// `description` is given (`""` included), replace it. No rename.
///
/// # Errors
///
/// A database error.
pub async fn upsert(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    name: &str,
    description: Option<&str>,
) -> Result<SetRow, Error> {
    let mut tx = crate::db::begin(pool).await?;
    let t = now(&mut tx).await?;
    // Insert, else update the labeler's set (the name's
    // uniqueness gains `labeler_id`, so no key is named as a conflict target).
    let inserted = sqlx::query(
        "INSERT INTO set_detail (name, description, created_at, updated_at, labeler_id)
         VALUES ($1, $2, $3, $3, $4)
         ON CONFLICT DO NOTHING",
    )
    .bind(name)
    .bind(description)
    .bind(t)
    .bind(labeler_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        sqlx::query(
            "UPDATE set_detail SET updated_at = $3,
                 description = CASE WHEN $4 THEN $2 ELSE description END
             WHERE labeler_id = $5 AND name = $1",
        )
        .bind(name)
        .bind(description)
        .bind(t)
        .bind(description.is_some())
        .bind(labeler_id)
        .execute(&mut *tx)
        .await?;
    }
    let row = get(&mut tx, labeler_id, name)
        .await?
        .ok_or_else(XrpcError::internal)?;
    tx.commit().await?;
    tracing::info!(event = "set_changed", op = "upsertSet", by = %caller);
    Ok(row)
}

/// `addValues`: a missing set is `400 InvalidRequest` with no error name
/// (as Ozone's); `ON CONFLICT DO NOTHING`; `updated_at`
/// bumped even when every value was present.
///
/// # Errors
///
/// `400 InvalidRequest`; a database error.
pub async fn add_values(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    name: &str,
    values: &[String],
) -> Result<(), Error> {
    let mut tx = crate::db::begin(pool).await?;
    let Some(id) = locked(&mut tx, labeler_id, name).await? else {
        return Err(
            XrpcError::invalid_request(format!("Set with name \"{name}\" does not exist")).into(),
        );
    };
    let t = now(&mut tx).await?;
    // A value belongs to its set's labeler.
    sqlx::query(
        "INSERT INTO set_value (set_id, value, created_at, labeler_id)
         SELECT $1, v, $3, $4 FROM unnest($2::text[]) WITH ORDINALITY AS u(v, n) ORDER BY n
         ON CONFLICT (set_id, value) DO NOTHING",
    )
    .bind(id)
    .bind(values)
    .bind(t)
    .bind(labeler_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE set_detail SET updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(t)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(event = "set_changed", op = "addValues", by = %caller);
    Ok(())
}

/// `deleteValues`: `400 SetNotFound` for a missing set; those present are
/// deleted and `updated_at` bumped.
///
/// # Errors
///
/// `400 SetNotFound`; a database error.
pub async fn delete_values(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    name: &str,
    values: &[String],
) -> Result<(), Error> {
    let mut tx = crate::db::begin(pool).await?;
    let id = locked(&mut tx, labeler_id, name)
        .await?
        .ok_or_else(set_not_found)?;
    let t = now(&mut tx).await?;
    sqlx::query("DELETE FROM set_value WHERE set_id = $1 AND value = ANY($2)")
        .bind(id)
        .bind(values)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE set_detail SET updated_at = $2 WHERE id = $1")
        .bind(id)
        .bind(t)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(event = "set_changed", op = "deleteValues", by = %caller);
    Ok(())
}

/// `deleteSet`: `400 SetNotFound`; its values and the set in one
/// transaction.
///
/// # Errors
///
/// `400 SetNotFound`; a database error.
pub async fn delete_set(
    pool: &PgPool,
    labeler_id: i64,
    caller: &str,
    name: &str,
) -> Result<(), Error> {
    let mut tx = crate::db::begin(pool).await?;
    let id = locked(&mut tx, labeler_id, name)
        .await?
        .ok_or_else(set_not_found)?;
    sqlx::query("DELETE FROM set_value WHERE set_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM set_detail WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(event = "set_changed", op = "deleteSet", by = %caller);
    Ok(())
}
