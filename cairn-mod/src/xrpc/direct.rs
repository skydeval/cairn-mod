//! The direct surface, `/direct/xrpc/`: methods no PDS proxies to, served
//! on the primary's public origin alone ([`router`], merged where serve
//! composes that origin; no other origin has a `/direct/` path).
//!
//! prism reads Umbrae labelers here. An Umbrae labeler has no identity,
//! host or DID document; its records exist only in cairn
//! (`umbrae_record`, `umbrae_image`) and reach prism only through these
//! methods:
//!
//! - **`GET tools.cairn.umbrae.listLabelers`**: `{labelers: [{id, kind,
//!   state}]}`, every [listed](LISTED_SQL) labeler: active ones, and retired
//!   ones that were once active. Drafts, disabled drafts (retired, never
//!   active) and deleted labelers are left out. A community labeler also
//!   carries `community` (`{app, key}`) and `policy`, its labeler Umbrae's
//!   managedspace policy naming the app, and `writer`, the account signed in
//!   to write its labels into community posts, when there is one. A
//!   moderation labeler's Umbrae twin is listed with `id` its parent's
//!   public DID (its Umbrae id, the `src` of its labels) and `public: true`,
//!   and nothing else; its records, images and Reveal holders are asked
//!   for by that DID too (the holders are its parent's team).
//! - **`POST tools.cairn.umbrae.pullRecords`** `{cursor?, limit?}` (`limit`
//!   1–1000, default 500): the listed labelers' records with `seq` above
//!   `cursor`, in `seq` order, tombstones as `deleted: true`. The answer's
//!   `cursor` is the last row scanned, an unlisted labeler's rows included
//!   (they move it but are not sent), or the given cursor when no row is
//!   newer. No cursor is a full pull from the start. A cursor above the
//!   sequence's own position (`last_value`, never `max(seq)`) is `400
//!   CursorAhead`: a restored database, and prism starts a full pull.
//! - **`POST tools.cairn.umbrae.getImage`** `{labeler, cid}`: a listed
//!   labeler's profile image, its bytes and type; `400 ImageNotFound` for an
//!   unknown labeler, an unknown CID and an unlisted labeler alike.
//! - **`POST tools.cairn.umbrae.getRevealHolders`** `{labeler}`: a listed
//!   moderation labeler's members holding `horizon.reveal`, `{labeler,
//!   holders, updatedAt}` with the id echoed exactly; `400 InvalidRequest`
//!   "labeler not available" for a labels-only, unknown or unlisted id.
//! - **`GET tools.cairn.team.getUmbraePostReaders`**: `{holders,
//!   updatedAt}`, every member whose effective permissions on a moderation
//!   labeler (public or Umbrae, an instance role included) hold
//!   `horizon.umbrae_posts`, sorted, each once.
//!
//! **Auth.** prism's service JWT on every method: `iss` exactly `[prism]
//! did`, `aud` exactly `[service] did` (bare: not a fragment form, never
//! another origin's DID), `lxm` the method. Every refusal is `401
//! AuthenticationRequired`, before any input is read. Every answer, a
//! refusal included, is `Cache-Control: no-store`. The two holder lists
//! carry an `ETag`, and `If-None-Match` with it answers `304`.
//!
//! **Off.** Without Umbrae support in this build, or with `[umbrae] enabled
//! = false`, every method answers as if no Umbrae labeler exists, whatever
//! rows the database holds: no labelers, an empty pull, no image, no
//! labeler for `getRevealHolders`, and no Umbrae role among the Umbrae-post
//! readers.
//!
//! Nothing here logs above `DEBUG`, and no line carries an Umbrae id or a
//! record.
//!
//! Horizon's member methods (`tools.cairn.report.createDirectReport` and
//! `getMyDirectReports`) are on the same surface, with the member's own
//! token: [`super::direct_report`], merged beside this router since they
//! carry the intake. So are its moderation methods on Umbrae labelers
//! (`tools.cairn.moderation.*Direct*`): [`super::direct_moderation`].

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::AppState;
use super::input::{DEFAULT_JSON_LIMIT, read_json, route_body_limit};
use super::labeler_team::{self, authorization, no_store, with_etag};
use crate::auth::roles::{self, Permission};
use crate::auth::service::AudForm;
use crate::error::{Error, XrpcError};
use crate::model::labeler::umbrae_gate;

/// `tools.cairn.umbrae.listLabelers`.
pub const LIST_LABELERS: &str = "tools.cairn.umbrae.listLabelers";
/// `tools.cairn.umbrae.pullRecords`.
pub const PULL_RECORDS: &str = "tools.cairn.umbrae.pullRecords";
/// `tools.cairn.umbrae.getImage`.
pub const GET_IMAGE: &str = "tools.cairn.umbrae.getImage";
/// `tools.cairn.umbrae.getRevealHolders`.
pub const GET_REVEAL_HOLDERS: &str = "tools.cairn.umbrae.getRevealHolders";
/// `tools.cairn.team.getUmbraePostReaders`.
pub const GET_UMBRAE_POST_READERS: &str = "tools.cairn.team.getUmbraePostReaders";

/// The pull's default page.
pub const DEFAULT_LIMIT: i64 = 500;
/// The pull's largest page.
pub const MAX_LIMIT: i64 = 1000;

/// The `service_state` key of `getUmbraePostReaders`' list hash and time.
const READERS_KEY: &str = "umbrae_post_readers";

/// The labelers prism is told of, over `labeler l`: Umbrae labelers that
/// are active, or retired after being active. A draft, a disabled draft
/// (retired with no `activated_at`) and a deleted labeler are not.
pub const LISTED_SQL: &str = "(l.umbrae_id IS NOT NULL AND NOT l.is_primary
     AND (l.state = 'active' OR (l.state = 'retired' AND l.activated_at IS NOT NULL)))";

/// The direct surface's routes, for the primary's public origin only.
pub fn router(state: AppState) -> Router {
    let path = |nsid: &str| format!("/direct/xrpc/{nsid}");
    Router::new()
        .route(&path(LIST_LABELERS), get(list_labelers))
        .route(&path(PULL_RECORDS), post(pull_records))
        .route(&path(GET_IMAGE), post(get_image))
        .route(&path(GET_REVEAL_HOLDERS), post(get_reveal_holders))
        .route(&path(GET_UMBRAE_POST_READERS), get(get_umbrae_post_readers))
        .layer(route_body_limit(DEFAULT_JSON_LIMIT))
        .with_state(state)
}

/// Whether Umbrae labelers exist for these methods: the build supports
/// them and `[umbrae] enabled` is set.
pub(crate) fn umbrae_on(st: &AppState) -> bool {
    umbrae_gate::SUPPORTED && st.config.umbrae.enabled
}

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

/// prism's service JWT for `nsid`, addressed to `[service] did` exactly.
async fn prism(st: &AppState, headers: &HeaderMap, nsid: &str) -> Result<(), XrpcError> {
    // Only the verifier pinned to prism's DID admits anyone here.
    if !st.kryphocron_auth.is_kryphocron_labels() {
        return Err(XrpcError::authentication_required());
    }
    let v = st
        .kryphocron_auth
        .verify_header_to(authorization(headers), nsid, st.config.service.did.as_str())
        .await
        .map_err(|_| XrpcError::authentication_required())?;
    if v.aud_form != AudForm::Bare {
        return Err(XrpcError::authentication_required());
    }
    Ok(())
}

fn answer(r: Result<Response, XrpcError>) -> Response {
    no_store(r.unwrap_or_else(IntoResponse::into_response))
}

/// The body, `{}` when empty.
pub(crate) fn body_json<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, XrpcError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        read_json(b"{}", DEFAULT_JSON_LIMIT)
    } else {
        read_json(body, DEFAULT_JSON_LIMIT)
    }
}

// --- listLabelers -----------------------------------------------------------

async fn list(st: &AppState, headers: &HeaderMap) -> Result<Response, XrpcError> {
    prism(st, headers, LIST_LABELERS).await?;
    type Row = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<Value>,
        Option<String>,
        bool,
    );
    let rows: Vec<Row> = if umbrae_on(st) {
        sqlx::query_as(&format!(
            "SELECT l.umbrae_id, l.kind, l.state, l.umbrae_community_app,
                    l.umbrae_community_key, l.umbrae_policy, l.umbrae_writer_did,
                    l.umbrae_twin_of IS NOT NULL
             FROM labeler l WHERE {LISTED_SQL}
             ORDER BY l.umbrae_id"
        ))
        .fetch_all(&st.pool)
        .await
        .map_err(db)?
    } else {
        Vec::new()
    };
    tracing::debug!(event = "umbrae_list_labelers", labelers = rows.len());
    let labelers: Vec<Value> = rows
        .into_iter()
        .map(|(id, kind, state, app, key, policy, writer, twin)| {
            let mut l = json!({"id": id, "kind": kind, "state": state});
            // A moderation labeler's Umbrae twin: its id is the labeler's
            // public DID, and it carries no community, policy or writer.
            if twin {
                l["public"] = json!(true);
                return l;
            }
            // A community labeler: the community it serves and its Umbrae's
            // policy, which the app checks names it; and the account that
            // writes its labels into community posts, when one is signed
            // in (the app names it as the community's labeler).
            if let (Some(app), Some(key), Some(policy)) = (app, key, policy) {
                l["community"] = json!({"app": app, "key": key});
                l["policy"] = policy;
                if let Some(w) = writer {
                    l["writer"] = json!(w);
                }
            }
            l
        })
        .collect();
    Ok(axum::Json(json!({ "labelers": labelers })).into_response())
}

/// `GET /direct/xrpc/tools.cairn.umbrae.listLabelers`.
pub async fn list_labelers(State(st): State<AppState>, headers: HeaderMap) -> Response {
    answer(list(&st, &headers).await)
}

// --- pullRecords ------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct PullInput {
    cursor: Option<String>,
    limit: Option<i64>,
}

/// `400 CursorAhead`.
pub fn cursor_ahead() -> XrpcError {
    XrpcError::bad_request(
        "CursorAhead",
        "the cursor is ahead of this service's records; start a full pull",
    )
}

/// The cursor's value: a decimal `seq`, at least 0.
fn parse_cursor(c: &str) -> Result<i64, XrpcError> {
    if c.is_empty() || c.len() > 19 || !c.bytes().all(|b| b.is_ascii_digit()) {
        return Err(XrpcError::invalid_request("cursor is not a pull cursor"));
    }
    c.parse()
        .map_err(|_| XrpcError::invalid_request("cursor is not a pull cursor"))
}

/// The record sequence's own position: its `last_value` once a value has
/// been taken, else 0. A delete of the newest rows leaves it where it was.
///
/// # Errors
///
/// A database error.
pub async fn head(pool: &sqlx::PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM umbrae_record_seq",
    )
    .fetch_one(pool)
    .await
}

type PullRow = (i64, String, String, String, Option<String>, Option<Value>);

async fn pull(st: &AppState, headers: &HeaderMap, body: &Bytes) -> Result<Response, XrpcError> {
    prism(st, headers, PULL_RECORDS).await?;
    let input: PullInput = body_json(body)?;
    let limit = input.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(XrpcError::invalid_request(
            "limit must be between 1 and 1000",
        ));
    }
    let given = input.cursor.as_deref().map(parse_cursor).transpose()?;
    if !umbrae_on(st) {
        tracing::debug!(event = "umbrae_pull", records = 0, off = true);
        let cursor = given.unwrap_or(0).to_string();
        return Ok(axum::Json(json!({"records": [], "cursor": cursor})).into_response());
    }
    let after = given.unwrap_or(0);
    if given.is_some() && after > head(&st.pool).await.map_err(db)? {
        tracing::debug!(event = "umbrae_pull_cursor_ahead");
        return Err(cursor_ahead());
    }
    // One snapshot for the page and the scan's end. Rows commit in `seq`
    // order (each is written under the chain-tip lock), so every row this
    // snapshot lacks has a higher `seq` than every row it holds.
    let mut tx = crate::db::begin(&st.pool).await.map_err(db)?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    let rows: Vec<PullRow> = sqlx::query_as(&format!(
        "SELECT r.seq, l.umbrae_id, r.collection, r.rkey, r.cid, r.value
         FROM umbrae_record r JOIN labeler l ON l.id = r.labeler_id
         WHERE r.seq > $1 AND {LISTED_SQL}
         ORDER BY r.seq LIMIT $2"
    ))
    .bind(after)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await
    .map_err(db)?;
    let cursor = if i64::try_from(rows.len()).is_ok_and(|n| n == limit) {
        rows.last().map_or(after, |r| r.0)
    } else {
        // The whole rest was scanned: the cursor moves past every row, an
        // unlisted labeler's included.
        let top: Option<i64> =
            sqlx::query_scalar("SELECT max(seq) FROM umbrae_record WHERE seq > $1")
                .bind(after)
                .fetch_one(&mut *tx)
                .await
                .map_err(db)?;
        top.unwrap_or(after)
    };
    tx.commit().await.map_err(db)?;
    tracing::debug!(
        event = "umbrae_pull",
        records = rows.len(),
        full = given.is_none()
    );
    let records: Vec<Value> = rows
        .into_iter()
        .map(
            |(_, labeler, collection, rkey, cid, value)| match (cid, value) {
                (Some(cid), Some(value)) => json!({
                    "labeler": labeler, "collection": collection, "rkey": rkey,
                    "cid": cid, "value": value,
                }),
                _ => json!({
                    "labeler": labeler, "collection": collection, "rkey": rkey,
                    "deleted": true,
                }),
            },
        )
        .collect();
    Ok(axum::Json(json!({"records": records, "cursor": cursor.to_string()})).into_response())
}

/// `POST /direct/xrpc/tools.cairn.umbrae.pullRecords`.
pub async fn pull_records(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    answer(pull(&st, &headers, &body).await)
}

// --- getImage ---------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ImageInput {
    labeler: String,
    cid: String,
}

/// `400 ImageNotFound`.
pub fn image_not_found() -> XrpcError {
    XrpcError::bad_request("ImageNotFound", "no such image")
}

async fn image(st: &AppState, headers: &HeaderMap, body: &Bytes) -> Result<Response, XrpcError> {
    prism(st, headers, GET_IMAGE).await?;
    let input: ImageInput = body_json(body)?;
    if !umbrae_on(st) {
        return Err(image_not_found());
    }
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(&format!(
        "SELECT i.mime, i.bytes FROM umbrae_image i JOIN labeler l ON l.id = i.labeler_id
         WHERE l.umbrae_id = $1 AND i.cid = $2 AND {LISTED_SQL}"
    ))
    .bind(&input.labeler)
    .bind(&input.cid)
    .fetch_optional(&st.pool)
    .await
    .map_err(db)?;
    let Some((mime, bytes)) = row else {
        tracing::debug!(event = "umbrae_image", found = false);
        return Err(image_not_found());
    };
    tracing::debug!(event = "umbrae_image", found = true);
    let mime = HeaderValue::from_str(&mime).map_err(|_| XrpcError::internal())?;
    let mut r = bytes.into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, mime);
    r.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(r)
}

/// `POST /direct/xrpc/tools.cairn.umbrae.getImage`.
pub async fn get_image(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    answer(image(&st, &headers, &body).await)
}

// --- getRevealHolders -------------------------------------------------------

#[derive(Debug, Deserialize)]
struct LabelerInput {
    labeler: String,
}

/// `400 InvalidRequest` "labeler not available": one answer for every
/// labeler that is not there for the caller.
pub(crate) fn not_available() -> XrpcError {
    XrpcError::invalid_request("labeler not available")
}

async fn reveal(st: &AppState, headers: &HeaderMap, body: &Bytes) -> Result<Response, XrpcError> {
    prism(st, headers, GET_REVEAL_HOLDERS).await?;
    let input: LabelerInput = body_json(body)?;
    if !umbrae_on(st) {
        return Err(not_available());
    }
    // An Umbrae twin's team is its parent's.
    let id: Option<i64> = sqlx::query_scalar(&format!(
        "SELECT coalesce(l.umbrae_twin_of, l.id) FROM labeler l
         WHERE l.umbrae_id = $1 AND l.kind = 'moderation' AND {LISTED_SQL}"
    ))
    .bind(&input.labeler)
    .fetch_optional(&st.pool)
    .await
    .map_err(db)?;
    let Some(id) = id else {
        return Err(not_available());
    };
    let list = labeler_team::holders(&st.pool, id).await.map_err(db)?;
    let at = labeler_team::updated_at(&st.pool, id, &list)
        .await
        .map_err(db)?;
    tracing::debug!(event = "umbrae_reveal_holders", labeler_id = id);
    let body = json!({"labeler": input.labeler, "holders": list, "updatedAt": at});
    Ok(with_etag(headers, &body))
}

/// `POST /direct/xrpc/tools.cairn.umbrae.getRevealHolders`.
pub async fn get_reveal_holders(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    answer(reveal(&st, &headers, &body).await)
}

// --- getUmbraePostReaders ---------------------------------------------------

/// The members whose effective permissions on a moderation labeler hold
/// `horizon.umbrae_posts`, sorted, each once. With `umbrae` false, roles
/// on Umbrae labelers are not counted (an instance role still is, through
/// the public labelers).
///
/// # Errors
///
/// The query failed.
pub async fn umbrae_post_readers(
    pool: &sqlx::PgPool,
    umbrae: bool,
) -> Result<Vec<String>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let candidates: Vec<(String, i64)> = sqlx::query_as(
        "SELECT DISTINCT e.did, e.labeler_id FROM member_effective e
         JOIN labeler l ON l.id = e.labeler_id
         WHERE e.labeler_kind = 'moderation' AND ($1 OR l.umbrae_id IS NULL)
         ORDER BY e.did, e.labeler_id",
    )
    .bind(umbrae)
    .fetch_all(&mut *conn)
    .await?;
    let mut out: Vec<String> = Vec::new();
    for (did, labeler_id) in candidates {
        if out.last() == Some(&did) {
            continue;
        }
        let held = roles::grants_on(&mut conn, &did, labeler_id)
            .await?
            .is_some_and(|g| g.has(Permission::HorizonUmbraePosts));
        if held {
            out.push(did);
        }
    }
    Ok(out)
}

/// The stable `updatedAt` of the reader list `readers`: kept while the
/// list's hash is the same, now when it changes.
async fn readers_updated_at(
    pool: &sqlx::PgPool,
    readers: &[String],
) -> Result<String, sqlx::Error> {
    let hash = hex::encode(Sha256::digest(readers.join("\n").as_bytes()));
    let at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, to_jsonb($2::text), clock_timestamp())
         ON CONFLICT (key) DO UPDATE
         SET value = EXCLUDED.value,
             updated_at = CASE WHEN service_state.value = EXCLUDED.value
                               THEN service_state.updated_at
                               ELSE EXCLUDED.updated_at END
         RETURNING updated_at",
    )
    .bind(READERS_KEY)
    .bind(hash)
    .fetch_one(pool)
    .await?;
    Ok(crate::model::labels::label_time(at))
}

async fn readers(st: &AppState, headers: &HeaderMap) -> Result<Response, XrpcError> {
    prism(st, headers, GET_UMBRAE_POST_READERS).await?;
    let list = umbrae_post_readers(&st.pool, umbrae_on(st))
        .await
        .map_err(db)?;
    let at = readers_updated_at(&st.pool, &list).await.map_err(db)?;
    tracing::debug!(event = "umbrae_post_readers", readers = list.len());
    Ok(with_etag(
        headers,
        &json!({"holders": list, "updatedAt": at}),
    ))
}

/// `GET /direct/xrpc/tools.cairn.team.getUmbraePostReaders`.
pub async fn get_umbrae_post_readers(State(st): State<AppState>, headers: HeaderMap) -> Response {
    answer(readers(&st, &headers).await)
}

#[cfg(test)]
#[path = "direct_tests.rs"]
mod tests;
