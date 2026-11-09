//! `tools.ozone.team.*`: `listMembers` and
//! `listOnlineMembers` (triage+), `addMember` and `updateMember` (admin).
//!
//! Mirrors Ozone (`api/team/*.ts`, `team/index.ts`):
//!
//! - a member view is `{did, role, disabled, createdAt, updatedAt,
//!   lastUpdatedBy}`, plus a minimal `profile` (`did`, `handle`,
//!   `displayName`) when cairn knows the handle (Ozone hydrates the profile
//!   from its appview; cairn makes no call for it);
//! - `listMembers` filters by `q` (a case-insensitive substring of the DID,
//!   handle or display name), `disabled` and `roles` (role tokens), ordered
//!   by DID with the last DID as the cursor;
//! - `listOnlineMembers`: enabled members other than the service DID whose
//!   latest event or latest non-automated report activity (,
//!  ) is within the last 5 minutes (Ozone's default window), latest
//!   first, `lastActive` the later of the two;
//! - `addMember`: `400 MemberAlreadyExists` for any existing row (a disabled
//!   one included); `updateMember`: `400 MemberNotFound`, and the service DID
//!   itself cannot be updated. `lastUpdatedBy` is the caller's DID. The
//!   verifier role is not implemented: its token is `400
//!   InvalidRequest`.
//!
//! Every time is the database clock.

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::server::role_token;
use super::{AppState, caller};
use crate::auth::roles::{Capability, Role, require};
use crate::error::{Error, XrpcError};

/// `tools.ozone.team.listMembers`.
pub const LIST_MEMBERS: &str = "tools.ozone.team.listMembers";
/// `tools.ozone.team.listOnlineMembers`.
pub const LIST_ONLINE_MEMBERS: &str = "tools.ozone.team.listOnlineMembers";
/// `tools.ozone.team.addMember`.
pub const ADD_MEMBER: &str = "tools.ozone.team.addMember";
/// `tools.ozone.team.updateMember`.
pub const UPDATE_MEMBER: &str = "tools.ozone.team.updateMember";

/// How recent a member's last event must be to count as online.
pub const ONLINE_WINDOW_SECS: i64 = 5 * 60;

/// A role token as a role (the verifier role is not implemented).
pub fn parse_role_token(token: &str) -> Option<Role> {
    match token {
        "tools.ozone.team.defs#roleAdmin" => Some(Role::Admin),
        "tools.ozone.team.defs#roleModerator" => Some(Role::Moderator),
        "tools.ozone.team.defs#roleTriage" => Some(Role::Triage),
        _ => None,
    }
}

fn time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

type MemberRow = (
    String,
    String,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    DateTime<Utc>,
    DateTime<Utc>,
);

const MEMBER_COLUMNS: &str =
    "did, role, disabled, handle, display_name, last_updated_by, created_at, updated_at";

fn view(r: MemberRow) -> Value {
    let (did, role, disabled, handle, display_name, by, created, updated) = r;
    let mut v = json!({
        "did": did,
        "role": Role::parse(&role).map_or("", role_token),
        "disabled": disabled,
        "createdAt": time(created),
        "updatedAt": time(updated),
    });
    if let Some(by) = by {
        v["lastUpdatedBy"] = Value::String(by);
    }
    if let Some(h) = handle {
        let mut p = json!({"did": v["did"].clone(), "handle": h});
        if let Some(d) = display_name {
            p["displayName"] = Value::String(d);
        }
        v["profile"] = p;
    }
    v
}

fn internal(e: sqlx::Error) -> Response {
    Error::from(e).to_xrpc().into_response()
}

async fn admitted(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
    capability: Capability,
) -> Result<String, Response> {
    let c = caller(st, headers, nsid)
        .await
        .map_err(IntoResponse::into_response)?;
    require(c.role, capability).map_err(IntoResponse::into_response)?;
    Ok(c.did)
}

fn limit_of(v: Option<&str>) -> Result<i64, XrpcError> {
    match v {
        None => Ok(50),
        Some(s) => match s.parse::<i64>() {
            Ok(n) if (1..=100).contains(&n) => Ok(n),
            _ => Err(XrpcError::invalid_request("limit must be 1 to 100")),
        },
    }
}

/// `GET /xrpc/tools.ozone.team.listMembers`.
pub async fn list_members(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = admitted(&st, &headers, LIST_MEMBERS, Capability::View).await {
        return r;
    }
    let params: Vec<(String, String)> =
        url::form_urlencoded::parse(q.as_deref().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let one = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let limit = match limit_of(one("limit")) {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let disabled = match one("disabled") {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => return XrpcError::invalid_request("disabled must be a boolean").into_response(),
    };
    let roles: Vec<String> = params
        .iter()
        .filter(|(n, _)| n == "roles")
        .map(|(_, v)| parse_role_token(v).map_or("none", Role::as_str).to_owned())
        .collect();
    let search = one("q").map(|s| {
        format!(
            "%{}%",
            s.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    });
    let rows: Result<Vec<MemberRow>, _> = sqlx::query_as(&format!(
        "SELECT {MEMBER_COLUMNS} FROM member
         WHERE ($1::text IS NULL OR did > $1)
           AND ($2::boolean IS NULL OR disabled = $2)
           AND (cardinality($3::text[]) = 0 OR role = ANY($3))
           AND ($4::text IS NULL OR did ILIKE $4 OR handle ILIKE $4 OR display_name ILIKE $4)
         ORDER BY did LIMIT $5"
    ))
    .bind(one("cursor"))
    .bind(disabled)
    .bind(&roles)
    .bind(search)
    .bind(limit)
    .fetch_all(&st.pool)
    .await;
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return internal(e),
    };
    let cursor = (rows.len() as i64 == limit).then(|| rows.last().map(|r| r.0.clone()));
    let members: Vec<Value> = rows.into_iter().map(view).collect();
    let mut body = json!({"members": members});
    if let Some(Some(c)) = cursor {
        body["cursor"] = Value::String(c);
    }
    axum::Json(body).into_response()
}

/// `GET /xrpc/tools.ozone.team.listOnlineMembers`.
pub async fn list_online_members(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = admitted(&st, &headers, LIST_ONLINE_MEMBERS, Capability::View).await {
        return r;
    }
    let limit = url::form_urlencoded::parse(q.as_deref().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "limit")
        .map(|(_, v)| v.into_owned());
    let limit = match limit_of(limit.as_deref()) {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let rows: Result<Vec<(String, DateTime<Utc>)>, _> = sqlx::query_as(
        // The later of the member's latest event and latest non-automated
        // report activity in the window, on one
        // database clock read.
        "WITH now AS (SELECT clock_timestamp() - make_interval(secs => $2) AS since)
         SELECT m.did, greatest(e.at, a.at) AS at FROM member m
         CROSS JOIN now
         CROSS JOIN LATERAL (
             SELECT max(created_at) AS at FROM moderation_event
             WHERE created_by = m.did AND created_at >= now.since
         ) e
         CROSS JOIN LATERAL (
             SELECT max(created_at) AS at FROM report_activity
             WHERE created_by = m.did AND NOT is_automated AND created_at >= now.since
         ) a
         WHERE NOT m.disabled AND m.did <> $1 AND greatest(e.at, a.at) IS NOT NULL
         ORDER BY 2 DESC, m.did LIMIT $3",
    )
    .bind(st.config.service.did.as_str())
    .bind(ONLINE_WINDOW_SECS as f64)
    .bind(limit)
    .fetch_all(&st.pool)
    .await;
    match rows {
        Ok(rows) => {
            let members: Vec<Value> = rows
                .into_iter()
                .map(|(did, at)| json!({"did": did, "lastActive": time(at)}))
                .collect();
            axum::Json(json!({"members": members})).into_response()
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct AddInput {
    did: String,
    role: String,
}

#[derive(Deserialize)]
struct UpdateInput {
    did: String,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    role: Option<String>,
}

fn input<T: for<'de> Deserialize<'de>>(body: &Bytes) -> Result<T, XrpcError> {
    super::input::parse_json(body)
}

fn did_ok(did: &str) -> Result<(), XrpcError> {
    proto_blue::syntax::Did::new(did)
        .map(|_| ())
        .map_err(|_| XrpcError::invalid_request("did must be a DID"))
}

fn role_of(token: &str) -> Result<Role, XrpcError> {
    parse_role_token(token).ok_or_else(|| XrpcError::invalid_request("unsupported role"))
}

/// `tools.ozone.team.defs#member` of `did`, when it is a member (the
/// `moderator` of report-layer views).
///
/// # Errors
///
/// A database error.
pub async fn member_view_of(pool: &sqlx::PgPool, did: &str) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<MemberRow> = sqlx::query_as(&format!(
        "SELECT {MEMBER_COLUMNS} FROM member WHERE did = $1"
    ))
    .bind(did)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(view))
}

async fn member_view(st: &AppState, did: &str) -> Response {
    let row: Result<MemberRow, _> = sqlx::query_as(&format!(
        "SELECT {MEMBER_COLUMNS} FROM member WHERE did = $1"
    ))
    .bind(did)
    .fetch_one(&st.pool)
    .await;
    match row {
        Ok(r) => axum::Json(view(r)).into_response(),
        Err(e) => internal(e),
    }
}

/// The private labeler's DID is never a member: it signs labels
/// and nothing else.
fn not_private_labeler(st: &AppState, did: &str) -> Result<(), XrpcError> {
    if did == st.config.private_labeler.did.as_str() {
        Err(XrpcError::invalid_request(
            "the private labeler's DID cannot be a member",
        ))
    } else {
        Ok(())
    }
}

/// `POST /xrpc/tools.ozone.team.addMember` (admin).
pub async fn add_member(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let by = match admitted(&st, &headers, ADD_MEMBER, Capability::TeamManagement).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let inp: AddInput = match input(&body) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let role = match did_ok(&inp.did)
        .and_then(|()| not_private_labeler(&st, &inp.did))
        .and_then(|()| role_of(&inp.role))
    {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let inserted = sqlx::query(
        "INSERT INTO member (did, role, disabled, last_updated_by, created_at, updated_at)
         VALUES ($1, $2, false, $3, clock_timestamp(), clock_timestamp())
         ON CONFLICT (did) DO NOTHING",
    )
    .bind(&inp.did)
    .bind(role.as_str())
    .bind(&by)
    .execute(&st.pool)
    .await;
    match inserted {
        Ok(r) if r.rows_affected() == 0 => {
            XrpcError::bad_request("MemberAlreadyExists", "member already exists").into_response()
        }
        Ok(_) => member_view(&st, &inp.did).await,
        Err(e) => internal(e),
    }
}

/// `POST /xrpc/tools.ozone.team.updateMember` (admin).
pub async fn update_member(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let by = match admitted(&st, &headers, UPDATE_MEMBER, Capability::TeamManagement).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let inp: UpdateInput = match input(&body) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = did_ok(&inp.did).and_then(|()| not_private_labeler(&st, &inp.did)) {
        return e.into_response();
    }
    let role = match inp.role.as_deref().map(role_of).transpose() {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let updated = update_member_row(
        &st.pool,
        st.config.service.did.as_str(),
        &inp.did,
        role,
        inp.disabled,
        &by,
    )
    .await;
    match updated {
        Ok(MemberUpdate::NotFound) => {
            XrpcError::bad_request("MemberNotFound", "member not found").into_response()
        }
        Ok(MemberUpdate::ServiceOwner) => {
            XrpcError::invalid_request("Can not update service owner").into_response()
        }
        Ok(MemberUpdate::Updated) => member_view(&st, &inp.did).await,
        Err(e) => internal(e),
    }
}

/// What [`update_member_row`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberUpdate {
    /// The row changed.
    Updated,
    /// No such member.
    NotFound,
    /// The service DID itself, which is never updated.
    ServiceOwner,
}

/// Change a member's role and/or disabled flag, `by` the caller (the
/// caller's capability is checked by the surface: admin,). The
/// service DID is never updated. Times are the database clock.
///
/// # Errors
///
/// A database error.
pub async fn update_member_row(
    pool: &sqlx::PgPool,
    service_did: &str,
    did: &str,
    role: Option<Role>,
    disabled: Option<bool>,
    by: &str,
) -> Result<MemberUpdate, sqlx::Error> {
    if did == service_did {
        return Ok(MemberUpdate::ServiceOwner);
    }
    let r = sqlx::query(
        "UPDATE member SET role = coalesce($2, role), disabled = coalesce($3, disabled),
             last_updated_by = $4, updated_at = clock_timestamp()
         WHERE did = $1",
    )
    .bind(did)
    .bind(role.map(Role::as_str))
    .bind(disabled)
    .bind(by)
    .execute(pool)
    .await?;
    Ok(if r.rows_affected() == 0 {
        MemberUpdate::NotFound
    } else {
        MemberUpdate::Updated
    })
}

/// A member row, for the web UI's Team screen.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Member {
    /// The DID.
    pub did: String,
    /// The stored role (`admin`, `moderator`, `triage`).
    pub role: String,
    /// Disabled.
    pub disabled: bool,
    /// The handle cairn knows, if any.
    pub handle: Option<String>,
    /// Who last changed the row.
    pub last_updated_by: Option<String>,
    /// When.
    pub updated_at: DateTime<Utc>,
}

/// Every member, by DID.
///
/// # Errors
///
/// A database error.
pub async fn all_members(pool: &sqlx::PgPool) -> Result<Vec<Member>, sqlx::Error> {
    sqlx::query_as(
        "SELECT did, role, disabled, handle, last_updated_by, updated_at
         FROM member ORDER BY did",
    )
    .fetch_all(pool)
    .await
}
