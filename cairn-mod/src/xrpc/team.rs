//! `tools.ozone.team.*`: `listMembers`
//! and `listOnlineMembers` (`cases.view`), `addMember`, `updateMember` and
//! `deleteMember` (`team.assign`, then the hierarchy of
//! [`crate::model::team`]), on the
//! labeler of the origin the request arrived on ([`AppState::origin`]).
//!
//! Mirrors Ozone, with roles mapped to
//! the four Ozone tokens:
//!
//! - a member view is `{did, role, disabled, createdAt, updatedAt,
//!   lastUpdatedBy}`, plus a minimal `profile` (`did`, `handle`,
//!   `displayName`) when cairn knows the handle (Ozone hydrates the profile
//!   from its appview; cairn makes no call for it). `role` is the member's
//!   token on the labeler: the stronger of its instance role's and its role
//!   on the labeler's; `disabled` is the labeler's flag or the roster-wide
//!   one;
//! - `listMembers` lists every member with a role on the labeler or an
//!   instance role, and every member whose labeler flag is set; it filters
//!   by `q` (a case-insensitive substring of the DID, handle or display
//!   name), `disabled` and `roles` (role tokens), ordered by DID with the
//!   last DID as the cursor;
//! - `listOnlineMembers`: members with an effective assignment on the
//!   labeler other than a moderation labeler's public DID (its "service
//!   owner"), the service DID and `[team] online_excluded_dids`, whose
//!   latest event or latest non-automated report activity is within the
//!   last `[team] online_window_secs` (default 300, Ozone's 5 minutes),
//!   latest first, `lastActive` the later of the two;
//! - `addMember` assigns the token's wire default role on the labeler,
//!   creating the roster row if needed; `400 MemberAlreadyExists` only when
//!   the DID already has a role there (a row holding only the labeler's
//!   `disabled` flag gets the role and loses the flag). `updateMember`
//!   changes the role on the labeler only (never an instance role), and its
//!   `disabled` sets the labeler's flag only; `400 MemberNotFound`, and a
//!   service owner is never updated. `lastUpdatedBy` is the caller's DID. A
//!   token with no wire default, or one that is not a role token, is `400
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

use super::{AppState, caller};
use crate::auth::roles::{PRIMARY, Permission, Role, require};
use crate::error::{Error, XrpcError};
use crate::model::team::{self as service, Actor, LabelerChange, Surface};

/// `tools.ozone.team.listMembers`.
pub const LIST_MEMBERS: &str = "tools.ozone.team.listMembers";
/// `tools.ozone.team.listOnlineMembers`.
pub const LIST_ONLINE_MEMBERS: &str = "tools.ozone.team.listOnlineMembers";
/// `tools.ozone.team.addMember`.
pub const ADD_MEMBER: &str = "tools.ozone.team.addMember";
/// `tools.ozone.team.updateMember`.
pub const UPDATE_MEMBER: &str = "tools.ozone.team.updateMember";
/// `tools.ozone.team.deleteMember`.
pub const DELETE_MEMBER: &str = "tools.ozone.team.deleteMember";

/// A role token as its tier (`roleVerifier` included).
pub fn parse_role_token(token: &str) -> Option<Role> {
    Role::from_token(token)
}

fn time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

type MemberRow = (
    String,
    Option<String>,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    DateTime<Utc>,
    DateTime<Utc>,
);

/// One row per roster member on labeler `$1`: the DID, its token tier name
/// (the stronger of the instance role's and the labeler role's), whether it
/// is disabled there (the labeler's flag or the roster-wide one), and
/// whether it is listed (a role there, an instance role, or the flag). Its
/// times and `last_updated_by` are its row on the labeler's (`createdAt` the
/// first grant's), and the roster row's only for a member listed by an
/// instance role alone: the roster row moves on a change on any labeler.
const MEMBER_VIEW: &str = "
    SELECT m.did,
           CASE greatest(
                  CASE ir.ozone_token WHEN 'tools.ozone.team.defs#roleAdmin' THEN 4
                                      WHEN 'tools.ozone.team.defs#roleModerator' THEN 3
                                      WHEN 'tools.ozone.team.defs#roleTriage' THEN 2
                                      WHEN 'tools.ozone.team.defs#roleVerifier' THEN 1
                                      ELSE 0 END,
                  CASE lr.ozone_token WHEN 'tools.ozone.team.defs#roleAdmin' THEN 4
                                      WHEN 'tools.ozone.team.defs#roleModerator' THEN 3
                                      WHEN 'tools.ozone.team.defs#roleTriage' THEN 2
                                      WHEN 'tools.ozone.team.defs#roleVerifier' THEN 1
                                      ELSE 0 END)
             WHEN 4 THEN 'admin' WHEN 3 THEN 'moderator' WHEN 2 THEN 'triage'
             WHEN 1 THEN 'verifier' END AS role,
           m.disabled OR coalesce(mr.disabled, false) AS disabled,
           m.handle, m.display_name,
           CASE WHEN mr.member_did IS NULL THEN m.last_updated_by ELSE mr.granted_by END
             AS last_updated_by,
           CASE WHEN mr.member_did IS NULL THEN m.created_at ELSE mr.created_at END
             AS created_at,
           CASE WHEN mr.member_did IS NULL THEN m.updated_at ELSE mr.granted_at END
             AS updated_at,
           (mr.role_id IS NOT NULL OR m.instance_role_id IS NOT NULL
            OR coalesce(mr.disabled, false)) AS listed
    FROM member m
    LEFT JOIN member_role mr ON mr.member_did = m.did AND mr.labeler_id = $1
    LEFT JOIN role ir ON ir.id = m.instance_role_id
    LEFT JOIN role lr ON lr.id = mr.role_id";

const MEMBER_COLUMNS: &str =
    "did, role, disabled, handle, display_name, last_updated_by, created_at, updated_at";

fn view(r: MemberRow) -> Value {
    let (did, role, disabled, handle, display_name, by, created, updated) = r;
    let mut v = json!({
        "did": did,
        "role": role.as_deref().and_then(Role::parse).map_or("", Role::token),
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
    permission: Permission,
) -> Result<String, Response> {
    let c = caller(st, headers, nsid)
        .await
        .map_err(IntoResponse::into_response)?;
    require(c.role, permission).map_err(IntoResponse::into_response)?;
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
    if let Err(r) = admitted(&st, &headers, LIST_MEMBERS, Permission::CasesView).await {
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
        "WITH v AS ({MEMBER_VIEW})
         SELECT {MEMBER_COLUMNS} FROM v
         WHERE listed
           AND ($2::text IS NULL OR did > $2)
           AND ($3::boolean IS NULL OR disabled = $3)
           AND (cardinality($4::text[]) = 0 OR role = ANY($4))
           AND ($5::text IS NULL OR did ILIKE $5 OR handle ILIKE $5 OR display_name ILIKE $5)
         ORDER BY did LIMIT $6"
    ))
    .bind(st.origin.labeler_id)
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
    if let Err(r) = admitted(&st, &headers, LIST_ONLINE_MEMBERS, Permission::CasesView).await {
        return r;
    }
    let limit = url::form_urlencoded::parse(q.as_deref().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "limit")
        .map(|(_, v)| v.into_owned());
    let limit = match limit_of(limit.as_deref()) {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    // `[team] online_excluded_dids`, beside the service DID.
    let excluded: Vec<String> = st
        .config
        .team
        .online_excluded_dids
        .iter()
        .map(|d| d.as_str().to_owned())
        .collect();
    let rows: Result<Vec<(String, DateTime<Utc>)>, _> = sqlx::query_as(
        // The later of the member's latest event and latest non-automated
        // report activity in the window, on one
        // database clock read.
        "WITH now AS (SELECT clock_timestamp() - make_interval(secs => $2) AS since)
         SELECT m.did, greatest(e.at, a.at) AS at FROM member_effective m
         CROSS JOIN now
         CROSS JOIN LATERAL (
             SELECT max(created_at) AS at FROM moderation_event
             WHERE created_by = m.did AND created_at >= now.since AND labeler_id = $4
         ) e
         CROSS JOIN LATERAL (
             SELECT max(created_at) AS at FROM report_activity
             WHERE created_by = m.did AND NOT is_automated AND created_at >= now.since
               AND labeler_id = $4
         ) a
         WHERE m.labeler_id = $4 AND m.did <> $1 AND m.did <> ALL($5)
           AND greatest(e.at, a.at) IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM labeler_identity i JOIN labeler l ON l.id = i.labeler_id
                           WHERE i.did = m.did AND i.side = 'public' AND l.kind = 'moderation')
         ORDER BY 2 DESC, m.did LIMIT $3",
    )
    .bind(st.config.service.did.as_str())
    .bind(f64::from(st.config.team.online_window_secs))
    .bind(limit)
    .bind(st.origin.labeler_id)
    .bind(excluded)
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

/// `tools.ozone.team.defs#member` of `did` on the primary, when it is on the
/// roster (the `moderator` of report-layer views).
///
/// # Errors
///
/// A database error.
pub async fn member_view_of(pool: &sqlx::PgPool, did: &str) -> Result<Option<Value>, sqlx::Error> {
    member_view_on(pool, did, PRIMARY).await
}

/// [`member_view_of`] on labeler `labeler`.
///
/// # Errors
///
/// A database error.
pub async fn member_view_on(
    pool: &sqlx::PgPool,
    did: &str,
    labeler: i64,
) -> Result<Option<Value>, sqlx::Error> {
    let row: Option<MemberRow> = sqlx::query_as(&format!(
        "WITH v AS ({MEMBER_VIEW}) SELECT {MEMBER_COLUMNS} FROM v WHERE did = $2"
    ))
    .bind(labeler)
    .bind(did)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(view))
}

async fn member_view(st: &AppState, did: &str) -> Response {
    match member_view_on(&st.pool, did, st.origin.labeler_id).await {
        Ok(Some(v)) => axum::Json(v).into_response(),
        Ok(None) => XrpcError::internal().into_response(),
        Err(e) => internal(e),
    }
}

/// The kryphocron twin's DID is never a member: it signs labels
/// and nothing else. This checks the configured twin's DID; the roster
/// rule of [`crate::model::team::identity_refusal`] covers every twin
/// recorded in the database.
fn not_kryphocron_labeler(st: &AppState, did: &str) -> Result<(), XrpcError> {
    if did == st.config.kryphocron_labeler.did.as_str() {
        Err(XrpcError::invalid_request(
            "the kryphocron twin's DID cannot be a member",
        ))
    } else {
        Ok(())
    }
}

/// The role `token` assigns on the wire, or `400
/// InvalidRequest` when it has none.
async fn wire_role(st: &AppState, token: Role) -> Result<i64, XrpcError> {
    let mut conn = st
        .pool
        .acquire()
        .await
        .map_err(|e| Error::from(e).to_xrpc())?;
    service::wire_default(&mut conn, token)
        .await
        .map_err(|e| Error::from(e).to_xrpc())?
        .map(|r| r.id)
        .ok_or_else(|| XrpcError::invalid_request("no role is assigned for that token"))
}

/// One labeler change by `by`, in its own team transaction.
async fn change(st: &AppState, by: &str, did: &str, c: LabelerChange) -> Result<(), XrpcError> {
    let mut tx = service::begin(&st.pool)
        .await
        .map_err(service::TeamError::to_xrpc)?;
    let r = service::set_labeler_on(
        &mut tx,
        Surface::Wire,
        Actor::Member(by),
        did,
        st.origin.labeler_id,
        c,
    )
    .await;
    service::finish(tx, r)
        .await
        .map_err(service::TeamError::to_xrpc)
}

/// `POST /xrpc/tools.ozone.team.addMember` (`team.assign`).
pub async fn add_member(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let by = match admitted(&st, &headers, ADD_MEMBER, Permission::TeamAssign).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let inp: AddInput = match input(&body) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let r = async {
        did_ok(&inp.did)?;
        not_kryphocron_labeler(&st, &inp.did)?;
        let role = wire_role(&st, role_of(&inp.role)?).await?;
        let has_role: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM member_role
                            WHERE member_did = $1 AND labeler_id = $2 AND role_id IS NOT NULL)",
        )
        .bind(&inp.did)
        .bind(st.origin.labeler_id)
        .fetch_one(&st.pool)
        .await
        .map_err(|e| Error::from(e).to_xrpc())?;
        if has_role {
            return Err(XrpcError::bad_request(
                "MemberAlreadyExists",
                "member already exists",
            ));
        }
        change(
            &st,
            &by,
            &inp.did,
            LabelerChange {
                role: Some(Some(role)),
                disabled: Some(false),
                create: true,
            },
        )
        .await
    }
    .await;
    match r {
        Ok(()) => member_view(&st, &inp.did).await,
        Err(e) => e.into_response(),
    }
}

/// `POST /xrpc/tools.ozone.team.updateMember` (`team.assign`).
pub async fn update_member(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let by = match admitted(&st, &headers, UPDATE_MEMBER, Permission::TeamAssign).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let inp: UpdateInput = match input(&body) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let r = async {
        did_ok(&inp.did)?;
        not_kryphocron_labeler(&st, &inp.did)?;
        let token = inp.role.as_deref().map(role_of).transpose()?;
        let role = match token {
            Some(t) => Some(wire_role(&st, t).await?),
            None => None,
        };
        let mut conn = st
            .pool
            .acquire()
            .await
            .map_err(|e| Error::from(e).to_xrpc())?;
        let owner = inp.did == st.config.service.did.as_str()
            || service::is_service_owner(&mut conn, &inp.did)
                .await
                .map_err(|e| Error::from(e).to_xrpc())?;
        drop(conn);
        if owner {
            return Err(XrpcError::invalid_request("Can not update service owner"));
        }
        change(
            &st,
            &by,
            &inp.did,
            LabelerChange {
                role: role.map(Some),
                disabled: inp.disabled,
                create: false,
            },
        )
        .await
    }
    .await;
    match r {
        Ok(()) => member_view(&st, &inp.did).await,
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct DeleteInput {
    did: String,
}

/// `POST /xrpc/tools.ozone.team.deleteMember` (`team.assign`): the member's
/// role on the origin's labeler removed and its `disabled` flag there
/// cleared, under the hierarchy (never the caller, an owner or a member
/// ranked at or above the caller). A member left with no role anywhere
/// stays on the roster, as `cairn admin member remove-role` leaves one: the
/// roster is the instance's, so a delete on one labeler's origin is that
/// labeler's.
pub async fn delete_member(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let by = match admitted(&st, &headers, DELETE_MEMBER, Permission::TeamAssign).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let inp: DeleteInput = match input(&body) {
        Ok(i) => i,
        Err(e) => return e.into_response(),
    };
    let r = async {
        did_ok(&inp.did)?;
        not_kryphocron_labeler(&st, &inp.did)?;
        if inp.did == by {
            return Err(XrpcError::bad_request(
                "CannotDeleteSelf",
                "You can not delete yourself from the team",
            ));
        }
        let mut conn = st
            .pool
            .acquire()
            .await
            .map_err(|e| Error::from(e).to_xrpc())?;
        let owner = inp.did == st.config.service.did.as_str()
            || service::is_service_owner(&mut conn, &inp.did)
                .await
                .map_err(|e| Error::from(e).to_xrpc())?;
        drop(conn);
        if owner {
            return Err(XrpcError::invalid_request("Can not delete service owner"));
        }
        change(
            &st,
            &by,
            &inp.did,
            LabelerChange {
                role: Some(None),
                disabled: Some(false),
                create: false,
            },
        )
        .await
    }
    .await;
    match r {
        Ok(()) => axum::http::StatusCode::OK.into_response(),
        Err(e) => e.into_response(),
    }
}

/// A roster member as the primary sees it, for the web UI's Team screen
/// and the claim and team pickers.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Member {
    /// The DID.
    pub did: String,
    /// The name of its role on the primary, or empty.
    pub role: String,
    /// The name of its instance role, or empty.
    pub instance_role: String,
    /// No effective assignment on the primary (a flag, or the roster-wide
    /// disable).
    pub disabled: bool,
    /// The handle cairn knows, if any.
    pub handle: Option<String>,
    /// Who last changed the row.
    pub last_updated_by: Option<String>,
    /// When.
    pub updated_at: DateTime<Utc>,
}

/// Every roster member, by DID, as labeler `labeler_id` sees it.
///
/// # Errors
///
/// A database error.
pub async fn all_members(pool: &sqlx::PgPool, labeler_id: i64) -> Result<Vec<Member>, sqlx::Error> {
    sqlx::query_as(
        "SELECT m.did, coalesce(lr.name, '') AS role, coalesce(ir.name, '') AS instance_role,
                NOT EXISTS (SELECT 1 FROM member_effective e
                            WHERE e.did = m.did AND e.labeler_id = $1) AS disabled,
                m.handle, m.last_updated_by, m.updated_at
         FROM member m
         LEFT JOIN member_role mr ON mr.member_did = m.did AND mr.labeler_id = $1
         LEFT JOIN role lr ON lr.id = mr.role_id
         LEFT JOIN role ir ON ir.id = m.instance_role_id
         ORDER BY m.did",
    )
    .bind(labeler_id)
    .fetch_all(pool)
    .await
}
