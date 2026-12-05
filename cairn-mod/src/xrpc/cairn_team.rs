//! `tools.cairn.team.*`: cairn's own
//! role API, with the full roles and permissions and no Ozone mapping.
//! Served on the primary's public origin only (roles are instance-wide); a
//! labeler is named by its public DID. Any member (an effective assignment
//! somewhere) may read; each change needs its permission and goes through
//! [`crate::model::team`]: the hierarchy, a `config_change` row, no
//! row on a refusal. Errors: `400 InvalidRequest` (an unknown permission,
//! role or labeler), `400 RoleRankRefused`, `400 PermissionNotHeld`, `400
//! TokenNotHeld`, `400 LastOwner`, `401 AuthenticationRequired` without the
//! permission.

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::AppState;
use super::input::{DEFAULT_JSON_LIMIT, read_json};
use super::moderation::Params;
use crate::auth::roles::{self, PRIMARY, Permission, Perms, Role, require};
use crate::error::{Error, XrpcError};
use crate::model::team::{
    self as service, Actor, LabelerChange, NewRole, RolePatch, RoleRow, Surface,
};

/// `tools.cairn.team.listPermissions`.
pub const LIST_PERMISSIONS: &str = "tools.cairn.team.listPermissions";
/// `tools.cairn.team.listRoles`.
pub const LIST_ROLES: &str = "tools.cairn.team.listRoles";
/// `tools.cairn.team.createRole`.
pub const CREATE_ROLE: &str = "tools.cairn.team.createRole";
/// `tools.cairn.team.updateRole`.
pub const UPDATE_ROLE: &str = "tools.cairn.team.updateRole";
/// `tools.cairn.team.reorderRoles`.
pub const REORDER_ROLES: &str = "tools.cairn.team.reorderRoles";
/// `tools.cairn.team.deleteRole`.
pub const DELETE_ROLE: &str = "tools.cairn.team.deleteRole";
/// `tools.cairn.team.listAssignments`.
pub const LIST_ASSIGNMENTS: &str = "tools.cairn.team.listAssignments";
/// `tools.cairn.team.setAssignment`.
pub const SET_ASSIGNMENT: &str = "tools.cairn.team.setAssignment";
/// `tools.cairn.team.setWireDefault`.
pub const SET_WIRE_DEFAULT: &str = "tools.cairn.team.setWireDefault";
/// `tools.cairn.team.getViewer`.
pub const GET_VIEWER: &str = "tools.cairn.team.getViewer";

/// Every method, for the router.
pub const METHODS: [&str; 10] = [
    LIST_PERMISSIONS,
    LIST_ROLES,
    CREATE_ROLE,
    UPDATE_ROLE,
    REORDER_ROLES,
    DELETE_ROLE,
    LIST_ASSIGNMENTS,
    SET_ASSIGNMENT,
    SET_WIRE_DEFAULT,
    GET_VIEWER,
];

fn db(e: sqlx::Error) -> XrpcError {
    Error::from(e).to_xrpc()
}

fn answer(r: Result<Value, XrpcError>) -> Response {
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The verified caller of `nsid`, when it is a member on this surface
/// ([`roles::wire_member`]: an instance role, or an effective assignment on
/// a labeler with a public identity), on the primary's origin only. Anyone
/// else, a member whose only roles are on Umbrae labelers included, gets a
/// stranger's `401`.
async fn member(st: &AppState, headers: &HeaderMap, nsid: &str) -> Result<String, XrpcError> {
    if st.origin.labeler_id != PRIMARY {
        return Err(XrpcError::new(
            StatusCode::NOT_IMPLEMENTED,
            "MethodNotImplemented",
            Some("tools.cairn.team is served on the primary's origin only"),
        ));
    }
    let authorization = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let verified = st
        .auth
        .verify_header(authorization, nsid)
        .await
        .map_err(|e| e.to_xrpc())?;
    if roles::wire_member(&st.pool, &verified.iss)
        .await
        .map_err(db)?
    {
        Ok(verified.iss)
    } else {
        Err(XrpcError::authentication_required())
    }
}

fn time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Each role's holders on this surface: instance roles, and assignments on
/// labelers with a public identity (an Umbrae labeler has none).
async fn counts(pool: &PgPool) -> Result<Vec<(i64, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.id, (SELECT count(DISTINCT d) FROM (
             SELECT m.did AS d FROM member m WHERE m.instance_role_id = r.id
             UNION SELECT mr.member_did FROM member_role mr
                   JOIN labeler_identity i ON i.labeler_id = mr.labeler_id
                                          AND i.side = 'public'
                   WHERE mr.role_id = r.id) x)
         FROM role r",
    )
    .fetch_all(pool)
    .await
}

fn role_view(r: &RoleRow, counts: &[(i64, i64)]) -> Value {
    json!({
        "id": r.id,
        "name": r.name,
        "rank": r.rank,
        "permissions": r.perms.ids(),
        "ozoneToken": r.token.token(),
        "builtIn": r.built_in.is_some(),
        "assignedCount": counts.iter().find(|(id, _)| *id == r.id).map_or(0, |(_, n)| *n),
    })
}

async fn role_view_of(pool: &PgPool, r: &RoleRow) -> Result<Value, XrpcError> {
    Ok(role_view(r, &counts(pool).await.map_err(db)?))
}

/// `GET /xrpc/tools.cairn.team.listPermissions`.
pub async fn list_permissions(State(st): State<AppState>, headers: HeaderMap) -> Response {
    answer(
        async {
            member(&st, &headers, LIST_PERMISSIONS).await?;
            let list: Vec<Value> = Permission::ALL
                .iter()
                .map(|p| json!({"id": p.id(), "scope": p.scope().as_str(), "description": p.description().replace("{client}", "the client")}))
                .collect();
            Ok(json!({"permissions": list}))
        }
        .await,
    )
}

/// `GET /xrpc/tools.cairn.team.listRoles`.
pub async fn list_roles(State(st): State<AppState>, headers: HeaderMap) -> Response {
    answer(
        async {
            member(&st, &headers, LIST_ROLES).await?;
            let mut conn = st.pool.acquire().await.map_err(db)?;
            let all = service::roles(&mut conn).await.map_err(db)?;
            let c = counts(&st.pool).await.map_err(db)?;
            Ok(json!({"roles": all.iter().map(|r| role_view(r, &c)).collect::<Vec<_>>()}))
        }
        .await,
    )
}

fn perms_of(ids: &[String]) -> Result<Perms, XrpcError> {
    for id in ids {
        if Permission::parse(id).is_none() {
            return Err(XrpcError::invalid_request(format!(
                "unknown permission {id}"
            )));
        }
    }
    Ok(Perms::from_ids(ids.iter().map(String::as_str)))
}

fn token_of(t: Option<&str>) -> Result<Option<Role>, XrpcError> {
    t.map(|t| {
        Role::from_token(t).ok_or_else(|| XrpcError::invalid_request("unsupported Ozone token"))
    })
    .transpose()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInput {
    name: String,
    permissions: Vec<String>,
    #[serde(default)]
    ozone_token: Option<String>,
    #[serde(default)]
    rank: Option<i32>,
}

/// `POST /xrpc/tools.cairn.team.createRole`.
pub async fn create_role(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    answer(
        async {
            let did = member(&st, &headers, CREATE_ROLE).await?;
            let i: CreateInput = read_json(&body, DEFAULT_JSON_LIMIT)?;
            let new = NewRole {
                name: i.name,
                perms: perms_of(&i.permissions)?,
                token: token_of(i.ozone_token.as_deref())?,
                rank: i.rank,
            };
            let mut tx = service::begin(&st.pool).await.map_err(|e| e.to_xrpc())?;
            let r = service::create_role(&mut tx, Actor::Member(&did), &new).await;
            let row = service::finish(tx, r).await.map_err(|e| e.to_xrpc())?;
            role_view_of(&st.pool, &row).await
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInput {
    id: i64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    permissions: Option<Vec<String>>,
    #[serde(default)]
    ozone_token: Option<String>,
}

/// `POST /xrpc/tools.cairn.team.updateRole`.
pub async fn update_role(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    answer(
        async {
            let did = member(&st, &headers, UPDATE_ROLE).await?;
            let i: UpdateInput = read_json(&body, DEFAULT_JSON_LIMIT)?;
            let patch = RolePatch {
                name: i.name,
                perms: i.permissions.as_deref().map(perms_of).transpose()?,
                token: token_of(i.ozone_token.as_deref())?,
            };
            let mut tx = service::begin(&st.pool).await.map_err(|e| e.to_xrpc())?;
            let r = service::update_role(&mut tx, Actor::Member(&did), i.id, &patch).await;
            let row = service::finish(tx, r).await.map_err(|e| e.to_xrpc())?;
            role_view_of(&st.pool, &row).await
        }
        .await,
    )
}

#[derive(Deserialize)]
struct ReorderInput {
    ids: Vec<i64>,
}

/// `POST /xrpc/tools.cairn.team.reorderRoles`.
pub async fn reorder_roles(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    answer(
        async {
            let did = member(&st, &headers, REORDER_ROLES).await?;
            let i: ReorderInput = read_json(&body, DEFAULT_JSON_LIMIT)?;
            let mut tx = service::begin(&st.pool).await.map_err(|e| e.to_xrpc())?;
            let r = service::reorder_roles(&mut tx, Actor::Member(&did), &i.ids).await;
            service::finish(tx, r).await.map_err(|e| e.to_xrpc())?;
            Ok(json!({}))
        }
        .await,
    )
}

#[derive(Deserialize)]
struct DeleteInput {
    id: i64,
}

/// `POST /xrpc/tools.cairn.team.deleteRole`.
pub async fn delete_role(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    answer(
        async {
            let did = member(&st, &headers, DELETE_ROLE).await?;
            let i: DeleteInput = read_json(&body, DEFAULT_JSON_LIMIT)?;
            let mut tx = service::begin(&st.pool).await.map_err(|e| e.to_xrpc())?;
            let r = service::delete_role(&mut tx, Actor::Member(&did), i.id).await;
            service::finish(tx, r).await.map_err(|e| e.to_xrpc())?;
            Ok(json!({}))
        }
        .await,
    )
}

/// A labeler's id from its public DID.
async fn labeler_by_did(pool: &PgPool, did: &str) -> Result<i64, XrpcError> {
    sqlx::query_scalar("SELECT labeler_id FROM labeler_identity WHERE did = $1 AND side = 'public'")
        .bind(did)
        .fetch_optional(pool)
        .await
        .map_err(db)?
        .ok_or_else(|| XrpcError::invalid_request("no labeler has that DID"))
}

type AssignmentRow = (
    String,
    Option<String>,
    Option<i64>,
    bool,
    Option<String>,
    Option<DateTime<Utc>>,
    String,
);

/// `GET /xrpc/tools.cairn.team.listAssignments`.
pub async fn list_assignments(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    answer(
        async {
            let did = member(&st, &headers, LIST_ASSIGNMENTS).await?;
            let p = Params::parse(q.as_deref());
            let limit = p.limit(50, 100)?;
            let labeler = match p.one("labeler") {
                Some(l) => Some(labeler_by_did(&st.pool, l).await?),
                None => None,
            };
            let mut conn = st.pool.acquire().await.map_err(db)?;
            let instance = roles::instance_grants(&mut conn, &did)
                .await
                .map_err(db)?
                .is_some_and(|g| g.has(Permission::InstanceMembers));
            if !instance {
                match labeler {
                    Some(l) => {
                        require(
                            roles::grants_on(&mut conn, &did, l).await.map_err(db)?,
                            Permission::CasesView,
                        )?;
                    }
                    None => return Err(roles::not_held(Permission::InstanceMembers)),
                }
            }
            // Instance roles have no labeler (key 0); labeler roles their id.
            // Only labelers with a public identity are named here, so an
            // Umbrae labeler's assignments never appear.
            let rows: Vec<AssignmentRow> = sqlx::query_as(
                "WITH a AS (
                     SELECT m.did AS member, NULL::text AS labeler, m.instance_role_id AS role,
                            m.disabled, m.last_updated_by AS by, m.updated_at AS at, 0::bigint AS lid
                     FROM member m WHERE m.instance_role_id IS NOT NULL
                     UNION ALL
                     SELECT mr.member_did, i.did, mr.role_id, mr.disabled, mr.granted_by,
                            mr.granted_at, mr.labeler_id
                     FROM member_role mr
                     JOIN labeler_identity i ON i.labeler_id = mr.labeler_id
                                             AND i.side = 'public')
                 SELECT member, labeler, role, disabled, by, at,
                        member || ' ' || lpad(lid::text, 20, '0') AS key
                 FROM a
                 WHERE ($1::bigint IS NULL OR lid = $1)
                   AND ($2::text IS NULL OR member = $2)
                   AND ($3::text IS NULL OR member || ' ' || lpad(lid::text, 20, '0') > $3)
                 ORDER BY key LIMIT $4",
            )
            .bind(labeler)
            .bind(p.one("member"))
            .bind(p.one("cursor"))
            .bind(limit)
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
            let cursor = (rows.len() as i64 == limit)
                .then(|| rows.last().map(|r| r.6.clone()))
                .flatten();
            let list: Vec<Value> = rows
                .into_iter()
                .map(|(member, labeler, role, disabled, by, at, _)| {
                    let mut v = json!({"member": member, "disabled": disabled});
                    if let Some(l) = labeler {
                        v["labeler"] = l.into();
                    }
                    if let Some(r) = role {
                        v["role"] = r.into();
                    }
                    if let Some(b) = by {
                        v["grantedBy"] = b.into();
                    }
                    if let Some(t) = at {
                        v["grantedAt"] = time(t).into();
                    }
                    v
                })
                .collect();
            let mut body = json!({"assignments": list});
            if let Some(c) = cursor {
                body["cursor"] = c.into();
            }
            Ok(body)
        }
        .await,
    )
}

#[derive(Deserialize)]
struct SetInput {
    member: String,
    #[serde(default)]
    labeler: Option<String>,
    #[serde(default)]
    role: Option<i64>,
    #[serde(default)]
    disabled: Option<bool>,
}

/// `POST /xrpc/tools.cairn.team.setAssignment`.
pub async fn set_assignment(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    answer(
        async {
            let did = member(&st, &headers, SET_ASSIGNMENT).await?;
            let i: SetInput = read_json(&body, DEFAULT_JSON_LIMIT)?;
            if proto_blue::syntax::Did::new(&i.member).is_err() {
                return Err(XrpcError::invalid_request("member must be a DID"));
            }
            if i.member == st.config.kryphocron_labeler.did.as_str() {
                return Err(XrpcError::invalid_request(
                    "the kryphocron twin's DID cannot be a member",
                ));
            }
            let labeler = match &i.labeler {
                Some(l) => Some(labeler_by_did(&st.pool, l).await?),
                None => None,
            };
            let me = Actor::Member(&did);
            let mut tx = service::begin(&st.pool).await.map_err(|e| e.to_xrpc())?;
            let r = match labeler {
                Some(l) => {
                    let role = match (i.role, i.disabled) {
                        (Some(r), _) => Some(Some(r)),
                        (None, None) => Some(None),
                        (None, Some(_)) => None,
                    };
                    service::set_labeler_on(
                        &mut tx,
                        Surface::Wire,
                        me,
                        &i.member,
                        l,
                        LabelerChange {
                            role,
                            disabled: i.disabled,
                            create: i.role.is_some(),
                        },
                    )
                    .await
                }
                None => match (i.role, i.disabled) {
                    (Some(r), d) => {
                        let first = service::set_instance_role_on(
                            &mut tx,
                            Surface::Wire,
                            me,
                            &i.member,
                            Some(r),
                            true,
                        )
                        .await;
                        match (first, d) {
                            (Ok(()), Some(d)) => {
                                service::set_disabled_on(&mut tx, Surface::Wire, me, &i.member, d)
                                    .await
                            }
                            (other, _) => other,
                        }
                    }
                    (None, Some(d)) => {
                        service::set_disabled_on(&mut tx, Surface::Wire, me, &i.member, d).await
                    }
                    (None, None) => {
                        service::set_instance_role_on(
                            &mut tx,
                            Surface::Wire,
                            me,
                            &i.member,
                            None,
                            false,
                        )
                        .await
                    }
                },
            };
            service::finish(tx, r).await.map_err(|e| e.to_xrpc())?;
            Ok(json!({}))
        }
        .await,
    )
}

#[derive(Deserialize)]
struct WireInput {
    token: String,
    #[serde(default)]
    role: Option<i64>,
}

/// `POST /xrpc/tools.cairn.team.setWireDefault`.
pub async fn set_wire_default(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    answer(
        async {
            let did = member(&st, &headers, SET_WIRE_DEFAULT).await?;
            let i: WireInput = read_json(&body, DEFAULT_JSON_LIMIT)?;
            let token = token_of(Some(&i.token))?.expect("a token was given");
            let mut tx = service::begin(&st.pool).await.map_err(|e| e.to_xrpc())?;
            let r = service::set_wire_default(&mut tx, Actor::Member(&did), token, i.role).await;
            service::finish(tx, r).await.map_err(|e| e.to_xrpc())?;
            Ok(json!({}))
        }
        .await,
    )
}

/// `GET /xrpc/tools.cairn.team.getViewer`.
pub async fn get_viewer(State(st): State<AppState>, headers: HeaderMap) -> Response {
    answer(
        async {
            let did = member(&st, &headers, GET_VIEWER).await?;
            let mut conn = st.pool.acquire().await.map_err(db)?;
            let instance_role: Option<i64> =
                sqlx::query_scalar("SELECT instance_role_id FROM member WHERE did = $1")
                    .bind(&did)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(db)?
                    .flatten();
            let instance = roles::instance_grants(&mut conn, &did)
                .await
                .map_err(db)?
                .map_or(Perms::NONE, |g| g.perms);
            let on: Vec<(i64, String, Option<i64>)> = sqlx::query_as(
                "SELECT e.labeler_id, i.did, e.role_id FROM member_effective e
                 JOIN labeler_identity i ON i.labeler_id = e.labeler_id AND i.side = 'public'
                 WHERE e.did = $1 ORDER BY e.labeler_id",
            )
            .bind(&did)
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
            let mut labelers = Vec::with_capacity(on.len());
            for (id, ldid, role) in on {
                let Some(g) = roles::grants_on(&mut conn, &did, id).await.map_err(db)? else {
                    continue;
                };
                let mut v = json!({
                    "labeler": ldid,
                    "permissions": g.perms.labeler_scope().ids(),
                    "ozoneToken": g.token.token(),
                });
                if let Some(r) = role {
                    v["role"] = r.into();
                }
                labelers.push(v);
            }
            let mut body = json!({
                "did": did,
                "instancePermissions": instance.ids(),
                "labelers": labelers,
            });
            if let Some(r) = instance_role {
                body["instanceRole"] = r.into();
            }
            Ok(body)
        }
        .await,
    )
}

#[cfg(test)]
#[path = "cairn_team_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "cairn_team_umbrae_tests.rs"]
mod umbrae_tests;
