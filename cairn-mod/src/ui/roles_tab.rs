//! Configure → Roles: the roles in rank
//! order, each with its name, Ozone token, member count and a permission
//! checklist grouped by scope; move up / move down (plain forms, no script);
//! the Ozone wire defaults below. Shown to every member, editable with
//! `instance.roles`. A control the viewer may not use (a role at or above
//! their rank, the owner role, a permission their instance role lacks) is
//! shown disabled with the reason. Every change goes through
//! [`crate::model::team`]: the role hierarchy, a `config_change` row,
//! nothing written on a refusal.

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::actions::Fields;
use super::session::Session;
use super::status::StatusView;
use super::{
    UiState, csrf_field, csrf_refusal, nav, no_store, page, render, see_other, see_other_at,
    signed_in,
};
use crate::auth::roles::{self, Grants, Permission, Perms, Role, Scope};
use crate::error::{Error, XrpcError};
use crate::model::team::{self as service, Actor, NewRole, RolePatch, RoleRow, TeamError};

/// The Configure tab.
pub const ROLES_PATH: &str = "/ui/configure/roles";

/// One permission's checkbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermBox {
    /// The id.
    pub id: &'static str,
    /// What it allows, with the configured client's name in place of
    /// `{client}`.
    pub description: String,
    /// Held by the role.
    pub checked: bool,
    /// Why it cannot be changed here, or empty.
    pub locked: &'static str,
}

/// One role's card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleCard {
    /// Its id.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// Its rank.
    pub rank: i32,
    /// Its Ozone token (`admin`, `moderator`, `triage`, `verifier`).
    pub token: &'static str,
    /// Its Ozone token as the wire names it (`roleVerifier`).
    pub token_label: &'static str,
    /// A built-in role: its token is fixed, shown read-only with no field.
    pub built_in: bool,
    /// Members holding it (instance or labeler).
    pub members: i64,
    /// The instance-scope boxes.
    pub instance: Vec<PermBox>,
    /// The labeler-scope boxes.
    pub labeler: Vec<PermBox>,
    /// Why the role cannot be edited, or empty.
    pub locked: &'static str,
    /// It can move up (below the viewer).
    pub can_up: bool,
    /// It can move down.
    pub can_down: bool,
}

impl RoleCard {
    /// How many instance permissions it holds, in words.
    pub fn instance_held(&self) -> String {
        held(&self.instance)
    }

    /// How many per-labeler permissions it holds, in words.
    pub fn labeler_held(&self) -> String {
        held(&self.labeler)
    }
}

/// How many of `perms` are ticked, as a scope's summary says it.
pub fn held(perms: &[PermBox]) -> String {
    format!(
        "{} of {} held",
        perms.iter().filter(|p| p.checked).count(),
        perms.len()
    )
}

/// One wire default's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireLine {
    /// The token's tier name.
    pub token: &'static str,
    /// The role it assigns, or empty.
    pub role: String,
    /// The roles carrying the token, offered.
    pub options: Vec<String>,
}

/// One option of a token select.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenOption {
    /// The form value (`admin`, …).
    pub value: &'static str,
    /// The wire name (`roleAdmin`, …).
    pub label: &'static str,
}

/// Every token, one option each ([`Role::ALL`]).
pub fn token_options() -> Vec<TokenOption> {
    Role::ALL
        .into_iter()
        .map(|r| TokenOption {
            value: tier(r),
            label: token_label(r),
        })
        .collect()
}

/// A token as the wire names it, without the lexicon prefix.
fn token_label(r: Role) -> &'static str {
    let t = r.token();
    t.strip_prefix("tools.ozone.team.defs#").unwrap_or(t)
}

/// The Roles tab.
#[derive(Template)]
#[template(path = "roles.html")]
pub struct RolesTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its token tier.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The viewer holds `instance.roles`.
    pub can_edit: bool,
    /// The roles.
    pub roles: Vec<RoleCard>,
    /// The new-role form's boxes (instance scope).
    pub new_instance: Vec<PermBox>,
    /// The new-role form's boxes (labeler scope).
    pub new_labeler: Vec<PermBox>,
    /// The wire defaults.
    pub wire: Vec<WireLine>,
    /// The token selects' options.
    pub tokens: Vec<TokenOption>,
}

impl RolesTemplate<'_> {
    /// How many instance permissions the new-role form starts with.
    pub fn new_instance_held(&self) -> String {
        held(&self.new_instance)
    }

    /// How many per-labeler permissions the new-role form starts with.
    pub fn new_labeler_held(&self) -> String {
        held(&self.new_labeler)
    }
}

const LOCK_OWNER: &str = "the owner role cannot be changed";
const LOCK_RANK: &str = "ranked at or above your instance role";
const LOCK_NOT_HELD: &str = "your instance role does not hold it";
const LOCK_ALWAYS: &str = "every role holds it";
const LOCK_NO_PERMISSION: &str = "needs instance.roles";

fn boxes(perms: Perms, editable: bool, mine: Perms, scope: Scope, client: &str) -> Vec<PermBox> {
    Permission::ALL
        .iter()
        .filter(|p| p.scope() == scope)
        .map(|p| PermBox {
            id: p.id(),
            description: p.description().replace("{client}", client),
            checked: perms.has(*p) || *p == Permission::CasesView,
            locked: if *p == Permission::CasesView {
                LOCK_ALWAYS
            } else if !editable {
                ""
            } else if !mine.has(*p) {
                LOCK_NOT_HELD
            } else {
                ""
            },
        })
        .collect()
}

/// The viewer's instance grants and instance rank, when it holds
/// `instance.roles`.
async fn editor(st: &UiState, s: &Session) -> Result<Option<(Grants, i32)>, sqlx::Error> {
    let mut conn = st.pool.acquire().await?;
    let Some(g) = roles::instance_grants(&mut conn, &s.did).await? else {
        return Ok(None);
    };
    if !g.has(Permission::InstanceRoles) {
        return Ok(None);
    }
    let rank: Option<i32> = sqlx::query_scalar(
        "SELECT r.rank FROM member m JOIN role r ON r.id = m.instance_role_id WHERE m.did = $1",
    )
    .bind(&s.did)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(rank.map(|r| (g, r)))
}

fn tier(r: Role) -> &'static str {
    r.as_str()
}

/// `GET /ui/configure/roles`.
pub async fn screen(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let r = async {
        let me = editor(&st, &s).await?;
        let mut conn = st.pool.acquire().await?;
        let all = service::roles(&mut conn).await?;
        // Assignments count on the labelers the member sees only.
        let counts: Vec<(i64, i64)> = sqlx::query_as(&format!(
            "SELECT r.id, (SELECT count(DISTINCT d) FROM (
                 SELECT m.did AS d FROM member m WHERE m.instance_role_id = r.id
                 UNION SELECT mr.member_did FROM member_role mr
                       JOIN labeler l ON l.id = mr.labeler_id
                       WHERE mr.role_id = r.id AND {}) x)
             FROM role r",
            crate::model::labeler::umbrae_gate::sees_sql("l", "$1")
        ))
        .bind(&s.did)
        .fetch_all(&mut *conn)
        .await?;
        let wire: Vec<(String, Option<i64>)> =
            sqlx::query_as("SELECT token, role_id FROM ozone_wire_default ORDER BY token")
                .fetch_all(&mut *conn)
                .await?;
        drop(conn);
        let client = super::client::effective(&st.pool, st.panel.horizon_url.as_deref())
            .await?
            .map_or_else(|| "the client".to_owned(), |c| c.name);
        Ok::<_, sqlx::Error>((me, all, counts, wire, client))
    }
    .await;
    let (me, all, counts, wire, client) = match r {
        Ok(x) => x,
        Err(e) => return Error::from(e).into_response(),
    };
    let (mine, my_rank) = me.map_or((Perms::NONE, i32::MAX), |(g, r)| (g.perms, r));
    let below: Vec<i64> = all
        .iter()
        .filter(|r| !r.is_owner() && r.rank > my_rank)
        .map(|r| r.id)
        .collect();
    let cards = all
        .iter()
        .map(|r| {
            let locked = if r.is_owner() {
                LOCK_OWNER
            } else if me.is_none() {
                LOCK_NO_PERMISSION
            } else if r.rank <= my_rank {
                LOCK_RANK
            } else {
                ""
            };
            let editable = locked.is_empty();
            let pos = below.iter().position(|id| *id == r.id);
            RoleCard {
                id: r.id,
                name: r.name.clone(),
                rank: r.rank,
                token: tier(r.token),
                token_label: token_label(r.token),
                built_in: r.built_in.is_some(),
                members: counts
                    .iter()
                    .find(|(id, _)| *id == r.id)
                    .map_or(0, |(_, n)| *n),
                instance: boxes(r.perms, editable, mine, Scope::Instance, &client),
                labeler: boxes(r.perms, editable, mine, Scope::Labeler, &client),
                locked,
                can_up: pos.is_some_and(|p| p > 0),
                can_down: pos.is_some_and(|p| p + 1 < below.len()),
            }
        })
        .collect();
    let wire = Role::ALL
        .into_iter()
        .map(|t| WireLine {
            token: tier(t),
            role: wire
                .iter()
                .find(|(tok, _)| tok == t.token())
                .and_then(|(_, id)| *id)
                .and_then(|id| all.iter().find(|r| r.id == id))
                .map(|r| r.name.clone())
                .unwrap_or_default(),
            options: all
                .iter()
                .filter(|r| r.token == t && !r.is_owner())
                .map(|r| r.name.clone())
                .collect(),
        })
        .collect();
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let can_edit = me.is_some();
    // A new role starts with the defaults the editor holds (a box it may not
    // tick is locked, so it would not be sent).
    let fresh = roles::NEW_ROLE_PERMS.minus(roles::NEW_ROLE_PERMS.minus(mine));
    no_store(render(
        StatusCode::OK,
        &RolesTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            can_edit,
            roles: cards,
            new_instance: boxes(fresh, can_edit, mine, Scope::Instance, &client),
            new_labeler: boxes(fresh, can_edit, mine, Scope::Labeler, &client),
            wire,
            tokens: token_options(),
        },
    ))
}

fn refused(e: TeamError) -> Response {
    match e {
        TeamError::Refused(x) => no_store(page(
            if x.status().as_u16() == 401 {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            },
            "refused",
            x.body().message.as_deref().unwrap_or("Refused."),
        )),
        other => other.to_xrpc().into_response(),
    }
}

async fn changing(
    st: &UiState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<(Session, Fields), Response> {
    let s = signed_in(&st.pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    Ok((s, Fields::parse(body)))
}

fn perms_of(f: &Fields) -> Result<Perms, XrpcError> {
    let ids: Vec<&str> = f
        .pairs()
        .iter()
        .filter(|(k, _)| k == "perm")
        .map(|(_, v)| v.as_str())
        .collect();
    for id in &ids {
        if Permission::parse(id).is_none() {
            return Err(XrpcError::invalid_request("Unknown permission."));
        }
    }
    Ok(Perms::from_ids(ids))
}

fn token_of(f: &Fields) -> Result<Option<Role>, XrpcError> {
    match f.get("token") {
        "" => Ok(None),
        t => Role::parse(t)
            .map(Some)
            .ok_or_else(|| XrpcError::invalid_request("Unknown Ozone token.")),
    }
}

/// Back to the tab at the section `anchor` (without script; live editing
/// swaps the section in place), or the refusal.
fn done(r: Result<(), TeamError>, anchor: &str) -> Response {
    match r {
        Ok(()) => no_store(see_other_at(ROLES_PATH, anchor)),
        Err(e) => refused(e),
    }
}

/// Role `id`'s card.
fn card(id: i64) -> String {
    format!("role-{id}")
}

fn id_of(f: &Fields) -> Option<i64> {
    f.get("id").parse().ok()
}

fn no_such_role() -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", "No such role."))
}

/// `POST /ui/roles/create`: `name`, `token` (or empty for the suggested
/// one), `perm` (repeated).
pub async fn create(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let new = match (perms_of(&f), token_of(&f)) {
        (Ok(perms), Ok(token)) => NewRole {
            name: f.get("name").trim().to_owned(),
            perms,
            token,
            rank: None,
        },
        (Err(e), _) | (_, Err(e)) => return refused(e.into()),
    };
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r = service::create_role(&mut tx, Actor::Member(&s.did), &new).await;
    // The new role's card.
    match service::finish(tx, r).await {
        Ok(role) => done(Ok(()), &card(role.id)),
        Err(e) => refused(e),
    }
}

/// `POST /ui/roles/update`: `id`, `name`, `token`, `perm` (repeated).
pub async fn update(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(id) = id_of(&f) else {
        return no_such_role();
    };
    let patch = match (perms_of(&f), token_of(&f)) {
        (Ok(perms), Ok(token)) => RolePatch {
            name: Some(f.get("name").trim().to_owned()).filter(|n| !n.is_empty()),
            perms: Some(perms),
            token,
        },
        (Err(e), _) | (_, Err(e)) => return refused(e.into()),
    };
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r = service::update_role(&mut tx, Actor::Member(&s.did), id, &patch)
        .await
        .map(|_| ());
    let back = done(service::finish(tx, r).await, &card(id));
    // Other sections name the role too (the wire defaults).
    if back.status().is_redirection() && super::live::renamed(f.get("name"), f.get("was")) {
        super::live::navigate(back)
    } else {
        back
    }
}

/// `POST /ui/roles/move`: `id`, `dir` (`up` or `down`): swap it with its
/// neighbour among the roles below the viewer.
pub async fn move_role(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(id) = id_of(&f) else {
        return no_such_role();
    };
    let up = f.get("dir") == "up";
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r: Result<(), TeamError> = async {
        let rank: i32 = sqlx::query_scalar(
            "SELECT coalesce((SELECT r.rank FROM member m JOIN role r ON r.id = m.instance_role_id
                              WHERE m.did = $1), 2147483647)",
        )
        .bind(&s.did)
        .fetch_one(tx.after_chain_tip()?)
        .await?;
        let mut order: Vec<i64> = service::roles(tx.after_chain_tip()?)
            .await?
            .into_iter()
            .filter(|r: &RoleRow| !r.is_owner() && r.rank > rank)
            .map(|r| r.id)
            .collect();
        let Some(p) = order.iter().position(|x| *x == id) else {
            return Err(service::rank_refused(LOCK_RANK).into());
        };
        let q = if up { p.checked_sub(1) } else { Some(p + 1) };
        if let Some(q) = q.filter(|q| *q < order.len()) {
            order.swap(p, q);
        }
        service::reorder_roles(&mut tx, Actor::Member(&s.did), &order).await
    }
    .await;
    done(service::finish(tx, r).await, &card(id))
}

/// `POST /ui/roles/delete`: `id`.
pub async fn delete(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(id) = id_of(&f) else {
        return no_such_role();
    };
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r = service::delete_role(&mut tx, Actor::Member(&s.did), id).await;
    // The list, with a notice.
    match service::finish(tx, r).await {
        Ok(()) => no_store(see_other(&nav::with_outcome(
            &format!("{ROLES_PATH}#roles"),
            "deleted",
        ))),
        Err(e) => refused(e),
    }
}

/// `POST /ui/roles/wire`: `token`, `role` (a role's name, or empty for
/// none).
pub async fn wire(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(token)) = token_of(&f) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Unknown Ozone token.",
        ));
    };
    let name = f.get("role").to_owned();
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r: Result<(), TeamError> = async {
        let role = if name.is_empty() {
            None
        } else {
            Some(
                service::role_by_name(tx.after_chain_tip()?, &name)
                    .await?
                    .ok_or_else(|| XrpcError::invalid_request("Unknown role."))?
                    .id,
            )
        };
        service::set_wire_default(&mut tx, Actor::Member(&s.did), token, role).await
    }
    .await;
    done(service::finish(tx, r).await, "roles-wire")
}
