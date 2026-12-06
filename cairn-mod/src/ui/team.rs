//! The Team screen and the labeler switcher, over [`crate::model::team`].
//!
//! - **The switcher** (`GET /ui/labeler`, `POST /ui/labeler`): the labelers
//!   where the member has an effective assignment (an instance role counts
//!   for every labeler), the current one marked; choosing one sets
//!   `ui_session.labeler_id` for this session and goes back to `to` (a
//!   `/ui/` path). `GET /ui/labeler?labeler=<id>&to=…` offers that one
//!   labeler (the subject screen's "Also a case at" links).
//! - **Team, per labeler** (`GET /ui/team`, the session's labeler, or
//!   `?labeler=<id>`): each member with a role there or an instance role, by
//!   verified handle with the DID as its tooltip ([`super::handles`]), their
//!   instance role, their role on the
//!   labeler and its `disabled` flag. With `team.assign` on the labeler:
//!   add a member by handle or DID with a role, change a role, disable and
//!   re-enable, remove from the labeler.
//! - **Team, instance view** (`?scope=instance`, `instance.members`): every
//!   member with their instance role and their role on each labeler; add a
//!   member with an instance role and a role per labeler, change the
//!   instance role, disable and re-enable roster-wide, remove from the team
//!   (every role).
//!
//! Each member is a card ([`TeamLine`], `templates/member_card.html`, shared
//! with a labeler's Team tab): avatar and handle, the role as a pill, extra
//! roles as chips, the state as a pill; the controls folded under "Change",
//! Remove last. The owner's card has none.
//!
//! Every action goes through the service layer: the role hierarchy, a
//! `config_change` row per change, nothing written on a refusal. A handle
//! is resolved both ways; the DID is stored, the handle shown.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sqlx::PgPool;

use super::actions::Fields;
use super::session::Session;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{self, Permission};
use crate::error::{Error, XrpcError};
use crate::model::labeler::umbrae_gate;
use crate::model::team::{self as service, Actor, LabelerChange, TeamError};

/// The Team screen.
pub const TEAM_PATH: &str = "/ui/team";
/// The labeler switcher.
pub const SWITCH_PATH: &str = "/ui/labeler";

/// One labeler, as the screens name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelerOption {
    /// Its id.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// `moderation` or `labels_only`.
    pub kind: String,
    /// The selected one (on any of its layers).
    pub current: bool,
    /// Its Umbrae layer's row, while that layer is on. It is never offered
    /// as a labeler of its own: choosing it chooses its labeler, whose
    /// lists show the layer ([`super::layer`]).
    pub umbrae: Option<i64>,
    /// Its state (`active`, `draft`, `retired`).
    pub state: String,
    /// It has a Kryphocron twin.
    pub kryphocron: bool,
    /// It is an Umbrae labeler.
    pub umbrae_labeler: bool,
}

impl LabelerOption {
    /// Its card on the switcher, going to `to` once chosen.
    fn card(&self, to: &str) -> super::labelers::LabelerCard {
        let mut c = super::labelers::LabelerCard::brief(
            self.id,
            self.name.clone(),
            &self.kind,
            &self.state,
            super::labelers::layers_of(self.umbrae_labeler, self.kryphocron, self.umbrae.is_some()),
            self.current,
        );
        c.switch_to = to.to_owned();
        c
    }
}

/// The SQL columns of a [`LabelerOption`] beyond id, name and kind, of
/// labeler `l`: its state, whether it is an Umbrae labeler, and whether it
/// has a Kryphocron twin.
const OPTION_FACTS: &str = "l.state, l.umbrae_id IS NOT NULL,
    EXISTS (SELECT 1 FROM labeler_identity k WHERE k.labeler_id = l.id AND k.side = 'kryphocron')";

/// Every labeler member `did` sees, by id (not a deleted one, and not a
/// labeler's Umbrae layer, which is part of its labeler).
async fn labelers(
    pool: &PgPool,
    did: &str,
    current: i64,
) -> Result<Vec<LabelerOption>, sqlx::Error> {
    let rows: Vec<(i64, String, String, String, bool, bool)> = sqlx::query_as(&format!(
        "SELECT l.id, l.display_name, l.kind, {OPTION_FACTS} FROM labeler l
         WHERE l.state <> 'deleted' AND l.hidden_at IS NULL AND l.umbrae_twin_of IS NULL
           AND {}
         ORDER BY l.id",
        umbrae_gate::sees_sql("l", "$1")
    ))
    .bind(did)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, name, kind, state, umbrae_labeler, kryphocron)| LabelerOption {
                current: id == current,
                id,
                name,
                kind,
                umbrae: None,
                state,
                kryphocron,
                umbrae_labeler,
            },
        )
        .collect())
}

/// The labelers where `did` has an effective assignment, each with its
/// Umbrae layer when that is on (a layer is never listed by itself).
async fn my_labelers(
    pool: &PgPool,
    did: &str,
    current: i64,
) -> Result<Vec<LabelerOption>, sqlx::Error> {
    type Row = (i64, String, String, Option<i64>, String, bool, bool);
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT l.id, l.display_name, l.kind,
                (SELECT t.id FROM labeler t
                 WHERE t.umbrae_twin_of = l.id AND t.state = 'active' AND {}),
                {OPTION_FACTS}
         FROM labeler l
         WHERE EXISTS (SELECT 1 FROM member_effective e WHERE e.did = $1 AND e.labeler_id = l.id)
           AND l.umbrae_twin_of IS NULL AND {}
         ORDER BY l.id",
        umbrae_gate::sees_sql("t", "$1"),
        umbrae_gate::sees_sql("l", "$1")
    ))
    .bind(did)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(id, name, kind, umbrae, state, umbrae_labeler, kryphocron)| LabelerOption {
                current: id == current || umbrae == Some(current),
                id,
                name,
                kind,
                umbrae,
                state,
                kryphocron,
                umbrae_labeler,
            },
        )
        .collect())
}

/// A `to` that stays on cairn's UI.
fn safe_to(to: &str) -> String {
    super::nav::return_to_or(to, "/ui").to_owned()
}

/// The switcher page.
#[derive(Template)]
#[template(path = "switcher.html")]
pub struct SwitcherTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its token tier.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The labelers offered, as cards that go back to `to` once chosen.
    pub labelers: Vec<super::labelers::LabelerCard>,
}

/// `GET /ui/labeler`'s query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SwitchQuery {
    /// Offer this labeler only.
    pub labeler: Option<i64>,
    /// Where to go after.
    pub to: String,
}

/// `GET /ui/labeler`.
pub async fn switcher(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<SwitchQuery>,
) -> Response {
    // The switcher must work from a labeler where the member has no role.
    let s = match switchable(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut offered = match my_labelers(&st.pool, &s.0, s.1).await {
        Ok(l) => l,
        Err(e) => return Error::from(e).into_response(),
    };
    if let Some(id) = q.labeler {
        offered.retain(|l| l.id == id || l.umbrae == Some(id));
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &SwitcherTemplate {
            status: &status,
            did: &s.0,
            role: "",
            csrf: &s.2,
            labelers: {
                let to = safe_to(&q.to);
                offered.iter().map(|l| l.card(&to)).collect()
            },
        },
    ))
}

/// `(did, labeler, csrf, token hash)` of a session whose member may sign in,
/// whether or not it holds a role on its current labeler.
async fn switchable(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<(String, i64, String, Vec<u8>), Response> {
    use super::session::{Standing, csrf_of, standing, token_of};
    let token = token_of(headers).ok_or_else(|| no_store(see_other("/ui/login")))?;
    match standing(pool, headers).await {
        Ok(Standing::None) => return Err(no_store(see_other("/ui/login"))),
        Ok(_) => {}
        Err(e) => return Err(Error::from(e).into_response()),
    }
    let hash = super::session::token_hash(&token);
    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT did, labeler_id FROM ui_session WHERE token_hash = $1")
            .bind(&hash)
            .fetch_optional(pool)
            .await
            .map_err(|e| Error::from(e).into_response())?;
    let Some((did, labeler)) = row else {
        return Err(no_store(see_other("/ui/login")));
    };
    Ok((did, labeler, csrf_of(&token), hash))
}

/// `POST /ui/labeler`: `csrf`, `labeler`, `to`.
pub async fn switch(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match switchable(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let f = Fields::parse(&body);
    let submitted = Some(f.get("csrf")).filter(|c| !c.is_empty()).or_else(|| {
        headers
            .get(super::session::CSRF_HEADER)
            .and_then(|v| v.to_str().ok())
    });
    if !submitted.is_some_and(|c| super::session::same_token(c, &s.2)) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "The request is missing its CSRF token.",
        ));
    }
    let Ok(id) = f.get("labeler").parse::<i64>() else {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "Pick a labeler."));
    };
    let mine = match my_labelers(&st.pool, &s.0, s.1).await {
        Ok(l) => l,
        Err(e) => return Error::from(e).into_response(),
    };
    // A labeler; its Umbrae layer's row (an older link) selects the labeler
    // itself, since a session never sits on a layer.
    let Some(id) = mine
        .iter()
        .find(|l| l.id == id || l.umbrae == Some(id))
        .map(|l| l.id)
    else {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "You hold no role on that labeler.",
        ));
    };
    if let Err(e) = sqlx::query("UPDATE ui_session SET labeler_id = $2 WHERE token_hash = $1")
        .bind(&s.3)
        .bind(id)
        .execute(&st.pool)
        .await
    {
        return Error::from(e).into_response();
    }
    let umbrae = umbrae_gate::is_umbrae_id(&st.pool, id).await;
    crate::labeler_log!(umbrae, INFO, event = "ui_labeler_selected", did = %s.0, labeler = id);
    no_store(see_other(&safe_to(f.get("to"))))
}

/// One member card of the Team screen and of a labeler's Team tab
/// (`templates/member_card.html`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamLine {
    /// The DID (shown by its handle).
    pub did: String,
    /// The handle cairn knows, or empty.
    pub handle: String,
    /// The avatar's public path, or empty.
    pub avatar: String,
    /// The instance role's name, or empty.
    pub instance_role: String,
    /// The role on the labeler (labeler view), or empty.
    pub role: String,
    /// The role the card's pill shows, or empty: the role on the labeler
    /// (else the instance role) in the labeler view, the instance role in
    /// the instance view.
    pub pill: String,
    /// The card's small chips: the instance role beside a labeler role, or
    /// each labeler's role (`name: role`, instance view).
    pub extras: Vec<String>,
    /// The labeler's `disabled` flag (labeler view).
    pub flagged: bool,
    /// The roster-wide disable.
    pub disabled: bool,
}

/// The Team screen.
#[derive(Template)]
#[template(path = "team.html")]
pub struct TeamTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its token tier.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The instance view.
    pub instance: bool,
    /// The labeler shown (labeler view).
    pub labeler: i64,
    /// Its name.
    pub labeler_name: String,
    /// Every labeler (the instance view's add form, the labeler links).
    pub labelers: Vec<LabelerOption>,
    /// The viewer may assign on this labeler (`team.assign`).
    pub can_assign: bool,
    /// The viewer holds `instance.members`.
    pub can_instance: bool,
    /// Every role's name but `owner`'s, by rank.
    pub roles: Vec<String>,
    /// The members.
    pub members: Vec<TeamLine>,
    /// A confirmation, or empty.
    pub done: String,
}

/// `GET /ui/team`'s query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct TeamQuery {
    /// The labeler (default: the session's).
    pub labeler: Option<i64>,
    /// `instance` for the instance view.
    pub scope: String,
    /// A confirmation to show.
    pub done: String,
}

type LineRow = (
    String,
    Option<String>,
    String,
    String,
    Vec<String>,
    bool,
    bool,
);

/// Every member with a role on `labeler` (or "disabled here" there) or an
/// instance role, as cards: the Team screen's labeler view and the
/// labeler's Team tab.
pub(crate) async fn labeler_lines(
    pool: &PgPool,
    labeler: i64,
) -> Result<Vec<TeamLine>, sqlx::Error> {
    let rows: Vec<LineRow> = sqlx::query_as(
        "SELECT m.did, m.handle, coalesce(ir.name, ''), coalesce(lr.name, ''),
                ARRAY[]::text[], coalesce(mr.disabled, false), m.disabled
         FROM member m
         LEFT JOIN member_role mr ON mr.member_did = m.did AND mr.labeler_id = $1
         LEFT JOIN role lr ON lr.id = mr.role_id
         LEFT JOIN role ir ON ir.id = m.instance_role_id
         WHERE mr.role_id IS NOT NULL OR coalesce(mr.disabled, false)
            OR m.instance_role_id IS NOT NULL
         ORDER BY coalesce(m.handle, m.did), m.did",
    )
    .bind(labeler)
    .fetch_all(pool)
    .await?;
    with_avatars(pool, rows.into_iter().map(|r| line(r, false)).collect()).await
}

/// Every member, with their role on each labeler the viewer `did` sees.
async fn instance_lines(pool: &PgPool, did: &str) -> Result<Vec<TeamLine>, sqlx::Error> {
    let rows: Vec<LineRow> = sqlx::query_as(&format!(
        "SELECT m.did, m.handle, coalesce(ir.name, ''), ''::text,
                coalesce((SELECT array_agg(l.display_name || ': ' || coalesce(r.name, '-')
                                           || CASE WHEN mr.disabled THEN ' (disabled here)' ELSE '' END
                                           ORDER BY l.id)
                          FROM member_role mr JOIN labeler l ON l.id = mr.labeler_id
                          LEFT JOIN role r ON r.id = mr.role_id
                          WHERE mr.member_did = m.did AND {}), ARRAY[]::text[]),
                false, m.disabled
         FROM member m
         LEFT JOIN role ir ON ir.id = m.instance_role_id
         WHERE m.instance_role_id IS NOT NULL
            OR EXISTS (SELECT 1 FROM member_role x
                       WHERE x.member_did = m.did AND x.role_id IS NOT NULL)
         ORDER BY coalesce(m.handle, m.did), m.did",
        umbrae_gate::sees_sql("l", "$1")
    ))
    .bind(did)
    .fetch_all(pool)
    .await?;
    with_avatars(pool, rows.into_iter().map(|r| line(r, true)).collect()).await
}

/// A card of the instance view (`instance`) or a labeler's.
fn line(r: LineRow, instance: bool) -> TeamLine {
    let (did, handle, instance_role, role, labeler_roles, flagged, disabled) = r;
    let (pill, extras) = if instance {
        (instance_role.clone(), labeler_roles)
    } else if role.is_empty() {
        (instance_role.clone(), vec!["every labeler".to_owned()])
    } else if instance_role.is_empty() {
        (role.clone(), Vec::new())
    } else {
        (
            role.clone(),
            vec![format!("{instance_role} on every labeler")],
        )
    };
    TeamLine {
        did,
        handle: handle.unwrap_or_default(),
        avatar: String::new(),
        instance_role,
        role,
        pill,
        extras,
        flagged,
        disabled,
    }
}

/// `lines` with each member's avatar, from its captured profile.
async fn with_avatars(
    pool: &PgPool,
    mut lines: Vec<TeamLine>,
) -> Result<Vec<TeamLine>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    for l in &mut lines {
        l.avatar = super::preview::avatar(&mut conn, &l.did).await?;
    }
    Ok(lines)
}

async fn powers(pool: &PgPool, did: &str, labeler: i64) -> Result<(bool, bool), sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let assign = roles::grants_on(&mut conn, did, labeler)
        .await?
        .is_some_and(|g| g.has(Permission::TeamAssign));
    let instance = roles::instance_grants(&mut conn, did)
        .await?
        .is_some_and(|g| g.has(Permission::InstanceMembers));
    Ok((assign, instance))
}

/// `GET /ui/team`.
pub async fn team(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<TeamQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let labeler = q.labeler.unwrap_or(s.labeler_id);
    // An Umbrae layer's team is its labeler's.
    let labeler = match st.pool.acquire().await {
        Ok(mut conn) => match umbrae_gate::lists_of(&mut conn, labeler).await {
            Ok(id) => id,
            Err(e) => return Error::from(e).into_response(),
        },
        Err(e) => return Error::from(e).into_response(),
    };
    let r = async {
        // A labeler the member does not see is shown as an unknown id is.
        let shown = super::visibility::as_seen(&st.pool, &s.did, labeler).await?;
        let (can_assign, can_instance) = powers(&st.pool, &s.did, shown).await?;
        // The Team link opens on the whole team for a member who may manage
        // it; a labeler's page is one click away.
        let instance =
            q.scope == "instance" || (q.scope.is_empty() && q.labeler.is_none() && can_instance);
        let all = labelers(&st.pool, &s.did, labeler).await?;
        let labeler_name = all
            .iter()
            .find(|l| l.id == labeler)
            .map(|l| l.name.clone())
            .unwrap_or_default();
        let members = if instance {
            instance_lines(&st.pool, &s.did).await?
        } else {
            labeler_lines(&st.pool, shown).await?
        };
        let mut conn = st.pool.acquire().await?;
        let role_names: Vec<String> = service::roles(&mut conn)
            .await?
            .into_iter()
            .filter(|r| !r.is_owner())
            .map(|r| r.name)
            .collect();
        Ok::<_, sqlx::Error>((
            can_assign,
            can_instance,
            instance,
            all,
            labeler_name,
            members,
            role_names,
        ))
    }
    .await;
    let (can_assign, can_instance, instance, all, labeler_name, members, role_names) = match r {
        Ok(x) => x,
        Err(e) => return Error::from(e).into_response(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &TeamTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            instance,
            labeler,
            labeler_name,
            labelers: all,
            can_assign,
            can_instance,
            roles: role_names,
            members,
            done: q.done,
        },
    ))
}

/// A refusal page for a team change.
fn refused(e: TeamError) -> Response {
    match e {
        TeamError::Refused(x) => {
            let status = match (x.status().as_u16(), &*x.body().error) {
                (401, _) => StatusCode::FORBIDDEN,
                (_, "MemberNotFound") => StatusCode::NOT_FOUND,
                _ => StatusCode::BAD_REQUEST,
            };
            no_store(page(
                status,
                "refused",
                x.body().message.as_deref().unwrap_or("Refused."),
            ))
        }
        other => other.to_xrpc().into_response(),
    }
}

/// Where a change goes back to.
fn back(f: &Fields, done: Option<&str>) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    if f.get("scope") == "instance" {
        q.append_pair("scope", "instance");
    } else if !f.get("labeler").is_empty() {
        q.append_pair("labeler", f.get("labeler"));
    }
    if let Some(d) = done {
        q.append_pair("done", d);
    }
    let q = q.finish();
    if q.is_empty() {
        TEAM_PATH.to_owned()
    } else {
        format!("{TEAM_PATH}?{q}")
    }
}

/// The labeler a form names (default: the session's).
fn labeler_of(s: &Session, f: &Fields) -> i64 {
    f.get("labeler").parse().unwrap_or(s.labeler_id)
}

/// A role named in a form (`""` = none).
async fn role_named(tx: &mut crate::db::OrderedTx, name: &str) -> Result<Option<i64>, TeamError> {
    if name.is_empty() {
        return Ok(None);
    }
    let r = service::role_by_name(tx.after_chain_tip()?, name)
        .await?
        .ok_or_else(|| XrpcError::invalid_request("Unknown role."))?;
    Ok(Some(r.id))
}

/// The common start of a change: the session and its CSRF check.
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

/// `POST /ui/team/add`: `who` (a handle or DID), `role` (on `labeler`),
/// `instance_role`, and on the instance view `role_<labeler id>` per
/// labeler.
pub async fn add(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let account = match st.flows.account(f.get("who")).await {
        Ok(a) => a,
        Err(e) => {
            return no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                &format!("That account could not be found: {e}."),
            ));
        }
    };
    if account.did == st.kryphocron_labeler_did {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "A kryphocron twin's DID cannot be a member.",
        ));
    }
    let mut per_labeler: Vec<(i64, String)> = f
        .pairs()
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix("role_")
                .and_then(|id| id.parse().ok())
                .filter(|_| !v.is_empty())
                .map(|id| (id, v.clone()))
        })
        .collect();
    if !f.get("role").is_empty() {
        per_labeler.push((labeler_of(&s, &f), f.get("role").to_owned()));
    }
    let instance_role = f.get("instance_role").to_owned();
    if per_labeler.is_empty() && instance_role.is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Pick a role for the new member.",
        ));
    }
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r: Result<(), TeamError> = async {
        let me = Actor::Member(&s.did);
        // Every permission the form needs is checked before a role name is
        // looked up, so a caller without one learns nothing of the roles.
        if !instance_role.is_empty() {
            service::may_manage_members(tx.after_chain_tip()?, me).await?;
        }
        for (labeler, _) in &per_labeler {
            service::may_assign(tx.after_chain_tip()?, me, *labeler).await?;
        }
        if let Some(id) = role_named(&mut tx, &instance_role).await? {
            service::set_instance_role(&mut tx, me, &account.did, Some(id), true).await?;
        }
        for (labeler, name) in &per_labeler {
            let id = role_named(&mut tx, name).await?;
            service::set_labeler(
                &mut tx,
                me,
                &account.did,
                *labeler,
                LabelerChange {
                    role: Some(id),
                    disabled: Some(false),
                    create: true,
                },
            )
            .await?;
        }
        if let Some(h) = &account.handle {
            sqlx::query("UPDATE member SET handle = $2 WHERE did = $1")
                .bind(&account.did)
                .bind(h)
                .execute(tx.after_chain_tip()?)
                .await?;
        }
        Ok(())
    }
    .await;
    match service::finish(tx, r).await {
        Ok(()) => {
            tracing::info!(event = "ui_member_added", member = %account.did, by = %s.did);
            // A handle just verified both ways is shown at once.
            if account.handle.is_some() {
                super::handles::names().note(&account.did, account.handle.clone());
            }
            no_store(see_other(&back(
                &f,
                Some(&format!("{} is on the team", account.did)),
            )))
        }
        Err(e) => refused(e),
    }
}

/// `POST /ui/team/role`: `did`, `role` (`""` removes it) on `labeler`.
pub async fn set_role(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let did = f.get("did").to_owned();
    if did == st.service_did {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "The service account's role is not changed.",
        ));
    }
    let labeler = labeler_of(&s, &f);
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r = async {
        service::may_assign(tx.after_chain_tip()?, Actor::Member(&s.did), labeler).await?;
        let role = role_named(&mut tx, f.get("role")).await?;
        service::set_labeler(
            &mut tx,
            Actor::Member(&s.did),
            &did,
            labeler,
            LabelerChange {
                role: Some(role),
                ..LabelerChange::default()
            },
        )
        .await
    }
    .await;
    match service::finish(tx, r).await {
        Ok(()) => {
            tracing::info!(event = "ui_member_role_changed", member = %did, by = %s.did);
            no_store(see_other(&back(&f, None)))
        }
        Err(e) => refused(e),
    }
}

/// `POST /ui/team/instance-role`: `did`, `role` (`""` removes it).
pub async fn set_instance_role(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let did = f.get("did").to_owned();
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r = async {
        service::may_manage_members(tx.after_chain_tip()?, Actor::Member(&s.did)).await?;
        let role = role_named(&mut tx, f.get("role")).await?;
        service::set_instance_role(&mut tx, Actor::Member(&s.did), &did, role, false).await
    }
    .await;
    match service::finish(tx, r).await {
        Ok(()) => no_store(see_other(&back(&f, None))),
        Err(e) => refused(e),
    }
}

/// `POST /ui/team/flag`: `did`, `disabled` (`true` / `false`) on `labeler`.
pub async fn set_flag(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let did = f.get("did").to_owned();
    let labeler = labeler_of(&s, &f);
    let disabled = f.get("disabled") == "true";
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r = service::set_labeler(
        &mut tx,
        Actor::Member(&s.did),
        &did,
        labeler,
        LabelerChange {
            disabled: Some(disabled),
            ..LabelerChange::default()
        },
    )
    .await;
    match service::finish(tx, r).await {
        Ok(()) => no_store(see_other(&back(&f, None))),
        Err(e) => refused(e),
    }
}

/// `POST /ui/team/roster`: `did`, `disabled` (`true` / `false`),
/// roster-wide.
pub async fn set_roster(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let did = f.get("did").to_owned();
    let disabled = f.get("disabled") == "true";
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r = service::set_disabled(&mut tx, Actor::Member(&s.did), &did, disabled).await;
    match service::finish(tx, r).await {
        Ok(()) => no_store(see_other(&back(&f, None))),
        Err(e) => refused(e),
    }
}

/// `POST /ui/team/remove`: `did`; with `labeler` (and no `scope`), its role
/// on that labeler; on the instance view (`scope=instance`), every role it
/// holds: the instance role and each labeler's. The roster row stays (the
/// audit names it).
pub async fn remove(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match changing(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let did = f.get("did").to_owned();
    let everywhere = f.get("scope") == "instance";
    let labeler = labeler_of(&s, &f);
    let on: Vec<i64> = if everywhere {
        match sqlx::query_scalar(
            "SELECT labeler_id FROM member_role WHERE member_did = $1 AND role_id IS NOT NULL
             ORDER BY labeler_id",
        )
        .bind(&did)
        .fetch_all(&st.pool)
        .await
        {
            Ok(v) => v,
            Err(e) => return Error::from(e).into_response(),
        }
    } else {
        vec![labeler]
    };
    let mut tx = match service::begin(&st.pool).await {
        Ok(t) => t,
        Err(e) => return refused(e),
    };
    let r: Result<(), TeamError> = async {
        let me = Actor::Member(&s.did);
        if everywhere {
            service::set_instance_role(&mut tx, me, &did, None, false).await?;
        }
        for l in &on {
            service::set_labeler(
                &mut tx,
                me,
                &did,
                *l,
                // Removal takes the "disabled here" flag too, so the
                // member leaves the labeler entirely.
                LabelerChange {
                    role: Some(None),
                    disabled: Some(false),
                    ..LabelerChange::default()
                },
            )
            .await?;
        }
        Ok(())
    }
    .await;
    match service::finish(tx, r).await {
        Ok(()) => no_store(see_other(&back(&f, None))),
        Err(e) => refused(e),
    }
}

#[cfg(test)]
#[path = "team_tests.rs"]
mod tests;
