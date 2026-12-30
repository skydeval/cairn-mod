//! Roles, assignments and their hierarchy: the service layer every surface
//! calls (the Ozone team API, the UI, `cairn admin member`, `cairn migrate --owner`).
//!
//! - **Assignments.** At most one role per labeler (`member_role`, with the
//!   labeler's `disabled` flag; a row with no role carries only the flag)
//!   and at most one instance role (`member.instance_role_id`); the
//!   roster-wide `member.disabled` ([`set_labeler`], [`set_instance_role`],
//!   [`set_disabled`]).
//! - **The hierarchy**, for a member actor ([`Actor::Member`]); the
//!   operator ([`Actor::Operator`], `cairn admin`) ignores it:
//!   - a member's **rank on L** is the best (lowest) of their instance
//!     role's rank and their role on L's; their **best rank anywhere** the
//!     best of every role they hold;
//!   - assigning on L needs `team.assign` effective on L, the role given
//!     ranked strictly below the actor's rank on L, its labeler-scope
//!     permissions all effective for the actor on L (`400
//!     PermissionNotHeld`), and its Ozone token no stronger than the actor's
//!     token on L (`400 TokenNotHeld`); acting on another member on L needs
//!     their rank on L strictly below the actor's;
//!   - the instance role and the roster-wide flag need `instance.members`,
//!     the role given ranked strictly below the actor's instance role, held
//!     by it and with a token no stronger, and the target's best rank
//!     anywhere strictly below the actor's instance rank;
//!   - **never yourself** (`400 RoleRankRefused`); only the CLI can;
//!   - roles are edited with `instance.roles`, only below the actor's
//!     instance role, with permissions and a token it holds
//!     ([`create_role`], [`update_role`], [`reorder_roles`],
//!     [`delete_role`], [`set_wire_default`]).
//! - **Owners** rank 0, so no member acts on one. **The last enabled owner**
//!   cannot lose `owner` or be disabled, by any path, the CLI included (`400
//!   LastOwner`). The built-in `owner` cannot be edited, renamed, reordered
//!   or deleted.
//! - **Identity DIDs**: a kryphocron twin's or a labels-only labeler's
//!   DID is never a member.
//! - **Audit**: every change is one `config_change` row, in the
//!   change's transaction, under the chain-tip lock (which also serializes
//!   the last-owner rule). A refusal writes nothing.

use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

use crate::auth::roles::{self, Grants, Permission, Perms, Role};
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::{LockOrderError, OrderedTx, TxError};
use crate::error::XrpcError;

/// The built-in owner role's `built_in` value.
pub const OWNER: &str = "owner";

/// A role row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRow {
    /// Its id.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// Its rank (0 is the highest).
    pub rank: i32,
    /// Its permissions.
    pub perms: Perms,
    /// Its Ozone token.
    pub token: Role,
    /// The built-in role it is, if any.
    pub built_in: Option<String>,
}

impl RoleRow {
    /// Whether this is the built-in `owner`.
    pub fn is_owner(&self) -> bool {
        self.built_in.as_deref() == Some(OWNER)
    }
}

type RoleTuple = (i64, String, i32, Vec<String>, String, Option<String>);

fn role_of(t: RoleTuple) -> RoleRow {
    let (id, name, rank, perms, token, built_in) = t;
    RoleRow {
        id,
        name,
        rank,
        perms: Perms::from_ids(perms.iter().map(String::as_str)),
        token: Role::from_token(&token).unwrap_or(Role::Triage),
        built_in,
    }
}

const ROLE_COLUMNS: &str = "id, name, rank, permissions, ozone_token, built_in";

/// Every role, by rank.
///
/// # Errors
///
/// A database error.
pub async fn roles(conn: &mut PgConnection) -> Result<Vec<RoleRow>, sqlx::Error> {
    let rows: Vec<RoleTuple> =
        sqlx::query_as(&format!("SELECT {ROLE_COLUMNS} FROM role ORDER BY rank"))
            .fetch_all(conn)
            .await?;
    Ok(rows.into_iter().map(role_of).collect())
}

/// The role `id`.
///
/// # Errors
///
/// A database error.
pub async fn role_by_id(conn: &mut PgConnection, id: i64) -> Result<Option<RoleRow>, sqlx::Error> {
    let row: Option<RoleTuple> =
        sqlx::query_as(&format!("SELECT {ROLE_COLUMNS} FROM role WHERE id = $1"))
            .bind(id)
            .fetch_optional(conn)
            .await?;
    Ok(row.map(role_of))
}

/// The role named `name`, or else the built-in whose `built_in` is `name`
/// (so `owner` finds the owner role after a rename).
///
/// # Errors
///
/// A database error.
pub async fn role_by_name(
    conn: &mut PgConnection,
    name: &str,
) -> Result<Option<RoleRow>, sqlx::Error> {
    let row: Option<RoleTuple> = sqlx::query_as(&format!(
        "SELECT {ROLE_COLUMNS} FROM role WHERE name = $1 OR built_in = $1
         ORDER BY (name = $1) DESC LIMIT 1"
    ))
    .bind(name)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(role_of))
}

/// The role a token assigns on the Ozone wire API, if any.
///
/// # Errors
///
/// A database error.
pub async fn wire_default(
    conn: &mut PgConnection,
    token: Role,
) -> Result<Option<RoleRow>, sqlx::Error> {
    let row: Option<RoleTuple> = sqlx::query_as(&format!(
        "SELECT {} FROM ozone_wire_default w JOIN role r ON r.id = w.role_id WHERE w.token = $1",
        ROLE_COLUMNS
            .split(", ")
            .map(|c| format!("r.{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    ))
    .bind(token.token())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(role_of))
}

/// Who acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor<'a> {
    /// The operator (`cairn admin`, `cairn migrate`): no hierarchy.
    Operator,
    /// A member, through the UI or an API.
    Member(&'a str),
}

impl Actor<'_> {
    /// The audit actor: the DID, or `operator`.
    pub fn name(&self) -> &str {
        match self {
            Self::Operator => "operator",
            Self::Member(d) => d,
        }
    }
}

/// A refusal or a failure.
#[derive(Debug)]
pub enum TeamError {
    /// A refusal, as the API answers it.
    Refused(XrpcError),
    /// A database or lock-order failure.
    Tx(TxError),
}

impl From<XrpcError> for TeamError {
    fn from(e: XrpcError) -> Self {
        Self::Refused(e)
    }
}

impl From<TxError> for TeamError {
    fn from(e: TxError) -> Self {
        Self::Tx(e)
    }
}

impl From<sqlx::Error> for TeamError {
    fn from(e: sqlx::Error) -> Self {
        Self::Tx(TxError::Db(e))
    }
}

impl From<LockOrderError> for TeamError {
    fn from(e: LockOrderError) -> Self {
        Self::Tx(TxError::Order(e))
    }
}

impl TeamError {
    /// As the API answers it (`500` for a failure).
    pub fn to_xrpc(self) -> XrpcError {
        match self {
            Self::Refused(e) => e,
            Self::Tx(TxError::Db(e)) => {
                let e = crate::error::Error::from(e);
                tracing::error!(event = "team_change_failed", error = %e);
                e.to_xrpc()
            }
            Self::Tx(TxError::Order(e)) => {
                tracing::error!(event = "team_change_failed", error = %e);
                XrpcError::internal()
            }
        }
    }

    /// The refusal's message, or the failure's description.
    pub fn message(&self) -> String {
        match self {
            Self::Refused(e) => e.body().message.as_deref().unwrap_or_default().to_owned(),
            Self::Tx(TxError::Db(e)) => crate::db::describe_connect_error(e),
            Self::Tx(TxError::Order(e)) => e.to_string(),
        }
    }
}

/// `400 RoleRankRefused`.
pub fn rank_refused(message: &'static str) -> XrpcError {
    XrpcError::bad_request("RoleRankRefused", message)
}

/// `400 PermissionNotHeld`.
pub fn permission_not_held(p: Permission) -> XrpcError {
    XrpcError::bad_request(
        "PermissionNotHeld",
        format!("you do not hold `{}`, so you cannot give it", p.id()),
    )
}

/// `400 TokenNotHeld`.
pub fn token_not_held() -> XrpcError {
    XrpcError::bad_request("TokenNotHeld", "your Ozone token does not cover the role's")
}

/// `400 LastOwner`.
pub fn last_owner() -> XrpcError {
    XrpcError::bad_request(
        "LastOwner",
        "the last enabled owner cannot lose owner or be disabled",
    )
}

/// `400 MemberNotFound`.
pub fn member_not_found() -> XrpcError {
    XrpcError::bad_request("MemberNotFound", "member not found")
}

const SELF: &str = "you cannot change your own roles or disabled flags";
const RANK: &str = "you can act only on members and roles ranked below you";

/// Where a team change comes from, which decides what "the member exists"
/// means. Rank always counts every role, wherever the change comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// cairn's UI and the operator CLI: the full standing.
    Ui,
    /// The PDS-proxied XRPC (`/xrpc/`): the public standing. A member whose
    /// only roles are on Umbrae labelers is not found there, as a stranger.
    Wire,
}

/// A member's roles and flags, whatever their state.
#[derive(Debug, Clone, Default)]
struct Standing {
    exists: bool,
    disabled: bool,
    instance: Option<RoleRow>,
    /// `(labeler, role, disabled)`.
    on: Vec<(i64, Option<RoleRow>, bool)>,
    /// The labelers of `on` that are Umbrae labelers.
    umbrae: Vec<i64>,
}

impl Standing {
    /// Whether the member exists as `surface` sees it: on the wire, only
    /// with an instance role or a row on a labeler that is not an Umbrae
    /// labeler.
    fn exists_on(&self, surface: Surface) -> bool {
        match surface {
            Surface::Ui => self.exists,
            Surface::Wire => {
                self.exists
                    && (self.instance.is_some()
                        || self.on.iter().any(|(l, _, _)| !self.umbrae.contains(l)))
            }
        }
    }

    fn row_on(&self, labeler: i64) -> Option<&(i64, Option<RoleRow>, bool)> {
        self.on.iter().find(|(l, _, _)| *l == labeler)
    }

    fn rank_on(&self, labeler: i64) -> Option<i32> {
        let on = self
            .row_on(labeler)
            .and_then(|(_, r, _)| r.as_ref())
            .map(|r| r.rank);
        best(self.instance.as_ref().map(|r| r.rank), on)
    }

    fn best_rank(&self) -> Option<i32> {
        self.on
            .iter()
            .filter_map(|(_, r, _)| r.as_ref().map(|r| r.rank))
            .fold(self.instance.as_ref().map(|r| r.rank), |a, b| {
                best(a, Some(b))
            })
    }

    fn is_enabled_owner(&self) -> bool {
        self.exists && !self.disabled && self.instance.as_ref().is_some_and(RoleRow::is_owner)
    }
}

fn best(a: Option<i32>, b: Option<i32>) -> Option<i32> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Whether `target` (a rank, `None` for none) is strictly below `actor`.
fn below(target: Option<i32>, actor: i32) -> bool {
    target.is_none_or(|t| t > actor)
}

async fn standing(conn: &mut PgConnection, did: &str) -> Result<Standing, sqlx::Error> {
    let row: Option<(bool, Option<i64>)> =
        sqlx::query_as("SELECT disabled, instance_role_id FROM member WHERE did = $1")
            .bind(did)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((disabled, instance_id)) = row else {
        return Ok(Standing::default());
    };
    let instance = match instance_id {
        Some(id) => role_by_id(conn, id).await?,
        None => None,
    };
    let rows: Vec<(i64, Option<i64>, bool, bool)> = sqlx::query_as(
        "SELECT mr.labeler_id, mr.role_id, mr.disabled, l.umbrae_id IS NOT NULL
         FROM member_role mr JOIN labeler l ON l.id = mr.labeler_id
         WHERE mr.member_did = $1
         ORDER BY mr.labeler_id",
    )
    .bind(did)
    .fetch_all(&mut *conn)
    .await?;
    let mut on = Vec::with_capacity(rows.len());
    let mut umbrae = Vec::new();
    for (l, r, d, u) in rows {
        let role = match r {
            Some(id) => role_by_id(conn, id).await?,
            None => None,
        };
        on.push((l, role, d));
        if u {
            umbrae.push(l);
        }
    }
    Ok(Standing {
        exists: true,
        disabled,
        instance,
        on,
        umbrae,
    })
}

/// Why `did` may not be a member: a kryphocron twin's DID or a
/// labels-only labeler's DID, whatever their state.
///
/// # Errors
///
/// A database error.
pub async fn identity_refusal(
    conn: &mut PgConnection,
    did: &str,
) -> Result<Option<&'static str>, sqlx::Error> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT i.side, l.kind FROM labeler_identity i JOIN labeler l ON l.id = i.labeler_id
         WHERE i.did = $1",
    )
    .bind(did)
    .fetch_optional(conn)
    .await?;
    Ok(row
        .map(|(side, kind)| {
            if kind == "labels_only" {
                "a labels-only labeler's DID cannot be a member"
            } else if side == "kryphocron" {
                "a kryphocron twin's DID cannot be a member"
            } else {
                ""
            }
        })
        .filter(|m| !m.is_empty()))
}

/// Whether `did` is a moderation labeler's public DID, its "service owner"
/// on its own origin: never changed through `updateMember`, never
/// listed online.
///
/// # Errors
///
/// A database error.
pub async fn is_service_owner(conn: &mut PgConnection, did: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM labeler_identity i JOIN labeler l ON l.id = i.labeler_id
                        WHERE i.did = $1 AND i.side = 'public' AND l.kind = 'moderation')",
    )
    .bind(did)
    .fetch_one(conn)
    .await
}

async fn refuse_identity(conn: &mut PgConnection, did: &str) -> Result<(), TeamError> {
    match identity_refusal(conn, did).await? {
        Some(m) => Err(XrpcError::invalid_request(m).into()),
        None => Ok(()),
    }
}

async fn enabled_owners(conn: &mut PgConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM member m JOIN role r ON r.id = m.instance_role_id
         WHERE r.built_in = $1 AND NOT m.disabled",
    )
    .bind(OWNER)
    .fetch_one(conn)
    .await
}

/// A transaction for a team change: begun, holding the chain-tip lock.
///
/// # Errors
///
/// A database error.
pub async fn begin(pool: &PgPool) -> Result<OrderedTx, TeamError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    Ok(tx)
}

async fn audit(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    labeler: Option<i64>,
    kind: &str,
    body: Value,
) -> Result<(), TeamError> {
    append_config_change(
        tx,
        &NewConfigChange {
            labeler_id: labeler,
            actor: actor.name().to_owned(),
            kind: kind.to_owned(),
            body,
        },
    )
    .await?;
    Ok(())
}

async fn touch(conn: &mut PgConnection, did: &str, actor: Actor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE member SET last_updated_by = $2, updated_at = clock_timestamp() WHERE did = $1",
    )
    .bind(did)
    .bind(actor.name())
    .execute(conn)
    .await?;
    Ok(())
}

async fn create_roster_row(
    conn: &mut PgConnection,
    did: &str,
    actor: Actor<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO member (did, disabled, last_updated_by, created_at, updated_at)
         VALUES ($1, false, $2, clock_timestamp(), clock_timestamp())
         ON CONFLICT (did) DO NOTHING",
    )
    .bind(did)
    .bind(actor.name())
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether `actor` may change assignments on `labeler`: the member's
/// grants there when they hold `team.assign`, `None` for the operator.
///
/// The roster writes call this before reading the target, the labeler or
/// a role, so a caller without the permission gets the same `401` for
/// every DID and id. A labeler id that does not exist grants nothing
/// beyond the caller's instance role.
///
/// # Errors
///
/// `401 AuthenticationRequired`, or a failure.
pub async fn may_assign(
    conn: &mut PgConnection,
    actor: Actor<'_>,
    labeler: i64,
) -> Result<Option<Grants>, TeamError> {
    match actor {
        Actor::Member(me) => Ok(Some(roles::require(
            roles::grants_on(conn, me, labeler).await?,
            Permission::TeamAssign,
        )?)),
        Actor::Operator => Ok(None),
    }
}

/// Whether `actor` may change instance roles and roster-wide flags: the
/// member's instance grants when they hold `instance.members`, `None` for
/// the operator. Called before any read of the target, as [`may_assign`].
///
/// # Errors
///
/// `401 AuthenticationRequired`, or a failure.
pub async fn may_manage_members(
    conn: &mut PgConnection,
    actor: Actor<'_>,
) -> Result<Option<Grants>, TeamError> {
    match actor {
        Actor::Member(me) => Ok(Some(roles::require(
            roles::instance_grants(conn, me).await?,
            Permission::InstanceMembers,
        )?)),
        Actor::Operator => Ok(None),
    }
}

fn first_missing(want: Perms, held: Perms) -> Option<Permission> {
    want.iter().find(|p| !held.has(*p))
}

/// A change to one labeler's assignment of a member.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LabelerChange {
    /// `Some(Some(id))` gives role `id`, `Some(None)` removes the role,
    /// `None` leaves it.
    pub role: Option<Option<i64>>,
    /// The labeler's `disabled` flag, or `None` to leave it.
    pub disabled: Option<bool>,
    /// Create the roster row when the DID has none (a role must be given).
    pub create: bool,
}

/// Change `target`'s assignment on labeler `labeler`, in `tx`.
///
/// # Errors
///
/// The hierarchy's refusals, `400 MemberNotFound`, `400 InvalidRequest` (no
/// such role or labeler, an identity DID), or a failure.
pub async fn set_labeler(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    target: &str,
    labeler: i64,
    change: LabelerChange,
) -> Result<(), TeamError> {
    set_labeler_on(tx, Surface::Ui, actor, target, labeler, change).await
}

/// [`set_labeler`] from `surface`.
///
/// # Errors
///
/// As [`set_labeler`].
pub async fn set_labeler_on(
    tx: &mut OrderedTx,
    surface: Surface,
    actor: Actor<'_>,
    target: &str,
    labeler: i64,
    change: LabelerChange,
) -> Result<(), TeamError> {
    let conn = tx.after_chain_tip()?;
    let held = may_assign(conn, actor, labeler).await?;
    let found: Option<bool> =
        sqlx::query_scalar("SELECT umbrae_id IS NOT NULL FROM labeler WHERE id = $1")
            .bind(labeler)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(on_umbrae) = found else {
        return Err(XrpcError::invalid_request("no such labeler").into());
    };
    let t = standing(conn, target).await?;
    let given = match change.role {
        Some(Some(id)) => Some(
            role_by_id(conn, id)
                .await?
                .ok_or_else(|| XrpcError::invalid_request("no such role"))?,
        ),
        _ => None,
    };
    if !(t.exists_on(surface) || change.create && given.is_some()) {
        return Err(member_not_found().into());
    }
    refuse_identity(conn, target).await?;
    if let (Actor::Member(me), Some(g)) = (actor, held) {
        if me == target {
            return Err(rank_refused(SELF).into());
        }
        let mine = standing(conn, me).await?;
        let my_rank = mine.rank_on(labeler).unwrap_or(i32::MAX);
        if !below(t.rank_on(labeler), my_rank) {
            return Err(rank_refused(RANK).into());
        }
        if let Some(r) = &given {
            if !below(Some(r.rank), my_rank) {
                return Err(rank_refused(RANK).into());
            }
            if let Some(p) = first_missing(r.perms.labeler_scope(), g.perms) {
                return Err(permission_not_held(p).into());
            }
            if !g.token.covers(r.token) {
                return Err(token_not_held().into());
            }
        }
    }
    if !t.exists {
        create_roster_row(conn, target, actor).await?;
    }
    let before = t.row_on(labeler).map(|(_, r, d)| (r.clone(), *d));
    let (old_role, old_disabled) = before.clone().unwrap_or((None, false));
    let new_role_id = match change.role {
        Some(r) => r,
        None => old_role.as_ref().map(|r| r.id),
    };
    let new_disabled = change.disabled.unwrap_or(old_disabled);
    let role_changed = new_role_id != old_role.as_ref().map(|r| r.id);
    let flag_changed = new_disabled != old_disabled;
    if !role_changed && !flag_changed {
        return Ok(());
    }
    if new_role_id.is_none() && !new_disabled {
        sqlx::query("DELETE FROM member_role WHERE member_did = $1 AND labeler_id = $2")
            .bind(target)
            .bind(labeler)
            .execute(&mut *conn)
            .await?;
    } else {
        // `created_at` is the first grant's: the update leaves it.
        sqlx::query(
            "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by,
                                      granted_at, created_at)
             VALUES ($1, $2, $3, $4, $5, clock_timestamp(), clock_timestamp())
             ON CONFLICT (member_did, labeler_id) DO UPDATE
               SET role_id = EXCLUDED.role_id, disabled = EXCLUDED.disabled,
                   granted_by = EXCLUDED.granted_by, granted_at = EXCLUDED.granted_at",
        )
        .bind(target)
        .bind(labeler)
        .bind(new_role_id)
        .bind(new_disabled)
        .bind(actor.name())
        .execute(&mut *conn)
        .await?;
    }
    // The roster row's times are read on the PDS-proxied member views, so
    // an Umbrae labeler's change leaves them.
    if !on_umbrae {
        touch(conn, target, actor).await?;
    }
    let kind = if role_changed {
        if new_role_id.is_some() {
            "assignment_set"
        } else {
            "assignment_removed"
        }
    } else if new_disabled {
        "assignment_disabled"
    } else {
        "assignment_enabled"
    };
    audit(
        tx,
        actor,
        Some(labeler),
        kind,
        json!({
            "member": target,
            "scope": "labeler",
            "role": new_role_id,
            "roleName": given.as_ref().map(|r| r.name.as_str())
                .or_else(|| if role_changed { None } else { old_role.as_ref().map(|r| r.name.as_str()) }),
            "disabled": new_disabled,
            "previousRole": old_role.as_ref().map(|r| r.id),
            "previousDisabled": old_disabled,
            "rosterCreated": !t.exists,
        }),
    )
    .await
}

/// Give or remove `target`'s instance role, in
/// `tx`. `create` makes the roster row when there is none (the operator's
/// `member add … --instance`).
///
/// # Errors
///
/// The hierarchy's refusals, `400 LastOwner`, `400 MemberNotFound`, `400
/// InvalidRequest`, or a failure.
pub async fn set_instance_role(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    target: &str,
    role: Option<i64>,
    create: bool,
) -> Result<(), TeamError> {
    set_instance_role_on(tx, Surface::Ui, actor, target, role, create).await
}

/// [`set_instance_role`] from `surface`.
///
/// # Errors
///
/// As [`set_instance_role`].
pub async fn set_instance_role_on(
    tx: &mut OrderedTx,
    surface: Surface,
    actor: Actor<'_>,
    target: &str,
    role: Option<i64>,
    create: bool,
) -> Result<(), TeamError> {
    let conn = tx.after_chain_tip()?;
    let held = may_manage_members(conn, actor).await?;
    let t = standing(conn, target).await?;
    let given = match role {
        Some(id) => Some(
            role_by_id(conn, id)
                .await?
                .ok_or_else(|| XrpcError::invalid_request("no such role"))?,
        ),
        None => None,
    };
    if !(t.exists_on(surface) || create && given.is_some()) {
        return Err(member_not_found().into());
    }
    refuse_identity(conn, target).await?;
    if let (Actor::Member(me), Some(g)) = (actor, held) {
        if me == target {
            return Err(rank_refused(SELF).into());
        }
        let my_rank = standing(conn, me)
            .await?
            .instance
            .map_or(i32::MAX, |r| r.rank);
        if !below(t.best_rank(), my_rank) {
            return Err(rank_refused(RANK).into());
        }
        if let Some(r) = &given {
            if !below(Some(r.rank), my_rank) {
                return Err(rank_refused(RANK).into());
            }
            if let Some(p) = first_missing(r.perms, g.perms) {
                return Err(permission_not_held(p).into());
            }
            if !g.token.covers(r.token) {
                return Err(token_not_held().into());
            }
        }
    }
    let old = t.instance.as_ref().map(|r| r.id);
    if old == role {
        return Ok(());
    }
    if t.is_enabled_owner()
        && !given.as_ref().is_some_and(RoleRow::is_owner)
        && enabled_owners(conn).await? <= 1
    {
        return Err(last_owner().into());
    }
    if !t.exists {
        create_roster_row(conn, target, actor).await?;
    }
    sqlx::query("UPDATE member SET instance_role_id = $2 WHERE did = $1")
        .bind(target)
        .bind(role)
        .execute(&mut *conn)
        .await?;
    touch(conn, target, actor).await?;
    audit(
        tx,
        actor,
        None,
        if role.is_some() {
            "assignment_set"
        } else {
            "assignment_removed"
        },
        json!({
            "member": target,
            "scope": "instance",
            "role": role,
            "roleName": given.as_ref().map(|r| r.name.as_str()),
            "previousRole": old,
            "rosterCreated": !t.exists,
        }),
    )
    .await
}

/// Set `target`'s roster-wide `member.disabled`, in `tx`.
///
/// # Errors
///
/// The hierarchy's refusals, `400 LastOwner`, `400 MemberNotFound`, or a
/// failure.
pub async fn set_disabled(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    target: &str,
    disabled: bool,
) -> Result<(), TeamError> {
    set_disabled_on(tx, Surface::Ui, actor, target, disabled).await
}

/// [`set_disabled`] from `surface`.
///
/// # Errors
///
/// As [`set_disabled`].
pub async fn set_disabled_on(
    tx: &mut OrderedTx,
    surface: Surface,
    actor: Actor<'_>,
    target: &str,
    disabled: bool,
) -> Result<(), TeamError> {
    let conn = tx.after_chain_tip()?;
    may_manage_members(conn, actor).await?;
    let t = standing(conn, target).await?;
    if !t.exists_on(surface) {
        return Err(member_not_found().into());
    }
    if let Actor::Member(me) = actor {
        if me == target {
            return Err(rank_refused(SELF).into());
        }
        let my_rank = standing(conn, me)
            .await?
            .instance
            .map_or(i32::MAX, |r| r.rank);
        if !below(t.best_rank(), my_rank) {
            return Err(rank_refused(RANK).into());
        }
    }
    if t.disabled == disabled {
        return Ok(());
    }
    if disabled && t.is_enabled_owner() && enabled_owners(conn).await? <= 1 {
        return Err(last_owner().into());
    }
    sqlx::query("UPDATE member SET disabled = $2 WHERE did = $1")
        .bind(target)
        .bind(disabled)
        .execute(&mut *conn)
        .await?;
    touch(conn, target, actor).await?;
    audit(
        tx,
        actor,
        None,
        if disabled {
            "member_disabled"
        } else {
            "member_enabled"
        },
        json!({"member": target}),
    )
    .await
}

/// Commit `tx` when `r` is a success, else roll it back; `r` either way.
///
/// # Errors
///
/// `r`'s error, or the commit's.
pub async fn finish<T>(tx: OrderedTx, r: Result<T, TeamError>) -> Result<T, TeamError> {
    match r {
        Ok(v) => {
            tx.commit().await?;
            Ok(v)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// Whether the roster is empty: an empty database's install step names the
/// owner.
///
/// # Errors
///
/// A database error.
pub async fn roster_empty(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM member)")
        .fetch_one(pool)
        .await
}

/// `cairn migrate --owner <did>`: in one transaction, `did`'s
/// roster row (`member.role` null, instance role the built-in `owner`, no
/// `member_role` row) and one `config_change` row, `owner_named`, actor
/// `operator`. On an existing roster row it gives the instance role and
/// enables the member, so the owner it names can act.
///
/// # Errors
///
/// A failure; nothing is written then.
pub async fn name_owner(pool: &PgPool, did: &str) -> Result<(), TeamError> {
    let mut tx = begin(pool).await?;
    let r: Result<(), TeamError> = async {
        let conn = tx.after_chain_tip()?;
        refuse_identity(conn, did).await?;
        let owner = role_by_name(conn, OWNER)
            .await?
            .ok_or_else(|| XrpcError::invalid_request("the owner role is missing"))?;
        let created = sqlx::query(
            "INSERT INTO member (did, disabled, instance_role_id, last_updated_by,
                                 created_at, updated_at)
             VALUES ($1, false, $2, 'operator', clock_timestamp(), clock_timestamp())
             ON CONFLICT (did) DO UPDATE
               SET instance_role_id = EXCLUDED.instance_role_id, disabled = false,
                   last_updated_by = 'operator', updated_at = EXCLUDED.updated_at",
        )
        .bind(did)
        .bind(owner.id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        audit(
            &mut tx,
            Actor::Operator,
            None,
            "owner_named",
            json!({"member": did, "role": owner.id, "rows": created}),
        )
        .await
    }
    .await;
    finish(tx, r).await
}

/// [`name_owner`] in the caller's transaction, through the chain-tip
/// proof, dated `at`: the import names its owner after the history it
/// writes.
///
/// # Errors
///
/// `did` is a labeler identity, the owner role is missing, or a database
/// error.
pub(crate) async fn name_owner_in(
    held: &mut crate::db::txn::ChainTipConn<'_>,
    did: &str,
    at: chrono::DateTime<chrono::Utc>,
) -> Result<(), TeamError> {
    let conn = held.conn();
    refuse_identity(conn, did).await?;
    let owner = role_by_name(conn, OWNER)
        .await?
        .ok_or_else(|| XrpcError::invalid_request("the owner role is missing"))?;
    let created = sqlx::query(
        "INSERT INTO member (did, disabled, instance_role_id, last_updated_by,
                             created_at, updated_at)
         VALUES ($1, false, $2, 'operator', $3, $3)
         ON CONFLICT (did) DO UPDATE
           SET instance_role_id = EXCLUDED.instance_role_id, disabled = false,
               last_updated_by = 'operator', updated_at = EXCLUDED.updated_at",
    )
    .bind(did)
    .bind(owner.id)
    .bind(at)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    crate::db::audit::append_config_change_at(
        held,
        &crate::db::audit::NewConfigChange {
            labeler_id: None,
            actor: "operator".into(),
            kind: "owner_named".into(),
            body: json!({"member": did, "role": owner.id, "rows": created}),
        },
        at,
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------------

/// A new role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRole {
    /// Its name.
    pub name: String,
    /// Its permissions (`cases.view` is added).
    pub perms: Perms,
    /// Its Ozone token; `None` derives the suggested default.
    pub token: Option<Role>,
    /// Its rank; `None` places it last.
    pub rank: Option<i32>,
}

/// The suggested Ozone token of a new role: `roleAdmin` with
/// `team.assign`, else `roleModerator` with `takedowns` or `labels.apply`,
/// else `roleTriage`; then the strongest of those three at or below it that
/// the editor's token `cap` covers. Never `roleVerifier`, and `None` for an
/// editor whose token covers none of the three (a verifier's).
pub fn suggested_token(perms: Perms, cap: Role) -> Option<Role> {
    let t = if perms.has(Permission::TeamAssign) {
        Role::Admin
    } else if perms.has(Permission::Takedowns) || perms.has(Permission::LabelsApply) {
        Role::Moderator
    } else {
        Role::Triage
    };
    [Role::Admin, Role::Moderator, Role::Triage]
        .into_iter()
        .find(|r| *r <= t && cap.covers(*r))
}

/// The role editor's instance grants and instance rank.
async fn editor(conn: &mut PgConnection, actor: Actor<'_>) -> Result<(Grants, i32), TeamError> {
    match actor {
        Actor::Operator => Ok((Grants::owner(), -1)),
        Actor::Member(me) => {
            let g = roles::require(
                roles::instance_grants(conn, me).await?,
                Permission::InstanceRoles,
            )?;
            let rank = standing(conn, me)
                .await?
                .instance
                .map_or(i32::MAX, |r| r.rank);
            Ok((g, rank))
        }
    }
}

/// Whether `g` may give `perms` and the token `token` (`None`: no token
/// is being given).
fn check_grantable(perms: Perms, token: Option<Role>, g: Grants) -> Result<(), TeamError> {
    if let Some(p) = first_missing(perms, g.perms) {
        return Err(permission_not_held(p).into());
    }
    if token.is_some_and(|t| !g.token.covers(t)) {
        return Err(token_not_held().into());
    }
    Ok(())
}

/// `400 InvalidRequest` for a token change on a built-in role.
pub const BUILT_IN_TOKEN_FIXED: &str = "a built-in role's Ozone token cannot be changed";

fn name_ok(name: &str) -> Result<(), TeamError> {
    if name.trim().is_empty() || name.len() > 64 || name.contains('\0') {
        return Err(XrpcError::invalid_request("a role name is 1 to 64 characters").into());
    }
    Ok(())
}

async fn name_free(conn: &mut PgConnection, name: &str, except: i64) -> Result<(), TeamError> {
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM role WHERE name = $1 AND id <> $2)")
            .bind(name)
            .bind(except)
            .fetch_one(conn)
            .await?;
    if taken {
        return Err(XrpcError::invalid_request("a role of that name exists").into());
    }
    Ok(())
}

fn role_body(r: &RoleRow) -> Value {
    json!({
        "id": r.id,
        "name": r.name,
        "rank": r.rank,
        "permissions": r.perms.ids(),
        "ozoneToken": r.token.token(),
    })
}

/// Create a role, in `tx`.
///
/// # Errors
///
/// `401` without `instance.roles`, the hierarchy's refusals, `400
/// InvalidRequest` (a bad or taken name), or a failure.
pub async fn create_role(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    new: &NewRole,
) -> Result<RoleRow, TeamError> {
    let conn = tx.after_chain_tip()?;
    let (g, my_rank) = editor(conn, actor).await?;
    name_ok(&new.name)?;
    let perms = new.perms.union(Perms::of(&[Permission::CasesView]));
    // No token named and none suggested: the editor's token covers none it
    // could give, refused before anything is written.
    let token = new
        .token
        .or_else(|| suggested_token(perms, g.token))
        .ok_or_else(token_not_held)?;
    check_grantable(perms, Some(token), g)?;
    let last: i32 = sqlx::query_scalar("SELECT coalesce(max(rank), 0) + 1 FROM role")
        .fetch_one(&mut *conn)
        .await?;
    let rank = new.rank.unwrap_or(last).min(last);
    if !below(Some(rank), my_rank) || rank < 1 {
        return Err(rank_refused(RANK).into());
    }
    name_free(conn, &new.name, 0).await?;
    sqlx::query("UPDATE role SET rank = rank + 1 WHERE rank >= $1")
        .bind(rank)
        .execute(&mut *conn)
        .await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO role (name, rank, permissions, ozone_token, built_in, created_at,
                           updated_at, updated_by)
         VALUES ($1, $2, $3, $4, NULL, clock_timestamp(), clock_timestamp(), $5) RETURNING id",
    )
    .bind(&new.name)
    .bind(rank)
    .bind(perms.ids())
    .bind(token.token())
    .bind(actor.name())
    .fetch_one(&mut *conn)
    .await?;
    let row = role_by_id(conn, id).await?.expect("the role just inserted");
    audit(tx, actor, None, "role_created", role_body(&row)).await?;
    Ok(row)
}

/// A change to a role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RolePatch {
    /// A new name.
    pub name: Option<String>,
    /// New permissions (`cases.view` stays).
    pub perms: Option<Perms>,
    /// A new Ozone token.
    pub token: Option<Role>,
}

async fn editable(conn: &mut PgConnection, id: i64, my_rank: i32) -> Result<RoleRow, TeamError> {
    let r = role_by_id(conn, id)
        .await?
        .ok_or_else(|| XrpcError::invalid_request("no such role"))?;
    if r.is_owner() {
        return Err(rank_refused("the owner role cannot be changed").into());
    }
    if !below(Some(r.rank), my_rank) {
        return Err(rank_refused(RANK).into());
    }
    Ok(r)
}

/// Rename a role, change its permissions or its Ozone token, in
/// `tx`. A role whose token changes stops being the wire default of its old
/// token, which then has none (a wire default carries its token).
///
/// # Errors
///
/// As [`create_role`]; the owner role is never changed.
pub async fn update_role(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    id: i64,
    patch: &RolePatch,
) -> Result<RoleRow, TeamError> {
    let conn = tx.after_chain_tip()?;
    let (g, my_rank) = editor(conn, actor).await?;
    let old = editable(conn, id, my_rank).await?;
    let perms = patch
        .perms
        .map_or(old.perms, |p| p.union(Perms::of(&[Permission::CasesView])));
    let token = patch.token.unwrap_or(old.token);
    // Each built-in is defined by its token: whatever a form or client
    // submits, it never changes.
    if old.built_in.is_some() && token != old.token {
        return Err(XrpcError::invalid_request(BUILT_IN_TOKEN_FIXED).into());
    }
    // Only what is added is ticked by the actor: a role below them may hold
    // a permission they lack, and a rename does not need it. An unchanged
    // token is not being given.
    let ticked_token = (token != old.token).then_some(token);
    check_grantable(perms.minus(old.perms), ticked_token, g)?;
    if let Some(n) = &patch.name {
        name_ok(n)?;
        name_free(conn, n, id).await?;
    }
    sqlx::query(
        "UPDATE role SET name = coalesce($2, name), permissions = $3, ozone_token = $4,
                         updated_at = clock_timestamp(), updated_by = $5
         WHERE id = $1",
    )
    .bind(id)
    .bind(&patch.name)
    .bind(perms.ids())
    .bind(token.token())
    .bind(actor.name())
    .execute(&mut *conn)
    .await?;
    let mut cleared: Vec<String> = Vec::new();
    if token != old.token {
        cleared = sqlx::query_scalar(
            "UPDATE ozone_wire_default SET role_id = NULL WHERE role_id = $1 RETURNING token",
        )
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
    }
    let row = role_by_id(conn, id).await?.expect("the role just updated");
    if patch.name.as_ref().is_some_and(|n| *n != old.name) {
        audit(
            tx,
            actor,
            None,
            "role_renamed",
            json!({"id": id, "from": old.name, "to": row.name}),
        )
        .await?;
    }
    if perms != old.perms {
        audit(
            tx,
            actor,
            None,
            "role_permissions_changed",
            json!({"id": id, "from": old.perms.ids(), "to": row.perms.ids()}),
        )
        .await?;
    }
    if token != old.token {
        audit(
            tx,
            actor,
            None,
            "role_token_changed",
            json!({"id": id, "from": old.token.token(), "to": token.token(),
                   "wireDefaultsCleared": cleared}),
        )
        .await?;
    }
    Ok(row)
}

/// The token each built-in role carries, as a SQL `CASE` on `built_in`.
const CANONICAL_TOKEN_SQL: &str = "CASE built_in
    WHEN 'owner' THEN 'tools.ozone.team.defs#roleAdmin'
    WHEN 'admin' THEN 'tools.ozone.team.defs#roleAdmin'
    WHEN 'moderator' THEN 'tools.ozone.team.defs#roleModerator'
    WHEN 'triage' THEN 'tools.ozone.team.defs#roleTriage'
    WHEN 'verifier' THEN 'tools.ozone.team.defs#roleVerifier' END";

/// One built-in role whose token [`reassert_builtin_tokens`] set back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRestored {
    /// The built-in it is.
    pub built_in: String,
    /// Its name.
    pub name: String,
    /// The token it carried.
    pub old_token: String,
    /// The wire defaults cleared from it (tokens it no longer carries).
    pub cleared: Vec<String>,
    /// The wire default restored to it, when its own was unassigned.
    pub restored: Option<String>,
}

/// Set every built-in role back to its own Ozone token, in one
/// transaction: `cairn migrate`'s repair for a built-in whose token was
/// changed before built-in tokens were fixed. For each role changed, first
/// every wire default that names it under another token is cleared (it no
/// longer carries that token); then, once every clear has run, its own
/// token's default is restored to it where that default is unassigned, so
/// a default the operator points at another role is never overwritten.
/// The owner is never a wire default. Idempotent: a second run changes
/// nothing.
///
/// # Errors
///
/// A database error (nothing is changed).
pub async fn reassert_builtin_tokens(pool: &PgPool) -> Result<Vec<TokenRestored>, sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    // `RETURNING` gives only new values, so the old token comes from the
    // locked subquery.
    let changed: Vec<(i64, String, String, String, String)> = sqlx::query_as(&format!(
        "UPDATE role SET ozone_token = o.canonical, updated_at = clock_timestamp(),
                         updated_by = 'operator'
         FROM (SELECT id, ozone_token AS old_token, {CANONICAL_TOKEN_SQL} AS canonical
               FROM role
               WHERE built_in IS NOT NULL
                 AND ozone_token IS DISTINCT FROM {CANONICAL_TOKEN_SQL}
               FOR UPDATE) o
         WHERE role.id = o.id
         RETURNING role.id, role.built_in, role.name, o.old_token, role.ozone_token"
    ))
    .fetch_all(&mut *tx)
    .await?;
    let mut out: Vec<TokenRestored> = Vec::with_capacity(changed.len());
    for (id, built_in, name, old_token, token) in &changed {
        let cleared: Vec<String> = sqlx::query_scalar(
            "UPDATE ozone_wire_default SET role_id = NULL
             WHERE role_id = $1 AND token <> $2 RETURNING token",
        )
        .bind(id)
        .bind(token)
        .fetch_all(&mut *tx)
        .await?;
        out.push(TokenRestored {
            built_in: built_in.clone(),
            name: name.clone(),
            old_token: old_token.clone(),
            cleared,
            restored: None,
        });
    }
    for ((id, built_in, _, _, token), r) in changed.iter().zip(&mut out) {
        if built_in == OWNER {
            continue;
        }
        r.restored = sqlx::query_scalar(
            "INSERT INTO ozone_wire_default (token, role_id) VALUES ($1, $2)
             ON CONFLICT (token) DO UPDATE SET role_id = EXCLUDED.role_id
                 WHERE ozone_wire_default.role_id IS NULL
             RETURNING token",
        )
        .bind(token)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(out)
}

/// Reorder the roles below the actor's instance role: `ids` is every one
/// of them, in their new order (`reorderRoles`), in `tx`.
///
/// # Errors
///
/// `400 InvalidRequest` when `ids` is not exactly those roles; as
/// [`create_role`].
pub async fn reorder_roles(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    ids: &[i64],
) -> Result<(), TeamError> {
    let conn = tx.after_chain_tip()?;
    let (_, my_rank) = editor(conn, actor).await?;
    let below_me: Vec<RoleRow> = roles(conn)
        .await?
        .into_iter()
        .filter(|r| !r.is_owner() && below(Some(r.rank), my_rank))
        .collect();
    let mut want: Vec<i64> = below_me.iter().map(|r| r.id).collect();
    let mut got = ids.to_vec();
    want.sort_unstable();
    got.sort_unstable();
    if want != got {
        return Err(
            XrpcError::invalid_request("ids must list every role below yours, each once").into(),
        );
    }
    let ranks: Vec<i32> = below_me.iter().map(|r| r.rank).collect();
    for (id, rank) in ids.iter().zip(&ranks) {
        sqlx::query("UPDATE role SET rank = $2, updated_at = clock_timestamp(), updated_by = $3 WHERE id = $1")
            .bind(id)
            .bind(rank)
            .bind(actor.name())
            .execute(&mut *conn)
            .await?;
    }
    audit(
        tx,
        actor,
        None,
        "role_reordered",
        json!({"from": below_me.iter().map(|r| r.id).collect::<Vec<_>>(), "to": ids}),
    )
    .await
}

/// Delete a role and its assignments, in `tx`: a
/// labeler assignment that also carries its labeler's `disabled` flag keeps
/// the flag; a wire default the role was leaves its token with none.
///
/// # Errors
///
/// As [`create_role`]; the owner role is never deleted.
pub async fn delete_role(tx: &mut OrderedTx, actor: Actor<'_>, id: i64) -> Result<(), TeamError> {
    let conn = tx.after_chain_tip()?;
    let (_, my_rank) = editor(conn, actor).await?;
    let old = editable(conn, id, my_rank).await?;
    let on: Vec<(String, i64)> = sqlx::query_as(
        "SELECT member_did, labeler_id FROM member_role WHERE role_id = $1
         ORDER BY member_did, labeler_id",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM member_role WHERE role_id = $1 AND NOT disabled")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("UPDATE member_role SET role_id = NULL WHERE role_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    let instance: Vec<String> = sqlx::query_scalar(
        "UPDATE member SET instance_role_id = NULL WHERE instance_role_id = $1 RETURNING did",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let wire: Vec<String> = sqlx::query_scalar(
        "UPDATE ozone_wire_default SET role_id = NULL WHERE role_id = $1 RETURNING token",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM role WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    audit(
        tx,
        actor,
        None,
        "role_deleted",
        json!({
            "role": role_body(&old),
            "removed": on.iter().map(|(d, l)| json!({"member": d, "labeler": l})).collect::<Vec<_>>(),
            "instance": instance,
            "wireDefaultsCleared": wire,
        }),
    )
    .await
}

/// Set a token's wire default to `role` (or none), in `tx`: a role
/// carrying that token, below the actor's instance role.
///
/// # Errors
///
/// As [`create_role`]; `400 InvalidRequest` for a role of another token.
pub async fn set_wire_default(
    tx: &mut OrderedTx,
    actor: Actor<'_>,
    token: Role,
    role: Option<i64>,
) -> Result<(), TeamError> {
    let conn = tx.after_chain_tip()?;
    let (_, my_rank) = editor(conn, actor).await?;
    if let Some(id) = role {
        let r = role_by_id(conn, id)
            .await?
            .ok_or_else(|| XrpcError::invalid_request("no such role"))?;
        if !below(Some(r.rank), my_rank) {
            return Err(rank_refused(RANK).into());
        }
        if r.token != token {
            return Err(XrpcError::invalid_request("the role does not carry that token").into());
        }
    }
    let before: Option<i64> =
        sqlx::query_scalar("SELECT role_id FROM ozone_wire_default WHERE token = $1")
            .bind(token.token())
            .fetch_optional(&mut *conn)
            .await?
            .flatten();
    sqlx::query(
        "INSERT INTO ozone_wire_default (token, role_id) VALUES ($1, $2)
         ON CONFLICT (token) DO UPDATE SET role_id = EXCLUDED.role_id",
    )
    .bind(token.token())
    .bind(role)
    .execute(&mut *conn)
    .await?;
    audit(
        tx,
        actor,
        None,
        "wire_default_changed",
        json!({"token": token.token(), "from": before, "to": role}),
    )
    .await
}

/// The test config's primary pair as identity rows, as `cairn serve`'s
/// first start imports them (the state the CLI sees after the import).
#[cfg(test)]
pub(crate) async fn test_import_identities(pool: &PgPool) {
    for (side, did, origin, host) in [
        (
            "public",
            "did:web:mod.example",
            "https://mod.example",
            "mod.example",
        ),
        (
            "kryphocron",
            "did:web:labels-kryphocron.mod.example",
            "https://labels-kryphocron.mod.example",
            "labels-kryphocron.mod.example",
        ),
    ] {
        sqlx::query(
            "INSERT INTO labeler_identity (uuid, labeler_id, side, did, origin, host, doc_mode,
                                           activated_at, created_at)
             VALUES (gen_random_uuid(), 1, $1, $2, $3, $4, 'cairn_web', clock_timestamp(), clock_timestamp())",
        )
        .bind(side)
        .bind(did)
        .bind(origin)
        .bind(host)
        .execute(pool)
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod tests;
