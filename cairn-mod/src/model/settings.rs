//! Settings: Ozone's `tools.ozone.setting.*`
//! options, stored and served as Ozone has them.
//!
//! - [`list`] for `listOptions`;
//! - [`upsert`] for `upsertOption` with its gates and the validators
//!   of the five keys Ozone's server checks, of the custom actions, and of
//!   the report closing settings, which its UI checks ([`validate`]);
//! - [`remove`] for `removeOptions`;
//! - the readers the server uses, each reading the instance row owned by the
//!   service DID with no lock at the start of its request or batch:
//!   [`protected_tags`], [`policy_list`], [`priority_pair`].
//!
//! Settings are not audit-chained and write no event; every write logs
//! `event = "setting_changed"` with the key, scope and the caller's DID.
//! Times are the database clock.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};

use crate::auth::roles::{Grants, Permission, Role};
use crate::error::XrpcError;
use crate::model::custom_actions;
use crate::xrpc::compat::time;

/// `tools.ozone.setting.protectedTags`.
pub const PROTECTED_TAGS: &str = "tools.ozone.setting.protectedTags";
/// `tools.ozone.setting.policyList`.
pub const POLICY_LIST: &str = "tools.ozone.setting.policyList";
/// `tools.ozone.setting.severityLevels`.
pub const SEVERITY_LEVELS: &str = "tools.ozone.setting.severityLevels";
/// `tools.ozone.setting.priorityLevels`.
pub const PRIORITY_LEVELS: &str = "tools.ozone.setting.priorityLevels";
/// `tools.ozone.setting.reportPriorityLevels`.
pub const REPORT_PRIORITY_LEVELS: &str = "tools.ozone.setting.reportPriorityLevels";

/// `tools.ozone.setting.reportClosure` ([`super::report_closure`]).
pub const REPORT_CLOSURE: &str = "tools.ozone.setting.reportClosure";

/// `tools.ozone.team.defs#roleAdmin`.
pub const ROLE_ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
/// `tools.ozone.team.defs#roleModerator`.
pub const ROLE_MODERATOR: &str = "tools.ozone.team.defs#roleModerator";
/// `tools.ozone.team.defs#roleTriage`.
pub const ROLE_TRIAGE: &str = "tools.ozone.team.defs#roleTriage";
/// `tools.ozone.team.defs#roleVerifier`.
pub const ROLE_VERIFIER: &str = "tools.ozone.team.defs#roleVerifier";

/// The four manager roles.
pub const ROLES: [&str; 4] = [ROLE_ADMIN, ROLE_MODERATOR, ROLE_TRIAGE, ROLE_VERIFIER];

/// Whether `key` is one of the two priority keys.
pub fn is_priority_key(key: &str) -> bool {
    key == PRIORITY_LEVELS || key == REPORT_PRIORITY_LEVELS
}

/// A setting's scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Owned by the service DID.
    Instance,
    /// Owned by the caller.
    Personal,
}

impl Scope {
    /// The stored text.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::Personal => "personal",
        }
    }

    /// The scope a request names: `personal`, else instance (Ozone's
    /// reading of any other value).
    pub fn of(s: Option<&str>) -> Self {
        if s == Some("personal") {
            Self::Personal
        } else {
            Self::Instance
        }
    }
}

/// A stored option.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
pub struct OptionRow {
    /// The row id (the cursor).
    pub id: i32,
    /// The key (an NSID).
    pub key: String,
    /// The owner DID.
    pub did: String,
    /// The value.
    pub value: Value,
    /// The description, `''` when unset.
    pub description: String,
    /// The manager role.
    pub manager_role: Option<String>,
    /// `instance` or `personal`.
    pub scope: String,
    /// Created by (the owner DID).
    pub created_by: String,
    /// Last updated by (the owner DID).
    pub last_updated_by: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Updated.
    pub updated_at: DateTime<Utc>,
}

const COLUMNS: &str = "id, key, did, value, description, manager_role, scope, created_by, \
     last_updated_by, created_at, updated_at";

/// `tools.ozone.setting.defs#option`:
/// `managerRole` omitted when null, `description` when empty.
pub fn option_view(r: &OptionRow) -> Value {
    let mut v = json!({
        "key": r.key,
        "value": r.value,
        "did": r.did,
        "scope": r.scope,
        "createdBy": r.created_by,
        "lastUpdatedBy": r.last_updated_by,
        "createdAt": time(r.created_at),
        "updatedAt": time(r.updated_at),
    });
    if let Some(m) = &r.manager_role {
        v["managerRole"] = m.clone().into();
    }
    if !r.description.is_empty() {
        v["description"] = r.description.clone().into();
    }
    v
}

fn like_prefix(p: &str) -> String {
    format!(
        "{}%",
        p.replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_")
    )
}

/// A `listOptions` query.
#[derive(Debug, Clone, Default)]
pub struct ListQuery {
    /// 1–100, default 50 (checked by the caller).
    pub limit: i64,
    /// The last row id of the previous page.
    pub cursor: Option<String>,
    /// `personal` or instance.
    pub scope: Option<String>,
    /// A literal key prefix.
    pub prefix: Option<String>,
    /// Keys (ignored with a prefix).
    pub keys: Vec<String>,
}

/// `listOptions` for `caller` in labeler `labeler_id`'s settings
/// (instance scope is the labeler's, personal scope is per member per
/// labeler) on an instance whose service DID is `service_did`: the page and
/// its cursor (the last row's id whenever the page is non-empty).
///
/// # Errors
///
/// `400 InvalidRequest` ("invalid cursor"); a database error.
pub async fn list(
    pool: &PgPool,
    labeler_id: i64,
    service_did: &str,
    caller: &str,
    q: &ListQuery,
) -> Result<(Vec<OptionRow>, Option<String>), crate::error::Error> {
    let scope = Scope::of(q.scope.as_deref());
    let owner = match scope {
        Scope::Personal => caller,
        Scope::Instance => service_did,
    };
    let cursor = q
        .cursor
        .as_deref()
        .filter(|c| !c.is_empty())
        .map(|c| {
            c.parse::<i32>()
                .map_err(|_| XrpcError::invalid_request("invalid cursor"))
        })
        .transpose()?;
    let mut qb = sqlx::QueryBuilder::<sqlx::Postgres>::new(format!(
        "SELECT {COLUMNS} FROM setting WHERE labeler_id = "
    ));
    qb.push_bind(labeler_id)
        .push(" AND scope = ")
        .push_bind(scope.as_str())
        .push(" AND did = ")
        .push_bind(owner);
    match q.prefix.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => {
            qb.push(" AND key LIKE ").push_bind(like_prefix(p));
        }
        None if !q.keys.is_empty() => {
            qb.push(" AND key = ANY(")
                .push_bind(q.keys.clone())
                .push(")");
        }
        None => {}
    }
    if let Some(c) = cursor {
        qb.push(" AND id < ").push_bind(c);
    }
    qb.push(" ORDER BY id DESC LIMIT ").push_bind(q.limit);
    let rows: Vec<OptionRow> = qb.build_query_as().fetch_all(pool).await?;
    let next = rows.last().map(|r| r.id.to_string());
    Ok((rows, next))
}

/// One option of labeler `labeler_id` by owner, scope and key.
///
/// # Errors
///
/// A database error.
pub async fn get(
    conn: &mut PgConnection,
    labeler_id: i64,
    owner: &str,
    scope: Scope,
    key: &str,
) -> Result<Option<OptionRow>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM setting
         WHERE labeler_id = $4 AND did = $1 AND scope = $2 AND key = $3"
    ))
    .bind(owner)
    .bind(scope.as_str())
    .bind(key)
    .bind(labeler_id)
    .fetch_optional(conn)
    .await
}

/// Labeler `labeler_id`'s instance value of `key`, if set (the readers' one
/// unlocked read).
///
/// # Errors
///
/// A database error.
pub async fn instance_value(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
    key: &str,
) -> Result<Option<Value>, sqlx::Error> {
    Ok(get(conn, labeler_id, service_did, Scope::Instance, key)
        .await?
        .map(|r| r.value))
}

/// The roles whose instance rows a caller of token tier `role` may change
/// (the caller's tier is its Ozone token on
/// the labeler).
pub fn manageable_roles(role: Role) -> &'static [&'static str] {
    match role {
        Role::Admin => &ROLES,
        Role::Moderator => &[ROLE_MODERATOR, ROLE_TRIAGE],
        Role::Triage => &[ROLE_TRIAGE],
        // Outside the admin, moderator, triage chain, as in Ozone.
        Role::Verifier => &[ROLE_VERIFIER],
    }
}

/// Whether `role` may change the settings Configure keeps for admins, and
/// change them again: `settings`, on a role that counts as an admin's in
/// Ozone's roles. Without the second, a first save would lock its own author
/// out.
pub fn may_configure(role: Grants) -> bool {
    role.has(Permission::Settings) && manageable_roles(role.token).contains(&ROLE_ADMIN)
}

/// The longest `expiryInDays` a severity level may set: a hundred years.
pub const MAX_EXPIRY_DAYS: i64 = 36_500;

/// When strikes given at `from` expire, `days` later. A stored level may
/// hold more than [`MAX_EXPIRY_DAYS`] (an older or an imported one): it
/// counts as that many, so the sum never leaves the calendar.
pub fn strike_expiry(from: DateTime<Utc>, days: i64) -> DateTime<Utc> {
    let days = chrono::TimeDelta::days(days.clamp(0, MAX_EXPIRY_DAYS));
    from.checked_add_signed(days).unwrap_or(from)
}

/// Whether `key` is one of the settings only a holder of `settings` may
/// write at instance scope, as on the Configure screen: the protected tags,
/// the policies, the severity levels, the custom actions and the report
/// closing settings.
fn needs_settings(key: &str) -> bool {
    [
        PROTECTED_TAGS,
        POLICY_LIST,
        SEVERITY_LEVELS,
        custom_actions::SETTING_KEY,
        REPORT_CLOSURE,
    ]
    .contains(&key)
}

/// An `upsertOption` input.
#[derive(Debug, Clone)]
pub struct Upsert {
    /// The key (an NSID; checked by the caller).
    pub key: String,
    /// `personal` or instance.
    pub scope: Scope,
    /// The value.
    pub value: Value,
    /// The description.
    pub description: Option<String>,
    /// The requested manager role.
    pub manager_role: Option<String>,
}

fn priority_gate(key_is_priority: bool, scope: Scope, role: Grants) -> Result<(), XrpcError> {
    if !key_is_priority {
        return Ok(());
    }
    if scope != Scope::Instance {
        return Err(XrpcError::invalid_request(
            "Report priority settings must have instance scope",
        ));
    }
    // An admin here is a holder of `settings.admin`.
    if !role.has(Permission::SettingsAdmin) {
        return Err(XrpcError::authentication_required_msg(
            "Only admins can manage report priorities",
        ));
    }
    Ok(())
}

/// `upsertOption` in labeler `labeler_id`'s settings, by `caller`
/// with `role`: the gates in order, the validator, the upsert and its
/// read-back. A refusal writes no row.
///
/// # Errors
///
/// `400 InvalidRequest`, `401 AuthenticationRequired` (each with Ozone's
/// message); a database error.
pub async fn upsert(
    pool: &PgPool,
    labeler_id: i64,
    service_did: &str,
    caller: &str,
    role: impl Into<Grants>,
    u: &Upsert,
) -> Result<OptionRow, crate::error::Error> {
    let r = write(pool, labeler_id, service_did, caller, role.into(), u, None).await?;
    Ok(r.ok_or_else(XrpcError::internal)?)
}

/// [`upsert`] of an instance setting, in place of the value `was` (`None`: no
/// row) and of no other: `Ok(None)`, with nothing written, when somebody else
/// changed it.
///
/// # Errors
///
/// As [`upsert`].
pub async fn upsert_over(
    pool: &PgPool,
    labeler_id: i64,
    service_did: &str,
    caller: &str,
    role: Grants,
    u: &Upsert,
    was: Option<&Value>,
) -> Result<Option<OptionRow>, crate::error::Error> {
    write(pool, labeler_id, service_did, caller, role, u, Some(was)).await
}

/// [`upsert`], or with `over` [`upsert_over`].
async fn write(
    pool: &PgPool,
    labeler_id: i64,
    service_did: &str,
    caller: &str,
    role: Grants,
    u: &Upsert,
    over: Option<Option<&Value>>,
) -> Result<Option<OptionRow>, crate::error::Error> {
    priority_gate(is_priority_key(&u.key), u.scope, role)?;
    let mut tx = crate::db::begin(pool).await?;
    let (owner, manager_role) = match u.scope {
        Scope::Personal => {
            if u.value.is_null() {
                return Err(XrpcError::invalid_request("Invalid value").into());
            }
            (caller, None)
        }
        Scope::Instance => {
            if needs_settings(&u.key) && !role.has(Permission::Settings) {
                return Err(XrpcError::authentication_required_msg(format!(
                    "Not permitted to update setting {}",
                    u.key
                ))
                .into());
            }
            let existing = get(&mut tx, labeler_id, service_did, Scope::Instance, &u.key).await?;
            if let Some(m) = existing.as_ref().and_then(|e| e.manager_role.as_deref())
                && !manageable_roles(role.token).contains(&m)
            {
                return Err(XrpcError::authentication_required_msg(format!(
                    "Not permitted to update setting {}",
                    u.key
                ))
                .into());
            }
            let manager_role = u
                .manager_role
                .as_deref()
                .filter(|m| ROLES.contains(m))
                .map(str::to_owned);
            // The keys with a permission of their own passed it above, and
            // their validators want `admin` here.
            if let Some(m) = manager_role.as_deref()
                && !needs_settings(&u.key)
                && !is_priority_key(&u.key)
                && !manageable_roles(role.token).contains(&m)
            {
                return Err(XrpcError::authentication_required_msg(format!(
                    "Not permitted to assign manager role for {}",
                    u.key
                ))
                .into());
            }
            if u.value.is_null() && !is_priority_key(&u.key) {
                return Err(XrpcError::invalid_request("Invalid value").into());
            }
            validate(
                &mut tx,
                labeler_id,
                service_did,
                &u.key,
                &u.value,
                manager_role.as_deref(),
            )
            .await?;
            (service_did, manager_role)
        }
    };
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    // Insert, else update the labeler's row (the uniqueness
    // key gains `labeler_id`, so no key is named as a conflict target).
    let inserted = sqlx::query(
        "INSERT INTO setting (key, did, value, description, manager_role, scope, created_by,
                              last_updated_by, created_at, updated_at, labeler_id)
         VALUES ($1, $2, $3, $4, $5, $6, $2, $2, $7, $7, $8)
         ON CONFLICT DO NOTHING",
    )
    .bind(&u.key)
    .bind(owner)
    .bind(&u.value)
    .bind(u.description.as_deref().unwrap_or(""))
    .bind(&manager_role)
    .bind(u.scope.as_str())
    .bind(now)
    .bind(labeler_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Dropping the transaction undoes the insert.
    if (inserted == 0 && over == Some(None)) || (inserted > 0 && matches!(over, Some(Some(_)))) {
        return Ok(None);
    }
    if inserted == 0 {
        // The stored role is checked again here: another writer may have
        // set the row since it was read.
        let roles: Vec<String> = manageable_roles(role.token)
            .iter()
            .map(|r| (*r).to_owned())
            .collect();
        let updated = sqlx::query(
            "UPDATE setting SET value = $3, updated_at = $7, description = $4,
                                manager_role = $5, last_updated_by = $2
             WHERE labeler_id = $8 AND did = $2 AND scope = $6 AND key = $1
               AND (manager_role IS NULL OR manager_role = ANY($9))
               AND ($10::jsonb IS NULL OR value = $10)",
        )
        .bind(&u.key)
        .bind(owner)
        .bind(&u.value)
        .bind(u.description.as_deref().unwrap_or(""))
        .bind(&manager_role)
        .bind(u.scope.as_str())
        .bind(now)
        .bind(labeler_id)
        .bind(roles)
        .bind(over.flatten())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 && over.is_some() {
            return Ok(None);
        }
        if updated == 0 {
            return Err(XrpcError::authentication_required_msg(format!(
                "Not permitted to update setting {}",
                u.key
            ))
            .into());
        }
    }
    let row = get(&mut tx, labeler_id, owner, u.scope, &u.key)
        .await?
        .ok_or_else(XrpcError::internal)?;
    tx.commit().await?;
    tracing::info!(
        event = "setting_changed",
        key = %u.key,
        scope = u.scope.as_str(),
        by = %caller,
        op = "upsert"
    );
    Ok(Some(row))
}

/// `removeOptions` in labeler `labeler_id`'s settings, by `caller`
/// with `role`. Keys that are absent or not deletable by the caller are
/// skipped silently; a row with a null `managerRole` is never deleted from
/// the instance scope (as Ozone).
///
/// # Errors
///
/// `400 InvalidRequest`, `401 AuthenticationRequired`; a database error.
pub async fn remove(
    pool: &PgPool,
    labeler_id: i64,
    service_did: &str,
    caller: &str,
    role: impl Into<Grants>,
    keys: &[String],
    scope: Scope,
) -> Result<u64, crate::error::Error> {
    let role: Grants = role.into();
    priority_gate(keys.iter().any(|k| is_priority_key(k)), scope, role)?;
    let mut tx = crate::db::begin(pool).await?;
    let removed = match scope {
        Scope::Personal => sqlx::query(
            "DELETE FROM setting
             WHERE labeler_id = $3 AND scope = 'personal' AND did = $1 AND key = ANY($2)",
        )
        .bind(caller)
        .bind(keys)
        .bind(labeler_id)
        .execute(&mut *tx)
        .await?
        .rows_affected(),
        Scope::Instance => {
            let has = |k: &str| keys.iter().any(|x| x == k);
            if has(PRIORITY_LEVELS) && !has(REPORT_PRIORITY_LEVELS) {
                let mapping =
                    instance_value(&mut tx, labeler_id, service_did, REPORT_PRIORITY_LEVELS)
                        .await?;
                if mapping
                    .as_ref()
                    .and_then(Value::as_object)
                    .is_some_and(|m| !m.is_empty())
                {
                    return Err(XrpcError::invalid_request(
                        "Remove report priority levels before removing priority levels",
                    )
                    .into());
                }
            }
            let roles: Vec<String> = manageable_roles(role.token)
                .iter()
                .map(|r| (*r).to_owned())
                .collect();
            sqlx::query(
                "DELETE FROM setting
                 WHERE labeler_id = $4 AND scope = 'instance' AND did = $1 AND key = ANY($2)
                   AND manager_role = ANY($3)",
            )
            .bind(service_did)
            .bind(keys)
            .bind(roles)
            .bind(labeler_id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
        }
    };
    tx.commit().await?;
    tracing::info!(
        event = "setting_changed",
        keys = %keys.join(","),
        scope = scope.as_str(),
        by = %caller,
        op = "remove",
        removed
    );
    Ok(removed)
}

// ---------------------------------------------------------------------------
// The validators (Ozone's)
// ---------------------------------------------------------------------------

fn bad(msg: impl Into<String>) -> XrpcError {
    XrpcError::invalid_request(msg.into())
}

/// JavaScript's truthiness of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// The entries of a value JavaScript's `typeof … === 'object'` test lets
/// through: an object's entries (an array has none by name). `None` for
/// anything else.
fn js_object(v: &Value) -> Option<Vec<(&str, &Value)>> {
    match v {
        Value::Object(m) => Some(m.iter().map(|(k, v)| (k.as_str(), v)).collect()),
        Value::Array(_) => Some(Vec::new()),
        _ => None,
    }
}

/// An entry's field, as JavaScript reads `val[name]` (an array has none).
fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.as_object().and_then(|m| m.get(name))
}

fn is_int(v: &Value) -> bool {
    v.as_i64().is_some() || v.as_u64().is_some() || v.as_f64().is_some_and(|f| f.fract() == 0.0)
}

fn as_num(v: &Value) -> Option<f64> {
    v.as_f64()
}

/// Run `key`'s validator (instance upserts only) on `value` with the row's
/// new `manager_role`. Keys without one pass. cairn refuses an array on
/// `protectedTags`, `policyList` and `severityLevels` ("Invalid value"),
/// where Ozone's `typeof` test lets it through to an ill-defined result.
///
/// The custom actions are checked here and not in [`validate_with`]: Ozone
/// stores any value under their key, so an import brings what it finds. One
/// that fails offers no actions, and the Configure screen says why.
///
/// # Errors
///
/// `400 InvalidRequest` with Ozone's message; a database error (the cross-key
/// reads of the priority pair).
pub async fn validate(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
    key: &str,
    value: &Value,
    manager_role: Option<&str>,
) -> Result<(), crate::error::Error> {
    // Checked here and not in `validate_with`: Ozone's server stores any value,
    // so an import takes one as it is. Nothing is preselected from one cairn
    // can't read, and its screen says so.
    if key == REPORT_CLOSURE {
        if manager_role != Some(ROLE_ADMIN) {
            return Err(bad("Only admins should be able to manage report closure settings").into());
        }
        super::report_closure::Config::parse(value)
            .map_err(|e| bad(format!("Invalid report closure settings: {e}")))?;
        return Ok(());
    }
    if key == custom_actions::SETTING_KEY {
        if manager_role != Some(ROLE_ADMIN) {
            return Err(bad("Only admins should be able to configure custom actions").into());
        }
        custom_actions::read(value).map_err(bad)?;
        return Ok(());
    }
    let partner_key = match key {
        PRIORITY_LEVELS => Some(REPORT_PRIORITY_LEVELS),
        REPORT_PRIORITY_LEVELS => Some(PRIORITY_LEVELS),
        _ => None,
    };
    let partner = match partner_key {
        Some(k) => instance_value(conn, labeler_id, service_did, k).await?,
        None => None,
    };
    validate_with(key, value, manager_role, partner.as_ref())?;
    Ok(())
}

/// [`validate`]'s rules, with no connection: `partner` is the instance
/// value of the priority pair's other key (`reportPriorityLevels` for
/// `priorityLevels` and the reverse; `None` when unset or for other keys).
/// The import validates against the source's partner row.
///
/// # Errors
///
/// `400 InvalidRequest` with Ozone's message.
pub fn validate_with(
    key: &str,
    value: &Value,
    manager_role: Option<&str>,
    partner: Option<&Value>,
) -> Result<(), XrpcError> {
    let admin = manager_role == Some(ROLE_ADMIN);
    match key {
        PROTECTED_TAGS => {
            if !admin {
                return Err(bad(
                    "Only admins should be able to configure protected tags",
                ));
            }
            let entries = plain_object(value)?;
            for (tag, val) in entries {
                if js_object(val).is_none() {
                    return Err(bad(format!("Invalid configuration for tag {tag}")));
                }
                let roles = field(val, "roles");
                let mods = field(val, "moderators");
                if !truthy(roles) && !truthy(mods) {
                    return Err(bad(format!(
                        "Must define who a list of moderators or a role who can action subjects with {tag} tag"
                    )));
                }
                if truthy(roles) {
                    match roles {
                        Some(Value::Array(a)) if a.is_empty() => {
                            return Err(bad(format!(
                                "Must define at least one role for tag {tag}"
                            )));
                        }
                        Some(Value::Array(_)) => {}
                        _ => {
                            return Err(bad(format!(
                                "Roles must be an array of moderator roles for tag {tag}"
                            )));
                        }
                    }
                }
                if truthy(mods) {
                    match mods {
                        Some(Value::Array(a)) if a.is_empty() => {
                            return Err(bad(format!(
                                "Must define at least one moderator DID for tag {tag}"
                            )));
                        }
                        Some(Value::Array(_)) => {}
                        _ => {
                            return Err(bad(format!(
                                "Moderators must be an array of moderator DIDs for tag {tag}"
                            )));
                        }
                    }
                }
            }
            Ok(())
        }
        POLICY_LIST => {
            if !admin {
                return Err(bad("Only admins should be able to manage policy list"));
            }
            for (policy, val) in plain_object(value)? {
                if js_object(val).is_none() {
                    return Err(bad(format!("Invalid configuration for policy {policy}")));
                }
                if !truthy(field(val, "name")) || !truthy(field(val, "description")) {
                    return Err(bad(format!(
                        "Must define a name and description for policy {policy}"
                    )));
                }
                let Some(levels) = field(val, "severityLevels") else {
                    continue;
                };
                let Some(levels) = js_object(levels).or_else(|| levels.is_null().then(Vec::new))
                else {
                    return Err(bad(format!(
                        "Severity levels must be an object for policy {policy}"
                    )));
                };
                let mut has_default = false;
                for (sev, sv) in levels {
                    if js_object(sv).is_none() {
                        return Err(bad(format!(
                            "Invalid configuration for severity level {sev} in policy {policy}"
                        )));
                    }
                    if field(sv, "description").is_some_and(|d| !d.is_string()) {
                        return Err(bad(format!(
                            "Description must be a string for severity level {sev} in policy {policy}"
                        )));
                    }
                    if let Some(d) = field(sv, "isDefault") {
                        let Some(d) = d.as_bool() else {
                            return Err(bad(format!(
                                "isDefault must be a boolean for severity level {sev} in policy {policy}"
                            )));
                        };
                        if d {
                            if has_default {
                                return Err(bad(format!(
                                    "Only one severity level can be the default for policy {policy}"
                                )));
                            }
                            has_default = true;
                        }
                    }
                    if let Some(t) = field(sv, "targetServices") {
                        let Some(t) = t.as_array() else {
                            return Err(bad(format!(
                                "targetServices must be an array for severity level {sev} in policy {policy}"
                            )));
                        };
                        if t.iter().any(|s| !s.is_string()) {
                            return Err(bad(format!(
                                "Each target service must be a string for severity level {sev} in policy {policy}"
                            )));
                        }
                    }
                }
            }
            Ok(())
        }
        SEVERITY_LEVELS => {
            if !admin {
                return Err(bad("Only admins should be able to manage severity levels"));
            }
            for (level, val) in plain_object(value)? {
                if js_object(val).is_none() {
                    return Err(bad(format!(
                        "Invalid configuration for severity level {level}"
                    )));
                }
                let int_at_least = |name: &str, min: f64| {
                    field(val, name)
                        .is_none_or(|v| is_int(v) && as_num(v).is_some_and(|n| n >= min))
                };
                if !int_at_least("strikeCount", 0.0) {
                    return Err(bad(format!(
                        "Strike count must be a non-negative integer for severity level {level}"
                    )));
                }
                if !int_at_least("strikeOnOccurrence", 1.0) {
                    return Err(bad(format!(
                        "Strike on occurrence must be a positive integer for severity level {level}"
                    )));
                }
                if field(val, "needsTakedown").is_some_and(|v| !v.is_boolean()) {
                    return Err(bad(format!(
                        "Needs takedown must be a boolean for severity level {level}"
                    )));
                }
                if field(val, "expiresInDays").is_some() {
                    return Err(bad(format!(
                        "Use expiryInDays instead of expiresInDays for severity level {level}"
                    )));
                }
                let safe = field(val, "expiryInDays").is_none_or(|v| {
                    is_int(v) && as_num(v).is_some_and(|n| (0.0..=36_500.0).contains(&n))
                });
                if !safe {
                    return Err(bad(format!(
                        "Expiry in days must be an integer from 0 to {MAX_EXPIRY_DAYS} for severity level {level}"
                    )));
                }
                if !int_at_least("firstOccurrenceStrikeCount", 0.0) {
                    return Err(bad(format!(
                        "First occurrence strike count must be a non-negative integer for severity level {level}"
                    )));
                }
            }
            Ok(())
        }
        PRIORITY_LEVELS => {
            if !admin {
                return Err(bad("Priority levels must have an admin managerRole"));
            }
            let Some(levels) = value.as_object() else {
                return Err(bad("Invalid priority levels configuration"));
            };
            let mut scores = std::collections::BTreeSet::new();
            for (level, val) in levels {
                if level.trim().is_empty() || level != level.trim() || !val.is_object() {
                    return Err(bad(format!("Invalid priority level {level}")));
                }
                if field(val, "name")
                    .and_then(Value::as_str)
                    .is_none_or(|n| n.trim().is_empty())
                {
                    return Err(bad(format!("Priority level {level} must define a name")));
                }
                let target = field(val, "targetResolutionMinutes");
                if !target.is_some_and(|t| {
                    is_int(t) && as_num(t).is_some_and(|n| n > 0.0 && n <= 2_147_483_647.0)
                }) {
                    return Err(bad(format!(
                        "Priority level {level} must define a positive integer targetResolutionMinutes no greater than 2147483647"
                    )));
                }
                let score = field(val, "score")
                    .filter(|s| is_int(s))
                    .and_then(as_num)
                    .filter(|n| (0.0..=100.0).contains(n));
                let Some(score) = score else {
                    return Err(bad(format!(
                        "Priority level {level} must define an integer score between 0 and 100"
                    )));
                };
                #[allow(clippy::cast_possible_truncation)]
                let score = score as i64;
                if !scores.insert(score) {
                    return Err(bad(format!("Priority level score {score} must be unique")));
                }
            }
            known_levels(partner, Some(value))?;
            Ok(())
        }
        REPORT_PRIORITY_LEVELS => {
            if !admin {
                return Err(bad("Report priority levels must have an admin managerRole"));
            }
            let Some(mapping) = value.as_object() else {
                return Err(bad("Invalid report priority levels configuration"));
            };
            for (reason, level) in mapping {
                if reason.trim().is_empty() || level.as_str().is_none_or(|l| l.trim().is_empty()) {
                    return Err(bad(format!(
                        "Invalid priority mapping for report reason {reason}"
                    )));
                }
            }
            known_levels(Some(value), partner)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// A validated key's value must be a JSON object (cairn refuses an array
/// or `null`, "Invalid value").
fn plain_object(value: &Value) -> Result<&Map<String, Value>, XrpcError> {
    value.as_object().ok_or_else(|| bad("Invalid value"))
}

/// Every level the mapping names must exist in the levels.
fn known_levels(mapping: Option<&Value>, levels: Option<&Value>) -> Result<(), XrpcError> {
    let Some(mapping) = mapping.and_then(Value::as_object) else {
        return Ok(());
    };
    let levels = levels.and_then(Value::as_object);
    let unknown: Vec<String> = mapping
        .iter()
        .filter(|(_, l)| {
            !l.as_str()
                .is_some_and(|l| levels.is_some_and(|ls| ls.contains_key(l)))
        })
        .map(|(r, l)| format!("{r} -> {}", l.as_str().unwrap_or_default()))
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(bad(format!(
            "Unknown priority levels: {}",
            unknown.join(", ")
        )))
    }
}

// ---------------------------------------------------------------------------
// Typed readers
// ---------------------------------------------------------------------------

/// One protected tag's rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TagRule {
    /// `roles`, when configured.
    pub roles: Option<Vec<String>>,
    /// `moderators`, when configured.
    pub moderators: Option<Vec<String>>,
}

fn strings(v: Option<&Value>) -> Option<Vec<String>> {
    v.and_then(Value::as_array).map(|a| {
        a.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

/// Labeler `labeler_id`'s instance `protectedTags`, tag → rule.
///
/// # Errors
///
/// A database error.
pub async fn protected_tags(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
) -> Result<std::collections::BTreeMap<String, TagRule>, sqlx::Error> {
    let v = instance_value(conn, labeler_id, service_did, PROTECTED_TAGS).await?;
    Ok(v.as_ref()
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(tag, rule)| {
                    (
                        tag.clone(),
                        TagRule {
                            roles: strings(field(rule, "roles")),
                            moderators: strings(field(rule, "moderators")),
                        },
                    )
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Labeler `labeler_id`'s instance `policyList`, as stored (an object, else
/// empty).
///
/// # Errors
///
/// A database error.
pub async fn policy_list(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
) -> Result<Map<String, Value>, sqlx::Error> {
    Ok(instance_value(conn, labeler_id, service_did, POLICY_LIST)
        .await?
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default())
}

/// Labeler `labeler_id`'s instance `severityLevels`, as stored (an object,
/// else empty).
///
/// # Errors
///
/// A database error.
pub async fn severity_levels(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
) -> Result<Map<String, Value>, sqlx::Error> {
    Ok(
        instance_value(conn, labeler_id, service_did, SEVERITY_LEVELS)
            .await?
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default(),
    )
}

/// One priority level (Ozone's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityLevel {
    /// The level id.
    pub id: String,
    /// Its score.
    pub score: i32,
    /// `targetResolutionMinutes`.
    pub target_minutes: i32,
}

/// The instance priority pair: levels by id, and the reason → level
/// mapping. Either may be empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriorityPair {
    /// Levels by id.
    pub levels: std::collections::BTreeMap<String, PriorityLevel>,
    /// Reason type → level id.
    pub mapping: std::collections::BTreeMap<String, String>,
}

impl PriorityPair {
    /// `resolveReportPriorities` (Ozone's): the
    /// level of a report of `report_type`, when it is an own key of the
    /// mapping and its level exists.
    pub fn resolve(&self, report_type: &str) -> Option<&PriorityLevel> {
        self.levels.get(self.mapping.get(report_type)?)
    }
}

/// Labeler `labeler_id`'s instance priority pair, read once per
/// batch or request.
///
/// # Errors
///
/// A database error.
pub async fn priority_pair(
    conn: &mut PgConnection,
    labeler_id: i64,
    service_did: &str,
) -> Result<PriorityPair, sqlx::Error> {
    let levels = instance_value(conn, labeler_id, service_did, PRIORITY_LEVELS).await?;
    let mapping =
        instance_value(&mut *conn, labeler_id, service_did, REPORT_PRIORITY_LEVELS).await?;
    let num = |v: Option<&Value>| {
        v.and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok())
    };
    Ok(PriorityPair {
        levels: levels
            .as_ref()
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(id, l)| {
                        Some((
                            id.clone(),
                            PriorityLevel {
                                id: id.clone(),
                                score: num(field(l, "score"))?,
                                target_minutes: num(field(l, "targetResolutionMinutes"))?,
                            },
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default(),
        mapping: mapping
            .as_ref()
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(r, l)| Some((r.clone(), l.as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests;
