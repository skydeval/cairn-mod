//! The team, written here and only here: Ozone's `member` rows, then Ozone's
//! boot rule applied once as its next start would have applied it
//! (`OZONE_ADMIN_DIDS` admin, then `OZONE_TRIAGE_DIDS` triage, then
//! `OZONE_MODERATOR_DIDS` moderator, the last write winning; missing DIDs
//! added enabled; `disabled` never changed; nobody removed), each change an
//! item. Each member gets a roster row and, on labeler 1, its token's wire
//! default as role; an enabled admin the built-in `admin` as instance role;
//! a disabled member its labeler-1 role marked disabled, no instance role,
//! the roster-wide flag clear. The owner is named afterwards, by the
//! caller.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::super::items::DataItem;
use super::super::read::{Col, SrcRow, Ty, select};
use super::super::refusal::Refusal;
use super::util::Stream;
use super::{Ctx, Out};
use crate::model::labeler::PRIMARY;

const T: &str = "member";

const COLS: &[Col] = &[
    ("did", Ty::Text),
    ("role", Ty::Text),
    ("disabled", Ty::Bool),
    ("handle", Ty::Text),
    ("displayName", Ty::Text),
    ("lastUpdatedBy", Ty::Text),
    ("createdAt", Ty::Text),
    ("updatedAt", Ty::Text),
];

/// Ozone's role tokens.
pub const ROLE_ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
/// The moderator token.
pub const ROLE_MODERATOR: &str = "tools.ozone.team.defs#roleModerator";
/// The triage token.
pub const ROLE_TRIAGE: &str = "tools.ozone.team.defs#roleTriage";
/// The verifier token.
pub const ROLE_VERIFIER: &str = "tools.ozone.team.defs#roleVerifier";

/// One member as the import writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The DID.
    pub did: String,
    /// Its Ozone token.
    pub role: String,
    /// Whether it is disabled.
    pub disabled: bool,
    /// The cached handle.
    pub handle: Option<String>,
    /// The cached display name.
    pub display_name: Option<String>,
    /// Who last changed it.
    pub last_updated_by: String,
    /// When it was made.
    pub created_at: DateTime<Utc>,
    /// When it was last changed.
    pub updated_at: DateTime<Utc>,
}

/// The built-in role name of a token.
pub fn built_in(token: &str) -> Option<&'static str> {
    match token {
        ROLE_ADMIN => Some("admin"),
        ROLE_MODERATOR => Some("moderator"),
        ROLE_TRIAGE => Some("triage"),
        ROLE_VERIFIER => Some("verifier"),
        _ => None,
    }
}

/// Apply Ozone's boot rule to `members` (by DID) from the env's DIDs:
/// admins, then triage, then moderators, the last write winning. Returns
/// each change: the DID, the token it had (none for an added member) and
/// the token it now has.
pub fn apply_env(
    members: &mut BTreeMap<String, Member>,
    team_dids: &[(&'static str, String)],
    s: DateTime<Utc>,
    service_did: &str,
) -> Vec<(String, Option<String>, String)> {
    let mut changes = Vec::new();
    for (var, token) in [
        ("OZONE_ADMIN_DIDS", ROLE_ADMIN),
        ("OZONE_TRIAGE_DIDS", ROLE_TRIAGE),
        ("OZONE_MODERATOR_DIDS", ROLE_MODERATOR),
    ] {
        for (_, did) in team_dids.iter().filter(|(v, _)| *v == var) {
            match members.get_mut(did) {
                Some(m) if m.role == token => {}
                Some(m) => {
                    changes.push((did.clone(), Some(m.role.clone()), token.to_owned()));
                    m.role = token.to_owned();
                }
                None => {
                    changes.push((did.clone(), None, token.to_owned()));
                    members.insert(
                        did.clone(),
                        Member {
                            did: did.clone(),
                            role: token.to_owned(),
                            disabled: false,
                            handle: None,
                            display_name: None,
                            last_updated_by: service_did.to_owned(),
                            created_at: s,
                            updated_at: s,
                        },
                    );
                }
            }
        }
    }
    changes
}

/// The role id a token assigns: its wire default, else the built-in of
/// the same name.
async fn role_id(conn: &mut sqlx::PgConnection, token: &str) -> Result<Option<i64>, sqlx::Error> {
    let wire: Option<Option<i64>> =
        sqlx::query_scalar("SELECT role_id FROM ozone_wire_default WHERE token = $1")
            .bind(token)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(Some(id)) = wire {
        return Ok(Some(id));
    }
    let Some(name) = built_in(token) else {
        return Ok(None);
    };
    sqlx::query_scalar("SELECT id FROM role WHERE built_in = $1")
        .bind(name)
        .fetch_optional(conn)
        .await
}

/// Import the team (all but the owner). Returns the `ozone_team_imported`
/// audit row's body: the counts, and each member's DID and token.
///
/// # Errors
///
/// A member whose role is no Ozone token, or a failed read or write.
pub async fn run(
    ctx: &mut Ctx<'_>,
    out: &mut Out<'_>,
    team_dids: &[(&'static str, String)],
) -> Result<Value, Refusal> {
    let mut members: BTreeMap<String, Member> = BTreeMap::new();
    let sql = select(&ctx.shape, T, COLS, "ORDER BY t.did");
    let mut s = Stream::open(ctx.src, "imp_member", T, sql).await?;
    loop {
        let rows = s.next(ctx.src).await?;
        if rows.is_empty() {
            break;
        }
        out.tally.read(T, rows.len() as u64);
        for row in &rows {
            let r = SrcRow::new(T, row);
            let did = r.req_text("did", &"a member")?;
            let key = "a member row";
            let role = r.req_text("role", &key)?;
            if built_in(&role).is_none() {
                return Err(Refusal::SourceInvalid(format!(
                    "a member row has the role {role:?}, which is no Ozone token"
                )));
            }
            members.insert(
                did.clone(),
                Member {
                    did,
                    role,
                    disabled: r.boolean("disabled")?.unwrap_or(false),
                    handle: r.text("handle")?,
                    display_name: r.text("displayName")?,
                    last_updated_by: r
                        .text("lastUpdatedBy")?
                        .unwrap_or_else(|| ctx.service_did.clone()),
                    created_at: r.req_time("createdAt", &key)?,
                    updated_at: r.req_time("updatedAt", &key)?,
                },
            );
        }
    }
    s.close(ctx.src).await?;

    let changes = apply_env(&mut members, team_dids, ctx.s, &ctx.service_did);
    let mut items: Vec<DataItem> = changes
        .iter()
        .map(|(did, from, to)| {
            DataItem::transformed(T, did, "team_env_applied", json!({"from": from, "to": to}))
        })
        .collect();
    items.extend(
        members
            .values()
            .filter(|m| m.role == ROLE_VERIFIER)
            .map(|m| DataItem::noted(T, &m.did, "team_verifier_narrowed", json!({}))),
    );

    let mut admins = 0_u64;
    let mut disabled = 0_u64;
    for m in members.values() {
        if m.disabled {
            disabled += 1;
        } else if m.role == ROLE_ADMIN {
            admins += 1;
        }
    }
    if let Some(conn) = out.conn()? {
        let admin_id: Option<i64> =
            sqlx::query_scalar("SELECT id FROM role WHERE built_in = 'admin'")
                .fetch_optional(&mut *conn)
                .await
                .map_err(|e| Refusal::target(&e))?;
        for m in members.values() {
            let role = role_id(&mut *conn, &m.role)
                .await
                .map_err(|e| Refusal::target(&e))?;
            let instance = (!m.disabled && m.role == ROLE_ADMIN)
                .then_some(admin_id)
                .flatten();
            sqlx::query(
                "INSERT INTO member (did, disabled, handle, display_name, last_updated_by,
                                     created_at, updated_at, instance_role_id)
                 VALUES ($1, false, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&m.did)
            .bind(&m.handle)
            .bind(&m.display_name)
            .bind(&m.last_updated_by)
            .bind(m.created_at)
            .bind(m.updated_at)
            .bind(instance)
            .execute(&mut *conn)
            .await
            .map_err(|e| Refusal::target(&e))?;
            sqlx::query(
                "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by,
                                          granted_at, created_at)
                 VALUES ($1, $2, $3, $4, 'operator', $5, $5)",
            )
            .bind(&m.did)
            .bind(PRIMARY)
            .bind(role)
            .bind(m.disabled)
            .bind(m.updated_at)
            .execute(&mut *conn)
            .await
            .map_err(|e| Refusal::target(&e))?;
        }
    }
    out.tally.written("member", members.len() as u64);
    out.tally.written("member_role", members.len() as u64);
    out.items(items).await?;
    let list: Vec<Value> = members
        .values()
        .map(|m| json!({"did": m.did, "role": m.role, "disabled": m.disabled}))
        .collect();
    Ok(json!({
        "members": members.len(),
        "fromEnv": changes.len(),
        "instanceAdmins": admins,
        "disabled": disabled,
        "list": list,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn the_env_applies_admin_then_triage_then_moderator() {
        let mut m = BTreeMap::new();
        m.insert(
            "did:plc:a".to_owned(),
            Member {
                did: "did:plc:a".into(),
                role: ROLE_TRIAGE.into(),
                disabled: true,
                handle: None,
                display_name: None,
                last_updated_by: "x".into(),
                created_at: t(),
                updated_at: t(),
            },
        );
        let env = vec![
            ("OZONE_MODERATOR_DIDS", "did:plc:b".to_owned()),
            ("OZONE_ADMIN_DIDS", "did:plc:b".to_owned()),
            ("OZONE_ADMIN_DIDS", "did:plc:a".to_owned()),
        ];
        let changes = apply_env(&mut m, &env, t(), "did:web:svc");
        // b is added as admin, then made a moderator (the last write wins).
        assert_eq!(m["did:plc:b"].role, ROLE_MODERATOR);
        assert_eq!(m["did:plc:a"].role, ROLE_ADMIN);
        // disabled is never changed.
        assert!(m["did:plc:a"].disabled);
        assert_eq!(changes.len(), 3);
        assert_eq!(m["did:plc:b"].last_updated_by, "did:web:svc");
    }
}
