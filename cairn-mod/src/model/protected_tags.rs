//! Protected tags, ported from Ozone's `emitEvent`.
//!
//! Both checks run in the request on caller-sent events only (the XRPC
//! method and the UI's panels, [`crate::intake::emit::EmitOptions::caller`]),
//! after the role check and before the event transaction, against the
//! setting and the subject's status row read then, with no lock:
//!
//! - [`assert_tag_auth`] on tag events (admins exempt);
//! - [`assert_protected_action`] on takedown, reverse-takedown and label
//!   events when the subject is tagged (admins **not** exempt).
//!
//! The timed reverser, the `acknowledgeAccountSubjects` cascade, the
//! auto-tagger, tag expiry and the inbox appeal write through the
//! internal path and pass neither.

use std::collections::BTreeMap;

use sqlx::PgConnection;

use crate::auth::roles::{Grants, Permission, Role};
use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::settings::{self, ROLE_ADMIN, ROLE_MODERATOR, ROLE_TRIAGE, TagRule};

fn has(list: Option<&Vec<String>>, v: &str) -> bool {
    list.is_some_and(|l| l.iter().any(|x| x == v))
}

/// `assertTagAuth`: for each protected tag the event adds or removes, a
/// configured `moderators` list must hold the caller; then, with `roles`,
/// a moderator needs `roleModerator`, **else** any member `roleTriage`
/// (Ozone's cumulative flags). A holder of `settings.admin` (an admin)
/// passes. The tier compared is the caller's Ozone token.
///
/// # Errors
///
/// `400 InvalidRequest` with Ozone's message.
pub fn assert_tag_auth(
    tags: &BTreeMap<String, TagRule>,
    grants: impl Into<Grants>,
    caller: &str,
    add: &[String],
    remove: &[String],
) -> Result<(), XrpcError> {
    let grants: Grants = grants.into();
    if grants.has(Permission::SettingsAdmin) {
        return Ok(());
    }
    let role = grants.token;
    for (tag, rule) in tags {
        if !add.contains(tag) && !remove.contains(tag) {
            continue;
        }
        if rule.moderators.is_some() && !has(rule.moderators.as_ref(), caller) {
            return Err(XrpcError::invalid_request(format!(
                "Not allowed to manage tag: {tag}"
            )));
        }
        if rule.roles.is_some() {
            if role >= Role::Moderator && !has(rule.roles.as_ref(), ROLE_MODERATOR) {
                return Err(XrpcError::invalid_request(format!(
                    "Can not manage tag {tag} with moderator role"
                )));
            } else if !has(rule.roles.as_ref(), ROLE_TRIAGE) {
                return Err(XrpcError::invalid_request(format!(
                    "Can not manage tag {tag} with triage role"
                )));
            }
        }
    }
    Ok(())
}

/// `assertProtectedTagAction`: for each of the subject's tags the setting
/// lists, a configured `moderators` list must hold the caller; then, with
/// `roles`, the caller's highest role (its Ozone token)
/// must be listed. Admins are not exempt.
///
/// # Errors
///
/// `400 InvalidRequest` ("Not allowed to action on protected tag: `tag`").
pub fn assert_protected_action(
    tags: &BTreeMap<String, TagRule>,
    subject_tags: &[String],
    role: Role,
    caller: &str,
) -> Result<(), XrpcError> {
    for tag in subject_tags {
        let Some(rule) = tags.get(tag) else {
            continue;
        };
        let refuse =
            || XrpcError::invalid_request(format!("Not allowed to action on protected tag: {tag}"));
        if rule.moderators.is_some() && !has(rule.moderators.as_ref(), caller) {
            return Err(refuse());
        }
        if rule.roles.is_some() {
            // A verifier's token is judged at the triage tier, where the
            // token order ranks it, never passing a role-gated tag outright.
            let need = match role {
                Role::Admin => ROLE_ADMIN,
                Role::Moderator => ROLE_MODERATOR,
                Role::Triage | Role::Verifier => ROLE_TRIAGE,
            };
            if !has(rule.roles.as_ref(), need) {
                return Err(refuse());
            }
        }
    }
    Ok(())
}

/// Both checks for the caller-sent event `ev` by `caller` with `role` (the
/// module docs), reading the setting and the subject's tags unlocked.
///
/// # Errors
///
/// `400 InvalidRequest`; a database error.
pub async fn check(
    conn: &mut PgConnection,
    service_did: &str,
    role: Grants,
    caller: &str,
    ev: &Event,
) -> Result<(), crate::error::Error> {
    let applies = matches!(
        ev.kind,
        EventType::Tag | EventType::Takedown | EventType::ReverseTakedown | EventType::Label
    );
    if !applies {
        return Ok(());
    }
    // The setting and the status row of the event's labeler.
    let tags = settings::protected_tags(&mut *conn, ev.labeler_id, service_did).await?;
    if tags.is_empty() {
        return Ok(());
    }
    if ev.kind == EventType::Tag {
        assert_tag_auth(&tags, role, caller, &ev.add_tags, &ev.remove_tags)?;
        return Ok(());
    }
    let key = ev.subject.status_key().pred("");
    let subject_tags: Option<Vec<String>> = key
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT tags FROM moderation_subject_status WHERE labeler_id = $1 AND {}",
                key.render(2)
            ))
            .bind(ev.labeler_id),
        )
        .fetch_optional(&mut *conn)
        .await?;
    assert_protected_action(&tags, &subject_tags.unwrap_or_default(), role.token, caller)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(roles: Option<&[&str]>, mods: Option<&[&str]>) -> TagRule {
        let v = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect();
        TagRule {
            roles: roles.map(v),
            moderators: mods.map(v),
        }
    }

    fn one(tag: &str, r: TagRule) -> BTreeMap<String, TagRule> {
        BTreeMap::from([(tag.to_owned(), r)])
    }

    fn msg(r: Result<(), XrpcError>) -> Option<String> {
        r.err()
            .and_then(|e| e.body().message.as_deref().map(str::to_owned))
    }

    /// Ozone's evaluation of a roles list on tag events.
    #[test]
    fn tag_events() {
        let add = vec!["w".to_owned()];
        let t = |tags: &BTreeMap<String, TagRule>, role| {
            msg(assert_tag_auth(
                tags,
                role,
                "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                &add,
                &[],
            ))
        };
        let only_mod = one("w", rule(Some(&[ROLE_MODERATOR]), None));
        assert_eq!(
            t(&only_mod, Role::Moderator).as_deref(),
            Some("Can not manage tag w with triage role")
        );
        let both = one("w", rule(Some(&[ROLE_MODERATOR, ROLE_TRIAGE]), None));
        assert_eq!(t(&both, Role::Moderator), None);
        let triage = one("w", rule(Some(&[ROLE_TRIAGE]), None));
        assert_eq!(
            t(&triage, Role::Moderator).as_deref(),
            Some("Can not manage tag w with moderator role")
        );
        assert_eq!(t(&triage, Role::Triage), None);
        let admin = one("w", rule(Some(&[ROLE_ADMIN]), None));
        assert_eq!(t(&admin, Role::Admin), None, "admins are exempt");
        let mods = one("w", rule(None, Some(&["did:plc:otherzaaaaaaaaaaaaaaaaaa"])));
        assert_eq!(
            t(&mods, Role::Moderator).as_deref(),
            Some("Not allowed to manage tag: w")
        );
        // A removal counts; an untouched protected tag does not.
        assert!(
            assert_tag_auth(
                &mods,
                Role::Triage,
                "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                &[],
                &add
            )
            .is_err()
        );
        assert!(
            assert_tag_auth(
                &mods,
                Role::Triage,
                "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                &["x".into()],
                &[]
            )
            .is_ok()
        );
    }

    #[test]
    fn actions_on_tagged_subjects() {
        let tags = vec!["vip".to_owned()];
        let a = |r: &BTreeMap<String, TagRule>, role, who| {
            msg(assert_protected_action(r, &tags, role, who))
        };
        let admin_only = one("vip", rule(Some(&[ROLE_ADMIN]), None));
        let refused = Some("Not allowed to action on protected tag: vip".to_owned());
        assert_eq!(
            a(
                &admin_only,
                Role::Moderator,
                "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"
            ),
            refused
        );
        assert_eq!(
            a(&admin_only, Role::Admin, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            None
        );
        let m_only = one(
            "vip",
            rule(None, Some(&["did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"])),
        );
        assert_eq!(
            a(&m_only, Role::Admin, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            refused,
            "admins are not exempt"
        );
        assert_eq!(
            a(&m_only, Role::Moderator, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"),
            None
        );
        let mod_role = one("vip", rule(Some(&[ROLE_MODERATOR]), None));
        assert_eq!(
            a(&mod_role, Role::Admin, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"),
            refused,
            "the highest role must be listed"
        );
        assert!(assert_protected_action(&admin_only, &["x".into()], Role::Triage, "t").is_ok());
    }
}
