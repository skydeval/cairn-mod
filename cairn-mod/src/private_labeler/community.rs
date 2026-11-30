//! Community labelers: an Umbrae labeler that serves one Umbrae community.
//!
//! A community is `{app, key}` (Umbrae's `CommunityRef`): the managing app's
//! service ref (`did#serviceId`; prism is one) and the community's key in
//! it. The community has no account; the app keeps its membership. Its
//! labeler is a `tools.umbrae.labeler` Umbrae at key `self` whose policy is
//! a published managedspace policy naming the app (`managed_policy`), and
//! the app shows its labels to the community's members, by its own
//! membership answers. cairn keeps no member list for it.
//!
//! cairn is the labeler's authority and the only writer. The policy is
//! fixed when the labeler is created and checked before every write of one
//! of its records ([`gate`]): Umbrae's `check_labeler_policy` on the
//! labeler's Umbrae, and its `managingApp` the community's app (the check
//! the app makes too). A policy that fails stops the write, so nothing is
//! stored and nothing reaches prism.

use serde_json::Value;
use sqlx::PgConnection;
use umbrae::labeler::{check_labeler_policy, labeler_space};
use umbrae_core::drisl::Value as Drisl;
use umbrae_core::policy::Policy;
use umbrae_lexicons::CommunityRef;

use super::lex::to_drisl;

/// A community labeler's community, as cairn holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Community {
    /// The managing app's service ref (`did#serviceId`).
    pub app: String,
    /// The community's key within the app.
    pub key: String,
}

/// Why a community labeler's policy may not be written under.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyRefused {
    /// The app or key makes no community ref.
    #[error("not an Umbrae community: {0}")]
    Community(String),
    /// The labeler's id makes no labeler Umbrae.
    #[error("not an Umbrae labeler id")]
    Space,
    /// The stored policy is no policy object Umbrae reads.
    #[error("not an Umbrae policy: {0}")]
    Unreadable(String),
    /// `check_labeler_policy` refuses it.
    #[error("the labeler policy is misconfigured: {0}")]
    Misconfigured(String),
    /// It is not a managed policy naming the community's app.
    #[error("the labeler policy does not name the community's app")]
    WrongApp,
}

/// The community `{app, key}`, checked by Umbrae's rules.
///
/// # Errors
///
/// [`PolicyRefused::Community`] with the rule.
pub fn community_ref(app: &str, key: &str) -> Result<CommunityRef, PolicyRefused> {
    CommunityRef::new(app, key).map_err(|e| PolicyRefused::Community(e.to_string()))
}

/// The policy a new community labeler's Umbrae gets: Umbrae's
/// `managed_policy` naming `app`, as its policy object.
pub fn policy_for(app: &str) -> Value {
    let mut out = serde_json::Map::new();
    for (k, v) in umbrae::space::managed_policy(app).to_map() {
        let v = match v {
            Drisl::Text(t) => Value::String(t),
            Drisl::Bool(b) => Value::Bool(b),
            // A managed policy holds only text and booleans.
            _ => continue,
        };
        out.insert(k, v);
    }
    Value::Object(out)
}

/// Check that `policy` (a policy object) is one the Umbrae labeler
/// `umbrae_id` serving `community` may write under: a policy Umbrae reads,
/// accepted by `check_labeler_policy` for the labeler's Umbrae, and managed
/// by the community's app.
///
/// # Errors
///
/// [`PolicyRefused`]: nothing may be written.
pub fn check(umbrae_id: &str, community: &Community, policy: &Value) -> Result<(), PolicyRefused> {
    let community = community_ref(&community.app, &community.key)?;
    let space = labeler_space(umbrae_id).map_err(|_| PolicyRefused::Space)?;
    let Drisl::Map(map) = to_drisl(policy).map_err(|e| PolicyRefused::Unreadable(e.to_string()))?
    else {
        return Err(PolicyRefused::Unreadable("not an object".into()));
    };
    let policy = Policy::from_map(&map).map_err(|e| PolicyRefused::Unreadable(e.to_string()))?;
    check_labeler_policy(&space, &policy)
        .map_err(|e| PolicyRefused::Misconfigured(format!("{e:?}")))?;
    match &policy {
        Policy::Managed(m) if m.managing_app == community.app() => Ok(()),
        _ => Err(PolicyRefused::WrongApp),
    }
}

/// The community and policy of labeler `labeler_id`, when it is a community
/// labeler.
///
/// # Errors
///
/// A database error.
pub async fn of(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Option<(Community, Value)>, sqlx::Error> {
    let row: Option<(Option<String>, Option<String>, Option<Value>)> = sqlx::query_as(
        "SELECT umbrae_community_app, umbrae_community_key, umbrae_policy
         FROM labeler WHERE id = $1",
    )
    .bind(labeler_id)
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        Some((Some(app), Some(key), Some(policy))) => Some((Community { app, key }, policy)),
        _ => None,
    })
}

/// The communities where labeler `labeler_id`'s labels may also be written
/// in-space, and where its `!takedown` counts as the community's: a
/// community labeler's one community, or the communities listed for an
/// Umbrae twin ([`super::twin::communities`]); none for any other.
///
/// # Errors
///
/// A database error.
pub async fn homes(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<Community>, sqlx::Error> {
    if let Some((c, _)) = of(&mut *conn, labeler_id).await? {
        return Ok(vec![c]);
    }
    super::twin::communities(conn, labeler_id).await
}

/// Before a write of one of labeler `labeler_id`'s records: a community
/// labeler's policy must pass [`check`] for its Umbrae id as the row holds
/// it, and an Umbrae twin's must pass [`super::twin::check`]. Any other
/// Umbrae labeler has no policy to check.
///
/// # Errors
///
/// `Ok(Err(_))`: the policy refuses the write; a database error.
pub async fn gate(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Result<(), PolicyRefused>, sqlx::Error> {
    let row: Option<(Option<String>, Option<Value>)> =
        sqlx::query_as("SELECT umbrae_id, umbrae_twin_policy FROM labeler WHERE id = $1")
            .bind(labeler_id)
            .fetch_optional(&mut *conn)
            .await?;
    let (umbrae_id, twin_policy) = row.unwrap_or((None, None));
    if let Some(policy) = twin_policy {
        return Ok(match umbrae_id {
            Some(did) => super::twin::check(&did, &policy),
            None => Err(PolicyRefused::Space),
        });
    }
    Ok(match of(conn, labeler_id).await? {
        Some((community, policy)) => match umbrae_id {
            Some(id) => check(&id, &community, &policy),
            None => Err(PolicyRefused::Space),
        },
        None => Ok(()),
    })
}
