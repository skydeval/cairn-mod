//! Umbrae twins: a moderation labeler's presence on the Umbrae layer.
//!
//! A twin is an Umbrae labeler row of its own (`labeler.umbrae_twin_of`
//! names its parent) whose Umbrae id is the parent's **public DID**, as
//! Umbrae's model has it: a labeler Umbrae is a `tools.umbrae.labeler`
//! Umbrae at `self` whose authority is the labeler's DID. So every label it
//! writes has `src` that DID, and a client that knows the public labeler
//! knows its Umbrae side; there is no second DID and no link field.
//!
//! - **Umbrae subjects only.** A twin labels Umbrae posts and reposts and
//!   nothing else: never an account, never a public record
//!   ([`umbrae_only`], checked where its labels are stored and where its
//!   events are admitted).
//! - **Its policy** is a memberspace, not publicly readable or writable,
//!   published, whose `allowedApps` are the serving apps' OAuth client IDs
//!   ([`policy_for`]); readers are read-only members. Every write of one of
//!   its records checks it first ([`check`], through
//!   [`super::community::gate`]); one that fails writes nothing.
//! - **Its records** follow the parent: the policies and reasons records
//!   are built from the parent's definitions and reasons, and the profile
//!   from the parent's public profile, whenever those change
//!   ([`super::store::sync_twin_profile`]). Audiences are the twin's own.
//! - **In-space writes** go only into the Umbrae communities listed for it
//!   (`umbrae_twin_community`), whose app names its account as the
//!   community's labeler, as a community labeler's do
//!   ([`super::in_space`]); there a `!takedown` counts as the community's.
//!   Everywhere else its labels stay in its labeler Umbrae, and reach prism
//!   directly. A community taken off the list loses the labels written into
//!   its posts, and one put back on it gets those that still stand again.

use serde_json::Value;
use sqlx::PgConnection;
use umbrae::labeler::{check_labeler_policy, labeler_policy, labeler_space};
use umbrae_core::drisl::Value as Drisl;
use umbrae_core::policy::Policy;
use umbrae_lexicons::{LabelSubject, label_subject};

use super::community::{Community, PolicyRefused, community_ref};
use super::lex::to_drisl;
use crate::model::labeler::setup::{self, SetupError, refused};

/// The policy a twin's labeler Umbrae gets: Umbrae's `labeler_policy`
/// naming `apps` (the serving apps' OAuth client IDs), as its policy object.
pub fn policy_for(apps: &[String]) -> Value {
    fn json_of(v: &Drisl) -> Value {
        match v {
            Drisl::Text(t) => Value::String(t.clone()),
            Drisl::Bool(b) => Value::Bool(*b),
            Drisl::Array(a) => Value::Array(a.iter().map(json_of).collect()),
            // A memberspace policy holds only text, booleans and a list of
            // text.
            _ => Value::Null,
        }
    }
    let mut out = serde_json::Map::new();
    for (k, v) in labeler_policy(apps.to_vec()).to_map() {
        out.insert(k, json_of(&v));
    }
    Value::Object(out)
}

/// The serving apps `policy` names (`allowedApps`), for the card.
pub fn allowed_apps(policy: &Value) -> Vec<String> {
    policy
        .get("allowedApps")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Check that `policy` is one the twin whose DID is `did` may write under:
/// a memberspace policy Umbrae reads, accepted by `check_labeler_policy`
/// for its labeler Umbrae (not publicly readable or writable, published,
/// with serving apps). A managed policy is a community labeler's, never a
/// twin's.
///
/// # Errors
///
/// [`PolicyRefused`]: nothing may be written.
pub fn check(did: &str, policy: &Value) -> Result<(), PolicyRefused> {
    let space = labeler_space(did).map_err(|_| PolicyRefused::Space)?;
    let Drisl::Map(map) = to_drisl(policy).map_err(|e| PolicyRefused::Unreadable(e.to_string()))?
    else {
        return Err(PolicyRefused::Unreadable("not an object".into()));
    };
    let policy = Policy::from_map(&map).map_err(|e| PolicyRefused::Unreadable(e.to_string()))?;
    check_labeler_policy(&space, &policy)
        .map_err(|e| PolicyRefused::Misconfigured(format!("{e:?}")))?;
    match policy {
        Policy::Member(_) => Ok(()),
        _ => Err(PolicyRefused::Misconfigured(
            "not a memberspace policy".into(),
        )),
    }
}

/// Whether a twin may label `uri`: an Umbrae post or an Umbrae repost, by
/// Umbrae's own subject rule, and nothing else (an account, a public
/// record, any other Umbrae record, a kind a later Umbrae adds).
pub fn umbrae_only(uri: &str) -> bool {
    match label_subject(uri) {
        Some(LabelSubject::HiddenPost(_) | LabelSubject::HiddenRepost(_)) => true,
        Some(LabelSubject::Account(_) | LabelSubject::Record(_)) | None => false,
        Some(_) => false,
    }
}

/// A twin as its row holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Twin {
    /// Its labeler id.
    pub id: i64,
    /// Its parent's labeler id.
    pub parent: i64,
    /// Its Umbrae id: the parent's public DID.
    pub did: String,
    /// Its labeler Umbrae's policy.
    pub policy: Value,
}

/// Labeler `labeler_id` as a twin, when it is one.
///
/// # Errors
///
/// A database error.
pub async fn of(conn: &mut PgConnection, labeler_id: i64) -> Result<Option<Twin>, sqlx::Error> {
    let row: Option<(i64, Option<String>, Option<Value>)> = sqlx::query_as(
        "SELECT umbrae_twin_of, umbrae_id, umbrae_twin_policy FROM labeler
         WHERE id = $1 AND umbrae_twin_of IS NOT NULL",
    )
    .bind(labeler_id)
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        Some((parent, Some(did), Some(policy))) => Some(Twin {
            id: labeler_id,
            parent,
            did,
            policy,
        }),
        _ => None,
    })
}

/// The twin of labeler `parent`, when it has one (deleted ones left out).
///
/// # Errors
///
/// A database error.
pub async fn of_parent(conn: &mut PgConnection, parent: i64) -> Result<Option<Twin>, sqlx::Error> {
    let id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM labeler WHERE umbrae_twin_of = $1 AND state <> 'deleted'",
    )
    .bind(parent)
    .fetch_optional(&mut *conn)
    .await?;
    match id {
        Some(id) => of(conn, id).await,
        None => Ok(None),
    }
}

/// The communities listed for twin `labeler_id`, oldest first.
///
/// # Errors
///
/// A database error.
pub async fn communities(
    conn: &mut PgConnection,
    labeler_id: i64,
) -> Result<Vec<Community>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT app, key FROM umbrae_twin_community WHERE labeler_id = $1
         ORDER BY created_at, app, key",
    )
    .bind(labeler_id)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(app, key)| Community { app, key })
        .collect())
}

/// The communities in `text`, one per line as `app key` (a blank line is
/// skipped), each checked by Umbrae's rules.
///
/// # Errors
///
/// What is wrong with the first line Umbrae's rules refuse.
pub fn parse_communities(text: &str) -> Result<Vec<Community>, String> {
    let mut out: Vec<Community> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let (Some(app), Some(key), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(format!(
                "“{line}” is not a community: write the app's service ref and the community's \
                 key, separated by a space"
            ));
        };
        community_ref(app, key).map_err(|e| e.to_string())?;
        let c = Community {
            app: app.to_owned(),
            key: key.to_owned(),
        };
        if !out.contains(&c) {
            out.push(c);
        }
    }
    Ok(out)
}

/// The serving apps in `text`, one OAuth client ID (an `https` URL) per
/// line.
///
/// # Errors
///
/// What is wrong: no app, or a line that is not an `https` URL.
pub fn parse_apps(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let ok = url::Url::parse(line).is_ok_and(|u| u.scheme() == "https" && u.host().is_some());
        if !ok {
            return Err(format!(
                "“{line}” is not an app's OAuth client ID (an https URL)"
            ));
        }
        if !out.iter().any(|a| a == line) {
            out.push(line.to_owned());
        }
    }
    if out.is_empty() {
        return Err(
            "Name at least one serving app (its OAuth client ID): Umbrae's rules need one."
                .to_owned(),
        );
    }
    Ok(out)
}

/// A twin's settings, as the Umbrae layer card saves them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The serving apps' OAuth client IDs (`allowedApps`).
    pub apps: Vec<String>,
    /// The communities whose app names the labeler account.
    pub communities: Vec<Community>,
}

/// Parent `parent`'s public DID, when it is an active moderation labeler
/// (not an Umbrae labeler) with a public identity: what a twin needs.
async fn parent_did(
    conn: &mut PgConnection,
    parent: i64,
) -> Result<Result<String, String>, sqlx::Error> {
    let row: Option<(String, String, Option<String>)> =
        sqlx::query_as("SELECT kind, state, umbrae_id FROM labeler WHERE id = $1")
            .bind(parent)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((kind, state, umbrae_id)) = row else {
        return Ok(Err("No such labeler.".to_owned()));
    };
    if kind != "moderation" || umbrae_id.is_some() {
        return Ok(Err(
            "Only a moderation labeler with a public identity has an Umbrae layer.".to_owned(),
        ));
    }
    if state != "active" {
        return Ok(Err(
            "The Umbrae layer is turned on for an active labeler only.".to_owned(),
        ));
    }
    let did: Option<String> = sqlx::query_scalar(
        "SELECT did FROM labeler_identity WHERE labeler_id = $1 AND side = 'public'",
    )
    .bind(parent)
    .fetch_optional(conn)
    .await?;
    Ok(did.ok_or_else(|| "This labeler has no public identity.".to_owned()))
}

/// Replace the communities listed for `twin`, and what is wanted in their
/// posts: the in-space labels of a community taken off the list are to be
/// deleted, and those of one put back whose last label record still applies
/// it openly are wanted again.
async fn put_communities(
    conn: &mut PgConnection,
    twin: i64,
    communities: &[Community],
) -> Result<(), sqlx::Error> {
    let before = self::communities(&mut *conn, twin).await?;
    sqlx::query("DELETE FROM umbrae_twin_community WHERE labeler_id = $1")
        .bind(twin)
        .execute(&mut *conn)
        .await?;
    for c in communities {
        sqlx::query("INSERT INTO umbrae_twin_community (labeler_id, app, key) VALUES ($1, $2, $3)")
            .bind(twin)
            .bind(&c.app)
            .bind(&c.key)
            .execute(&mut *conn)
            .await?;
    }
    let same = before.len() == communities.len() && before.iter().all(|c| communities.contains(c));
    if same {
        return Ok(());
    }
    let subjects: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT subject FROM umbrae_space_label WHERE labeler_id = $1")
            .bind(twin)
            .fetch_all(&mut *conn)
            .await?;
    let has_home = |list: &[Community], uri: &str| {
        list.iter().any(|c| super::in_space::home(uri, c).is_some())
    };
    let (kept, gone): (Vec<String>, Vec<String>) =
        subjects.into_iter().partition(|s| has_home(communities, s));
    let back: Vec<String> = kept.into_iter().filter(|s| !has_home(&before, s)).collect();
    super::in_space::unwant_all(&mut *conn, twin, &gone).await?;
    super::in_space::want_again(conn, twin, &back).await
}

fn settings_body(s: &Settings, parent: i64) -> Value {
    let communities: Vec<Value> = s
        .communities
        .iter()
        .map(|c| serde_json::json!({"app": c.app, "key": c.key}))
        .collect();
    serde_json::json!({
        "parent": parent,
        "allowedApps": s.apps,
        "communities": communities,
    })
}

/// The name a new twin is given, from its parent's.
fn twin_name(parent: &str) -> String {
    format!("{parent} (Umbrae layer)")
        .chars()
        .take(100)
        .collect()
}

/// Turn on labeler `parent`'s Umbrae twin with `settings`: a new twin row
/// (its Umbrae id the parent's public DID, its policy checked first), or
/// the parent's turned-off one again. Its records are written from the
/// parent's in the same transaction. Returns the twin's id.
///
/// # Errors
///
/// [`SetupError::Refused`] with why: not an active moderation labeler with
/// a public identity, the contract step not run, or a policy Umbrae's rules
/// refuse; nothing is written then.
pub async fn enable(
    pool: &sqlx::PgPool,
    actor: &str,
    parent: i64,
    settings: &Settings,
) -> Result<i64, SetupError> {
    let (mut tx, at) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let did = match parent_did(&mut *conn, parent).await? {
        Ok(d) => d,
        Err(why) => {
            tx.rollback().await?;
            return Err(refused(why));
        }
    };
    if !setup::contracted(&mut *conn).await? {
        tx.rollback().await?;
        return Err(refused(setup::CONTRACT_NEEDED));
    }
    let policy = policy_for(&settings.apps);
    if let Err(e) = check(&did, &policy) {
        tx.rollback().await?;
        return Err(refused(format!("Umbrae's rules refuse this policy: {e}.")));
    }
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM labeler WHERE umbrae_twin_of = $1 AND state <> 'deleted' FOR UPDATE",
    )
    .bind(parent)
    .fetch_optional(&mut *conn)
    .await?;
    let id = match existing {
        Some(id) => {
            sqlx::query(
                "UPDATE labeler SET state = 'active', retired_at = NULL, umbrae_twin_policy = $2,
                        activated_at = coalesce(activated_at, $3)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(&policy)
            .bind(at)
            .execute(&mut *conn)
            .await?;
            id
        }
        None => {
            let (slug, name): (String, String) =
                sqlx::query_as("SELECT slug, display_name FROM labeler WHERE id = $1")
                    .bind(parent)
                    .fetch_one(&mut *conn)
                    .await?;
            let mut slug = format!("{}-umbrae", slug.chars().take(33).collect::<String>());
            let taken: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM labeler WHERE slug = $1)")
                    .bind(&slug)
                    .fetch_one(&mut *conn)
                    .await?;
            if taken {
                slug = format!("umbrae-layer-{parent}");
            }
            sqlx::query_scalar(
                "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                                      activated_at, umbrae_id, umbrae_twin_of, umbrae_twin_policy)
                 VALUES ($1, $2, 'moderation', 'active', $3, $4, $3, $5, $6, $7) RETURNING id",
            )
            .bind(&slug)
            .bind(twin_name(&name))
            .bind(at)
            .bind(actor)
            .bind(&did)
            .bind(parent)
            .bind(&policy)
            .fetch_one(&mut *conn)
            .await?
        }
    };
    put_communities(&mut *conn, id, &settings.communities).await?;
    setup::finish(
        tx,
        id,
        actor,
        "umbrae_twin_on",
        settings_body(settings, parent),
    )
    .await?;
    Ok(id)
}

/// Turn labeler `parent`'s Umbrae twin off: it takes no new label or
/// report; the labels it wrote stay, and prism is told it is retired.
///
/// # Errors
///
/// [`SetupError::Refused`] when it has no twin turned on.
pub async fn disable(pool: &sqlx::PgPool, actor: &str, parent: i64) -> Result<(), SetupError> {
    let (mut tx, at) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let id: Option<i64> = sqlx::query_scalar(
        "UPDATE labeler SET state = 'retired', retired_at = $2
         WHERE umbrae_twin_of = $1 AND state = 'active' RETURNING id",
    )
    .bind(parent)
    .bind(at)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(id) = id else {
        tx.rollback().await?;
        return Err(refused("The Umbrae layer is not turned on."));
    };
    setup::finish(
        tx,
        id,
        actor,
        "umbrae_twin_off",
        serde_json::json!({"parent": parent}),
    )
    .await
}

/// Save labeler `parent`'s Umbrae twin's settings (on or off).
///
/// # Errors
///
/// [`SetupError::Refused`]: no twin, or a policy Umbrae's rules refuse.
pub async fn save(
    pool: &sqlx::PgPool,
    actor: &str,
    parent: i64,
    settings: &Settings,
) -> Result<(), SetupError> {
    let (mut tx, _) = setup::begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let Some(t) = of_parent(&mut *conn, parent).await? else {
        tx.rollback().await?;
        return Err(refused("This labeler has no Umbrae layer yet."));
    };
    let policy = policy_for(&settings.apps);
    if let Err(e) = check(&t.did, &policy) {
        tx.rollback().await?;
        return Err(refused(format!("Umbrae's rules refuse this policy: {e}.")));
    }
    sqlx::query("UPDATE labeler SET umbrae_twin_policy = $2 WHERE id = $1")
        .bind(t.id)
        .bind(&policy)
        .execute(&mut *conn)
        .await?;
    put_communities(&mut *conn, t.id, &settings.communities).await?;
    setup::finish(
        tx,
        t.id,
        actor,
        "umbrae_twin_saved",
        settings_body(settings, parent),
    )
    .await
}
