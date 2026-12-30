//! Creating and editing labelers: what the Configure → Labelers screens and the
//! new-labeler wizard write.
//!
//! Every write is one transaction under the chain-tip lock that writes its
//! `config_change` row and sends the registry's notification, so
//! the next request sees it. The caller (the UI) checks the member's
//! permission first; nothing here is reached without it.
//!
//! - **A draft is the wizard's save**: the labeler row is created at
//!   step 1 in state `draft`; each later step writes its own rows (the
//!   identity, the account fields, the key, the lists), and the steps that
//!   write nothing of their own (proxy, twin skipped, publish) leave a
//!   `labeler_setup_step` audit row ([`mark_step`]), so a draft can be left
//!   and resumed at its first step not done.
//! - **The type is fixed at creation**: nothing here changes `kind`.
//! - **A second moderation labeler** is refused until `cairn migrate
//!   --contract` has run ([`contracted`]): the old status uniqueness would
//!   refuse its status row on a subject labeler 1 also tracks.
//! - **Identities**: no identity of the
//!   instance may use the DID or host; nor a lost identity (a `key_dir`
//!   sidecar naming a DID or host the database does not know); a twin or a
//!   labels-only identity may not be a DID on the team roster. A draft's
//!   identity can be edited while nothing is published for it and no label
//!   signed; activation fixes it.
//! - **Activation** needs every identity's document check to match.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};

use super::keys::{self, KeyDir, KeyError};
use super::registry::{DocMode, Identity, Kind, Side};
use super::{notify, store};
use crate::clients::did::{DidResolver, Freshness};
use crate::config::NormalizedUrl;
use crate::db::audit::{NewConfigChange, append_config_change};
use crate::db::{OrderedTx, TxError};
use crate::model::label_values::{LabelDefinition, LabelValues};
use crate::model::reasons::{Locale, Reason, ReasonList};
use crate::xrpc::discovery::{did_web_of, identity_document, multibase_of};
use crate::xrpc::hosts::normalize;

/// What a member is told when a second moderation labeler is refused
/// before the contract step.
pub const CONTRACT_NEEDED: &str = "A second moderation labeler can be created only after the \
     operator has run cairn migrate --contract on this instance. Labels-only labelers need no \
     contract step.";

/// The audit kind of a wizard step that writes nothing of its own.
pub const STEP_KIND: &str = "labeler_setup_step";

/// The old status uniqueness the contract step drops.
const OLD_STATUS_KEY: &str = "moderation_subject_status_did_record_path_key";

/// Why a setup write was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// Refused, with what the member is told; nothing was written.
    #[error("{0}")]
    Refused(String),
    /// A database or lock-order error; nothing was written.
    #[error(transparent)]
    Tx(#[from] TxError),
    /// A key operation failed.
    #[error(transparent)]
    Key(#[from] KeyError),
}

impl From<sqlx::Error> for SetupError {
    fn from(e: sqlx::Error) -> Self {
        Self::Tx(TxError::Db(e))
    }
}

impl From<crate::db::LockOrderError> for SetupError {
    fn from(e: crate::db::LockOrderError) -> Self {
        Self::Tx(TxError::Order(e))
    }
}

pub(crate) fn refused(s: impl Into<String>) -> SetupError {
    SetupError::Refused(s.into())
}

/// Whether `cairn migrate --contract` has run: the old status uniqueness
/// is gone.
///
/// # Errors
///
/// A database error.
pub async fn contracted(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT to_regclass($1) IS NULL")
        .bind(OLD_STATUS_KEY)
        .fetch_one(conn)
        .await
}

/// A transaction under the chain-tip lock, ready for a setup write.
pub(crate) async fn begin(pool: &PgPool) -> Result<(OrderedTx, DateTime<Utc>), SetupError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_chain_tip().await?;
    let at = tx.db_now().await?;
    Ok((tx, at))
}

/// Rebuild an Umbrae labeler's policies and reasons records from what the
/// transaction now holds (a definition or reason change), then notify,
/// append the audit row and commit. A record that fails Umbrae's rules
/// refuses the save with the validator's message, writing nothing.
pub(crate) async fn finish(
    mut tx: OrderedTx,
    labeler_id: i64,
    actor: &str,
    kind: &str,
    body: Value,
) -> Result<(), SetupError> {
    let at = tx.db_now().await?;
    super::umbrae_gate::rebuild_lists(&mut tx, labeler_id, at)
        .await
        .map_err(|e| match e {
            super::umbrae_gate::RebuildError::Refused(m) => refused(m),
            super::umbrae_gate::RebuildError::Tx(t) => SetupError::from(t),
        })?;
    notify(tx.after_chain_tip()?, labeler_id).await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(labeler_id),
            actor: actor.to_owned(),
            kind: kind.to_owned(),
            body,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn kind_str(kind: Kind) -> &'static str {
    match kind {
        Kind::Moderation => "moderation",
        Kind::LabelsOnly => "labels_only",
    }
}

/// Whether `slug` is a labeler slug: 1 to 40 lowercase letters, digits and
/// `-`, starting with a letter or digit.
pub fn well_formed_slug(slug: &str) -> bool {
    (1..=40).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
}

/// Wizard step 1: a draft labeler of `kind`, its name and slug.
/// Returns its id.
///
/// # Errors
///
/// [`SetupError::Refused`]: a malformed slug or name, a slug in use, or a
/// second moderation labeler before the contract step.
pub async fn create(
    pool: &PgPool,
    actor: &str,
    kind: Kind,
    slug: &str,
    name: &str,
) -> Result<i64, SetupError> {
    create_draft(pool, actor, kind, slug, name, None).await
}

/// Wizard step 1 for an Umbrae labeler on cairn host `host`: a
/// draft as [`create`] makes, with a new random Umbrae id
/// ([`super::umbrae_gate::new_umbrae_id`]) and its three singleton records
/// (profile, policies, reasons) written in the same transaction. It has no
/// identity and never will; its records reach prism once it is activated.
///
/// With `community` (`{app, key}`), a community labeler: its labels are
/// for one Umbrae community's members, as the community's managing app
/// answers. Its labeler Umbrae's policy, a managedspace policy naming the
/// app, is built and checked ([`super::umbrae_gate::community_policy`])
/// before anything is written, and stored with the community.
///
/// # Errors
///
/// As [`create`]; a community Umbrae's rules refuse, or a policy that fails
/// the check; in a build without Umbrae support, always refused.
pub async fn create_umbrae(
    pool: &PgPool,
    actor: &str,
    kind: Kind,
    slug: &str,
    name: &str,
    host: &str,
    community: Option<(&str, &str)>,
) -> Result<i64, SetupError> {
    if !super::umbrae_gate::SUPPORTED {
        return Err(refused("This build has no Umbrae support."));
    }
    let id = super::umbrae_gate::new_umbrae_id(host);
    let community = match community {
        None => None,
        Some((app, key)) => {
            let (app, key) = (app.trim(), key.trim());
            let policy = super::umbrae_gate::community_policy(&id, app, key).map_err(refused)?;
            Some(UmbraeCommunity { app, key, policy })
        }
    };
    create_draft(
        pool,
        actor,
        kind,
        slug,
        name,
        Some((id.as_str(), community)),
    )
    .await
}

/// A new community labeler's community and policy.
struct UmbraeCommunity<'a> {
    app: &'a str,
    key: &'a str,
    policy: Value,
}

async fn create_draft(
    pool: &PgPool,
    actor: &str,
    kind: Kind,
    slug: &str,
    name: &str,
    umbrae: Option<(&str, Option<UmbraeCommunity<'_>>)>,
) -> Result<i64, SetupError> {
    let umbrae_id = umbrae.as_ref().map(|(id, _)| *id);
    let community = umbrae.as_ref().and_then(|(_, c)| c.as_ref());
    let (slug, name) = (slug.trim(), name.trim());
    if !well_formed_slug(slug) {
        return Err(refused(
            "A slug is 1 to 40 lowercase letters, digits and dashes, not starting with a dash.",
        ));
    }
    if name.is_empty() || name.chars().count() > 100 {
        return Err(refused("A display name has 1 to 100 characters."));
    }
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    if kind == Kind::Moderation && !contracted(conn).await? {
        tx.rollback().await?;
        return Err(refused(CONTRACT_NEEDED));
    }
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM labeler WHERE slug = $1)")
        .bind(slug)
        .fetch_one(&mut *conn)
        .await?;
    if taken {
        tx.rollback().await?;
        return Err(refused(format!("The slug {slug} is already in use.")));
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by, umbrae_id,
                              umbrae_community_app, umbrae_community_key, umbrae_policy)
         VALUES ($1, $2, $3, 'draft', $4, $5, $6, $7, $8, $9) RETURNING id",
    )
    .bind(slug)
    .bind(name)
    .bind(kind_str(kind))
    .bind(at)
    .bind(actor)
    .bind(umbrae_id)
    .bind(community.map(|c| c.app))
    .bind(community.map(|c| c.key))
    .bind(community.map(|c| &c.policy))
    .fetch_one(&mut *conn)
    .await?;
    // An Umbrae labeler's profile record, named as the labeler; `finish`
    // writes its policies and reasons records. A community labeler's every
    // write checks its policy first.
    let mut body = json!({"slug": slug, "name": name, "kind": kind_str(kind)});
    if let Some(u) = umbrae_id {
        super::umbrae_gate::create_profile(&mut tx, id, u, name, at).await?;
        body["umbrae"] = true.into();
    }
    if let Some(c) = community {
        body["community"] = json!({"app": c.app, "key": c.key});
    }
    finish(tx, id, actor, "labeler_created", body).await?;
    Ok(id)
}

/// An identity as the wizard's identity step takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityInput {
    /// Which identity of the labeler.
    pub side: Side,
    /// The DID method and document host.
    pub doc_mode: DocMode,
    /// The DID (ignored for a cairn-hosted `did:web`: it is
    /// `did:web:<host>`).
    pub did: String,
    /// The origin's host (authority).
    pub host: String,
}

fn plc_did(did: &str) -> bool {
    did.strip_prefix("did:plc:").is_some_and(|s| {
        s.len() == 24
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    })
}

/// The DID, host and origin `input` stands for, checked.
fn resolved_identity(input: &IdentityInput) -> Result<(String, String, String), SetupError> {
    let host = normalize(&input.host);
    if host.is_empty() || host.contains(['/', '@', '?', '#', ' ']) {
        return Err(refused(
            "The origin host is a host name, with a port if any.",
        ));
    }
    let origin = NormalizedUrl::parse(&format!("https://{host}"))
        .map_err(|_| refused("The origin host is not a valid host name."))?;
    let did = input.did.trim().to_owned();
    let cairn_web = did_web_of(&origin);
    let did = match input.doc_mode {
        DocMode::CairnWeb => {
            if !did.is_empty() && did != cairn_web {
                return Err(refused(format!(
                    "A did:web cairn hosts is the did:web of its host: {cairn_web}."
                )));
            }
            cairn_web
        }
        DocMode::ExternalWeb => {
            if !did.starts_with("did:web:") || did.len() <= "did:web:".len() {
                return Err(refused("A did:web hosted elsewhere starts did:web:."));
            }
            if did == cairn_web {
                return Err(refused(
                    "That is the did:web of the origin host; choose a did:web cairn hosts.",
                ));
            }
            // The shape of an Umbrae id is never a public identity's.
            if super::umbrae_gate::umbrae_shaped(&did) {
                return Err(refused(
                    "A did:web with a :labeler: segment is reserved; choose another did:web.",
                ));
            }
            did
        }
        DocMode::Plc => {
            if !plc_did(&did) {
                return Err(refused("A did:plc is did:plc: and 24 base32 characters."));
            }
            did
        }
    };
    Ok((
        did,
        origin.authority().to_owned(),
        origin.as_str().to_owned(),
    ))
}

/// The lost identity holding `did` or `host`, if any (a sidecar in
/// `key_dir` whose DID and uuid no identity has).
async fn lost_holder(
    conn: &mut PgConnection,
    dir: &KeyDir,
    did: &str,
    host: &str,
) -> Result<Option<String>, SetupError> {
    if !dir.readable() {
        return Ok(None);
    }
    let known = keys::identities(conn).await?;
    let sidecars = dir.sidecars().map_err(KeyError::from)?;
    Ok(sidecars
        .into_iter()
        .filter(|s| !known.iter().any(|i| i.uuid == s.uuid || i.did == s.did))
        .find(|s| s.did == did || normalize(&s.host) == host)
        .map(|s| s.did))
}

/// Whether identity `identity_id` (DID `did`) has published anything or
/// signed a label (then its DID and host are fixed).
pub(super) async fn used(
    conn: &mut PgConnection,
    identity_id: i64,
    did: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM labeler_publish
                        WHERE identity_id = $1 AND published_at IS NOT NULL)
             OR EXISTS (SELECT 1 FROM label WHERE src = $2)
             OR EXISTS (SELECT 1 FROM labeler_identity WHERE id = $1 AND activated_at IS NOT NULL)",
    )
    .bind(identity_id)
    .bind(did)
    .fetch_one(conn)
    .await
}

/// Wizard step 2, for the public identity or (step 8) the twin:
/// write or edit the draft's identity on `input.side`. Returns its id.
///
/// # Errors
///
/// [`SetupError::Refused`] with why (see the module docs); nothing is
/// written then.
pub async fn set_identity(
    pool: &PgPool,
    dir: &KeyDir,
    actor: &str,
    labeler_id: i64,
    input: &IdentityInput,
) -> Result<i64, SetupError> {
    let (did, host, origin) = resolved_identity(input)?;
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT kind, state FROM labeler WHERE id = $1 FOR UPDATE")
            .bind(labeler_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((kind, state)) = row else {
        tx.rollback().await?;
        return Err(refused("No such labeler."));
    };
    let fail = |m: String| refused(m);
    let mut why = None;
    if state != "draft" {
        why = Some("An active or retired labeler's identities are fixed.".to_owned());
    } else if input.side == Side::Kryphocron && kind != "moderation" {
        why = Some("Only a moderation labeler has a kryphocron twin.".to_owned());
    }
    if why.is_none() && (input.side == Side::Kryphocron || kind == "labels_only") {
        let member: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM member WHERE did = $1)")
                .bind(&did)
                .fetch_one(&mut *conn)
                .await?;
        if member {
            why = Some(format!(
                "{did} is on the team roster; a twin or a labels-only labeler's DID cannot be a member. Remove it from the team first, or choose another DID."
            ));
        }
    }
    if why.is_none() {
        let holder: Option<(i64, String)> = sqlx::query_as(
            "SELECT labeler_id, did FROM labeler_identity
             WHERE (did = $1 OR host = $2) AND NOT (labeler_id = $3 AND side = $4)
             LIMIT 1",
        )
        .bind(&did)
        .bind(&host)
        .bind(labeler_id)
        .bind(input.side.as_str())
        .fetch_optional(&mut *conn)
        .await?;
        if let Some((_, other)) = holder {
            why = Some(format!(
                "Another identity of this instance ({other}) already uses that DID or host."
            ));
        }
    }
    if why.is_none()
        && let Some(lost) = lost_holder(conn, dir, &did, &host).await?
    {
        why = Some(format!(
            "The key directory holds a lost identity ({lost}) with that DID or host; cairn keeps its host closed (cairn admin key list)."
        ));
    }
    if let Some(m) = why {
        tx.rollback().await?;
        return Err(fail(m));
    }
    let own: Option<(i64, String)> = sqlx::query_as(
        "SELECT id, did FROM labeler_identity WHERE labeler_id = $1 AND side = $2 FOR UPDATE",
    )
    .bind(labeler_id)
    .bind(input.side.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    let id = match own {
        Some((id, old_did)) => {
            if used(conn, id, &old_did).await? {
                tx.rollback().await?;
                return Err(refused(
                    "This identity has published or signed already; its DID and host are fixed.",
                ));
            }
            sqlx::query(
                "UPDATE labeler_identity SET did = $2, host = $3, origin = $4, doc_mode = $5,
                        doc_state = NULL, doc_checked_at = NULL
                 WHERE id = $1",
            )
            .bind(id)
            .bind(&did)
            .bind(&host)
            .bind(&origin)
            .bind(input.doc_mode.as_str())
            .execute(&mut *conn)
            .await?;
            id
        }
        None => {
            sqlx::query_scalar(
                "INSERT INTO labeler_identity (uuid, labeler_id, side, did, origin, host,
                                               doc_mode, created_at)
                 VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7) RETURNING id",
            )
            .bind(labeler_id)
            .bind(input.side.as_str())
            .bind(&did)
            .bind(&origin)
            .bind(&host)
            .bind(input.doc_mode.as_str())
            .bind(at)
            .fetch_one(&mut *conn)
            .await?
        }
    };
    finish(
        tx,
        labeler_id,
        actor,
        "labeler_identity_set",
        json!({"side": input.side.as_str(), "did": did, "host": host,
               "docMode": input.doc_mode.as_str()}),
    )
    .await?;
    // The sidecar names the identity before any key exists; a
    // failure is logged, and the next start or generation writes it.
    if dir.writable()
        && let Err(e) = keys::sync_sidecar(pool, dir, id).await
    {
        tracing::warn!(event = "labeler_sidecar_write_failed", identity = id, error = %e);
    }
    Ok(id)
}

/// Wizard step 3: identity `side`'s account fields, its PDS URL
/// and, for a cairn-hosted `did:web`, the repo's `#atproto` key.
///
/// # Errors
///
/// [`SetupError::Refused`]: no such identity, a PDS URL that is not
/// `https` (`http` on a loopback host only), or a malformed or missing
/// repo key.
pub async fn set_account(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    side: Side,
    pds_url: &str,
    repo_key: &str,
) -> Result<(), SetupError> {
    set_account_and_handle(pool, actor, labeler_id, side, pds_url, repo_key, None).await
}

/// [`set_account`], and with `handle` the identity's account handle too
/// (`labeler_identity.handle`, the `alsoKnownAs` a cairn-hosted document
/// serves), in one transaction. The handle has its own `labeler_handle_set`
/// audit row.
///
/// # Errors
///
/// As [`set_account`], or not a handle; nothing is written then.
pub async fn set_account_and_handle(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    side: Side,
    pds_url: &str,
    repo_key: &str,
    handle: Option<&str>,
) -> Result<(), SetupError> {
    let pds = pds_of(pds_url)?;
    let handle = handle
        .map(crate::clients::handle::normalize)
        .transpose()
        .map_err(|_| refused("The handle is not a valid handle."))?;
    let repo_key = repo_key.trim();
    if !repo_key.is_empty() && !repo_key.starts_with("did:key:z") {
        return Err(refused("The repo key is a did:key."));
    }
    let (mut tx, _) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let doc_mode: Option<String> = sqlx::query_scalar(
        "SELECT doc_mode FROM labeler_identity WHERE labeler_id = $1 AND side = $2 FOR UPDATE",
    )
    .bind(labeler_id)
    .bind(side.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(doc_mode) = doc_mode else {
        tx.rollback().await?;
        return Err(refused("Set the identity first."));
    };
    if doc_mode == "cairn_web" && repo_key.is_empty() {
        tx.rollback().await?;
        return Err(refused(
            "A did:web cairn hosts names its repo's #atproto key: give the repo key.",
        ));
    }
    sqlx::query(
        "UPDATE labeler_identity SET pds_url = $3, repo_key = $4
         WHERE labeler_id = $1 AND side = $2",
    )
    .bind(labeler_id)
    .bind(side.as_str())
    .bind(&pds)
    .bind((!repo_key.is_empty()).then_some(repo_key))
    .execute(&mut *conn)
    .await?;
    let account = json!({"side": side.as_str(), "pdsUrl": pds, "repoKey": repo_key});
    let Some(handle) = handle else {
        return finish(tx, labeler_id, actor, "labeler_account_set", account).await;
    };
    sqlx::query("UPDATE labeler_identity SET handle = $3 WHERE labeler_id = $1 AND side = $2")
        .bind(labeler_id)
        .bind(side.as_str())
        .bind(&handle)
        .execute(&mut *conn)
        .await?;
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id: Some(labeler_id),
            actor: actor.to_owned(),
            kind: "labeler_account_set".to_owned(),
            body: account,
        },
    )
    .await?;
    finish(
        tx,
        labeler_id,
        actor,
        "labeler_handle_set",
        json!({"side": side.as_str(), "handle": handle}),
    )
    .await
}

/// A PDS URL as step 3 takes it: https (plain http to a loopback host for
/// tests), normalized.
///
/// # Errors
///
/// [`SetupError::Refused`] for anything else.
pub fn pds_of(pds_url: &str) -> Result<String, SetupError> {
    let url = url::Url::parse(pds_url.trim()).map_err(|_| refused("The PDS URL is not a URL."))?;
    let host = url.host_str().unwrap_or_default().to_owned();
    let loopback = crate::xrpc::hosts::is_loopback(&host);
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) || host.is_empty() {
        return Err(refused("The PDS URL is an https URL."));
    }
    Ok(NormalizedUrl::parse(url.as_str())
        .map_err(|_| refused("The PDS URL is not a URL."))?
        .as_str()
        .to_owned())
}

/// The audit kind of a trusted-path account request (its PDS's later
/// notification is checked against these).
pub const ACCOUNT_REQUESTED: &str = "labeler_account_requested";
/// The audit kind of an account cairn created ([`set_created_account`]).
pub const ACCOUNT_CREATED: &str = "labeler_account_created";
/// The audit kind of a trusted-path account abandoned (deleted again,
/// [`clear_created_account`]).
pub const ACCOUNT_ABANDONED: &str = "labeler_account_abandoned";

/// Record that cairn is asking the PDS `pds_did` at `pds` for `did`'s
/// account by the trusted path, before it asks (a `labeler_account_requested`
/// audit row; no secret).
///
/// # Errors
///
/// A database error.
#[allow(clippy::too_many_arguments)]
pub async fn record_account_request(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    side: Side,
    did: &str,
    handle: &str,
    pds: &str,
    pds_did: &str,
) -> Result<(), SetupError> {
    let (tx, _) = begin(pool).await?;
    finish(
        tx,
        labeler_id,
        actor,
        ACCOUNT_REQUESTED,
        json!({"side": side.as_str(), "did": did, "handle": handle, "pdsUrl": pds,
               "pdsDid": pds_did}),
    )
    .await
}

/// The audit kind of a PDS's notice of an account cairn asked for.
pub const ACCOUNT_CONFIRMED: &str = "labeler_account_confirmed";
/// The audit kind of a PDS's notice of an account cairn did not ask for
/// (the status header's alarm).
pub const ACCOUNT_UNREQUESTED: &str = "labeler_account_unrequested";

/// A trusted PDS's notice that it created `did`'s account
/// (`tools.cairn.labeler.notifyAccountCreated`), from `pds_did`: `None`
/// when cairn never asked that PDS for an account (the caller refuses it);
/// else whether cairn asked for this one. Either way an audit row is
/// written: confirmed on its labeler, or unrequested.
///
/// # Errors
///
/// A database error.
pub async fn account_notice(
    pool: &PgPool,
    pds_did: &str,
    notice: &Value,
) -> Result<Option<bool>, SetupError> {
    let did = notice["did"].as_str().unwrap_or_default();
    let (mut tx, _) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let rows: Vec<(Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT labeler_id, body->>'did' FROM config_change
         WHERE kind = $1 AND body->>'pdsDid' = $2",
    )
    .bind(ACCOUNT_REQUESTED)
    .bind(pds_did)
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        tx.rollback().await?;
        return Ok(None);
    }
    let asked = rows.iter().find(|(_, d)| d.as_deref() == Some(did));
    let body = json!({"did": did, "handle": notice["handle"], "createdAt": notice["createdAt"],
                      "pds": notice["pds"], "pdsDid": pds_did});
    let (labeler_id, kind) = match asked {
        Some((l, _)) => (*l, ACCOUNT_CONFIRMED),
        None => (None, ACCOUNT_UNREQUESTED),
    };
    append_config_change(
        &mut tx,
        &NewConfigChange {
            labeler_id,
            actor: pds_did.to_owned(),
            kind: kind.to_owned(),
            body,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Some(asked.is_some()))
}

/// Record an account cairn created at a PDS for a cairn-hosted `did:web`
/// ([`super::account`]): its PDS, handle and, once read, its repo key. The
/// `labeler_account_created` audit row names the DID, handle and PDS (and
/// the repo key, a public key); never a password or token.
///
/// # Errors
///
/// [`SetupError::Refused`] when the identity is gone; a database error.
pub async fn set_created_account(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    side: Side,
    pds: &str,
    handle: &str,
    repo_key: Option<&str>,
) -> Result<(), SetupError> {
    let (mut tx, _) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let did: Option<String> = sqlx::query_scalar(
        "UPDATE labeler_identity SET pds_url = $3, handle = $4, repo_key = $5
         WHERE labeler_id = $1 AND side = $2 RETURNING did",
    )
    .bind(labeler_id)
    .bind(side.as_str())
    .bind(pds)
    .bind(handle)
    .bind(repo_key)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(did) = did else {
        tx.rollback().await?;
        return Err(refused("Set the identity first."));
    };
    finish(
        tx,
        labeler_id,
        actor,
        ACCOUNT_CREATED,
        json!({"side": side.as_str(), "did": did, "handle": handle, "pdsUrl": pds,
               "repoKey": repo_key}),
    )
    .await
}

/// Clear identity `side`'s account fields after a trusted-path account was
/// abandoned ([`super::account`]): its PDS, handle and repo key. The
/// `labeler_account_abandoned` audit row says why.
///
/// # Errors
///
/// A database error.
pub async fn clear_created_account(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    side: Side,
    why: &str,
) -> Result<(), SetupError> {
    let (mut tx, _) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let did: Option<String> = sqlx::query_scalar(
        "UPDATE labeler_identity SET pds_url = NULL, handle = NULL, repo_key = NULL
         WHERE labeler_id = $1 AND side = $2 RETURNING did",
    )
    .bind(labeler_id)
    .bind(side.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    finish(
        tx,
        labeler_id,
        actor,
        ACCOUNT_ABANDONED,
        json!({"side": side.as_str(), "did": did, "why": why}),
    )
    .await
}

/// Wizard step 4: generate identity `side`'s first key (an
/// identity with an active key keeps it). Returns its `did:key`.
///
/// # Errors
///
/// [`SetupError::Refused`] (no such identity), or the key directory or
/// generation failed ([`SetupError::Key`]).
pub async fn generate_key(
    pool: &PgPool,
    dir: &KeyDir,
    actor: &str,
    labeler_id: i64,
    side: Side,
) -> Result<String, SetupError> {
    let row: Option<(i64, Option<String>)> = sqlx::query_as(
        "SELECT i.id, (SELECT k.public_key FROM labeler_key k
                       WHERE k.identity_id = i.id AND k.state = 'active')
         FROM labeler_identity i WHERE i.labeler_id = $1 AND i.side = $2",
    )
    .bind(labeler_id)
    .bind(side.as_str())
    .fetch_optional(pool)
    .await?;
    let Some((identity, active)) = row else {
        return Err(refused("Set the identity first."));
    };
    if let Some(k) = active {
        return Ok(k);
    }
    let g = keys::generate(pool, dir, identity, keys::NewState::Active, actor).await?;
    Ok(g.public_key)
}

/// Record that wizard step `step` of `side` is done (a step that writes
/// nothing of its own).
///
/// # Errors
///
/// A database error.
pub async fn mark_step(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    step: u8,
    side: Side,
) -> Result<(), SetupError> {
    let (tx, _) = begin(pool).await?;
    finish(
        tx,
        labeler_id,
        actor,
        STEP_KIND,
        json!({"step": step, "side": side.as_str()}),
    )
    .await
}

/// The steps [`mark_step`] recorded for labeler `labeler_id`, as `(step,
/// side)`.
///
/// # Errors
///
/// A database error.
pub async fn marked(pool: &PgPool, labeler_id: i64) -> Result<BTreeSet<(u8, String)>, sqlx::Error> {
    let rows: Vec<Value> =
        sqlx::query_scalar("SELECT body FROM config_change WHERE labeler_id = $1 AND kind = $2")
            .bind(labeler_id)
            .bind(STEP_KIND)
            .fetch_all(pool)
            .await?;
    Ok(rows
        .iter()
        .filter_map(|b| {
            let step = u8::try_from(b.get("step")?.as_u64()?).ok()?;
            Some((step, b.get("side")?.as_str()?.to_owned()))
        })
        .collect())
}

/// Where a new labeler's lists start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListSource {
    /// The default definitions and reasons.
    Default,
    /// A copy of labeler `id`'s active lists.
    Copy(i64),
    /// Empty.
    Empty,
}

/// Wizard step 7: a draft's definitions (and reasons, for a
/// moderation labeler) from `source`, replacing any it had.
///
/// # Errors
///
/// [`SetupError::Refused`]: not a draft, or no labeler to copy.
pub async fn start_lists(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    source: ListSource,
) -> Result<(), SetupError> {
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT kind, state FROM labeler WHERE id = $1 FOR UPDATE")
            .bind(labeler_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((kind, state)) = row else {
        tx.rollback().await?;
        return Err(refused("No such labeler."));
    };
    if state != "draft" {
        tx.rollback().await?;
        return Err(refused(
            "Only a draft's lists start over; edit an active labeler's on its Definitions and Reasons tabs.",
        ));
    }
    let (values, reasons) = match source {
        ListSource::Default => (LabelValues::default_set(), ReasonList::default_list()),
        ListSource::Empty => (
            LabelValues { values: Vec::new() },
            ReasonList {
                groups: Vec::new(),
                reasons: Vec::new(),
            },
        ),
        ListSource::Copy(from) => {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM labeler WHERE id = $1)")
                    .bind(from)
                    .fetch_one(&mut *conn)
                    .await?;
            if !exists || from == labeler_id {
                tx.rollback().await?;
                return Err(refused("No such labeler to copy from."));
            }
            (
                store::definitions(conn, from).await?,
                store::reasons(conn, from).await?,
            )
        }
    };
    sqlx::query("DELETE FROM label_definition WHERE labeler_id = $1")
        .bind(labeler_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM report_reason WHERE labeler_id = $1")
        .bind(labeler_id)
        .execute(&mut *conn)
        .await?;
    let defs = store::insert_definitions(conn, labeler_id, &values, actor, at).await?;
    let rs = if kind == "moderation" {
        store::insert_reasons(conn, labeler_id, &reasons, actor, at).await?
    } else {
        0
    };
    let from = match source {
        ListSource::Default => json!("default"),
        ListSource::Empty => json!("empty"),
        ListSource::Copy(id) => json!(id),
    };
    finish(
        tx,
        labeler_id,
        actor,
        "labeler_lists_started",
        json!({"from": from, "definitions": defs, "reasons": rs, "step": 7}),
    )
    .await
}

/// Whether wizard step 7 is done: its lists were started.
///
/// # Errors
///
/// A database error.
pub async fn lists_started(pool: &PgPool, labeler_id: i64) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM config_change
                        WHERE labeler_id = $1 AND kind = 'labeler_lists_started')
             OR EXISTS (SELECT 1 FROM label_definition WHERE labeler_id = $1)",
    )
    .bind(labeler_id)
    .fetch_one(pool)
    .await
}

/// Parse locales typed one per line as `lang | name | description`.
///
/// # Errors
///
/// A line with no name.
pub fn parse_locales(text: &str) -> Result<Vec<Locale>, String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.splitn(3, '|').map(str::trim).collect();
        let (lang, name) = match parts.as_slice() {
            [lang, name, ..] if !lang.is_empty() && !name.is_empty() => (*lang, *name),
            _ => return Err(format!("{line:?}: a locale is lang | name | description")),
        };
        out.push(Locale {
            lang: lang.to_owned(),
            name: name.to_owned(),
            description: parts
                .get(2)
                .filter(|d| !d.is_empty())
                .map(|d| (*d).to_owned()),
        });
    }
    Ok(out)
}

/// Locales as the editor shows them, one per line.
pub fn locales_text(l: &[Locale]) -> String {
    l.iter()
        .map(|l| match &l.description {
            Some(d) => format!("{} | {} | {d}", l.lang, l.name),
            None => format!("{} | {}", l.lang, l.name),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Add or edit one definition of labeler `labeler_id` (the
/// identifier is fixed once saved, every other field can change; a removed
/// value saved again is active again).
///
/// # Errors
///
/// [`SetupError::Refused`] with the validation's messages.
pub async fn save_definition(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    d: &LabelDefinition,
) -> Result<(), SetupError> {
    let problems = LabelValues {
        values: vec![d.clone()],
    }
    .problems();
    if !problems.is_empty() {
        return Err(refused(problems.join("; ")));
    }
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    sqlx::query(
        "INSERT INTO label_definition
             (labeler_id, identifier, severity, blurs, default_setting, adult_only, locales,
              position, state, updated_at, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
                 coalesce((SELECT max(position) + 1 FROM label_definition WHERE labeler_id = $1), 0),
                 'active', $8, $9)
         ON CONFLICT (labeler_id, identifier) DO UPDATE SET
             severity = excluded.severity, blurs = excluded.blurs,
             default_setting = excluded.default_setting, adult_only = excluded.adult_only,
             locales = excluded.locales, state = 'active',
             updated_at = excluded.updated_at, updated_by = excluded.updated_by",
    )
    .bind(labeler_id)
    .bind(&d.identifier)
    .bind(text(&d.severity))
    .bind(text(&d.blurs))
    .bind(text(&d.default_setting))
    .bind(d.adult_only)
    .bind(serde_json::to_value(&d.locales).unwrap_or_else(|_| json!([])))
    .bind(at)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    finish(
        tx,
        labeler_id,
        actor,
        "definition_saved",
        json!({"identifier": d.identifier}),
    )
    .await
}

/// The number of labels in force of labeler `labeler_id` with value
/// `identifier` (the removal warning).
///
/// # Errors
///
/// A database error.
pub async fn in_force(
    pool: &PgPool,
    labeler_id: i64,
    identifier: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT count(*) FROM (
             SELECT DISTINCT ON (l.src, l.uri, l.cid) l.neg, l.exp
             FROM label l JOIN labeler_identity i ON i.did = l.src
             WHERE i.labeler_id = $1 AND l.val = $2
             ORDER BY l.src, l.uri, l.cid, l.id DESC
         ) latest
         WHERE NOT neg AND (exp IS NULL OR {} > clock_timestamp())",
        crate::model::labels::store::exp_time_sql("exp")
    ))
    .bind(labeler_id)
    .bind(identifier)
    .fetch_one(pool)
    .await
}

/// Remove one definition (`removed`; it can still be negated, labels
/// in force keep it). Returns the labels in force it had.
///
/// # Errors
///
/// [`SetupError::Refused`]: no such active definition.
pub async fn remove_definition(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    identifier: &str,
) -> Result<i64, SetupError> {
    let n = in_force(pool, labeler_id, identifier).await?;
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let done = sqlx::query(
        "UPDATE label_definition SET state = 'removed', updated_at = $3, updated_by = $4
         WHERE labeler_id = $1 AND identifier = $2 AND state = 'active'",
    )
    .bind(labeler_id)
    .bind(identifier)
    .bind(at)
    .bind(actor)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if done != 1 {
        tx.rollback().await?;
        return Err(refused("No such definition."));
    }
    finish(
        tx,
        labeler_id,
        actor,
        "definition_removed",
        json!({"identifier": identifier, "inForce": n}),
    )
    .await?;
    Ok(n)
}

/// Which list [`reorder`] moves in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    /// `label_definition` (by identifier).
    Definitions,
    /// `report_reason` (by token).
    Reasons,
}

/// Move one active entry of a list up or down by one place. A reason moves
/// within its group (the Reasons tab shows them by group): at the top or
/// bottom of its group it stays where it is.
///
/// # Errors
///
/// [`SetupError::Refused`]: no such entry; a database error.
pub async fn reorder(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    list: List,
    key: &str,
    up: bool,
) -> Result<(), SetupError> {
    let table = list_table(list);
    let (mut tx, _) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    // `(id, key, group)`: the group of a reason in one, else null.
    let sql = match list {
        List::Definitions => {
            "SELECT id, identifier, NULL::text FROM label_definition
             WHERE labeler_id = $1 AND state = 'active' ORDER BY position, id FOR UPDATE"
        }
        List::Reasons => {
            "SELECT id, token, CASE WHEN group_position IS NULL THEN NULL ELSE group_id END
             FROM report_reason WHERE labeler_id = $1 AND state = 'active'
             ORDER BY group_position NULLS LAST, position, id FOR UPDATE"
        }
    };
    let rows: Vec<(i64, String, Option<String>)> = sqlx::query_as(sql)
        .bind(labeler_id)
        .fetch_all(&mut *conn)
        .await?;
    let Some(at) = rows.iter().position(|r| r.1 == key) else {
        tx.rollback().await?;
        return Err(refused("No such entry."));
    };
    let other = if up { at.checked_sub(1) } else { Some(at + 1) };
    let Some(other) = other.filter(|o| *o < rows.len() && rows[*o].2 == rows[at].2) else {
        tx.rollback().await?;
        return Ok(());
    };
    // Renumber in the new order, so equal positions never stall a move.
    let mut order: Vec<i64> = rows.iter().map(|r| r.0).collect();
    order.swap(at, other);
    for (i, id) in order.iter().enumerate() {
        sqlx::query(&format!("UPDATE {table} SET position = $2 WHERE id = $1"))
            .bind(id)
            .bind(i32::try_from(i).unwrap_or(i32::MAX))
            .execute(&mut *conn)
            .await?;
    }
    finish(
        tx,
        labeler_id,
        actor,
        match list {
            List::Definitions => "definitions_reordered",
            List::Reasons => "reasons_reordered",
        },
        json!({"key": key, "up": up}),
    )
    .await
}

fn list_table(list: List) -> &'static str {
    match list {
        List::Definitions => "label_definition",
        List::Reasons => "report_reason",
    }
}

/// A list's whole new order, as a drag and drop on its tab sends it
/// ([`set_order`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Order {
    /// Reasons: every group's id, in its new order. Definitions: empty.
    pub groups: Vec<String>,
    /// Every active entry's key (identifier or token) in its new order.
    /// Reasons: with the group it is now in, or `None` for a reason in no
    /// group (it stays in none). Definitions: `None`.
    pub items: Vec<(String, Option<String>)>,
}

/// What a stale or forged order is told.
const STALE_ORDER: &str =
    "This list has changed since the page was drawn. Reload the page and try again.";

fn has_duplicates<'a>(keys: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen = BTreeSet::new();
    keys.into_iter().any(|k| !seen.insert(k))
}

/// Put a list of labeler `labeler_id` in `order`, in one transaction with
/// the same audit row an arrow's move writes (`definitions_reordered`,
/// `reasons_reordered`).
///
/// `order` names exactly the list's active entries, each once (and, for
/// reasons, exactly its groups, each once), or it is refused and nothing
/// changes. Reasons: the groups take their new places (their removed
/// reasons with them); a reason moved to another group takes that group's
/// id, place and names; a reason in no group cannot be put in one by
/// staying out of the groups, and a reason in a group cannot leave all of
/// them. Positions are renumbered in the order shown (group by group), so
/// the published reason set follows it.
///
/// # Errors
///
/// [`SetupError::Refused`]: an empty, stale or forged order; a database
/// error.
pub async fn set_order(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    list: List,
    order: &Order,
) -> Result<(), SetupError> {
    if order.items.is_empty() {
        return Err(refused("Nothing to reorder."));
    }
    if has_duplicates(order.items.iter().map(|(k, _)| k.as_str()))
        || has_duplicates(order.groups.iter().map(String::as_str))
    {
        return Err(refused(STALE_ORDER));
    }
    let keys: BTreeSet<&str> = order.items.iter().map(|(k, _)| k.as_str()).collect();
    let (mut tx, _) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    match list {
        List::Definitions => {
            let rows: Vec<(i64, String)> = sqlx::query_as(
                "SELECT id, identifier FROM label_definition
                 WHERE labeler_id = $1 AND state = 'active' ORDER BY id FOR UPDATE",
            )
            .bind(labeler_id)
            .fetch_all(&mut *conn)
            .await?;
            let have: BTreeSet<&str> = rows.iter().map(|r| r.1.as_str()).collect();
            if have != keys || !order.groups.is_empty() || order.items.iter().any(|i| i.1.is_some())
            {
                tx.rollback().await?;
                return Err(refused(STALE_ORDER));
            }
            for (i, (key, _)) in order.items.iter().enumerate() {
                let id = rows.iter().find(|r| &r.1 == key).map_or(0, |r| r.0);
                sqlx::query("UPDATE label_definition SET position = $2 WHERE id = $1")
                    .bind(id)
                    .bind(i32::try_from(i).unwrap_or(i32::MAX))
                    .execute(&mut *conn)
                    .await?;
            }
        }
        List::Reasons => {
            type Row = (i64, String, String, Option<i32>, Option<Value>, String);
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT id, token, group_id, group_position, group_locales, state
                 FROM report_reason WHERE labeler_id = $1 ORDER BY position, id FOR UPDATE",
            )
            .bind(labeler_id)
            .fetch_all(&mut *conn)
            .await?;
            // Each group's names, from the first row that holds them.
            let mut groups: std::collections::BTreeMap<&str, &Value> =
                std::collections::BTreeMap::new();
            for (_, _, g, p, l, _) in &rows {
                if let (Some(_), Some(l)) = (p, l) {
                    groups.entry(g.as_str()).or_insert(l);
                }
            }
            let active: Vec<&Row> = rows.iter().filter(|r| r.5 == "active").collect();
            let have: BTreeSet<&str> = active.iter().map(|r| r.1.as_str()).collect();
            let named: BTreeSet<&str> = order.groups.iter().map(String::as_str).collect();
            let fits = order.items.iter().all(|(key, g)| {
                let grouped = active
                    .iter()
                    .find(|r| &r.1 == key)
                    .is_some_and(|r| r.3.is_some());
                match g {
                    Some(g) => groups.contains_key(g.as_str()),
                    None => !grouped,
                }
            });
            let known: BTreeSet<&str> = groups.keys().copied().collect();
            if have != keys || named != known || !fits {
                tx.rollback().await?;
                return Err(refused(STALE_ORDER));
            }
            for (i, g) in order.groups.iter().enumerate() {
                sqlx::query(
                    "UPDATE report_reason SET group_position = $3
                     WHERE labeler_id = $1 AND group_id = $2 AND group_position IS NOT NULL",
                )
                .bind(labeler_id)
                .bind(g)
                .bind(i32::try_from(i).unwrap_or(i32::MAX))
                .execute(&mut *conn)
                .await?;
            }
            for (i, (key, g)) in order.items.iter().enumerate() {
                let id = active.iter().find(|r| &r.1 == key).map_or(0, |r| r.0);
                let position = i32::try_from(i).unwrap_or(i32::MAX);
                match g {
                    Some(g) => {
                        let at = order.groups.iter().position(|x| x == g).unwrap_or(0);
                        sqlx::query(
                            "UPDATE report_reason SET position = $2, group_id = $3,
                                 group_position = $4, group_locales = $5
                             WHERE id = $1",
                        )
                        .bind(id)
                        .bind(position)
                        .bind(g)
                        .bind(i32::try_from(at).unwrap_or(i32::MAX))
                        .bind(groups.get(g.as_str()).map(|l| (*l).clone()))
                        .execute(&mut *conn)
                        .await?;
                    }
                    None => {
                        sqlx::query("UPDATE report_reason SET position = $2 WHERE id = $1")
                            .bind(id)
                            .bind(position)
                            .execute(&mut *conn)
                            .await?;
                    }
                }
            }
        }
    }
    let keys: Vec<&str> = order.items.iter().map(|(k, _)| k.as_str()).collect();
    let (kind, body) = match list {
        List::Definitions => ("definitions_reordered", json!({"order": keys})),
        List::Reasons => (
            "reasons_reordered",
            json!({"order": keys, "groups": order.groups}),
        ),
    };
    finish(tx, labeler_id, actor, kind, body).await
}

/// Add or edit one reason of moderation labeler `labeler_id`: its
/// group by id; a group the labeler has keeps its place and names, a new
/// one is placed last with `group_name` (English) as its name.
///
/// # Errors
///
/// [`SetupError::Refused`] with the validation's messages, or a labels-only
/// labeler.
pub async fn save_reason(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    r: &Reason,
    group_name: &str,
) -> Result<(), SetupError> {
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let kind: Option<String> = sqlx::query_scalar("SELECT kind FROM labeler WHERE id = $1")
        .bind(labeler_id)
        .fetch_optional(&mut *conn)
        .await?;
    if kind.as_deref() != Some("moderation") {
        tx.rollback().await?;
        return Err(refused("Only a moderation labeler takes reports."));
    }
    let group: Option<(Option<i32>, Option<Value>)> = sqlx::query_as(
        "SELECT group_position, group_locales FROM report_reason
         WHERE labeler_id = $1 AND group_id = $2 AND group_position IS NOT NULL LIMIT 1",
    )
    .bind(labeler_id)
    .bind(&r.group)
    .fetch_optional(&mut *conn)
    .await?;
    let (position, group_locales) = match group {
        Some((Some(p), Some(l))) => (p, l),
        _ => {
            if group_name.trim().is_empty() {
                tx.rollback().await?;
                return Err(refused(format!(
                    "{} is a new group: give it a name.",
                    r.group
                )));
            }
            let next: i32 = sqlx::query_scalar(
                "SELECT coalesce(max(group_position) + 1, 0) FROM report_reason WHERE labeler_id = $1",
            )
            .bind(labeler_id)
            .fetch_one(&mut *conn)
            .await?;
            (next, json!([{"lang": "en", "name": group_name.trim()}]))
        }
    };
    let check = ReasonList {
        groups: vec![crate::model::reasons::ReasonGroup {
            id: r.group.clone(),
            locales: serde_json::from_value(group_locales.clone()).unwrap_or_default(),
        }],
        reasons: vec![r.clone()],
    }
    .problems();
    if !check.is_empty() {
        tx.rollback().await?;
        return Err(refused(check.join("; ")));
    }
    sqlx::query(
        "INSERT INTO report_reason
             (labeler_id, token, group_id, group_position, group_locales, locales, position,
              state, updated_at, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6,
                 coalesce((SELECT max(position) + 1 FROM report_reason WHERE labeler_id = $1), 0),
                 'active', $7, $8)
         ON CONFLICT (labeler_id, token) DO UPDATE SET
             group_id = excluded.group_id, group_position = excluded.group_position,
             group_locales = excluded.group_locales, locales = excluded.locales,
             state = 'active', updated_at = excluded.updated_at, updated_by = excluded.updated_by",
    )
    .bind(labeler_id)
    .bind(&r.token)
    .bind(&r.group)
    .bind(position)
    .bind(&group_locales)
    .bind(serde_json::to_value(&r.locales).unwrap_or_else(|_| json!([])))
    .bind(at)
    .bind(actor)
    .execute(&mut *conn)
    .await?;
    finish(
        tx,
        labeler_id,
        actor,
        "reason_saved",
        json!({"token": r.token, "group": r.group}),
    )
    .await
}

/// Remove one reason (`removed`: `createReport` no longer accepts it).
///
/// # Errors
///
/// [`SetupError::Refused`]: no such active reason.
pub async fn remove_reason(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
    token: &str,
) -> Result<(), SetupError> {
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let done = sqlx::query(
        "UPDATE report_reason SET state = 'removed', updated_at = $3, updated_by = $4
         WHERE labeler_id = $1 AND token = $2 AND state = 'active'",
    )
    .bind(labeler_id)
    .bind(token)
    .bind(at)
    .bind(actor)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if done != 1 {
        tx.rollback().await?;
        return Err(refused("No such reason."));
    }
    finish(
        tx,
        labeler_id,
        actor,
        "reason_removed",
        json!({"token": token}),
    )
    .await
}

/// "Start from the default list": the default reasons, for a
/// moderation labeler with none active.
///
/// # Errors
///
/// [`SetupError::Refused`]: it has reasons, or is labels-only.
pub async fn default_reasons(
    pool: &PgPool,
    actor: &str,
    labeler_id: i64,
) -> Result<(), SetupError> {
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let (kind, any): (Option<String>, bool) = sqlx::query_as(
        "SELECT (SELECT kind FROM labeler WHERE id = $1),
                EXISTS (SELECT 1 FROM report_reason WHERE labeler_id = $1)",
    )
    .bind(labeler_id)
    .fetch_one(&mut *conn)
    .await?;
    if kind.as_deref() != Some("moderation") || any {
        tx.rollback().await?;
        return Err(refused(
            "The default list starts a moderation labeler that has no reasons yet.",
        ));
    }
    let n = store::insert_reasons(conn, labeler_id, &ReasonList::default_list(), actor, at).await?;
    finish(
        tx,
        labeler_id,
        actor,
        "reasons_defaulted",
        json!({"reasons": n}),
    )
    .await
}

/// An identity's document check in Ozone's terms.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocCheck {
    /// `needs.identity`: the DID resolves (for a cairn-hosted `did:web`,
    /// cairn serves it).
    pub identity: bool,
    /// `needs.service`: `#atproto_labeler` is present.
    pub service: bool,
    /// `matching.service`: it is the origin.
    pub service_matches: bool,
    /// `needs.key`: `#atproto_label` is present.
    pub key: bool,
    /// `matching.key`: it is the active key.
    pub key_matches: bool,
    /// `needs.pds`: `#atproto_pds` is present.
    pub pds: bool,
    /// Why the document could not be read, when it could not.
    pub unreadable: Option<String>,
    /// The document cairn serves (a cairn-hosted `did:web`), as JSON text.
    pub served: Option<String>,
}

impl DocCheck {
    /// Whether the document names the origin and the active key
    /// (what activation needs).
    pub fn matches(&self) -> bool {
        self.identity && self.service_matches && self.key_matches
    }
}

/// Check identity `i`'s DID document: for a cairn-hosted
/// `did:web` the document cairn serves from the registry; otherwise the
/// published one, resolved fresh.
pub async fn doc_check(resolver: &DidResolver, i: &Identity) -> DocCheck {
    let doc = if i.doc_mode == DocMode::CairnWeb {
        let Some(served) = identity_document(i) else {
            return DocCheck {
                unreadable: Some("cairn cannot build this identity's document".into()),
                ..DocCheck::default()
            };
        };
        let text = serde_json::to_string_pretty(&served).unwrap_or_default();
        match serde_json::from_value::<crate::clients::did::DidDocument>(served) {
            Ok(d) => (std::sync::Arc::new(d), Some(text)),
            Err(e) => {
                return DocCheck {
                    unreadable: Some(e.to_string()),
                    served: Some(text),
                    ..DocCheck::default()
                };
            }
        }
    } else {
        match resolver.resolve(&i.did, Freshness::Fresh).await {
            Ok(d) => (d, None),
            Err(e) => {
                return DocCheck {
                    unreadable: Some(format!("the DID document cannot be resolved: {e}")),
                    ..DocCheck::default()
                };
            }
        }
    };
    let (doc, served) = doc;
    let origin = NormalizedUrl::parse(&i.origin).ok();
    let endpoint = doc
        .service_endpoint("atproto_labeler")
        .and_then(|u| NormalizedUrl::parse(u.as_str()).ok());
    // The key as `owned_values` decodes it (by the method's `type`), so a
    // legacy method served unchanged matches the same key.
    let label = crate::xrpc::discovery::label_did_key(&doc);
    DocCheck {
        identity: true,
        service: endpoint.is_some(),
        service_matches: endpoint.is_some() && endpoint == origin,
        key: doc.verification_key("atproto_label").is_some(),
        key_matches: match (&label, &i.active_key) {
            (Some(l), Some(active)) => {
                multibase_of(active).is_some_and(|m| l.strip_prefix("did:key:") == Some(m))
            }
            _ => false,
        },
        pds: doc.pds_endpoint().is_some(),
        unreadable: None,
        served,
    }
}

/// Wizard step 10: activate a draft whose every identity's
/// document check matches; from then on its identities are fixed.
///
/// # Errors
///
/// [`SetupError::Refused`] naming the identity whose check does not match,
/// or a labeler that is not a draft or has no public identity.
pub async fn activate(
    pool: &PgPool,
    resolver: &DidResolver,
    registry: &super::Registry,
    actor: &str,
    labeler_id: i64,
) -> Result<(), SetupError> {
    registry.reload(labeler_id).await?;
    let Some(entry) = registry.entry(labeler_id) else {
        return Err(refused("No such labeler."));
    };
    let l = entry.labeler.get();
    if l.state != "draft" {
        return Err(refused("Only a draft is activated."));
    }
    // An Umbrae labeler has no identity, document or publish step: nothing
    // to check before it is activated.
    let umbrae = super::umbrae_gate::is_umbrae(&l);
    if !umbrae && l.identity(Side::Public).is_none() {
        return Err(refused("Set the public identity first."));
    }
    for i in l.identities.iter().filter(|_| !umbrae) {
        let c = doc_check(resolver, i).await;
        if !c.matches() {
            return Err(refused(format!(
                "The {} identity's document check does not match yet ({}): it must name the origin as #atproto_labeler and the active key as #atproto_label.",
                i.side.as_str(),
                i.did
            )));
        }
    }
    let (mut tx, at) = begin(pool).await?;
    let conn = tx.after_chain_tip()?;
    let done = sqlx::query(
        "UPDATE labeler SET state = 'active', activated_at = $2 WHERE id = $1 AND state = 'draft'",
    )
    .bind(labeler_id)
    .bind(at)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if done != 1 {
        tx.rollback().await?;
        return Err(refused("Only a draft is activated."));
    }
    sqlx::query(
        "UPDATE labeler_identity SET activated_at = $2, doc_state = 'match', doc_checked_at = $2
         WHERE labeler_id = $1",
    )
    .bind(labeler_id)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    finish(
        tx,
        labeler_id,
        actor,
        "labeler_activated",
        json!({"identities": l.identities.iter().map(|i| i.did.clone()).collect::<Vec<_>>()}),
    )
    .await?;
    registry.reload(labeler_id).await?;
    Ok(())
}

/// The stored spelling of a serde enum value (`Severity::Alert` → `alert`).
fn text<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

#[cfg(test)]
#[path = "setup_tests.rs"]
mod tests;
