//! The labeler registry: the database's labelers in an in-process cache.
//!
//! [`Registry::load`] reads every labeler; [`Registry::reload`] re-reads one
//! after its change notification ([`super::CONFIG_CHANNEL`]), which the
//! label sequencer's `LISTEN` connection receives
//! ([`crate::model::labels::sequencer::Sequencer::start_with_registry`]).
//! Each labeler's entry is a set of [`Live`] slots that a reload replaces in
//! place, so a reader holding a slot (the emit route's definitions, the
//! report intake's reasons) sees the change at its next request. Each reload
//! and each published-record change ([`super::PUBLISH_CHANNEL`]) is also
//! signalled on [`Registry::changes`], so the scope watcher recomputes the
//! status header's drift then, not at its next minute's tick.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock};

use sqlx::{PgConnection, PgPool};
use tokio::sync::watch;

use super::keyring::ReloadHook;
use super::profile::{self, Profiles};
use super::reporting::Reporting;
use super::{Live, PRIMARY, store};
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;

/// A labeler's type, fixed at creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The full moderation surface.
    Moderation,
    /// Publishes labels only.
    LabelsOnly,
}

/// Which identity of its labeler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The public identity.
    Public,
    /// A moderation labeler's kryphocron twin.
    Kryphocron,
}

impl Side {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Kryphocron => "kryphocron",
        }
    }

    /// The spelling in links, form fields and screens: `public` or
    /// `kryphocron`.
    pub fn slug(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Kryphocron => "kryphocron",
        }
    }

    /// The side a link's or form's `side` names: `kryphocron` is the
    /// kryphocron twin; anything else (and nothing) is the public identity.
    pub fn of_param(s: &str) -> Self {
        match s {
            "kryphocron" => Self::Kryphocron,
            _ => Self::Public,
        }
    }

    /// The side from its stored spelling; `None` for any other value, which
    /// a reader treats as a decode error rather than a public identity.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "kryphocron" => Some(Self::Kryphocron),
            _ => None,
        }
    }
}

/// How an identity's DID document is published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocMode {
    /// A `did:web` whose document cairn serves at its own origin.
    CairnWeb,
    /// A `did:web` whose document is hosted elsewhere.
    ExternalWeb,
    /// A `did:plc`.
    Plc,
}

impl DocMode {
    /// The stored spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CairnWeb => "cairn_web",
            Self::ExternalWeb => "external_web",
            Self::Plc => "plc",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "cairn_web" => Some(Self::CairnWeb),
            "external_web" => Some(Self::ExternalWeb),
            "plc" => Some(Self::Plc),
            _ => None,
        }
    }
}

/// One identity as the registry holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// `labeler_identity.id`.
    pub id: i64,
    /// Its uuid (key file and sidecar names).
    pub uuid: String,
    /// Which identity of its labeler.
    pub side: Side,
    /// Its DID, its labels' `src`.
    pub did: String,
    /// Its origin (`https://host[:port]`).
    pub origin: String,
    /// Its origin's authority.
    pub host: String,
    /// How its DID document is published.
    pub doc_mode: DocMode,
    /// Its repo's PDS, when set.
    pub pds_url: Option<String>,
    /// Its repo's `#atproto` key, when set.
    pub repo_key: Option<String>,
    /// Its active key's `did:key`, when it has one.
    pub active_key: Option<String>,
    /// Its account's handle, when stored (a cairn-hosted document names it
    /// in `alsoKnownAs`).
    pub handle: Option<String>,
    /// The DID document an imported identity was published with, served
    /// with only cairn's own entries reconciled; `None` for every identity
    /// cairn did not import.
    pub did_document_base: Option<serde_json::Value>,
}

/// What a cairn-hosted `did:web` serves while cairn creates its account
/// ([`super::account`]): a temporary `#atproto` key, the PDS and the
/// handle, held in memory for that one request and never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provisional {
    /// The PDS URL.
    pub pds_url: String,
    /// The temporary key's `did:key` (its public half only).
    pub repo_key: String,
    /// The handle.
    pub handle: String,
}

impl Provisional {
    /// `i` as it is served while this holds.
    pub fn apply(&self, i: &mut Identity) {
        i.pds_url = Some(self.pds_url.clone());
        i.repo_key = Some(self.repo_key.clone());
        i.handle = Some(self.handle.clone());
    }
}

/// One labeler as the registry holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labeler {
    /// `labeler.id` (1 is the primary).
    pub id: i64,
    /// Its slug.
    pub slug: String,
    /// Its display name.
    pub display_name: String,
    /// Its type.
    pub kind: Kind,
    /// `draft`, `active` or `retired` (a disabled labeler). A deleted
    /// draft is not in the registry.
    pub state: String,
    /// Whether it is the primary.
    pub is_primary: bool,
    /// A retired labeler marked hidden (`labeler.hidden_at`): left
    /// out of every list, its host still served.
    pub hidden: bool,
    /// Its identities, the public one first.
    pub identities: Vec<Identity>,
    /// Who may report to it ([`super::reporting`]).
    pub reporting: Reporting,
    /// An Umbrae labeler's id (`labeler.umbrae_id`): a DID-shaped id that
    /// never resolves. `None` for every public labeler. An Umbrae labeler
    /// has no identities.
    pub umbrae_id: Option<String>,
    /// For a moderation labeler's Umbrae layer (its Umbrae twin,
    /// `labeler.umbrae_twin_of`): the labeler it is a layer of. The screens
    /// show such a row as that labeler's Umbrae tab, never as a labeler of
    /// its own.
    pub umbrae_twin_of: Option<i64>,
}

impl Labeler {
    /// Its identity on `side`, if it has one.
    pub fn identity(&self, side: Side) -> Option<&Identity> {
        self.identities.iter().find(|i| i.side == side)
    }
}

/// One labeler's cache entry: slots a reload replaces in place.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The labeler and its identities.
    pub labeler: Live<Labeler>,
    /// Its active definitions.
    pub definitions: Live<LabelValues>,
    /// Its active reasons (empty for a labels-only labeler).
    pub reasons: Live<ReasonList>,
    /// Its identities' profiles, by identity id, without the image bytes
    /// ([`super::profile`]).
    pub profiles: Live<Profiles>,
}

/// The registry; cloning shares the cache.
#[derive(Clone)]
pub struct Registry {
    pool: PgPool,
    entries: Arc<RwLock<BTreeMap<i64, Entry>>>,
    /// Run after each notification's reload (the key ring's).
    hooks: Arc<RwLock<Vec<ReloadHook>>>,
    /// Identities being given an account now, by identity id.
    provisional: Arc<RwLock<BTreeMap<i64, Provisional>>>,
    /// Bumped after every reload and every record change
    /// ([`Self::touch`]): what the scope watcher recomputes drift on.
    changes: Arc<watch::Sender<u64>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}

/// What [`read`] reads of one labeler.
type Read = (Labeler, LabelValues, ReasonList, Profiles);

/// Read one labeler, or `None` when no row has `id`.
async fn read(conn: &mut PgConnection, id: i64) -> Result<Option<Read>, sqlx::Error> {
    type LabelerRow = (
        String,
        String,
        String,
        String,
        bool,
        bool,
        Option<Vec<String>>,
        bool,
        bool,
        Option<String>,
    );
    // A deleted draft is gone from the registry (its identities are gone).
    let row: Option<LabelerRow> = sqlx::query_as(
        "SELECT slug, display_name, kind, state, is_primary, report_community_only,
                report_community_clients, report_hide_other_apps, hidden_at IS NOT NULL,
                umbrae_id
         FROM labeler WHERE id = $1 AND state <> 'deleted'",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((
        slug,
        display_name,
        kind,
        state,
        is_primary,
        community_only,
        clients,
        hide,
        hidden,
        umbrae_id,
    )) = row
    else {
        return Ok(None);
    };
    // A build without Umbrae support holds no Umbrae labeler: its row is
    // read as no row, so nothing reached through the registry shows, serves
    // or routes to it.
    if !super::umbrae_gate::loadable(umbrae_id.as_deref()) {
        return Ok(None);
    }
    let reporting = Reporting {
        community_only,
        clients,
        hide_other_apps: hide,
    };
    let kind = if kind == "labels_only" {
        Kind::LabelsOnly
    } else {
        Kind::Moderation
    };
    type IdRow = (
        i64,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<serde_json::Value>,
    );
    let rows: Vec<IdRow> = sqlx::query_as(
        "SELECT i.id, i.uuid::text, i.side, i.did, i.origin, i.host, i.doc_mode, i.pds_url,
                i.repo_key,
                (SELECT k.public_key FROM labeler_key k
                 WHERE k.identity_id = i.id AND k.state = 'active'),
                i.handle, i.did_document_base
         FROM labeler_identity i WHERE i.labeler_id = $1
         ORDER BY i.side = 'kryphocron', i.id",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let identities = rows
        .into_iter()
        .map(
            |(
                id,
                uuid,
                side,
                did,
                origin,
                host,
                doc_mode,
                pds_url,
                repo_key,
                active_key,
                handle,
                did_document_base,
            )| {
                Ok(Identity {
                    id,
                    uuid,
                    side: Side::parse(&side)
                        .ok_or_else(|| sqlx::Error::Decode(format!("side {side:?}").into()))?,
                    did,
                    origin,
                    host,
                    doc_mode: DocMode::parse(&doc_mode).ok_or_else(|| {
                        sqlx::Error::Decode(format!("doc_mode {doc_mode:?}").into())
                    })?,
                    pds_url,
                    repo_key,
                    active_key,
                    handle,
                    did_document_base,
                })
            },
        )
        .collect::<Result<_, sqlx::Error>>()?;
    // An Umbrae twin's definitions and reasons are its parent's.
    let lists: i64 =
        sqlx::query_scalar("SELECT coalesce(umbrae_twin_of, id) FROM labeler WHERE id = $1")
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
    let definitions = store::definitions(conn, lists).await?;
    let reasons = if kind == Kind::Moderation {
        store::reasons(conn, lists).await?
    } else {
        ReasonList {
            groups: Vec::new(),
            reasons: Vec::new(),
        }
    };
    let profiles = profile::load(conn, id).await?;
    Ok(Some((
        Labeler {
            id,
            slug,
            display_name,
            kind,
            state,
            is_primary,
            hidden,
            identities,
            reporting,
            umbrae_id,
            umbrae_twin_of: (lists != id).then_some(lists),
        },
        definitions,
        reasons,
        profiles,
    )))
}

impl Registry {
    /// Read every labeler.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn load(pool: &PgPool) -> Result<Self, sqlx::Error> {
        let registry = Self {
            pool: pool.clone(),
            entries: Arc::default(),
            hooks: Arc::default(),
            provisional: Arc::default(),
            changes: Arc::new(watch::Sender::new(0)),
        };
        registry.reload_all().await?;
        Ok(registry)
    }

    /// A receiver that sees each later [`Self::touch`] (every reload makes
    /// one).
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Tell every [`Self::changes`] receiver that a labeler or one of its
    /// published records changed.
    pub fn touch(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Serve `p` for identity `identity` until [`Self::clear_provisional`].
    pub fn set_provisional(&self, identity: i64, p: Provisional) {
        self.provisional
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(identity, p);
    }

    /// Stop serving identity `identity`'s provisional entries.
    pub fn clear_provisional(&self, identity: i64) {
        self.provisional
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&identity);
    }

    /// Identity `identity`'s provisional entries, while cairn creates its
    /// account.
    pub fn provisional(&self, identity: i64) -> Option<Provisional> {
        self.provisional
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&identity)
            .cloned()
    }

    /// Re-read every labeler (after a lost notification connection).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn reload_all(&self) -> Result<(), sqlx::Error> {
        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM labeler ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        for id in &ids {
            self.reload(*id).await?;
        }
        self.entries
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|id, _| ids.contains(id));
        self.touch();
        Ok(())
    }

    /// Re-read labeler `id`, replacing its entry's slots in place (or
    /// dropping the entry when the labeler is gone), then [`Self::touch`].
    ///
    /// # Errors
    ///
    /// A database error; the entry is then left as it was.
    pub async fn reload(&self, id: i64) -> Result<(), sqlx::Error> {
        let mut conn = self.pool.acquire().await?;
        let entry = read(&mut conn, id).await?;
        self.replace(id, entry);
        // An Umbrae twin holds its parent's lists: it is read again with it.
        let twins: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM labeler WHERE umbrae_twin_of = $1")
                .bind(id)
                .fetch_all(&mut *conn)
                .await?;
        for twin in twins {
            let entry = read(&mut conn, twin).await?;
            self.replace(twin, entry);
        }
        self.touch();
        Ok(())
    }

    fn replace(&self, id: i64, read: Option<Read>) {
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        match read {
            None => {
                entries.remove(&id);
            }
            Some((labeler, definitions, reasons, profiles)) => match entries.get(&id) {
                Some(e) => {
                    e.labeler.set(Arc::new(labeler));
                    e.definitions.set(Arc::new(definitions));
                    e.reasons.set(Arc::new(reasons));
                    e.profiles.set(Arc::new(profiles));
                }
                None => {
                    entries.insert(
                        id,
                        Entry {
                            labeler: Live::new(labeler),
                            definitions: Live::new(definitions),
                            reasons: Live::new(reasons),
                            profiles: Live::new(profiles),
                        },
                    );
                }
            },
        }
    }

    /// Labeler `id`'s entry.
    pub fn entry(&self, id: i64) -> Option<Entry> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .cloned()
    }

    /// The primary's entry. Every database past the expand migration has
    /// labeler 1.
    pub fn primary(&self) -> Option<Entry> {
        self.entry(PRIMARY)
    }

    /// Every labeler, by id.
    pub fn labelers(&self) -> Vec<Arc<Labeler>> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|e| e.labeler.get())
            .collect()
    }

    /// Handle one notification payload: the labeler id to reload. A payload
    /// that is not an id reloads every labeler. Returns whether the reload
    /// and every hook went through; the caller reloads again when not.
    pub async fn on_notification(&self, payload: &str) -> bool {
        let r = match payload.parse::<i64>() {
            Ok(id) => self.reload(id).await,
            Err(_) => self.reload_all().await,
        };
        let mut ok = r.is_ok();
        if let Err(e) = r {
            tracing::warn!(event = "labeler_config_reload_failed", payload, error = %crate::error::Error::from(e));
        }
        let hooks = self
            .hooks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for hook in hooks {
            ok &= hook().await;
        }
        ok
    }

    /// Run `hook` after each notification's reload (the key ring joins a
    /// new key this way, without a restart).
    pub fn on_reload(&self, hook: ReloadHook) {
        self.hooks
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }
}

/// The primary's definitions and reasons from the database, once the first
/// start has imported it (`None` before: its identities are not yet
/// filled), for readers outside `cairn serve` (`publish-service-record`).
///
/// # Errors
///
/// A database error.
pub async fn primary_lists(
    pool: &PgPool,
) -> Result<Option<(ReasonList, LabelValues)>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    if !super::import::imported(&mut conn).await? {
        return Ok(None);
    }
    let reasons = store::reasons(&mut conn, PRIMARY).await?;
    let values = store::definitions(&mut conn, PRIMARY).await?;
    Ok(Some((reasons, values)))
}
