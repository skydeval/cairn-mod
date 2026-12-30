//! The key ring: every identity's active key,
//! loaded from its file, keyed by identity, and every identity's verdict.
//!
//! - **Loading** ([`KeyRing::start`], [`KeyRing::reload`]): at startup and
//!   whenever the registry announces a change (its `NOTIFY`, so a new key
//!   joins without a restart), each identity's **active** key is loaded:
//!   an imported key (`toml`) from the TOML `signing_key_path` read at
//!   startup, a generated key from `key_dir` by its row's file name, under
//!   the file rules, and checked against the row's public key. Retired keys
//!   are never loaded.
//! - **Unable to sign** ([`Blocked`]): an identity whose active key is
//!   missing, unreadable or not the stored key (or that has none) answers
//!   every label write `503 LabelerKeyUnavailable`; one for which **a newer
//!   key exists** in `key_dir` ([`super::keys::newer_files`]), or whose
//!   parsed DID document names one of its own `retired` or `discarded` keys
//!   ([`KeyRing::observe_document`]), answers `503 LabelerKeyMismatch`. The
//!   label store refuses the write under the chain-tip lock
//!   ([`crate::model::labels::LabelError::Unable`]), the status header names the
//!   identity, and everything else keeps serving. Never an exit while
//!   serving.
//! - **The primary pair at startup**: a failure to load its active key (or
//!   having none) is exit 78, unless a newer key exists for that
//!   identity ([`KeyRing::start`]'s refusals); then it starts unable to sign.
//!   Once its active key is a `key_dir` file the TOML path is not read, and
//!   a path still set logs `labeler_config_superseded` once.
//! - **Lost hosts**: a sidecar whose DID and uuid no identity has
//!   makes its host answer `404` ([`crate::xrpc::hosts::LostHosts`]); the
//!   header names it unless `cairn admin key forget` marked it. A `key_dir`
//!   that cannot be read at all (or one unset while the database lists a
//!   generated key) closes every unknown host but loopback.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use sqlx::PgPool;

use super::keys::{
    self, Access, IdentityRow, KeyDir, KeyFileName, KeyRow, TOML_MARKER, newer_files,
};
use super::registry::Side;
use super::{Live, PRIMARY, SUPERSEDED_EVENT};
use crate::auth::key::{KeyFileError, SigningKey};
use crate::error::XrpcError;
use crate::model::labels::Labelers;
use crate::xrpc::hosts::{LostHosts, normalize};

/// Why an identity cannot sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blocked {
    /// Its active key is missing, unreadable, not the stored key, or it has
    /// none: `503 LabelerKeyUnavailable`.
    Unavailable(String),
    /// A newer key exists, or its published document names a key it
    /// rotated away from: `503 LabelerKeyMismatch`.
    Mismatch(String),
}

impl Blocked {
    /// The XRPC error name.
    pub fn error_name(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "LabelerKeyUnavailable",
            Self::Mismatch(_) => "LabelerKeyMismatch",
        }
    }

    /// Why, for the status header and the logs (never sent to a caller).
    pub fn why(&self) -> &str {
        match self {
            Self::Unavailable(w) | Self::Mismatch(w) => w,
        }
    }

    /// The `503` a label write for `did` answers. It names no file or path.
    pub fn to_xrpc(&self, did: &str) -> XrpcError {
        let message = match self {
            Self::Unavailable(_) => format!(
                "the labeler {did} is unable to sign: its key is unavailable (see the status header); nothing was written"
            ),
            Self::Mismatch(_) => format!(
                "the labeler {did} is unable to sign until an operator adopts or dismisses a key (see the status header); nothing was written"
            ),
        };
        XrpcError::unavailable(self.error_name(), message)
    }
}

/// The primary pair's keys as `[service]` and `[kryphocron_labeler]
/// signing_key_path` gave them at startup, or why not (checked against the
/// database by [`KeyRing::start`]).
#[derive(Debug, Clone)]
pub struct TomlKeys {
    /// `[service]`.
    pub public: Result<Arc<SigningKey>, KeyFileError>,
    /// `[kryphocron_labeler]`.
    pub kryphocron: Result<Arc<SigningKey>, KeyFileError>,
}

impl From<Labelers> for TomlKeys {
    fn from(l: Labelers) -> Self {
        Self {
            public: Ok(l.public.key),
            kryphocron: Ok(l.kryphocron.key),
        }
    }
}

impl TomlKeys {
    fn side(&self, side: Side) -> &Result<Arc<SigningKey>, KeyFileError> {
        match side {
            Side::Public => &self.public,
            Side::Kryphocron => &self.kryphocron,
        }
    }
}

/// What the status header shows of the keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyHeader {
    /// Identities unable to sign: `(DID, why)`.
    pub unable: Vec<(String, String)>,
    /// Lost identities not forgotten: `(DID, host)`.
    pub lost: Vec<(String, String)>,
    /// `key_dir` cannot be read at all (unknown hosts answer `404`).
    pub dir_unreadable: Option<String>,
    /// `key_dir` is readable but not usable for writing.
    pub dir_unusable: Option<String>,
}

/// One identity's verdict (shared by the ring and `cairn admin key list`).
#[derive(Debug, Clone)]
pub struct Verdict {
    /// The identity.
    pub identity: IdentityRow,
    /// Its active key, when it loaded.
    pub key: Option<Arc<SigningKey>>,
    /// Why its active key did not load, when it did not.
    pub active_error: Option<String>,
    /// Newer key files the database does not know.
    pub newer: Vec<String>,
    /// Whether, and why, it cannot sign.
    pub blocked: Option<Blocked>,
}

fn load_active(
    identity: &IdentityRow,
    rows: &[KeyRow],
    dir: &KeyDir,
    toml: &TomlKeys,
) -> Result<Arc<SigningKey>, String> {
    let Some(active) = rows.iter().find(|r| r.state == "active") else {
        return Err("it has no active key".to_owned());
    };
    let key = if active.file == TOML_MARKER {
        if identity.labeler_id != PRIMARY {
            return Err("an imported key row outside the primary pair".to_owned());
        }
        toml.side(identity.side)
            .clone()
            .map_err(|e| format!("its imported key: {e}"))?
    } else {
        if KeyFileName::parse(&active.file).is_none_or(|f| f.uuid != identity.uuid) {
            return Err(format!("{} is not one of its key file names", active.file));
        }
        let Some(path) = dir.key_path(&active.file) else {
            return Err(format!(
                "its key {} is in key_dir, which cannot be read",
                active.file
            ));
        };
        Arc::new(SigningKey::load(&path).map_err(|e| e.to_string())?)
    };
    if Some(key.did_key().as_str()) != active.public_key.as_deref() {
        return Err(format!(
            "the key file of {} does not hold the stored key {}",
            if active.file == TOML_MARKER {
                "the TOML signing_key_path"
            } else {
                active.file.as_str()
            },
            active.public_key.as_deref().unwrap_or("none")
        ));
    }
    Ok(key)
}

/// Judge one identity: its active key, the "newer key exists" rule,
/// and a rotated-away document (`rotated_away`, the key it names).
pub fn evaluate(
    identity: &IdentityRow,
    rows: &[KeyRow],
    files: &[KeyFileName],
    dir: &KeyDir,
    toml: &TomlKeys,
    rotated_away: Option<&str>,
) -> Verdict {
    let loaded = load_active(identity, rows, dir, toml);
    let newer = newer_files(&identity.uuid, rows, files);
    let blocked = if !newer.is_empty() {
        Some(Blocked::Mismatch(format!(
            "key_dir holds {}, a newer key than the database knows (a database restored from an older backup?); adopt or dismiss it",
            newer.join(", ")
        )))
    } else if let Some(k) = rotated_away {
        Some(Blocked::Mismatch(format!(
            "its published DID document names {k}, a key it rotated away from"
        )))
    } else {
        loaded
            .as_ref()
            .err()
            .map(|e| Blocked::Unavailable(e.clone()))
    };
    let (key, active_error) = match loaded {
        Ok(k) => (Some(k), None),
        Err(e) => (None, Some(e)),
    };
    Verdict {
        identity: identity.clone(),
        key,
        active_error,
        newer,
        blocked,
    }
}

/// What one read of the database and `key_dir` found.
#[derive(Debug, Clone, Default)]
struct Found {
    verdicts: Vec<Verdict>,
    lost: LostHosts,
    header: KeyHeader,
    /// Every Umbrae labeler this build loads, with its Umbrae id.
    umbrae: Vec<(i64, String)>,
}

#[derive(Debug, Clone)]
struct Slot {
    key: Option<Arc<SigningKey>>,
    blocked: Option<Blocked>,
}

#[derive(Debug, Default)]
struct State {
    slots: HashMap<String, Slot>,
    identities: Vec<IdentityRow>,
    umbrae: Vec<(i64, String)>,
    rotated_away: BTreeMap<String, String>,
    header: KeyHeader,
    dir_unusable_logged: Option<String>,
}

#[derive(Debug)]
struct Inner {
    pool: PgPool,
    key_dir: Option<PathBuf>,
    toml: TomlKeys,
    toml_set: [bool; 2],
    superseded: [AtomicBool; 2],
    state: RwLock<State>,
    lost: Live<LostHosts>,
    reloading: tokio::sync::Mutex<()>,
    /// The routing labelers [`KeyRing::primary_labelers`] made, refreshed
    /// after each reload (a new labeler routes without a
    /// restart).
    live: LiveLabelers,
}

/// The ring's routing labelers; its `Debug` names nothing (they hold the
/// ring).
#[derive(Default)]
struct LiveLabelers(RwLock<Option<Labelers>>);

impl std::fmt::Debug for LiveLabelers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveLabelers")
    }
}

/// The key ring; cloning shares it.
#[derive(Debug, Clone)]
pub struct KeyRing(Arc<Inner>);

/// A primary identity that cannot start (exit 78).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryRefusal {
    /// `public` or `kryphocron`.
    pub side: String,
    /// Its DID.
    pub did: String,
    /// Why its active key did not load.
    pub why: String,
}

/// A hook the registry runs after each reload (the ring's); it answers
/// whether it went through.
pub type ReloadHook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

impl KeyRing {
    /// Load every identity's key (startup), returning the ring and the
    /// primary identities whose active key did not load while no newer key
    /// exists for them: the caller exits 78 on any. `toml_set` says
    /// whether each TOML path is set (`[service]`, `[kryphocron_labeler]`), for
    /// `labeler_config_superseded`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn start(
        pool: &PgPool,
        key_dir: Option<PathBuf>,
        toml: TomlKeys,
        toml_set: [bool; 2],
    ) -> Result<(Self, Vec<PrimaryRefusal>), sqlx::Error> {
        let ring = Self(Arc::new(Inner {
            pool: pool.clone(),
            key_dir,
            toml,
            toml_set,
            superseded: [AtomicBool::new(false), AtomicBool::new(false)],
            state: RwLock::default(),
            lost: Live::new(LostHosts::default()),
            reloading: tokio::sync::Mutex::new(()),
            live: LiveLabelers::default(),
        }));
        let found = ring.find().await?;
        let refusals = found
            .verdicts
            .iter()
            .filter(|v| v.identity.labeler_id == PRIMARY)
            .filter_map(|v| match &v.blocked {
                Some(Blocked::Unavailable(why)) => Some(PrimaryRefusal {
                    side: v.identity.side.as_str().to_owned(),
                    did: v.identity.did.clone(),
                    why: why.clone(),
                }),
                _ => None,
            })
            .collect();
        ring.apply(found).await;
        Ok((ring, refusals))
    }

    /// Re-read the database and `key_dir` (the registry's notification); a
    /// failure is logged and the ring kept as it was. Returns whether it was
    /// read.
    pub async fn reload(&self) -> bool {
        let _one = self.0.reloading.lock().await;
        match self.find().await {
            Ok(found) => {
                self.apply(found).await;
                true
            }
            Err(e) => {
                tracing::warn!(
                    event = "labeler_key_reload_failed",
                    error = %crate::error::Error::from(e)
                );
                false
            }
        }
    }

    /// The hook that reloads the ring after each registry reload.
    pub fn hook(&self) -> ReloadHook {
        let ring = self.clone();
        Arc::new(move || {
            let ring = ring.clone();
            Box::pin(async move { ring.reload().await })
        })
    }

    async fn find(&self) -> Result<Found, sqlx::Error> {
        let dir = KeyDir::open(self.0.key_dir.as_deref());
        let mut unreadable = match dir.access() {
            Access::Unreadable(why) => Some(why.clone()),
            _ => None,
        };
        let mut read = |r: std::io::Result<()>| {
            if let Err(e) = r {
                unreadable.get_or_insert(format!("key_dir: {}", e.kind()));
            }
        };
        let mut files = Vec::new();
        let mut sidecars = Vec::new();
        if dir.readable() {
            read(dir.key_files().map(|f| files = f));
            read(dir.sidecars().map(|s| sidecars = s));
        }
        let mut conn = self.0.pool.acquire().await?;
        let identities = keys::identities(&mut conn).await?;
        let rows = keys::all_key_rows(&mut conn).await?;
        // A draft labeler has no key until its setup's key step; it is still
        // unable to sign, but that is not a header alarm.
        let drafts: Vec<i64> = sqlx::query_scalar(
            "SELECT li.id FROM labeler_identity li JOIN labeler l ON l.id = li.labeler_id \
             WHERE l.state = 'draft'",
        )
        .fetch_all(&mut *conn)
        .await?;
        // Umbrae labelers have no identity and no key; the routing labelers
        // learn their ids here, beside the identities. A build without Umbrae
        // support loads none.
        let umbrae: Vec<(i64, String)> = sqlx::query_as(
            "SELECT id, umbrae_id FROM labeler
             WHERE umbrae_id IS NOT NULL AND state <> 'deleted' ORDER BY id",
        )
        .fetch_all(&mut *conn)
        .await?;
        drop(conn);
        if unreadable.is_none()
            && dir.access() == &Access::Unset
            && rows
                .iter()
                .any(|r| r.file != TOML_MARKER && r.state != "deleted")
        {
            unreadable = Some(
                "[labelers] key_dir is not set, but the database lists generated keys".to_owned(),
            );
        }
        let rotated = self
            .0
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rotated_away
            .clone();
        let mut found = Found {
            umbrae: umbrae
                .into_iter()
                .filter(|(_, u)| super::umbrae_gate::loadable(Some(u)))
                .collect(),
            ..Found::default()
        };
        for identity in &identities {
            let own: Vec<KeyRow> = rows
                .iter()
                .filter(|r| r.identity_id == identity.id)
                .cloned()
                .collect();
            let v = evaluate(
                identity,
                &own,
                &files,
                &dir,
                &self.0.toml,
                rotated.get(&identity.did).map(String::as_str),
            );
            if let Some(b) = v
                .blocked
                .as_ref()
                .filter(|_| !drafts.contains(&identity.id))
            {
                found
                    .header
                    .unable
                    .push((identity.did.clone(), b.why().to_owned()));
            }
            self.log_superseded(identity, &own);
            found.verdicts.push(v);
        }
        for s in sidecars {
            let known = identities
                .iter()
                .any(|i| i.did == s.did || i.uuid == s.uuid);
            if known {
                continue;
            }
            found.lost.hosts.insert(normalize(&s.host), s.did.clone());
            if !s.forgotten {
                found.header.lost.push((s.did, s.host));
            }
        }
        found.lost.key_dir_unreadable = unreadable.is_some();
        found.header.dir_unreadable = unreadable;
        if let Access::ReadOnly(why) = dir.access() {
            found.header.dir_unusable = Some(why.clone());
        }
        Ok(found)
    }

    /// `labeler_config_superseded` once per side, when a primary identity's
    /// active key is a `key_dir` file and its TOML path is still set.
    fn log_superseded(&self, identity: &IdentityRow, rows: &[KeyRow]) {
        if identity.labeler_id != PRIMARY {
            return;
        }
        let i = usize::from(identity.side == Side::Kryphocron);
        let generated = rows
            .iter()
            .any(|r| r.state == "active" && r.file != TOML_MARKER);
        if generated && self.0.toml_set[i] && !self.0.superseded[i].swap(true, Ordering::Relaxed) {
            tracing::warn!(
                event = SUPERSEDED_EVENT,
                setting = if i == 1 {
                    "[kryphocron_labeler] signing_key_path"
                } else {
                    "[service] signing_key_path"
                },
                did = %identity.did,
                "this identity's key is now loaded from key_dir; the TOML key path is no longer read"
            );
        }
    }

    async fn apply(&self, found: Found) {
        let mut changed_can_sign: Vec<(i64, bool)> = Vec::new();
        {
            let mut st = self.0.state.write().unwrap_or_else(PoisonError::into_inner);
            let mut slots = HashMap::new();
            for v in &found.verdicts {
                let before = st.slots.get(&v.identity.did).map(|s| s.blocked.clone());
                match (&before, &v.blocked) {
                    (Some(None) | None, Some(b)) => tracing::warn!(
                        event = "labeler_unable_to_sign",
                        did = %v.identity.did,
                        error = b.error_name(),
                        reason = %b.why(),
                    ),
                    (Some(Some(_)), None) => {
                        tracing::info!(event = "labeler_can_sign", did = %v.identity.did);
                    }
                    _ => {}
                }
                if before.is_none_or(|b| b.is_some() != v.blocked.is_some()) {
                    changed_can_sign.push((v.identity.id, v.blocked.is_none()));
                }
                slots.insert(
                    v.identity.did.clone(),
                    Slot {
                        key: v.key.clone(),
                        blocked: v.blocked.clone(),
                    },
                );
            }
            st.slots = slots;
            st.identities = found.verdicts.iter().map(|v| v.identity.clone()).collect();
            st.umbrae.clone_from(&found.umbrae);
            if found.header.dir_unusable != st.dir_unusable_logged {
                if let Some(why) = &found.header.dir_unusable {
                    tracing::warn!(
                        event = keys::DIR_UNUSABLE_EVENT,
                        reason = %why,
                        "creating labelers and rotating keys is disabled; keys it can read keep working"
                    );
                }
                st.dir_unusable_logged = found.header.dir_unusable.clone();
            }
            st.header = found.header;
        }
        self.0.lost.set(Arc::new(found.lost));
        let live = self
            .0
            .live
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(l) = live {
            l.refresh_others(&self.other_keys());
            l.refresh_umbrae(&found.umbrae);
        }
        if !changed_can_sign.is_empty() {
            let (ids, can): (Vec<i64>, Vec<bool>) = changed_can_sign.into_iter().unzip();
            if let Err(e) = sqlx::query(
                "UPDATE labeler_identity i SET can_sign = v.can
                 FROM unnest($1::bigint[], $2::bool[]) AS v (id, can)
                 WHERE i.id = v.id AND i.can_sign <> v.can",
            )
            .bind(&ids)
            .bind(&can)
            .execute(&self.0.pool)
            .await
            {
                tracing::warn!(event = "labeler_key_reload_failed", error = %crate::error::Error::from(e));
            }
        }
    }

    /// The key to sign `did`'s labels with: `Ok(None)` for a DID the ring
    /// does not hold (the caller's own key), `Err` when it cannot sign.
    ///
    /// # Errors
    ///
    /// The identity is unable to sign.
    pub fn signer(&self, did: &str) -> Result<Option<Arc<SigningKey>>, Blocked> {
        let st = self.0.state.read().unwrap_or_else(PoisonError::into_inner);
        match st.slots.get(did) {
            None => Ok(None),
            Some(Slot {
                blocked: Some(b), ..
            }) => Err(b.clone()),
            Some(Slot { key: Some(k), .. }) => Ok(Some(k.clone())),
            Some(Slot { key: None, .. }) => Err(Blocked::Unavailable("it has no key".to_owned())),
        }
    }

    /// `did`'s loaded active key (blocked or not), if it has one.
    pub fn active_key(&self, did: &str) -> Option<Arc<SigningKey>> {
        self.0
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .slots
            .get(did)
            .and_then(|s| s.key.clone())
    }

    /// What the status header shows.
    pub fn header(&self) -> KeyHeader {
        self.0
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .header
            .clone()
    }

    /// The lost hosts and the `key_dir` verdict, for the host map.
    pub fn lost_hosts(&self) -> Live<LostHosts> {
        self.0.lost.clone()
    }

    /// Whether any identity is blocked by a rotated-away document (its
    /// document is then checked every minute).
    pub fn any_rotated_away(&self) -> bool {
        !self
            .0
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .rotated_away
            .is_empty()
    }

    /// A parsed DID document of `did` names `label` (its `#atproto_label`
    /// multibase): one of the identity's own `retired` or
    /// `discarded` keys blocks its label writes (`LabelerKeyMismatch`) until
    /// a document names its active key again; any other key leaves the
    /// verdict as it is (a banner only, the document check's). A
    /// cairn-hosted `did:web` is judged by the document cairn serves, from
    /// the registry, so a network fetch never blocks it.
    pub async fn observe_document(&self, did: &str, label: Option<&str>) {
        let Some(label) = label else { return };
        let named = format!("did:key:{label}");
        let rows = {
            let Ok(mut conn) = self.0.pool.acquire().await else {
                return;
            };
            let Ok(Some(identity)) = keys::identity_by_did(&mut conn, did).await else {
                return;
            };
            if identity.doc_mode == "cairn_web" {
                return;
            }
            match keys::key_rows(&mut conn, identity.id).await {
                Ok(r) => r,
                Err(_) => return,
            }
        };
        let names = |states: &[&str]| {
            rows.iter().any(|r| {
                states.contains(&r.state.as_str()) && r.public_key.as_deref() == Some(&named)
            })
        };
        let changed = {
            let mut st = self.0.state.write().unwrap_or_else(PoisonError::into_inner);
            if names(&["retired", "discarded"]) {
                st.rotated_away.insert(did.to_owned(), named.clone()) != Some(named.clone())
            } else if names(&["active"]) {
                st.rotated_away.remove(did).is_some()
            } else {
                false
            }
        };
        if changed {
            self.reload().await;
        }
    }

    /// The primary pair (label signers and the outbound identity) and every
    /// further labeler the ring read, with this ring attached: each
    /// identity's loaded active key, or, when it
    /// has none, a fresh key held in memory only (its label writes are
    /// refused by the ring; the primary's outbound tokens fail at their
    /// receivers until it is fixed).
    pub fn primary_labelers(&self, public_did: &str, kryphocron_did: &str) -> Labelers {
        let key = |did: &str| {
            self.active_key(did)
                .unwrap_or_else(|| Arc::new(SigningKey::generate()))
        };
        let labelers = Labelers::new(
            public_did,
            key(public_did),
            kryphocron_did,
            key(kryphocron_did),
        )
        .with_ring(self.clone());
        labelers.refresh_others(&self.other_keys());
        labelers.refresh_umbrae(
            &self
                .0
                .state
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .umbrae,
        );
        *self
            .0
            .live
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(labelers.clone());
        labelers
    }

    /// Every further labeler with a public identity, as the routing
    /// function's labelers: each identity's loaded active key
    /// or a fresh in-memory one (an identity that cannot sign is refused by
    /// the ring at its first label write).
    fn other_keys(&self) -> Vec<crate::model::labels::identity::OtherKeys> {
        let key = |did: &str| {
            self.active_key(did)
                .unwrap_or_else(|| Arc::new(SigningKey::generate()))
        };
        let mut out = Vec::new();
        let identities = self
            .0
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .identities
            .clone();
        let mut ids: Vec<i64> = identities
            .iter()
            .map(|i| i.labeler_id)
            .filter(|id| *id != PRIMARY)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            let side = |s: Side| {
                identities
                    .iter()
                    .find(|i| i.labeler_id == id && i.side == s)
            };
            let Some(public) = side(Side::Public) else {
                continue;
            };
            out.push((
                id,
                (public.did.clone(), key(&public.did)),
                side(Side::Kryphocron).map(|p| (p.did.clone(), key(&p.did))),
            ));
        }
        out
    }
}

#[cfg(test)]
#[path = "keyring_tests.rs"]
mod tests;
