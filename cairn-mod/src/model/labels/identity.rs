//! Labeler identities and routing.
//!
//! The primary labeler is two identities, each with its own DID and label key:
//! the **public** labeler (`[service]`, also cairn's service identity) and
//! the **kryphocron** labeler (`[kryphocron_labeler]`, the labels on
//! `tools.kryphocron.*` records, served to prism only).
//!
//! **Fixed once used.** The first `cairn serve` records both DIDs in
//! `service_state.labeler_dids`; a later start whose configured DIDs differ
//! (a swap included) is refused with exit 78, since changing a labeler's DID
//! after labels exist means migrating label rows, sequences and prism's
//! trust.
//!
//! **Several labelers.** Beside the primary pair,
//! [`Labelers`] holds the identities of every further labeler whose keys are
//! loaded ([`Labelers::with_labeler`]), and the one routing function
//! [`Labelers::route`]: (acting labeler, subject) → identity. A
//! `tools.kryphocron.*` record goes to the labeler's kryphocron twin, anything
//! else (every DID included) to its public identity; a labeler with no twin
//! is refused a kryphocron subject before any read or lock
//! ([`RouteError::NoKryphocronTwin`], `400 SubjectOutOfScope`). A record inside an
//! Umbrae (`at:space/…`, or the old `at://<did>/space/…`) routes to no identity on any
//! labeler ([`RouteError::OutOfScope`], `400 SubjectOutOfScope`).

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::BTreeMap;
use std::sync::Arc;

use sqlx::PgPool;

use super::store::Labeler;
use crate::auth::key::SigningKey;
use crate::config::Config;
use crate::error::XrpcError;
use crate::model::labeler::keyring::{Blocked, KeyRing};
use crate::model::labeler::{Live, PRIMARY};
use crate::model::subject::{Subject, SubjectKind};

/// The `service_state` key holding both labelers' DIDs.
pub const LABELER_DIDS_KEY: &str = "labeler_dids";

/// The collection prefix whose records the kryphocron twin labels (exactly
/// prism's source binding).
pub const KRYPHOCRON_COLLECTION_PREFIX: &str = "tools.kryphocron.";

/// The first path segment of an old-form URI that names a record inside an
/// Umbrae (`at://<did>/space/…`). Such a URI is not a public
/// record, and no labeler identity serves it.
pub const SPACE_SEGMENT: &str = "space";

/// The labeler of a subject: a record whose collection
/// starts with `tools.kryphocron.` goes to the kryphocron twin; any other
/// record and every account (DID) to the public one. By subject, never by
/// value. A [`Subject`]'s collection is always a moderable NSID, so it is
/// never an Umbrae URI.
pub fn kind_for_subject(subject: &Subject) -> LabelerKind {
    match subject.kind() {
        SubjectKind::Record(r) if r.collection().starts_with(KRYPHOCRON_COLLECTION_PREFIX) => {
            LabelerKind::Kryphocron
        }
        // An Umbrae post never routes ([`Labelers::route`] refuses it); it
        // reads as public here, for the readers that only name a side.
        SubjectKind::Record(_)
        | SubjectKind::Account
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => LabelerKind::Public,
    }
}

/// The labeler of a label subject string: an `at://<did>/<collection>/…`
/// URI routes by its collection as [`kind_for_subject`] does; a DID is
/// public.
///
/// # Errors
///
/// [`RouteError::OutOfScope`] for an Umbrae URI in either form
/// ([`crate::model::subject::is_umbrae_uri`]) and for a URI whose first path
/// segment is [`SPACE_SEGMENT`]: it never routes to the public identity. A build with
/// Umbrae support also asks Umbrae's own subject rule, after the kryphocron-post
/// test (that rule reads a `tools.kryphocron.*` URI as a public record), and
/// refuses whatever it reads as an Umbrae post or repost.
pub fn kind_for_uri(uri: &str) -> Result<LabelerKind, RouteError> {
    // First: an Umbrae URI in either form, in any case, never routes (the
    // `at:space/` form has no `at://` collection to read).
    if crate::model::subject::is_umbrae_uri(uri) {
        return Err(RouteError::OutOfScope);
    }
    let collection = uri
        .strip_prefix("at://")
        .and_then(|rest| rest.split(['/', '?', '#']).nth(1));
    if collection.is_some_and(|c| c.starts_with(KRYPHOCRON_COLLECTION_PREFIX)) {
        return Ok(LabelerKind::Kryphocron);
    }
    #[cfg(feature = "umbrae")]
    if crate::umbrae_labeler::subject::umbrae_kind(uri).is_some() {
        return Err(RouteError::OutOfScope);
    }
    match collection {
        Some(SPACE_SEGMENT) => Err(RouteError::OutOfScope),
        _ => Ok(LabelerKind::Public),
    }
}

/// The configured DID of the labeler of `kind` (for readers that hold the
/// configuration but no keys).
pub fn labeler_did(config: &Config, kind: LabelerKind) -> &str {
    match kind {
        LabelerKind::Public => config.service.did.as_str(),
        LabelerKind::Kryphocron => config.kryphocron_labeler.did.as_str(),
    }
}

/// Which of the two labelers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LabelerKind {
    /// The public labeler (`[service]`).
    Public,
    /// The kryphocron twin (`[kryphocron_labeler]`).
    Kryphocron,
}

impl LabelerKind {
    /// The spelling in logs, `service_state` and the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Kryphocron => "kryphocron",
        }
    }
}

/// One labeler identity: its DID and its label key.
#[derive(Debug, Clone)]
pub struct LabelerIdentity {
    /// Which identity of its labeler.
    pub kind: LabelerKind,
    /// Its DID, every one of its labels' `src`.
    pub did: String,
    /// Its label key.
    pub key: Arc<SigningKey>,
    /// Its labeler (`labeler.id`; [`PRIMARY`] for the primary pair).
    pub labeler_id: i64,
    /// The key ring, when `cairn serve` attached one: the
    /// label store signs with the ring's key for this DID and refuses a
    /// write while the ring says it cannot sign.
    pub ring: Option<KeyRing>,
}

impl LabelerIdentity {
    /// The borrowed signer the label store takes.
    pub fn labeler(&self) -> Labeler<'_> {
        Labeler {
            src: &self.did,
            key: &self.key,
            ring: self.ring.as_ref(),
        }
    }

    /// Whether this labeler can sign now: a label write
    /// for it is refused, writing nothing, when it cannot.
    ///
    /// # Errors
    ///
    /// Why it is unable to sign.
    pub fn can_sign(&self) -> Result<(), Blocked> {
        match &self.ring {
            Some(ring) => ring.signer(&self.did).map(|_| ()),
            None => Ok(()),
        }
    }
}

/// A further labeler's identities: its public identity and,
/// for a moderation labeler that has one, its kryphocron twin.
#[derive(Debug, Clone)]
pub struct LabelerPair {
    /// The public identity.
    pub public: LabelerIdentity,
    /// The kryphocron twin, if the labeler has one.
    pub kryphocron: Option<LabelerIdentity>,
}

/// Why an action of a labeler on a subject has no identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// A `tools.kryphocron.*` subject on a labeler with no kryphocron twin (a
    /// labels-only labeler included).
    #[error("this labeler does not moderate kryphocron posts")]
    NoKryphocronTwin,
    /// The labeler's keys are not loaded: it cannot sign now.
    #[error("this labeler cannot sign labels now")]
    Unavailable,
    /// A subject no labeler identity serves (a record in an
    /// Umbrae).
    #[error("this subject is not labeled here")]
    OutOfScope,
}

/// The refusal text of a kryphocron subject on a labeler with no twin.
pub const NO_KRYPHOCRON_TWIN: &str =
    "this labeler does not moderate kryphocron posts; report to another labeler";

/// The refusal text of a subject no labeler identity serves.
pub const OUT_OF_SCOPE: &str = "this subject is not labeled here";

impl RouteError {
    /// The XRPC answer: `400 SubjectOutOfScope` for [`RouteError::NoKryphocronTwin`]
    /// and [`RouteError::OutOfScope`], `503 LabelerKeyUnavailable`
    /// (retryable) for [`RouteError::Unavailable`].
    pub fn to_xrpc(self) -> XrpcError {
        match self {
            Self::NoKryphocronTwin => {
                XrpcError::bad_request("SubjectOutOfScope", NO_KRYPHOCRON_TWIN)
            }
            Self::OutOfScope => XrpcError::bad_request("SubjectOutOfScope", OUT_OF_SCOPE),
            Self::Unavailable => XrpcError::unavailable(
                "LabelerKeyUnavailable",
                "this labeler cannot sign labels now; try again later",
            ),
        }
    }
}

/// One further labeler's identities as [`Labelers::refresh_others`] takes
/// them: its id, its public identity's DID and key, and its twin's.
pub type OtherKeys = (
    i64,
    (String, Arc<SigningKey>),
    Option<(String, Arc<SigningKey>)>,
);

/// Every labeler identity whose key is loaded: the primary pair, and each
/// further labeler's ([`Labelers::with_labeler`]).
///
/// **Live.** The further labelers are a shared slot: every clone sees
/// [`Labelers::refresh_others`], which the key ring calls after each
/// registry reload, so a labeler created while `cairn serve` runs routes
/// without a restart.
#[derive(Debug, Clone)]
pub struct Labelers {
    /// The primary's public identity, cairn's service identity; its key also
    /// signs every outbound service JWT.
    pub public: LabelerIdentity,
    /// The primary's kryphocron twin; it signs labels only.
    pub kryphocron: LabelerIdentity,
    /// Every further labeler, by `labeler.id`.
    others: Live<BTreeMap<i64, LabelerPair>>,
    /// Every Umbrae labeler's Umbrae id, by `labeler.id`: a labeler with no
    /// identity, whose labels are its own records (never routed, signed or
    /// sequenced).
    umbrae: Live<BTreeMap<i64, String>>,
}

impl Labelers {
    /// The primary pair from their DIDs and keys.
    pub fn new(
        public_did: &str,
        public_key: Arc<SigningKey>,
        kryphocron_did: &str,
        private_key: Arc<SigningKey>,
    ) -> Self {
        Self {
            public: LabelerIdentity {
                kind: LabelerKind::Public,
                did: public_did.to_owned(),
                key: public_key,
                labeler_id: PRIMARY,
                ring: None,
            },
            kryphocron: LabelerIdentity {
                kind: LabelerKind::Kryphocron,
                did: kryphocron_did.to_owned(),
                key: private_key,
                labeler_id: PRIMARY,
                ring: None,
            },
            others: Live::new(BTreeMap::new()),
            umbrae: Live::new(BTreeMap::new()),
        }
    }

    /// Labeler `labeler_id`'s Umbrae id, when it is an Umbrae labeler. Always
    /// `None` in a build without Umbrae support, which loads none: such a
    /// labeler then routes nowhere, so nothing is written for it.
    pub fn umbrae_id(&self, labeler_id: i64) -> Option<String> {
        if !crate::model::labeler::umbrae_gate::SUPPORTED {
            return None;
        }
        self.umbrae.get().get(&labeler_id).cloned()
    }

    /// Replace every Umbrae labeler's id, for every clone of these labelers
    /// (the key ring's reload).
    pub fn refresh_umbrae(&self, ids: &[(i64, String)]) {
        self.umbrae.set(Arc::new(ids.iter().cloned().collect()));
    }

    /// These labelers plus the Umbrae labeler `labeler_id` with Umbrae id
    /// `umbrae_id` (a slot of their own: earlier clones do not see it).
    #[must_use]
    pub fn with_umbrae(mut self, labeler_id: i64, umbrae_id: &str) -> Self {
        let mut map = (*self.umbrae.get()).clone();
        map.insert(labeler_id, umbrae_id.to_owned());
        self.umbrae = Live::new(map);
        self
    }

    fn pair(
        &self,
        labeler_id: i64,
        public: (&str, Arc<SigningKey>),
        kryphocron: Option<(&str, Arc<SigningKey>)>,
    ) -> LabelerPair {
        let ring = self.public.ring.clone();
        let identity = |kind, (did, key): (&str, Arc<SigningKey>)| LabelerIdentity {
            kind,
            did: did.to_owned(),
            key,
            labeler_id,
            ring: ring.clone(),
        };
        LabelerPair {
            public: identity(LabelerKind::Public, public),
            kryphocron: kryphocron.map(|p| identity(LabelerKind::Kryphocron, p)),
        }
    }

    /// These labelers plus labeler `labeler_id` (not the primary) with its
    /// public identity and, when given, its kryphocron twin (a slot of their
    /// own: earlier clones do not see it).
    #[must_use]
    pub fn with_labeler(
        mut self,
        labeler_id: i64,
        public: (&str, Arc<SigningKey>),
        kryphocron: Option<(&str, Arc<SigningKey>)>,
    ) -> Self {
        let mut map = (*self.others.get()).clone();
        map.insert(labeler_id, self.pair(labeler_id, public, kryphocron));
        self.others = Live::new(map);
        self
    }

    /// Replace every further labeler, for every clone of these labelers
    /// (the key ring's reload).
    pub fn refresh_others(&self, others: &[OtherKeys]) {
        let map = others
            .iter()
            .map(|(id, (did, key), twin)| {
                (
                    *id,
                    self.pair(
                        *id,
                        (did.as_str(), key.clone()),
                        twin.as_ref().map(|(d, k)| (d.as_str(), k.clone())),
                    ),
                )
            })
            .collect();
        self.others.set(Arc::new(map));
    }

    /// The identity labeler `labeler_id` acts as on the label subject `uri`:
    /// its kryphocron twin for a `tools.kryphocron.*` URI,
    /// its public identity for any other URI and every DID.
    ///
    /// # Errors
    ///
    /// [`RouteError::NoKryphocronTwin`] for a kryphocron subject of a labeler with no
    /// twin; [`RouteError::Unavailable`] for a labeler whose keys are not
    /// loaded; [`RouteError::OutOfScope`] as [`kind_for_uri`].
    pub fn route_uri(&self, labeler_id: i64, uri: &str) -> Result<LabelerIdentity, RouteError> {
        let kind = kind_for_uri(uri)?;
        if labeler_id == PRIMARY {
            return Ok(self.get(kind).clone());
        }
        let others = self.others.get();
        let pair = others.get(&labeler_id).ok_or(RouteError::Unavailable)?;
        match kind {
            LabelerKind::Public => Ok(pair.public.clone()),
            LabelerKind::Kryphocron => pair.kryphocron.clone().ok_or(RouteError::NoKryphocronTwin),
        }
    }

    /// Whether labeler `labeler_id` routes at all (the primary, or a
    /// further labeler whose identities are loaded).
    pub fn has_labeler(&self, labeler_id: i64) -> bool {
        labeler_id == PRIMARY || self.others.get().contains_key(&labeler_id)
    }

    /// [`Labelers::route_uri`] for `subject`.
    ///
    /// # Errors
    ///
    /// As [`Labelers::route_uri`].
    pub fn route(&self, labeler_id: i64, subject: &Subject) -> Result<LabelerIdentity, RouteError> {
        // An Umbrae post, open or closed, never routes to an identity: no
        // labeler identity serves it (and a closed one has no label URI, so
        // it must not fall back to its author's DID).
        if subject.umbrae_uri().is_some() {
            return Err(RouteError::OutOfScope);
        }
        // A chat subject routes as its DID: public.
        let uri = subject
            .label_target()
            .unwrap_or_else(|| subject.did().to_owned());
        self.route_uri(labeler_id, &uri)
    }

    /// Labeler `labeler_id`'s identities, the public one first (empty for a
    /// labeler whose keys are not loaded).
    pub fn labeler_identities(&self, labeler_id: i64) -> Vec<LabelerIdentity> {
        if labeler_id == PRIMARY {
            return vec![self.public.clone(), self.kryphocron.clone()];
        }
        self.others
            .get()
            .get(&labeler_id)
            .map(|p| {
                std::iter::once(p.public.clone())
                    .chain(p.kryphocron.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    }

    /// Every identity, the primary pair first.
    pub fn identities(&self) -> Vec<LabelerIdentity> {
        let mut out = vec![self.public.clone(), self.kryphocron.clone()];
        for p in self.others.get().values() {
            out.push(p.public.clone());
            out.extend(p.kryphocron.clone());
        }
        out
    }

    /// Every identity with `ring` attached, and every
    /// labeler added afterwards too.
    #[must_use]
    pub fn with_ring(mut self, ring: KeyRing) -> Self {
        self.public.ring = Some(ring.clone());
        self.kryphocron.ring = Some(ring.clone());
        let mut map = (*self.others.get()).clone();
        for p in map.values_mut() {
            p.public.ring = Some(ring.clone());
            if let Some(t) = &mut p.kryphocron {
                t.ring = Some(ring.clone());
            }
        }
        self.others = Live::new(map);
        self
    }

    /// The labeler of `kind`.
    pub fn get(&self, kind: LabelerKind) -> &LabelerIdentity {
        match kind {
            LabelerKind::Public => &self.public,
            LabelerKind::Kryphocron => &self.kryphocron,
        }
    }

    /// The labeler of `subject` ([`kind_for_subject`]).
    pub fn for_subject(&self, subject: &Subject) -> &LabelerIdentity {
        self.get(kind_for_subject(subject))
    }

    /// The labeler of the label subject `uri` ([`kind_for_uri`]).
    ///
    /// # Errors
    ///
    /// As [`kind_for_uri`].
    pub fn for_uri(&self, uri: &str) -> Result<&LabelerIdentity, RouteError> {
        Ok(self.get(kind_for_uri(uri)?))
    }

    /// The DID of `uri`'s labeler, for reads of its label rows.
    ///
    /// # Errors
    ///
    /// As [`kind_for_uri`].
    pub fn did_for_uri(&self, uri: &str) -> Result<&str, RouteError> {
        Ok(&self.for_uri(uri)?.did)
    }

    /// The identity whose DID is `did`, if any.
    pub fn by_did(&self, did: &str) -> Option<LabelerIdentity> {
        self.identities().into_iter().find(|l| l.did == did)
    }
}

/// What the recorded labeler DIDs say about this start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedDids {
    /// None were recorded: these are now.
    Recorded,
    /// The recorded DIDs are the configured ones.
    Match,
    /// The recorded DIDs differ (or are swapped): the start is refused.
    Changed {
        /// The recorded public DID.
        public: String,
        /// The recorded kryphocron DID.
        kryphocron: String,
    },
}

/// Record both labelers' DIDs on the first start, or compare them with
/// what was recorded. Run under the instance lock, before anything
/// is served.
///
/// # Errors
///
/// A database error, or a recorded value that is not the expected shape.
pub async fn check_recorded_dids(
    pool: &PgPool,
    public_did: &str,
    kryphocron_did: &str,
) -> Result<RecordedDids, sqlx::Error> {
    let value = serde_json::json!({ "public": public_did, "kryphocron": kryphocron_did });
    let inserted = sqlx::query(
        "INSERT INTO service_state (key, value, updated_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(LABELER_DIDS_KEY)
    .bind(&value)
    .execute(pool)
    .await?
    .rows_affected();
    if inserted == 1 {
        return Ok(RecordedDids::Recorded);
    }
    let recorded: serde_json::Value =
        sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
            .bind(LABELER_DIDS_KEY)
            .fetch_one(pool)
            .await?;
    if recorded == value {
        return Ok(RecordedDids::Match);
    }
    let field = |k: &str| {
        recorded
            .get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    Ok(RecordedDids::Changed {
        public: field("public"),
        kryphocron: field("kryphocron"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[crate::testing::cairn_test]
    async fn recorded_once_then_compared(pool: PgPool) {
        let (a, b) = (
            "did:web:mod.example",
            "did:web:labels-kryphocron.mod.example",
        );
        assert_eq!(
            check_recorded_dids(&pool, a, b).await.unwrap(),
            RecordedDids::Recorded
        );
        assert_eq!(
            check_recorded_dids(&pool, a, b).await.unwrap(),
            RecordedDids::Match
        );
        let swapped = check_recorded_dids(&pool, b, a).await.unwrap();
        assert_eq!(
            swapped,
            RecordedDids::Changed {
                public: a.into(),
                kryphocron: b.into()
            }
        );
        let changed = check_recorded_dids(&pool, a, "did:web:other.example")
            .await
            .unwrap();
        assert!(matches!(changed, RecordedDids::Changed { .. }));
        // Nothing was overwritten.
        let v: serde_json::Value =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = 'labeler_dids'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(v, serde_json::json!({ "public": a, "kryphocron": b }));
    }

    /// Routing: by subject, never by value; blobs never; an account
    /// is public whatever posts its action concerns.
    #[test]
    fn routing_by_subject() {
        let did = "did:plc:authorzaaaaaaaaaaaaaaaaa";
        let kryphocron =
            Subject::record(&format!("at://{did}/tools.kryphocron.feed.postPrivate/3k")).unwrap();
        let public = Subject::record(&format!("at://{did}/app.bsky.feed.post/3k")).unwrap();
        let account = Subject::account(did).unwrap();
        assert_eq!(kind_for_subject(&kryphocron), LabelerKind::Kryphocron);
        assert_eq!(kind_for_subject(&public), LabelerKind::Public);
        assert_eq!(kind_for_subject(&account), LabelerKind::Public);
        for s in [&kryphocron, &public, &account] {
            assert_eq!(
                kind_for_uri(&s.label_target().unwrap()),
                Ok(kind_for_subject(s))
            );
        }
        // Any tools.kryphocron.* collection, as prism binds it; nothing else.
        assert_eq!(
            kind_for_uri("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.graph.other/x"),
            Ok(LabelerKind::Kryphocron)
        );
        for uri in [
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.actor.profile/self",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocronx.feed.post/x",
            "at://tools.kryphocron.feed.postPrivate",
            "tools.kryphocron.feed.postPrivate",
        ] {
            assert_eq!(kind_for_uri(uri), Ok(LabelerKind::Public), "{uri}");
        }
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k);
        assert_eq!(l.for_subject(&kryphocron).did, "did:web:b");
        assert_eq!(
            l.did_for_uri(&public.label_target().unwrap()),
            Ok("did:web:a")
        );
        assert_eq!(l.did_for_uri(did), Ok("did:web:a"));
    }

    /// A record in an Umbrae is refused by every routing
    /// function, on every labeler, rather than routed to a public identity.
    #[test]
    fn space_uris_route_nowhere() {
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k.clone())
            .with_labeler(2, ("did:web:c", k.clone()), Some(("did:web:d", k.clone())))
            .with_labeler(3, ("did:web:e", k), None);
        for uri in [
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/space/did:plc:ownerzaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/space/x",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/space",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/space?x=1",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/space#frag",
            "at:space/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3k/did:plc:ownerzaaaaaaaaaaaaaaaaaa/tools.umbrae.post/3k",
            "at:space/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/x",
            "at:space",
            "AT:SPACE/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.umbrae.space/3k",
        ] {
            assert_eq!(kind_for_uri(uri), Err(RouteError::OutOfScope), "{uri}");
            assert_eq!(l.for_uri(uri).unwrap_err(), RouteError::OutOfScope);
            assert_eq!(l.did_for_uri(uri).unwrap_err(), RouteError::OutOfScope);
            for labeler in [PRIMARY, 2, 3] {
                assert_eq!(
                    l.route_uri(labeler, uri).unwrap_err(),
                    RouteError::OutOfScope,
                    "{uri} on {labeler}"
                );
            }
        }
        // Only the first path segment counts.
        for uri in [
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/space",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/spaces/x",
            "at://space/app.bsky.feed.post/x",
        ] {
            assert_eq!(kind_for_uri(uri), Ok(LabelerKind::Public), "{uri}");
        }
        let e = RouteError::OutOfScope.to_xrpc();
        assert_eq!(e.status().as_u16(), 400);
        assert_eq!(e.body().error, "SubjectOutOfScope");
    }

    /// (labeler, subject) → identity. The primary routes
    /// exactly as before; a labeler with a twin routes kryphocron posts to it;
    /// one with no twin is refused them `400 SubjectOutOfScope`; a labeler
    /// whose keys are not loaded is `503 LabelerKeyUnavailable`.
    #[test]
    fn routing_per_labeler() {
        let did = "did:plc:authorzaaaaaaaaaaaaaaaaa";
        let kryphocron =
            Subject::record(&format!("at://{did}/tools.kryphocron.feed.postPrivate/3k")).unwrap();
        let public = Subject::record(&format!("at://{did}/app.bsky.feed.post/3k")).unwrap();
        let account = Subject::account(did).unwrap();
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k.clone())
            .with_labeler(2, ("did:web:c", k.clone()), Some(("did:web:d", k.clone())))
            .with_labeler(3, ("did:web:e", k.clone()), None);
        // The primary, as `for_subject`.
        for s in [&kryphocron, &public, &account] {
            assert_eq!(l.route(PRIMARY, s).unwrap().did, l.for_subject(s).did);
        }
        assert_eq!(l.route(2, &kryphocron).unwrap().did, "did:web:d");
        assert_eq!(l.route(2, &public).unwrap().did, "did:web:c");
        assert_eq!(l.route(2, &account).unwrap().did, "did:web:c");
        assert_eq!(l.route(2, &kryphocron).unwrap().labeler_id, 2);
        assert_eq!(
            l.route(3, &kryphocron).unwrap_err(),
            RouteError::NoKryphocronTwin
        );
        assert_eq!(l.route(3, &account).unwrap().did, "did:web:e");
        assert_eq!(l.route(4, &account).unwrap_err(), RouteError::Unavailable);
        let e = RouteError::NoKryphocronTwin.to_xrpc();
        assert_eq!(e.body().error, "SubjectOutOfScope");
        assert_eq!(e.body().message.as_deref(), Some(NO_KRYPHOCRON_TWIN));
        assert_eq!(
            RouteError::Unavailable.to_xrpc().body().error,
            "LabelerKeyUnavailable"
        );
        assert_eq!(
            l.labeler_identities(2)
                .iter()
                .map(|i| i.did.as_str())
                .collect::<Vec<_>>(),
            ["did:web:c", "did:web:d"]
        );
        assert_eq!(l.labeler_identities(3).len(), 1);
        assert!(l.labeler_identities(9).is_empty());
        assert_eq!(l.identities().len(), 5);
        assert_eq!(l.by_did("did:web:d").unwrap().labeler_id, 2);
    }

    /// A labeler created while serving routes without a
    /// restart: every clone sees [`Labelers::refresh_others`].
    #[test]
    fn refreshed_labelers_route_in_every_clone() {
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k.clone());
        let held = l.clone();
        let account = Subject::account("did:plc:authorzaaaaaaaaaaaaaaaaa").unwrap();
        assert_eq!(
            held.route(7, &account).unwrap_err(),
            RouteError::Unavailable
        );
        l.refresh_others(&[(7, ("did:web:new".into(), k.clone()), None)]);
        assert_eq!(held.route(7, &account).unwrap().did, "did:web:new");
        assert!(held.has_labeler(7));
        let kryphocron = Subject::record(
            "at://did:plc:authorzaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k",
        )
        .unwrap();
        assert_eq!(
            held.route(7, &kryphocron).unwrap_err(),
            RouteError::NoKryphocronTwin
        );
        l.refresh_others(&[]);
        assert!(!held.has_labeler(7));
    }

    #[test]
    fn by_did_and_get() {
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k);
        assert_eq!(l.by_did("did:web:b").unwrap().kind, LabelerKind::Kryphocron);
        assert_eq!(l.get(LabelerKind::Public).did, "did:web:a");
        assert!(l.by_did("did:web:c").is_none());
        assert_eq!(l.public.labeler().src, "did:web:a");
    }
}
