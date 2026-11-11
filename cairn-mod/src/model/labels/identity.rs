//! The two labeler identities.
//!
//! One `cairn serve` is two labelers, each with its own DID and label key:
//! the **public** labeler (`[service]`, also cairn's service identity) and
//! the **private** labeler (`[private_labeler]`, the labels on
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
//! `tools.kryphocron.*` record goes to the labeler's private twin, anything
//! else (every DID included) to its public identity; a labeler with no twin
//! is refused a private subject before any read or lock
//! ([`RouteError::NoTwin`], `400 SubjectOutOfScope`).

use std::collections::BTreeMap;
use std::sync::Arc;

use sqlx::PgPool;

use super::store::Labeler;
use crate::auth::key::SigningKey;
use crate::config::Config;
use crate::error::XrpcError;
use crate::model::labeler::PRIMARY;
use crate::model::labeler::keyring::{Blocked, KeyRing};
use crate::model::subject::Subject;

/// The `service_state` key holding both labelers' DIDs.
pub const LABELER_DIDS_KEY: &str = "labeler_dids";

/// The collection prefix whose records the private labeler labels (;
/// exactly prism's source binding,).
pub const PRIVATE_COLLECTION_PREFIX: &str = "tools.kryphocron.";

/// The labeler of a subject: a record whose collection
/// starts with `tools.kryphocron.` goes to the private labeler; any other
/// record and every account (DID) to the public one. By subject, never by
/// value.
pub fn kind_for_subject(subject: &Subject) -> LabelerKind {
    match subject.record_path() {
        Some(r) if r.collection().starts_with(PRIVATE_COLLECTION_PREFIX) => LabelerKind::Private,
        _ => LabelerKind::Public,
    }
}

/// The labeler of a label subject string: an `at://<did>/<collection>/…`
/// URI routes by its collection as [`kind_for_subject`] does; a DID (or
/// anything else) is public.
pub fn kind_for_uri(uri: &str) -> LabelerKind {
    let collection = uri
        .strip_prefix("at://")
        .and_then(|rest| rest.split('/').nth(1));
    match collection {
        Some(c) if c.starts_with(PRIVATE_COLLECTION_PREFIX) => LabelerKind::Private,
        _ => LabelerKind::Public,
    }
}

/// The configured DID of the labeler of `kind` (for readers that hold the
/// configuration but no keys).
pub fn labeler_did(config: &Config, kind: LabelerKind) -> &str {
    match kind {
        LabelerKind::Public => config.service.did.as_str(),
        LabelerKind::Private => config.private_labeler.did.as_str(),
    }
}

/// Which of the two labelers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LabelerKind {
    /// The public labeler (`[service]`).
    Public,
    /// The private labeler (`[private_labeler]`).
    Private,
}

impl LabelerKind {
    /// The spelling in logs, `service_state` and the UI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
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
/// for a moderation labeler that has one, its private twin.
#[derive(Debug, Clone)]
pub struct LabelerPair {
    /// The public identity.
    pub public: LabelerIdentity,
    /// The private twin, if the labeler has one.
    pub private: Option<LabelerIdentity>,
}

/// Why an action of a labeler on a subject has no identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// A `tools.kryphocron.*` subject on a labeler with no private twin (a
    /// labels-only labeler included).
    #[error("this labeler does not moderate private posts")]
    NoTwin,
    /// The labeler's keys are not loaded: it cannot sign now.
    #[error("this labeler cannot sign labels now")]
    Unavailable,
}

/// The refusal text of a private subject on a labeler with no twin
///.
pub const NO_TWIN: &str = "this labeler does not moderate private posts; report to another labeler";

impl RouteError {
    /// The XRPC answer: `400 SubjectOutOfScope` for [`RouteError::NoTwin`],
    /// `503 LabelerKeyUnavailable` (retryable) for
    /// [`RouteError::Unavailable`].
    pub fn to_xrpc(self) -> XrpcError {
        match self {
            Self::NoTwin => XrpcError::bad_request("SubjectOutOfScope", NO_TWIN),
            Self::Unavailable => XrpcError::unavailable(
                "LabelerKeyUnavailable",
                "this labeler cannot sign labels now; try again later",
            ),
        }
    }
}

/// Every labeler identity whose key is loaded: the primary pair, and each
/// further labeler's ([`Labelers::with_labeler`]).
#[derive(Debug, Clone)]
pub struct Labelers {
    /// The primary's public identity, cairn's service identity; its key also
    /// signs every outbound service JWT.
    pub public: LabelerIdentity,
    /// The primary's private twin; it signs labels only.
    pub private: LabelerIdentity,
    /// Every further labeler, by `labeler.id`.
    others: Arc<BTreeMap<i64, LabelerPair>>,
}

impl Labelers {
    /// The primary pair from their DIDs and keys.
    pub fn new(
        public_did: &str,
        public_key: Arc<SigningKey>,
        private_did: &str,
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
            private: LabelerIdentity {
                kind: LabelerKind::Private,
                did: private_did.to_owned(),
                key: private_key,
                labeler_id: PRIMARY,
                ring: None,
            },
            others: Arc::default(),
        }
    }

    /// These labelers plus labeler `labeler_id` (not the primary) with its
    /// public identity and, when given, its private twin.
    pub fn with_labeler(
        mut self,
        labeler_id: i64,
        public: (&str, Arc<SigningKey>),
        private: Option<(&str, Arc<SigningKey>)>,
    ) -> Self {
        let ring = self.public.ring.clone();
        let identity = |kind, (did, key): (&str, Arc<SigningKey>)| LabelerIdentity {
            kind,
            did: did.to_owned(),
            key,
            labeler_id,
            ring: ring.clone(),
        };
        Arc::make_mut(&mut self.others).insert(
            labeler_id,
            LabelerPair {
                public: identity(LabelerKind::Public, public),
                private: private.map(|p| identity(LabelerKind::Private, p)),
            },
        );
        self
    }

    /// The identity labeler `labeler_id` acts as on the label subject `uri`
    ///: its private twin for a `tools.kryphocron.*` URI,
    /// its public identity for any other URI and every DID.
    ///
    /// # Errors
    ///
    /// [`RouteError::NoTwin`] for a private subject of a labeler with no
    /// twin; [`RouteError::Unavailable`] for a labeler whose keys are not
    /// loaded.
    pub fn route_uri(&self, labeler_id: i64, uri: &str) -> Result<&LabelerIdentity, RouteError> {
        let kind = kind_for_uri(uri);
        if labeler_id == PRIMARY {
            return Ok(self.get(kind));
        }
        let pair = self
            .others
            .get(&labeler_id)
            .ok_or(RouteError::Unavailable)?;
        match kind {
            LabelerKind::Public => Ok(&pair.public),
            LabelerKind::Private => pair.private.as_ref().ok_or(RouteError::NoTwin),
        }
    }

    /// [`Labelers::route_uri`] for `subject`.
    ///
    /// # Errors
    ///
    /// As [`Labelers::route_uri`].
    pub fn route(
        &self,
        labeler_id: i64,
        subject: &Subject,
    ) -> Result<&LabelerIdentity, RouteError> {
        self.route_uri(labeler_id, &subject.label_uri())
    }

    /// Labeler `labeler_id`'s identities, the public one first (empty for a
    /// labeler whose keys are not loaded).
    pub fn labeler_identities(&self, labeler_id: i64) -> Vec<&LabelerIdentity> {
        if labeler_id == PRIMARY {
            return vec![&self.public, &self.private];
        }
        self.others
            .get(&labeler_id)
            .map(|p| {
                std::iter::once(&p.public)
                    .chain(p.private.as_ref())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    }

    /// Every identity, the primary pair first.
    pub fn identities(&self) -> Vec<&LabelerIdentity> {
        let mut out = vec![&self.public, &self.private];
        for p in self.others.values() {
            out.push(&p.public);
            out.extend(p.private.as_ref());
        }
        out
    }

    /// Every identity with `ring` attached, and every
    /// labeler added afterwards too.
    #[must_use]
    pub fn with_ring(mut self, ring: KeyRing) -> Self {
        self.public.ring = Some(ring.clone());
        self.private.ring = Some(ring.clone());
        for p in Arc::make_mut(&mut self.others).values_mut() {
            p.public.ring = Some(ring.clone());
            if let Some(t) = &mut p.private {
                t.ring = Some(ring.clone());
            }
        }
        self
    }

    /// The labeler of `kind`.
    pub fn get(&self, kind: LabelerKind) -> &LabelerIdentity {
        match kind {
            LabelerKind::Public => &self.public,
            LabelerKind::Private => &self.private,
        }
    }

    /// The labeler of `subject` ([`kind_for_subject`]).
    pub fn for_subject(&self, subject: &Subject) -> &LabelerIdentity {
        self.get(kind_for_subject(subject))
    }

    /// The labeler of the label subject `uri` ([`kind_for_uri`]).
    pub fn for_uri(&self, uri: &str) -> &LabelerIdentity {
        self.get(kind_for_uri(uri))
    }

    /// The DID of `uri`'s labeler, for reads of its label rows.
    pub fn did_for_uri(&self, uri: &str) -> &str {
        &self.for_uri(uri).did
    }

    /// The identity whose DID is `did`, if any.
    pub fn by_did(&self, did: &str) -> Option<&LabelerIdentity> {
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
        /// The recorded private DID.
        private: String,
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
    private_did: &str,
) -> Result<RecordedDids, sqlx::Error> {
    let value = serde_json::json!({ "public": public_did, "private": private_did });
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
        private: field("private"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test]
    async fn recorded_once_then_compared(pool: PgPool) {
        let (a, b) = ("did:web:mod.example", "did:web:labels-private.mod.example");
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
                private: b.into()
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
        assert_eq!(v, serde_json::json!({ "public": a, "private": b }));
    }

    ///: by subject, never by value; blobs never; an account
    /// is public whatever posts its action concerns.
    #[test]
    fn routing_by_subject() {
        let did = "did:plc:author";
        let private =
            Subject::record(&format!("at://{did}/tools.kryphocron.feed.postPrivate/3k")).unwrap();
        let public = Subject::record(&format!("at://{did}/app.bsky.feed.post/3k")).unwrap();
        let account = Subject::account(did).unwrap();
        assert_eq!(kind_for_subject(&private), LabelerKind::Private);
        assert_eq!(kind_for_subject(&public), LabelerKind::Public);
        assert_eq!(kind_for_subject(&account), LabelerKind::Public);
        for s in [&private, &public, &account] {
            assert_eq!(kind_for_uri(&s.label_uri()), kind_for_subject(s));
        }
        // Any tools.kryphocron.* collection, as prism binds it; nothing else.
        assert_eq!(
            kind_for_uri("at://did:plc:a/tools.kryphocron.graph.other/x"),
            LabelerKind::Private
        );
        for uri in [
            "did:plc:a",
            "at://did:plc:a",
            "at://did:plc:a/app.bsky.actor.profile/self",
            "at://did:plc:a/tools.kryphocronx.feed.post/x",
            "at://tools.kryphocron.feed.postPrivate",
            "tools.kryphocron.feed.postPrivate",
        ] {
            assert_eq!(kind_for_uri(uri), LabelerKind::Public, "{uri}");
        }
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k);
        assert_eq!(l.for_subject(&private).did, "did:web:b");
        assert_eq!(l.did_for_uri(&public.label_uri()), "did:web:a");
        assert_eq!(l.did_for_uri(did), "did:web:a");
    }

    /// : (labeler, subject) → identity. The primary routes
    /// exactly as before; a labeler with a twin routes private posts to it;
    /// one with no twin is refused them `400 SubjectOutOfScope`; a labeler
    /// whose keys are not loaded is `503 LabelerKeyUnavailable`.
    #[test]
    fn routing_per_labeler() {
        let did = "did:plc:author";
        let private =
            Subject::record(&format!("at://{did}/tools.kryphocron.feed.postPrivate/3k")).unwrap();
        let public = Subject::record(&format!("at://{did}/app.bsky.feed.post/3k")).unwrap();
        let account = Subject::account(did).unwrap();
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k.clone())
            .with_labeler(2, ("did:web:c", k.clone()), Some(("did:web:d", k.clone())))
            .with_labeler(3, ("did:web:e", k.clone()), None);
        // The primary, as `for_subject`.
        for s in [&private, &public, &account] {
            assert_eq!(l.route(PRIMARY, s).unwrap().did, l.for_subject(s).did);
        }
        assert_eq!(l.route(2, &private).unwrap().did, "did:web:d");
        assert_eq!(l.route(2, &public).unwrap().did, "did:web:c");
        assert_eq!(l.route(2, &account).unwrap().did, "did:web:c");
        assert_eq!(l.route(2, &private).unwrap().labeler_id, 2);
        assert_eq!(l.route(3, &private).unwrap_err(), RouteError::NoTwin);
        assert_eq!(l.route(3, &account).unwrap().did, "did:web:e");
        assert_eq!(l.route(4, &account).unwrap_err(), RouteError::Unavailable);
        let e = RouteError::NoTwin.to_xrpc();
        assert_eq!(e.body().error, "SubjectOutOfScope");
        assert_eq!(e.body().message.as_deref(), Some(NO_TWIN));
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

    #[test]
    fn by_did_and_get() {
        let k = Arc::new(SigningKey::from_bytes([1; 32]));
        let l = Labelers::new("did:web:a", k.clone(), "did:web:b", k);
        assert_eq!(l.by_did("did:web:b").unwrap().kind, LabelerKind::Private);
        assert_eq!(l.get(LabelerKind::Public).did, "did:web:a");
        assert!(l.by_did("did:web:c").is_none());
        assert_eq!(l.public.labeler().src, "did:web:a");
    }
}
