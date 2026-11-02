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

use std::sync::Arc;

use sqlx::PgPool;

use super::store::Labeler;
use crate::auth::key::SigningKey;
use crate::config::Config;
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

/// One labeler: its DID and its label key.
#[derive(Debug, Clone)]
pub struct LabelerIdentity {
    /// Which labeler.
    pub kind: LabelerKind,
    /// Its DID, every one of its labels' `src`.
    pub did: String,
    /// Its label key.
    pub key: Arc<SigningKey>,
}

impl LabelerIdentity {
    /// The borrowed signer the label store takes.
    pub fn labeler(&self) -> Labeler<'_> {
        Labeler {
            src: &self.did,
            key: &self.key,
        }
    }
}

/// Both labelers.
#[derive(Debug, Clone)]
pub struct Labelers {
    /// The public labeler; its key also signs every outbound service JWT
    ///.
    pub public: LabelerIdentity,
    /// The private labeler; it signs labels only.
    pub private: LabelerIdentity,
}

impl Labelers {
    /// The two labelers from their DIDs and keys.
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
            },
            private: LabelerIdentity {
                kind: LabelerKind::Private,
                did: private_did.to_owned(),
                key: private_key,
            },
        }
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

    /// The labeler whose DID is `did`, if either.
    pub fn by_did(&self, did: &str) -> Option<&LabelerIdentity> {
        [&self.public, &self.private]
            .into_iter()
            .find(|l| l.did == did)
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
