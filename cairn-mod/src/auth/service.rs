//! Inbound service-auth verification (; port of legacy
//! `auth/{mod,did,cache}.rs`, with the `aud` fragment form added).
//!
//! A request arriving through a PDS proxy carries `Authorization: Bearer
//! <jwt>`. It is accepted only when, in this order:
//!
//! 1. it parses, with `alg` `ES256K` or `ES256`;
//! 2. `iss` is a bare DID whose document (5-minute cache) has an `#atproto`
//!    key of the same algorithm, and the signature verifies against it
//!    (low-S only). A failure against a cached document re-resolves once,
//!    fresh, so a rotated key is picked up;
//! 3. `exp` is in the future, with at most [`SKEW`] of tolerance, and `iat`
//!    is not more than [`SKEW`] ahead;
//! 4. `lxm` equals the method's NSID (a missing `lxm` fails step 1);
//! 5. `aud` is cairn's service DID or `<service DID>#atproto_labeler`. Which
//!    form was sent is logged (`event = "service_jwt_aud_form"`): verification
//!    confirms which one PDSes send;
//! 6. `(iss, jti)` has not been seen before: it is remembered until `exp`
//!    plus [`SKEW`], the whole time the token could be accepted.
//!
//! **Replay cache in memory.** leaves `jti_seen` open; with one instance
//! an in-memory cache is enough. A restart forgets it, which reopens a
//! token for at most its remaining lifetime (PDS tokens live about a
//! minute).
//!
//! Every failure answers the caller the same `401 AuthenticationRequired`;
//! the cause is only logged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, TimeDelta, Utc};
use proto_blue::crypto::{
    K256Keypair, P256Keypair, Verifier as _, k256_compress_pubkey, p256_compress_pubkey,
    parse_multikey,
};

use super::jwt::{self, ParseError, Parsed};
use crate::clients::did::{DidDocument, DidResolver, Freshness};
use crate::clock::Clock;
use crate::error::XrpcError;

/// The tolerance on `exp` and `iat`.
pub const SKEW: TimeDelta = TimeDelta::seconds(60);

/// The most `(iss, jti)` pairs remembered at once.
pub const REPLAY_CAPACITY: usize = 100_000;

/// The verification-method id of a user's signing key.
const REPO_KEY: &str = "atproto";

/// Which accepted `aud` form a token carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudForm {
    /// The bare service DID (what Ozone accepts).
    Bare,
    /// `<service DID>#atproto_labeler` (cairn's deliberate widening).
    Labeler,
}

impl AudForm {
    /// The log spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bare => "bare",
            Self::Labeler => "labeler",
        }
    }
}

/// A verified caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The issuer DID.
    pub iss: String,
    /// The `aud` form the token used.
    pub aud_form: AudForm,
}

/// Why a token was refused (logged only; the caller sees one answer).
#[derive(Debug, thiserror::Error)]
pub enum AuthFailure {
    /// No `Authorization: Bearer` header.
    #[error("no bearer token")]
    Missing,
    /// The token does not parse.
    #[error("token does not parse: {0}")]
    Parse(#[from] ParseError),
    /// An algorithm other than ES256K or ES256.
    #[error("algorithm not allowed")]
    Alg,
    /// `iss` is not a bare DID.
    #[error("iss is not a DID")]
    Iss,
    /// The issuer's DID document could not be resolved.
    #[error("issuer cannot be resolved")]
    Resolve,
    /// The document has no usable `#atproto` key of the token's algorithm.
    #[error("no matching #atproto key")]
    Key,
    /// The signature does not verify.
    #[error("bad signature")]
    Signature,
    /// `exp` passed (beyond the skew).
    #[error("expired")]
    Expired,
    /// `iat` is too far ahead.
    #[error("issued in the future")]
    IssuedInFuture,
    /// `lxm` is not the method.
    #[error("lxm does not match the method")]
    Lxm,
    /// `aud` is not cairn.
    #[error("aud is not this service")]
    Aud,
    /// `(iss, jti)` was seen before.
    #[error("replayed token")]
    Replay,
}

impl AuthFailure {
    /// The answer every failure gets.
    pub fn to_xrpc(&self) -> XrpcError {
        XrpcError::authentication_required()
    }
}

/// The `(iss, jti)` replay cache: each pair until its expiry.
#[derive(Debug)]
pub struct ReplayCache {
    seen: Mutex<HashMap<(String, String), DateTime<Utc>>>,
    capacity: usize,
}

impl ReplayCache {
    /// An empty cache holding at most `capacity` live pairs.
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    /// Record `(iss, jti)` until `until`, or refuse it as a replay when a live
    /// entry exists. Check and insert are one locked step, so two concurrent
    /// uses of one token cannot both pass.
    pub fn check_and_record(
        &self,
        iss: &str,
        jti: &str,
        until: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (iss.to_owned(), jti.to_owned());
        if seen.get(&key).is_some_and(|&exp| exp > now) {
            return false;
        }
        if seen.len() >= self.capacity {
            seen.retain(|_, exp| *exp > now);
            if seen.len() >= self.capacity
                && let Some(soonest) = seen
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| k.clone())
            {
                // Bounded memory: the pair closest to expiry loses its
                // protection first.
                seen.remove(&soonest);
            }
        }
        seen.insert(key, until);
        true
    }
}

/// The inbound verifier. Cheap to share behind an `Arc`.
#[derive(Debug)]
pub struct ServiceAuth {
    service_did: String,
    resolver: DidResolver,
    replay: ReplayCache,
    clock: Arc<dyn Clock>,
}

impl ServiceAuth {
    /// A verifier for tokens addressed to `service_did`.
    pub fn new(service_did: &str, resolver: DidResolver, clock: Arc<dyn Clock>) -> Self {
        Self {
            service_did: service_did.to_owned(),
            resolver,
            replay: ReplayCache::new(REPLAY_CAPACITY),
            clock,
        }
    }

    /// The DID resolver (and its cache) the verifier reads issuers with;
    /// the compat reads resolve identities through it too.
    pub fn resolver(&self) -> &DidResolver {
        &self.resolver
    }

    /// Verify an `Authorization` header value for method `nsid`.
    ///
    /// # Errors
    ///
    /// Any [`AuthFailure`].
    pub async fn verify_header(
        &self,
        authorization: Option<&str>,
        nsid: &str,
    ) -> Result<Verified, AuthFailure> {
        let token = authorization
            .and_then(|h| {
                let (scheme, rest) = h.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
            })
            .filter(|t| !t.is_empty())
            .ok_or(AuthFailure::Missing)?;
        self.verify(token, nsid).await
    }

    /// Verify `token` for method `nsid` (see the module docs for the order).
    ///
    /// # Errors
    ///
    /// Any [`AuthFailure`].
    pub async fn verify(&self, token: &str, nsid: &str) -> Result<Verified, AuthFailure> {
        let result = self.verify_inner(token, nsid).await;
        match &result {
            Ok(v) => tracing::info!(
                event = "service_jwt_aud_form",
                aud_form = v.aud_form.as_str(),
                lxm = nsid,
                iss = %v.iss
            ),
            Err(e) => tracing::info!(event = "service_jwt_refused", lxm = nsid, reason = %e),
        }
        result
    }

    async fn verify_inner(&self, token: &str, nsid: &str) -> Result<Verified, AuthFailure> {
        let parsed = jwt::parse(token)?;
        if !matches!(parsed.header.alg.as_str(), "ES256K" | "ES256") {
            return Err(AuthFailure::Alg);
        }
        let iss = parsed.claims.iss.clone();
        if iss.contains('#') || proto_blue::syntax::Did::new(&iss).is_err() {
            return Err(AuthFailure::Iss);
        }

        let doc = self
            .resolver
            .resolve(&iss, Freshness::Cached)
            .await
            .map_err(|_| AuthFailure::Resolve)?;
        if let Err(first) = check_signature(&doc, &parsed) {
            // A rotated key: try once more against a fresh document.
            let fresh = self
                .resolver
                .resolve(&iss, Freshness::Fresh)
                .await
                .map_err(|_| first)?;
            check_signature(&fresh, &parsed)?;
        }

        let now = self.clock.now();
        let exp = DateTime::from_timestamp(parsed.claims.exp, 0).ok_or(AuthFailure::Expired)?;
        if exp + SKEW <= now {
            return Err(AuthFailure::Expired);
        }
        let iat =
            DateTime::from_timestamp(parsed.claims.iat, 0).ok_or(AuthFailure::IssuedInFuture)?;
        if iat > now + SKEW {
            return Err(AuthFailure::IssuedInFuture);
        }
        if parsed.claims.lxm != nsid {
            return Err(AuthFailure::Lxm);
        }
        let aud_form = if parsed.claims.aud == self.service_did {
            AudForm::Bare
        } else if parsed
            .claims
            .aud
            .strip_prefix(self.service_did.as_str())
            .is_some_and(|rest| rest == "#atproto_labeler")
        {
            AudForm::Labeler
        } else {
            return Err(AuthFailure::Aud);
        };
        if !self
            .replay
            .check_and_record(&iss, &parsed.claims.jti, exp + SKEW, now)
        {
            return Err(AuthFailure::Replay);
        }
        Ok(Verified { iss, aud_form })
    }
}

fn check_signature(doc: &DidDocument, parsed: &Parsed) -> Result<(), AuthFailure> {
    let multibase = doc.verification_key(REPO_KEY).ok_or(AuthFailure::Key)?;
    let key = parse_multikey(multibase).map_err(|_| AuthFailure::Key)?;
    if key.jwt_alg != parsed.header.alg {
        return Err(AuthFailure::Key);
    }
    let ok = match key.jwt_alg.as_str() {
        "ES256K" => {
            let c = k256_compress_pubkey(&key.key_bytes).map_err(|_| AuthFailure::Key)?;
            K256Keypair::verifier_from_compressed(&c)
                .map_err(|_| AuthFailure::Key)?
                .verify(&parsed.signing_input, &parsed.signature)
        }
        "ES256" => {
            let c = p256_compress_pubkey(&key.key_bytes).map_err(|_| AuthFailure::Key)?;
            P256Keypair::verifier_from_compressed(&c)
                .map_err(|_| AuthFailure::Key)?
                .verify(&parsed.signing_input, &parsed.signature)
        }
        _ => return Err(AuthFailure::Key),
    };
    match ok {
        Ok(true) => Ok(()),
        _ => Err(AuthFailure::Signature),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use proto_blue::crypto::{Keypair, Signer, format_multikey};
    use url::Url;

    use super::*;
    use crate::auth::jwt::{Claims, Header};
    use crate::clients::http::{FetchPolicy, HttpClient};
    use crate::clock::ManualClock;
    use crate::testing::{Reply, StubServer};

    pub(crate) const SERVICE: &str = "did:web:mod.example";
    const NSID: &str = "tools.ozone.moderation.emitEvent";

    /// A test issuer: a keypair and the DID document the stub serves.
    pub(crate) struct Issuer {
        pub(crate) did: String,
        signer: Box<dyn Signer>,
        alg: &'static str,
    }

    impl Issuer {
        pub(crate) fn k256(did: &str) -> (Self, String) {
            let kp = K256Keypair::generate();
            let mb = format_multikey("ES256K", &kp.public_key_compressed());
            (
                Self {
                    did: did.into(),
                    signer: Box::new(kp),
                    alg: "ES256K",
                },
                mb,
            )
        }

        fn p256(did: &str) -> (Self, String) {
            let kp = P256Keypair::generate();
            let mb = format_multikey("ES256", &kp.public_key_compressed());
            (
                Self {
                    did: did.into(),
                    signer: Box::new(kp),
                    alg: "ES256",
                },
                mb,
            )
        }

        pub(crate) fn token(&self, edit: impl FnOnce(&mut Header, &mut Claims)) -> String {
            let now = Utc::now().timestamp();
            let mut header = Header {
                alg: self.alg.into(),
                typ: Some("JWT".into()),
            };
            let mut claims = Claims {
                iss: self.did.clone(),
                aud: SERVICE.into(),
                exp: now + 60,
                iat: now,
                jti: hex::encode(proto_blue::crypto::random_bytes(16)),
                lxm: NSID.into(),
            };
            edit(&mut header, &mut claims);
            jwt::assemble(&header, &claims, |input| self.signer.sign(input).unwrap())
        }
    }

    pub(crate) fn doc(did: &str, multibase: &str) -> serde_json::Value {
        serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#atproto"), "type": "Multikey",
                "controller": did, "publicKeyMultibase": multibase
            }]
        })
    }

    pub(crate) async fn verifier(clock: ManualClock) -> (StubServer, ServiceAuth) {
        let stub = StubServer::start().await;
        let resolver = DidResolver::with(
            HttpClient::with_policy(FetchPolicy {
                allow_http: true,
                allow_private: true,
            }),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        (stub, ServiceAuth::new(SERVICE, resolver, Arc::new(clock)))
    }

    async fn setup() -> (StubServer, ServiceAuth, Issuer, ManualClock) {
        let clock = ManualClock::at(Utc::now());
        let (stub, auth) = verifier(clock.clone()).await;
        let (issuer, mb) = Issuer::k256("did:plc:alice");
        stub.script(
            "GET",
            "/did:plc:alice",
            [Reply::json(200, &doc("did:plc:alice", &mb))],
        );
        (stub, auth, issuer, clock)
    }

    #[tokio::test]
    async fn a_good_token_passes_with_either_aud_form() {
        let (_stub, auth, alice, _) = setup().await;
        let v = auth.verify(&alice.token(|_, _| {}), NSID).await.unwrap();
        assert_eq!(v.iss, "did:plc:alice");
        assert_eq!(v.aud_form, AudForm::Bare);
        let t = alice.token(|_, c| c.aud = format!("{SERVICE}#atproto_labeler"));
        assert_eq!(
            auth.verify(&t, NSID).await.unwrap().aud_form,
            AudForm::Labeler
        );
        let header = format!("Bearer {}", alice.token(|_, _| {}));
        auth.verify_header(Some(&header), NSID).await.unwrap();
    }

    #[tokio::test]
    async fn an_es256_token_passes() {
        let clock = ManualClock::at(Utc::now());
        let (stub, auth) = verifier(clock).await;
        let (bob, mb) = Issuer::p256("did:plc:bob");
        stub.script(
            "GET",
            "/did:plc:bob",
            [Reply::json(200, &doc("did:plc:bob", &mb))],
        );
        auth.verify(&bob.token(|_, _| {}), NSID).await.unwrap();
    }

    #[tokio::test]
    async fn each_refusal() {
        let (_stub, auth, alice, _) = setup().await;
        let cases: Vec<(&str, String)> = vec![
            ("alg none", alice.token(|h, _| h.alg = "none".into())),
            ("alg HS256", alice.token(|h, _| h.alg = "HS256".into())),
            (
                "alg ES256 on a k256 key",
                alice.token(|h, _| h.alg = "ES256".into()),
            ),
            (
                "iss fragment",
                alice.token(|_, c| c.iss = "did:plc:alice#atproto".into()),
            ),
            ("iss not a DID", alice.token(|_, c| c.iss = "alice".into())),
            (
                "unknown issuer",
                alice.token(|_, c| c.iss = "did:plc:nobody".into()),
            ),
            (
                "expired",
                alice.token(|_, c| c.exp = Utc::now().timestamp() - 70),
            ),
            (
                "iat ahead",
                alice.token(|_, c| c.iat = Utc::now().timestamp() + 120),
            ),
            (
                "lxm other",
                alice.token(|_, c| c.lxm = "tools.ozone.moderation.queryEvents".into()),
            ),
            ("lxm empty", alice.token(|_, c| c.lxm = String::new())),
            (
                "aud other",
                alice.token(|_, c| c.aud = "did:web:other.example".into()),
            ),
            (
                "aud other labeler",
                alice.token(|_, c| c.aud = "did:web:other.example#atproto_labeler".into()),
            ),
            (
                "aud other fragment",
                alice.token(|_, c| c.aud = format!("{SERVICE}#bsky_appview")),
            ),
            (
                "aud prefix",
                alice.token(|_, c| c.aud = format!("{SERVICE}x")),
            ),
        ];
        for (name, token) in cases {
            let err = auth.verify(&token, NSID).await.unwrap_err();
            assert_eq!(err.to_xrpc().status().as_u16(), 401, "{name}");
            assert_eq!(
                err.to_xrpc().body().error,
                "AuthenticationRequired",
                "{name}"
            );
        }
        // A tampered payload breaks the signature.
        let good = alice.token(|_, _| {});
        let mut parts: Vec<&str> = good.split('.').collect();
        let other = alice.token(|_, c| c.lxm = "x.y.z".into());
        let other_payload = other.split('.').nth(1).unwrap();
        parts[1] = other_payload;
        let err = auth.verify(&parts.join("."), "x.y.z").await.unwrap_err();
        assert!(matches!(err, AuthFailure::Signature), "{err}");
        // Missing header / wrong scheme.
        for h in [None, Some("Basic abc"), Some("Bearer "), Some("abc")] {
            assert!(matches!(
                auth.verify_header(h, NSID).await.unwrap_err(),
                AuthFailure::Missing
            ));
        }
    }

    #[tokio::test]
    async fn the_skew_is_sixty_seconds_either_side() {
        let (_stub, auth, alice, _) = setup().await;
        let now = Utc::now().timestamp();
        auth.verify(&alice.token(|_, c| c.exp = now - 50), NSID)
            .await
            .expect("expired 50 s ago is inside the skew");
        auth.verify(&alice.token(|_, c| c.iat = now + 50), NSID)
            .await
            .expect("issued 50 s ahead is inside the skew");
    }

    #[tokio::test]
    async fn a_replayed_jti_is_refused_until_expiry_plus_skew() {
        let (_stub, auth, alice, clock) = setup().await;
        let now = Utc::now().timestamp();
        let token = alice.token(|_, c| c.exp = now + 30);
        auth.verify(&token, NSID).await.unwrap();
        assert!(matches!(
            auth.verify(&token, NSID).await.unwrap_err(),
            AuthFailure::Replay
        ));
        clock.advance(TimeDelta::seconds(85));
        assert!(
            matches!(
                auth.verify(&token, NSID).await.unwrap_err(),
                AuthFailure::Replay
            ),
            "still inside exp + skew"
        );
        clock.advance(TimeDelta::seconds(10));
        assert!(
            matches!(
                auth.verify(&token, NSID).await.unwrap_err(),
                AuthFailure::Expired
            ),
            "after exp + skew it is expired, never reusable"
        );
    }

    #[tokio::test]
    async fn a_rotated_key_is_picked_up_by_one_fresh_resolution() {
        let clock = ManualClock::at(Utc::now());
        let (stub, auth) = verifier(clock).await;
        let (old, old_mb) = Issuer::k256("did:plc:carol");
        let (new, new_mb) = Issuer::k256("did:plc:carol");
        stub.script(
            "GET",
            "/did:plc:carol",
            [
                Reply::json(200, &doc("did:plc:carol", &old_mb)),
                Reply::json(200, &doc("did:plc:carol", &new_mb)),
            ],
        );
        auth.verify(&old.token(|_, _| {}), NSID).await.unwrap();
        auth.verify(&new.token(|_, _| {}), NSID).await.unwrap();
        assert_eq!(stub.requests().len(), 2);
    }

    #[test]
    fn the_replay_cache_is_bounded_and_per_issuer() {
        let cache = ReplayCache::new(2);
        let now = Utc::now();
        let later = now + TimeDelta::seconds(60);
        assert!(cache.check_and_record("a", "j", later, now));
        assert!(cache.check_and_record("b", "j", later, now), "per issuer");
        assert!(!cache.check_and_record("a", "j", later, now));
        assert!(cache.check_and_record("c", "j", later + TimeDelta::seconds(1), now));
        let len = cache.seen.lock().unwrap().len();
        assert_eq!(len, 2, "never above capacity");
    }
}
