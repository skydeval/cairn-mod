//! Inbound service-auth verification.
//!
//! A request arriving through a PDS proxy carries `Authorization: Bearer
//! <jwt>`. It is accepted only when, in this order:
//!
//! 1. it parses, with `alg` `ES256K` or `ES256`;
//! 2. `iss` is a bare DID whose document (5-minute cache) has an `#atproto`
//!    key of the same algorithm, and the signature verifies against it
//!    (low-S only). A failure against a cached document re-resolves once,
//!    fresh, so a rotated key is picked up (at most [`REFRESHES`] times in
//!    [`REFRESH_EVERY`] for one issuer);
//! 3. `exp` is in the future, with at most [`SKEW`] of tolerance, and at
//!    most [`MAX_LIFETIME`] ahead, and `iat` is not more than [`SKEW`] ahead;
//! 4. `lxm` equals the method's NSID (a missing `lxm` fails step 1);
//! 5. `aud` is cairn's service DID or `<service DID>#atproto_labeler`. Which
//!    form was sent is logged (`event = "service_jwt_aud_form"`);
//! 6. `(iss, jti)` has not been seen before: it is remembered until `exp`
//!    plus [`SKEW`], the whole time the token could be accepted. A `jti` over
//!    [`MAX_JTI_BYTES`] is refused.
//!
//! **Replay cache in memory.** With one instance an in-memory cache is
//! enough. A restart forgets it, which reopens a token for at most its
//! remaining lifetime (PDS tokens live about a minute).
//!
//! Every failure answers the caller the same `401 AuthenticationRequired`;
//! the cause is only logged.
//!
//! **The kryphocron twin.** The same checks guard its two label
//! endpoints, with `aud` its DID and, after step 2's syntax check and before
//! any resolution, `iss` required to be exactly the `[prism] did`
//! ([`ServiceAuth::kryphocron_labels`]).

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

/// The furthest ahead a token's `exp` may be. A PDS signs service tokens for
/// a minute, and for an hour at most when a client asks.
pub const MAX_LIFETIME: TimeDelta = TimeDelta::hours(24);

/// The longest `jti` accepted (it is kept until the token expires).
pub const MAX_JTI_BYTES: usize = 256;

/// The most `(iss, jti)` pairs remembered at once.
pub const REPLAY_CAPACITY: usize = 100_000;

/// One issuer's document is resolved again, for signatures that do not match
/// the cached one, at most [`REFRESHES`] times in this long.
pub const REFRESH_EVERY: TimeDelta = TimeDelta::seconds(30);

/// More than one, so that a bad token sent just before an issuer's key
/// rotates does not have its good ones refused for the rest of the interval.
pub const REFRESHES: u32 = 3;

/// The most issuers whose last such resolution is remembered.
const REFRESHED_KEPT: usize = 10_000;

/// The verification-method id of a user's signing key.
const REPO_KEY: &str = "atproto";

/// The community claim: a string an Aurora Locus PDS puts in the service
/// JWT it signs when it proxies a call for an OAuth session, the session's
/// OAuth `client_id`. Read from a verified token only
/// ([`Verified::community_client`]); a labeler set to "community only"
/// accepts reports only with an accepted value
/// ([`crate::model::labeler::reporting`]).
pub const COMMUNITY_CLAIM: &str = "client_id";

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
    /// The [`COMMUNITY_CLAIM`]'s value, when the token carried it as a
    /// string.
    pub community_client: Option<String>,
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
    /// `iss` is not the one issuer this verifier accepts (`[prism] did`).
    #[error("iss is not the accepted issuer")]
    Issuer,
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
    /// `exp` is more than [`MAX_LIFETIME`] ahead.
    #[error("exp is too far ahead")]
    Lifetime,
    /// `jti` is over [`MAX_JTI_BYTES`].
    #[error("jti is too long")]
    Jti,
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
///
/// Memory is bounded, so pairs may lose their protection early; whose is
/// decided so that one issuer cannot push out another's. An issuer over its
/// own share loses its pairs closest to expiry, and a full cache takes them
/// from the issuer that holds the most.
#[derive(Debug)]
pub struct ReplayCache {
    seen: Mutex<Seen>,
    capacity: usize,
    per_issuer: usize,
}

#[derive(Debug, Default)]
struct Seen {
    by_iss: HashMap<String, HashMap<String, DateTime<Utc>>>,
    total: usize,
}

impl Seen {
    /// Drop `iss`'s expired pairs and, when at least `most` are left, those
    /// closest to expiry: a tenth of them, so that this is not done for every
    /// token.
    fn thin(&mut self, iss: &str, most: usize, now: DateTime<Utc>) {
        let Some(jtis) = self.by_iss.get_mut(iss) else {
            return;
        };
        let before = jtis.len();
        jtis.retain(|_, exp| *exp > now);
        if jtis.len() >= most {
            let mut by_exp: Vec<(DateTime<Utc>, String)> =
                jtis.iter().map(|(j, e)| (*e, j.clone())).collect();
            by_exp.sort_unstable();
            for (_, j) in by_exp.iter().take((by_exp.len() / 10).max(1)) {
                jtis.remove(j);
            }
        }
        self.total -= before - jtis.len();
        if jtis.is_empty() {
            self.by_iss.remove(iss);
        }
    }
}

impl ReplayCache {
    /// An empty cache holding at most `capacity` live pairs, a tenth of them
    /// (at least 16) one issuer's.
    pub fn new(capacity: usize) -> Self {
        Self {
            seen: Mutex::default(),
            capacity,
            per_issuer: (capacity / 10).max(16),
        }
    }

    /// An empty cache for a verifier that takes one issuer's tokens only: all
    /// `capacity` pairs are that issuer's.
    fn for_one_issuer(capacity: usize) -> Self {
        Self {
            per_issuer: capacity,
            ..Self::new(capacity)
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
        let own = seen.by_iss.get(iss);
        if own
            .and_then(|jtis| jtis.get(jti))
            .is_some_and(|&exp| exp > now)
        {
            return false;
        }
        if own.is_some_and(|jtis| jtis.len() >= self.per_issuer) {
            seen.thin(iss, self.per_issuer, now);
        }
        if seen.total >= self.capacity {
            let mut live = 0;
            seen.by_iss.retain(|_, jtis| {
                jtis.retain(|_, exp| *exp > now);
                live += jtis.len();
                !jtis.is_empty()
            });
            seen.total = live;
            if live >= self.capacity
                && let Some(most) = seen
                    .by_iss
                    .iter()
                    .max_by_key(|(_, jtis)| {
                        (jtis.len(), jtis.values().min().map(std::cmp::Reverse))
                    })
                    .map(|(iss, _)| iss.clone())
            {
                seen.thin(&most, 1, now);
            }
        }
        let new = seen
            .by_iss
            .entry(iss.to_owned())
            .or_default()
            .insert(jti.to_owned(), until)
            .is_none();
        seen.total += usize::from(new);
        true
    }
}

/// Since when, and how often, each issuer's document was resolved again for a
/// signature that did not match, so that bad tokens cannot have cairn ask for
/// it every time.
#[derive(Debug, Default)]
struct Refreshed(Mutex<HashMap<String, (DateTime<Utc>, u32)>>);

impl Refreshed {
    /// Whether `iss`'s document may be resolved again at `now`, noting it.
    fn may(&self, iss: &str, now: DateTime<Utc>) -> bool {
        let mut at = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let recent = |t: DateTime<Utc>| (now - t).abs() < REFRESH_EVERY;
        if let Some((since, times)) = at.get_mut(iss)
            && recent(*since)
        {
            *times = times.saturating_add(1);
            return *times <= REFRESHES;
        }
        if at.len() >= REFRESHED_KEPT {
            at.retain(|_, (since, _)| recent(*since));
            if at.len() >= REFRESHED_KEPT {
                return false;
            }
        }
        at.insert(iss.to_owned(), (now, 1));
        true
    }
}

/// The inbound verifier. Cheap to share behind an `Arc`.
///
/// Two kinds exist:
///
/// - [`ServiceAuth::new`], for the service identity (the public labeler):
///   `aud` must be the service DID, so a token addressed to the kryphocron
///   twin is refused on every `tools.ozone.*` call and `createReport`;
/// - [`ServiceAuth::kryphocron_labels`], for the kryphocron twin's two label
///   endpoints: `aud` must be the kryphocron DID, and `iss` must be exactly the
///   configured `[prism] did`. The team roster is never consulted. Every
///   refusal is logged as `event = "kryphocron_labels_auth_refused"` (with
///   `iss` when the token parsed) and answered with
///   [`XrpcError::service_auth_required`].
#[derive(Debug)]
pub struct ServiceAuth {
    aud_did: String,
    /// The only issuer accepted, when set (the kryphocron label endpoints).
    required_iss: Option<String>,
    resolver: DidResolver,
    replay: ReplayCache,
    refreshed: Refreshed,
    clock: Arc<dyn Clock>,
}

impl ServiceAuth {
    /// A verifier for tokens addressed to `service_did`.
    pub fn new(service_did: &str, resolver: DidResolver, clock: Arc<dyn Clock>) -> Self {
        Self {
            aud_did: service_did.to_owned(),
            required_iss: None,
            resolver,
            replay: ReplayCache::new(REPLAY_CAPACITY),
            refreshed: Refreshed::default(),
            clock,
        }
    }

    /// The kryphocron-label verifier: tokens addressed to
    /// `kryphocron_did` (bare or `#atproto_labeler`), issued by `prism_did`
    /// (bare) and nobody else.
    pub fn kryphocron_labels(
        kryphocron_did: &str,
        prism_did: &str,
        resolver: DidResolver,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            aud_did: kryphocron_did.to_owned(),
            required_iss: Some(prism_did.to_owned()),
            resolver,
            replay: ReplayCache::for_one_issuer(REPLAY_CAPACITY),
            refreshed: Refreshed::default(),
            clock,
        }
    }

    /// Whether this is the kryphocron-label verifier.
    pub fn is_kryphocron_labels(&self) -> bool {
        self.required_iss.is_some()
    }

    /// The answer every refusal of this verifier gets.
    pub fn refusal(&self) -> XrpcError {
        if self.is_kryphocron_labels() {
            XrpcError::service_auth_required()
        } else {
            XrpcError::authentication_required()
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
        self.verify_header_to(authorization, nsid, &self.aud_did)
            .await
    }

    /// [`Self::verify_header`] with `aud` the expected audience in place of
    /// the verifier's own DID (bare or `#atproto_labeler`), every other
    /// check unchanged (the one issuer included). For prism's
    /// `tools.cairn.team.getRevealHolders` on a moderation labeler's public
    /// origin: the kryphocron-label verifier (`iss` prism),
    /// with `aud` that labeler's public DID.
    ///
    /// # Errors
    ///
    /// Any [`AuthFailure`].
    pub async fn verify_header_to(
        &self,
        authorization: Option<&str>,
        nsid: &str,
        aud: &str,
    ) -> Result<Verified, AuthFailure> {
        let token = authorization
            .and_then(|h| {
                let (scheme, rest) = h.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
            })
            .filter(|t| !t.is_empty());
        let Some(token) = token else {
            if self.is_kryphocron_labels() {
                tracing::info!(
                    event = "kryphocron_labels_auth_refused",
                    lxm = nsid,
                    reason = %AuthFailure::Missing
                );
            }
            return Err(AuthFailure::Missing);
        };
        self.verify_to(token, nsid, aud).await
    }

    /// Verify `token` for method `nsid` (see the module docs for the order).
    ///
    /// # Errors
    ///
    /// Any [`AuthFailure`].
    pub async fn verify(&self, token: &str, nsid: &str) -> Result<Verified, AuthFailure> {
        self.verify_to(token, nsid, &self.aud_did).await
    }

    async fn verify_to(&self, token: &str, nsid: &str, aud: &str) -> Result<Verified, AuthFailure> {
        let result = self.verify_inner(token, nsid, aud).await;
        match &result {
            Ok(v) => tracing::info!(
                event = "service_jwt_aud_form",
                aud_form = v.aud_form.as_str(),
                lxm = nsid,
                iss = %v.iss
            ),
            Err(e) if self.is_kryphocron_labels() => {
                let iss = jwt::parse(token).ok().map(|p| p.claims.iss);
                tracing::info!(
                    event = "kryphocron_labels_auth_refused",
                    lxm = nsid,
                    iss = iss.as_deref(),
                    reason = %e
                );
            }
            Err(e) => tracing::info!(event = "service_jwt_refused", lxm = nsid, reason = %e),
        }
        result
    }

    async fn verify_inner(
        &self,
        token: &str,
        nsid: &str,
        aud: &str,
    ) -> Result<Verified, AuthFailure> {
        // An empty audience would accept a token whose `aud` is empty.
        if aud.is_empty() {
            return Err(AuthFailure::Aud);
        }
        let parsed = jwt::parse(token)?;
        if !matches!(parsed.header.alg.as_str(), "ES256K" | "ES256") {
            return Err(AuthFailure::Alg);
        }
        let iss = parsed.claims.iss.clone();
        if iss.contains('#') || proto_blue::syntax::Did::new(&iss).is_err() {
            return Err(AuthFailure::Iss);
        }
        // The kryphocron label endpoints answer prism alone; checked before
        // any resolution.
        if self.required_iss.as_ref().is_some_and(|want| *want != iss) {
            return Err(AuthFailure::Issuer);
        }

        let doc = self
            .resolver
            .resolve(&iss, Freshness::Cached)
            .await
            .map_err(|_| AuthFailure::Resolve)?;
        if let Err(first) = check_signature(&doc, &parsed) {
            // A rotated key: try once more against a fresh document.
            if !self.refreshed.may(&iss, self.clock.now()) {
                return Err(first);
            }
            let fresh = self
                .resolver
                .resolve(&iss, Freshness::Fresh)
                .await
                .map_err(|_| first)?;
            check_signature(&fresh, &parsed)?;
        }

        let now = self.clock.now();
        let exp = DateTime::from_timestamp(parsed.claims.exp, 0).ok_or(AuthFailure::Expired)?;
        // Checked: `exp` is the caller's, and a panic would end the process.
        let until = exp.checked_add_signed(SKEW).ok_or(AuthFailure::Lifetime)?;
        if until <= now {
            return Err(AuthFailure::Expired);
        }
        if exp.signed_duration_since(now) > MAX_LIFETIME {
            return Err(AuthFailure::Lifetime);
        }
        if parsed.claims.jti.len() > MAX_JTI_BYTES {
            return Err(AuthFailure::Jti);
        }
        let iat =
            DateTime::from_timestamp(parsed.claims.iat, 0).ok_or(AuthFailure::IssuedInFuture)?;
        if iat > now + SKEW {
            return Err(AuthFailure::IssuedInFuture);
        }
        if parsed.claims.lxm != nsid {
            return Err(AuthFailure::Lxm);
        }
        let aud_form = if parsed.claims.aud == aud {
            AudForm::Bare
        } else if parsed
            .claims
            .aud
            .strip_prefix(aud)
            .is_some_and(|rest| rest == "#atproto_labeler")
        {
            AudForm::Labeler
        } else {
            return Err(AuthFailure::Aud);
        };
        if !self
            .replay
            .check_and_record(&iss, &parsed.claims.jti, until, now)
        {
            return Err(AuthFailure::Replay);
        }
        let community_client = parsed
            .payload
            .get(COMMUNITY_CLAIM)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        Ok(Verified {
            iss,
            aud_form,
            community_client,
        })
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

        /// A token as [`Self::token`] makes it, with `extra`'s claims added.
        pub(crate) fn token_with(
            &self,
            extra: serde_json::Value,
            edit: impl FnOnce(&mut Claims),
        ) -> String {
            let plain = self.token(|_, c| edit(c));
            let parsed = jwt::parse(&plain).unwrap();
            let mut payload = parsed.payload;
            payload.extend(extra.as_object().unwrap().clone());
            jwt::assemble(&parsed.header, &payload, |input| {
                self.signer.sign(input).unwrap()
            })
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
        let (issuer, mb) = Issuer::k256("did:plc:alicezaaaaaaaaaaaaaaaaaa");
        stub.script(
            "GET",
            "/did:plc:alicezaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &doc("did:plc:alicezaaaaaaaaaaaaaaaaaa", &mb),
            )],
        );
        (stub, auth, issuer, clock)
    }

    #[tokio::test]
    async fn a_good_token_passes_with_either_aud_form() {
        let (_stub, auth, alice, _) = setup().await;
        let v = auth.verify(&alice.token(|_, _| {}), NSID).await.unwrap();
        assert_eq!(v.iss, "did:plc:alicezaaaaaaaaaaaaaaaaaa");
        assert_eq!(v.aud_form, AudForm::Bare);
        let t = alice.token(|_, c| c.aud = format!("{SERVICE}#atproto_labeler"));
        assert_eq!(
            auth.verify(&t, NSID).await.unwrap().aud_form,
            AudForm::Labeler
        );
        let header = format!("Bearer {}", alice.token(|_, _| {}));
        auth.verify_header(Some(&header), NSID).await.unwrap();
    }

    /// The community claim is read from the verified token; absent, or not
    /// a string, it is `None`.
    #[tokio::test]
    async fn the_community_claim_is_read_from_the_verified_token() {
        let (_stub, auth, alice, _) = setup().await;
        let v = auth.verify(&alice.token(|_, _| {}), NSID).await.unwrap();
        assert_eq!(v.community_client, None);
        let t = alice.token_with(
            serde_json::json!({COMMUNITY_CLAIM: "https://a.example/c"}),
            |_| {},
        );
        let v = auth.verify(&t, NSID).await.unwrap();
        assert_eq!(v.community_client.as_deref(), Some("https://a.example/c"));
        let t = alice.token_with(serde_json::json!({COMMUNITY_CLAIM: 7}), |_| {});
        assert_eq!(auth.verify(&t, NSID).await.unwrap().community_client, None);
    }

    #[tokio::test]
    async fn an_es256_token_passes() {
        let clock = ManualClock::at(Utc::now());
        let (stub, auth) = verifier(clock).await;
        let (bob, mb) = Issuer::p256("did:plc:bobzaaaaaaaaaaaaaaaaaaaa");
        stub.script(
            "GET",
            "/did:plc:bobzaaaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &doc("did:plc:bobzaaaaaaaaaaaaaaaaaaaa", &mb),
            )],
        );
        auth.verify(&bob.token(|_, _| {}), NSID).await.unwrap();
    }

    /// An `exp` at the end of the calendar, where adding the skew would
    /// overflow, or only too far ahead, is refused and never panics.
    #[tokio::test]
    async fn an_exp_too_far_ahead_is_refused() {
        let (_stub, auth, alice, clock) = setup().await;
        let now = clock.now().timestamp();
        let last = DateTime::<Utc>::MAX_UTC.timestamp();
        for exp in [last, last - 59, last - 61, now + 25 * 3600] {
            let t = alice.token(|_, c| c.exp = exp);
            assert!(
                matches!(
                    auth.verify(&t, NSID).await.unwrap_err(),
                    AuthFailure::Lifetime
                ),
                "{exp}"
            );
        }
        for exp in [
            i64::MAX,
            i64::MIN,
            last + 1,
            DateTime::<Utc>::MIN_UTC.timestamp(),
        ] {
            let t = alice.token(|_, c| c.exp = exp);
            assert!(auth.verify(&t, NSID).await.is_err(), "{exp}");
        }
        for iat in [i64::MAX, last] {
            let t = alice.token(|_, c| c.iat = iat);
            assert!(auth.verify(&t, NSID).await.is_err(), "{iat}");
        }
        // An hour, the longest a PDS signs for, passes.
        let t = alice.token(|_, c| c.exp = now + 3600);
        auth.verify(&t, NSID).await.unwrap();
        let t = alice.token(|_, c| c.jti = "j".repeat(MAX_JTI_BYTES + 1));
        assert!(matches!(
            auth.verify(&t, NSID).await.unwrap_err(),
            AuthFailure::Jti
        ));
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
                alice.token(|_, c| c.iss = "did:plc:alicezaaaaaaaaaaaaaaaaaa#atproto".into()),
            ),
            ("iss not a DID", alice.token(|_, c| c.iss = "alice".into())),
            (
                "unknown issuer",
                alice.token(|_, c| c.iss = "did:plc:nobodyzaaaaaaaaaaaaaaaaa".into()),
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
        let (old, old_mb) = Issuer::k256("did:plc:carolzaaaaaaaaaaaaaaaaaa");
        let (new, new_mb) = Issuer::k256("did:plc:carolzaaaaaaaaaaaaaaaaaa");
        stub.script(
            "GET",
            "/did:plc:carolzaaaaaaaaaaaaaaaaaa",
            [
                Reply::json(200, &doc("did:plc:carolzaaaaaaaaaaaaaaaaaa", &old_mb)),
                Reply::json(200, &doc("did:plc:carolzaaaaaaaaaaaaaaaaaa", &new_mb)),
            ],
        );
        auth.verify(&old.token(|_, _| {}), NSID).await.unwrap();
        auth.verify(&new.token(|_, _| {}), NSID).await.unwrap();
        assert_eq!(stub.requests().len(), 2);
    }

    /// Tokens whose signature does not match have the issuer's document
    /// resolved again at most [`REFRESHES`] times in [`REFRESH_EVERY`]; its
    /// good tokens pass all the while.
    #[tokio::test]
    async fn bad_signatures_refresh_a_document_once_per_interval() {
        let (stub, auth, alice, clock) = setup().await;
        let (forger, _) = Issuer::k256("did:plc:alicezaaaaaaaaaaaaaaaaaa");
        let forged = async || {
            for _ in 0..5 {
                let e = auth.verify(&forger.token(|_, _| {}), NSID).await;
                assert!(matches!(e, Err(AuthFailure::Signature)), "{e:?}");
            }
        };
        forged().await;
        assert_eq!(stub.requests().len(), 4, "the first read and three more");
        auth.verify(&alice.token(|_, _| {}), NSID).await.unwrap();
        clock.advance(REFRESH_EVERY - TimeDelta::seconds(1));
        forged().await;
        assert_eq!(stub.requests().len(), 4, "still inside the interval");
        clock.advance(TimeDelta::seconds(1));
        forged().await;
        assert_eq!(stub.requests().len(), 7);
        auth.verify(&alice.token(|_, _| {}), NSID).await.unwrap();
    }

    // -----------------------------------------------------------------------
    // The kryphocron label endpoints
    // -----------------------------------------------------------------------

    pub(crate) const KRYPHOCRON: &str = "did:web:labels-kryphocron.mod.example";
    pub(crate) const PRISM: &str = "did:plc:prismstubzaaaaaaaaaaaaaa";
    const SUBSCRIBE: &str = "com.atproto.label.subscribeLabels";
    const QUERY: &str = "com.atproto.label.queryLabels";

    async fn kryphocron_setup() -> (StubServer, ServiceAuth, Issuer, Issuer, ManualClock) {
        let clock = ManualClock::at(Utc::now());
        let stub = StubServer::start().await;
        let resolver = DidResolver::with(
            HttpClient::with_policy(FetchPolicy {
                allow_http: true,
                allow_private: true,
            }),
            Url::parse(&stub.url()).unwrap(),
            Arc::new(clock.clone()),
        );
        let auth =
            ServiceAuth::kryphocron_labels(KRYPHOCRON, PRISM, resolver, Arc::new(clock.clone()));
        let (prism, mb) = Issuer::k256(PRISM);
        stub.script(
            "GET",
            &format!("/{PRISM}"),
            [Reply::json(200, &doc(PRISM, &mb))],
        );
        let (other, mb2) = Issuer::k256("did:plc:alicezaaaaaaaaaaaaaaaaaa");
        stub.script(
            "GET",
            "/did:plc:alicezaaaaaaaaaaaaaaaaaa",
            [Reply::json(
                200,
                &doc("did:plc:alicezaaaaaaaaaaaaaaaaaa", &mb2),
            )],
        );
        (stub, auth, prism, other, clock)
    }

    fn to_kryphocron(c: &mut Claims) {
        c.aud = KRYPHOCRON.into();
        c.lxm = SUBSCRIBE.into();
    }

    #[tokio::test]
    async fn prism_passes_the_kryphocron_verifier_with_either_aud_form() {
        let (_stub, auth, prism, _, _) = kryphocron_setup().await;
        assert!(auth.is_kryphocron_labels());
        let v = auth
            .verify(&prism.token(|_, c| to_kryphocron(c)), SUBSCRIBE)
            .await
            .unwrap();
        assert_eq!((v.iss.as_str(), v.aud_form), (PRISM, AudForm::Bare));
        let t = prism.token(|_, c| {
            to_kryphocron(c);
            c.aud = format!("{KRYPHOCRON}#atproto_labeler");
        });
        assert_eq!(
            auth.verify(&t, SUBSCRIBE).await.unwrap().aud_form,
            AudForm::Labeler
        );
        let t = prism.token(|_, c| {
            to_kryphocron(c);
            c.lxm = QUERY.into();
        });
        auth.verify_header(Some(&format!("Bearer {t}")), QUERY)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn every_kryphocron_refusal_is_the_same_401() {
        let (stub, auth, prism, alice, _) = kryphocron_setup().await;
        let now = Utc::now().timestamp();
        let cases: Vec<(&str, Option<String>, AuthFailure)> = vec![
            ("missing header", None, AuthFailure::Missing),
            (
                "another issuer with a valid signature",
                Some(alice.token(|_, c| to_kryphocron(c))),
                AuthFailure::Issuer,
            ),
            (
                "iss with a fragment",
                Some(prism.token(|_, c| {
                    to_kryphocron(c);
                    c.iss = format!("{PRISM}#atproto");
                })),
                AuthFailure::Iss,
            ),
            (
                "aud the public DID",
                Some(prism.token(|_, c| {
                    to_kryphocron(c);
                    c.aud = SERVICE.into();
                })),
                AuthFailure::Aud,
            ),
            (
                "aud the public labeler form",
                Some(prism.token(|_, c| {
                    to_kryphocron(c);
                    c.aud = format!("{SERVICE}#atproto_labeler");
                })),
                AuthFailure::Aud,
            ),
            (
                "aud another fragment",
                Some(prism.token(|_, c| {
                    to_kryphocron(c);
                    c.aud = format!("{KRYPHOCRON}#atproto");
                })),
                AuthFailure::Aud,
            ),
            (
                "lxm queryLabels on subscribe",
                Some(prism.token(|_, c| {
                    to_kryphocron(c);
                    c.lxm = QUERY.into();
                })),
                AuthFailure::Lxm,
            ),
            (
                "expired beyond the skew",
                Some(prism.token(|_, c| {
                    to_kryphocron(c);
                    c.exp = now - 61;
                })),
                AuthFailure::Expired,
            ),
            (
                "a P-256 signature on a k256 key",
                Some(prism.token(|h, c| {
                    to_kryphocron(c);
                    h.alg = "ES256".into();
                })),
                AuthFailure::Key,
            ),
        ];
        for (name, token, want) in cases {
            let header = token.map(|t| format!("Bearer {t}"));
            let err = auth
                .verify_header(header.as_deref(), SUBSCRIBE)
                .await
                .unwrap_err();
            assert_eq!(
                std::mem::discriminant(&err),
                std::mem::discriminant(&want),
                "{name}: {err}"
            );
            let answer = auth.refusal();
            assert_eq!(answer.status().as_u16(), 401, "{name}");
            assert_eq!(answer.body().error, "AuthenticationRequired", "{name}");
            assert_eq!(
                answer.body().message.as_deref(),
                Some("service auth required"),
                "{name}"
            );
        }
        // Another issuer is refused before its document is fetched.
        let fetched_alice = stub
            .requests()
            .iter()
            .any(|r| r.path.contains("did:plc:alicezaaaaaaaaaaaaaaaaaa"));
        assert!(!fetched_alice, "no resolution for a non-prism issuer");

        // A replayed jti, and a tampered signature.
        let t = prism.token(|_, c| to_kryphocron(c));
        auth.verify(&t, SUBSCRIBE).await.unwrap();
        assert!(matches!(
            auth.verify(&t, SUBSCRIBE).await.unwrap_err(),
            AuthFailure::Replay
        ));
        let other = prism.token(|_, c| {
            to_kryphocron(c);
            c.lxm = QUERY.into();
        });
        let mut parts: Vec<&str> = t.split('.').collect();
        parts[1] = other.split('.').nth(1).unwrap();
        assert!(matches!(
            auth.verify(&parts.join("."), QUERY).await.unwrap_err(),
            AuthFailure::Signature
        ));
    }

    /// The service verifier refuses a token addressed to the kryphocron twin
    /// (`tools.ozone.*`, `createReport`).
    #[tokio::test]
    async fn the_service_verifier_refuses_the_kryphocron_aud() {
        let (_stub, auth, alice, _) = setup().await;
        assert!(!auth.is_kryphocron_labels());
        for aud in [
            KRYPHOCRON.to_owned(),
            format!("{KRYPHOCRON}#atproto_labeler"),
        ] {
            for nsid in [NSID, "com.atproto.moderation.createReport"] {
                let t = alice.token(|_, c| {
                    c.aud = aud.clone();
                    c.lxm = nsid.into();
                });
                assert!(
                    matches!(auth.verify(&t, nsid).await.unwrap_err(), AuthFailure::Aud),
                    "{aud} {nsid}"
                );
            }
        }
        assert_eq!(
            auth.refusal().body().message.as_deref(),
            Some("authentication required")
        );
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
        let total = cache.seen.lock().unwrap().total;
        assert_eq!(total, 2, "never above capacity");
    }

    /// However many tokens other issuers send, and however late theirs
    /// expire, an issuer keeps the protection of its own.
    #[test]
    fn one_issuer_cannot_push_out_anothers_jti() {
        let cache = ReplayCache::new(32);
        let now = Utc::now();
        let soon = now + TimeDelta::seconds(60);
        let late = now + TimeDelta::hours(24);
        assert!(cache.check_and_record("honest", "j", soon, now));
        for iss in ["b", "c", "d"] {
            for n in 0..100 {
                assert!(cache.check_and_record(iss, &n.to_string(), late, now));
                assert!(
                    !cache.check_and_record("honest", "j", soon, now),
                    "{iss} {n}"
                );
                let seen = cache.seen.lock().unwrap();
                let counted: usize = seen.by_iss.values().map(HashMap::len).sum();
                assert_eq!(seen.total, counted, "{iss} {n}");
                assert!(counted <= 32, "{iss} {n}: {counted}");
                assert!(seen.by_iss[iss].len() <= 16, "{iss} {n}");
            }
            // Its newest is protected too.
            assert!(!cache.check_and_record(iss, "99", late, now), "{iss}");
        }
        // Expired pairs are gone once room is needed, and may be used again.
        let after = late + TimeDelta::seconds(1);
        let end = after + TimeDelta::seconds(60);
        for n in 0..40 {
            assert!(cache.check_and_record("e", &n.to_string(), end, after));
        }
        assert!(cache.seen.lock().unwrap().total <= 32);
        assert!(cache.check_and_record("honest", "j", end, after));
    }

    /// The verifier of one issuer keeps that issuer's pairs up to the whole
    /// capacity.
    #[test]
    fn a_single_issuers_cache_is_all_its_own() {
        let cache = ReplayCache::for_one_issuer(40);
        let now = Utc::now();
        let later = now + TimeDelta::seconds(60);
        for n in 0..40 {
            assert!(cache.check_and_record("p", &n.to_string(), later, now));
        }
        for n in 0..40 {
            assert!(!cache.check_and_record("p", &n.to_string(), later, now));
        }
        assert!(cache.check_and_record("p", "40", later, now));
        assert!(cache.seen.lock().unwrap().total <= 40);
    }
}
