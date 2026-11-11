//! UI sign-in with atproto OAuth: cairn is a confidential
//! client (`private_key_jwt`, ES256) using PAR, PKCE and DPoP. Only
//! the identity is used: the tokens are revoked as soon as the sign-in
//! completes.
//!
//! - **Client metadata** at `/ui/oauth/client-metadata.json` (also the
//!   `client_id`) and the **JWKS** at `/ui/oauth/jwks.json`, both under
//!   `[service] public_url`; the redirect URI is `/ui/oauth/callback`.
//! - **The client key** is `[ui] oauth_key_path`: a P-256 scalar as 64 hex
//!   characters, with the file rules (mode `0600`, owned by the
//!   effective UID). Its `kid` is its RFC 7638 JWK thumbprint.
//! - **Discovery:** handle or DID → DID document → `#atproto_pds` → its
//!   `oauth-protected-resource` metadata → the authorization server's
//!   `oauth-authorization-server` metadata. A handle is resolved by
//!   [`crate::clients::handle`]: syntax checked first, then the DNS TXT
//!   record `_atproto.<handle>`, then HTTPS `/.well-known/atproto-did` (a
//!   bare DID only), and the DID document's `alsoKnownAs` must claim
//!   `at://<handle>`.
//! - **Finish:** the callback's `iss` must be the flow's issuer; the token
//!   answer's `sub` must be the DID the flow started for, and that DID's PDS
//!   must name this issuer (checked again from a fresh resolution). The
//!   access and refresh tokens are then revoked (a failed revocation is
//!   logged, not fatal).
//!
//! Every call goes through the hardened client (https only, no redirects).
//! A pending flow lives in memory for 10 minutes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;

use crate::auth::key::{KeyFileError, read_secret_file};
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::handle::HandleResolver;
use crate::clients::http::{Answer, HttpClient, Limits};
use crate::config::Config;

/// The client metadata path (also the `client_id`'s path).
pub const CLIENT_METADATA_PATH: &str = "/ui/oauth/client-metadata.json";
/// The JWKS path.
pub const JWKS_PATH: &str = "/ui/oauth/jwks.json";
/// The redirect path.
pub const CALLBACK_PATH: &str = "/ui/oauth/callback";
/// How long a started sign-in may take.
pub const FLOW_TTL: Duration = Duration::from_secs(600);
/// Each OAuth call's limits.
pub const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(15),
    max_bytes: 256 * 1024,
};

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random(n: usize) -> String {
    b64(&proto_blue::crypto::random_bytes(n))
}

/// A P-256 key: the client key or a DPoP key.
#[derive(Clone)]
pub struct EcKey(SigningKey);

impl std::fmt::Debug for EcKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EcKey(<redacted>)")
    }
}

impl EcKey {
    /// A key from a 32-byte scalar.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        SigningKey::from_slice(bytes).ok().map(Self)
    }

    /// A fresh random key.
    pub fn generate() -> Self {
        loop {
            let b = proto_blue::crypto::random_bytes(32);
            if let Ok(k) = SigningKey::from_slice(&b) {
                return Self(k);
            }
        }
    }

    /// Load the client key file.
    ///
    /// # Errors
    ///
    /// A [`KeyFileError`], or `InvalidKey` for a scalar that is not a P-256
    /// key.
    pub fn load(path: &std::path::Path) -> Result<Self, KeyFileError> {
        let bytes = read_secret_file(path)?;
        Self::from_bytes(&bytes).ok_or_else(|| KeyFileError::InvalidKey {
            path: path.to_owned(),
        })
    }

    /// The public JWK `{kty, crv, x, y}`.
    pub fn public_jwk(&self) -> Value {
        let p = self.0.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64(p.x().expect("an uncompressed point")),
            "y": b64(p.y().expect("an uncompressed point")),
        })
    }

    /// The RFC 7638 thumbprint of the public JWK.
    pub fn thumbprint(&self) -> String {
        let j = self.public_jwk();
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            j["x"].as_str().unwrap_or_default(),
            j["y"].as_str().unwrap_or_default()
        );
        b64(&Sha256::digest(canonical.as_bytes()))
    }

    /// A compact ES256 JWS of `header` and `claims`.
    pub fn sign_jwt(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let sig: Signature = self.0.sign(input.as_bytes());
        format!("{input}.{}", b64(&sig.to_bytes()))
    }
}

/// The PKCE pair: the verifier and its S256 challenge.
pub fn pkce() -> (String, String) {
    let verifier = random(32);
    let challenge = b64(&Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// The client's static facts.
#[derive(Debug, Clone)]
pub struct Client {
    key: EcKey,
    base: String,
    name: String,
}

impl Client {
    /// The client for `config` with its key.
    pub fn new(config: &Config, key: EcKey) -> Self {
        Self {
            key,
            base: config
                .service
                .public_url
                .as_str()
                .trim_end_matches('/')
                .to_owned(),
            name: config.ui.oauth_client_name.clone(),
        }
    }

    /// The `client_id`: the metadata document's URL.
    pub fn client_id(&self) -> String {
        format!("{}{CLIENT_METADATA_PATH}", self.base)
    }

    /// The redirect URI.
    pub fn redirect_uri(&self) -> String {
        format!("{}{CALLBACK_PATH}", self.base)
    }

    /// The client metadata document.
    pub fn metadata(&self) -> Value {
        json!({
            "client_id": self.client_id(),
            "client_name": self.name,
            "client_uri": self.base,
            "application_type": "web",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "redirect_uris": [self.redirect_uri()],
            "scope": "atproto",
            "token_endpoint_auth_method": "private_key_jwt",
            "token_endpoint_auth_signing_alg": "ES256",
            "dpop_bound_access_tokens": true,
            "jwks_uri": format!("{}{JWKS_PATH}", self.base),
        })
    }

    /// The JWKS document.
    pub fn jwks(&self) -> Value {
        let mut jwk = self.key.public_jwk();
        jwk["kid"] = Value::String(self.key.thumbprint());
        jwk["alg"] = Value::String("ES256".into());
        jwk["use"] = Value::String("sig".into());
        json!({"keys": [jwk]})
    }

    /// A `private_key_jwt` client assertion for authorization server `aud`.
    pub fn assertion(&self, aud: &str) -> String {
        let now = Utc::now().timestamp();
        self.key.sign_jwt(
            &json!({"alg": "ES256", "typ": "JWT", "kid": self.key.thumbprint()}),
            &json!({
                "iss": self.client_id(), "sub": self.client_id(), "aud": aud,
                "jti": random(16), "iat": now, "exp": now + 60,
            }),
        )
    }
}

/// A DPoP proof for `method url`, with the server's `nonce` when it gave
/// one.
pub fn dpop_proof(key: &EcKey, method: &str, url: &str, nonce: Option<&str>) -> String {
    let mut claims = json!({
        "jti": random(16), "htm": method, "htu": url, "iat": Utc::now().timestamp(),
    });
    if let Some(n) = nonce {
        claims["nonce"] = Value::String(n.to_owned());
    }
    key.sign_jwt(
        &json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": key.public_jwk()}),
        &claims,
    )
}

/// Why a sign-in failed. The message is fixed text: nothing from the
/// servers' answers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OAuthError {
    /// The handle or DID could not be resolved.
    #[error("the account could not be resolved")]
    Resolve,
    /// A server's metadata is missing or unusable.
    #[error("the account's authorization server could not be found")]
    Metadata,
    /// The authorization server refused a request.
    #[error("the authorization server refused the request")]
    Refused,
    /// No pending sign-in for the callback's state, or it expired.
    #[error("the sign-in expired or was not started here")]
    UnknownState,
    /// The callback or token answer does not match the flow.
    #[error("the sign-in answer does not match")]
    Mismatch,
}

/// An authorization server's endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// `issuer`.
    pub issuer: String,
    /// `pushed_authorization_request_endpoint`.
    pub par: Url,
    /// `authorization_endpoint`.
    pub authorize: Url,
    /// `token_endpoint`.
    pub token: Url,
    /// `revocation_endpoint`, when given.
    pub revoke: Option<Url>,
}

#[derive(Debug)]
struct Pending {
    did: String,
    server: Server,
    verifier: String,
    dpop: EcKey,
    nonce: Option<String>,
    started: Instant,
}

/// The sign-in flows: discovery, PAR, the token exchange and revocation.
#[derive(Debug, Clone)]
pub struct Flows {
    client: Arc<Client>,
    http: HttpClient,
    resolver: DidResolver,
    handles: HandleResolver,
    pending: Arc<Mutex<HashMap<String, Pending>>>,
}

fn url_field(v: &Value, k: &str) -> Option<Url> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|s| Url::parse(s).ok())
}

fn json_of(a: &Answer) -> Option<Value> {
    serde_json::from_slice(&a.body).ok()
}

impl Flows {
    /// Flows for `client` through `http` and `resolver`; handles resolve
    /// over the system DNS configuration and `http`.
    pub fn new(client: Arc<Client>, http: HttpClient, resolver: DidResolver) -> Self {
        Self {
            client,
            handles: HandleResolver::new(http.clone()),
            http,
            resolver,
            pending: Arc::default(),
        }
    }

    /// Test builds only: these flows with handle resolver `handles`.
    #[cfg(test)]
    pub fn with_handles(mut self, handles: HandleResolver) -> Self {
        self.handles = handles;
        self
    }

    /// The client.
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// The DID resolver ( PLC directory): the account timeline's
    /// PLC audit-log read uses it.
    pub fn resolver(&self) -> &DidResolver {
        &self.resolver
    }

    async fn get_json(&self, url: &Url) -> Option<Value> {
        let a = self.http.get(url, HeaderMap::new(), LIMITS).await.ok()?;
        (a.status == 200).then(|| json_of(&a)).flatten()
    }

    /// A handle or DID to a DID. A handle must resolve (DNS TXT, then
    /// HTTPS) to a DID whose document claims it.
    async fn did_of(&self, who: &str) -> Result<String, OAuthError> {
        let trimmed = who.trim().trim_start_matches('@');
        if trimmed.starts_with("did:") {
            return Ok(trimmed.to_owned());
        }
        match self
            .handles
            .resolve(trimmed, &self.resolver, Freshness::Cached)
            .await
        {
            Ok(r) => Ok(r.did),
            Err(e) => {
                tracing::info!(event = "oauth_handle_unresolved", error = %e);
                Err(OAuthError::Resolve)
            }
        }
    }

    /// The authorization server of `did`'s PDS.
    async fn server_of(&self, did: &str, freshness: Freshness) -> Result<Server, OAuthError> {
        let doc = self
            .resolver
            .resolve(did, freshness)
            .await
            .map_err(|_| OAuthError::Resolve)?;
        let pds = doc.pds_endpoint().ok_or(OAuthError::Resolve)?;
        let pr = pds
            .join("/.well-known/oauth-protected-resource")
            .map_err(|_| OAuthError::Metadata)?;
        let pr = self.get_json(&pr).await.ok_or(OAuthError::Metadata)?;
        let issuer = pr
            .get("authorization_servers")
            .and_then(|a| a.get(0))
            .and_then(Value::as_str)
            .ok_or(OAuthError::Metadata)?
            .to_owned();
        let base = Url::parse(&issuer).map_err(|_| OAuthError::Metadata)?;
        let meta = base
            .join("/.well-known/oauth-authorization-server")
            .map_err(|_| OAuthError::Metadata)?;
        let m = self.get_json(&meta).await.ok_or(OAuthError::Metadata)?;
        if m.get("issuer").and_then(Value::as_str) != Some(issuer.as_str()) {
            return Err(OAuthError::Metadata);
        }
        Ok(Server {
            par: url_field(&m, "pushed_authorization_request_endpoint")
                .ok_or(OAuthError::Metadata)?,
            authorize: url_field(&m, "authorization_endpoint").ok_or(OAuthError::Metadata)?,
            token: url_field(&m, "token_endpoint").ok_or(OAuthError::Metadata)?,
            revoke: url_field(&m, "revocation_endpoint"),
            issuer,
        })
    }

    /// A POST with client authentication and DPoP, retried once with the
    /// server's nonce when it asks for one. Returns the answer and the
    /// latest nonce.
    async fn post(
        &self,
        server: &Server,
        url: &Url,
        dpop: &EcKey,
        nonce: Option<String>,
        form: &[(&str, &str)],
    ) -> Result<(Answer, Option<String>), OAuthError> {
        let assertion = self.client.assertion(&server.issuer);
        let client_id = self.client.client_id();
        let mut full: Vec<(&str, &str)> = form.to_vec();
        full.extend([
            ("client_id", client_id.as_str()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
        ]);
        let mut nonce = nonce;
        for _ in 0..2 {
            let mut h = HeaderMap::new();
            let proof = dpop_proof(dpop, "POST", url.as_str(), nonce.as_deref());
            h.insert(
                "dpop",
                HeaderValue::from_str(&proof).map_err(|_| OAuthError::Refused)?,
            );
            let a = self
                .http
                .post_form(url, h, &full, LIMITS)
                .await
                .map_err(|_| OAuthError::Refused)?;
            let new_nonce = a.header("dpop-nonce").map(str::to_owned);
            let wants_nonce = (a.status == 400 || a.status == 401)
                && json_of(&a)
                    .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                    .as_deref()
                    == Some("use_dpop_nonce");
            if new_nonce.is_some() {
                nonce = new_nonce;
            }
            if !wants_nonce {
                return Ok((a, nonce));
            }
        }
        Err(OAuthError::Refused)
    }

    /// Start a sign-in for `who` (a handle or a DID): returns the URL to
    /// send the browser to.
    ///
    /// # Errors
    ///
    /// [`OAuthError`].
    pub async fn start(&self, who: &str) -> Result<Url, OAuthError> {
        let did = self.did_of(who).await?;
        let server = self.server_of(&did, Freshness::Cached).await?;
        let (verifier, challenge) = pkce();
        let state = random(24);
        let dpop = EcKey::generate();
        let redirect = self.client.redirect_uri();
        let form = [
            ("response_type", "code"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", state.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("scope", "atproto"),
            ("login_hint", did.as_str()),
        ];
        let (a, nonce) = self.post(&server, &server.par, &dpop, None, &form).await?;
        if !(a.status == 200 || a.status == 201) {
            return Err(OAuthError::Refused);
        }
        let request_uri = json_of(&a)
            .and_then(|v| {
                v.get("request_uri")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .ok_or(OAuthError::Refused)?;
        let mut to = server.authorize.clone();
        to.query_pairs_mut()
            .append_pair("client_id", &self.client.client_id())
            .append_pair("request_uri", &request_uri);
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, p| p.started.elapsed() < FLOW_TTL);
        pending.insert(
            state,
            Pending {
                did,
                server,
                verifier,
                dpop,
                nonce,
                started: Instant::now(),
            },
        );
        Ok(to)
    }

    /// Finish a sign-in from the callback's `state`, `code` and `iss`:
    /// returns the signed-in DID. The tokens are revoked before returning.
    ///
    /// # Errors
    ///
    /// [`OAuthError`].
    pub async fn finish(&self, state: &str, code: &str, iss: &str) -> Result<String, OAuthError> {
        let p = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(state)
            .filter(|p| p.started.elapsed() < FLOW_TTL)
            .ok_or(OAuthError::UnknownState)?;
        if iss != p.server.issuer {
            return Err(OAuthError::Mismatch);
        }
        let redirect = self.client.redirect_uri();
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect.as_str()),
            ("code_verifier", p.verifier.as_str()),
        ];
        let (a, nonce) = self
            .post(&p.server, &p.server.token, &p.dpop, p.nonce.clone(), &form)
            .await?;
        if a.status != 200 {
            return Err(OAuthError::Refused);
        }
        let body = json_of(&a).ok_or(OAuthError::Refused)?;
        let sub = body.get("sub").and_then(Value::as_str).unwrap_or_default();
        let scope_ok = body
            .get("scope")
            .and_then(Value::as_str)
            .is_some_and(|s| s.split(' ').any(|t| t == "atproto"));
        let tokens: Vec<(&str, String)> = ["access_token", "refresh_token"]
            .into_iter()
            .filter_map(|k| {
                body.get(k)
                    .and_then(Value::as_str)
                    .map(|t| (k, t.to_owned()))
            })
            .collect();
        // Identity only: revoke whatever was issued, whatever comes next.
        if let Some(revoke) = &p.server.revoke {
            for (kind, token) in &tokens {
                let form = [("token", token.as_str()), ("token_type_hint", *kind)];
                match self
                    .post(&p.server, revoke, &p.dpop, nonce.clone(), &form)
                    .await
                {
                    Ok((a, _)) if a.status == 200 => {}
                    _ => tracing::warn!(event = "oauth_revoke_failed", kind = *kind),
                }
            }
        } else {
            tracing::warn!(event = "oauth_revoke_unavailable");
        }
        if sub != p.did || !scope_ok {
            return Err(OAuthError::Mismatch);
        }
        // The issuer must be the authority for this DID now.
        let fresh = self.server_of(sub, Freshness::Fresh).await?;
        if fresh.issuer != p.server.issuer {
            return Err(OAuthError::Mismatch);
        }
        Ok(sub.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_jws_verifies_against_its_published_jwk() {
        use p256::ecdsa::VerifyingKey;
        use p256::ecdsa::signature::Verifier as _;
        let k = EcKey::generate();
        let jwt = k.sign_jwt(&json!({"alg": "ES256"}), &json!({"a": 1}));
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        let jwk = k.public_jwk();
        let mut point = vec![4u8];
        point.extend(URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap());
        point.extend(URL_SAFE_NO_PAD.decode(jwk["y"].as_str().unwrap()).unwrap());
        let vk = VerifyingKey::from_sec1_bytes(&point).unwrap();
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap();
        vk.verify(input.as_bytes(), &sig).unwrap();
    }

    /// Sign-in discovery takes a DNS-verified handle whose HTTPS well-known
    /// is an HTML page, and refuses one whose document does not claim it.
    #[tokio::test]
    async fn sign_in_resolves_a_dns_verified_handle() {
        use crate::clients::http::FetchPolicy;
        use crate::testing::{Reply, StubServer};
        let did = "did:plc:dnsverifiedowner";
        let stub = StubServer::start().await;
        let base = Url::parse(&stub.url()).unwrap();
        let http = HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        });
        let resolver = DidResolver::with(
            http.clone(),
            base.clone(),
            Arc::new(crate::clock::ManualClock::at(Utc::now())),
        );
        let records = HashMap::from([
            ("_atproto.owner.test".to_owned(), vec![format!("did={did}")]),
            ("_atproto.liar.test".to_owned(), vec![format!("did={did}")]),
        ]);
        let handles = HandleResolver::new(http.clone())
            .with_txt_records(records)
            .with_https_host(base);
        let client = Arc::new(Client {
            key: EcKey::generate(),
            base: "https://mod.test".into(),
            name: "cairn".into(),
        });
        let flows = Flows::new(client, http, resolver).with_handles(handles);
        stub.script(
            "GET",
            "/owner.test/.well-known/atproto-did",
            [Reply::status(200).body("<!doctype html><html></html>")],
        );
        stub.script(
            "GET",
            &format!("/{did}"),
            [Reply::json(
                200,
                &json!({"id": did, "alsoKnownAs": ["at://owner.test"], "service": []}),
            )],
        );
        assert_eq!(flows.did_of("@owner.test").await.unwrap(), did);
        assert_eq!(flows.did_of(did).await.unwrap(), did);
        assert_eq!(
            flows.did_of("liar.test").await.unwrap_err(),
            OAuthError::Resolve
        );
        assert_eq!(
            flows.did_of("not a handle").await.unwrap_err(),
            OAuthError::Resolve
        );
    }

    #[test]
    fn the_pkce_challenge_is_s256_of_the_verifier() {
        let (v, c) = pkce();
        assert_eq!(c, b64(&Sha256::digest(v.as_bytes())));
        assert!(v.len() >= 43);
    }

    #[test]
    fn the_thumbprint_is_rfc_7638() {
        // RFC 7638 example uses RSA; check the EC member order and
        // that it is stable and 43 characters (SHA-256, base64url).
        let k = EcKey::from_bytes(&[7u8; 32]).unwrap();
        assert_eq!(k.thumbprint(), k.thumbprint());
        assert_eq!(k.thumbprint().len(), 43);
    }

    #[test]
    fn a_dpop_proof_carries_the_key_method_url_and_nonce() {
        let k = EcKey::generate();
        let p = dpop_proof(&k, "POST", "https://as.example/par", Some("n1"));
        let mut parts = p.split('.');
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap())
                .unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap())
                .unwrap();
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["jwk"], k.public_jwk());
        assert_eq!(claims["htm"], "POST");
        assert_eq!(claims["htu"], "https://as.example/par");
        assert_eq!(claims["nonce"], "n1");
    }
}
