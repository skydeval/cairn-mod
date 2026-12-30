//! UI sign-in with atproto OAuth: cairn is a confidential
//! client (`private_key_jwt`, ES256) using PAR, PKCE (S256) and DPoP. Only
//! the identity is used: the tokens are revoked as soon as the sign-in
//! completes.
//!
//! - **Client metadata** at `/ui/oauth/client-metadata.json` (also the
//!   `client_id`) and the **JWKS** at `/ui/oauth/jwks.json`, both under
//!   `[service] public_url`; the redirect URI is `/ui/oauth/callback`.
//! - **The client key** is `[ui] oauth_key_path`: a P-256 scalar as 64 hex
//!   characters, with the key-file rules (mode `0600`, owned by the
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
//! A pending flow lives in memory for 10 minutes; anyone can start a sign-in,
//! so past [`MAX_PENDING`] the oldest pending sign-in ends, and past
//! [`MAX_PENDING_PER_VISITOR`] from one address that address's oldest.
//!
//! **Flow kinds.** Each pending flow is tagged with its
//! kind ([`FlowKind`]): a member sign-in, a publish session's sign-in as
//! a labeler account, an admin's sign-in as the instance's verifier, or a
//! sign-in as a community labeler's account for in-space labels. Each
//! kind has its own redirect URI ([`CALLBACK_PATH`],
//! [`PUBLISH_CALLBACK_PATH`], [`VERIFIER_CALLBACK_PATH`],
//! [`LABEL_WRITER_CALLBACK_PATH`]), and a callback
//! takes only a flow of the kind its route expects ([`Flows::take`]); a
//! `state` presented to another route is refused and the flow dropped, so
//! one flow's `state` cannot complete another. The client metadata's `scope`
//! declares the publish and verifier scopes too (`atproto`,
//! `repo:app.bsky.labeler.service`, `repo:tools.cairn.report.reasonSet`,
//! `identity:*`, `repo:app.bsky.graph.verification`,
//! `repo:app.nearhorizon.verification.badge`, [`SPACE_LABEL_SCOPE`] and
//! [`GET_COMMUNITY_SCOPE`]), since a request may ask only
//! for scopes the metadata declares; a member sign-in still asks for
//! `atproto` alone. The PKCE verifier, the DPoP key and the tokens live only
//! in memory and are zeroized when dropped, except a kept session
//! ([`Tokens::kept`]; the verifier's, a community labeler account's): its
//! refresh token and DPoP key are kept in the key directory
//! (`crate::ui::verifier`, `crate::ui::label_writer`), and refreshed on use
//! ([`Flows::refresh`]).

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
use crate::visitor::Visitor;
use zeroize::Zeroizing;

/// The client metadata path (also the `client_id`'s path).
pub const CLIENT_METADATA_PATH: &str = "/ui/oauth/client-metadata.json";
/// The JWKS path.
pub const JWKS_PATH: &str = "/ui/oauth/jwks.json";
/// The redirect path of a member sign-in.
pub const CALLBACK_PATH: &str = "/ui/oauth/callback";
/// The redirect path of a publish session.
pub const PUBLISH_CALLBACK_PATH: &str = "/ui/oauth/publish-callback";
/// The redirect path of a sign-in as the verifier.
pub const VERIFIER_CALLBACK_PATH: &str = "/ui/oauth/verifier-callback";
/// The redirect path of a sign-in as a community labeler's account.
pub const LABEL_WRITER_CALLBACK_PATH: &str = "/ui/oauth/label-writer-callback";
/// What a sign-in as the verifier asks for: its two award collections.
pub const VERIFIER_SCOPE: &str =
    "atproto repo:app.bsky.graph.verification repo:app.nearhorizon.verification.badge";
/// The `space:` scope of in-space label writes: `com.atproto.label.record`
/// in `tools.umbrae.space` Umbrae of any authority.
pub const SPACE_LABEL_SCOPE: &str =
    "space:tools.umbrae.space?authority=*&collection=com.atproto.label.record";
/// The `rpc:` scope of asking a community's app, through the account's PDS,
/// whom it names as the community's labeler.
pub const GET_COMMUNITY_SCOPE: &str = "rpc:tools.umbrae.community.getCommunity?aud=*";
/// What a sign-in as a community labeler's account asks for.
pub const LABEL_WRITER_SCOPE: &str = "atproto \
     space:tools.umbrae.space?authority=*&collection=com.atproto.label.record \
     rpc:tools.umbrae.community.getCommunity?aud=*";
/// Every scope the client metadata declares (with the
/// profile and its images, the verifier's collections, and in-space label
/// writes).
pub const DECLARED_SCOPE: &str = "atproto repo:app.bsky.labeler.service \
     repo:tools.cairn.report.reasonSet repo:app.bsky.actor.profile blob:image/* identity:* \
     repo:app.bsky.graph.verification repo:app.nearhorizon.verification.badge \
     space:tools.umbrae.space?authority=*&collection=com.atproto.label.record \
     rpc:tools.umbrae.community.getCommunity?aud=*";

/// One granted scope token split into its prefix, resource and parameters
/// (`space:tools.umbrae.space?authority=*&collection=…`).
type ScopeParts<'a> = (&'a str, &'a str, Vec<(String, String)>);

fn scope_parts(token: &str) -> Option<ScopeParts<'_>> {
    let (prefix, rest) = token.split_once(':')?;
    let (resource, query) = rest.split_once('?').unwrap_or((rest, ""));
    let params = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    Some((prefix, resource, params))
}

/// Whether `scope` (as granted, space separated) lets the session write and
/// delete `com.atproto.label.record`s in `tools.umbrae.space` Umbrae of any
/// authority: a `space:` token for that type whose authority is `*`, whose
/// collections include the label record (or `*`), and whose actions, when
/// named, include create and delete. A server may spell the token its own
/// way, so it is read, not compared.
pub fn grants_space_labels(scope: &str) -> bool {
    scope
        .split(' ')
        .filter_map(scope_parts)
        .any(|(p, r, params)| {
            let all = |k: &str| -> Vec<&str> {
                params
                    .iter()
                    .filter(|(n, _)| n == k)
                    .map(|(_, v)| v.as_str())
                    .collect()
            };
            let has = |k: &str, v: &str| all(k).iter().any(|x| *x == v || *x == "*");
            let actions = all("action");
            p == "space"
                && r == "tools.umbrae.space"
                && all("authority").contains(&"*")
                && has("collection", "com.atproto.label.record")
                && (actions.is_empty()
                    || (actions.contains(&"create") && actions.contains(&"delete")))
        })
}

/// Whether `scope` (as granted) lets the session call
/// `tools.umbrae.community.getCommunity` through its PDS at any audience.
pub fn grants_get_community(scope: &str) -> bool {
    scope
        .split(' ')
        .filter_map(scope_parts)
        .any(|(p, r, params)| {
            p == "rpc"
                && (r == "tools.umbrae.community.getCommunity" || r == "*")
                && params.iter().any(|(k, v)| k == "aud" && v == "*")
        })
}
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

    /// Load the client key file (the key-file rules).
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

    /// The scalar as 64 hex characters (a kept session's DPoP key at rest;
    /// zeroized when dropped).
    pub fn secret_hex(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(&self.0.to_bytes());
        Zeroizing::new(hex::encode(bytes.as_slice()))
    }

    /// A key from [`EcKey::secret_hex`]'s text.
    pub fn from_hex(text: &str) -> Option<Self> {
        let raw = Zeroizing::new(hex::decode(text.trim()).ok()?);
        let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(raw.as_slice().try_into().ok()?);
        Self::from_bytes(&bytes)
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

    /// The redirect URI of a member sign-in.
    pub fn redirect_uri(&self) -> String {
        format!("{}{CALLBACK_PATH}", self.base)
    }

    /// The redirect URI of a publish session.
    pub fn publish_redirect_uri(&self) -> String {
        format!("{}{PUBLISH_CALLBACK_PATH}", self.base)
    }

    /// The redirect URI of a sign-in as the verifier.
    pub fn verifier_redirect_uri(&self) -> String {
        format!("{}{VERIFIER_CALLBACK_PATH}", self.base)
    }

    /// The redirect URI of a sign-in as a community labeler's account.
    pub fn label_writer_redirect_uri(&self) -> String {
        format!("{}{LABEL_WRITER_CALLBACK_PATH}", self.base)
    }

    /// The redirect URI of a flow of `kind`.
    pub fn redirect_for(&self, kind: FlowKind) -> String {
        match kind {
            FlowKind::SignIn => self.redirect_uri(),
            FlowKind::Publish => self.publish_redirect_uri(),
            FlowKind::Verifier => self.verifier_redirect_uri(),
            FlowKind::LabelWriter => self.label_writer_redirect_uri(),
        }
    }

    /// The client metadata document.
    pub fn metadata(&self) -> Value {
        json!({
            "client_id": self.client_id(),
            "client_name": self.name,
            "client_uri": self.base,
            "application_type": "web",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "redirect_uris": [self.redirect_uri(), self.publish_redirect_uri(),
                              self.verifier_redirect_uri(), self.label_writer_redirect_uri()],
            "scope": DECLARED_SCOPE,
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
    dpop_proof_for(key, method, url, nonce, None)
}

/// A DPoP proof for a resource-server call presenting `access` (its `ath`
/// claim, RFC 9449 §4.2), with the server's `nonce` when it gave one.
pub fn dpop_proof_for(
    key: &EcKey,
    method: &str,
    url: &str,
    nonce: Option<&str>,
    access: Option<&str>,
) -> String {
    let mut claims = json!({
        "jti": random(16), "htm": method, "htu": url, "iat": Utc::now().timestamp(),
    });
    if let Some(n) = nonce {
        claims["nonce"] = Value::String(n.to_owned());
    }
    if let Some(t) = access {
        claims["ath"] = Value::String(b64(&Sha256::digest(t.as_bytes())));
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
    /// The authorization server does not grant the scopes asked for
    /// (`invalid_scope` at PAR, or a token answer without them).
    #[error("the authorization server does not grant the scopes this needs")]
    ScopeRefused,
    /// The callback's `state` belongs to a flow of another kind:
    /// refused, and that flow dropped.
    #[error("this sign-in was started for something else")]
    WrongFlow,
}

/// Why a kept session's refresh did not work ([`Flows::refresh`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshError {
    /// The session is over: sign in again.
    Over,
    /// The authorization server did not answer; the session may still be
    /// good.
    Unanswered,
}

/// What a pending flow is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    /// A member signing in to the UI.
    SignIn,
    /// A publish session signing in as a labeler account.
    Publish,
    /// An admin signing in as the instance's verifier (a kept session).
    Verifier,
    /// A member signing in as a community labeler's account, to write its
    /// labels into community posts (a kept session).
    LabelWriter,
}

/// Log a callback that came back without a code: the flow's `kind`, whose it
/// was (empty when unknown) and the `error` the authorization server gave,
/// cut short and quoted, since anyone can write it.
pub fn log_incomplete(kind: FlowKind, did: &str, error: Option<&str>) {
    let error: String = error.unwrap_or_default().chars().take(64).collect();
    tracing::warn!(event = "oauth_sign_in_incomplete", kind = ?kind, did = %did, error = ?error);
}

/// A started flow taken back at its callback ([`Flows::take`]): what the
/// code exchange needs. The verifier and the DPoP key are held only here,
/// in memory, and zeroized when it drops. Its `Debug` shows neither.
pub struct Grant {
    did: String,
    server: Server,
    pds: Url,
    verifier: Zeroizing<String>,
    dpop: EcKey,
    nonce: Option<String>,
    started: Instant,
    kind: FlowKind,
    scope: String,
    /// Who started a sign-in, when the proxy said.
    from: Option<Visitor>,
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Grant")
            .field("did", &self.did)
            .field("issuer", &self.server.issuer)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("sub", &self.sub)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl Grant {
    /// The DID the flow started for.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Its authorization server.
    pub fn server(&self) -> &Server {
        &self.server
    }

    /// The `#atproto_pds` the flow's server was discovered from.
    pub fn pds(&self) -> &Url {
        &self.pds
    }

    /// The scopes it asked for.
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Test builds only: the PKCE verifier (the no-stored-secret tests grep
    /// for it).
    #[cfg(test)]
    pub fn verifier_for_tests(&self) -> String {
        self.verifier.to_string()
    }
}

/// An exchanged code's tokens (zeroized when dropped), and the DPoP key and
/// nonces they are used with. Never written anywhere; its `Debug` shows no
/// token.
pub struct Tokens {
    access: Zeroizing<String>,
    refresh: Option<Zeroizing<String>>,
    dpop: EcKey,
    as_nonce: Option<String>,
    rs_nonce: Option<String>,
    server: Server,
    /// The token answer's `sub`.
    pub sub: String,
    /// The granted scopes.
    pub scope: String,
}

impl Tokens {
    /// Whether every scope of `asked` (space separated) was granted.
    pub fn covers(&self, asked: &str) -> bool {
        let granted: Vec<&str> = self.scope.split(' ').collect();
        asked
            .split(' ')
            .filter(|s| !s.is_empty())
            .all(|s| granted.contains(&s))
    }

    /// Test builds only: the token values (the no-stored-secret tests grep
    /// for them).
    #[cfg(test)]
    pub fn values_for_tests(&self) -> Vec<String> {
        std::iter::once(self.access.to_string())
            .chain(self.refresh.as_ref().map(|r| r.to_string()))
            .filter(|t| !t.is_empty())
            .collect()
    }

    /// Whether an access token is held (a kept session read back holds
    /// none until its first refresh).
    pub fn has_access(&self) -> bool {
        !self.access.is_empty()
    }

    /// The kept form of these tokens, for a session that outlives its
    /// sign-in (the verifier's, a community labeler account's): the refresh
    /// token, the DPoP key, the `sub`, the scope and the authorization
    /// server, as JSON. The access token is not kept. `None` when no refresh
    /// token was issued. Zeroized when dropped; never logged or shown.
    pub fn kept(&self) -> Option<Zeroizing<String>> {
        let refresh = self.refresh.as_ref()?;
        let dpop = self.dpop.secret_hex();
        let mut v = json!({
            "refresh": refresh.as_str(),
            "dpop": dpop.as_str(),
            "sub": self.sub,
            "scope": self.scope,
            "issuer": self.server.issuer,
            "par": self.server.par.as_str(),
            "authorize": self.server.authorize.as_str(),
            "token": self.server.token.as_str(),
            "revoke": self.server.revoke.as_ref().map(Url::as_str),
        });
        let text = Zeroizing::new(v.to_string());
        scrub(&mut v, &["refresh", "dpop"]);
        Some(text)
    }

    /// Tokens read back from [`Tokens::kept`]'s text: no access token
    /// (refresh before use). `None` when the text is not one.
    pub fn from_kept(text: &str) -> Option<Self> {
        let mut v: Value = serde_json::from_str(text).ok()?;
        let built = Self::of_kept(&v);
        scrub(&mut v, &["refresh", "dpop"]);
        built
    }

    fn of_kept(v: &Value) -> Option<Self> {
        let text = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        let url = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(|s| Url::parse(s).ok())
        };
        Some(Self {
            access: Zeroizing::new(String::new()),
            refresh: Some(Zeroizing::new(text("refresh")?)),
            dpop: EcKey::from_hex(v.get("dpop").and_then(Value::as_str)?)?,
            as_nonce: None,
            rs_nonce: None,
            server: Server {
                issuer: text("issuer")?,
                par: url("par")?,
                authorize: url("authorize")?,
                token: url("token")?,
                revoke: url("revoke"),
            },
            sub: text("sub")?,
            scope: text("scope").unwrap_or_default(),
        })
    }
}

/// A refresh answer `v` taken into `t`; nothing changes when it is refused.
fn refreshed(t: &mut Tokens, v: &Value) -> Result<(), OAuthError> {
    let access = v
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or(OAuthError::Refused)?;
    if v.get("sub")
        .and_then(Value::as_str)
        .is_some_and(|s| s != t.sub)
    {
        return Err(OAuthError::Mismatch);
    }
    t.access = Zeroizing::new(access.to_owned());
    if let Some(r) = v.get("refresh_token").and_then(Value::as_str) {
        t.refresh = Some(Zeroizing::new(r.to_owned()));
    }
    if let Some(s) = v.get("scope").and_then(Value::as_str) {
        s.clone_into(&mut t.scope);
    }
    Ok(())
}

/// The token strings of a parsed answer zeroed.
fn scrub(v: &mut Value, keys: &[&str]) {
    use zeroize::Zeroize as _;
    for k in keys {
        if let Some(Value::String(s)) = v.get_mut(*k) {
            s.zeroize();
        }
    }
}

/// What a revocation did (RFC 7009): whether each token was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revoked {
    /// The access token's revocation succeeded.
    pub access: bool,
    /// The refresh token's (true when none was issued).
    pub refresh: bool,
}

impl Revoked {
    /// Both succeeded.
    pub fn ok(self) -> bool {
        self.access && self.refresh
    }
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

/// The sign-in flows: discovery, PAR, the token exchange and revocation;
/// and, when `cairn serve` attached one, the publish sessions
/// ([`crate::ui::publish`]).
#[derive(Debug, Clone)]
pub struct Flows {
    client: Arc<Client>,
    http: HttpClient,
    resolver: DidResolver,
    handles: HandleResolver,
    pending: Arc<Mutex<HashMap<String, Grant>>>,
    publisher: Option<Arc<crate::ui::publish::Publisher>>,
}

/// The most pending flows kept.
pub const MAX_PENDING: usize = 1000;
/// The most pending sign-ins kept for one visitor ([`Visitor`]).
pub const MAX_PENDING_PER_VISITOR: usize = 20;
/// The longest URL read from a server's metadata.
const MAX_URL_BYTES: usize = 2048;

/// Drop the oldest pending sign-in of visitor `from` when it has
/// [`MAX_PENDING_PER_VISITOR`], and the oldest of all at [`MAX_PENDING`].
fn make_room(pending: &mut HashMap<String, Grant>, from: Option<Visitor>) {
    let oldest = |pending: &HashMap<String, Grant>, of: Option<Visitor>| {
        pending
            .iter()
            .filter(|(_, p)| p.kind == FlowKind::SignIn && (of.is_none() || p.from == of))
            .min_by_key(|(_, p)| p.started)
            .map(|(s, _)| s.clone())
    };
    if from.is_some()
        && pending.values().filter(|p| p.from == from).count() >= MAX_PENDING_PER_VISITOR
        && let Some(s) = oldest(pending, from)
    {
        pending.remove(&s);
    }
    if pending.len() >= MAX_PENDING
        && let Some(s) = oldest(pending, None)
    {
        pending.remove(&s);
    }
}

fn url_field(v: &Value, k: &str) -> Option<Url> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|s| s.len() <= MAX_URL_BYTES)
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
            publisher: None,
        }
    }

    /// These flows with the publish sessions of `publisher`.
    #[must_use]
    pub fn with_publisher(mut self, publisher: Arc<crate::ui::publish::Publisher>) -> Self {
        self.publisher = Some(publisher);
        self
    }

    /// The publish sessions, when attached.
    pub fn publisher(&self) -> Option<&Arc<crate::ui::publish::Publisher>> {
        self.publisher.as_ref()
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

    /// The hardened HTTP client every call goes through.
    pub fn http(&self) -> &HttpClient {
        &self.http
    }

    /// The DID resolver (the PLC directory): the account timeline's
    /// PLC audit-log read uses it.
    pub fn resolver(&self) -> &DidResolver {
        &self.resolver
    }

    /// A handle or DID typed into a form, as an account.
    ///
    /// # Errors
    ///
    /// The handle did not resolve both ways, or the DID is malformed.
    pub async fn account(
        &self,
        input: &str,
    ) -> Result<crate::clients::handle::Account, crate::clients::handle::HandleError> {
        crate::clients::handle::account_of(&self.handles, &self.resolver, input).await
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
        Ok(self.discover(did, freshness).await?.0)
    }

    /// `did`'s `#atproto_pds` and the authorization server it names.
    ///
    /// # Errors
    ///
    /// [`OAuthError::Resolve`], [`OAuthError::Metadata`].
    pub async fn discover(
        &self,
        did: &str,
        freshness: Freshness,
    ) -> Result<(Server, Url), OAuthError> {
        let doc = self
            .resolver
            .resolve(did, freshness)
            .await
            .map_err(|_| OAuthError::Resolve)?;
        let pds = doc.pds_endpoint().ok_or(OAuthError::Resolve)?;
        let server = self.server_at(&pds).await?;
        Ok((server, pds))
    }

    async fn server_at(&self, pds: &Url) -> Result<Server, OAuthError> {
        let pr = pds
            .join("/.well-known/oauth-protected-resource")
            .map_err(|_| OAuthError::Metadata)?;
        let pr = self.get_json(&pr).await.ok_or(OAuthError::Metadata)?;
        let issuer = pr
            .get("authorization_servers")
            .and_then(|a| a.get(0))
            .and_then(Value::as_str)
            .filter(|s| s.len() <= MAX_URL_BYTES)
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
        Ok(self.start_with_state(who, None).await?.1)
    }

    /// [`Self::start`], with the flow's `state`, which the browser is given
    /// a hash of ([`super::session::set_sign_in_cookie`]), started by the
    /// visitor `from`.
    ///
    /// # Errors
    ///
    /// [`OAuthError`].
    pub async fn start_with_state(
        &self,
        who: &str,
        from: Option<Visitor>,
    ) -> Result<(String, Url), OAuthError> {
        let did = self.did_of(who).await?;
        self.begin_from(FlowKind::SignIn, &did, "atproto", Freshness::Cached, from)
            .await
    }

    /// Start a flow of `kind` for `did` asking for `scope` (PAR, PKCE,
    /// DPoP, `login_hint` the DID): its `state` and the URL to send the
    /// browser to. A PAR answered `invalid_scope` is
    /// [`OAuthError::ScopeRefused`].
    ///
    /// # Errors
    ///
    /// [`OAuthError`].
    pub async fn begin(
        &self,
        kind: FlowKind,
        did: &str,
        scope: &str,
        freshness: Freshness,
    ) -> Result<(String, Url), OAuthError> {
        self.begin_from(kind, did, scope, freshness, None).await
    }

    async fn begin_from(
        &self,
        kind: FlowKind,
        did: &str,
        scope: &str,
        freshness: Freshness,
        from: Option<Visitor>,
    ) -> Result<(String, Url), OAuthError> {
        let (server, pds) = self.discover(did, freshness).await?;
        let (verifier, challenge) = pkce();
        let verifier = Zeroizing::new(verifier);
        let state = random(24);
        let dpop = EcKey::generate();
        let redirect = self.client.redirect_for(kind);
        let form = [
            ("response_type", "code"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", state.as_str()),
            ("redirect_uri", redirect.as_str()),
            ("scope", scope),
            ("login_hint", did),
        ];
        let (a, nonce) = self.post(&server, &server.par, &dpop, None, &form).await?;
        if !(a.status == 200 || a.status == 201) {
            let error =
                json_of(&a).and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned));
            return Err(if error.as_deref() == Some("invalid_scope") {
                OAuthError::ScopeRefused
            } else {
                OAuthError::Refused
            });
        }
        let request_uri = json_of(&a)
            .and_then(|v| {
                v.get("request_uri")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .ok_or(OAuthError::Refused)?;
        tracing::info!(event = "oauth_sign_in_started", kind = ?kind, did = %did, issuer = %server.issuer);
        let mut to = server.authorize.clone();
        to.query_pairs_mut()
            .append_pair("client_id", &self.client.client_id())
            .append_pair("request_uri", &request_uri);
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, p| p.started.elapsed() < FLOW_TTL);
        make_room(&mut pending, from);
        pending.insert(
            state.clone(),
            Grant {
                did: did.to_owned(),
                server,
                pds,
                verifier,
                dpop,
                nonce,
                started: Instant::now(),
                kind,
                scope: scope.to_owned(),
                from,
            },
        );
        Ok((state, to))
    }

    /// Take the pending flow of the callback's `state` back, for a route
    /// that expects a flow of `kind`, checking the callback's `iss`. The
    /// flow is removed whatever the outcome, so a `state` is used once.
    ///
    /// # Errors
    ///
    /// [`OAuthError::UnknownState`] (none, or expired);
    /// [`OAuthError::WrongFlow`] (a flow of another kind);
    /// [`OAuthError::Mismatch`] (another issuer).
    pub fn take(&self, state: &str, kind: FlowKind, iss: &str) -> Result<Grant, OAuthError> {
        let g = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(state)
            .filter(|p| p.started.elapsed() < FLOW_TTL)
            .ok_or(OAuthError::UnknownState)?;
        if g.kind != kind {
            return Err(OAuthError::WrongFlow);
        }
        if iss != g.server.issuer {
            return Err(OAuthError::Mismatch);
        }
        Ok(g)
    }

    /// Whose pending flow `state` is, if any; the flow stays.
    pub fn pending_did(&self, state: &str) -> Option<String> {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(state)
            .map(|g| g.did.clone())
    }

    /// Whether `state` is a pending sign-in to cairn's UI.
    pub fn is_sign_in(&self, state: &str) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(state)
            .is_some_and(|g| g.kind == FlowKind::SignIn)
    }

    /// Drop the pending flow of `state`, if any (a publish session ended
    /// before its callback).
    pub fn forget(&self, state: &str) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(state);
    }

    /// Exchange `code` for the grant's tokens (the PKCE verifier, the
    /// PAR's DPoP key). Nothing is revoked here: the caller revokes
    /// ([`Flows::revoke`]) whatever happens next.
    ///
    /// # Errors
    ///
    /// [`OAuthError::Refused`] (no tokens were issued).
    pub async fn exchange(&self, g: Grant, code: &str) -> Result<Tokens, OAuthError> {
        let redirect = self.client.redirect_for(g.kind);
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect.as_str()),
            ("code_verifier", g.verifier.as_str()),
        ];
        let (a, nonce) = self
            .post(&g.server, &g.server.token, &g.dpop, g.nonce.clone(), &form)
            .await?;
        if a.status != 200 {
            return Err(OAuthError::Refused);
        }
        let body: Zeroizing<Vec<u8>> = Zeroizing::new(a.body);
        let body: Value = serde_json::from_slice(&body).map_err(|_| OAuthError::Refused)?;
        let text = |k: &str| body.get(k).and_then(Value::as_str).map(str::to_owned);
        let access = text("access_token").ok_or(OAuthError::Refused)?;
        Ok(Tokens {
            access: Zeroizing::new(access),
            refresh: text("refresh_token").map(Zeroizing::new),
            dpop: g.dpop,
            as_nonce: nonce,
            rs_nonce: None,
            server: g.server,
            sub: text("sub").unwrap_or_default(),
            scope: text("scope").unwrap_or_default(),
        })
    }

    /// Refresh `t` at its token endpoint (`grant_type=refresh_token`, with
    /// its DPoP key): a new access token, and the rotated refresh token. An
    /// answer for another `sub` is refused and changes nothing.
    ///
    /// # Errors
    ///
    /// [`RefreshError::Over`] (no refresh token, the server refused it, or
    /// answered for another account: the session is over);
    /// [`RefreshError::Unanswered`] (try again later).
    pub async fn refresh(&self, t: &mut Tokens) -> Result<(), RefreshError> {
        let refresh = t.refresh.clone().ok_or(RefreshError::Over)?;
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ];
        let server = t.server.clone();
        let (a, nonce) = self
            .post(&server, &server.token, &t.dpop, t.as_nonce.clone(), &form)
            .await
            .map_err(|_| RefreshError::Unanswered)?;
        t.as_nonce = nonce;
        if a.status == 429 || a.status >= 500 {
            return Err(RefreshError::Unanswered);
        }
        if a.status != 200 {
            return Err(RefreshError::Over);
        }
        let body: Zeroizing<Vec<u8>> = Zeroizing::new(a.body);
        let mut v: Value = serde_json::from_slice(&body).map_err(|_| RefreshError::Over)?;
        let out = refreshed(t, &v).map_err(|_| RefreshError::Over);
        scrub(&mut v, &["access_token", "refresh_token"]);
        out
    }

    /// Revoke the access and refresh tokens at the authorization server's
    /// `revocation_endpoint` (RFC 7009). A failure is logged
    /// (`oauth_revoke_failed`) and returned, never fatal. A kept session
    /// holding no access token revokes its refresh token alone.
    pub async fn revoke(&self, t: &Tokens) -> Revoked {
        let no_access = t.access.is_empty();
        let Some(endpoint) = &t.server.revoke else {
            tracing::warn!(event = "oauth_revoke_unavailable");
            return Revoked {
                access: no_access,
                refresh: t.refresh.is_none(),
            };
        };
        let mut out = Revoked {
            access: no_access,
            refresh: t.refresh.is_none(),
        };
        let mut nonce = t.as_nonce.clone();
        let tokens = std::iter::once(("access_token", &t.access))
            .filter(|_| !no_access)
            .chain(t.refresh.as_ref().map(|r| ("refresh_token", r)));
        for (kind, token) in tokens {
            let form = [("token", token.as_str()), ("token_type_hint", kind)];
            let ok = match self
                .post(&t.server, endpoint, &t.dpop, nonce.clone(), &form)
                .await
            {
                Ok((a, n)) => {
                    nonce = n;
                    a.status == 200
                }
                Err(_) => false,
            };
            if !ok {
                tracing::warn!(event = "oauth_revoke_failed", kind);
            }
            match kind {
                "access_token" => out.access = ok,
                _ => out.refresh = ok,
            }
        }
        out
    }

    /// A resource-server `POST` of JSON `body` to `url` with the tokens
    /// (`Authorization: DPoP`, a proof with `ath`), retried once with the
    /// server's nonce when it asks for one.
    ///
    /// # Errors
    ///
    /// The fetch failed.
    pub async fn rs_post(
        &self,
        t: &mut Tokens,
        url: &Url,
        body: &Value,
    ) -> Result<Answer, crate::clients::http::FetchError> {
        let bytes = serde_json::to_vec(body).expect("json");
        self.rs_post_bytes(t, url, "application/json", &bytes).await
    }

    /// [`Self::rs_post`] of exactly `body` (`content_type`): an image for
    /// `com.atproto.repo.uploadBlob`.
    ///
    /// # Errors
    ///
    /// The fetch failed.
    pub async fn rs_post_bytes(
        &self,
        t: &mut Tokens,
        url: &Url,
        content_type: &str,
        body: &[u8],
    ) -> Result<Answer, crate::clients::http::FetchError> {
        let mut last = None;
        for _ in 0..2 {
            let mut h = HeaderMap::new();
            let proof = dpop_proof_for(
                &t.dpop,
                "POST",
                url.as_str(),
                t.rs_nonce.as_deref(),
                Some(&t.access),
            );
            if let Ok(v) = HeaderValue::from_str(&proof) {
                h.insert("dpop", v);
            }
            if let Ok(mut v) = HeaderValue::from_str(&format!("DPoP {}", t.access.as_str())) {
                v.set_sensitive(true);
                h.insert(reqwest::header::AUTHORIZATION, v);
            }
            let a = self
                .http
                .post_bytes(url, h, content_type, body.to_vec(), LIMITS)
                .await?;
            if let Some(n) = a.header("dpop-nonce") {
                t.rs_nonce = Some(n.to_owned());
            }
            let wants_nonce = a.status == 401
                && (a
                    .header("www-authenticate")
                    .is_some_and(|w| w.contains("use_dpop_nonce"))
                    || json_of(&a)
                        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                        .as_deref()
                        == Some("use_dpop_nonce"));
            if !wants_nonce {
                return Ok(a);
            }
            last = Some(a);
        }
        Ok(last.expect("two tries"))
    }

    /// A resource-server `GET` of `url` with the tokens, as
    /// [`Self::rs_post`], adding `atproto-proxy: proxy` when given (a call
    /// the PDS forwards to that service).
    ///
    /// # Errors
    ///
    /// The fetch failed.
    pub async fn rs_get(
        &self,
        t: &mut Tokens,
        url: &Url,
        proxy: Option<&str>,
    ) -> Result<Answer, crate::clients::http::FetchError> {
        let mut last = None;
        for _ in 0..2 {
            let mut h = HeaderMap::new();
            let proof = dpop_proof_for(
                &t.dpop,
                "GET",
                url.as_str(),
                t.rs_nonce.as_deref(),
                Some(&t.access),
            );
            if let Ok(v) = HeaderValue::from_str(&proof) {
                h.insert("dpop", v);
            }
            if let Ok(mut v) = HeaderValue::from_str(&format!("DPoP {}", t.access.as_str())) {
                v.set_sensitive(true);
                h.insert(reqwest::header::AUTHORIZATION, v);
            }
            if let Some(p) = proxy
                && let Ok(v) = HeaderValue::from_str(p)
            {
                h.insert("atproto-proxy", v);
            }
            let a = self.http.get(url, h, LIMITS).await?;
            if let Some(n) = a.header("dpop-nonce") {
                t.rs_nonce = Some(n.to_owned());
            }
            let wants_nonce = a.status == 401
                && (a
                    .header("www-authenticate")
                    .is_some_and(|w| w.contains("use_dpop_nonce"))
                    || json_of(&a)
                        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
                        .as_deref()
                        == Some("use_dpop_nonce"));
            if !wants_nonce {
                return Ok(a);
            }
            last = Some(a);
        }
        Ok(last.expect("two tries"))
    }

    /// Finish a sign-in from the callback's `state`, `code` and `iss`:
    /// returns the signed-in DID. The tokens are revoked before returning.
    ///
    /// # Errors
    ///
    /// [`OAuthError`]; a `state` of a publish session is
    /// [`OAuthError::WrongFlow`].
    pub async fn finish(&self, state: &str, code: &str, iss: &str) -> Result<String, OAuthError> {
        let g = self.take(state, FlowKind::SignIn, iss)?;
        let did = g.did.clone();
        let issuer = g.server.issuer.clone();
        let tokens = self.exchange(g, code).await?;
        // Identity only: revoke whatever was issued, whatever comes next.
        self.revoke(&tokens).await;
        let scope_ok = tokens.scope.split(' ').any(|t| t == "atproto");
        if tokens.sub != did || !scope_ok {
            return Err(OAuthError::Mismatch);
        }
        // The issuer must be the authority for this DID now.
        let fresh = self.server_of(&tokens.sub, Freshness::Fresh).await?;
        if fresh.issuer != issuer {
            return Err(OAuthError::Mismatch);
        }
        Ok(tokens.sub.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visitor(ip: &str) -> Option<Visitor> {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-for", ip.parse().unwrap());
        let v = Visitor::of(&h);
        assert!(v.is_some());
        v
    }

    fn pending_flow(kind: FlowKind, started: Instant, from: Option<Visitor>) -> Grant {
        let url = Url::parse("https://as.example/x").unwrap();
        Grant {
            did: "did:plc:szaaaaaaaaaaaaaaaaaaaaaa".into(),
            server: Server {
                issuer: "https://as.example".into(),
                par: url.clone(),
                authorize: url.clone(),
                token: url.clone(),
                revoke: None,
            },
            pds: url,
            verifier: Zeroizing::new("v".into()),
            dpop: EcKey::from_bytes(&[7; 32]).unwrap(),
            nonce: None,
            started,
            kind,
            scope: "atproto".into(),
            from,
        }
    }

    /// One address's sign-in past its share ends its own oldest, never
    /// another's, nor a flow that is no sign-in.
    #[test]
    fn one_addresses_sign_ins_end_its_own_oldest_only() {
        let (a, b) = (visitor("8.8.8.8"), visitor("9.9.9.9"));
        let start = Instant::now();
        let at = |n: usize| start + Duration::from_millis(n as u64);
        let mut pending = HashMap::new();
        // All older than any of a's.
        for (name, kind, from) in [
            ("b", FlowKind::SignIn, b),
            ("unnamed", FlowKind::SignIn, None),
            ("publish", FlowKind::Publish, None),
        ] {
            make_room(&mut pending, from);
            pending.insert(name.to_owned(), pending_flow(kind, start, from));
        }
        for n in 1..=MAX_PENDING_PER_VISITOR {
            make_room(&mut pending, a);
            pending.insert(format!("a{n}"), pending_flow(FlowKind::SignIn, at(n), a));
        }
        assert_eq!(pending.len(), 3 + MAX_PENDING_PER_VISITOR);
        make_room(&mut pending, a);
        assert!(!pending.contains_key("a1"), "its oldest ended");
        assert_eq!(pending.len(), 2 + MAX_PENDING_PER_VISITOR, "and no other");
        for kept in ["b", "unnamed", "publish", "a2"] {
            assert!(pending.contains_key(kept), "{kept}");
        }
        // Requests with no known address share no limit of their own.
        for n in 0..=MAX_PENDING_PER_VISITOR {
            make_room(&mut pending, None);
            pending.insert(
                format!("u{n}"),
                pending_flow(FlowKind::SignIn, at(100 + n), None),
            );
        }
        assert!(pending.contains_key("unnamed") && pending.contains_key("u0"));
    }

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
        let did = "did:plc:dnsverifiedownerzaaaaaaa";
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
        // RFC 7638 §3.1's example uses RSA; check the EC member order and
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
