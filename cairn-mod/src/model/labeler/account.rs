//! Creating a labeler's account at a PDS for a cairn-hosted `did:web`
//! (wizard step 3), so the owner does not have to.
//!
//! The steps ([`create`]):
//!
//! 1. **Temporary key.** A fresh k256 key; while the request runs, the
//!    identity's served document names its `did:key` as `#atproto`, the PDS
//!    as `#atproto_pds` and `at://<handle>` in `alsoKnownAs`
//!    ([`super::registry::Provisional`], in memory only). A handle that is
//!    the identity's host is proved by its `/.well-known/atproto-did`; any
//!    other needs a DNS TXT record.
//! 2. **The DID proof.** An ES256K service JWT signed with the temporary
//!    key: `iss` the labeler's DID, `aud` the PDS's DID (its
//!    `describeServer` `did`), `lxm` `com.atproto.server.createAccount`, a
//!    random `jti`, three minutes' life. The private half is then dropped
//!    (zeroed).
//! 3. **Create** ([`Route`]): the standard
//!    `com.atproto.server.createAccount` with the proof as bearer (an invite
//!    code when the PDS wants one), or, at a PDS that has registered this
//!    cairn ([`probe`]), its `createLabelerAccount` with the primary public
//!    labeler's service JWT and the proof in the body, no invite needed.
//!    The account starts deactivated.
//! 4. **Repo key.** The PDS's signing key: from the trusted call's answer,
//!    or `com.atproto.identity.getRecommendedDidCredentials`. It is stored
//!    as `repo_key` with the PDS and the handle, replacing the temporary key
//!    in the document.
//! 5. **Activate.** `com.atproto.server.activateAccount`, retried with a
//!    short backoff (the PDS may have read a cached document).
//!
//! The Publish screen's **Add account** and **Recreate account** ([`add`])
//! run the same steps for an active labeler's public identity, on the
//! linked Locus ([`super::linked_locus`]) and by the trusted path only.
//!
//! **Secrets.** The password, the tokens and the temporary key are held in
//! memory for the request only, zeroed when dropped; none is stored, logged
//! or put in the audit row, which names the DID, handle, PDS and repo key.
//! The trusted path takes no password at all: Locus refuses every sign-in to
//! an account it made for cairn, so there is none to give.
//!
//! **Failures.** Before or at the create call nothing is created or saved
//! ([`AccountError::Refused`]). After it, on the standard path, the PDS and
//! handle are saved and the error says what state the account is in
//! ([`AccountError::Partial`]); [`finish`] then signs in with the password
//! and completes steps 4 and 5. On the trusted path nobody can sign in to
//! finish it, so an account that was not activated is deleted again
//! (`deleteLabelerAccount`, at once or through the deletion outbox) and
//! nothing is saved.

use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
use serde_json::{Value, json};
use sqlx::PgPool;
use zeroize::{Zeroize, Zeroizing};

use super::Registry;
use super::locus::{Fallback, TrustLink};
use super::registry::{DocMode, Identity, Provisional, Side};
use super::setup::{self, SetupError};
use crate::auth::jwt::{self, Claims, Header};
use crate::auth::key::SigningKey;
use crate::clients::http::{Answer, HttpClient, Limits};

/// `createAccount`, the DID proof's `lxm`.
pub const CREATE_ACCOUNT: &str = "com.atproto.server.createAccount";
pub use super::locus::nsid::{CREATE_LABELER_ACCOUNT, GET_LABELER_ACCESS};
const DESCRIBE: &str = "com.atproto.server.describeServer";
const CREDENTIALS: &str = "com.atproto.identity.getRecommendedDidCredentials";
const ACTIVATE: &str = "com.atproto.server.activateAccount";
const CREATE_SESSION: &str = "com.atproto.server.createSession";

pub(super) const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(20),
    max_bytes: 64 * 1024,
};
/// The DID proof's life.
const PROOF_LIFETIME: i64 = 180;
/// The waits before each activation try.
const ACTIVATE_BACKOFF: [u64; 4] = [0, 1, 2, 4];

/// What the member typed.
pub struct Form {
    /// The PDS URL.
    pub pds_url: String,
    /// The handle.
    pub handle: String,
    /// The account's email.
    pub email: String,
    /// The password (sent to the PDS only; the trusted path takes none).
    pub password: Zeroizing<String>,
    /// An invite code, or empty.
    pub invite_code: String,
}

/// Why the account was not (fully) made.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    /// Nothing was created at the PDS and nothing saved; what the member is
    /// told.
    #[error("{0}")]
    Refused(String),
    /// The account exists at the PDS; what was saved and what to do next.
    #[error("{0}")]
    Partial(String),
    /// A database error.
    #[error(transparent)]
    Setup(#[from] SetupError),
}

fn refused(s: impl Into<String>) -> AccountError {
    AccountError::Refused(s.into())
}

/// The request's facts.
pub struct Ctx<'a> {
    /// The database.
    pub pool: &'a PgPool,
    /// The outbound client.
    pub http: &'a HttpClient,
    /// The registry (the served document reads it).
    pub registry: &'a Registry,
    /// The trust link's signer (the trusted path), when set.
    pub signer: Option<&'a TrustLink>,
    /// The member.
    pub actor: &'a str,
    /// The labeler.
    pub labeler_id: i64,
    /// Its identity.
    pub side: Side,
}

/// How the account is created (step 3): only the create call differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `com.atproto.server.createAccount`, the proof as bearer.
    Standard,
    /// The PDS has registered this cairn: `createLabelerAccount`.
    Trusted,
}

/// Every string in `v` zeroed.
fn scrub(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(scrub),
        Value::Object(o) => o.values_mut().for_each(scrub),
        _ => {}
    }
}

/// Field `k` of `v`, taken out.
fn take_secret(v: &mut Value, k: &str) -> Option<Zeroizing<String>> {
    match v.get_mut(k).map(Value::take) {
        Some(Value::String(s)) => Some(Zeroizing::new(s)),
        _ => None,
    }
}

/// An answer's JSON, its body zeroed.
pub(super) fn body_of(mut a: Answer) -> Value {
    let v = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
    a.body.zeroize();
    v
}

/// The PDS's own words for a refusal: `error: message`.
fn pds_words(a: Answer) -> String {
    let status = a.status;
    let mut v = body_of(a);
    let error = v["error"].as_str().unwrap_or_default().to_owned();
    let message = v["message"].as_str().unwrap_or_default().to_owned();
    scrub(&mut v);
    match (error.is_empty(), message.is_empty() || message == error) {
        (true, true) => format!("HTTP {status}"),
        (false, true) => error,
        (true, false) => message,
        (false, false) => format!("{error}: {message}"),
    }
}

pub(super) fn xrpc(pds: &str, nsid: &str) -> Result<url::Url, AccountError> {
    url::Url::parse(&format!("{}/xrpc/{nsid}", pds.trim_end_matches('/')))
        .map_err(|_| refused("The PDS URL is not a URL."))
}

pub(super) fn bearer(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    let mut value = Zeroizing::new(format!("Bearer {token}"));
    if let Ok(mut v) = HeaderValue::from_str(&value) {
        v.set_sensitive(true);
        h.insert(AUTHORIZATION, v);
    }
    value.zeroize();
    h
}

/// The PDS's DID, from `describeServer`.
pub(super) async fn pds_did(http: &HttpClient, pds: &str) -> Result<String, AccountError> {
    let a = http
        .get(&xrpc(pds, DESCRIBE)?, HeaderMap::new(), LIMITS)
        .await
        .map_err(|e| refused(format!("The PDS at {pds} could not be reached: {e}.")))?;
    if a.status != 200 {
        return Err(refused(format!(
            "The PDS at {pds} did not describe itself: {}.",
            pds_words(a)
        )));
    }
    match body_of(a)["did"].as_str() {
        Some(d) if d.starts_with("did:") => Ok(d.to_owned()),
        _ => Err(refused(format!("The PDS at {pds} names no DID."))),
    }
}

/// Whether the PDS at `pds` (DID `aud`) has registered this cairn: its
/// `getLabelerAccess`, called as the primary public labeler. Any answer but
/// `200 {registered: true}` (`403 NotRegisteredLabeler`, `404` or `501`
/// from another PDS, an unreachable one) is the standard path.
pub async fn probe(http: &HttpClient, signer: Option<&TrustLink>, pds: &str, aud: &str) -> Access {
    let standard = |why: String| {
        tracing::info!(event = "labeler_access_probe", pds, route = "standard", why = %why);
        Access {
            route: Route::Standard,
            cap: None,
            handle_domains: Vec::new(),
            why,
        }
    };
    let Some(signer) = signer else {
        return standard("this cairn has no service signing key loaded".into());
    };
    let Ok(url) = xrpc(pds, GET_LABELER_ACCESS) else {
        return standard("the PDS URL is not usable".into());
    };
    let a = match signer
        .get(http, &url, aud, GET_LABELER_ACCESS, LIMITS)
        .await
    {
        Ok((a, _)) => a,
        Err(e) => return standard(format!("the PDS could not be reached: {e}")),
    };
    let status = a.status;
    let v = body_of(a);
    if status != 200 {
        let name = v["error"].as_str().unwrap_or("");
        let msg = v["message"].as_str().unwrap_or("");
        return standard(match (status, name) {
            (403, "NotRegisteredLabeler") => {
                "this PDS has not registered this cairn (NotRegisteredLabeler)".to_owned()
            }
            (404 | 501, _) => "this PDS does not offer the cairn trust link".to_owned(),
            _ => format!("the PDS answered {status} {name}: {msg}"),
        });
    }
    if v["registered"].as_bool() != Some(true) {
        return standard("the PDS answered without registered: true".into());
    }
    Access {
        why: String::new(),
        route: Route::Trusted,
        cap: v["cap"]
            .as_u64()
            .map(|cap| (cap, v["used"].as_u64().unwrap_or(0))),
        handle_domains: v["handleDomains"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    }
}

/// What a PDS offers this cairn ([`probe`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// The create route.
    pub route: Route,
    /// A trusted PDS's cap on this cairn's labeler accounts: `(cap, used)`.
    pub cap: Option<(u64, u64)>,
    /// A trusted PDS's handle domains (suggestions; a handle that is the
    /// identity's host works too).
    pub handle_domains: Vec<String>,
    /// Why the standard route was taken (empty when trusted): shown on the
    /// step page and logged, so a refusal is never silent.
    pub why: String,
}

/// What the PDS at `pds_url` offers, for the step page: `None` when it
/// cannot be described.
pub async fn access_for(
    http: &HttpClient,
    signer: Option<&TrustLink>,
    pds_url: &str,
) -> Option<Access> {
    let pds = setup::pds_of(pds_url).ok()?;
    let aud = pds_did(http, &pds).await.ok()?;
    Some(probe(http, signer, &pds, &aud).await)
}

/// The DID proof: an ES256K token signed with `key`, `iss` the new
/// account's DID.
fn did_proof(key: &SigningKey, did: &str, aud: &str) -> Zeroizing<String> {
    let now = chrono::Utc::now().timestamp();
    let header = Header {
        alg: "ES256K".to_owned(),
        typ: Some("JWT".to_owned()),
    };
    let claims = Claims {
        iss: did.to_owned(),
        aud: aud.to_owned(),
        exp: now + PROOF_LIFETIME,
        iat: now,
        jti: hex::encode(proto_blue::crypto::random_bytes(16)),
        lxm: CREATE_ACCOUNT.to_owned(),
    };
    Zeroizing::new(jwt::assemble(&header, &claims, |input| {
        key.sign(input).to_vec()
    }))
}

/// Serves an identity's provisional entries until dropped.
struct Served<'a> {
    registry: &'a Registry,
    identity: i64,
}

impl Drop for Served<'_> {
    fn drop(&mut self) {
        self.registry.clear_provisional(self.identity);
    }
}

/// What the create call gave back.
struct Created {
    access: Zeroizing<String>,
    /// The PDS's signing key, when the answer names it.
    signing_key: Option<String>,
    /// The PDS endpoint the answer names, for `#atproto_pds`.
    pds_endpoint: Option<String>,
}

/// The identity, checked: a draft's cairn-hosted `did:web`.
fn identity_of(ctx: &Ctx<'_>) -> Result<Identity, AccountError> {
    let entry = ctx
        .registry
        .entry(ctx.labeler_id)
        .ok_or_else(|| refused("No such labeler."))?;
    let l = entry.labeler.get();
    let i = l
        .identity(ctx.side)
        .cloned()
        .ok_or_else(|| refused("Set the identity first."))?;
    if i.doc_mode != DocMode::CairnWeb {
        return Err(refused(
            "cairn creates accounts only for a did:web whose document it hosts.",
        ));
    }
    Ok(i)
}

/// Why an account is created: the wizard's step 3, or the Publish page's
/// Add or Recreate account ([`add`]), which take the trusted path only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Wizard,
    Add,
    Recreate,
}

/// What a create call's refusals are told in: the PDS's cap on this
/// cairn's accounts, when its probe named one, and whether this recreates
/// an account the PDS deleted.
#[derive(Debug, Clone, Copy)]
struct Words {
    cap: Option<u64>,
    recreate: bool,
}

/// The create call (step 3), by `route`. Nothing is created on an error.
async fn create_call(
    ctx: &Ctx<'_>,
    route: Route,
    pds: &str,
    aud: &str,
    body: &mut Value,
    proof: &str,
    said: Words,
) -> Result<Created, AccountError> {
    let answer = match route {
        Route::Standard => {
            ctx.http
                .post_json(&xrpc(pds, CREATE_ACCOUNT)?, bearer(proof), body, LIMITS)
                .await
        }
        Route::Trusted => {
            let Some(signer) = ctx.signer else {
                return Err(refused(
                    "This cairn has no key loaded for the Locus trust link.",
                ));
            };
            body["didProof"] = Value::String(proof.to_owned());
            // `bodyHash` covers this JSON, the proof included.
            signer
                .post_json(
                    ctx.http,
                    &xrpc(pds, CREATE_LABELER_ACCOUNT)?,
                    aud,
                    CREATE_LABELER_ACCOUNT,
                    body,
                    LIMITS,
                    Fallback::LabelKey,
                )
                .await
                .map(|(a, _)| a)
        }
    };
    scrub(body);
    let a = answer.map_err(|e| {
        refused(if e.may_have_been_sent() {
            format!(
                "The PDS did not answer the create call ({e}); it may have created the account. \
                 Check at the PDS before trying again."
            )
        } else {
            format!("The PDS at {pds} could not be reached: {e}.")
        })
    })?;
    if a.status != 200 {
        let status = a.status;
        let words = pds_words(a);
        return Err(refused(if words.starts_with("LabelerAccountCapReached") {
            // Every account ever created counts, deleted ones included.
            let n = said.cap.map_or_else(|| "its".to_owned(), |c| c.to_string());
            format!(
                "This cairn has used all {n} account slots on this Locus ({words}); ask the \
                 Locus admin to raise the cap. Nothing was created."
            )
        } else if said.recreate && words.starts_with("AlreadyExists") {
            // A Locus deletes an account asynchronously; until it has, the DID
            // still has a repo there.
            format!(
                "Locus is still deleting the old account; try again in a minute ({words}). \
                 Nothing was created."
            )
        } else if route == Route::Trusted && status == 401 && !words.starts_with("InvalidDidProof")
        {
            format!("The PDS refused this cairn's token: {words}. Nothing was created.")
        } else {
            format!("The PDS refused to create the account: {words}.")
        }));
    }
    let mut v = body_of(a);
    let access = take_secret(&mut v, "accessJwt");
    let signing_key = v["signingKey"].as_str().map(str::to_owned);
    let pds_endpoint = v["pdsEndpoint"]
        .as_str()
        .and_then(|e| setup::pds_of(e).ok());
    scrub(&mut v);
    match access {
        Some(access) if !access.is_empty() => Ok(Created {
            access,
            signing_key,
            pds_endpoint,
        }),
        _ => Err(AccountError::Partial(
            "The PDS created the account but sent no session; nothing was saved. Sign in to it \
             at the PDS to finish by hand."
                .into(),
        )),
    }
}

/// The PDS's recommended `#atproto` key, with the account's session.
async fn recommended_key(ctx: &Ctx<'_>, pds: &str, access: &str) -> Result<String, String> {
    let url = xrpc(pds, CREDENTIALS).map_err(|e| e.to_string())?;
    let a = ctx
        .http
        .get(&url, bearer(access), LIMITS)
        .await
        .map_err(|e| e.to_string())?;
    if a.status != 200 {
        return Err(pds_words(a));
    }
    match body_of(a)["verificationMethods"]["atproto"].as_str() {
        Some(k) if k.starts_with("did:key:z") => Ok(k.to_owned()),
        _ => Err("the answer names no did:key".into()),
    }
}

/// `activateAccount`, retried with a short backoff.
async fn activate(ctx: &Ctx<'_>, pds: &str, access: &str) -> Result<(), String> {
    let url = xrpc(pds, ACTIVATE).map_err(|e| e.to_string())?;
    let mut last = String::new();
    for wait in ACTIVATE_BACKOFF {
        tokio::time::sleep(Duration::from_secs(wait)).await;
        match ctx.http.post_empty(&url, bearer(access), LIMITS).await {
            Ok(a) if a.status == 200 => return Ok(()),
            Ok(a) => last = pds_words(a),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

/// Steps 4 and 5 with the account's session: the repo key (from `known`, or
/// asked for), stored with the PDS and handle; then activation.
async fn complete(
    ctx: &Ctx<'_>,
    did: &str,
    pds: &str,
    handle: &str,
    access: &str,
    known: Option<String>,
    served: Option<Served<'_>>,
) -> Result<(), AccountError> {
    let key = match known.filter(|k| k.starts_with("did:key:z")) {
        Some(k) => Ok(k),
        None => recommended_key(ctx, pds, access).await,
    };
    let key = match key {
        Ok(k) => k,
        Err(e) => {
            setup::set_created_account(
                ctx.pool,
                ctx.actor,
                ctx.labeler_id,
                ctx.side,
                pds,
                handle,
                None,
            )
            .await?;
            ctx.registry
                .reload(ctx.labeler_id)
                .await
                .map_err(SetupError::from)?;
            return Err(AccountError::Partial(format!(
                "The account {did} was created at {pds} as {handle}, but cairn could not read its \
                 repo key: {e}. It is deactivated. The PDS and handle are saved; finish below with \
                 the password."
            )));
        }
    };
    setup::set_created_account(
        ctx.pool,
        ctx.actor,
        ctx.labeler_id,
        ctx.side,
        pds,
        handle,
        Some(&key),
    )
    .await?;
    ctx.registry
        .reload(ctx.labeler_id)
        .await
        .map_err(SetupError::from)?;
    // The document now names the PDS's key, not the temporary one.
    drop(served);
    tracing::info!(event = "labeler_account_created", did, handle, pds);
    activate(ctx, pds, access).await.map_err(|e| {
        AccountError::Partial(format!(
            "The account {did} was created at {pds} as {handle} and its repo key is saved, but the \
             PDS would not activate it: {e}. Finish below with the password to try again."
        ))
    })?;
    tracing::info!(event = "labeler_account_activated", did, pds);
    Ok(())
}

/// Create the identity's account at the form's PDS (see the module doc);
/// the route it took.
///
/// # Errors
///
/// [`AccountError`].
pub async fn create(ctx: &Ctx<'_>, form: Form) -> Result<Route, AccountError> {
    create_as(ctx, form, Purpose::Wizard).await
}

async fn create_as(ctx: &Ctx<'_>, form: Form, purpose: Purpose) -> Result<Route, AccountError> {
    let i = identity_of(ctx)?;
    let pds = setup::pds_of(&form.pds_url).map_err(|e| refused(e.to_string()))?;
    let handle = crate::clients::handle::normalize(&form.handle)
        .map_err(|_| refused("The handle is not a domain name."))?;
    let email = form.email.trim().to_owned();
    if !email.contains('@') {
        return Err(refused("Give the account's email address."));
    }
    let aud = pds_did(ctx.http, &pds).await?;
    let access = probe(ctx.http, ctx.signer, &pds, &aud).await;
    let route = access.route;
    if purpose != Purpose::Wizard && route != Route::Trusted {
        return Err(refused(format!("{NEEDS_LOCUS} ({}).", access.why)));
    }
    let said = Words {
        cap: access.cap.map(|(cap, _)| cap),
        recreate: purpose == Purpose::Recreate,
    };
    if route == Route::Standard && form.password.is_empty() {
        return Err(refused("Give the account a password."));
    }
    // Step 1: the temporary key, served for this request only.
    let key = SigningKey::generate();
    ctx.registry.set_provisional(
        i.id,
        Provisional {
            pds_url: pds.clone(),
            repo_key: key.did_key(),
            handle: handle.clone(),
        },
    );
    let served = Served {
        registry: ctx.registry,
        identity: i.id,
    };
    // Step 2: the proof; the private key is dropped (zeroed) at once.
    let proof = did_proof(&key, &i.did, &aud);
    drop(key);
    let mut body = json!({"did": i.did, "handle": handle, "email": email});
    if route == Route::Standard {
        // The trusted path sends none: nobody signs in to such an account.
        body["password"] = form.password.as_str().into();
    }
    drop(form.password);
    let invite = form.invite_code.trim();
    if route == Route::Standard && !invite.is_empty() {
        body["inviteCode"] = invite.into();
    }
    if route == Route::Trusted {
        // The PDS notifies cairn of what it created; this is what cairn asked
        // for ([`super::notify_account`]).
        if let Err(e) = setup::record_account_request(
            ctx.pool,
            ctx.actor,
            ctx.labeler_id,
            ctx.side,
            &i.did,
            &handle,
            &pds,
            &aud,
        )
        .await
        {
            scrub(&mut body);
            return Err(e.into());
        }
    }
    let created = match create_call(ctx, route, &pds, &aud, &mut body, &proof, said).await {
        Err(AccountError::Partial(why)) if route == Route::Trusted => {
            return Err(abandon(ctx, &i.did, &pds, &why).await);
        }
        other => other?,
    };
    drop(proof);
    // A trusted PDS names its endpoint for `#atproto_pds`.
    let pds = created.pds_endpoint.clone().unwrap_or(pds);
    match complete(
        ctx,
        &i.did,
        &pds,
        &handle,
        &created.access,
        created.signing_key,
        Some(served),
    )
    .await
    {
        Err(AccountError::Partial(why)) if route == Route::Trusted => {
            Err(abandon(ctx, &i.did, &pds, &why).await)
        }
        other => other.map(|()| route),
    }
}

/// Said where no linked Locus can take an account ([`add`]).
pub const NEEDS_LOCUS: &str =
    "Adding an account needs a linked Aurora Locus. Register this cairn on a Locus first.";

/// The handle an added account takes: the identity's own host when cairn
/// serves that handle's proof (a `did:web` of its origin's host,
/// [`crate::xrpc::discovery::handle_proof`]); else its host's first label
/// under the Locus's first handle domain, as the wizard's step 3 offers.
pub fn handle_for(i: &Identity, handle_domains: &[String]) -> Option<String> {
    let origin = crate::config::NormalizedUrl::parse(&i.origin).ok()?;
    if i.did == crate::xrpc::discovery::did_web_of(&origin) {
        return Some(origin.host().to_owned());
    }
    let label = i.host.split('.').next().filter(|l| !l.is_empty())?;
    let domain = handle_domains.first()?.trim_start_matches('.');
    (!domain.is_empty()).then(|| format!("{label}.{domain}"))
}

/// How [`add`] stands for an identity: what the Publish page offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddKind {
    /// No account: Add account.
    Add,
    /// Its PDS says the account is gone: Recreate account.
    Recreate,
}

/// Add a cairn-managed account for public identity `ctx.side` (a
/// cairn-hosted `did:web` with none) at the linked Locus `locus`, or
/// recreate one its PDS says is gone (`RepoNotFound` or `deleted`): the
/// wizard's step-3 trusted path ([`create`]), and only that path, so nobody
/// can sign in to the account. The temporary key and the handle proof are
/// served before `createLabelerAccount`; the account's `signingKey` and
/// `pdsEndpoint` are stored, and so served as `#atproto` and
/// `#atproto_pds`, before `activateAccount`; a failure after the create
/// deletes the account again (`deleteLabelerAccount`) and clears the
/// identity's account fields. Never a twin (it has no account by design),
/// never over an account that is there or taken down, suspended or
/// deactivated (only the PDS admin restores those), and not while an
/// earlier account's deletion is still queued.
///
/// # Errors
///
/// [`AccountError`]: [`AccountError::Refused`] when nothing was created.
pub async fn add(ctx: &Ctx<'_>, locus: &str, email: &str) -> Result<AddKind, AccountError> {
    if ctx.side != Side::Public {
        return Err(refused(
            "A kryphocron twin has no account, by design; nothing was created.",
        ));
    }
    let i = identity_of(ctx)?;
    let kind = match &i.pds_url {
        None => AddKind::Add,
        Some(pds) => {
            let url = url::Url::parse(pds)
                .map_err(|_| refused("The identity's PDS URL is not usable."))?;
            match super::publish::account_at(ctx.http, &url, &i.did).await {
                Some(super::publish::ReadBack::AccountGone) => AddKind::Recreate,
                Some(super::publish::ReadBack::AccountDown(s)) => {
                    let s = if s == "takendown" {
                        "taken down"
                    } else {
                        s.as_str()
                    };
                    return Err(refused(format!(
                        "The account is {s} on its PDS; the PDS admin must restore it. cairn does \
                         not recreate it."
                    )));
                }
                _ => {
                    return Err(refused(
                        "The identity's account is still at its PDS; nothing was created.",
                    ));
                }
            }
        }
    };
    let pending: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM labeler_account_deletion WHERE did = $1)")
            .bind(&i.did)
            .fetch_one(ctx.pool)
            .await
            .map_err(SetupError::from)?;
    if pending {
        return Err(refused(
            "cairn is still deleting an earlier account of this identity at its PDS; try again in \
             a few minutes.",
        ));
    }
    let pds = setup::pds_of(locus).map_err(|e| refused(format!("{NEEDS_LOCUS} ({e}).")))?;
    let aud = pds_did(ctx.http, &pds)
        .await
        .map_err(|e| refused(format!("{NEEDS_LOCUS} ({e})")))?;
    let access = probe(ctx.http, ctx.signer, &pds, &aud).await;
    if access.route != Route::Trusted {
        return Err(refused(format!("{NEEDS_LOCUS} ({}).", access.why)));
    }
    let handle = handle_for(&i, &access.handle_domains).ok_or_else(|| {
        refused("cairn has no handle to give the account: its DID is not its host's did:web, and the Locus names no handle domain.")
    })?;
    let form = Form {
        pds_url: pds,
        handle,
        email: email.to_owned(),
        password: Zeroizing::new(String::new()),
        invite_code: String::new(),
    };
    let purpose = match kind {
        AddKind::Add => Purpose::Add,
        AddKind::Recreate => Purpose::Recreate,
    };
    create_as(ctx, form, purpose).await?;
    Ok(kind)
}

/// A trusted-path account that was not activated: nobody can sign in to
/// finish it (Locus refuses every sign-in to it), so it is deleted again
/// (`deleteLabelerAccount` now, or through the deletion outbox) and the
/// identity's account fields are cleared. The error to show.
async fn abandon(ctx: &Ctx<'_>, did: &str, pds: &str, why: &str) -> AccountError {
    tracing::warn!(event = "labeler_account_abandoned", did, pds, why);
    let now = match ctx.signer {
        Some(t) => matches!(
            super::account_delete::deliver(ctx.http, t, pds, did).await,
            super::account_delete::Outcome::Done { .. }
        ),
        None => false,
    };
    let queued = if now {
        Ok(())
    } else {
        sqlx::query(
            "INSERT INTO labeler_account_deletion (did, pds_url, attempts, next_attempt_at)
             VALUES ($1, $2, 0, clock_timestamp())
             ON CONFLICT (did) DO UPDATE SET pds_url = EXCLUDED.pds_url, attempts = 0,
                                             next_attempt_at = EXCLUDED.next_attempt_at",
        )
        .bind(did)
        .bind(pds)
        .execute(ctx.pool)
        .await
        .map(|_| ())
    };
    if let Err(e) =
        setup::clear_created_account(ctx.pool, ctx.actor, ctx.labeler_id, ctx.side, why).await
    {
        return e.into();
    }
    if let Err(e) = ctx.registry.reload(ctx.labeler_id).await {
        return SetupError::from(e).into();
    }
    if let Err(e) = queued {
        return SetupError::from(e).into();
    }
    AccountError::Refused(if now {
        format!(
            "The PDS created the account but it could not be finished ({why}). Nobody can sign in \
             to an account the PDS made for cairn, so cairn deleted it again; nothing is kept. Try \
             again."
        )
    } else {
        format!(
            "The PDS created the account but it could not be finished ({why}). Nobody can sign in \
             to an account the PDS made for cairn, so cairn will delete it there shortly; nothing \
             is kept. Try again in a few minutes."
        )
    })
}

/// Finish an account cairn created whose repo key or activation failed:
/// sign in with `password` at the stored PDS as the stored handle, then
/// steps 4 and 5.
///
/// # Errors
///
/// [`AccountError`]; a refused sign-in changes nothing.
pub async fn finish(ctx: &Ctx<'_>, password: Zeroizing<String>) -> Result<(), AccountError> {
    let i = identity_of(ctx)?;
    let (Some(pds), Some(handle)) = (i.pds_url.clone(), i.handle.clone()) else {
        return Err(refused("There is no account cairn created to finish."));
    };
    let mut body = json!({"identifier": handle, "password": password.as_str()});
    drop(password);
    let answer = ctx
        .http
        .post_json(
            &xrpc(&pds, CREATE_SESSION)?,
            HeaderMap::new(),
            &body,
            LIMITS,
        )
        .await;
    scrub(&mut body);
    let a = answer.map_err(|e| refused(format!("The PDS at {pds} could not be reached: {e}.")))?;
    if a.status != 200 {
        return Err(refused(format!(
            "The PDS refused the sign-in: {}.",
            pds_words(a)
        )));
    }
    let mut v = body_of(a);
    let access = take_secret(&mut v, "accessJwt");
    scrub(&mut v);
    let Some(access) = access else {
        return Err(refused("The PDS sent no session."));
    };
    complete(ctx, &i.did, &pds, &handle, &access, None, None).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use proto_blue::crypto::{K256Keypair, Verifier as _, k256_compress_pubkey, parse_multikey};

    use super::*;

    /// The DID proof is an ES256K token over the new DID, for the PDS's
    /// DID and `createAccount`, with a `jti`, verifying under the temporary
    /// key's `did:key`.
    #[test]
    fn the_did_proof_verifies_under_the_temporary_key() {
        let key = SigningKey::generate();
        let did_key = key.did_key();
        let t = did_proof(&key, "did:web:l.example", "did:web:pds.example");
        let p = jwt::parse(&t).unwrap();
        assert_eq!(p.header.alg, "ES256K");
        assert_eq!(p.claims.iss, "did:web:l.example");
        assert_eq!(p.claims.aud, "did:web:pds.example");
        assert_eq!(p.claims.lxm, CREATE_ACCOUNT);
        assert_eq!(p.claims.jti.len(), 32);
        assert!(p.claims.exp > p.claims.iat && p.claims.exp - p.claims.iat <= 300);
        let mk = parse_multikey(did_key.strip_prefix("did:key:").unwrap()).unwrap();
        let c = k256_compress_pubkey(&mk.key_bytes).unwrap();
        assert!(
            K256Keypair::verifier_from_compressed(&c)
                .unwrap()
                .verify(&p.signing_input, &p.signature)
                .unwrap()
        );
    }

    #[test]
    fn every_string_is_scrubbed() {
        let mut v = json!({"a": "secret", "b": ["x", {"c": "y"}], "n": 1});
        scrub(&mut v);
        assert!(!v.to_string().contains("secret") && !v.to_string().contains('y'));
    }
}
