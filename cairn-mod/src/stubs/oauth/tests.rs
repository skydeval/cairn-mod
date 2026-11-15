//! The OAuth server stub, its record writes and its PLC calls,
//! driven by cairn's own OAuth client ([`crate::ui::oauth`]) where that
//! client exists, and by its primitives (assertion, DPoP key, PKCE) for the
//! publish session.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::model::record::check_version;
use crate::stubs::pds::write;
use crate::stubs::pds::{Links, plc_ops, router_linked};
use crate::stubs::{Ctl, plc, relay, spawn};
use crate::ui::oauth::{Client, EcKey, Flows, OAuthError, pkce};

const DID: &str = "did:plc:labelerstubzaaaaaaaaaaaa";
const PUBLISH_SCOPE: &str =
    "atproto repo:app.bsky.labeler.service repo:tools.cairn.report.reasonSet identity:*";

struct Env {
    base: String,
    pds: Ctl,
    plc: Ctl,
    relay: Ctl,
    plc_base: String,
}

/// The PDS stub (linked to a PLC stub and a relay stub), the PLC stub
/// holding `DID`'s document, and cairn's client listed at the PDS stub.
async fn env() -> Env {
    let pds = Ctl::new(crate::stubs::pds::initial());
    let plc_ctl = Ctl::new(plc::initial());
    let relay_ctl = Ctl::new(relay::initial());
    let links = Links {
        prism: None,
        plc: Some(plc_ctl.clone()),
        relays: vec![relay_ctl.clone()],
    };
    let (addr, _) = spawn(
        router_linked(pds.clone(), links),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let base = format!("http://{addr}");
    let (paddr, _) = spawn(plc::router(plc_ctl.clone()), "127.0.0.1:0".parse().unwrap()).await;
    let data = json!({
        "rotationKeys": [plc_ops::initial()["rotationKey"]],
        "verificationMethods": {"atproto": "did:key:zQ3shatprotokey",
                                "atproto_label": "did:key:zQ3sholdlabelkey"},
        "alsoKnownAs": ["at://labeler.example"],
        "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": base},
                     "atproto_labeler": {"type": "AtprotoLabeler", "endpoint": "https://old.example"}},
    });
    plc_ctl.update(|s| {
        s["docs"][DID] = plc::doc_from_data(DID, &data);
        s["data"][DID] = data;
    });
    let client = cairn_client();
    let mut meta = client.metadata();
    meta["jwks"] = client.jwks();
    pds.update(|s| s["oauth"]["clients"][client.client_id()] = meta.clone());
    Env {
        base,
        pds,
        plc: plc_ctl,
        relay: relay_ctl,
        plc_base: format!("http://{paddr}"),
    }
}

fn cairn_client() -> Client {
    let loaded = crate::testing::config_with("postgres://u@h/d", "/k", "");
    Client::new(&loaded.config, EcKey::from_bytes(&[9u8; 32]).unwrap())
}

fn flows(env: &Env) -> Flows {
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let resolver = DidResolver::with(
        http.clone(),
        url::Url::parse(&env.plc_base).unwrap(),
        Arc::new(crate::clock::SystemClock),
    );
    Flows::new(Arc::new(cairn_client()), http, resolver)
}

fn no_redirects() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Follow an authorization URL: the redirect's query pairs.
async fn authorize(url: &str) -> Vec<(String, String)> {
    let r = no_redirects().get(url).send().await.unwrap();
    assert_eq!(r.status(), 303, "{:?}", r.text().await);
    let to = url::Url::parse(r.headers()["location"].to_str().unwrap()).unwrap();
    to.query_pairs().into_owned().collect()
}

fn q<'a>(pairs: &'a [(String, String)], k: &str) -> Option<&'a str> {
    crate::stubs::param(pairs, k)
}

fn grants(env: &Env) -> Value {
    env.pds.state()["oauthGrants"].clone()
}

/// Member sign-in, end to end with cairn's own client: PAR (after the
/// nonce round), the redirect with `iss`, the code exchange, and both
/// tokens revoked at once.
#[tokio::test]
async fn cairns_sign_in_client_completes_against_the_stub_and_revokes_both_tokens() {
    let env = env().await;
    let flows = flows(&env);
    let to = flows.start(DID).await.unwrap();
    assert!(
        to.as_str()
            .starts_with(&format!("{}{AUTHORIZE_PATH}?", env.base))
    );
    let back = authorize(to.as_str()).await;
    assert_eq!(q(&back, "iss"), Some(env.base.as_str()));
    let (state, code) = (q(&back, "state").unwrap(), q(&back, "code").unwrap());
    let did = flows.finish(state, code, &env.base).await.unwrap();
    assert_eq!(did, DID);

    let st = env.pds.state();
    let kinds: Vec<&str> = st["revocations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["access", "refresh"]);
    assert!(
        st["revocations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["sub"] == DID)
    );
    let g = grants(&env);
    assert_eq!(g["access"].as_object().unwrap().len(), 1);
    for (_, t) in g["access"].as_object().unwrap() {
        assert_eq!(t["revoked"], true);
        assert_eq!(t["scope"], "atproto");
    }
    for (_, t) in g["refresh"].as_object().unwrap() {
        assert_eq!(t["revoked"], true);
    }
    assert!(
        g["codes"].as_object().unwrap().is_empty(),
        "the code was used"
    );
    // The first PAR was answered `use_dpop_nonce`, the second accepted.
    let pars = env
        .pds
        .log()
        .iter()
        .filter(|e| e["path"] == PAR_PATH)
        .count();
    assert_eq!(pars, 2);
    // The code is single use.
    assert_eq!(
        flows.finish(state, code, &env.base).await.unwrap_err(),
        OAuthError::UnknownState
    );
}

/// The account signs in as another DID: cairn's client refuses the answer
/// and still revokes what was issued; a denied authorization issues
/// nothing.
#[tokio::test]
async fn a_token_for_another_account_is_refused_and_still_revoked() {
    let env = env().await;
    let flows = flows(&env);
    env.pds
        .update(|s| s["oauth"]["signInAs"] = json!("did:plc:someoneelsezaaaaaaaaaaaa"));
    let to = flows.start(DID).await.unwrap();
    let back = authorize(to.as_str()).await;
    let err = flows
        .finish(
            q(&back, "state").unwrap(),
            q(&back, "code").unwrap(),
            &env.base,
        )
        .await
        .unwrap_err();
    assert_eq!(err, OAuthError::Mismatch);
    assert_eq!(env.pds.state()["revocations"].as_array().unwrap().len(), 2);

    env.pds.update(|s| {
        s["oauth"]["signInAs"] = Value::Null;
        s["oauth"]["approve"] = json!(false);
    });
    let to = flows.start(DID).await.unwrap();
    let back = authorize(to.as_str()).await;
    assert_eq!(q(&back, "error"), Some("access_denied"));
    assert!(q(&back, "code").is_none());
    assert_eq!(grants(&env)["access"].as_object().unwrap().len(), 1);
}

/// A request may ask only for scopes the client metadata declares: cairn's
/// metadata declares the publish scopes, so they
/// pass PAR, and anything else (`transition:generic`) is refused.
#[tokio::test]
async fn a_scope_the_client_metadata_does_not_declare_is_refused_at_par() {
    let env = env().await;
    let mut s = Session::new(&env);
    let (status, body) = s.par("atproto transition:generic").await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    let (status, body) = s.par(PUBLISH_SCOPE).await;
    assert_eq!(status, 201, "{body}");
}

/// A hand-driven client built from cairn's own primitives (its assertion,
/// a DPoP key, PKCE), for the publish session.
struct Session {
    http: reqwest::Client,
    base: String,
    client: Client,
    dpop: EcKey,
    nonce: Option<String>,
    verifier: String,
}

/// A DPoP proof with `ath` when given.
fn proof(key: &EcKey, method: &str, url: &str, nonce: Option<&str>, ath: Option<&str>) -> String {
    let mut claims = json!({"jti": random(12), "htm": method, "htu": url, "iat": epoch_s()});
    if let Some(n) = nonce {
        claims["nonce"] = json!(n);
    }
    if let Some(a) = ath {
        claims["ath"] = json!(a);
    }
    key.sign_jwt(
        &json!({"alg": "ES256", "typ": "dpop+jwt", "jwk": key.public_jwk()}),
        &claims,
    )
}

impl Session {
    fn new(env: &Env) -> Self {
        Self {
            http: no_redirects(),
            base: env.base.clone(),
            client: cairn_client(),
            dpop: EcKey::generate(),
            nonce: None,
            verifier: String::new(),
        }
    }

    /// List the client with the publish scopes at the stub.
    fn publish_client(env: &Env) {
        let client = cairn_client();
        let mut meta = client.metadata();
        meta["jwks"] = client.jwks();
        meta["scope"] = json!(PUBLISH_SCOPE);
        env.pds
            .update(|s| s["oauth"]["clients"][client.client_id()] = meta.clone());
    }

    /// An authorization-server POST, with the nonce round.
    async fn post(&mut self, path: &str, form: &[(&str, &str)]) -> (u16, Value) {
        let url = format!("{}{path}", self.base);
        for _ in 0..2 {
            let assertion = self.client.assertion(&self.base);
            let id = self.client.client_id();
            let mut full = form.to_vec();
            full.extend([
                ("client_id", id.as_str()),
                ("client_assertion_type", JWT_BEARER),
                ("client_assertion", assertion.as_str()),
            ]);
            let r = self
                .http
                .post(&url)
                .header(
                    "dpop",
                    proof(&self.dpop, "POST", &url, self.nonce.as_deref(), None),
                )
                .form(&full)
                .send()
                .await
                .unwrap();
            if let Some(n) = r.headers().get("dpop-nonce") {
                self.nonce = Some(n.to_str().unwrap().to_owned());
            }
            let status = r.status().as_u16();
            let body: Value = r.json().await.unwrap_or(Value::Null);
            if body["error"] != "use_dpop_nonce" {
                return (status, body);
            }
        }
        panic!("the nonce round did not end");
    }

    async fn par(&mut self, scope: &str) -> (u16, Value) {
        let (verifier, challenge) = pkce();
        self.verifier = verifier;
        let redirect = self.client.redirect_uri();
        self.post(
            PAR_PATH,
            &[
                ("response_type", "code"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("state", "st1"),
                ("redirect_uri", redirect.as_str()),
                ("scope", scope),
                ("login_hint", DID),
            ],
        )
        .await
    }

    /// PAR, authorize and the code exchange: the token answer.
    async fn sign_in(&mut self, scope: &str) -> (u16, Value) {
        let (s, par) = self.par(scope).await;
        assert_eq!(s, 201, "{par}");
        let mut to = url::Url::parse(&format!("{}{AUTHORIZE_PATH}", self.base)).unwrap();
        to.query_pairs_mut()
            .append_pair("client_id", &self.client.client_id())
            .append_pair("request_uri", par["request_uri"].as_str().unwrap());
        let back = authorize(to.as_str()).await;
        let code = q(&back, "code").unwrap().to_owned();
        self.token_for(&code).await
    }

    async fn token_for(&mut self, code: &str) -> (u16, Value) {
        let redirect = self.client.redirect_uri();
        let verifier = self.verifier.clone();
        self.post(
            TOKEN_PATH,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect.as_str()),
                ("code_verifier", verifier.as_str()),
            ],
        )
        .await
    }

    /// A resource-server POST with the token, with the nonce round.
    async fn xrpc(&mut self, path: &str, token: &str, body: &Value) -> (u16, Value) {
        let url = format!("{}{path}", self.base);
        let ath = b64(&Sha256::digest(token.as_bytes()));
        for _ in 0..2 {
            let r = self
                .http
                .post(&url)
                .header("authorization", format!("DPoP {token}"))
                .header(
                    "dpop",
                    proof(&self.dpop, "POST", &url, self.nonce.as_deref(), Some(&ath)),
                )
                .json(body)
                .send()
                .await
                .unwrap();
            if let Some(n) = r.headers().get("dpop-nonce") {
                self.nonce = Some(n.to_str().unwrap().to_owned());
            }
            let status = r.status().as_u16();
            let www = r
                .headers()
                .get("www-authenticate")
                .map(|v| v.to_str().unwrap().to_owned());
            let body: Value = r.json().await.unwrap_or(Value::Null);
            if body["error"] == "use_dpop_nonce" {
                assert_eq!(status, 401);
                assert_eq!(www.as_deref(), Some(r#"DPoP error="use_dpop_nonce""#));
                continue;
            }
            return (status, body);
        }
        panic!("the nonce round did not end");
    }
}

/// The PAR, authorization and token checks: PKCE, the PAR's DPoP key, a
/// single-use code, the client's own key, the redirect URI.
#[tokio::test]
async fn the_token_endpoint_checks_pkce_the_dpop_key_and_the_client() {
    let env = env().await;
    Session::publish_client(&env);
    let mut s = Session::new(&env);

    // A wrong PKCE verifier: no token.
    let (st, par) = s.par(PUBLISH_SCOPE).await;
    assert_eq!(st, 201);
    let mut to = url::Url::parse(&format!("{}{AUTHORIZE_PATH}", s.base)).unwrap();
    to.query_pairs_mut()
        .append_pair("client_id", &s.client.client_id())
        .append_pair("request_uri", par["request_uri"].as_str().unwrap());
    let code = q(&authorize(to.as_str()).await, "code").unwrap().to_owned();
    s.verifier = "not-the-verifier".into();
    let (st, body) = s.token_for(&code).await;
    assert_eq!((st, body["error"].as_str()), (400, Some("invalid_grant")));
    // The code is gone after one try.
    let (st, _) = s.token_for(&code).await;
    assert_eq!(st, 400);

    // Another DPoP key at the token endpoint than at PAR.
    let (_, par) = s.par(PUBLISH_SCOPE).await;
    let mut to = url::Url::parse(&format!("{}{AUTHORIZE_PATH}", s.base)).unwrap();
    to.query_pairs_mut()
        .append_pair("client_id", &s.client.client_id())
        .append_pair("request_uri", par["request_uri"].as_str().unwrap());
    let code = q(&authorize(to.as_str()).await, "code").unwrap().to_owned();
    s.dpop = EcKey::generate();
    let (st, body) = s.token_for(&code).await;
    assert_eq!((st, body["error"].as_str()), (400, Some("invalid_grant")));

    // A client assertion signed by another key.
    let mut forger = Session::new(&env);
    forger.client = Client::new(
        &crate::testing::config_with("postgres://u@h/d", "/k", "").config,
        EcKey::from_bytes(&[3u8; 32]).unwrap(),
    );
    let (st, body) = forger.par(PUBLISH_SCOPE).await;
    assert_eq!((st, body["error"].as_str()), (401, Some("invalid_client")));

    // A redirect URI the metadata does not list; a plain challenge.
    let (st, body) = s
        .post(
            PAR_PATH,
            &[
                ("response_type", "code"),
                ("code_challenge", "x"),
                ("code_challenge_method", "S256"),
                ("state", "s"),
                ("redirect_uri", "https://evil.example/cb"),
                ("scope", "atproto"),
            ],
        )
        .await;
    assert_eq!((st, body["error"].as_str()), (400, Some("invalid_request")));
    let redirect = s.client.redirect_uri();
    let (st, _) = s
        .post(
            PAR_PATH,
            &[
                ("response_type", "code"),
                ("code_challenge", "x"),
                ("code_challenge_method", "plain"),
                ("state", "s"),
                ("redirect_uri", redirect.as_str()),
                ("scope", "atproto"),
            ],
        )
        .await;
    assert_eq!(st, 400);
    assert!(grants(&env)["access"].as_object().unwrap().is_empty());
}

/// A publish session: create, then `putRecord` with
/// `swapRecord`; a stale CID (a change at the PDS meanwhile) is
/// `InvalidSwap` and writes nothing; a collection outside the scope, a
/// token without its DPoP key, and a revoked token are refused.
#[tokio::test]
async fn a_publish_session_writes_with_swap_record_until_revoked() {
    let env = env().await;
    Session::publish_client(&env);
    let mut s = Session::new(&env);
    let (st, tok) = s.sign_in(PUBLISH_SCOPE).await;
    assert_eq!(st, 200, "{tok}");
    assert_eq!(tok["token_type"], "DPoP");
    assert_eq!(tok["sub"], DID);
    assert_eq!(tok["scope"], PUBLISH_SCOPE);
    let at = tok["access_token"].as_str().unwrap().to_owned();
    let svc = "app.bsky.labeler.service";
    let uri = format!("at://{DID}/{svc}/self");
    let record = |n: i64| {
        json!({"$type": svc, "policies": {"labelValues": [format!("v{n}")]},
                                 "createdAt": "2026-11-11T00:00:00.000Z"})
    };

    let (st, created) = s
        .xrpc(
            write::CREATE,
            &at,
            &json!({"repo": DID, "collection": svc, "rkey": "self", "record": record(1)}),
        )
        .await;
    assert_eq!(st, 200, "{created}");
    let first = created["cid"].as_str().unwrap().to_owned();
    assert_eq!(env.pds.state()["records"][&uri]["cid"], json!(first));
    let (st, again) = s
        .xrpc(
            write::CREATE,
            &at,
            &json!({"repo": DID, "collection": svc, "rkey": "self", "record": record(9)}),
        )
        .await;
    assert_eq!((st, again["error"].as_str()), (400, Some("InvalidRequest")));

    // A change at the PDS between the read-back and the write.
    let changed = check_version(&record(2), None).unwrap().cid.canonical();
    env.pds
        .update(|st| st["records"][&uri] = json!({"cid": changed, "value": record(2)}));
    let put = |swap: &str, n: i64| json!({"repo": DID, "collection": svc, "rkey": "self", "record": record(n), "swapRecord": swap});
    let (st, body) = s.xrpc(write::PUT, &at, &put(&first, 3)).await;
    assert_eq!((st, body["error"].as_str()), (400, Some("InvalidSwap")));
    assert_eq!(
        env.pds.state()["records"][&uri]["value"],
        record(2),
        "unchanged"
    );
    let (st, body) = s.xrpc(write::PUT, &at, &put(&changed, 3)).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(env.pds.state()["records"][&uri]["value"], record(3));

    // Outside the scope.
    let (st, body) = s
        .xrpc(
            write::PUT,
            &at,
            &json!({"repo": DID, "collection": "app.bsky.feed.post", "rkey": "x",
                    "record": {"$type": "app.bsky.feed.post", "text": "x", "createdAt": "2026-11-11T00:00:00Z"}}),
        )
        .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (403, Some("InsufficientScope"))
    );

    // The token under another DPoP key, and with no DPoP at all.
    let key = std::mem::replace(&mut s.dpop, EcKey::generate());
    let (st, _) = s.xrpc(write::PUT, &at, &put(&changed, 4)).await;
    assert_eq!(st, 401);
    s.dpop = key;
    let r = reqwest::Client::new()
        .post(format!("{}{}", env.base, write::PUT))
        .bearer_auth(&at)
        .json(&put(&changed, 4))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Revoked (the refresh token, which takes its access token with it).
    let rt = tok["refresh_token"].as_str().unwrap().to_owned();
    let (st, _) = s
        .post(
            REVOKE_PATH,
            &[("token", rt.as_str()), ("token_type_hint", "refresh_token")],
        )
        .await;
    assert_eq!(st, 200);
    let rev = env.pds.state()["revocations"].clone();
    assert_eq!(rev[0]["kind"], "refresh");
    assert_eq!(rev[0]["hint"], "refresh_token");
    let (st, body) = s.xrpc(write::PUT, &at, &put(&changed, 5)).await;
    assert_eq!((st, body["error"].as_str()), (401, Some("InvalidToken")));
    assert_eq!(env.pds.state()["records"][&uri]["value"], record(3));
}

/// A server that does not grant `identity:*` (refused scopes): refused at PAR, or
/// left out of the token's scope, where the
/// PLC calls then answer `403`.
#[tokio::test]
async fn a_server_can_refuse_the_identity_scope_at_par_or_at_the_token() {
    let env = env().await;
    Session::publish_client(&env);
    env.pds
        .update(|s| s["oauth"]["refuseScopes"] = json!(["identity:*"]));
    let mut s = Session::new(&env);
    let (st, body) = s.par(PUBLISH_SCOPE).await;
    assert_eq!((st, body["error"].as_str()), (400, Some("invalid_scope")));
    // Without it, the same server grants the rest.
    let (st, tok) = s.sign_in("atproto repo:app.bsky.labeler.service").await;
    assert_eq!(st, 200);
    assert_eq!(tok["scope"], "atproto repo:app.bsky.labeler.service");

    env.pds.update(|s| s["oauth"]["refuseAt"] = json!("token"));
    let (st, tok) = s.sign_in(PUBLISH_SCOPE).await;
    assert_eq!(st, 200);
    assert_eq!(
        tok["scope"],
        "atproto repo:app.bsky.labeler.service repo:tools.cairn.report.reasonSet"
    );
    let (st, body) = s
        .xrpc(
            plc_ops::REQUEST,
            tok["access_token"].as_str().unwrap(),
            &json!({}),
        )
        .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (403, Some("InsufficientScope"))
    );
    assert!(env.pds.state()["plcEmails"].as_array().unwrap().is_empty());
}

/// The interactive authorization page: Approve issues a code, Deny none.
#[tokio::test]
async fn the_interactive_page_approves_or_denies_by_form() {
    let env = env().await;
    env.pds.update(|s| s["oauth"]["interactive"] = json!(true));
    let flows = flows(&env);
    let to = flows.start(DID).await.unwrap();
    let page = no_redirects().get(to.as_str()).send().await.unwrap();
    assert_eq!(page.status(), 200);
    assert!(page.text().await.unwrap().contains("Approve"));
    let pairs: Vec<(String, String)> = to.query_pairs().into_owned().collect();
    let form = |d: &str| {
        vec![
            (
                "client_id".to_owned(),
                q(&pairs, "client_id").unwrap().to_owned(),
            ),
            (
                "request_uri".to_owned(),
                q(&pairs, "request_uri").unwrap().to_owned(),
            ),
            ("decision".to_owned(), d.to_owned()),
        ]
    };
    let r = no_redirects()
        .post(format!("{}{AUTHORIZE_PATH}", env.base))
        .form(&form("approve"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    let back: Vec<(String, String)> = url::Url::parse(r.headers()["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    let did = flows
        .finish(
            q(&back, "state").unwrap(),
            q(&back, "code").unwrap(),
            &env.base,
        )
        .await
        .unwrap();
    assert_eq!(did, DID);
    // The request was used: a second decision on it is refused.
    let r = no_redirects()
        .post(format!("{}{AUTHORIZE_PATH}", env.base))
        .form(&form("deny"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

/// A publish session with `identity:*` to the PLC calls.
async fn plc_session(env: &Env) -> (Session, String) {
    Session::publish_client(env);
    let mut s = Session::new(env);
    let (st, tok) = s.sign_in(PUBLISH_SCOPE).await;
    assert_eq!(st, 200);
    (s, tok["access_token"].as_str().unwrap().to_owned())
}

async fn signed_op(s: &mut Session, env: &Env, at: &str, label_key: &str) -> Value {
    let (st, _) = s.xrpc(plc_ops::REQUEST, at, &json!({})).await;
    assert_eq!(st, 200);
    let code = env.pds.state()["plcEmails"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["code"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, body) = s
        .xrpc(
            plc_ops::SIGN,
            at,
            &json!({"token": code,
                    "verificationMethods": {"atproto": "did:key:zQ3shatprotokey",
                                            "atproto_label": label_key},
                    "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": env.base},
                                 "atproto_labeler": {"type": "AtprotoLabeler", "endpoint": "https://new.example"}}}),
        )
        .await;
    assert_eq!(st, 200, "{body}");
    body["operation"].clone()
}

fn audit_cids(env: &Env) -> Vec<String> {
    env.plc.state()["audit"][DID]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|e| e["cid"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The PLC operation flow: the emailed code, a signed operation changing only the
/// label key and endpoint, its submission forwarded to the PLC stub, and
/// the PDS's `#identity` frame on the relay.
#[tokio::test]
async fn the_plc_flow_signs_submits_forwards_and_announces() {
    let env = env().await;
    let (mut s, at) = plc_session(&env).await;

    // A wrong code, then the right one (used once).
    let (st, _) = s.xrpc(plc_ops::REQUEST, &at, &json!({})).await;
    assert_eq!(st, 200);
    let (st, body) = s
        .xrpc(plc_ops::SIGN, &at, &json!({"token": "WRONG-CODE0"}))
        .await;
    assert_eq!((st, body["error"].as_str()), (400, Some("InvalidToken")));
    let logged = env.pds.log();
    assert!(
        !serde_json::to_string(&logged)
            .unwrap()
            .contains("WRONG-CODE0"),
        "the code is not logged"
    );
    let op = signed_op(&mut s, &env, &at, "did:key:zQ3shnewlabelkey").await;
    assert_eq!(op["type"], "plc_operation");
    assert_eq!(op["alsoKnownAs"], json!(["at://labeler.example"]));
    assert_eq!(
        op["rotationKeys"],
        json!([plc_ops::initial()["rotationKey"]])
    );
    assert_eq!(
        op["verificationMethods"]["atproto_label"],
        "did:key:zQ3shnewlabelkey"
    );
    assert_eq!(op["prev"], Value::Null, "no log yet");
    // Signed by the PDS's rotation key over the operation without `sig`.
    let mut unsigned = op.clone();
    unsigned.as_object_mut().unwrap().remove("sig");
    let bytes = check_version(&unsigned, None).unwrap().block;
    let sig = URL_SAFE_NO_PAD.decode(op["sig"].as_str().unwrap()).unwrap();
    let rotation = plc_ops::initial()["rotationKey"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(proto_blue::crypto::verify_signature(&rotation, &bytes, &sig, false).unwrap());
    // A request that would change `alsoKnownAs` is refused.
    let (_, _) = s.xrpc(plc_ops::REQUEST, &at, &json!({})).await;
    let code = env.pds.state()["plcCodes"][DID]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _) = s
        .xrpc(
            plc_ops::SIGN,
            &at,
            &json!({"token": code, "alsoKnownAs": ["at://other.example"]}),
        )
        .await;
    assert_eq!(st, 400);

    let (st, _) = s
        .xrpc(plc_ops::SUBMIT, &at, &json!({"operation": op}))
        .await;
    assert_eq!(st, 200);
    let cid = plc::op_cid(&op).unwrap();
    assert_eq!(audit_cids(&env), std::slice::from_ref(&cid));
    let doc = env.plc.state()["docs"][DID].clone();
    let label = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == format!("{DID}#atproto_label"))
        .unwrap()
        .clone();
    assert_eq!(label["publicKeyMultibase"], "zQ3shnewlabelkey");
    let submits = env.pds.state()["plcSubmits"].clone();
    assert_eq!(submits[0]["cid"], json!(cid));
    assert_eq!(submits[0]["forwarded"], true);

    // The `#identity` frame, as the relay stub sends it.
    let frames = relay::build_all(&env.relay.state());
    assert_eq!(frames.len(), 1);
    let crate::relay::frame::Frame::Identity { did, handle, .. } =
        crate::relay::frame::decode(frames[0].1.as_ref().unwrap()).unwrap()
    else {
        panic!("an #identity frame")
    };
    assert_eq!(did, DID);
    assert_eq!(handle.as_deref(), Some("labeler.example"));
    assert_eq!(env.pds.state()["plcIdentityFrames"], 1);

    // The next operation's `prev` is the forwarded one's CID; with
    // `emitIdentity` off no frame is added.
    env.pds
        .update(|s| s["plcOps"]["emitIdentity"] = json!(false));
    let op2 = signed_op(&mut s, &env, &at, "did:key:zQ3shthirdkey").await;
    assert_eq!(op2["prev"], json!(cid));
    let (st, _) = s
        .xrpc(plc_ops::SUBMIT, &at, &json!({"operation": op2}))
        .await;
    assert_eq!(st, 200);
    assert_eq!(audit_cids(&env).len(), 2);
    assert_eq!(relay::build_all(&env.relay.state()).len(), 1);
}

/// `signTamper`: the PDS returns an operation that also changes
/// `alsoKnownAs` (cairn must refuse to submit it).
#[tokio::test]
async fn sign_tamper_returns_an_operation_that_changes_also_known_as() {
    let env = env().await;
    let (mut s, at) = plc_session(&env).await;
    env.pds.update(|st| {
        st["plcOps"]["signTamper"] = json!({"alsoKnownAs": ["at://other.example"]});
    });
    let op = signed_op(&mut s, &env, &at, "did:key:zQ3shnewlabelkey").await;
    assert_eq!(op["alsoKnownAs"], json!(["at://other.example"]));
    let current = plc::current_data(&env.plc.state(), DID).unwrap();
    assert_ne!(op["alsoKnownAs"], current["alsoKnownAs"]);
}

/// The submit controls: a refusal (`400`, never forwarded), a
/// `504` forwarded later, and a forwarded operation whose answer is held
/// past the client's patience.
#[tokio::test]
async fn submit_refuses_answers_504_then_forwards_or_drops_its_answer() {
    let env = env().await;
    let (mut s, at) = plc_session(&env).await;

    env.pds
        .update(|st| st["plcOps"]["submit"]["mode"] = json!("refuse"));
    let op = signed_op(&mut s, &env, &at, "did:key:zQ3shrefused").await;
    let (st, body) = s
        .xrpc(plc_ops::SUBMIT, &at, &json!({"operation": op}))
        .await;
    assert_eq!((st, body["error"].as_str()), (400, Some("InvalidRequest")));
    assert!(audit_cids(&env).is_empty(), "never forwarded");

    env.pds.update(|st| {
        st["plcOps"]["submit"] = json!({"mode": "gateway", "forwardAfterMs": 400});
    });
    let op = signed_op(&mut s, &env, &at, "did:key:zQ3shgateway").await;
    let cid = plc::op_cid(&op).unwrap();
    let (st, body) = s
        .xrpc(plc_ops::SUBMIT, &at, &json!({"operation": op}))
        .await;
    assert_eq!(st, 504);
    assert!(body.is_null(), "not an XRPC error body: {body}");
    assert!(audit_cids(&env).is_empty(), "not yet");
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(audit_cids(&env), std::slice::from_ref(&cid));
    assert_eq!(env.relay.state()["frames"].as_array().unwrap().len(), 1);

    // Gateway with no forward: never reaches the directory.
    env.pds
        .update(|st| st["plcOps"]["submit"] = json!({"mode": "gateway"}));
    let op = signed_op(&mut s, &env, &at, "did:key:zQ3shlost").await;
    let (st, _) = s
        .xrpc(plc_ops::SUBMIT, &at, &json!({"operation": op}))
        .await;
    assert_eq!(st, 504);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(audit_cids(&env).len(), 1);

    // Dropped answer: forwarded, and the client gives up waiting.
    env.pds.update(|st| {
        st["plcOps"]["submit"] = json!({"mode": "drop", "dropHoldMs": 5000});
    });
    let op = signed_op(&mut s, &env, &at, "did:key:zQ3shdropped").await;
    let cid = plc::op_cid(&op).unwrap();
    let url = format!("{}{}", env.base, plc_ops::SUBMIT);
    let ath = b64(&Sha256::digest(at.as_bytes()));
    let r = reqwest::Client::new()
        .post(&url)
        .header("authorization", format!("DPoP {at}"))
        .header(
            "dpop",
            proof(&s.dpop, "POST", &url, s.nonce.as_deref(), Some(&ath)),
        )
        .timeout(Duration::from_millis(500))
        .json(&json!({"operation": op}))
        .send()
        .await;
    assert!(r.is_err_and(|e| e.is_timeout()), "no answer");
    assert_eq!(audit_cids(&env).last(), Some(&cid), "but forwarded");
}
