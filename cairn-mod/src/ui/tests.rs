use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::oauth::{Client, EcKey};
use super::*;
use crate::auth::roles::Role;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::{Recorded, Reply, StubServer, config_with};

const MOD: &str = "did:plc:moderatorone";

struct Env {
    addr: SocketAddr,
    stub: StubServer,
    http: reqwest::Client,
}

/// A stub that is the PLC directory, the moderator's PDS and its
/// authorization server.
async fn env(pool: &PgPool) -> Env {
    let stub = StubServer::start().await;
    let base = stub.url();
    stub.script(
        "GET",
        &format!("/{MOD}"),
        [Reply::json(
            200,
            &json!({"id": MOD, "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": base}]}),
        )],
    );
    stub.script(
        "GET",
        "/.well-known/oauth-protected-resource",
        [Reply::json(200, &json!({"authorization_servers": [base]}))],
    );
    stub.script(
        "GET",
        "/.well-known/oauth-authorization-server",
        [Reply::json(
            200,
            &json!({
                "issuer": base,
                "pushed_authorization_request_endpoint": format!("{base}/par"),
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "revocation_endpoint": format!("{base}/revoke"),
            }),
        )],
    );
    stub.script(
        "POST",
        "/par",
        [
            Reply::json(400, &json!({"error": "use_dpop_nonce"})).header("dpop-nonce", "n1"),
            Reply::json(
                201,
                &json!({"request_uri": "urn:ietf:params:oauth:request_uri:x"}),
            ),
        ],
    );
    stub.script(
        "POST",
        "/token",
        [Reply::json(
            200,
            &json!({"access_token": "at", "refresh_token": "rt", "token_type": "DPoP", "sub": MOD, "scope": "atproto"}),
        )],
    );
    stub.script("POST", "/revoke", [Reply::status(200)]);

    let loaded = config_with("postgres://u@h/d", "/k", "");
    let policy = FetchPolicy {
        allow_http: true,
        allow_private: true,
    };
    let http = HttpClient::with_policy(policy);
    let resolver = DidResolver::with(
        http.clone(),
        Url::parse(&base).unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    let client = Arc::new(Client::new(
        &loaded.config,
        EcKey::from_bytes(&[9u8; 32]).unwrap(),
    ));
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(client, http, resolver),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    Env {
        addr,
        stub,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

impl Env {
    fn url(&self, p: &str) -> String {
        format!("http://{}{p}", self.addr)
    }

    /// Run a sign-in to the callback; returns the callback answer.
    async fn sign_in(&self, iss: Option<&str>) -> reqwest::Response {
        let r = self
            .http
            .post(self.url("/ui/login"))
            .form(&[("who", MOD)])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303);
        let to = r.headers()["location"].to_str().unwrap().to_owned();
        assert!(
            to.starts_with(&format!("{}/authorize?", self.stub.url())),
            "{to}"
        );
        assert!(to.contains("request_uri="));
        let par = self.stub.requests_to("/par");
        let state = form_field(par.last().unwrap(), "state");
        let iss = iss.map_or_else(|| self.stub.url(), str::to_owned);
        self.http
            .get(self.url("/ui/oauth/callback"))
            .query(&[
                ("state", state.as_str()),
                ("code", "c1"),
                ("iss", iss.as_str()),
            ])
            .send()
            .await
            .unwrap()
    }
}

fn form_field(r: &Recorded, name: &str) -> String {
    url::form_urlencoded::parse(&r.body)
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn jwt_part(token: &str, i: usize) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').nth(i).unwrap())
            .unwrap(),
    )
    .unwrap()
}

fn cookie_of(r: &reqwest::Response) -> String {
    r.headers()["set-cookie"].to_str().unwrap().to_owned()
}

async fn sessions(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM ui_session")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn a_member_signs_in_with_par_pkce_dpop_and_the_tokens_are_revoked(pool: PgPool) {
    crate::auth::roles::add_member(&pool, MOD, Role::Moderator)
        .await
        .unwrap();
    let e = env(&pool).await;
    let r = e.sign_in(None).await;
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/ui");
    let cookie = cookie_of(&r);
    for flag in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/ui",
        "Max-Age=43200",
    ] {
        assert!(cookie.contains(flag), "{cookie}");
    }
    assert_eq!(sessions(&pool).await, 1);
    let (created, expires): (chrono::DateTime<Utc>, chrono::DateTime<Utc>) =
        sqlx::query_as("SELECT created_at, expires_at FROM ui_session")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(expires - created, chrono::TimeDelta::hours(12));

    // PAR: confidential client, PKCE S256, DPoP with the server's nonce on
    // the retry.
    let par = e.stub.requests_to("/par");
    assert_eq!(par.len(), 2);
    let last = &par[1];
    assert_eq!(form_field(last, "code_challenge_method"), "S256");
    assert_eq!(form_field(last, "scope"), "atproto");
    assert_eq!(
        form_field(last, "client_id"),
        "https://mod.example/ui/oauth/client-metadata.json"
    );
    let assertion = form_field(last, "client_assertion");
    assert_eq!(jwt_part(&assertion, 0)["alg"], "ES256");
    assert_eq!(jwt_part(&assertion, 1)["aud"], e.stub.url());
    let dpop = last.headers["dpop"].to_str().unwrap();
    assert_eq!(jwt_part(dpop, 1)["nonce"], "n1");
    assert_eq!(jwt_part(dpop, 0)["typ"], "dpop+jwt");
    // The token request carries the PKCE verifier that hashes to the
    // challenge.
    let token = &e.stub.requests_to("/token")[0];
    let verifier = form_field(token, "code_verifier");
    use sha2::Digest;
    assert_eq!(
        URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes())),
        form_field(last, "code_challenge")
    );
    assert!(token.headers.contains_key("dpop"));
    // Identity only: both tokens revoked.
    let revoked: Vec<String> = e
        .stub
        .requests_to("/revoke")
        .iter()
        .map(|r| form_field(r, "token"))
        .collect();
    assert_eq!(revoked, ["at", "rt"]);

    // The session works; sign-out needs the CSRF token.
    let token_value = cookie.split(';').next().unwrap().to_owned();
    let home = e
        .http
        .get(e.url("/ui"))
        .header("cookie", &token_value)
        .send()
        .await
        .unwrap();
    assert_eq!(home.status(), 200);
    assert_eq!(home.headers()["cache-control"], "no-store");
    let text = home.text().await.unwrap();
    assert!(text.contains(MOD));
    let csrf = text
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let no_csrf = e
        .http
        .post(e.url("/ui/logout"))
        .header("cookie", &token_value)
        .form(&[("x", "y")])
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), 403);
    let wrong = e
        .http
        .post(e.url("/ui/logout"))
        .header("cookie", &token_value)
        .form(&[("csrf", "nope")])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 403);
    assert_eq!(sessions(&pool).await, 1, "a refused POST changes nothing");
    let out = e
        .http
        .post(e.url("/ui/logout"))
        .header("cookie", &token_value)
        .header("x-csrf-token", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(out.status(), 303);
    assert_eq!(sessions(&pool).await, 0);
}

#[sqlx::test]
async fn a_non_member_is_refused_and_gets_no_session(pool: PgPool) {
    let e = env(&pool).await;
    let r = e.sign_in(None).await;
    assert_eq!(r.status(), 403);
    assert!(r.headers().get("set-cookie").is_none());
    assert_eq!(sessions(&pool).await, 0);
    assert_eq!(
        e.stub.requests_to("/revoke").len(),
        2,
        "tokens still revoked"
    );
}

#[sqlx::test]
async fn a_wrong_issuer_or_unknown_state_ends_the_sign_in(pool: PgPool) {
    crate::auth::roles::add_member(&pool, MOD, Role::Admin)
        .await
        .unwrap();
    let e = env(&pool).await;
    let r = e.sign_in(Some("https://impostor.example")).await;
    assert_eq!(r.status(), 400);
    assert!(e.stub.requests_to("/token").is_empty(), "no token request");
    let r = e
        .http
        .get(e.url("/ui/oauth/callback"))
        .query(&[("state", "made-up"), ("code", "c"), ("iss", "x")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(sessions(&pool).await, 0);
}

#[sqlx::test]
async fn a_removed_member_and_an_expired_session_are_refused(pool: PgPool) {
    crate::auth::roles::add_member(&pool, MOD, Role::Triage)
        .await
        .unwrap();
    let e = env(&pool).await;
    let cookie = cookie_of(&e.sign_in(None).await);
    let token = cookie.split(';').next().unwrap().to_owned();
    let get = || e.http.get(e.url("/ui")).header("cookie", &token).send();
    assert_eq!(get().await.unwrap().status(), 200);

    sqlx::query("UPDATE ui_session SET expires_at = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let r = get().await.unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/ui/login");

    sqlx::query("UPDATE ui_session SET expires_at = clock_timestamp() + interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(get().await.unwrap().status(), 200);
    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(MOD)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(get().await.unwrap().status(), 303);
    assert_eq!(sessions(&pool).await, 0, "a removed member's sessions end");
}

#[sqlx::test]
async fn the_client_metadata_and_jwks_are_published(pool: PgPool) {
    let e = env(&pool).await;
    let m: Value = e
        .http
        .get(e.url("/ui/oauth/client-metadata.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        m["client_id"],
        "https://mod.example/ui/oauth/client-metadata.json"
    );
    assert_eq!(m["token_endpoint_auth_method"], "private_key_jwt");
    assert_eq!(m["dpop_bound_access_tokens"], true);
    assert_eq!(
        m["redirect_uris"],
        json!(["https://mod.example/ui/oauth/callback"])
    );
    assert_eq!(m["jwks_uri"], "https://mod.example/ui/oauth/jwks.json");
    let k: Value = e
        .http
        .get(e.url("/ui/oauth/jwks.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = EcKey::from_bytes(&[9u8; 32]).unwrap();
    assert_eq!(k["keys"][0]["kid"], key.thumbprint());
    assert_eq!(k["keys"][0]["crv"], "P-256");
    assert!(k["keys"][0].get("d").is_none(), "no private part");
}

#[test]
fn the_oauth_key_file_follows_the_signing_key_rules() {
    use std::os::unix::fs::PermissionsExt;
    let path = crate::testing::key_file();
    assert!(EcKey::load(&path).is_ok());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(EcKey::load(&path).is_err());
}
