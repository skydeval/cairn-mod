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

const MOD: &str = "did:plc:moderatoronezaaaaaaaaaaa";

/// E1 that never answers (the header shows unscoped).
#[derive(Debug)]
struct NoE1;

impl crate::model::scope::MembershipSource for NoE1 {
    async fn memberships(
        &self,
        _dids: &[String],
        _caller: crate::model::scope::E1Caller,
    ) -> Result<crate::model::scope::Memberships, crate::model::scope::E1Failed> {
        Err(crate::model::scope::E1Failed)
    }
}

fn header_of(v: &status::StatusView) -> String {
    use askama::Template;
    status::StatusTemplate { status: v }.render().unwrap()
}

/// The header names each identity unable to sign and
/// each lost identity, and says when `key_dir` cannot be read or written;
/// with none of it, no such line.
#[test]
fn the_key_banners_render_from_the_key_ring() {
    use crate::model::labeler::keyring::KeyHeader;
    let none = header_of(&status::StatusView::default());
    for class in [
        "unable-to-sign",
        "lost-identity",
        "key-dir-unreadable",
        "key-dir-unusable",
    ] {
        assert!(!none.contains(class), "{class}");
    }
    let h = header_of(&status::StatusView {
        keys: KeyHeader {
            unable: vec![("did:web:eu.mod.example".into(), "<b>why</b>".into())],
            lost: vec![("did:web:gone.example".into(), "gone.example".into())],
            dir_unreadable: Some("keys: not found".into()),
            dir_unusable: Some("keys has mode 755".into()),
        },
        ..status::StatusView::default()
    });
    assert!(h.contains("Unable to sign: did:web:eu.mod.example"), "{h}");
    assert!(h.contains("&lt;b&gt;why&lt;") && !h.contains("<b>why"));
    assert!(h.contains("Lost identity: did:web:gone.example (gone.example)"));
    assert!(h.contains("restored from an older backup?"));
    assert!(h.contains("The key directory cannot be read (keys: not found)"));
    assert!(h.contains("labeler_key_dir_unusable: keys has mode 755"));
}

#[test]
fn each_banner_renders_from_its_state() {
    use status::{ConnLine, ModeLine, StatusView};
    let scoped = StatusView {
        mode: Some(ModeLine {
            effective: "community".into(),
            observed: "community".into(),
            ceiling: "full".into(),
            confirmed_at: "2026-11-02T12:00:00Z".into(),
        }),
        ..StatusView::default()
    };
    let h = header_of(&scoped);
    assert!(
        !h.contains("banner ok mode") && !h.contains("ceiling"),
        "{h}"
    );
    for class in [
        "unscoped",
        "clamped",
        "mismatch",
        "drift",
        "hold",
        "relays-off",
        "relays-down",
    ] {
        assert!(
            !h.contains(&format!("banner {class}")),
            "{class} shown with no cause"
        );
    }
    let cases: Vec<(StatusView, &str, &str)> = vec![
        (StatusView::default(), "banner unscoped", "Unscoped"),
        (
            StatusView {
                clamped: true,
                ..scoped.clone()
            },
            "banner clamped",
            "wider than prism",
        ),
        (
            StatusView {
                endpoint_mismatch: true,
                ..scoped.clone()
            },
            "banner mismatch",
            "prism_endpoint_mismatch",
        ),
        (
            StatusView {
                drift: vec![crate::model::labeler::publish::DriftLine {
                    labeler: "EU moderation".into(),
                    did: "did:plc:eulabelerzaaaaaaaaaaaaaa".into(),
                    record: "app.bsky.labeler.service",
                    state: "missing",
                }],
                ..scoped.clone()
            },
            "banner drift",
            "Drift (missing): EU moderation's published app.bsky.labeler.service at did:plc:eulabelerzaaaaaaaaaaaaaa",
        ),
        (
            StatusView {
                timed_held: true,
                ..scoped.clone()
            },
            "banner hold",
            "Timed reversals are held",
        ),
        (
            StatusView {
                relays_off: true,
                relays_silent: true,
                ..scoped.clone()
            },
            "banner relays-off",
            "relay log is off",
        ),
        (
            StatusView {
                relays_silent: true,
                ..scoped.clone()
            },
            "banner relays-down",
            "5 minutes",
        ),
        (
            StatusView {
                cdn_failed: 3,
                ..scoped.clone()
            },
            "banner cdn-failed",
            "3 CDN invalidations failed",
        ),
    ];
    for (v, class, text) in cases {
        let h = header_of(&v);
        assert!(h.contains(class) && h.contains(text), "{class}: {h}");
    }
    // The relays-off banner replaces the silence warning.
    let off = header_of(&StatusView {
        relays_off: true,
        relays_silent: true,
        ..scoped.clone()
    });
    assert!(!off.contains("relays-down"));
    // The label hold lists the connections since the restore.
    let held = header_of(&StatusView {
        labels_held: true,
        connections: vec![
            ConnLine {
                labeler: "public".into(),
                at: "t1".into(),
                cursor: "none".into(),
                future_cursor: false,
            },
            ConnLine {
                labeler: "kryphocron".into(),
                at: "t2".into(),
                cursor: "42".into(),
                future_cursor: true,
            },
        ],
        ..scoped.clone()
    });
    assert!(held.contains("Labels are held after a restore, on every labeler"));
    assert!(held.contains("public labeler, t1: cursor none"));
    assert!(held.contains("kryphocron labeler, t2: cursor 42 (answered FutureCursor)"));
    // The labeler DID-document banner, one per labeler that mismatched.
    let doc = header_of(&StatusView {
        doc_mismatch: vec![(
            "kryphocron".into(),
            "#atproto_label is not the loaded label key".into(),
        )],
        ..scoped.clone()
    });
    assert!(doc.contains("doc-mismatch"), "{doc}");
    assert!(doc.contains("the kryphocron labeler's DID document does not match"));
    assert!(doc.contains("#atproto_label is not the loaded label key"));
    assert!(!header_of(&scoped).contains("doc-mismatch"));
    let held_none = header_of(&StatusView {
        labels_held: true,
        ..scoped
    });
    assert!(held_none.contains("<p>none</p>"));
}

#[crate::testing::cairn_test]
async fn the_header_reads_the_holds_and_connections_from_service_state(pool: PgPool) {
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES
           ('labels_held_after_restore', 'true', clock_timestamp()),
           ('timed_reversals_held_after_restore', 'true', clock_timestamp()),
           ('subscribe_connections_since_restore',
            '[{\"labeler\": \"kryphocron\", \"cursor\": \"7\", \"futureCursor\": true, \"at\": \"2026-11-02T00:00:00Z\"}]', clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (_w, scope) = crate::model::scope::ScopeWatcher::new(pool.clone(), Arc::new(NoE1), None);
    let doc_check = Arc::new(crate::xrpc::discovery::DocCheck::default());
    doc_check.set(
        crate::model::labels::LabelerKind::Public,
        Some("the document cannot be resolved".into()),
    );
    let src = StatusSources {
        scope,
        prism: None,
        relays: Arc::new(crate::relay::RelayStatus::new(false)),
        started: tokio::time::Instant::now(),
        doc_check: Some(doc_check.clone()),
        keys: None,
    };
    let v = status::StatusView::gather(&pool, &src).await.unwrap();
    assert!(v.labels_held && v.timed_held);
    assert_eq!(v.connections.len(), 1);
    assert_eq!(v.connections[0].labeler, "kryphocron");
    assert_eq!(v.connections[0].cursor, "7");
    assert!(v.connections[0].future_cursor);
    assert_eq!(
        v.doc_mismatch,
        [(
            "public".to_owned(),
            "the document cannot be resolved".to_owned()
        )]
    );
    // A later matching check clears it.
    doc_check.set(crate::model::labels::LabelerKind::Public, None);
    let v2 = status::StatusView::gather(&pool, &src).await.unwrap();
    assert!(v2.doc_mismatch.is_empty());
    assert_eq!(v.mode, None, "unscoped before the watcher reads");
    assert!(!v.relays_off && !v.relays_silent);
    // Markup in a stored value is escaped.
    let h = header_of(&status::StatusView {
        connections: vec![status::ConnLine {
            labeler: "public".into(),
            at: "<script>".into(),
            cursor: "x".into(),
            future_cursor: false,
        }],
        labels_held: true,
        ..status::StatusView::default()
    });
    assert!(!h.contains("<script>") && h.contains("&lt;script&gt;"));
}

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
    let (_watcher, scope) =
        crate::model::scope::ScopeWatcher::new(pool.clone(), Arc::new(NoE1), None);
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(client, http, resolver),
        status: StatusSources {
            scope,
            prism: None,
            relays: Arc::new(crate::relay::RelayStatus::new(true)),
            started: tokio::time::Instant::now(),
            doc_check: None,
            keys: None,
        },
        reasons: crate::model::reasons::ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: None,
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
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
        // A page that moves on, not a 303: `form-action 'self'` stops a form
        // post's redirect to another site.
        assert_eq!(r.status(), 200);
        assert!(r.headers().get("location").is_none());
        assert_eq!(r.headers()["cache-control"], "no-store");
        let started = cookie_of(&r);
        assert!(
            started.contains("; HttpOnly; Secure; SameSite=Lax; Path=/ui/oauth;"),
            "{started}"
        );
        let started = started.split(';').next().unwrap().to_owned();
        let to = super::leaves_for(&r.text().await.unwrap());
        assert!(
            to.starts_with(&format!("{}/authorize?", self.stub.url())),
            "{to}"
        );
        assert!(to.contains("request_uri="));
        let par = self.stub.requests_to("/par");
        let state = form_field(par.last().unwrap(), "state");
        let iss = iss.map_or_else(|| self.stub.url(), str::to_owned);
        // Another browser, with no cookie or another sign-in's: refused,
        // and the sign-in is still there for its own.
        for other in [None, Some("cairn_sign_in=AAAA")] {
            let mut q = self.http.get(self.url("/ui/oauth/callback")).query(&[
                ("state", state.as_str()),
                ("code", "c1"),
                ("iss", iss.as_str()),
            ]);
            if let Some(c) = other {
                q = q.header("cookie", c);
            }
            let r = q.send().await.unwrap();
            assert_eq!(r.status(), 400);
            assert!(r.headers().get("set-cookie").is_none());
            assert!(self.stub.requests_to("/token").is_empty());
        }
        self.http
            .get(self.url("/ui/oauth/callback"))
            .header("cookie", started)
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

#[crate::testing::cairn_test]
async fn a_member_signs_in_with_par_pkce_dpop_and_the_tokens_are_revoked(pool: PgPool) {
    crate::auth::roles::add_member(&pool, MOD, Role::Moderator)
        .await
        .unwrap();
    let e = env(&pool).await;
    let r = e.sign_in(None).await;
    // A 200 page that moves on to /ui itself, not a 303: the callback is
    // reached cross-site, and a SameSite=Strict cookie isn't sent on a
    // redirect chain that began on another site.
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("location").is_none());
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
    assert_eq!(
        r.headers()["cache-control"],
        "no-store",
        "the page that sets the session is never cached"
    );
    let page = r.text().await.unwrap();
    assert!(
        page.contains(r#"<meta http-equiv="refresh" content="0;url=/ui">"#),
        "{page}"
    );
    assert!(page.contains(r#"<a href="/ui">"#), "{page}");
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
    assert!(
        text.contains("banner unscoped") && text.contains("banner relays-off"),
        "the header is on the screen"
    );
    let partial = e
        .http
        .get(e.url("/ui/partials/status"))
        .header("cookie", &token_value)
        .send()
        .await
        .unwrap();
    assert_eq!(partial.status(), 200);
    assert!(partial.text().await.unwrap().starts_with("<header"));
    let anon = e
        .http
        .get(e.url("/ui/partials/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), 303, "the partial needs a session");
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

#[crate::testing::cairn_test]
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

#[crate::testing::cairn_test]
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

#[crate::testing::cairn_test]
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

#[crate::testing::cairn_test]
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
    // The member sign-in's, the publish session's and the verifier's.
    assert_eq!(
        m["redirect_uris"],
        json!([
            "https://mod.example/ui/oauth/callback",
            "https://mod.example/ui/oauth/publish-callback",
            "https://mod.example/ui/oauth/verifier-callback",
            "https://mod.example/ui/oauth/label-writer-callback"
        ])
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
