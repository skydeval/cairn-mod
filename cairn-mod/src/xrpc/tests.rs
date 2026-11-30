use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::service::tests::{Issuer, doc, verifier};
use crate::clock::ManualClock;
use crate::testing::{EventFixture, StubServer, TestSubject, config_with};

/// The test kryphocron twin's DID (as in the test config).
pub(crate) const KRYPHOCRON_DID: &str = "did:web:labels-kryphocron.mod.example";

/// A running router with a PLC stub for the issuers' DID documents.
pub(crate) struct Env {
    pub(crate) addr: SocketAddr,
    pub(crate) plc: StubServer,
    pub(crate) state: AppState,
    /// The host map's lost hosts.
    pub(crate) lost: crate::model::labeler::Live<hosts::LostHosts>,
}

pub(crate) async fn env_with(pool: &PgPool, extra: &str) -> Env {
    let loaded = config_with("postgres://u@h/d", "/k", extra);
    env_of(pool, loaded.config).await
}

/// The env for `config`: the primary imported from it, and
/// every identity's surface behind the host map, as `cairn serve` has it.
pub(crate) async fn env_of(pool: &PgPool, config: crate::config::Config) -> Env {
    let clock = ManualClock::at(Utc::now());
    let (plc, auth) = verifier(clock.clone()).await;
    let registry = crate::testing::labelers::import_primary(pool, &config).await;
    let kryphocron_auth = ServiceAuth::kryphocron_labels(
        config.kryphocron_labeler.did.as_str(),
        config.prism.did.as_str(),
        auth.resolver().clone(),
        Arc::new(clock.clone()),
    );
    let verify: Verifier = {
        let (resolver, clock) = (auth.resolver().clone(), clock.clone());
        Arc::new(move |aud: &str, iss: Option<&str>| match iss {
            None => ServiceAuth::new(aud, resolver.clone(), Arc::new(clock.clone())),
            Some(p) => {
                ServiceAuth::kryphocron_labels(aud, p, resolver.clone(), Arc::new(clock.clone()))
            }
        })
    };
    let state = AppState {
        pool: pool.clone(),
        origin: Arc::new(Origin::primary(&config)),
        labelers: Labelers::new(
            config.service.did.as_str(),
            Arc::new(SigningKey::from_bytes([0x42; 32])),
            config.kryphocron_labeler.did.as_str(),
            Arc::new(SigningKey::from_bytes([0x43; 32])),
        ),
        config: Arc::new(config),
        registry: registry.clone(),
        auth: Arc::new(auth),
        kryphocron_auth: Arc::new(kryphocron_auth),
        sequencer: Sequencer::start_with_registry(pool.clone(), &[], registry.clone())
            .await
            .unwrap(),
        doc_check: Arc::default(),
        reasons: crate::model::reasons::ReasonList::default_list().into(),
        chat_gate: crate::xrpc::ChatGate::open(),
        chat: None,
        stop: crate::outside::Stop::default(),
        divert: None,
        pds_calls: None,
        appview: None,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let lost = crate::model::labeler::Live::new(hosts::LostHosts::default());
    let app = hosts::dispatch(
        registry,
        lost.clone(),
        Arc::new(Surfaces {
            primary: state.clone(),
            primary_router: router(state.clone()),
            verifier: verify,
            moderation_routes: None,
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Env {
        addr,
        plc,
        state,
        lost,
    }
}

pub(crate) async fn env(pool: &PgPool) -> Env {
    env_with(pool, "").await
}

/// The same instance on another moderation labeler's public origin:
/// that labeler's router, its state (`origin`, its `aud`, its
/// reasons, its keys loaded), and tokens minted for its DID.
pub(crate) struct LabelerEnv {
    pub(crate) addr: SocketAddr,
    pub(crate) state: AppState,
}

impl LabelerEnv {
    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn token(&self, i: &Issuer, nsid: &str) -> String {
        let aud = self.state.origin.did.clone();
        i.token(|_, c| {
            c.aud = aud.clone();
            c.lxm = nsid.into();
        })
    }

    pub(crate) async fn get(&self, nsid: &str, query: &str, who: Option<&Issuer>) -> (u16, Value) {
        let mut req = reqwest::Client::new().get(self.url(&format!("/xrpc/{nsid}?{query}")));
        if let Some(i) = who {
            req = req.bearer_auth(self.token(i, nsid));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    pub(crate) async fn post(
        &self,
        nsid: &str,
        body: &Value,
        who: Option<&Issuer>,
    ) -> (u16, Value) {
        let mut req = reqwest::Client::new()
            .post(self.url(&format!("/xrpc/{nsid}")))
            .json(body);
        if let Some(i) = who {
            req = req.bearer_auth(self.token(i, nsid));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

impl Env {
    /// Labeler 2 ([`crate::testing::labelers::second_moderation_labeler`])
    /// and its origin's surface.
    pub(crate) async fn second_labeler(&self) -> LabelerEnv {
        let id = crate::testing::labelers::second_moderation_labeler(&self.state.pool).await;
        self.labeler_env(id).await
    }

    /// Labeler `id`'s origin: its state, as [`Surfaces::build`] makes it.
    pub(crate) async fn labeler_env(&self, id: i64) -> LabelerEnv {
        crate::testing::labelers::same_roles_everywhere(&self.state.pool).await;
        self.state.registry.reload(id).await.unwrap();
        let entry = self.state.registry.entry(id).unwrap();
        let labeler = entry.labeler.get();
        let public = labeler.identity(Side::Public).unwrap().clone();
        let state = AppState {
            origin: Arc::new(Origin::of(&labeler, &public)),
            auth: Arc::new(ServiceAuth::new(
                &public.did,
                self.state.auth.resolver().clone(),
                Arc::new(ManualClock::at(Utc::now())),
            )),
            reasons: entry.reasons.clone(),
            labelers: crate::testing::labelers::with_second(self.state.labelers.clone(), id),
            ..self.state.clone()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(state.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        LabelerEnv { addr, state }
    }

    /// An issuer whose DID document the PLC stub serves.
    pub(crate) fn issuer(&self, did: &str) -> Issuer {
        let (issuer, mb) = Issuer::k256(did);
        self.plc.script(
            "GET",
            &format!("/{did}"),
            [crate::testing::Reply::json(200, &doc(did, &mb))],
        );
        issuer
    }

    /// An issuer added to the team with `role`, on the primary and every
    /// other moderation labeler there is.
    pub(crate) async fn member(&self, did: &str, role: Role) -> Issuer {
        let i = self.issuer(did);
        roles::add_member(&self.state.pool, did, role)
            .await
            .unwrap();
        crate::testing::labelers::same_roles_everywhere(&self.state.pool).await;
        i
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    pub(crate) async fn get(&self, nsid: &str, query: &str, who: Option<&Issuer>) -> (u16, Value) {
        let mut req = reqwest::Client::new().get(self.url(&format!("/xrpc/{nsid}?{query}")));
        if let Some(i) = who {
            req = req.bearer_auth(i.token(|_, c| c.lxm = nsid.into()));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    pub(crate) async fn post(
        &self,
        nsid: &str,
        body: &Value,
        who: Option<&Issuer>,
    ) -> (u16, Value) {
        let mut req = reqwest::Client::new()
            .post(self.url(&format!("/xrpc/{nsid}")))
            .json(body);
        if let Some(i) = who {
            req = req.bearer_auth(i.token(|_, c| c.lxm = nsid.into()));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

#[crate::testing::cairn_test]
async fn the_well_known_documents_bootstrap_the_stock_ui(pool: PgPool) {
    let e = env(&pool).await;
    let key = SigningKey::from_bytes([0x42; 32]);
    let d: Value = reqwest::get(e.url("/.well-known/did.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(d["id"], "did:web:mod.example");
    assert_eq!(
        d["verificationMethod"][0]["id"],
        "did:web:mod.example#atproto_label"
    );
    assert_eq!(
        d["verificationMethod"][0]["publicKeyMultibase"],
        key.public_multibase()
    );
    assert_eq!(d["service"][0]["id"], "#atproto_labeler");
    assert_eq!(d["service"][0]["type"], "AtprotoLabeler");
    assert_eq!(d["service"][0]["serviceEndpoint"], "https://mod.example");
    // The document parses as cairn reads DID documents, both ids found.
    let parsed: crate::clients::did::DidDocument = serde_json::from_value(d).unwrap();
    assert!(parsed.verification_key("atproto_label").is_some());
    assert!(parsed.service_endpoint("atproto_labeler").is_some());

    let m: Value = reqwest::get(e.url("/.well-known/ozone-metadata.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        m,
        json!({"did": "did:web:mod.example", "url": "https://mod.example", "publicKey": key.did_key()})
    );
}

/// Give the primary's `side` identity `did` in the registry (as a database
/// imported under that DID holds it), and reload.
async fn set_primary_did(e: &Env, side: &str, did: &str) {
    let origin: String = sqlx::query_scalar(
        "SELECT origin FROM labeler_identity WHERE labeler_id = 1 AND side = $1",
    )
    .bind(side)
    .fetch_one(&e.state.pool)
    .await
    .unwrap();
    let mode = crate::model::labeler::import::doc_mode_of(
        did,
        &crate::config::NormalizedUrl::parse(&origin).unwrap(),
    );
    sqlx::query(
        "UPDATE labeler_identity SET did = $1, doc_mode = $2 WHERE labeler_id = 1 AND side = $3",
    )
    .bind(did)
    .bind(mode.as_str())
    .bind(side)
    .execute(&e.state.pool)
    .await
    .unwrap();
    e.state.registry.reload(1).await.unwrap();
}

#[crate::testing::cairn_test]
async fn did_json_is_served_only_for_a_did_web(pool: PgPool) {
    let e = env(&pool).await;
    set_primary_did(&e, "public", "did:plc:abcdefghijklmnopzaaaaaaa").await;
    let resp = reqwest::get(e.url("/.well-known/did.json")).await.unwrap();
    assert_eq!(resp.status(), 404);
}

async fn on_host(e: &Env, host: &str, path: &str) -> (u16, String) {
    let resp = reqwest::Client::new()
        .get(e.url(path))
        .header("host", host)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap())
}

/// The kryphocron host selects the kryphocron origin, which answers only
/// its DID document and its two label routes; every other host is public.
#[crate::testing::cairn_test]
async fn the_kryphocron_origin_is_chosen_by_host_and_serves_only_its_routes(pool: PgPool) {
    let e = env(&pool).await;
    let private_key = SigningKey::from_bytes([0x43; 32]);
    for host in [
        "labels-kryphocron.mod.example",
        "LABELS-KRYPHOCRON.MOD.EXAMPLE",
        "labels-kryphocron.mod.example:443",
    ] {
        let (status, body) = on_host(&e, host, "/.well-known/did.json").await;
        assert_eq!(status, 200, "{host}");
        let d: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(d["id"], KRYPHOCRON_DID);
        assert_eq!(
            d["verificationMethod"][0]["publicKeyMultibase"],
            private_key.public_multibase()
        );
        assert_eq!(
            d["service"][0]["serviceEndpoint"],
            "https://labels-kryphocron.mod.example"
        );
        assert!(
            !body.contains("did:web:mod.example\""),
            "names no other labeler"
        );
    }
    let host = "labels-kryphocron.mod.example";
    for path in [
        "/.well-known/ozone-metadata.json",
        "/xrpc/tools.ozone.server.getConfig",
        "/xrpc/tools.ozone.moderation.queryStatuses",
        "/xrpc/tools.ozone.inbox.getUnreadCount",
        "/xrpc/com.atproto.moderation.createReport",
        "/xrpc/app.bsky.actor.getProfile",
        "/ui",
        "/metrics",
        "/",
    ] {
        let (status, body) = on_host(&e, host, path).await;
        assert_eq!((status, body.as_str()), (404, ""), "{path}");
    }
    let (status, body) = on_host(
        &e,
        host,
        "/xrpc/com.atproto.label.queryLabels?uriPatterns=*",
    )
    .await;
    assert_eq!(status, 401);
    assert!(body.contains("service auth required"), "{body}");

    // Any other host is the public origin.
    for host in [
        "mod.example",
        "elsewhere.example",
        "labels-kryphocron.mod.example.evil",
    ] {
        let (status, body) = on_host(&e, host, "/.well-known/did.json").await;
        assert_eq!(status, 200, "{host}");
        let d: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(d["id"], "did:web:mod.example", "{host}");
        let (status, _) = on_host(
            &e,
            host,
            "/xrpc/com.atproto.label.queryLabels?uriPatterns=*",
        )
        .await;
        assert_eq!(status, 200, "the public queryLabels is open on {host}");
    }
}

/// A labeler's DID document is served only for `did:web:<its host>`.
#[crate::testing::cairn_test]
async fn did_json_is_served_only_for_the_origins_own_did_web(pool: PgPool) {
    let e = env(&pool).await;
    for (public, kryphocron) in [
        (
            "did:web:other.example",
            "did:web:labels-kryphocron.mod.example",
        ),
        ("did:web:mod.example", "did:plc:abcdefghijklmnopqrstuvwx"),
    ] {
        set_primary_did(&e, "public", public).await;
        set_primary_did(&e, "kryphocron", kryphocron).await;
        let addr = e.addr;
        let get = |host: &'static str| async move {
            reqwest::Client::new()
                .get(format!("http://{addr}/.well-known/did.json"))
                .header("host", host)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        };
        let want_public = if public == "did:web:mod.example" {
            200
        } else {
            404
        };
        let want_kryphocron = if kryphocron.starts_with("did:web:") {
            200
        } else {
            404
        };
        assert_eq!(get("mod.example").await, want_public, "{public}");
        assert_eq!(
            get("labels-kryphocron.mod.example").await,
            want_kryphocron,
            "{kryphocron}"
        );
    }
}

/// The team roster refuses the kryphocron twin's DID.
#[crate::testing::cairn_test]
async fn the_kryphocron_labeler_cannot_be_a_member(pool: PgPool) {
    let e = env(&pool).await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let (status, body) = e
        .post(
            team::ADD_MEMBER,
            &json!({"did": KRYPHOCRON_DID, "role": "tools.ozone.team.defs#roleModerator"}),
            Some(&admin),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM member WHERE did = $1")
        .bind(KRYPHOCRON_DID)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    let (status, _) = e
        .post(
            team::UPDATE_MEMBER,
            &json!({"did": KRYPHOCRON_DID, "role": "tools.ozone.team.defs#roleAdmin"}),
            Some(&admin),
        )
        .await;
    assert_eq!(status, 400);
}

#[crate::testing::cairn_test]
async fn get_config_reports_the_role_and_refuses_everyone_else(pool: PgPool) {
    let e = env(&pool).await;
    for (did, role, token) in [
        (
            "did:plc:adminzaaaaaaaaaaaaaaaaaa",
            Role::Admin,
            "tools.ozone.team.defs#roleAdmin",
        ),
        (
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            Role::Moderator,
            "tools.ozone.team.defs#roleModerator",
        ),
        (
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            Role::Triage,
            "tools.ozone.team.defs#roleTriage",
        ),
    ] {
        let i = e.member(did, role).await;
        let (status, body) = e.get(server::GET_CONFIG, "", Some(&i)).await;
        assert_eq!(status, 200);
        assert_eq!(body["viewer"]["role"], token);
        assert_eq!(body["pds"]["url"], "https://mod.example");
        assert_eq!(body["appview"]["url"], "https://api.bsky.app");
    }
    // A non-member, no token, a token for another method, a disabled member.
    let outsider = e.issuer("did:plc:outsiderzaaaaaaaaaaaaaaa");
    assert_eq!(e.get(server::GET_CONFIG, "", Some(&outsider)).await.0, 401);
    assert_eq!(e.get(server::GET_CONFIG, "", None).await.0, 401);
    let admin = e
        .member("did:plc:admin2zaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let other_lxm = admin.token(|_, c| c.lxm = "tools.ozone.team.listMembers".into());
    let resp = reqwest::Client::new()
        .get(e.url(&format!("/xrpc/{}", server::GET_CONFIG)))
        .bearer_auth(other_lxm)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:admin2zaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(e.get(server::GET_CONFIG, "", Some(&admin)).await.0, 401);
}

#[test]
fn get_config_names_the_first_enforcement_target_as_the_pds() {
    let loaded = config_with(
        "postgres://u@h/d",
        "/k",
        "[hydration]\nappview_url = \"https://prism.example\"\n[[enforcement.pds]]\nurl = \"https://pds.example\"\ndid = \"did:web:pds.example\"",
    );
    let b = server::config_body(&loaded.config, Role::Moderator);
    assert_eq!(b["pds"]["url"], "https://pds.example");
    assert_eq!(b["appview"]["url"], "https://prism.example");
}

#[test]
fn get_config_pds_url_is_never_empty() {
    // The stock UI hides takedown and email
    // controls when pds.url is empty. With no enforcement target it falls
    // back to [service] public_url, in every role.
    let plain = config_with("postgres://u@h/d", "/k", "");
    let targeted = config_with(
        "postgres://u@h/d",
        "/k",
        "[[enforcement.pds]]\nurl = \"https://pds.example\"\ndid = \"did:web:pds.example\"",
    );
    for (loaded, want) in [
        (&plain, "https://mod.example"),
        (&targeted, "https://pds.example"),
    ] {
        for role in [Role::Admin, Role::Moderator, Role::Triage] {
            let url = server::config_body(&loaded.config, role)["pds"]["url"]
                .as_str()
                .map(str::to_owned);
            assert_eq!(url.as_deref(), Some(want));
            assert!(!url.unwrap().is_empty());
        }
    }
}

#[crate::testing::cairn_test]
async fn unlisted_methods_answer_501(pool: PgPool) {
    let e = env(&pool).await;
    for nsid in [
        "tools.ozone.verification.listVerifications",
        "com.example.anything",
    ] {
        let (status, body) = e.get(nsid, "", None).await;
        assert_eq!(status, 501, "{nsid}");
        assert_eq!(body["error"], "MethodNotImplemented");
    }
    let (status, _) = e
        .post("tools.ozone.team.notAMethod", &json!({}), None)
        .await;
    assert_eq!(status, 501);
    // `searchRepos`: no query, or a `did:` query that is not a DID, is no
    // repo, as Ozone answers.
    let t = e
        .member("did:plc:searcherzaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    for q in ["", "q=did:nope", "term=did:"] {
        assert_eq!(
            e.get("tools.ozone.moderation.searchRepos", q, Some(&t))
                .await,
            (200, json!({"repos": []})),
            "{q}"
        );
    }
    // `getCapabilities` takes no auth: Ozone's constant.
    assert_eq!(
        e.get("tools.ozone.server.getCapabilities", "", None).await,
        (200, json!({"notifications": {"channels": ["inApp"]}}))
    );
}

#[crate::testing::cairn_test]
async fn list_options_with_none_stored_is_empty_for_triage(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    assert_eq!(
        e.get(setting::LIST_OPTIONS, "", Some(&t)).await,
        (200, json!({"options": []}))
    );
    let o = e.issuer("did:plc:outsiderzaaaaaaaaaaaaaaa");
    assert_eq!(e.get(setting::LIST_OPTIONS, "", Some(&o)).await.0, 401);
}

#[crate::testing::cairn_test]
async fn list_members_filters_and_pages(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:aaazaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    e.member("did:plc:bbbzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    e.member("did:plc:ccczaaaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    sqlx::query("UPDATE member SET handle = 'carol.example', display_name = 'Carol' WHERE did = 'did:plc:ccczaaaaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:bbbzaaaaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    let dids = |b: &Value| -> Vec<String> {
        b["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["did"].as_str().unwrap().to_owned())
            .collect()
    };
    let (s, all) = e.get(team::LIST_MEMBERS, "", Some(&t)).await;
    assert_eq!(s, 200);
    assert_eq!(
        dids(&all),
        [
            "did:plc:aaazaaaaaaaaaaaaaaaaaaaa",
            "did:plc:bbbzaaaaaaaaaaaaaaaaaaaa",
            "did:plc:ccczaaaaaaaaaaaaaaaaaaaa"
        ]
    );
    let carol = &all["members"][2];
    assert_eq!(carol["role"], "tools.ozone.team.defs#roleAdmin");
    assert_eq!(carol["profile"]["handle"], "carol.example");
    assert_eq!(carol["lastUpdatedBy"], "operator");
    assert!(carol["createdAt"].as_str().unwrap().ends_with('Z'));
    let (_, q) = e.get(team::LIST_MEMBERS, "q=CAROL", Some(&t)).await;
    assert_eq!(dids(&q), ["did:plc:ccczaaaaaaaaaaaaaaaaaaaa"]);
    let (_, r) = e
        .get(
            team::LIST_MEMBERS,
            "roles=tools.ozone.team.defs%23roleModerator&roles=tools.ozone.team.defs%23roleAdmin",
            Some(&t),
        )
        .await;
    assert_eq!(
        dids(&r),
        [
            "did:plc:bbbzaaaaaaaaaaaaaaaaaaaa",
            "did:plc:ccczaaaaaaaaaaaaaaaaaaaa"
        ]
    );
    let (_, d) = e.get(team::LIST_MEMBERS, "disabled=true", Some(&t)).await;
    assert_eq!(dids(&d), ["did:plc:bbbzaaaaaaaaaaaaaaaaaaaa"]);
    let (_, p1) = e.get(team::LIST_MEMBERS, "limit=2", Some(&t)).await;
    assert_eq!(
        dids(&p1),
        [
            "did:plc:aaazaaaaaaaaaaaaaaaaaaaa",
            "did:plc:bbbzaaaaaaaaaaaaaaaaaaaa"
        ]
    );
    let cursor = p1["cursor"].as_str().unwrap().to_owned();
    let (_, p2) = e
        .get(
            team::LIST_MEMBERS,
            &format!("limit=2&cursor={cursor}"),
            Some(&t),
        )
        .await;
    assert_eq!(dids(&p2), ["did:plc:ccczaaaaaaaaaaaaaaaaaaaa"]);
    assert!(p2.get("cursor").is_none());
    assert_eq!(
        e.get(team::LIST_MEMBERS, "limit=101", Some(&t)).await.0,
        400
    );
}

#[crate::testing::cairn_test]
async fn online_members_are_those_active_in_the_last_5_minutes(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:recentzaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    e.member("did:plc:stalezaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    e.member("did:plc:offzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    e.member("did:web:mod.example", Role::Admin).await;
    let subject = TestSubject::account("did:plc:subjectzaaaaaaaaaaaaaaaa");
    for by in [
        "did:plc:recentzaaaaaaaaaaaaaaaaa",
        "did:plc:stalezaaaaaaaaaaaaaaaaaa",
        "did:plc:offzaaaaaaaaaaaaaaaaaaaa",
        "did:web:mod.example",
    ] {
        EventFixture::new("modEventComment", &subject)
            .by(by)
            .insert(&pool)
            .await;
    }
    sqlx::query(
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '10 minutes'
         WHERE created_by = 'did:plc:stalezaaaaaaaaaaaaaaaaaa'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:offzaaaaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    let (s, b) = e.get(team::LIST_ONLINE_MEMBERS, "", Some(&t)).await;
    assert_eq!(s, 200);
    let members = b["members"].as_array().unwrap();
    assert_eq!(members.len(), 1, "{b}");
    assert_eq!(members[0]["did"], "did:plc:recentzaaaaaaaaaaaaaaaaa");
    assert!(members[0]["lastActive"].as_str().is_some());
}

/// The member's role on the primary (its built-in name), whether it is
/// disabled there (the primary's flag or roster-wide), and who last changed
/// it.
async fn member_row(pool: &PgPool, did: &str) -> Option<(String, bool, Option<String>)> {
    sqlx::query_as(
        "SELECT coalesce(r.built_in, r.name, ''), m.disabled OR coalesce(mr.disabled, false),
                m.last_updated_by
         FROM member m
         LEFT JOIN member_role mr ON mr.member_did = m.did AND mr.labeler_id = 1
         LEFT JOIN role r ON r.id = mr.role_id
         WHERE m.did = $1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn only_an_admin_adds_members(pool: PgPool) {
    let e = env(&pool).await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let moderator = e
        .member("did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let add = |did: &str, role: &str| json!({"did": did, "role": role});
    let (s, b) = e
        .post(
            team::ADD_MEMBER,
            &add(
                "did:plc:newzaaaaaaaaaaaaaaaaaaaa",
                "tools.ozone.team.defs#roleTriage",
            ),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(b["did"], "did:plc:newzaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(b["role"], "tools.ozone.team.defs#roleTriage");
    assert_eq!(b["lastUpdatedBy"], "did:plc:adminzaaaaaaaaaaaaaaaaaa");
    assert_eq!(
        member_row(&pool, "did:plc:newzaaaaaaaaaaaaaaaaaaaa").await,
        Some((
            "triage".into(),
            false,
            Some("did:plc:adminzaaaaaaaaaaaaaaaaaa".into())
        ))
    );
    let (s, b) = e
        .post(
            team::ADD_MEMBER,
            &add(
                "did:plc:newzaaaaaaaaaaaaaaaaaaaa",
                "tools.ozone.team.defs#roleAdmin",
            ),
            Some(&admin),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("MemberAlreadyExists")));
    assert_eq!(
        member_row(&pool, "did:plc:newzaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .0,
        "triage"
    );

    let (s, _) = e
        .post(
            team::ADD_MEMBER,
            &add(
                "did:plc:sneakyzaaaaaaaaaaaaaaaaa",
                "tools.ozone.team.defs#roleAdmin",
            ),
            Some(&moderator),
        )
        .await;
    assert_eq!(s, 401);
    assert_eq!(
        member_row(&pool, "did:plc:sneakyzaaaaaaaaaaaaaaaaa").await,
        None,
        "no row"
    );
    for body in [
        add("not-a-did", "tools.ozone.team.defs#roleTriage"),
        json!({"did": "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa"}),
    ] {
        assert_eq!(e.post(team::ADD_MEMBER, &body, Some(&admin)).await.0, 400);
    }
    // The verifier token assigns its wire default, the built-in verifier, and
    // the member view and the roles filter name it.
    let (s, b) = e
        .post(
            team::ADD_MEMBER,
            &add(
                "did:plc:vzaaaaaaaaaaaaaaaaaaaaaa",
                "tools.ozone.team.defs#roleVerifier",
            ),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["role"], "tools.ozone.team.defs#roleVerifier");
    assert_eq!(
        member_row(&pool, "did:plc:vzaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .0,
        "verifier"
    );
    let (s, b) = e
        .get(
            team::LIST_MEMBERS,
            "roles=tools.ozone.team.defs%23roleVerifier",
            Some(&admin),
        )
        .await;
    assert_eq!(s, 200);
    let dids: Vec<&str> = b["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["did"].as_str())
        .collect();
    assert_eq!(dids, ["did:plc:vzaaaaaaaaaaaaaaaaaaaaaa"]);
}

#[crate::testing::cairn_test]
async fn only_an_admin_updates_members(pool: PgPool) {
    let e = env(&pool).await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let moderator = e
        .member("did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    e.member("did:plc:targetzaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (s, b) = e
        .post(
            team::UPDATE_MEMBER,
            &json!({"did": "did:plc:targetzaaaaaaaaaaaaaaaaa", "role": "tools.ozone.team.defs#roleModerator", "disabled": true}),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(b["role"], "tools.ozone.team.defs#roleModerator");
    assert_eq!(b["disabled"], true);
    assert_eq!(
        member_row(&pool, "did:plc:targetzaaaaaaaaaaaaaaaaa").await,
        Some((
            "moderator".into(),
            true,
            Some("did:plc:adminzaaaaaaaaaaaaaaaaaa".into())
        ))
    );
    let (s, b) = e
        .post(
            team::UPDATE_MEMBER,
            &json!({"did": "did:plc:ghostzaaaaaaaaaaaaaaaaaa"}),
            Some(&admin),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("MemberNotFound")));
    e.member("did:web:mod.example", Role::Admin).await;
    let (s, _) = e
        .post(
            team::UPDATE_MEMBER,
            &json!({"did": "did:web:mod.example", "disabled": true}),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 400);
    assert!(!member_row(&pool, "did:web:mod.example").await.unwrap().1);
    let (s, _) = e
        .post(
            team::UPDATE_MEMBER,
            &json!({"did": "did:plc:targetzaaaaaaaaaaaaaaaaa", "role": "tools.ozone.team.defs#roleAdmin"}),
            Some(&moderator),
        )
        .await;
    assert_eq!(s, 401);
    assert_eq!(
        member_row(&pool, "did:plc:targetzaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .0,
        "moderator"
    );
}

/// The team hierarchy on the Ozone team API: an admin cannot act on another admin or on itself; a
/// refusal writes nothing; a change is a `config_change` row by the caller.
#[crate::testing::cairn_test]
async fn the_team_api_follows_the_hierarchy(pool: PgPool) {
    let e = env(&pool).await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    e.member("did:plc:admin2zaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let target = e
        .member("did:plc:targetzaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let changes = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM config_change")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = changes().await;
    for body in [
        json!({"did": "did:plc:admin2zaaaaaaaaaaaaaaaaa", "disabled": true}),
        json!({"did": "did:plc:adminzaaaaaaaaaaaaaaaaaa", "role": "tools.ozone.team.defs#roleTriage"}),
        json!({"did": "did:plc:targetzaaaaaaaaaaaaaaaaa", "role": "tools.ozone.team.defs#roleAdmin"}),
    ] {
        let (s, b) = e.post(team::UPDATE_MEMBER, &body, Some(&admin)).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (400, Some("RoleRankRefused")),
            "{body}"
        );
    }
    assert_eq!(
        member_row(&pool, "did:plc:admin2zaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .0,
        "admin"
    );
    assert!(
        !member_row(&pool, "did:plc:admin2zaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .1
    );
    assert_eq!(changes().await, before, "no rows on refusal");
    let (s, _) = e
        .post(
            team::UPDATE_MEMBER,
            &json!({"did": "did:plc:targetzaaaaaaaaaaaaaaaaa", "disabled": true}),
            Some(&admin),
        )
        .await;
    assert_eq!(s, 200);
    let row: (String, String) =
        sqlx::query_as("SELECT actor, kind FROM config_change ORDER BY id DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        row,
        (
            "did:plc:adminzaaaaaaaaaaaaaaaaaa".into(),
            "assignment_disabled".into()
        )
    );
    // Disabled on the primary: refused there.
    assert_eq!(e.get(server::GET_CONFIG, "", Some(&target)).await.0, 401);
    // It still holds its role on the primary, so addMember finds it.
    let (s, b) = e
        .post(
            team::ADD_MEMBER,
            &json!({"did": "did:plc:targetzaaaaaaaaaaaaaaaaa", "role": "tools.ozone.team.defs#roleTriage"}),
            Some(&admin),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("MemberAlreadyExists")));
}

#[crate::testing::cairn_test]
async fn the_label_methods_are_routed(pool: PgPool) {
    let e = env(&pool).await;
    let (s, b) = e
        .get("com.atproto.label.queryLabels", "uriPatterns=*", None)
        .await;
    assert_eq!(s, 200);
    assert_eq!(b["labels"], json!([]));
    let (ws, resp) = tokio_tungstenite::connect_async(format!(
        "ws://{}/xrpc/com.atproto.label.subscribeLabels",
        e.addr
    ))
    .await
    .unwrap();
    assert_eq!(resp.status().as_u16(), 101);
    drop(ws);
}

/// `tools.cairn.labeler.notifyAccountCreated`: a notice of an account cairn
/// asked the PDS for is confirmed, no alarm; one it did not ask for is
/// audited and raises the status header's alarm; an unauthenticated call,
/// or one from a PDS cairn never asked, is refused and writes nothing.
#[crate::testing::cairn_test]
async fn a_trusted_pdss_account_notice_is_checked_against_what_cairn_asked(pool: PgPool) {
    use crate::model::labeler::setup;
    use crate::ui::status::{StatusTemplate, StatusView, unrequested_accounts};
    const LOCUS: &str = "did:plc:locuslocuslocuslocuslocu";
    const NSID: &str = labeler_notify::NOTIFY_ACCOUNT_CREATED;
    let e = env(&pool).await;
    let locus = e.issuer(LOCUS);
    let stranger = e.issuer("did:plc:strangerstrangerstranger");
    setup::record_account_request(
        &pool,
        "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
        PRIMARY,
        Side::Public,
        "did:web:mod2.example",
        "mod2.example",
        "https://locus.example",
        LOCUS,
    )
    .await
    .unwrap();
    let count = |kind: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM config_change WHERE kind = $1")
                .bind(kind)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let notice = |did: &str, handle: &str| {
        json!({"did": did, "handle": handle, "createdAt": "2026-11-12T00:00:00Z",
               "pds": "https://locus.example"})
    };
    // Refused: no token, or a PDS cairn never asked.
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(&pool)
        .await
        .unwrap();
    let n = notice("did:web:mod2.example", "mod2.example");
    assert_eq!(e.post(NSID, &n, None).await.0, 401);
    assert_eq!(e.post(NSID, &n, Some(&stranger)).await.0, 401);
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, after);
    // Asked for: confirmed, no alarm.
    let (s, b) = e.post(NSID, &n, Some(&locus)).await;
    assert_eq!((s, b), (200, json!({"requested": true})));
    assert_eq!(count(setup::ACCOUNT_CONFIRMED).await, 1);
    assert!(unrequested_accounts(&pool).await.unwrap().is_empty());
    // Not asked for: audited, and the header's alarm.
    let (s, b) = e
        .post(
            NSID,
            &notice("did:web:rogue.example", "rogue.example"),
            Some(&locus),
        )
        .await;
    assert_eq!((s, b), (200, json!({"requested": false})));
    assert_eq!(count(setup::ACCOUNT_UNREQUESTED).await, 1);
    let view = StatusView {
        unrequested: unrequested_accounts(&pool).await.unwrap(),
        ..StatusView::default()
    };
    let html = askama::Template::render(&StatusTemplate { status: &view }).unwrap();
    assert!(
        html.contains("account-unrequested bad")
            && html
                .contains("rogue.example (did:web:rogue.example) that this cairn did not request"),
        "{html}"
    );
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}
