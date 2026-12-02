//! The host map serving every identity's surface.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Method;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::tests::{Env, env_of};
use super::*;
use crate::auth::service::tests::Issuer;
use crate::config::{Did, NormalizedUrl};
use crate::model::labeler::registry::Kind;
use crate::testing::labelers::{NewIdentity, insert_labeler, kryphocron_twin_key, primary_key};
use crate::testing::{LabelFixture, Reply, config_with};

const PRIMARY_DID: &str = "did:web:mod.example";
const PRIMARY_TWIN: &str = super::tests::KRYPHOCRON_DID;
const L2: &str = "did:web:eu.mod.example";
const L2_KRYPHOCRON_TWIN: &str = "did:web:eu-kryphocron.mod.example";
const L3: &str = "did:web:pronouns.example";
const PRISM: &str = "did:plc:prismprismprismprismpris";

fn l2_key() -> SigningKey {
    SigningKey::from_bytes([0x52; 32])
}

fn l2_kryphocron_twin_key() -> SigningKey {
    SigningKey::from_bytes([0x53; 32])
}

fn l3_key() -> SigningKey {
    SigningKey::from_bytes([0x54; 32])
}

/// The env, with prism a PLC DID the stub can serve (its tokens then
/// verify).
async fn env(pool: &PgPool) -> Env {
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.prism.did = Did::parse(PRISM).unwrap();
    env_of(pool, config).await
}

/// Wait until the registry (reloaded on the change notification) holds
/// labeler `id`; its identities' streams exist by then.
async fn known(e: &Env, id: i64) {
    for _ in 0..200 {
        if let Some(entry) = e.state.registry.entry(id) {
            for i in &entry.labeler.get().identities {
                assert!(
                    e.state.sequencer.subscribe(&i.did).is_some(),
                    "{}: the stream exists before the origin is served",
                    i.did
                );
            }
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("labeler {id} never reached the registry");
}

/// A second moderation labeler, cairn-hosted `did:web`, with a twin.
async fn add_l2(e: &Env) -> i64 {
    let id = insert_labeler(
        &e.state.pool,
        "eu",
        Kind::Moderation,
        NewIdentity {
            did: L2,
            origin: "https://eu.mod.example",
            key: Some(&l2_key()),
        },
        Some(NewIdentity {
            did: L2_KRYPHOCRON_TWIN,
            origin: "https://eu-kryphocron.mod.example",
            key: Some(&l2_kryphocron_twin_key()),
        }),
    )
    .await;
    known(e, id).await;
    id
}

/// A labels-only labeler.
async fn add_l3(e: &Env) -> i64 {
    let id = insert_labeler(
        &e.state.pool,
        "pronouns",
        Kind::LabelsOnly,
        NewIdentity {
            did: L3,
            origin: "https://pronouns.example",
            key: Some(&l3_key()),
        },
        None,
    )
    .await;
    known(e, id).await;
    id
}

async fn call(
    e: &Env,
    method: Method,
    host: &str,
    path: &str,
    bearer: Option<&str>,
) -> (u16, String) {
    let mut req = reqwest::Client::new()
        .request(method.clone(), e.url(path))
        .header("host", host);
    if method == Method::POST {
        req = req.json(&json!({}));
    }
    if let Some(t) = bearer {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap())
}

async fn get(e: &Env, host: &str, path: &str) -> (u16, String) {
    call(e, Method::GET, host, path, None).await
}

fn token(i: &Issuer, aud: &str, lxm: &str) -> String {
    i.token(|_, c| {
        c.aud = aud.into();
        c.lxm = lxm.into();
    })
}

fn doc_of(did: &str, origin: &str, key: &SigningKey) -> Value {
    discovery::did_document(discovery::Published {
        did,
        origin: &NormalizedUrl::parse(origin).unwrap(),
        label_key: Some(&key.public_multibase()),
        repo_key: None,
        pds_url: None,
        handle: None,
    })
}

/// The primary pair's served documents (and
/// `ozone-metadata.json`) are byte-identical to what the TOML-built
/// documents were, `pds_url` and `repo_key` included; after the import
/// they come from the database, so an edited `pds_url` is what is served.
#[crate::testing::cairn_test]
async fn the_primary_pairs_documents_are_byte_identical_and_from_the_database(pool: PgPool) {
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.service.pds_url = Some(NormalizedUrl::https("https://pds.mod.example").unwrap());
    config.service.repo_key = Some("zQ3shPublicRepoKey".into());
    config.kryphocron_labeler.pds_url =
        Some(NormalizedUrl::https("https://pds-kryphocron.mod.example").unwrap());
    config.kryphocron_labeler.repo_key = Some("zQ3shPrivateRepoKey".into());
    // What a binary before multiple labelers served, built from the TOML.
    let toml_doc = |did: &str,
                    origin: &NormalizedUrl,
                    key: &SigningKey,
                    pds: Option<&NormalizedUrl>,
                    repo: Option<&str>| {
        serde_json::to_vec(
            &discovery::served_document(discovery::Published {
                did,
                origin,
                label_key: Some(&key.public_multibase()),
                repo_key: repo,
                pds_url: pds,
                handle: None,
            })
            .unwrap(),
        )
        .unwrap()
    };
    let public_before = toml_doc(
        config.service.did.as_str(),
        &config.service.public_url,
        &primary_key(),
        config.service.pds_url.as_ref(),
        config.service.repo_key.as_deref(),
    );
    let kryphocron_before = toml_doc(
        config.kryphocron_labeler.did.as_str(),
        &config.kryphocron_labeler.public_url,
        &kryphocron_twin_key(),
        config.kryphocron_labeler.pds_url.as_ref(),
        config.kryphocron_labeler.repo_key.as_deref(),
    );
    let metadata_before = serde_json::to_vec(&json!({
        "did": config.service.did.as_str(),
        "url": config.service.public_url.as_str(),
        "publicKey": primary_key().did_key(),
    }))
    .unwrap();
    let e = env_of(&pool, config).await;
    let bytes = |host: &'static str, path: &'static str| {
        let e = &e;
        async move {
            let resp = reqwest::Client::new()
                .get(e.url(path))
                .header("host", host)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "{host}{path}");
            resp.bytes().await.unwrap().to_vec()
        }
    };
    assert_eq!(
        bytes("mod.example", "/.well-known/did.json").await,
        public_before
    );
    assert!(String::from_utf8_lossy(&public_before).contains("#atproto_pds"));
    assert_eq!(
        bytes("labels-kryphocron.mod.example", "/.well-known/did.json").await,
        kryphocron_before
    );
    assert_eq!(
        bytes("mod.example", "/.well-known/ozone-metadata.json").await,
        metadata_before
    );
    // An unknown host is the primary's origin: the same bytes.
    assert_eq!(
        bytes("elsewhere.example", "/.well-known/did.json").await,
        public_before
    );

    // From the database: a changed row is served without a restart.
    sqlx::query(
        "UPDATE labeler_identity SET pds_url = 'https://new-pds.mod.example' WHERE side = 'public'",
    )
    .execute(&pool)
    .await
    .unwrap();
    e.state.registry.reload(1).await.unwrap();
    let d: Value =
        serde_json::from_slice(&bytes("mod.example", "/.well-known/did.json").await).unwrap();
    assert_eq!(
        d["service"][0]["serviceEndpoint"],
        "https://new-pds.mod.example"
    );
}

/// A second moderation labeler's public origin
/// serves its own `did.json` and `ozone-metadata.json`, names no other
/// identity, and has no UI.
#[crate::testing::cairn_test]
async fn a_second_labeler_serves_its_own_documents_on_its_host(pool: PgPool) {
    let e = env(&pool).await;
    add_l2(&e).await;
    let (status, body) = get(&e, "eu.mod.example", "/.well-known/did.json").await;
    assert_eq!(status, 200);
    let d: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(d, doc_of(L2, "https://eu.mod.example", &l2_key()));
    for other in [PRIMARY_DID, PRIMARY_TWIN, L2_KRYPHOCRON_TWIN] {
        assert!(
            !body.contains(&format!("{other}\"")),
            "names {other}: {body}"
        );
    }
    let (status, body) = get(&e, "EU.mod.example:443", "/.well-known/ozone-metadata.json").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"did": L2, "url": "https://eu.mod.example", "publicKey": l2_key().did_key()})
    );
    // The UI, the request pages and /metrics are the primary's only.
    for path in ["/ui", "/ui/", "/ui/oauth/login", "/requests/x", "/metrics"] {
        let (status, body) = get(&e, "eu.mod.example", path).await;
        assert_eq!((status, body.as_str()), (404, ""), "{path}");
    }
    // The primary's documents are unchanged beside it.
    let (_, body) = get(&e, "mod.example", "/.well-known/did.json").await;
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        doc_of(PRIMARY_DID, "https://mod.example", &primary_key())
    );
}

/// A public identity's `did.json` carries `Access-Control-Allow-Origin: *`
/// (the primary's, a second moderation labeler's, a labels-only one's), so
/// a web client can resolve the `did:web`; a kryphocron twin's never does.
#[crate::testing::cairn_test]
async fn public_did_documents_are_open_to_web_clients_and_twins_are_not(pool: PgPool) {
    let e = env(&pool).await;
    add_l2(&e).await;
    add_l3(&e).await;
    let cors = |host: &'static str| {
        let e = &e;
        async move {
            let r = reqwest::Client::new()
                .get(e.url("/.well-known/did.json"))
                .header("host", host)
                .header("origin", "https://app.example")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200, "{host}");
            r.headers()
                .get("access-control-allow-origin")
                .map(|v| v.to_str().unwrap().to_owned())
        }
    };
    for host in ["mod.example", "eu.mod.example", "pronouns.example"] {
        assert_eq!(cors(host).await.as_deref(), Some("*"), "{host}");
    }
    for host in ["labels-kryphocron.mod.example", "eu-kryphocron.mod.example"] {
        assert_eq!(cors(host).await, None, "{host}");
    }
}

/// Inbound service JWTs are per labeler: on each
/// moderation origin `aud` must be that labeler's DID (bare or
/// `#atproto_labeler`); a token for L2 is refused on the primary's origin,
/// and one for the primary on L2's.
#[crate::testing::cairn_test]
async fn a_token_for_one_labeler_is_refused_on_anothers_origin(pool: PgPool) {
    let e = env(&pool).await;
    add_l2(&e).await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let nsid = server::GET_CONFIG;
    let path = format!("/xrpc/{nsid}");
    for (host, ok, refused) in [
        ("mod.example", PRIMARY_DID, L2),
        ("eu.mod.example", L2, PRIMARY_DID),
    ] {
        for aud in [ok.to_owned(), format!("{ok}#atproto_labeler")] {
            let (status, body) = call(
                &e,
                Method::GET,
                host,
                &path,
                Some(&token(&admin, &aud, nsid)),
            )
            .await;
            assert_eq!(status, 200, "{host} {aud}: {body}");
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["viewer"]["role"], "tools.ozone.team.defs#roleAdmin");
        }
        for aud in [
            refused.to_owned(),
            format!("{refused}#atproto_labeler"),
            L2_KRYPHOCRON_TWIN.to_owned(),
            PRIMARY_TWIN.to_owned(),
        ] {
            let (status, body) = call(
                &e,
                Method::GET,
                host,
                &path,
                Some(&token(&admin, &aud, nsid)),
            )
            .await;
            assert_eq!(status, 401, "{host} {aud}: {body}");
            assert!(body.contains("AuthenticationRequired"), "{body}");
        }
    }
    // getConfig's pds.url falls back to the labeler's own origin.
    let (_, body) = call(
        &e,
        Method::GET,
        "eu.mod.example",
        &path,
        Some(&token(&admin, L2, nsid)),
    )
    .await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["pds"]["url"], "https://eu.mod.example");
    // A non-member is refused on L2's member-only methods too.
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let (status, _) = call(
        &e,
        Method::GET,
        "eu.mod.example",
        &path,
        Some(&token(&stranger, L2, nsid)),
    )
    .await;
    assert_eq!(status, 401);
}

/// Kryphocron twin access for every twin: L2's twin host serves its
/// `did.json`, its two label routes and its profile only, the label routes
/// only to prism's service JWT addressed to that twin, with the one 401 for
/// every refusal; every other path is `404` with no body.
#[crate::testing::cairn_test]
async fn a_second_labelers_twin_keeps_every_kryphocron_labeler_rule(pool: PgPool) {
    let e = env(&pool).await;
    add_l2(&e).await;
    let prism = e.issuer(PRISM);
    let host = "eu-kryphocron.mod.example";
    LabelFixture::new(
        L2_KRYPHOCRON_TWIN,
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/1",
        "!hide",
        chrono::Utc::now(),
    )
    .insert(&pool)
    .await;
    LabelFixture::new(
        L2,
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1",
        "spam",
        chrono::Utc::now(),
    )
    .insert(&pool)
    .await;

    let (status, body) = get(&e, host, "/.well-known/did.json").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        doc_of(
            L2_KRYPHOCRON_TWIN,
            "https://eu-kryphocron.mod.example",
            &l2_kryphocron_twin_key()
        )
    );
    assert!(
        !body.contains(&format!("{L2}\"")),
        "names no other identity"
    );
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
        let (status, body) = get(&e, host, path).await;
        assert_eq!((status, body.as_str()), (404, ""), "{path}");
    }
    let q = "/xrpc/com.atproto.label.queryLabels?uriPatterns=*";
    let lxm = label::QUERY_LABELS;
    // No token, a token for another identity, and a non-prism issuer: the
    // one 401, before any read.
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    for t in [
        None,
        Some(token(&prism, PRIMARY_TWIN, lxm)),
        Some(token(&prism, L2, lxm)),
        Some(token(&stranger, L2_KRYPHOCRON_TWIN, lxm)),
    ] {
        let (status, body) = call(&e, Method::GET, host, q, t.as_deref()).await;
        assert_eq!(status, 401, "{t:?}");
        assert!(body.contains("service auth required"), "{body}");
        assert!(!body.contains("!hide"), "{body}");
    }
    // prism, addressed to this twin: its rows only.
    let (status, body) = call(
        &e,
        Method::GET,
        host,
        q,
        Some(&token(&prism, L2_KRYPHOCRON_TWIN, lxm)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let srcs: Vec<&str> = v["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["src"].as_str().unwrap())
        .collect();
    assert_eq!(srcs, [L2_KRYPHOCRON_TWIN]);
    // The primary's twin refuses a token for L2's twin.
    let (status, _) = call(
        &e,
        Method::GET,
        "labels-kryphocron.mod.example",
        q,
        Some(&token(&prism, L2_KRYPHOCRON_TWIN, lxm)),
    )
    .await;
    assert_eq!(status, 401);
    // L2's public origin never serves a twin row.
    let (status, body) = get(&e, "eu.mod.example", q).await;
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    let srcs: Vec<&str> = v["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["src"].as_str().unwrap())
        .collect();
    assert_eq!(srcs, [L2]);
}

/// A moderation labeler's compat
/// views list its own labels only (its public identity's and its twin's),
/// each with `src` = its public DID; the primary's list only the
/// primary's.
#[crate::testing::cairn_test]
async fn compat_views_list_only_the_origins_labelers_labels(pool: PgPool) {
    let e = env(&pool).await;
    add_l2(&e).await;
    let subject = "did:plc:subjectsubjectsubjectsub";
    e.plc.script(
        "GET",
        &format!("/{subject}"),
        [Reply::json(
            200,
            &json!({"id": subject, "alsoKnownAs": ["at://subject.example"]}),
        )],
    );
    let now = chrono::Utc::now();
    // Rows written directly, one per identity, to prove the source filter.
    for (src, val) in [
        (PRIMARY_DID, "primary-public"),
        (PRIMARY_TWIN, "primary-twin"),
        (L2, "l2-public"),
        (L2_KRYPHOCRON_TWIN, "l2-twin"),
        ("did:web:someone-else.example", "foreign"),
    ] {
        LabelFixture::new(src, subject, val, now)
            .insert(&pool)
            .await;
    }
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let nsid = moderation::GET_REPO;
    let path = format!("/xrpc/{nsid}?did={subject}");
    for (host, aud, want) in [
        (
            "mod.example",
            PRIMARY_DID,
            ["primary-public", "primary-twin"],
        ),
        ("eu.mod.example", L2, ["l2-public", "l2-twin"]),
    ] {
        let (status, body) = call(
            &e,
            Method::GET,
            host,
            &path,
            Some(&token(&triage, aud, nsid)),
        )
        .await;
        assert_eq!(status, 200, "{host}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let labels = v["labels"].as_array().unwrap();
        let vals: Vec<&str> = labels.iter().map(|l| l["val"].as_str().unwrap()).collect();
        assert_eq!(vals, want, "{host}");
        for l in labels {
            assert_eq!(l["src"], aud, "{host}: {l}");
            assert!(l.get("sig").is_none());
        }
    }
}

/// A labels-only labeler's origin serves `did.json` and its two public
/// label routes (and `/`, the profile redirect); `createReport` answers `400
/// InvalidRequest` and writes nothing; everything else is `404` with no body.
#[crate::testing::cairn_test]
async fn a_labels_only_origin_serves_its_documents_and_labels_only(pool: PgPool) {
    let e = env(&pool).await;
    add_l3(&e).await;
    let host = "pronouns.example";
    LabelFixture::new(
        L3,
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "she-her",
        chrono::Utc::now(),
    )
    .insert(&pool)
    .await;
    LabelFixture::new(
        PRIMARY_DID,
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "rude",
        chrono::Utc::now(),
    )
    .insert(&pool)
    .await;
    let (status, body) = get(&e, host, "/.well-known/did.json").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        doc_of(L3, "https://pronouns.example", &l3_key())
    );
    let (status, body) = get(
        &e,
        host,
        "/xrpc/com.atproto.label.queryLabels?uriPatterns=*",
    )
    .await;
    assert_eq!(status, 200, "open, no token");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["labels"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["labels"][0]["src"], L3);

    let reporter = e.issuer("did:plc:reporterzaaaaaaaaaaaaaaa");
    let nsid = create_report::CREATE_REPORT;
    let events = || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
            .fetch_one(&pool)
            .await
            .unwrap();
        n
    };
    for t in [None, Some(token(&reporter, L3, nsid))] {
        let (status, body) = call(
            &e,
            Method::POST,
            host,
            &format!("/xrpc/{nsid}"),
            t.as_deref(),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["error"], "InvalidRequest");
        assert_eq!(v["message"], "this labeler does not take reports");
    }
    assert_eq!(events().await, 0, "no rows written");
    for path in [
        "/.well-known/ozone-metadata.json",
        "/xrpc/tools.ozone.server.getConfig",
        "/xrpc/tools.ozone.moderation.emitEvent",
        "/xrpc/tools.ozone.inbox.getUnreadCount",
        "/xrpc/tools.ozone.team.listMembers",
        "/ui",
        "/metrics",
    ] {
        let (status, body) = get(&e, host, path).await;
        assert_eq!((status, body.as_str()), (404, ""), "{path}");
    }
}

/// A lost identity's host answers `404` with no body on
/// every path and never serves the primary's surface; a host a known
/// identity holds wins over a lost one.
#[crate::testing::cairn_test]
async fn a_lost_host_answers_404_on_every_path(pool: PgPool) {
    let e = env(&pool).await;
    e.lost.set(Arc::new(hosts::LostHosts {
        hosts: BTreeMap::from([
            ("gone.mod.example".into(), "did:web:gone.mod.example".into()),
            ("mod.example".into(), "did:web:old.example".into()),
        ]),
        key_dir_unreadable: false,
    }));
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    for path in [
        "/.well-known/did.json",
        "/.well-known/ozone-metadata.json",
        "/xrpc/com.atproto.label.queryLabels?uriPatterns=*",
        "/xrpc/com.atproto.label.subscribeLabels",
        "/xrpc/tools.ozone.server.getConfig",
        "/xrpc/com.atproto.moderation.createReport",
        "/ui",
        "/ui/oauth/login",
        "/metrics",
        "/",
    ] {
        for method in [Method::GET, Method::POST] {
            let t = token(&admin, PRIMARY_DID, server::GET_CONFIG);
            let (status, body) = call(&e, method.clone(), "GONE.mod.example", path, Some(&t)).await;
            assert_eq!((status, body.as_str()), (404, ""), "{method} {path}");
        }
    }
    // The primary's own host can never be made lost.
    let (status, body) = get(&e, "mod.example", "/.well-known/did.json").await;
    assert_eq!(status, 200);
    assert!(body.contains(PRIMARY_DID));
    // An unknown host is still the primary's origin.
    let (status, _) = get(&e, "elsewhere.example", "/.well-known/did.json").await;
    assert_eq!(status, 200);
}

/// While `key_dir` cannot be read, an unknown host answers `404`
/// instead of the primary's surface, except loopback (health probes);
/// known hosts are served.
#[crate::testing::cairn_test]
async fn an_unreadable_key_dir_closes_unknown_hosts(pool: PgPool) {
    let e = env(&pool).await;
    add_l2(&e).await;
    e.lost.set(Arc::new(hosts::LostHosts {
        hosts: BTreeMap::new(),
        key_dir_unreadable: true,
    }));
    let (status, body) = get(&e, "elsewhere.example", "/.well-known/did.json").await;
    assert_eq!((status, body.as_str()), (404, ""));
    for host in [
        "mod.example",
        "eu.mod.example",
        "localhost:8080",
        "127.0.0.1",
    ] {
        let (status, _) = get(&e, host, "/.well-known/did.json").await;
        assert_eq!(status, 200, "{host}");
    }
}

/// A handle that is its identity's host is proved at that host's
/// `/.well-known/atproto-did` (the DID as text), for a moderation and a
/// labels-only labeler; never on a twin's host, nor without a stored handle;
/// the stored handle is in the served document's `alsoKnownAs`.
#[crate::testing::cairn_test]
async fn the_handle_proof_is_served_on_the_identitys_own_host_only(pool: PgPool) {
    let e = env(&pool).await;
    let (l2, l3) = (add_l2(&e).await, add_l3(&e).await);
    let (_, before) = get(&e, "eu.mod.example", "/.well-known/did.json").await;
    assert!(!before.contains("alsoKnownAs"), "{before}");
    assert_eq!(
        get(&e, "eu.mod.example", "/.well-known/atproto-did")
            .await
            .0,
        404
    );
    sqlx::query("UPDATE labeler_identity SET handle = split_part(did, ':', 3)")
        .execute(&pool)
        .await
        .unwrap();
    for id in [1, l2, l3] {
        e.state.registry.reload(id).await.unwrap();
    }
    for (host, did) in [("eu.mod.example", L2), ("pronouns.example", L3)] {
        let r = reqwest::Client::new()
            .get(e.url("/.well-known/atproto-did"))
            .header("host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "{host}");
        assert!(
            r.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        assert_eq!(r.text().await.unwrap(), did);
    }
    let (_, d) = get(&e, "eu.mod.example", "/.well-known/did.json").await;
    let d: Value = serde_json::from_str(&d).unwrap();
    assert_eq!(d["alsoKnownAs"], json!(["at://eu.mod.example"]));
    for host in ["eu-kryphocron.mod.example", "labels-kryphocron.mod.example"] {
        assert_eq!(
            get(&e, host, "/.well-known/atproto-did").await.0,
            404,
            "{host}"
        );
    }
}

/// Disabling a labeler: its origin refuses every
/// procedure (`createReport`, `emitEvent`) with `400 LabelerRetired` and
/// writes nothing; nobody acts as it (a member's query is refused); its DID
/// document and labels stay served, and a label it signed still verifies
/// against the served key; its records are not drift. Re-enabling reopens
/// it at once.
#[crate::testing::cairn_test]
async fn a_disabled_labeler_refuses_intake_and_its_labels_stay_verifiable(pool: PgPool) {
    use base64::Engine;

    use crate::model::labeler::publish::{ReadBack, RecordKind, drift, store_read};
    use crate::model::labels::{Label, label_time, sign_label, verify_label};
    let e = env(&pool).await;
    let id = add_l2(&e).await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let reporter = e.issuer("did:plc:reporterzaaaaaaaaaaaaaaa");
    // A label L2 signed with its key (the fixture's row, given its real
    // signature).
    let now = chrono::Utc::now();
    let mut label = Label {
        ver: 1,
        src: L2.into(),
        uri: "did:plc:subjectzaaaaaaaaaaaaaaaa".into(),
        cid: None,
        val: "spam".into(),
        neg: false,
        cts: label_time(now),
        exp: None,
        sig: None,
    };
    label.sig = Some(sign_label(&l2_key(), &label).unwrap());
    let row = LabelFixture::new(L2, &label.uri, &label.val, now)
        .insert(&pool)
        .await;
    sqlx::query("UPDATE label SET sig = $2 WHERE id = $1")
        .bind(row)
        .bind(label.sig.unwrap().to_vec())
        .execute(&pool)
        .await
        .unwrap();
    // L2's records read back as missing: drift while it is active.
    let identities: Vec<i64> =
        sqlx::query_scalar("SELECT id FROM labeler_identity WHERE labeler_id = $1")
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap();
    for i in &identities {
        for k in [RecordKind::Service, RecordKind::ReasonSet] {
            store_read(
                &mut pool.acquire().await.unwrap(),
                *i,
                k,
                &ReadBack::Missing,
            )
            .await
            .unwrap();
        }
    }
    let drifting = || async {
        drift(&pool, &e.state.registry)
            .await
            .unwrap()
            .into_iter()
            .filter(|d| d.did == L2 || d.did == L2_KRYPHOCRON_TWIN)
            .count()
    };
    assert!(drifting().await > 0, "missing records are drift");
    let report_nsid = "com.atproto.moderation.createReport";
    let report_path = format!("/xrpc/{report_nsid}");
    let (status, body) = call(
        &e,
        Method::POST,
        "eu.mod.example",
        &report_path,
        Some(&token(&reporter, L2, report_nsid)),
    )
    .await;
    assert!(!body.contains("LabelerRetired"), "{status} {body}");

    crate::model::labeler::lifecycle::disable(&pool, "did:plc:adminzaaaaaaaaaaaaaaaaaa", id)
        .await
        .unwrap();
    e.state.registry.reload(id).await.unwrap();
    let events = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM moderation_event")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = events().await;
    for (nsid, who) in [
        (report_nsid, &reporter),
        ("tools.ozone.moderation.emitEvent", &admin),
    ] {
        let (status, body) = call(
            &e,
            Method::POST,
            "eu.mod.example",
            &format!("/xrpc/{nsid}"),
            Some(&token(who, L2, nsid)),
        )
        .await;
        assert_eq!(status, 400, "{nsid}: {body}");
        assert!(body.contains("LabelerRetired"), "{nsid}: {body}");
    }
    assert_eq!(events().await, before, "nothing written");
    // Nobody acts as it: a member's query is refused.
    let nsid = server::GET_CONFIG;
    let (status, _) = call(
        &e,
        Method::GET,
        "eu.mod.example",
        &format!("/xrpc/{nsid}"),
        Some(&token(&admin, L2, nsid)),
    )
    .await;
    assert_eq!(status, 401);
    // Its document and labels are still served, and the label verifies
    // against the served key.
    let (status, body) = get(&e, "eu.mod.example", "/.well-known/did.json").await;
    assert_eq!(status, 200);
    let doc: crate::clients::did::DidDocument = serde_json::from_str(&body).unwrap();
    let key = doc.verification_key("atproto_label").unwrap();
    let (status, body) = get(
        &e,
        "eu.mod.example",
        "/xrpc/com.atproto.label.queryLabels?uriPatterns=*",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let served = &v["labels"][0];
    assert_eq!(served["val"], "spam");
    let sig: [u8; 64] = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(served["sig"]["$bytes"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let got = Label {
        ver: served["ver"].as_i64().unwrap_or(1),
        src: served["src"].as_str().unwrap().into(),
        uri: served["uri"].as_str().unwrap().into(),
        cid: None,
        val: served["val"].as_str().unwrap().into(),
        neg: false,
        cts: served["cts"].as_str().unwrap().into(),
        exp: None,
        sig: Some(sig),
    };
    verify_label(key, &got).expect("the served label verifies against the served key");
    // The twin's document is still served too.
    assert_eq!(
        get(&e, "eu-kryphocron.mod.example", "/.well-known/did.json")
            .await
            .0,
        200
    );
    // A disabled labeler's records are not drift.
    assert_eq!(drifting().await, 0);

    crate::model::labeler::lifecycle::enable(&pool, "did:plc:adminzaaaaaaaaaaaaaaaaaa", id)
        .await
        .unwrap();
    e.state.registry.reload(id).await.unwrap();
    let (status, body) = call(
        &e,
        Method::POST,
        "eu.mod.example",
        &report_path,
        Some(&token(&reporter, L2, report_nsid)),
    )
    .await;
    assert!(!body.contains("LabelerRetired"), "{status} {body}");
}

/// A twin's profile is served on the
/// twin's own host only, to prism's service JWT addressed to that twin
/// (the label routes' auth), with its labeler's definitions as `policies`,
/// a stable `indexedAt` and an `ETag`; no public origin serves it, and it is
/// never part of what a publish writes to a PDS.
#[crate::testing::cairn_test]
async fn a_twins_profile_is_served_to_prism_on_its_host_only(pool: PgPool) {
    use crate::model::labeler::profile::{self, Which};
    let e = env(&pool).await;
    let id = add_l2(&e).await;
    add_l3(&e).await;
    let entry = e.state.registry.entry(id).unwrap();
    let l = entry.labeler.get();
    let twin = l.identity(Side::Kryphocron).unwrap().clone();
    let png = b"\x89PNG\r\n\x1a\ntwin avatar".to_vec();
    profile::save_text(
        &pool,
        "operator",
        id,
        twin.id,
        "Secret twin",
        "seen by prism only",
    )
    .await
    .unwrap();
    profile::save_image(&pool, "operator", id, twin.id, Which::Avatar, Some(&png))
        .await
        .unwrap();
    // Even with an account, a twin never publishes a profile.
    sqlx::query("UPDATE labeler_identity SET pds_url = 'https://pds.example' WHERE id = $1")
        .bind(twin.id)
        .execute(&pool)
        .await
        .unwrap();
    e.state.registry.reload(id).await.unwrap();
    let entry = e.state.registry.entry(id).unwrap();
    let l = entry.labeler.get();
    let twin = l.identity(Side::Kryphocron).unwrap().clone();
    assert!(!crate::model::labeler::publish::publishes_profile(
        &l, &twin
    ));
    assert!(crate::model::labeler::publish::local_profile(&entry, &l, &twin).is_none());

    let prism = e.issuer(PRISM);
    let nsid = labeler_profile::GET_KRYPHOCRON_PROFILE;
    let path = format!("/xrpc/{nsid}");
    let host = "eu-kryphocron.mod.example";
    // Refused without prism's token for this twin.
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    for t in [
        None,
        Some(token(&prism, L2, nsid)),
        Some(token(&stranger, L2_KRYPHOCRON_TWIN, nsid)),
    ] {
        let (status, body) = call(&e, Method::GET, host, &path, t.as_deref()).await;
        assert_eq!(status, 401, "{t:?}");
        assert!(!body.contains("Secret twin"), "{body}");
    }
    let resp = reqwest::Client::new()
        .get(e.url(&path))
        .header("host", host)
        .bearer_auth(token(&prism, L2_KRYPHOCRON_TWIN, nsid))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let etag = resp.headers()["etag"].to_str().unwrap().to_owned();
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["did"], L2_KRYPHOCRON_TWIN);
    assert_eq!(v["displayName"], "Secret twin");
    assert_eq!(v["avatar"]["cid"], profile::blob_cid(&png));
    assert_eq!(v["avatar"]["mimeType"], "image/png");
    assert!(v["policies"]["labelValues"].is_array(), "{v}");
    assert!(v["policies"]["labelValueDefinitions"].is_array(), "{v}");
    // Unchanged: the same indexedAt, and 304 to its ETag.
    let again = reqwest::Client::new()
        .get(e.url(&path))
        .header("host", host)
        .header("if-none-match", &etag)
        .bearer_auth(token(&prism, L2_KRYPHOCRON_TWIN, nsid))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 304);
    let (_, body) = call(
        &e,
        Method::GET,
        host,
        &path,
        Some(&token(&prism, L2_KRYPHOCRON_TWIN, nsid)),
    )
    .await;
    let w: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(w["indexedAt"], v["indexedAt"]);
    // The image, to prism.
    let bnsid = labeler_profile::GET_KRYPHOCRON_PROFILE_BLOB;
    let blob = reqwest::Client::new()
        .get(e.url(&format!("/xrpc/{bnsid}?cid={}", profile::blob_cid(&png))))
        .header("host", host)
        .bearer_auth(token(&prism, L2_KRYPHOCRON_TWIN, bnsid))
        .send()
        .await
        .unwrap();
    assert_eq!(blob.status(), 200);
    assert_eq!(blob.headers()["content-type"], "image/png");
    assert_eq!(blob.headers()["cache-control"], "no-store");
    assert_eq!(blob.bytes().await.unwrap().to_vec(), png);

    // No public origin serves it, with prism's token or without.
    for public in ["eu.mod.example", "mod.example", "pronouns.example"] {
        for p in [
            path.clone(),
            format!("/xrpc/{bnsid}?cid={}", profile::blob_cid(&png)),
        ] {
            for t in [None, Some(token(&prism, L2_KRYPHOCRON_TWIN, nsid))] {
                let (status, body) = call(&e, Method::GET, public, &p, t.as_deref()).await;
                assert!(matches!(status, 404 | 501), "{public}{p}: {status}");
                assert!(
                    !body.contains("Secret twin") && !body.contains("twin avatar"),
                    "{body}"
                );
            }
        }
    }
}

/// `method /` on `host`, redirects not followed.
async fn root(e: &Env, method: Method, host: &str) -> reqwest::Response {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .request(method, e.url("/"))
        .header("host", host)
        .send()
        .await
        .unwrap()
}

/// `GET /` and `HEAD /` on `host` are `302` to the test template with
/// `actor`, `no-store`.
async fn redirects_to(e: &Env, host: &str, actor: &str) {
    for method in [Method::GET, Method::HEAD] {
        let r = root(e, method.clone(), host).await;
        assert_eq!(r.status().as_u16(), 302, "{method} {host}");
        assert_eq!(
            r.headers()["location"],
            format!("https://app.example/profile/{actor}").as_str(),
            "{host}"
        );
        assert_eq!(r.headers()["cache-control"], "no-store", "{host}");
    }
}

/// `GET /` (and `HEAD /`) on a public labeler origin, the primary's, a
/// second moderation labeler's and a labels-only one's: `302` to `[service]
/// profile_link` with the stored handle, else the DID, `no-store`; a twin's
/// host stays `404`.
#[crate::testing::cairn_test]
async fn a_public_origins_root_redirects_to_its_profile(pool: PgPool) {
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.prism.did = Did::parse(PRISM).unwrap();
    config.service.profile_link = "https://app.example/profile/{actor}".into();
    let e = env_of(&pool, config).await;
    add_l2(&e).await;
    add_l3(&e).await;
    // No stored handle: the DID.
    redirects_to(&e, "mod.example", PRIMARY_DID).await;
    redirects_to(&e, "eu.mod.example", L2).await;
    redirects_to(&e, "pronouns.example", L3).await;
    // An unknown host is the primary's surface.
    redirects_to(&e, "other.example", PRIMARY_DID).await;
    sqlx::query("UPDATE labeler_identity SET handle = 'labels.mod.example' WHERE did = $1")
        .bind(PRIMARY_DID)
        .execute(&pool)
        .await
        .unwrap();
    e.state.registry.reload(PRIMARY).await.unwrap();
    redirects_to(&e, "mod.example", "labels.mod.example").await;
    for twin in ["labels-kryphocron.mod.example", "eu-kryphocron.mod.example"] {
        let r = root(&e, Method::GET, twin).await;
        assert_eq!(r.status().as_u16(), 404, "{twin}");
        assert!(r.headers().get("location").is_none());
    }
    assert_eq!(
        path_segment("did:web:a.example%3A8080"),
        "did:web:a.example%253A8080"
    );
    assert_eq!(path_segment("a/b c"), "a%2Fb%20c");
}

/// `tools.cairn.instance.getPrimaryLabeler`: the primary's public DID on
/// every served host (its own, a second labeler's, a labels-only one's, a
/// twin's, an unknown one), live with its publish state: `404 NotPublished`
/// before a publish and after an unpublish. CORS on every answer; a lost
/// host stays `404` with an empty body.
#[crate::testing::cairn_test]
async fn the_primary_labeler_is_named_on_every_host_while_published(pool: PgPool) {
    use crate::model::labeler::publish::{self, Publisher, RecordKind};
    // With a PDS, so the primary has an account to publish from.
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.prism.did = Did::parse(PRISM).unwrap();
    config.service.pds_url = Some(NormalizedUrl::https("https://pds.mod.example").unwrap());
    let e = env_of(&pool, config).await;
    add_l2(&e).await;
    add_l3(&e).await;
    let path = format!("/xrpc/{}", instance::GET_PRIMARY_LABELER);
    let ask = |host: &'static str| {
        let (e, path) = (&e, &path);
        async move {
            let r = reqwest::Client::new()
                .get(e.url(path))
                .header("host", host)
                .header("origin", "https://app.example")
                .send()
                .await
                .unwrap();
            assert_eq!(r.headers()["access-control-allow-origin"], "*", "{host}");
            let cache = r
                .headers()
                .get("cache-control")
                .map(|v| v.to_str().unwrap().to_owned());
            (r.status().as_u16(), cache, r.json::<Value>().await.unwrap())
        }
    };
    let served = [
        "mod.example",
        "eu.mod.example",
        "eu-kryphocron.mod.example",
        "pronouns.example",
        "labels-kryphocron.mod.example",
        "elsewhere.example",
    ];
    let not_published = |host| async move {
        let (status, _, body) = ask(host).await;
        assert_eq!(
            (status, &body["error"]),
            (404, &json!("NotPublished")),
            "{host}"
        );
    };
    for host in served {
        not_published(host).await;
    }

    let public = e
        .state
        .registry
        .primary()
        .unwrap()
        .labeler
        .get()
        .identity(Side::Public)
        .unwrap()
        .id;
    let mut c = pool.acquire().await.unwrap();
    let who = Publisher {
        by: "operator",
        via: "cli",
        plan_hash: None,
    };
    // Published (a publish alone is not enough: the read-back must find it).
    publish::store_published(
        &mut c,
        public,
        RecordKind::Service,
        "bafyservice",
        who,
        None,
    )
    .await
    .unwrap();
    let found = publish::ReadBack::Found {
        cid: "bafyservice".into(),
        value: json!({}),
    };
    publish::store_read(&mut c, public, RecordKind::Service, &found)
        .await
        .unwrap();
    for host in served {
        let (status, cache, body) = ask(host).await;
        assert_eq!(status, 200, "{host}: {body}");
        assert_eq!(body, json!({"did": PRIMARY_DID}), "{host}");
        assert_eq!(cache.as_deref(), Some("public, max-age=60"), "{host}");
    }
    // A preflight is answered.
    let r = reqwest::Client::new()
        .request(Method::OPTIONS, e.url(&path))
        .header("host", "eu.mod.example")
        .header("origin", "https://app.example")
        .header("access-control-request-method", "GET")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    assert_eq!(r.headers()["access-control-allow-origin"], "*");

    // Unpublished, as the Publish screen records it (the delete, then its
    // read-back): gone at once, on every host.
    publish::store_unpublished(&mut c, public, RecordKind::Service)
        .await
        .unwrap();
    publish::store_read(
        &mut c,
        public,
        RecordKind::Service,
        &publish::ReadBack::Missing,
    )
    .await
    .unwrap();
    for host in served {
        not_published(host).await;
    }
    // Published again: back.
    publish::store_read(&mut c, public, RecordKind::Service, &found)
        .await
        .unwrap();
    assert_eq!(ask("eu.mod.example").await.0, 200);

    // A lost host serves nothing.
    e.lost.set(Arc::new(hosts::LostHosts {
        hosts: BTreeMap::from([("gone.mod.example".into(), "did:web:gone.mod.example".into())]),
        key_dir_unreadable: false,
    }));
    let (status, body) = get(&e, "gone.mod.example", &path).await;
    assert_eq!((status, body.as_str()), (404, ""));
}

/// listLabelers: every active labeler with a public identity, on any host,
/// with its kind and whether anyone may report to it; twins not listed.
#[crate::testing::cairn_test]
async fn the_hosted_labelers_are_listed_on_every_host(pool: PgPool) {
    let e = env_of(&pool, config_with("postgres://u@h/d", "/k", "").config).await;
    add_l2(&e).await;
    add_l3(&e).await;
    let path = format!("/xrpc/{}", instance::LIST_LABELERS);
    for host in ["mod.example", "eu.mod.example", "elsewhere.example"] {
        let (status, body) = get(&e, host, &path).await;
        assert_eq!(status, 200, "{host}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        let list = v["labelers"].as_array().unwrap();
        assert!(
            list.iter()
                .any(|l| l["did"] == L2 && l["kind"] == "moderation" && l["reporting"] == "anyone"),
            "{body}"
        );
        assert!(
            list.iter().any(|l| l["did"] == L3 && l["kind"] == "labels"),
            "{body}"
        );
        assert!(
            !list.iter().any(|l| l["did"] == L2_KRYPHOCRON_TWIN),
            "{body}"
        );
    }
}
