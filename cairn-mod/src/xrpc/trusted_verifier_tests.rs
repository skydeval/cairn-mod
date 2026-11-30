//! `getTrustedVerifier`: prism alone is answered, the same on every
//! moderation origin; the `ETag`, `304` and a stable `updatedAt`; the value
//! follows `[verification]` and `publish_to_prism`; and the prism stub's
//! reads turn Configure → Verification's state from pending to confirmed.

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::service::tests::{Issuer, doc};
use crate::clients::lexicon::Lexicons;
use crate::config::{Config, Did};
use crate::testing::config_with;
use crate::testing::labelers::{L2_DID, second_moderation_labeler};
use crate::verification::trusted::{self, READ_KEY, SERVED_KEY, State};
use crate::xrpc::router;
use crate::xrpc::tests::{Env, KRYPHOCRON_DID, env_of};

const PRIMARY_DID: &str = "did:web:mod.example";
const PRISM: &str = "did:plc:prismtrustzaaaaaaaaaaaaa";
const VERIFIER: &str = "did:plc:trustedverifierzaaaaaaaa";
const OTHER: &str = "did:plc:otherverifierzaaaaaaaaaa";

fn lex() -> Lexicons {
    Lexicons::from_docs(&[include_str!(
        "../../lexicons/tools/cairn/verification/getTrustedVerifier.json"
    )])
    .unwrap()
}

/// A config with prism `PRISM` and `[verification]` for `did`
/// (`publish_to_prism` as given; none without `did`).
fn config(did: Option<&str>, publish: Option<bool>) -> Config {
    let section = match did {
        None => String::new(),
        Some(d) => {
            let p = publish.map_or(String::new(), |p| format!("publish_to_prism = {p}\n"));
            format!("[verification]\ndid = \"{d}\"\nlogin_url = \"https://login.example\"\n{p}")
        }
    };
    let mut c = config_with("postgres://u@h/d", "/k", &section).config;
    c.prism.did = Did::parse(PRISM).unwrap();
    c
}

fn tok(i: &Issuer, aud: &str, lxm: &str) -> String {
    i.token(|_, c| {
        c.aud = aud.into();
        c.lxm = lxm.into();
    })
}

struct Answer {
    status: u16,
    etag: Option<String>,
    cache: Option<String>,
    body: Value,
}

async fn call(
    base: &str,
    host: Option<&str>,
    token: Option<String>,
    if_none_match: Option<&str>,
) -> Answer {
    let mut req = reqwest::Client::new().get(format!("{base}/xrpc/{GET_TRUSTED_VERIFIER}"));
    if let Some(h) = host {
        req = req.header("host", h);
    }
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    if let Some(m) = if_none_match {
        req = req.header("if-none-match", m);
    }
    let resp = req.send().await.unwrap();
    let header = |n: &str| {
        resp.headers()
            .get(n)
            .map(|v| v.to_str().unwrap().to_owned())
    };
    let (etag, cache) = (header("etag"), header("cache-control"));
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    Answer {
        status,
        etag,
        cache,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
    }
}

/// The primary's router again over the same database with `config`: a
/// restart, or a restart after the file changed.
async fn restarted(e: &Env, config: Config) -> String {
    let st = AppState {
        config: Arc::new(config),
        ..e.state.clone()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(st);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn key_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM service_state WHERE key = ANY($1)")
        .bind(vec![SERVED_KEY, READ_KEY])
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Only prism, with this method's `lxm` and the origin's labeler as `aud`,
/// is answered, before anything is written; every moderation origin
/// answers the same body and tag; a twin's host never serves it.
#[crate::testing::cairn_test]
async fn only_prism_is_answered_and_every_origin_answers_the_same(pool: PgPool) {
    let e = env_of(&pool, config(Some(VERIFIER), None)).await;
    let l2 = e.labeler_env(second_moderation_labeler(&pool).await).await;
    let prism = e.issuer(PRISM);
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let base = e.url("");
    let refused = [
        ("no token", None),
        (
            "another issuer",
            Some(tok(&stranger, PRIMARY_DID, GET_TRUSTED_VERIFIER)),
        ),
        (
            "prism, another lxm",
            Some(tok(
                &prism,
                PRIMARY_DID,
                crate::xrpc::labeler_team::GET_REVEAL_HOLDERS,
            )),
        ),
        (
            "prism, aud the twin",
            Some(tok(&prism, KRYPHOCRON_DID, GET_TRUSTED_VERIFIER)),
        ),
        (
            "prism, aud another labeler",
            Some(tok(&prism, L2_DID, GET_TRUSTED_VERIFIER)),
        ),
    ];
    for (name, t) in refused {
        let a = call(&base, None, t, None).await;
        assert_eq!(a.status, 401, "{name}");
        assert_eq!(a.body["error"], "AuthenticationRequired", "{name}");
        assert_eq!(a.cache.as_deref(), Some("no-store"), "{name}");
        assert!(a.body.get("verifier").is_none(), "{name}");
    }
    assert_eq!(key_count(&pool).await, 0, "a refusal writes nothing");

    let lex = lex();
    let mut seen = Vec::new();
    for aud in [
        PRIMARY_DID.to_owned(),
        format!("{PRIMARY_DID}#atproto_labeler"),
    ] {
        let a = call(
            &base,
            None,
            Some(tok(&prism, &aud, GET_TRUSTED_VERIFIER)),
            None,
        )
        .await;
        assert_eq!(a.status, 200, "{aud}: {}", a.body);
        lex.validate_output(GET_TRUSTED_VERIFIER, &a.body).unwrap();
        assert_eq!(a.body["verifier"], VERIFIER);
        seen.push((a.body, a.etag.unwrap()));
    }
    // Labeler 2's origin: aud its own DID; the same answer.
    let a = call(
        &l2.url(""),
        None,
        Some(tok(&prism, L2_DID, GET_TRUSTED_VERIFIER)),
        None,
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    seen.push((a.body, a.etag.unwrap()));
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
    // And there the primary's DID is not its aud.
    let a = call(
        &l2.url(""),
        None,
        Some(tok(&prism, PRIMARY_DID, GET_TRUSTED_VERIFIER)),
        None,
    )
    .await;
    assert_eq!(a.status, 401);
    // A twin's host never serves it.
    let a = call(
        &base,
        Some("labels-kryphocron.mod.example"),
        Some(tok(&prism, KRYPHOCRON_DID, GET_TRUSTED_VERIFIER)),
        None,
    )
    .await;
    assert_eq!(a.status, 404);
}

/// The `ETag` and `304`, `no-store` on both; `updatedAt` survives a
/// restart and moves when the verifier or `publish_to_prism` changes;
/// without the section no verifier is named.
#[crate::testing::cairn_test]
async fn updated_at_is_stable_and_moves_only_with_the_value(pool: PgPool) {
    let e = env_of(&pool, config(Some(VERIFIER), None)).await;
    let prism = e.issuer(PRISM);
    let t = || Some(tok(&prism, PRIMARY_DID, GET_TRUSTED_VERIFIER));
    let first = call(&e.url(""), None, t(), None).await;
    assert_eq!(first.status, 200);
    assert_eq!(first.cache.as_deref(), Some("no-store"));
    let etag = first.etag.clone().unwrap();
    let cached = call(&e.url(""), None, t(), Some(&etag)).await;
    assert_eq!(cached.status, 304);
    assert_eq!(cached.etag.as_deref(), Some(etag.as_str()));
    assert_eq!(cached.cache.as_deref(), Some("no-store"));
    assert_eq!(cached.body, Value::Null, "no body");
    assert_eq!(
        call(&e.url(""), None, t(), Some("\"other\"")).await.status,
        200
    );

    // A restart with the same file: the same time and tag.
    let same = restarted(&e, config(Some(VERIFIER), Some(true))).await;
    let again = call(&same, None, t(), Some(&etag)).await;
    assert_eq!(again.status, 304, "unchanged across a restart");

    // Each change: a new time, a new tag, the old tag no longer 304.
    let mut last = first.body["updatedAt"].as_str().unwrap().to_owned();
    let mut last_tag = etag;
    for (c, verifier) in [
        (config(Some(VERIFIER), Some(false)), None),
        (config(Some(OTHER), None), Some(OTHER)),
        (config(None, None), None),
    ] {
        // Each change lands at a later millisecond.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let base = restarted(&e, c).await;
        let a = call(&base, None, t(), Some(&last_tag)).await;
        assert_eq!(a.status, 200, "{verifier:?}");
        assert_eq!(a.body["verifier"].as_str(), verifier);
        let at = a.body["updatedAt"].as_str().unwrap().to_owned();
        assert!(at > last, "{at} after {last}");
        assert_ne!(a.etag.as_deref(), Some(last_tag.as_str()));
        // Then stable while the value is.
        assert_eq!(
            call(&base, None, t(), None).await.body["updatedAt"],
            at.as_str()
        );
        last = at;
        last_tag = a.etag.unwrap();
    }
}

/// The prism stub reads with its own token: pending before, confirmed
/// after; a change is pending until the stub reads again; a `304` counts
/// as a read; an unchanged read is written at most once a minute.
#[crate::testing::cairn_test]
async fn the_prism_stubs_reads_move_the_state_from_pending_to_confirmed(pool: PgPool) {
    let e = env_of(&pool, config(Some(VERIFIER), None)).await;
    // prism's DID document names the stub's signing key.
    let key = crate::auth::key::SigningKey::from_bytes([0x5b; 32]);
    e.plc.script(
        "GET",
        &format!("/{PRISM}"),
        [crate::testing::Reply::json(
            200,
            &doc(PRISM, &key.public_multibase()),
        )],
    );
    let ctl = crate::stubs::Ctl::new(crate::stubs::prism::initial());
    ctl.update(|s| {
        s["prismDid"] = json!(PRISM);
        s["prismKey"] = json!(hex::encode([0x5b; 32]));
    });
    let (addr, _) = crate::stubs::spawn(
        crate::stubs::prism::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let read = |url: String, conditional: bool| {
        let mut body = json!({"url": url, "aud": PRIMARY_DID});
        if conditional {
            body["ifNoneMatch"] = json!("last");
        }
        async move {
            reqwest::Client::new()
                .post(format!("http://{addr}/_stub/read-trusted-verifier"))
                .json(&body)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };

    assert_eq!(
        trusted::state(&pool, Some(VERIFIER)).await.unwrap(),
        State::Pending(None),
        "never read"
    );
    let r = read(e.url(""), false).await;
    assert_eq!(r["status"], 200, "{r}");
    assert_eq!(r["body"]["verifier"], VERIFIER);
    let State::Confirmed(first) = trusted::state(&pool, Some(VERIFIER)).await.unwrap() else {
        panic!("confirmed after the read");
    };
    assert_eq!(first.verifier.as_deref(), Some(VERIFIER));
    assert_eq!(first.updated_at, r["body"]["updatedAt"].as_str().unwrap());

    // A 304 within the minute: still confirmed, nothing rewritten.
    let r = read(e.url(""), true).await;
    assert_eq!(r["status"], 304, "{r}");
    assert_eq!(trusted::last_read(&pool).await.unwrap().unwrap(), first);
    // A minute on, the same read is written again.
    sqlx::query(
        "UPDATE service_state SET updated_at = updated_at - interval '2 minutes' WHERE key = $1",
    )
    .bind(READ_KEY)
    .execute(&pool)
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let r = read(e.url(""), true).await;
    assert_eq!(r["status"], 304, "{r}");
    let later = trusted::last_read(&pool).await.unwrap().unwrap();
    assert!(later.read_at > first.read_at, "{later:?} after {first:?}");
    assert_eq!(later.updated_at, first.updated_at);

    // The file changes: pending (the last read was served the old value)
    // until the stub reads again, then confirmed with the new value.
    let other = restarted(&e, config(Some(OTHER), None)).await;
    assert!(matches!(
        trusted::state(&pool, Some(OTHER)).await.unwrap(),
        State::Pending(Some(_))
    ));
    let r = read(other.clone(), true).await;
    assert_eq!(r["status"], 200, "the old tag is stale: {r}");
    assert_eq!(r["body"]["verifier"], OTHER);
    let State::Confirmed(now) = trusted::state(&pool, Some(OTHER)).await.unwrap() else {
        panic!("confirmed after the second read");
    };
    assert_eq!(now.verifier.as_deref(), Some(OTHER));
    // And the old value is no longer the confirmed one.
    assert!(matches!(
        trusted::state(&pool, Some(VERIFIER)).await.unwrap(),
        State::Pending(Some(_))
    ));

    // publish_to_prism off: the read is served no verifier, and that is
    // what is confirmed.
    let off = restarted(&e, config(Some(OTHER), Some(false))).await;
    let r = read(off, true).await;
    assert_eq!(r["status"], 200, "{r}");
    assert!(r["body"].get("verifier").is_none(), "{r}");
    let State::Confirmed(none) = trusted::state(&pool, None).await.unwrap() else {
        panic!("confirmed: no verifier");
    };
    assert_eq!(none.verifier, None);
}

/// `publish_to_prism`: default on, a boolean, and never set aside.
#[test]
fn publish_to_prism_is_read_strictly() {
    let on = config(Some(VERIFIER), None);
    let v = on.verification.as_ref().unwrap();
    assert!(v.publish_to_prism);
    assert_eq!(trusted::current(&on), Some(VERIFIER));
    let off = config(Some(VERIFIER), Some(false));
    assert_eq!(trusted::current(&off), None);
    assert_eq!(trusted::current(&config(None, None)), None);
    let text = format!(
        "[service]\ndid = \"did:web:mod.example\"\npublic_url = \"https://mod.example\"\n\
         signing_key_path = \"/k\"\n{}\n[prism]\ndid = \"did:web:prism.example\"\n\
         [ui]\noauth_key_path = \"/o\"\n[verification]\ndid = \"{VERIFIER}\"\n\
         login_url = \"https://login.example\"\npublish_to_prism = \"yes\"\n",
        crate::testing::KRYPHOCRON_LABELER_TOML
    );
    let err = crate::config::load(&text, &|n| {
        (n == "CAIRN_DATABASE_URL").then(|| "postgres://u@h/d".to_owned())
    })
    .unwrap_err();
    assert!(err.to_string().contains("publish_to_prism"), "{err}");
}
