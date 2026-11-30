//! The direct surface: prism alone is answered, with `aud` exactly the
//! service DID; only listed Umbrae labelers' rows leave through the list,
//! the pull, the images and the Reveal holders; the pull's cursor and
//! `CursorAhead`; the holder lists; and, off, answers as if no Umbrae
//! labeler exists.

#![cfg_attr(not(feature = "umbrae"), allow(dead_code, unused_imports))]

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::service::tests::Issuer;
use crate::clients::lexicon::Lexicons;
use crate::config::{Config, Did};
use crate::testing::config_with;
use crate::xrpc::tests::{Env, KRYPHOCRON_DID, env_of};

const SERVICE: &str = "did:web:mod.example";
const PRISM: &str = "did:plc:prismprismprismprismpris";
const PRIMARY: i64 = crate::auth::roles::PRIMARY;

fn lex() -> Lexicons {
    Lexicons::from_docs(&[
        include_str!("../../lexicons/tools/cairn/umbrae/listLabelers.json"),
        include_str!("../../lexicons/tools/cairn/umbrae/pullRecords.json"),
        include_str!("../../lexicons/tools/cairn/umbrae/getImage.json"),
        include_str!("../../lexicons/tools/cairn/umbrae/getRevealHolders.json"),
        include_str!("../../lexicons/tools/cairn/team/getUmbraePostReaders.json"),
    ])
    .unwrap()
}

fn config(enabled: bool) -> Config {
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.prism.did = Did::parse(PRISM).unwrap();
    config.umbrae.enabled = enabled;
    config
}

/// The env, Umbrae labelers on when `enabled` (and the build supports
/// them), and the base URL of the primary's public origin with the direct
/// surface merged in, as serve composes it.
async fn env(pool: &PgPool, enabled: bool) -> (Env, String) {
    let e = env_of(pool, config(enabled)).await;
    let base = serve(e.state.clone()).await;
    (e, base)
}

async fn serve(state: AppState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = crate::xrpc::router(state.clone()).merge(router(state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn tok(i: &Issuer, aud: &str, lxm: &str) -> String {
    i.token(|_, c| {
        c.aud = aud.into();
        c.lxm = lxm.into();
    })
}

struct Answer {
    status: u16,
    cache: Option<String>,
    etag: Option<String>,
    content_type: Option<String>,
    bytes: Vec<u8>,
    body: Value,
}

fn is_query(nsid: &str) -> bool {
    nsid == LIST_LABELERS || nsid == GET_UMBRAE_POST_READERS
}

async fn call(
    base: &str,
    nsid: &str,
    token: Option<String>,
    body: Option<&Value>,
    if_none_match: Option<&str>,
) -> Answer {
    let url = format!("{base}/direct/xrpc/{nsid}");
    let client = reqwest::Client::new();
    let mut req = if is_query(nsid) {
        client.get(url)
    } else {
        let r = client.post(url);
        match body {
            Some(b) => r.json(b),
            None => r,
        }
    };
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
    let (cache, etag, content_type) = (
        header("cache-control"),
        header("etag"),
        header("content-type"),
    );
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap().to_vec();
    Answer {
        status,
        cache,
        etag,
        content_type,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        bytes,
    }
}

/// prism's call of `nsid`, with `body`.
async fn ask(base: &str, prism: &Issuer, nsid: &str, body: &Value) -> Answer {
    call(
        base,
        nsid,
        Some(tok(prism, SERVICE, nsid)),
        Some(body),
        None,
    )
    .await
}

fn umbrae_id(c: char) -> String {
    format!("did:web:mod.example:labeler:{}", c.to_string().repeat(26))
}

/// A labeler row: `umbrae` its Umbrae id (`None`: a public labeler),
/// `activated` whether it was ever active.
async fn labeler(
    pool: &PgPool,
    slug: &str,
    kind: &str,
    state: &str,
    activated: bool,
    umbrae: Option<&str>,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                              activated_at, umbrae_id)
         VALUES ($1, $1, $2, $3, clock_timestamp(), 'operator',
                 CASE WHEN $4 THEN clock_timestamp() END, $5)
         RETURNING id",
    )
    .bind(slug)
    .bind(kind)
    .bind(state)
    .bind(activated)
    .bind(umbrae)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A live record, written as the store writes one: a new `seq`.
async fn put(pool: &PgPool, labeler_id: i64, collection: &str, rkey: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO umbrae_record (labeler_id, collection, rkey, value, cid, seq, updated_at)
         VALUES ($1, $2, $3, $4, $5, nextval('umbrae_record_seq'), clock_timestamp())
         ON CONFLICT (labeler_id, collection, rkey) DO UPDATE
         SET value = EXCLUDED.value, cid = EXCLUDED.cid, seq = EXCLUDED.seq
         RETURNING seq",
    )
    .bind(labeler_id)
    .bind(collection)
    .bind(rkey)
    .bind(json!({"$type": collection, "rkey": rkey}))
    .bind(crate::model::labeler::profile::blob_cid(rkey.as_bytes()))
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The record made a tombstone, with a new `seq`.
async fn tombstone(pool: &PgPool, labeler_id: i64, collection: &str, rkey: &str) -> i64 {
    sqlx::query_scalar(
        "UPDATE umbrae_record
         SET value = NULL, cid = NULL, seq = nextval('umbrae_record_seq'),
             updated_at = clock_timestamp()
         WHERE labeler_id = $1 AND collection = $2 AND rkey = $3
         RETURNING seq",
    )
    .bind(labeler_id)
    .bind(collection)
    .bind(rkey)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn image(pool: &PgPool, labeler_id: i64, bytes: &[u8]) -> String {
    let cid = crate::model::labeler::profile::blob_cid(bytes);
    sqlx::query(
        "INSERT INTO umbrae_image (labeler_id, cid, mime, bytes) VALUES ($1, $2, 'image/png', $3)",
    )
    .bind(labeler_id)
    .bind(&cid)
    .bind(bytes)
    .execute(pool)
    .await
    .unwrap();
    cid
}

async fn role_id(pool: &PgPool, built_in: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM role WHERE built_in = $1")
        .bind(built_in)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An operator's role holding exactly `perms`.
async fn custom_role(pool: &PgPool, name: &str, perms: &[&str]) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO role (name, rank, permissions, ozone_token, built_in, created_at, updated_at,
                           updated_by)
         VALUES ($1, (SELECT max(rank) + 1 FROM role), $2,
                 'tools.ozone.team.defs#roleTriage', NULL, clock_timestamp(), clock_timestamp(),
                 'operator')
         RETURNING id",
    )
    .bind(name)
    .bind(perms)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn member(pool: &PgPool, did: &str, disabled: bool, instance: Option<i64>) {
    sqlx::query(
        "INSERT INTO member (did, disabled, instance_role_id, last_updated_by, created_at,
                             updated_at)
         VALUES ($1, $2, $3, 'operator', clock_timestamp(), clock_timestamp())",
    )
    .bind(did)
    .bind(disabled)
    .bind(instance)
    .execute(pool)
    .await
    .unwrap();
}

async fn assign(pool: &PgPool, did: &str, labeler: i64, role: i64) {
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by,
                                  granted_at)
         VALUES ($1, $2, $3, false, 'operator', clock_timestamp())",
    )
    .bind(did)
    .bind(labeler)
    .bind(role)
    .execute(pool)
    .await
    .unwrap();
}

async fn rows_of(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Every method answers prism alone, with this method's `lxm` and `aud`
/// exactly the service DID; everyone else gets the one `401`, before the
/// body is read and before anything is written, with `no-store`. No
/// labeler origin but the primary's has the direct surface.
#[crate::testing::cairn_test]
async fn only_prism_with_aud_the_service_did_is_answered(pool: PgPool) {
    let (e, base) = env(&pool, true).await;
    let a = umbrae_id('a');
    let id = labeler(&pool, "a", "moderation", "active", true, Some(&a)).await;
    let cid = image(&pool, id, b"\x89PNG\r\n\x1a\nA").await;
    let owner_role = role_id(&pool, "owner").await;
    member(
        &pool,
        "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
        false,
        Some(owner_role),
    )
    .await;
    let prism = e.issuer(PRISM);
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let owner = e.issuer("did:plc:ownerzaaaaaaaaaaaaaaaaaa");
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let now = chrono::Utc::now().timestamp();
    let methods: [(&str, Value); 5] = [
        (LIST_LABELERS, Value::Null),
        (PULL_RECORDS, json!({})),
        (GET_IMAGE, json!({"labeler": a, "cid": cid})),
        (GET_REVEAL_HOLDERS, json!({"labeler": a})),
        (GET_UMBRAE_POST_READERS, Value::Null),
    ];
    for (nsid, body) in &methods {
        let body = Some(body).filter(|b| !b.is_null());
        let refused = [
            ("no token", None),
            ("another issuer", Some(tok(&stranger, SERVICE, nsid))),
            ("a team owner", Some(tok(&owner, SERVICE, nsid))),
            (
                "prism, another lxm",
                Some(tok(&prism, SERVICE, LIST_LABELERS)),
            ),
            (
                "prism, aud the twin",
                Some(tok(&prism, KRYPHOCRON_DID, nsid)),
            ),
            (
                "prism, aud another labeler",
                Some(tok(&prism, crate::testing::labelers::L2_DID, nsid)),
            ),
            (
                "prism, aud the labeler form",
                Some(tok(&prism, &format!("{SERVICE}#atproto_labeler"), nsid)),
            ),
            ("prism, aud an Umbrae id", Some(tok(&prism, &a, nsid))),
            (
                "prism, expired",
                Some(prism.token(|_, c| {
                    c.aud = SERVICE.into();
                    c.lxm = (*nsid).into();
                    c.exp = now - 120;
                })),
            ),
        ];
        for (name, t) in refused {
            if name == "prism, another lxm" && *nsid == LIST_LABELERS {
                continue;
            }
            let r = call(&base, nsid, t, body, None).await;
            assert_eq!(r.status, 401, "{nsid}: {name}");
            assert_eq!(r.body["error"], "AuthenticationRequired", "{nsid}: {name}");
            assert_eq!(r.cache.as_deref(), Some("no-store"), "{nsid}: {name}");
            let keys: Vec<&String> = r.body.as_object().unwrap().keys().collect();
            assert_eq!(keys, ["error", "message"], "{nsid}: {name}");
        }
        // Auth before the body: a stranger's malformed body is still 401.
        if !is_query(nsid) {
            let r = call(
                &base,
                nsid,
                Some(tok(&stranger, SERVICE, nsid)),
                Some(&json!({"cursor": 7, "labeler": 7})),
                None,
            )
            .await;
            assert_eq!(r.status, 401, "{nsid}");
        }
        // prism is answered (a build without Umbrae support knows no
        // Umbrae labeler, so its image and holders are refused there).
        let ok = call(&base, nsid, Some(tok(&prism, SERVICE, nsid)), body, None).await;
        let names_umbrae = *nsid == GET_IMAGE || *nsid == GET_REVEAL_HOLDERS;
        let want = if names_umbrae && !umbrae_gate::SUPPORTED {
            400
        } else {
            200
        };
        assert_eq!(ok.status, want, "{nsid}: {}", ok.body);
        assert_eq!(ok.cache.as_deref(), Some("no-store"), "{nsid}");
    }
    // The refusals wrote nothing; prism's answers wrote one row each.
    assert_eq!(
        rows_of(&pool, "SELECT count(*) FROM reveal_holders").await,
        i64::from(umbrae_gate::SUPPORTED)
    );
    assert_eq!(
        rows_of(
            &pool,
            "SELECT count(*) FROM service_state WHERE key = 'umbrae_post_readers'"
        )
        .await,
        1
    );
    // Another moderation labeler's origin has no direct surface.
    let other = e.labeler_env(l2).await;
    let r = call(
        &other.url(""),
        LIST_LABELERS,
        Some(tok(&prism, SERVICE, LIST_LABELERS)),
        None,
        None,
    )
    .await;
    assert_eq!(r.status, 404);
}

/// Only listed labelers (active, or retired once active) leave through
/// `listLabelers`, the pull, `getImage` and `getRevealHolders`. A draft, a
/// disabled draft, a deleted labeler and a row on a public labeler never
/// do; their rows still move the cursor. A paged pull names the same rows
/// as a full one, in `seq` order, tombstones included.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn only_listed_labelers_leave_through_the_pull(pool: PgPool) {
    let (e, base) = env(&pool, true).await;
    let prism = e.issuer(PRISM);
    let lex = lex();
    let ids: Vec<String> = "abcdef".chars().map(umbrae_id).collect();
    let active = labeler(&pool, "a", "moderation", "active", true, Some(&ids[0])).await;
    let labels_only = labeler(&pool, "b", "labels_only", "active", true, Some(&ids[1])).await;
    let draft = labeler(&pool, "c", "moderation", "draft", false, Some(&ids[2])).await;
    let disabled_draft = labeler(&pool, "d", "moderation", "retired", false, Some(&ids[3])).await;
    let retired = labeler(&pool, "e", "moderation", "retired", true, Some(&ids[4])).await;
    let deleted = labeler(&pool, "f", "moderation", "deleted", true, Some(&ids[5])).await;
    let public = labeler(&pool, "p", "moderation", "active", true, None).await;
    let listed = [
        (active, &ids[0]),
        (labels_only, &ids[1]),
        (retired, &ids[4]),
    ];
    let unlisted = [draft, disabled_draft, deleted, public];

    // Interleaved writes; `expected` is what the pull must name, in order.
    let mut expected: Vec<(i64, String, &str, String, bool)> = Vec::new();
    let label = "tools.umbrae.label";
    let audience = "tools.umbrae.labelerAudience";
    for round in 0..3 {
        for &(lid, uid) in &listed {
            let rkey = format!("3k{round}aaaaaaaaa2");
            let seq = put(&pool, lid, label, &rkey).await;
            expected.push((seq, uid.clone(), label, rkey, false));
        }
        for &lid in &unlisted {
            put(&pool, lid, label, &format!("3k{round}aaaaaaaaa2")).await;
        }
    }
    // An audience saved, then deleted: the pull names only its tombstone.
    put(&pool, active, audience, "3kaudaaaaaaa2").await;
    put(&pool, draft, audience, "3kaudaaaaaaa2").await;
    let seq = tombstone(&pool, active, audience, "3kaudaaaaaaa2").await;
    expected.push((seq, ids[0].clone(), audience, "3kaudaaaaaaa2".into(), true));
    // The newest rows are unlisted ones.
    put(&pool, disabled_draft, label, "3kzzzzzzzzzz2").await;
    let last = put(&pool, public, label, "3kzzzzzzzzzz2").await;

    // listLabelers: the listed three, their kind and state.
    let r = ask(&base, &prism, LIST_LABELERS, &Value::Null).await;
    lex.validate_output(LIST_LABELERS, &r.body).unwrap();
    let mut want = vec![
        json!({"id": ids[0], "kind": "moderation", "state": "active"}),
        json!({"id": ids[1], "kind": "labels_only", "state": "active"}),
        json!({"id": ids[4], "kind": "moderation", "state": "retired"}),
    ];
    want.sort_by_key(|v| v["id"].as_str().unwrap().to_owned());
    assert_eq!(r.body, json!({"labelers": want}));

    // The full pull.
    let named = |b: &Value| -> Vec<(i64, String, String, String, bool)> {
        b["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let deleted = r.get("deleted") == Some(&Value::Bool(true));
                assert_eq!(r.get("value").is_none(), deleted, "{r}");
                assert_eq!(r.get("cid").is_none(), deleted, "{r}");
                (
                    0,
                    r["labeler"].as_str().unwrap().to_owned(),
                    r["collection"].as_str().unwrap().to_owned(),
                    r["rkey"].as_str().unwrap().to_owned(),
                    deleted,
                )
            })
            .collect()
    };
    let want_named: Vec<(i64, String, String, String, bool)> = {
        let mut x = expected.clone();
        x.sort_by_key(|r| r.0);
        x.into_iter()
            .map(|(_, l, c, k, d)| (0, l, c.to_owned(), k, d))
            .collect()
    };
    let full = ask(&base, &prism, PULL_RECORDS, &json!({"limit": 1000})).await;
    assert_eq!(full.status, 200, "{}", full.body);
    lex.validate_output(PULL_RECORDS, &full.body).unwrap();
    assert_eq!(named(&full.body), want_named);
    assert_eq!(
        full.body["cursor"],
        last.to_string(),
        "past the unlisted rows"
    );
    for r in full.body["records"].as_array().unwrap() {
        assert!(
            listed.iter().any(|(_, uid)| r["labeler"] == **uid),
            "an unlisted labeler's row left: {r}"
        );
    }
    // A live row carries its stored value and CID.
    let first = &full.body["records"][0];
    assert_eq!(first["value"]["$type"], label);
    assert_eq!(
        first["cid"],
        crate::model::labeler::profile::blob_cid(first["rkey"].as_str().unwrap().as_bytes())
    );

    // Paged, two at a time: the same rows, cursors rising, ending past the
    // unlisted rows; caught up, the cursor stays.
    let mut paged = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen = 0;
    loop {
        let mut body = json!({"limit": 2});
        if let Some(c) = &cursor {
            body["cursor"] = c.clone().into();
        }
        let r = ask(&base, &prism, PULL_RECORDS, &body).await;
        assert_eq!(r.status, 200, "{}", r.body);
        let page = named(&r.body);
        assert!(page.len() <= 2);
        let next = r.body["cursor"].as_str().unwrap().to_owned();
        let n: i64 = next.parse().unwrap();
        assert!(n >= seen, "the cursor never goes back");
        seen = n;
        if page.is_empty() {
            break;
        }
        paged.extend(page);
        cursor = Some(next);
    }
    assert_eq!(paged, want_named);
    assert_eq!(seen, last);
    let r = ask(
        &base,
        &prism,
        PULL_RECORDS,
        &json!({"cursor": last.to_string(), "limit": 2}),
    )
    .await;
    assert_eq!(r.body, json!({"records": [], "cursor": last.to_string()}));

    // Only unlisted rows newer than the cursor: none sent, the cursor moves.
    let before = last;
    put(&pool, draft, label, "3kyyyyyyyyyy2").await;
    let newest = put(&pool, deleted, label, "3kyyyyyyyyyy2").await;
    let r = ask(
        &base,
        &prism,
        PULL_RECORDS,
        &json!({"cursor": before.to_string()}),
    )
    .await;
    assert_eq!(r.body, json!({"records": [], "cursor": newest.to_string()}));

    // getImage: a listed labeler's image; an unlisted labeler's, an unknown
    // CID and an unknown labeler get one answer.
    let png = b"\x89PNG\r\n\x1a\nA".to_vec();
    let cid = image(&pool, active, &png).await;
    let umbrae_cid = image(&pool, draft, b"\x89PNG\r\n\x1a\nC").await;
    let r = ask(
        &base,
        &prism,
        GET_IMAGE,
        &json!({"labeler": ids[0], "cid": cid}),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.bytes, png);
    assert_eq!(r.content_type.as_deref(), Some("image/png"));
    let mut refusals = Vec::new();
    for body in [
        json!({"labeler": ids[2], "cid": umbrae_cid}),
        json!({"labeler": ids[0], "cid": umbrae_cid}),
        json!({"labeler": umbrae_id('z'), "cid": cid}),
    ] {
        let r = ask(&base, &prism, GET_IMAGE, &body).await;
        assert_eq!(r.status, 400, "{body}");
        assert_eq!(r.body["error"], "ImageNotFound");
        refusals.push(r.bytes);
    }
    assert!(refusals.windows(2).all(|w| w[0] == w[1]), "one answer");

    // getRevealHolders: a listed moderation labeler, its id echoed; a
    // labels-only, a draft, a disabled draft and an unknown id get one
    // answer.
    let r = ask(
        &base,
        &prism,
        GET_REVEAL_HOLDERS,
        &json!({"labeler": ids[0]}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    lex.validate_output(GET_REVEAL_HOLDERS, &r.body).unwrap();
    assert_eq!(r.body["labeler"], ids[0]);
    let r = ask(
        &base,
        &prism,
        GET_REVEAL_HOLDERS,
        &json!({"labeler": ids[4]}),
    )
    .await;
    assert_eq!(r.status, 200, "a retired, once-active labeler is listed");
    let mut refusals = Vec::new();
    for l in [&ids[1], &ids[2], &ids[3], &ids[5], &umbrae_id('z')] {
        let r = ask(&base, &prism, GET_REVEAL_HOLDERS, &json!({"labeler": l})).await;
        assert_eq!(r.status, 400, "{l}");
        assert_eq!(r.body["error"], "InvalidRequest");
        refusals.push(r.bytes);
    }
    assert!(refusals.windows(2).all(|w| w[0] == w[1]), "one answer");
}

/// The cursor: `CursorAhead` above the sequence's own position, never
/// above `max(seq)`, so deleting the newest rows does not set it off and
/// no seq is reused after it; malformed cursors and limits are refused.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn cursor_ahead_comes_from_the_sequence(pool: PgPool) {
    let (e, base) = env(&pool, true).await;
    let prism = e.issuer(PRISM);
    let pull = |body: Value| {
        let (base, t) = (base.clone(), tok(&prism, SERVICE, PULL_RECORDS));
        async move { call(&base, PULL_RECORDS, Some(t), Some(&body), None).await }
    };
    // A fresh sequence: its head is 0.
    let r = pull(json!({"cursor": "1"})).await;
    assert_eq!(
        (r.status, r.body["error"].as_str()),
        (400, Some("CursorAhead"))
    );
    let r = pull(json!({"cursor": "0"})).await;
    assert_eq!(r.body, json!({"records": [], "cursor": "0"}));
    let r = pull(json!({})).await;
    assert_eq!(r.body, json!({"records": [], "cursor": "0"}));

    let a = umbrae_id('a');
    let id = labeler(&pool, "a", "moderation", "active", true, Some(&a)).await;
    put(&pool, id, "tools.umbrae.label", "3kaaaaaaaaaa2").await;
    put(&pool, id, "tools.umbrae.label", "3kbbbbbbbbbb2").await;
    let head = put(&pool, id, "tools.umbrae.label", "3kcccccccccc2").await;
    let r = pull(json!({"cursor": (head + 1).to_string()})).await;
    assert_eq!(
        (r.status, r.body["error"].as_str()),
        (400, Some("CursorAhead"))
    );
    assert_eq!(r.cache.as_deref(), Some("no-store"));
    let r = pull(json!({"cursor": head.to_string()})).await;
    assert_eq!(r.body, json!({"records": [], "cursor": head.to_string()}));

    // The newest rows deleted (as a labeler delete does): the head stays,
    // the old cursor is still good, and the next write is above it.
    sqlx::query("DELETE FROM umbrae_record WHERE seq >= $1 - 1")
        .bind(head)
        .execute(&pool)
        .await
        .unwrap();
    let r = pull(json!({"cursor": head.to_string()})).await;
    assert_eq!(r.status, 200, "no CursorAhead after a delete: {}", r.body);
    assert_eq!(r.body, json!({"records": [], "cursor": head.to_string()}));
    let next = put(&pool, id, "tools.umbrae.label", "3kdddddddddd2").await;
    assert!(next > head, "no seq reused");
    let r = pull(json!({"cursor": head.to_string()})).await;
    assert_eq!(r.body["records"][0]["rkey"], "3kdddddddddd2");
    assert_eq!(r.body["cursor"], next.to_string());

    // Malformed input, after the auth.
    for body in [
        json!({"cursor": "abc"}),
        json!({"cursor": "-1"}),
        json!({"cursor": ""}),
        json!({"cursor": "99999999999999999999"}),
        json!({"cursor": 5}),
        json!({"limit": 0}),
        json!({"limit": 1001}),
    ] {
        let r = pull(body.clone()).await;
        assert_eq!(
            (r.status, r.body["error"].as_str()),
            (400, Some("InvalidRequest")),
            "{body}"
        );
    }
    // An empty body is a full pull.
    let r = call(
        &base,
        PULL_RECORDS,
        Some(tok(&prism, SERVICE, PULL_RECORDS)),
        None,
        None,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let rkeys: Vec<&Value> = r.body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["rkey"])
        .collect();
    assert_eq!(rkeys, [&json!("3kaaaaaaaaaa2"), &json!("3kdddddddddd2")]);
}

/// A labeler deleted through `lifecycle::delete` leaves the pull: a full
/// pull no longer names its rows, while another labeler's stay, and a cursor
/// at the old head is not `CursorAhead`.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_deleted_labelers_rows_leave_the_pull(pool: PgPool) {
    let (e, base) = env(&pool, true).await;
    let prism = e.issuer(PRISM);
    let pull = |body: Value| {
        let (base, t) = (base.clone(), tok(&prism, SERVICE, PULL_RECORDS));
        async move { call(&base, PULL_RECORDS, Some(t), Some(&body), None).await }
    };
    let rkeys = |r: &Answer| -> Vec<String> {
        r.body["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["rkey"].as_str().unwrap().to_owned())
            .collect()
    };
    let (a, b) = (umbrae_id('a'), umbrae_id('b'));
    let kept = labeler(&pool, "a", "moderation", "active", true, Some(&a)).await;
    let gone = labeler(&pool, "b", "moderation", "active", true, Some(&b)).await;
    put(&pool, kept, "tools.umbrae.label", "3kaaaaaaaaaa2").await;
    put(&pool, gone, "tools.umbrae.label", "3kbbbbbbbbbb2").await;
    let head = put(&pool, gone, "tools.umbrae.labelerProfile", "self").await;
    let r = pull(json!({})).await;
    assert_eq!(rkeys(&r), ["3kaaaaaaaaaa2", "3kbbbbbbbbbb2", "self"]);
    let dir = crate::model::labeler::keys::KeyDir::open(None);
    crate::model::labeler::lifecycle::disable(&pool, "operator", gone)
        .await
        .unwrap();
    crate::model::labeler::lifecycle::delete(&pool, &dir, "operator", gone)
        .await
        .unwrap();
    let r = pull(json!({})).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(rkeys(&r), ["3kaaaaaaaaaa2"]);
    let r = pull(json!({"cursor": head.to_string()})).await;
    assert_eq!(r.status, 200, "no CursorAhead after a delete: {}", r.body);
    assert_eq!(
        rows_of(
            &pool,
            &format!("SELECT count(*) FROM umbrae_record WHERE labeler_id = {gone}")
        )
        .await,
        0
    );
}

/// Off (`[umbrae] enabled = false`, or a build without Umbrae support
/// whatever the config says): every method answers as if no Umbrae
/// labeler exists, whatever rows the database holds.
#[crate::testing::cairn_test]
async fn off_answers_as_if_no_umbrae_labeler_exists(pool: PgPool) {
    let (e, off) = env(&pool, false).await;
    let a = umbrae_id('a');
    let id = labeler(&pool, "a", "moderation", "active", true, Some(&a)).await;
    for n in 0..3 {
        put(&pool, id, "tools.umbrae.label", &format!("3k{n}aaaaaaaaa2")).await;
    }
    let cid = image(&pool, id, b"\x89PNG\r\n\x1a\nA").await;
    let moderator = role_id(&pool, "moderator").await;
    member(&pool, "did:plc:umbraeonlyzaaaaaaaaaaaaa", false, None).await;
    assign(&pool, "did:plc:umbraeonlyzaaaaaaaaaaaaa", id, moderator).await;
    member(&pool, "did:plc:publiczaaaaaaaaaaaaaaaaa", false, None).await;
    assign(
        &pool,
        "did:plc:publiczaaaaaaaaaaaaaaaaa",
        PRIMARY,
        moderator,
    )
    .await;
    let prism = e.issuer(PRISM);
    // Off by config; and, in a build without Umbrae support, also with the
    // config on (which such a build refuses at load).
    let mut bases = vec![off];
    if !umbrae_gate::SUPPORTED {
        let mut on = (*e.state.config).clone();
        on.umbrae.enabled = true;
        bases.push(
            serve(AppState {
                config: std::sync::Arc::new(on),
                ..e.state.clone()
            })
            .await,
        );
    }
    for base in &bases {
        let r = ask(base, &prism, LIST_LABELERS, &Value::Null).await;
        assert_eq!(r.body, json!({"labelers": []}), "{base}");
        let r = ask(base, &prism, PULL_RECORDS, &json!({})).await;
        assert_eq!(r.body, json!({"records": [], "cursor": "0"}));
        let r = ask(base, &prism, PULL_RECORDS, &json!({"cursor": "999"})).await;
        assert_eq!(
            r.body,
            json!({"records": [], "cursor": "999"}),
            "no CursorAhead"
        );
        let r = ask(base, &prism, GET_IMAGE, &json!({"labeler": a, "cid": cid})).await;
        assert_eq!(r.body["error"], "ImageNotFound");
        let r = ask(base, &prism, GET_REVEAL_HOLDERS, &json!({"labeler": a})).await;
        assert_eq!(
            (r.status, r.body["error"].as_str()),
            (400, Some("InvalidRequest"))
        );
        let r = ask(base, &prism, GET_UMBRAE_POST_READERS, &Value::Null).await;
        assert_eq!(
            r.body["holders"],
            json!(["did:plc:publiczaaaaaaaaaaaaaaaaa"])
        );
    }
}

/// The holder lists: `getUmbraePostReaders` counts roles on moderation
/// labelers (public or Umbrae) and instance roles, not a labels-only
/// labeler's, a disabled member or a role without the permission; its
/// `ETag`, `304` and stable `updatedAt`. `getRevealHolders` for an Umbrae
/// labeler is its own `horizon.reveal` holders.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn the_holder_lists_follow_the_resolved_grants(pool: PgPool) {
    let (e, base) = env(&pool, true).await;
    let prism = e.issuer(PRISM);
    let lex = lex();
    let (a, b) = (umbrae_id('a'), umbrae_id('b'));
    let moderation = labeler(&pool, "a", "moderation", "active", true, Some(&a)).await;
    let labels_only = labeler(&pool, "b", "labels_only", "active", true, Some(&b)).await;
    let moderator = role_id(&pool, "moderator").await;
    let viewer = custom_role(&pool, "viewer", &["cases.view"]).await;
    let revealer = custom_role(&pool, "revealer", &["cases.view", "horizon.reveal"]).await;
    let owner = role_id(&pool, "owner").await;
    member(
        &pool,
        "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
        false,
        Some(owner),
    )
    .await;
    for did in [
        "did:plc:primaryzaaaaaaaaaaaaaaaa",
        "did:plc:umbraezaaaaaaaaaaaaaaaaa",
        "did:plc:labelsonlyzaaaaaaaaaaaaa",
        "did:plc:viewerzaaaaaaaaaaaaaaaaa",
        "did:plc:revealerzaaaaaaaaaaaaaaa",
    ] {
        member(&pool, did, false, None).await;
    }
    member(&pool, "did:plc:disabledzaaaaaaaaaaaaaaa", true, None).await;
    assign(
        &pool,
        "did:plc:primaryzaaaaaaaaaaaaaaaa",
        PRIMARY,
        moderator,
    )
    .await;
    assign(
        &pool,
        "did:plc:umbraezaaaaaaaaaaaaaaaaa",
        moderation,
        moderator,
    )
    .await;
    assign(
        &pool,
        "did:plc:labelsonlyzaaaaaaaaaaaaa",
        labels_only,
        moderator,
    )
    .await;
    assign(&pool, "did:plc:viewerzaaaaaaaaaaaaaaaaa", PRIMARY, viewer).await;
    assign(
        &pool,
        "did:plc:revealerzaaaaaaaaaaaaaaa",
        moderation,
        revealer,
    )
    .await;
    assign(
        &pool,
        "did:plc:disabledzaaaaaaaaaaaaaaa",
        PRIMARY,
        moderator,
    )
    .await;

    let readers = |inm: Option<String>| {
        let (base, t) = (base.clone(), tok(&prism, SERVICE, GET_UMBRAE_POST_READERS));
        async move {
            call(
                &base,
                GET_UMBRAE_POST_READERS,
                Some(t),
                None,
                inm.as_deref(),
            )
            .await
        }
    };
    let first = readers(None).await;
    assert_eq!(first.status, 200, "{}", first.body);
    lex.validate_output(GET_UMBRAE_POST_READERS, &first.body)
        .unwrap();
    assert_eq!(
        first.body["holders"],
        json!([
            "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
            "did:plc:primaryzaaaaaaaaaaaaaaaa",
            "did:plc:umbraezaaaaaaaaaaaaaaaaa",
        ])
    );
    let etag = first.etag.clone().unwrap();
    let again = readers(Some(etag.clone())).await;
    assert_eq!(again.status, 304);
    assert_eq!(again.cache.as_deref(), Some("no-store"));
    assert_eq!(
        readers(None).await.body["updatedAt"],
        first.body["updatedAt"]
    );
    // The list changes: a new time and tag.
    sqlx::query(
        "UPDATE member_role SET role_id = $1 WHERE member_did = 'did:plc:viewerzaaaaaaaaaaaaaaaaa'",
    )
    .bind(moderator)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE service_state SET updated_at = updated_at - interval '1 hour' WHERE key = 'umbrae_post_readers'")
        .execute(&pool)
        .await
        .unwrap();
    let changed = readers(Some(etag.clone())).await;
    assert_eq!(changed.status, 200);
    assert_ne!(changed.etag.as_deref(), Some(etag.as_str()));
    assert_ne!(changed.body["updatedAt"], first.body["updatedAt"]);
    assert!(
        changed.body["holders"]
            .as_array()
            .unwrap()
            .contains(&"did:plc:viewerzaaaaaaaaaaaaaaaaa".into())
    );

    // Reveal holders on the Umbrae moderation labeler: the owner and its
    // own revealer; the built-in moderator does not hold horizon.reveal.
    let r = ask(&base, &prism, GET_REVEAL_HOLDERS, &json!({"labeler": a})).await;
    assert_eq!(
        r.body["holders"],
        json!([
            "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
            "did:plc:revealerzaaaaaaaaaaaaaaa",
        ])
    );
    let tag = r.etag.unwrap();
    let cached = call(
        &base,
        GET_REVEAL_HOLDERS,
        Some(tok(&prism, SERVICE, GET_REVEAL_HOLDERS)),
        Some(&json!({"labeler": a})),
        Some(&tag),
    )
    .await;
    assert_eq!(cached.status, 304);
}

/// A moderation labeler's Umbrae twin is listed with `id` its public DID
/// and exactly `public: true`: no `community`, `policy` or `writer` key at
/// all (prism drops a public entry carrying either). Its records leave the
/// pull under that DID, its labels' `src` the DID, and its Reveal holders
/// are asked for by the DID.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_twin_is_listed_as_public_under_its_did(pool: PgPool) {
    use crate::testing::labelers::{L2_DID, second_moderation_labeler};
    use crate::umbrae_labeler::twin;
    let (e, base) = env(&pool, true).await;
    let prism = e.issuer(PRISM);
    let lex = lex();
    let parent = second_moderation_labeler(&pool).await;
    let settings = twin::Settings {
        apps: vec!["https://prism.example/umbrae/client-metadata.json".into()],
        communities: vec![crate::umbrae_labeler::community::Community {
            app: "did:web:prism.example#umbrae_app".into(),
            key: "art".into(),
        }],
    };
    let id = twin::enable(&pool, "operator", parent, &settings)
        .await
        .unwrap();
    // Even with an account signed in for in-space writes.
    sqlx::query("UPDATE labeler SET umbrae_writer_did = $2 WHERE id = $1")
        .bind(id)
        .bind(L2_DID)
        .execute(&pool)
        .await
        .unwrap();
    let r = ask(&base, &prism, LIST_LABELERS, &Value::Null).await;
    lex.validate_output(LIST_LABELERS, &r.body).unwrap();
    assert_eq!(
        r.body,
        json!({"labelers": [
            {"id": L2_DID, "kind": "moderation", "state": "active", "public": true},
        ]})
    );
    let entry = r.body["labelers"][0].as_object().unwrap();
    for k in ["community", "policy", "writer"] {
        assert!(!entry.contains_key(k), "{k}");
    }
    let post = umbrae_core::uri::SpaceRef::new(
        "did:plc:authorzaaaaaaaaaaaaaaaaa",
        umbrae_lexicons::SPACE_TYPE,
        "3kgroupaaaaa2",
    )
    .unwrap()
    .record(
        "did:plc:authorzaaaaaaaaaaaaaaaaa",
        umbrae_lexicons::POST,
        "3kpostaaaaaa2",
    )
    .unwrap()
    .to_string();
    let mut tx = crate::db::txn::OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    crate::umbrae_labeler::store::write_label(
        &mut tx,
        id,
        L2_DID,
        &post,
        "spam",
        false,
        chrono::Utc::now(),
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let r = ask(&base, &prism, PULL_RECORDS, &json!({})).await;
    lex.validate_output(PULL_RECORDS, &r.body).unwrap();
    let records = r.body["records"].as_array().unwrap();
    assert!(!records.is_empty());
    assert!(records.iter().all(|r| r["labeler"] == L2_DID));
    let labels: Vec<&Value> = records
        .iter()
        .filter(|r| r["collection"] == "tools.umbrae.label")
        .collect();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0]["value"]["src"], L2_DID);
    for c in [
        "tools.umbrae.labelerProfile",
        "tools.umbrae.labelerPolicies",
        "tools.umbrae.labelerReasons",
    ] {
        assert!(records.iter().any(|r| r["collection"] == c), "{c}");
    }
    let r = ask(
        &base,
        &prism,
        GET_REVEAL_HOLDERS,
        &json!({"labeler": L2_DID}),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["labeler"], L2_DID);
}

/// A community labeler is listed with its community and the policy of
/// its own Umbrae, so prism can check the policy names it; any other
/// Umbrae labeler carries neither. Only prism's token reads either.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_community_labeler_is_listed_with_its_community(pool: PgPool) {
    let (e, base) = env(&pool, true).await;
    let prism = e.issuer(PRISM);
    let lex = lex();
    let (horizon, community) = (umbrae_id('a'), umbrae_id('b'));
    labeler(&pool, "a", "moderation", "active", true, Some(&horizon)).await;
    let id = labeler(&pool, "b", "labels_only", "active", true, Some(&community)).await;
    let app = "did:web:prism.example#umbrae_app";
    let policy = json!({"$type": "com.atproto.managedspace.policy",
                        "managingApp": app, "publishPolicy": true});
    sqlx::query(
        "UPDATE labeler SET umbrae_community_app = $2, umbrae_community_key = 'art',
                            umbrae_policy = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(app)
    .bind(&policy)
    .execute(&pool)
    .await
    .unwrap();
    let r = ask(&base, &prism, LIST_LABELERS, &Value::Null).await;
    lex.validate_output(LIST_LABELERS, &r.body).unwrap();
    assert_eq!(
        r.body,
        json!({"labelers": [
            {"id": horizon, "kind": "moderation", "state": "active"},
            {"id": community, "kind": "labels_only", "state": "active",
             "community": {"app": app, "key": "art"}, "policy": policy},
        ]})
    );
}
