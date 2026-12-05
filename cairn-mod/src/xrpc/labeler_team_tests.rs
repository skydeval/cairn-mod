//! `getRevealHolders` answers the configured reader alone, per
//! labeler origin; its holders are exactly the members holding
//! `horizon.reveal` on that labeler; its `ETag` and `updatedAt`; and
//! `getMyPermissions` resolves the same grants for the caller.

use serde_json::Value;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::clients::lexicon::Lexicons;
use crate::config::Did;
use crate::testing::config_with;
use crate::testing::labelers::{L2_DID, L2_KRYPHOCRON_TWIN_DID, second_moderation_labeler};
use crate::xrpc::tests::{Env, KRYPHOCRON_DID, env_of};

const PRIMARY_DID: &str = "did:web:mod.example";
const PRISM: &str = "did:plc:prismprismprismprismpris";

fn lex() -> Lexicons {
    Lexicons::from_docs(&[
        include_str!("../../lexicons/tools/cairn/team/defs.json"),
        include_str!("../../lexicons/tools/cairn/team/getRevealHolders.json"),
        include_str!("../../lexicons/tools/cairn/team/getMyPermissions.json"),
    ])
    .unwrap()
}

/// The env, with prism a PLC DID the stub serves.
async fn env(pool: &PgPool) -> Env {
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.prism.did = Did::parse(PRISM).unwrap();
    env_of(pool, config).await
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
    url: String,
    host: Option<&str>,
    token: Option<String>,
    if_none_match: Option<&str>,
) -> Answer {
    let mut req = reqwest::Client::new().get(url);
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

fn holders_url(base: &str, labeler: Option<&str>) -> String {
    match labeler {
        Some(l) => format!("{base}/xrpc/{GET_REVEAL_HOLDERS}?labeler={l}"),
        None => format!("{base}/xrpc/{GET_REVEAL_HOLDERS}"),
    }
}

async fn role_id(pool: &PgPool, built_in: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM role WHERE built_in = $1")
        .bind(built_in)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An operator's role holding `horizon.reveal` (and `cases.view`).
async fn revealer(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO role (name, rank, permissions, ozone_token, built_in, created_at, updated_at,
                           updated_by)
         VALUES ('revealer', (SELECT max(rank) + 1 FROM role), ARRAY['cases.view', 'horizon.reveal'],
                 'tools.ozone.team.defs#roleTriage', NULL, clock_timestamp(), clock_timestamp(),
                 'operator')
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn add(pool: &PgPool, did: &str, disabled: bool, instance: Option<i64>) {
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

async fn assign(pool: &PgPool, did: &str, labeler: i64, role: i64, disabled: bool) {
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by,
                                  granted_at)
         VALUES ($1, $2, $3, $4, 'operator', clock_timestamp())",
    )
    .bind(did)
    .bind(labeler)
    .bind(role)
    .bind(disabled)
    .execute(pool)
    .await
    .unwrap();
}

/// The team of these tests, on the primary (1) and labeler 2 (`l2`):
///
/// - `owner`: the instance owner; `inst`: `revealer` as instance role;
/// - `r1`: `revealer` on the primary; `r2`: `revealer` on labeler 2;
/// - `mod`, `admin`: the built-ins on the primary (neither holds it);
/// - `dis`: `revealer` on the primary, roster-disabled;
/// - `flag`: `revealer` on the primary with that labeler's flag set.
async fn team(pool: &PgPool, l2: i64) -> i64 {
    let rev = revealer(pool).await;
    add(
        pool,
        "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
        false,
        Some(role_id(pool, "owner").await),
    )
    .await;
    add(pool, "did:plc:instzaaaaaaaaaaaaaaaaaaa", false, Some(rev)).await;
    for (did, disabled) in [
        ("did:plc:rlzaaaaaaaaaaaaaaaaaaaaa", false),
        ("did:plc:r2zaaaaaaaaaaaaaaaaaaaaa", false),
        ("did:plc:modzaaaaaaaaaaaaaaaaaaaa", false),
        ("did:plc:adminzaaaaaaaaaaaaaaaaaa", false),
        ("did:plc:diszaaaaaaaaaaaaaaaaaaaa", true),
        ("did:plc:flagzaaaaaaaaaaaaaaaaaaa", false),
    ] {
        add(pool, did, disabled, None).await;
    }
    assign(
        pool,
        "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
        PRIMARY,
        rev,
        false,
    )
    .await;
    assign(pool, "did:plc:r2zaaaaaaaaaaaaaaaaaaaaa", l2, rev, false).await;
    assign(
        pool,
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        PRIMARY,
        role_id(pool, "moderator").await,
        false,
    )
    .await;
    assign(
        pool,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
        PRIMARY,
        role_id(pool, "admin").await,
        false,
    )
    .await;
    assign(
        pool,
        "did:plc:diszaaaaaaaaaaaaaaaaaaaa",
        PRIMARY,
        rev,
        false,
    )
    .await;
    assign(pool, "did:plc:flagzaaaaaaaaaaaaaaaaaaa", PRIMARY, rev, true).await;
    rev
}

const PRIMARY: i64 = crate::auth::roles::PRIMARY;

async fn served(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM reveal_holders")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Only prism, with this method's `lxm` and the origin's labeler as
/// `aud`, is answered; everyone else the one 401, before anything is
/// written. A wrong `labeler` is 400 after the auth; a twin's host never
/// serves it.
#[crate::testing::cairn_test]
async fn only_prism_is_answered_on_each_labelers_origin(pool: PgPool) {
    let e = env(&pool).await;
    let l2_id = second_moderation_labeler(&pool).await;
    let l2 = e.labeler_env(l2_id).await;
    team(&pool, l2_id).await;
    let prism = e.issuer(PRISM);
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let owner = e.issuer("did:plc:ownerzaaaaaaaaaaaaaaaaaa");
    let base = e.url("");
    let now = chrono::Utc::now().timestamp();
    let refused = [
        ("no token", None),
        (
            "another issuer",
            Some(tok(&stranger, PRIMARY_DID, GET_REVEAL_HOLDERS)),
        ),
        (
            "a member holding horizon.reveal",
            Some(tok(&owner, PRIMARY_DID, GET_REVEAL_HOLDERS)),
        ),
        (
            "prism, another lxm",
            Some(tok(&prism, PRIMARY_DID, GET_MY_PERMISSIONS)),
        ),
        (
            "prism, aud the twin",
            Some(tok(&prism, KRYPHOCRON_DID, GET_REVEAL_HOLDERS)),
        ),
        (
            "prism, aud another labeler",
            Some(tok(&prism, L2_DID, GET_REVEAL_HOLDERS)),
        ),
        (
            "prism, aud another fragment",
            Some(tok(
                &prism,
                &format!("{PRIMARY_DID}#atproto"),
                GET_REVEAL_HOLDERS,
            )),
        ),
        (
            "prism, expired",
            Some(prism.token(|_, c| {
                c.aud = PRIMARY_DID.into();
                c.lxm = GET_REVEAL_HOLDERS.into();
                c.exp = now - 120;
            })),
        ),
    ];
    for (name, t) in refused {
        let a = call(holders_url(&base, None), None, t, None).await;
        assert_eq!(a.status, 401, "{name}");
        assert_eq!(a.body["error"], "AuthenticationRequired", "{name}");
        assert!(a.body.get("holders").is_none(), "{name}");
    }
    // Auth before the parameter: a stranger naming a bad labeler is 401.
    let a = call(
        holders_url(&base, Some("did:web:nobody.example")),
        None,
        Some(tok(&stranger, PRIMARY_DID, GET_REVEAL_HOLDERS)),
        None,
    )
    .await;
    assert_eq!(a.status, 401);
    assert_eq!(served(&pool).await, 0, "a refusal writes nothing");

    // prism: either aud form, with or without the parameter.
    let lex = lex();
    for (aud, labeler) in [
        (PRIMARY_DID.to_owned(), None),
        (format!("{PRIMARY_DID}#atproto_labeler"), Some(PRIMARY_DID)),
    ] {
        let a = call(
            holders_url(&base, labeler),
            None,
            Some(tok(&prism, &aud, GET_REVEAL_HOLDERS)),
            None,
        )
        .await;
        assert_eq!(a.status, 200, "{aud}: {}", a.body);
        lex.validate_output(GET_REVEAL_HOLDERS, &a.body).unwrap();
        assert_eq!(a.body["labeler"], PRIMARY_DID);
        assert_eq!(a.body["twin"], KRYPHOCRON_DID);
    }
    // A labeler that is not this origin's: its twin, another labeler, an
    // unknown DID: 400.
    for l in [KRYPHOCRON_DID, L2_DID, "did:web:nobody.example"] {
        let a = call(
            holders_url(&base, Some(l)),
            None,
            Some(tok(&prism, PRIMARY_DID, GET_REVEAL_HOLDERS)),
            None,
        )
        .await;
        assert_eq!(
            (a.status, a.body["error"].as_str()),
            (400, Some("InvalidRequest")),
            "{l}"
        );
    }

    // Labeler 2's own origin: aud its DID; the primary's DID is refused.
    let a = call(
        holders_url(&l2.url(""), None),
        None,
        Some(tok(&prism, L2_DID, GET_REVEAL_HOLDERS)),
        None,
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["labeler"], L2_DID);
    assert_eq!(a.body["twin"], L2_KRYPHOCRON_TWIN_DID);
    let a = call(
        holders_url(&l2.url(""), None),
        None,
        Some(tok(&prism, PRIMARY_DID, GET_REVEAL_HOLDERS)),
        None,
    )
    .await;
    assert_eq!(a.status, 401);

    // A twin's host never serves it.
    let a = call(
        holders_url(&base, None),
        Some("labels-kryphocron.mod.example"),
        Some(tok(&prism, KRYPHOCRON_DID, GET_REVEAL_HOLDERS)),
        None,
    )
    .await;
    assert_eq!(a.status, 404);
}

/// The holders are exactly the members whose resolved permissions on
/// THAT labeler hold `horizon.reveal`: owners and an instance role count on
/// every labeler, a labeler role on its labeler only; the built-ins below
/// owner, a disabled member and a set labeler flag do not.
/// `getMyPermissions` resolves the same grants for each caller.
#[crate::testing::cairn_test]
async fn holders_and_my_permissions_follow_the_resolved_grants(pool: PgPool) {
    let e = env(&pool).await;
    let l2_id = second_moderation_labeler(&pool).await;
    let l2 = e.labeler_env(l2_id).await;
    team(&pool, l2_id).await;
    let prism = e.issuer(PRISM);
    let a = call(
        holders_url(&e.url(""), None),
        None,
        Some(tok(&prism, PRIMARY_DID, GET_REVEAL_HOLDERS)),
        None,
    )
    .await;
    assert_eq!(
        a.body["holders"],
        serde_json::json!([
            "did:plc:instzaaaaaaaaaaaaaaaaaaa",
            "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
            "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa"
        ])
    );
    let a = call(
        holders_url(&l2.url(""), None),
        None,
        Some(tok(&prism, L2_DID, GET_REVEAL_HOLDERS)),
        None,
    )
    .await;
    assert_eq!(
        a.body["holders"],
        serde_json::json!([
            "did:plc:instzaaaaaaaaaaaaaaaaaaa",
            "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
            "did:plc:r2zaaaaaaaaaaaaaaaaaaaaa"
        ])
    );

    // getMyPermissions: the same resolution, per origin.
    let lex = lex();
    let who: std::collections::HashMap<&str, Issuer> = [
        "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
        "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
        "did:plc:r2zaaaaaaaaaaaaaaaaaaaaa",
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        "did:plc:diszaaaaaaaaaaaaaaaaaaaa",
        "did:plc:flagzaaaaaaaaaaaaaaaaaaa",
        "did:plc:strangerzaaaaaaaaaaaaaaa",
    ]
    .into_iter()
    .map(|d| (d, e.issuer(d)))
    .collect();
    let mut all: Vec<&str> = Permission::ALL.iter().map(|p| p.id()).collect();
    all.sort_unstable();
    let mut moderator: Vec<&str> = crate::auth::roles::built_in_perms(Role::Moderator).ids();
    moderator.sort_unstable();
    let revealer = serde_json::json!(["cases.view", "horizon.reveal"]);
    let (primary_url, second_url) = (e.url(""), l2.url(""));
    let (primary, second) = (&*primary_url, &*second_url);
    let cases: [(&str, &str, &str, bool, Value); 9] = [
        (
            primary,
            PRIMARY_DID,
            "did:plc:ownerzaaaaaaaaaaaaaaaaaa",
            true,
            serde_json::json!(all),
        ),
        (
            primary,
            PRIMARY_DID,
            "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
            true,
            revealer.clone(),
        ),
        (
            primary,
            PRIMARY_DID,
            "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
            true,
            serde_json::json!(moderator),
        ),
        (
            second,
            L2_DID,
            "did:plc:r2zaaaaaaaaaaaaaaaaaaaaa",
            true,
            revealer.clone(),
        ),
        // Not a member there: another labeler's role, a disabled member, a
        // set flag, and someone off the roster.
        (
            second,
            L2_DID,
            "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
            false,
            serde_json::json!([]),
        ),
        (
            primary,
            PRIMARY_DID,
            "did:plc:r2zaaaaaaaaaaaaaaaaaaaaa",
            false,
            serde_json::json!([]),
        ),
        (
            primary,
            PRIMARY_DID,
            "did:plc:diszaaaaaaaaaaaaaaaaaaaa",
            false,
            serde_json::json!([]),
        ),
        (
            primary,
            PRIMARY_DID,
            "did:plc:flagzaaaaaaaaaaaaaaaaaaa",
            false,
            serde_json::json!([]),
        ),
        (
            primary,
            PRIMARY_DID,
            "did:plc:strangerzaaaaaaaaaaaaaaa",
            false,
            serde_json::json!([]),
        ),
    ];
    for (base, aud, did, member, perms) in cases {
        let a = call(
            format!("{base}/xrpc/{GET_MY_PERMISSIONS}"),
            None,
            Some(tok(&who[did], aud, GET_MY_PERMISSIONS)),
            None,
        )
        .await;
        assert_eq!(a.status, 200, "{did}: {}", a.body);
        assert_eq!(a.cache.as_deref(), Some("no-store"));
        lex.validate_output(GET_MY_PERMISSIONS, &a.body).unwrap();
        assert_eq!(a.body["labeler"], aud, "{did}");
        assert_eq!(a.body["did"], did);
        assert_eq!(a.body["member"], Value::Bool(member), "{did}");
        assert_eq!(a.body["permissions"], perms, "{did} on {aud}");
    }
    // A bad token: 401.
    let r1 = &who["did:plc:rlzaaaaaaaaaaaaaaaaaaaaa"];
    for t in [
        None,
        Some(tok(r1, L2_DID, GET_MY_PERMISSIONS)),
        Some(tok(r1, PRIMARY_DID, GET_REVEAL_HOLDERS)),
    ] {
        let a = call(
            format!("{}/xrpc/{GET_MY_PERMISSIONS}", e.url("")),
            None,
            t,
            None,
        )
        .await;
        assert_eq!(a.status, 401);
        assert_eq!(a.body["error"], "AuthenticationRequired");
    }
}

/// The `ETag` and `304`, `no-store` on both; `updatedAt` is the stored
/// time, unchanged while the list is, and moves when it changes.
#[crate::testing::cairn_test]
async fn the_etag_answers_304_and_updated_at_moves_only_with_the_list(pool: PgPool) {
    let e = env(&pool).await;
    let l2_id = second_moderation_labeler(&pool).await;
    let rev = team(&pool, l2_id).await;
    let prism = e.issuer(PRISM);
    let get = |inm: Option<String>| {
        let t = tok(&prism, PRIMARY_DID, GET_REVEAL_HOLDERS);
        let url = holders_url(&e.url(""), None);
        async move { call(url, None, Some(t), inm.as_deref()).await }
    };
    let first = get(None).await;
    assert_eq!(first.status, 200);
    assert_eq!(first.cache.as_deref(), Some("no-store"));
    let etag = first.etag.clone().unwrap();
    let again = get(None).await;
    assert_eq!(again.body["updatedAt"], first.body["updatedAt"]);
    assert_eq!(again.etag.as_deref(), Some(etag.as_str()));
    let cached = get(Some(etag.clone())).await;
    assert_eq!(cached.status, 304);
    assert_eq!(cached.etag.as_deref(), Some(etag.as_str()));
    assert_eq!(cached.cache.as_deref(), Some("no-store"));
    assert_eq!(cached.body, Value::Null, "no body");
    assert_eq!(get(Some("\"other\"".into())).await.status, 200);

    // The answer's time is the stored one: moved back an hour, it is served
    // as is while nothing changes.
    sqlx::query("UPDATE reveal_holders SET updated_at = updated_at - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    let back = get(None).await;
    assert_ne!(back.body["updatedAt"], first.body["updatedAt"]);
    assert_eq!(get(None).await.body["updatedAt"], back.body["updatedAt"]);

    // The list changes: a new time, a new tag, the old tag no longer 304.
    sqlx::query(
        "UPDATE member_role SET role_id = $1 WHERE member_did = 'did:plc:modzaaaaaaaaaaaaaaaaaaaa'",
    )
    .bind(rev)
    .execute(&pool)
    .await
    .unwrap();
    let changed = get(Some(etag.clone())).await;
    assert_eq!(changed.status, 200);
    assert_ne!(changed.etag.as_deref(), Some(etag.as_str()));
    assert!(
        changed.body["holders"]
            .as_array()
            .unwrap()
            .contains(&"did:plc:modzaaaaaaaaaaaaaaaaaaaa".into())
    );
    let (b, c) = (
        back.body["updatedAt"].as_str().unwrap(),
        changed.body["updatedAt"].as_str().unwrap(),
    );
    assert!(c > b, "{c} after {b}");
}
