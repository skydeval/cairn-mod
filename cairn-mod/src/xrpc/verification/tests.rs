//! The wire: grants and revocations from two moderation labelers' origins
//! into the one table, each recorded on its acting labeler; the
//! permission; the listing on every origin; `getConfig.verifierDid`.

use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::testing::Reply;
use crate::testing::identity::Identity;
use crate::verification::tests::{Fixed, config, doc, pds};
use crate::xrpc::tests::env_with;

async fn serve(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn call(
    addr: SocketAddr,
    aud: &str,
    nsid: &str,
    who: &Issuer,
    body: Option<&Value>,
    query: &str,
) -> (u16, Value) {
    let token = who.token(|_, c| {
        c.aud = aud.to_owned();
        c.lxm = nsid.into();
    });
    let client = reqwest::Client::new();
    let req = match body {
        Some(b) => client.post(format!("http://{addr}/xrpc/{nsid}")).json(b),
        None => client.get(format!("http://{addr}/xrpc/{nsid}?{query}")),
    };
    let r = req.bearer_auth(token).send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

fn grant_body(subject: &str, handle: &str) -> Value {
    json!({"verifications": [{"subject": subject, "handle": handle, "displayName": "Someone"}]})
}

async fn audits(pool: &PgPool, labeler: i64) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM config_change WHERE kind LIKE 'verification_%' AND labeler_id = $1",
    )
    .bind(labeler)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// From two moderation labelers' origins into the one table: each grant and
/// revocation names its origin's labeler (`acted_via`, its audit chain);
/// a member without `verification.manage` there is refused with nothing
/// written; every origin lists the same rows; `getConfig` names the
/// verifier on every origin.
#[crate::testing::cairn_test]
async fn every_origin_grants_into_the_one_table(pool: PgPool) {
    let verifier_did = crate::testing::plc("wireverifier");
    let extra = format!(
        "[verification]\ndid = \"{verifier_did}\"\nlogin_url = \"https://login.example\"\n"
    );
    let e = env_with(&pool, &extra).await;
    let second = e.second_labeler().await;
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    a.update(|s| {
        s["accounts"][verifier_did.as_str()] =
            json!({"handle": "verifier.test", "password": "app-pass"});
    });
    id.answer(
        &verifier_did,
        [Reply::json(200, &doc(&verifier_did, Some(&a_url)))],
    );
    let v = crate::verification::tests::verifier(
        &pool,
        &id,
        config(&verifier_did, &a_url),
        None,
        Some("app-pass"),
        Arc::new(Fixed::default()),
    );
    let profiles: Arc<dyn Profiles> = Arc::new(Fixed::default());
    let route = |app: &AppState| VerificationRoute {
        app: app.clone(),
        verifier: Live::file(v.clone()),
        profiles: profiles.clone(),
    };
    let one = serve(super::super::router(e.state.clone()).merge(routes(route(&e.state)))).await;
    let two =
        serve(super::super::router(second.state.clone()).merge(routes(route(&second.state)))).await;
    let (aud1, aud2) = (e.state.origin.did.clone(), second.state.origin.did.clone());
    let lid2 = second.state.origin.labeler_id;

    let verifier = e
        .member("did:plc:wireverifiermemberzaaaaa", Role::Verifier)
        .await;
    let moderator = e
        .member("did:plc:wiremoderatorzaaaaaaaaaa", Role::Moderator)
        .await;

    // The moderator holds no verification.manage: 401, nothing written.
    let s1 = crate::testing::plc("wiresubject1");
    let (st, body) = call(
        one,
        &aud1,
        GRANT,
        &moderator,
        Some(&grant_body(&s1, "one.test")),
        "",
    )
    .await;
    assert_eq!(st, 401, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("verification.manage"),
        "{body}"
    );
    assert_eq!(audits(&pool, 1).await, 0);

    // Granted from each origin.
    let (st, body) = call(
        one,
        &aud1,
        GRANT,
        &verifier,
        Some(&grant_body(&s1, "one.test")),
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["failedVerifications"], json!([]));
    let view = &body["verifications"][0];
    assert_eq!(view["$type"], VIEW);
    assert_eq!(view["issuer"], verifier_did);
    assert_eq!(view["subject"], s1);
    assert!(
        view["subjectRepo"]["$type"]
            .as_str()
            .unwrap()
            .contains("repoView"),
        "{view}"
    );
    let u1 = view["uri"].as_str().unwrap().to_owned();
    let s2 = crate::testing::plc("wiresubject2");
    let (st, body) = call(
        two,
        &aud2,
        GRANT,
        &verifier,
        Some(&grant_body(&s2, "two.test")),
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    let u2 = body["verifications"][0]["uri"].as_str().unwrap().to_owned();
    let row1 = store::by_uri(&pool, &u1).await.unwrap().unwrap();
    let row2 = store::by_uri(&pool, &u2).await.unwrap().unwrap();
    assert_eq!(row1.acted_via, Some(1));
    assert_eq!(row2.acted_via, Some(lid2));
    assert_eq!(
        row1.granted_by.as_deref(),
        Some("did:plc:wireverifiermemberzaaaaa")
    );
    assert_eq!((audits(&pool, 1).await, audits(&pool, lid2).await), (1, 1));

    // A revocation through the second origin of a grant made through the
    // first: allowed, recorded on the second.
    let (st, body) = call(
        two,
        &aud2,
        REVOKE,
        &verifier,
        Some(&json!({"uris": [u1], "revokeReason": "no longer"})),
        "",
    )
    .await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["revokedVerifications"], json!([u1]));
    let row1 = store::by_uri(&pool, &u1).await.unwrap().unwrap();
    assert_eq!(row1.acted_via, Some(lid2));
    assert!(row1.revoked_at.is_some());
    assert_eq!(audits(&pool, lid2).await, 2);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());

    // Every origin lists the same rows; the moderator may read them.
    let (st, l1) = call(one, &aud1, LIST, &moderator, None, "sortDirection=asc").await;
    assert_eq!(st, 200, "{l1}");
    let (_, l2) = call(two, &aud2, LIST, &moderator, None, "sortDirection=asc").await;
    let uris = |l: &Value| -> Vec<String> {
        l["verifications"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["uri"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(uris(&l1), uris(&l2));
    assert_eq!(uris(&l1).len(), 2);
    let (_, revoked) = call(one, &aud1, LIST, &moderator, None, "isRevoked=true").await;
    assert_eq!(uris(&revoked), vec![u1.clone()]);
    // One a page: the cursor reaches the second.
    let (_, p1) = call(
        one,
        &aud1,
        LIST,
        &moderator,
        None,
        "limit=1&sortDirection=asc",
    )
    .await;
    let cursor = p1["cursor"].as_str().unwrap().to_owned();
    let q = format!("limit=1&sortDirection=asc&cursor={}", urlencode(&cursor));
    let (_, p2) = call(one, &aud1, LIST, &moderator, None, &q).await;
    assert_eq!(uris(&p2).len(), 1);
    assert_ne!(uris(&p1), uris(&p2));

    // getConfig names the verifier on both origins.
    for (addr, aud) in [(one, &aud1), (two, &aud2)] {
        let (st, c) = call(
            addr,
            aud,
            crate::xrpc::server::GET_CONFIG,
            &verifier,
            None,
            "",
        )
        .await;
        assert_eq!(st, 200, "{c}");
        assert_eq!(c["verifierDid"], verifier_did);
    }
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Without `[verification]`: grants are `400 InvalidRequest` "Verifier not
/// configured", the listing still serves the table, and `getConfig` names
/// no verifier.
#[crate::testing::cairn_test]
async fn without_a_verifier_the_table_is_still_listed(pool: PgPool) {
    let e = env_with(&pool, "").await;
    let r = VerificationRoute {
        app: e.state.clone(),
        verifier: Live::none(),
        profiles: Arc::new(Fixed::default()),
    };
    let addr = serve(super::super::router(e.state.clone()).merge(routes(r))).await;
    let aud = e.state.origin.did.clone();
    let admin = e
        .member("did:plc:noverifieradminzaaaaaaaa", Role::Admin)
        .await;
    let (st, body) = call(
        addr,
        &aud,
        GRANT,
        &admin,
        Some(&grant_body("did:plc:szaaaaaaaaaaaaaaaaaaaaaa", "s.test")),
        "",
    )
    .await;
    assert_eq!(st, 400, "{body}");
    assert_eq!(body["message"], "Verifier not configured");
    let f = crate::verification::record::Fields {
        subject: "did:plc:szaaaaaaaaaaaaaaaaaaaaaa".into(),
        handle: "s.test".into(),
        display_name: "S".into(),
        created_at: "2026-11-23T00:00:00.000Z".into(),
        badge: None,
    };
    let uri = "at://did:plc:importedissuerzaaaaaaaaa/app.bsky.graph.verification/3kabcdefghij2";
    store::insert_indexed(
        &pool,
        uri,
        "bafyreia",
        "did:plc:importedissuerzaaaaaaaaa",
        &f,
    )
    .await
    .unwrap();
    let (st, l) = call(addr, &aud, LIST, &admin, None, "").await;
    assert_eq!(st, 200, "{l}");
    assert_eq!(l["verifications"][0]["uri"], uri);
    let (_, c) = call(
        addr,
        &aud,
        crate::xrpc::server::GET_CONFIG,
        &admin,
        None,
        "",
    )
    .await;
    assert!(c.get("verifierDid").is_none(), "{c}");
}

#[test]
fn cursors_read_both_forms() {
    let (c, u) = parse_cursor("2026-11-23T00:00:00.000Z::at://x/y/z").unwrap();
    assert_eq!(
        (c.as_str(), u.as_str()),
        ("2026-11-23T00:00:00.000Z", "at://x/y/z")
    );
    // Ozone's: epoch milliseconds.
    let (c, _) = parse_cursor("1763856000000::at://x/y/z").unwrap();
    assert_eq!(c, "2025-11-23T00:00:00.000Z");
    for bad in ["", "nope", "::at://x", "1::"] {
        assert!(parse_cursor(bad).is_err(), "{bad}");
    }
}
