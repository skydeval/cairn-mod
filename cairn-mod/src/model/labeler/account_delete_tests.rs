//! The account-deletion outbox against the PDS stub.

use std::sync::Arc;

use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::clients::http::FetchPolicy;

async fn queue(pool: &PgPool, did: &str, pds: &str, attempts: i32) {
    sqlx::query(
        "INSERT INTO labeler_account_deletion (did, pds_url, attempts, next_attempt_at)
         VALUES ($1, $2, $3, clock_timestamp())",
    )
    .bind(did)
    .bind(pds)
    .bind(attempts)
    .execute(pool)
    .await
    .unwrap();
}

async fn left(pool: &PgPool) -> Vec<(String, i32, bool)> {
    sqlx::query_as(
        "SELECT did, attempts, next_attempt_at > clock_timestamp()
         FROM labeler_account_deletion ORDER BY did",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A trust-link account is deleted and its row cleared; an account already
/// gone (`404 AccountNotFound`) clears too; `403 NotCreatedByThisCairn` is
/// final (dropped); an unreachable PDS is retried later with the attempt
/// counted; a `401` past the cap is dropped.
#[crate::testing::cairn_test]
async fn the_outbox_delivers_retries_and_clears(pool: PgPool) {
    let ctl = crate::stubs::Ctl::new(crate::stubs::pds::initial());
    let (addr, _) = crate::stubs::spawn(
        crate::stubs::pds::router(ctl.clone()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .await;
    let pds = format!("http://{addr}");
    ctl.update(|s| {
        s["accountCtl"] = json!({"trusted": ["did:web:mod.example"]});
        s["accounts"]["did:web:a.example"] = json!({"handle": "a.example", "via": "trusted"});
        s["accounts"]["did:web:b.example"] = json!({"handle": "b.example", "via": "createAccount"});
    });
    queue(&pool, "did:web:a.example", &pds, 0).await;
    queue(&pool, "did:web:b.example", &pds, 0).await;
    queue(&pool, "did:web:c.example", &pds, 0).await;
    queue(&pool, "did:web:d.example", "http://127.0.0.1:1", 2).await;
    let outbox = Outbox {
        pool: pool.clone(),
        http: HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }),
        signer: crate::auth::outbound::ServiceSigner::new(
            "did:web:mod.example",
            Arc::new(crate::auth::key::SigningKey::from_bytes([0x42; 32])),
            Arc::new(crate::clock::SystemClock),
        )
        .into(),
    };
    let p = outbox.pass().await.unwrap();
    assert_eq!((p.done, p.dropped, p.retried), (2, 1, 1));
    let st = ctl.state();
    assert!(
        st["accounts"]["did:web:a.example"].is_null(),
        "deleted at the PDS"
    );
    assert!(
        st["accounts"]["did:web:b.example"].is_object(),
        "not ours: kept"
    );
    let call = ctl
        .log()
        .into_iter()
        .find(|l| l["path"] == "/xrpc/app.nearhorizon.locus.deleteLabelerAccount")
        .unwrap();
    assert_eq!(call["claims"]["lxm"], DELETE_LABELER_ACCOUNT);
    assert_eq!(call["claims"]["aud"], "did:web:127.0.0.1");
    assert!(
        call["claims"]["jti"]
            .as_str()
            .is_some_and(|j| !j.is_empty())
    );
    // Only the unreachable one is left, counted and not yet due.
    assert_eq!(
        left(&pool).await,
        [("did:web:d.example".to_owned(), 3, true)]
    );
    let p = outbox.pass().await.unwrap();
    assert_eq!(p, Pass::default(), "nothing due yet");

    // A token refused every time is dropped at the cap.
    ctl.update(|s| {
        s["accountCtl"]["trustedDelete"] =
            json!({"status": 401, "error": "BadJwtSignature", "message": "no"});
    });
    queue(&pool, "did:web:e.example", &pds, MAX_AUTH_ATTEMPTS - 2).await;
    let p = outbox.pass().await.unwrap();
    assert_eq!(p.retried, 1);
    sqlx::query(
        "UPDATE labeler_account_deletion SET next_attempt_at = clock_timestamp()
         WHERE did = 'did:web:e.example'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let p = outbox.pass().await.unwrap();
    assert_eq!(p.dropped, 1);
    assert_eq!(left(&pool).await.len(), 1, "only the unreachable one");
}
