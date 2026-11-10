use serde_json::json;
use sqlx::PgPool;

use super::*;

const SVC: &str = "did:web:svc";

async fn put(pool: &PgPool, key: &str, value: Value) {
    upsert(
        pool,
        SVC,
        "did:plc:admin",
        Role::Admin,
        &Upsert {
            key: key.into(),
            scope: Scope::Instance,
            value,
            description: None,
            manager_role: Some(ROLE_ADMIN.into()),
        },
    )
    .await
    .unwrap();
}

#[test]
fn javascript_truthiness() {
    for (v, t) in [
        (json!(null), false),
        (json!(false), false),
        (json!(0), false),
        (json!(""), false),
        (json!(true), true),
        (json!(2), true),
        (json!("x"), true),
        (json!([]), true),
        (json!({}), true),
    ] {
        assert_eq!(truthy(Some(&v)), t, "{v}");
    }
    assert!(!truthy(None));
    assert_eq!(
        manageable_roles(Role::Moderator),
        [ROLE_MODERATOR, ROLE_TRIAGE]
    );
    assert_eq!(manageable_roles(Role::Admin).len(), 4);
    assert_eq!(Scope::of(Some("weird")), Scope::Instance);
}

/// The readers: protected tags, the policy list and the priority pair, with
/// `resolve` taking own keys only and nulls for an unknown level.
#[sqlx::test]
async fn the_typed_readers(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    assert!(protected_tags(&mut c, SVC).await.unwrap().is_empty());
    assert!(priority_pair(&mut c, SVC).await.unwrap().levels.is_empty());
    put(
        &pool,
        PROTECTED_TAGS,
        json!({"vip": {"roles": [ROLE_ADMIN]}, "m": {"moderators": ["did:plc:m"]}}),
    )
    .await;
    put(
        &pool,
        PRIORITY_LEVELS,
        json!({"high": {"name": "High", "targetResolutionMinutes": 60, "score": 90}}),
    )
    .await;
    put(
        &pool,
        REPORT_PRIORITY_LEVELS,
        json!({"com.atproto.moderation.defs#reasonSpam": "high"}),
    )
    .await;
    let tags = protected_tags(&mut c, SVC).await.unwrap();
    assert_eq!(tags["vip"].roles, Some(vec![ROLE_ADMIN.to_owned()]));
    assert_eq!(tags["vip"].moderators, None);
    assert_eq!(tags["m"].moderators, Some(vec!["did:plc:m".to_owned()]));
    let pair = priority_pair(&mut c, SVC).await.unwrap();
    let l = pair
        .resolve("com.atproto.moderation.defs#reasonSpam")
        .unwrap();
    assert_eq!((l.id.as_str(), l.score, l.target_minutes), ("high", 90, 60));
    assert!(
        pair.resolve("com.atproto.moderation.defs#reasonOther")
            .is_none()
    );
    assert!(pair.resolve("toString").is_none(), "own keys only");
    // A level still mapped cannot be removed by rewriting the levels.
    let e = upsert(
        &pool,
        SVC,
        "did:plc:admin",
        Role::Admin,
        &Upsert {
            key: PRIORITY_LEVELS.into(),
            scope: Scope::Instance,
            value: json!({"low": {"name": "Low", "targetResolutionMinutes": 600, "score": 10}}),
            description: None,
            manager_role: Some(ROLE_ADMIN.into()),
        },
    )
    .await
    .unwrap_err();
    let x = e.to_xrpc();
    assert_eq!(
        x.body().message.as_deref(),
        Some("Unknown priority levels: com.atproto.moderation.defs#reasonSpam -> high")
    );
}
