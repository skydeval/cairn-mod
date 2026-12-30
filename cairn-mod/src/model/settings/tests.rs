use serde_json::json;
use sqlx::PgPool;

use super::*;

const SVC: &str = "did:web:svc";

async fn put(pool: &PgPool, key: &str, value: Value) {
    put_in(pool, crate::model::labeler::PRIMARY, key, value).await;
}

async fn put_in(pool: &PgPool, labeler_id: i64, key: &str, value: Value) {
    upsert(
        pool,
        labeler_id,
        SVC,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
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

/// A stored level's expiry of any size gives a date and never overflows.
#[test]
fn a_strike_expiry_never_leaves_the_calendar() {
    let now = Utc::now();
    let days = |d: i64| chrono::TimeDelta::days(d);
    assert_eq!(strike_expiry(now, 30), now + days(30));
    for d in [MAX_EXPIRY_DAYS, 9_007_199_254_740_991, i64::MAX] {
        assert_eq!(strike_expiry(now, d), now + days(MAX_EXPIRY_DAYS));
    }
    assert_eq!(strike_expiry(now, i64::MIN), now);
    let end = DateTime::<Utc>::MAX_UTC;
    assert_eq!(strike_expiry(end, 1), end);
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
#[crate::testing::cairn_test]
async fn the_typed_readers(pool: PgPool) {
    let mut c = pool.acquire().await.unwrap();
    assert!(protected_tags(&mut c, 1, SVC).await.unwrap().is_empty());
    assert!(
        priority_pair(&mut c, 1, SVC)
            .await
            .unwrap()
            .levels
            .is_empty()
    );
    put(
        &pool,
        PROTECTED_TAGS,
        json!({"vip": {"roles": [ROLE_ADMIN]}, "m": {"moderators": ["did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"]}}),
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
    let tags = protected_tags(&mut c, 1, SVC).await.unwrap();
    assert_eq!(tags["vip"].roles, Some(vec![ROLE_ADMIN.to_owned()]));
    assert_eq!(tags["vip"].moderators, None);
    assert_eq!(
        tags["m"].moderators,
        Some(vec!["did:plc:mzaaaaaaaaaaaaaaaaaaaaaa".to_owned()])
    );
    let pair = priority_pair(&mut c, 1, SVC).await.unwrap();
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
        1,
        SVC,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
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

/// Each moderation labeler has its own instance settings,
/// and an upsert of one labeler's key leaves the other's row as it was.
#[crate::testing::cairn_test]
async fn each_labeler_has_its_own_settings(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    put(
        &pool,
        PROTECTED_TAGS,
        json!({"vip": {"roles": [ROLE_ADMIN]}}),
    )
    .await;
    put_in(
        &pool,
        l2,
        PROTECTED_TAGS,
        json!({"eu": {"moderators": ["did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"]}}),
    )
    .await;
    // The second upsert of the same key on labeler 2 updates its own row.
    put_in(
        &pool,
        l2,
        PROTECTED_TAGS,
        json!({"eu2": {"moderators": ["did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"]}}),
    )
    .await;
    let mut c = pool.acquire().await.unwrap();
    let p: Vec<String> = protected_tags(&mut c, 1, SVC)
        .await
        .unwrap()
        .into_keys()
        .collect();
    let e: Vec<String> = protected_tags(&mut c, l2, SVC)
        .await
        .unwrap()
        .into_keys()
        .collect();
    assert_eq!(p, ["vip"]);
    assert_eq!(e, ["eu2"]);
    let q = ListQuery {
        limit: 50,
        cursor: None,
        scope: None,
        prefix: None,
        keys: Vec::new(),
    };
    let (rows, _) = list(&pool, l2, SVC, "did:plc:adminzaaaaaaaaaaaaaaaaaa", &q)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].value,
        json!({"eu2": {"moderators": ["did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"]}})
    );
    let (rows, _) = list(&pool, 1, SVC, "did:plc:adminzaaaaaaaaaaaaaaaaaa", &q)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].value, json!({"vip": {"roles": [ROLE_ADMIN]}}));
    // A removal on labeler 2 leaves the primary's key.
    let gone = remove(
        &pool,
        l2,
        SVC,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
        Role::Admin,
        &[PROTECTED_TAGS.to_owned()],
        Scope::Instance,
    )
    .await
    .unwrap();
    assert_eq!(gone, 1);
    assert_eq!(protected_tags(&mut c, 1, SVC).await.unwrap().len(), 1);
    assert!(protected_tags(&mut c, l2, SVC).await.unwrap().is_empty());
}
