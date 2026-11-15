//! Queue CRUD.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::xrpc::tests::env;

const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const RUDE: &str = "tools.ozone.report.defs#reasonRude";
const PP: &str = "tools.kryphocron.feed.postPrivate";

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn row(id: i32, name: &str, st: &[&str], coll: Option<&str>, rt: &[&str]) -> QueueRow {
    QueueRow {
        id,
        name: name.into(),
        subject_types: s(st),
        collection: coll.map(str::to_owned),
        report_types: s(rt),
        reporter_tags: Vec::new(),
        account_tags: Vec::new(),
        description: None,
        recommended_policies: Vec::new(),
        recommended_labels: Vec::new(),
        created_by: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        enabled: true,
        strict_access: false,
        deleted_at: None,
    }
}

/// `checkConflict`, case by case.
#[test]
fn conflict_rules() {
    let mut labelled = row(1, "L", &["account"], None, &[RUDE]);
    labelled.recommended_labels = s(&["spam"]);
    let mut tagged = row(2, "T", &["record"], Some(PP), &[SPAM]);
    tagged.account_tags = s(&["vip"]);
    let existing = vec![
        row(3, "Records", &["record"], Some(PP), &[SPAM]),
        labelled,
        tagged,
    ];
    let check =
        |name: &str, st: &[&str], coll: Option<&str>, rt: &[&str], at: &[&str], labels: &[&str]| {
            let (st, rt, at, labels) = (s(st), s(rt), s(at), s(labels));
            check_conflict(
                &Criteria {
                    name,
                    subject_types: &st,
                    collection: coll,
                    report_types: &rt,
                    reporter_tags: &[],
                    account_tags: &at,
                    recommended_labels: &labels,
                },
                &existing,
            )
            .map_err(|e| e.body().message.clone().unwrap_or_default().into_owned())
        };
    // A duplicate live name.
    assert!(check("Records", &["account"], None, &[RUDE], &[], &[]).is_err());
    // A shared recommended label.
    let e = check("New", &["message"], None, &[], &[], &["spam"]).unwrap_err();
    assert!(
        e.contains("Recommended labels already belong to queue L"),
        "{e}"
    );
    // Overlapping untagged criteria.
    assert!(check("New", &["record"], Some(PP), &[SPAM, RUDE], &[], &[]).is_err());
    // Another collection does not overlap an untagged queue.
    assert!(
        check(
            "New",
            &["record"],
            Some("app.bsky.feed.post"),
            &[SPAM],
            &[],
            &[]
        )
        .is_ok()
    );
    // No collection vs a collection: untagged queues need the same one.
    assert!(check("New", &["record"], None, &[SPAM], &[], &[]).is_ok());
    // Tagged vs tagged relaxes the collection test.
    assert!(check("New", &["record"], None, &[SPAM], &["other"], &[]).is_err());
    assert!(
        check(
            "New",
            &["record"],
            Some("app.bsky.feed.post"),
            &[SPAM],
            &["x"],
            &[]
        )
        .is_ok(),
        "both collections set and different"
    );
    // The same tag shape on the same criteria conflicts; tagged vs
    // untagged never does.
    assert!(check("New", &["record"], Some(PP), &[SPAM], &["vip"], &[]).is_err());
    let untagged_only = vec![row(3, "Records", &["record"], Some(PP), &[SPAM])];
    let (st, rt, at) = (s(&["record"]), s(&[SPAM]), s(&["vip"]));
    assert!(
        check_conflict(
            &Criteria {
                name: "New",
                subject_types: &st,
                collection: Some(PP),
                report_types: &rt,
                reporter_tags: &[],
                account_tags: &at,
                recommended_labels: &[],
            },
            &untagged_only
        )
        .is_ok()
    );
}

async fn create(
    e: &crate::xrpc::tests::Env,
    who: &crate::auth::service::tests::Issuer,
    b: Value,
) -> (u16, Value) {
    e.post(CREATE_QUEUE, &b, Some(who)).await
}

/// Roles, the shape checks, the policy check, the answer, and `listQueues`' filters and
/// strict-access listing with `stats: {}`.
#[crate::testing::cairn_test]
async fn create_list_and_roles(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let base = json!({"name": "A", "subjectTypes": ["record"], "collection": PP,
                      "reportTypes": [SPAM]});
    for (who, body, want) in [
        (&t, base.clone(), (401, "AuthenticationRequired")),
        (
            &m,
            json!({"name": "S", "subjectTypes": ["account"], "strictAccess": true}),
            (401, "AuthenticationRequired"),
        ),
        (
            &m,
            json!({"name": "X", "subjectTypes": ["thing"]}),
            (400, "InvalidSubjectType"),
        ),
        (
            &m,
            json!({"name": "X", "subjectTypes": ["account"], "collection": PP}),
            (400, "InvalidCollection"),
        ),
        (
            &m,
            json!({"name": "X", "subjectTypes": ["account"], "recommendedPolicies": ["p"]}),
            (400, "InvalidRecommendedPolicies"),
        ),
        (
            &m,
            json!({"name": "X\u{0}", "subjectTypes": ["account"]}),
            (400, "InvalidRequest"),
        ),
    ] {
        let (s, v) = create(&e, who, body.clone()).await;
        assert_eq!((s, v["error"].as_str()), (want.0, Some(want.1)), "{body}");
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM report_queue")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    let (s, v) = create(&e, &m, base.clone()).await;
    assert_eq!(s, 200, "{v}");
    let q = &v["queue"];
    assert_eq!(q["enabled"], true);
    assert_eq!(q["strictAccess"], false);
    assert_eq!(q["createdBy"], "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(q["stats"]["pendingCount"], 0, "Ozone's placeholder");
    // A collection outside the mode is accepted; chat types too.
    let (s, _) = create(
        &e,
        &m,
        json!({"name": "B", "subjectTypes": ["record", "message"],
               "collection": "app.bsky.feed.post", "reportTypes": [SPAM]}),
    )
    .await;
    assert_eq!(s, 200);
    // Duplicate name and overlap.
    let (s, v) = create(&e, &m, base.clone()).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("ConflictingQueue")));
    let (s, v) = create(
        &e,
        &m,
        json!({"name": "C", "subjectTypes": ["record"], "collection": PP,
               "reportTypes": [SPAM, RUDE]}),
    )
    .await;
    assert_eq!((s, v["error"].as_str()), (400, Some("ConflictingQueue")));
    let (s, v) = create(
        &e,
        &admin,
        json!({"name": "Strict", "subjectTypes": ["account"], "reportTypes": [RUDE],
               "strictAccess": true}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    // listQueues: triage does not see the strict one; admin does.
    let names = |v: &Value| -> Vec<String> {
        v["queues"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| q["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, v) = e.get(LIST_QUEUES, "", Some(&t)).await;
    assert_eq!(names(&v), ["A", "B"]);
    assert_eq!(v["queues"][0]["stats"], json!({}));
    let (_, v) = e.get(LIST_QUEUES, "", Some(&admin)).await;
    assert_eq!(names(&v), ["A", "B", "Strict"]);
    let (_, v) = e
        .get(LIST_QUEUES, "subjectType=message", Some(&admin))
        .await;
    assert_eq!(names(&v), ["B"]);
    let (_, v) = e
        .get(LIST_QUEUES, &format!("collection={PP}"), Some(&admin))
        .await;
    assert_eq!(names(&v), ["A"]);
    let (_, v) = e
        .get(
            LIST_QUEUES,
            &format!("reportTypes={}", RUDE.replace('#', "%23")),
            Some(&admin),
        )
        .await;
    assert_eq!(names(&v), ["Strict"]);
    let (s, v) = e.get(LIST_QUEUES, "collection=not%20nsid", Some(&t)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidRequest")));
    let (_, v) = e.get(LIST_QUEUES, "limit=1", Some(&t)).await;
    assert_eq!(names(&v), ["A"]);
    let c = v["cursor"].as_str().unwrap().to_owned();
    let (_, v) = e
        .get(LIST_QUEUES, &format!("limit=1&cursor={c}"), Some(&t))
        .await;
    assert_eq!(names(&v), ["B"]);
}

/// Two concurrent creates with overlapping criteria: one succeeds, the
/// other is `ConflictingQueue` (the queue-config lock).
#[crate::testing::cairn_test]
async fn concurrent_creates_conflict(pool: PgPool) {
    for _ in 0..5 {
        sqlx::query("DELETE FROM report_queue")
            .execute(&pool)
            .await
            .unwrap();
        let a = NewQueue {
            name: "One".into(),
            subject_types: s(&["account"]),
            report_types: s(&[SPAM]),
            ..NewQueue::default()
        };
        let b = NewQueue {
            name: "Two".into(),
            ..a.clone()
        };
        let (ra, rb) = tokio::join!(
            create_queue_as(
                &pool,
                1,
                &a,
                "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                Role::Moderator
            ),
            create_queue_as(
                &pool,
                1,
                &b,
                "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                Role::Moderator
            )
        );
        assert!(ra.is_ok() != rb.is_ok(), "{ra:?} {rb:?}");
        let err = ra.err().or(rb.err()).unwrap();
        assert_eq!(&*err.body().error, "ConflictingQueue");
    }
}

/// `updateQueue`: at least one field; strict access needs an admin; a
/// missing, deleted or hidden queue is `QueueNotFound`; the conflict check
/// excludes the queue itself.
#[crate::testing::cairn_test]
async fn updating(pool: PgPool) {
    let e = env(&pool).await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let admin = e
        .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
        .await;
    let (_, v) = create(
        &e,
        &m,
        json!({"name": "A", "subjectTypes": ["account"],
                                       "reportTypes": [SPAM]}),
    )
    .await;
    let a = v["queue"]["id"].as_i64().unwrap();
    let (_, v) = create(
        &e,
        &admin,
        json!({"name": "S", "subjectTypes": ["record"],
                                           "reportTypes": [RUDE], "strictAccess": true}),
    )
    .await;
    let strict = v["queue"]["id"].as_i64().unwrap();
    for (who, body, want) in [
        (
            &t,
            json!({"queueId": a, "name": "Z"}),
            (401, "AuthenticationRequired"),
        ),
        (&m, json!({"queueId": a}), (400, "InvalidRequest")),
        (
            &m,
            json!({"queueId": a, "strictAccess": true}),
            (401, "AuthenticationRequired"),
        ),
        (
            &m,
            json!({"queueId": 999, "name": "Z"}),
            (400, "QueueNotFound"),
        ),
        (
            &m,
            json!({"queueId": strict, "name": "Z"}),
            (400, "QueueNotFound"),
        ),
        (
            &m,
            json!({"queueId": a, "name": "S"}),
            (400, "ConflictingQueue"),
        ),
        (
            &m,
            json!({"queueId": a, "recommendedPolicies": ["x"]}),
            (400, "InvalidRecommendedPolicies"),
        ),
    ] {
        let (s, v) = e.post(UPDATE_QUEUE, &body, Some(who)).await;
        assert_eq!((s, v["error"].as_str()), (want.0, Some(want.1)), "{body}");
    }
    // Keeping its own name is no conflict; disable and describe it.
    let (s, v) = e
        .post(
            UPDATE_QUEUE,
            &json!({"queueId": a, "name": "A", "enabled": false, "description": "d"}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["queue"]["enabled"], false);
    assert_eq!(v["queue"]["description"], "d");
    assert_eq!(v["queue"]["subjectTypes"], json!(["account"]));
    let (s, v) = e
        .post(
            UPDATE_QUEUE,
            &json!({"queueId": strict, "strictAccess": false}),
            Some(&admin),
        )
        .await;
    assert_eq!(
        (s, v["queue"]["strictAccess"].as_bool()),
        (200, Some(false))
    );
    sqlx::query("UPDATE report_queue SET deleted_at = clock_timestamp() WHERE id = $1")
        .bind(i32::try_from(a).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let (s, v) = e
        .post(
            UPDATE_QUEUE,
            &json!({"queueId": a, "enabled": true}),
            Some(&m),
        )
        .await;
    assert_eq!((s, v["error"].as_str()), (400, Some("QueueNotFound")));
    // A deleted queue's name can be reused.
    let (s, _) = create(
        &e,
        &m,
        json!({"name": "A", "subjectTypes": ["account"],
                                       "reportTypes": [SPAM]}),
    )
    .await;
    assert_eq!(s, 200);
}

/// With a policy list configured, its keys are
/// accepted on create and update and an unknown key is refused naming it.
#[crate::testing::cairn_test]
async fn recommended_policies_are_policy_list_keys(pool: PgPool) {
    use crate::model::settings::{self, Scope, Upsert};
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    // No list: an empty list is accepted.
    let (s, v) = create(
        &e,
        &m,
        json!({"name": "E", "subjectTypes": ["account"], "recommendedPolicies": []}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    settings::upsert(
        &pool,
        crate::model::labeler::PRIMARY,
        "did:web:mod.example",
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
        Role::Admin,
        &Upsert {
            key: settings::POLICY_LIST.into(),
            scope: Scope::Instance,
            value: json!({"harassment": {"name": "Anti-Harassment", "description": "d"},
                          "spam": {"name": "Spam", "description": "d"}}),
            description: None,
            manager_role: Some(settings::ROLE_ADMIN.into()),
        },
    )
    .await
    .unwrap();
    let (s, v) = create(
        &e,
        &m,
        json!({"name": "K", "subjectTypes": ["record"], "collection": PP,
               "reportTypes": [SPAM], "recommendedPolicies": ["harassment", "spam"]}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let id = v["queue"]["id"]
        .as_i64()
        .or_else(|| v["id"].as_i64())
        .unwrap();
    let (s, v) = create(
        &e,
        &m,
        json!({"name": "U", "subjectTypes": ["record"], "collection": PP,
               "reportTypes": [RUDE], "recommendedPolicies": ["spam", "nope", "Spam"]}),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str(), v["message"].as_str()),
        (
            400,
            Some("InvalidRecommendedPolicies"),
            Some("Unknown recommended policy keys: nope, Spam")
        )
    );
    let (s, _) = e
        .post(
            UPDATE_QUEUE,
            &json!({"queueId": id, "recommendedPolicies": ["spam"]}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200);
    let (s, v) = e
        .post(
            UPDATE_QUEUE,
            &json!({"queueId": id, "recommendedPolicies": ["x"]}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("InvalidRecommendedPolicies"))
    );
}
