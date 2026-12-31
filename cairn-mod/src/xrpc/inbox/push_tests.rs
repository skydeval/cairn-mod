//! A push worker's methods, and what the notification writer queues.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::push::{ACK, CLAIM, GET_PREFERENCE};
use super::seen::Section;
use super::tests::{AUTHOR, MOD, account, post, take_down, write};
use crate::auth::roles::{Grants, Permission, Role};
use crate::auth::service::tests::Issuer;
use crate::model::events::{Event, EventType};
use crate::model::inbox::push::publish;
use crate::model::inbox::store::{NewNotification, insert_notifications};
use crate::model::subject::Subject;
use crate::testing::TestSubject;
use crate::xrpc::tests::{Env, env_with};

const WORKER: &str = "did:plc:pushworkerzaaaaaaaaaaaaa";

/// The app with push on, as `cairn serve` starts it, and a worker.
async fn on(pool: &PgPool) -> (Env, Issuer) {
    let e = env_with(pool, "[inbox]\npush_enabled = true\n").await;
    publish(pool, true).await.unwrap();
    let w = e.member(WORKER, Role::Moderator).await;
    (e, w)
}

async fn claim(e: &Env, w: &Issuer) -> Value {
    let (status, v) = e.post(CLAIM, &json!({}), Some(w)).await;
    assert_eq!(status, 200, "{v}");
    v
}

async fn ack(e: &Env, w: &Issuer, item: &Value) -> Value {
    let items = json!([{"id": item["id"], "leaseToken": item["leaseToken"]}]);
    let (status, v) = e.post(ACK, &json!({"items": items}), Some(w)).await;
    assert_eq!(status, 200, "{v}");
    v["acknowledged"].clone()
}

async fn rows(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Write one notification for `recipient` in labeler `labeler_id`.
async fn notify(pool: &PgPool, labeler_id: i64, key: &str, reason: &'static str, target: Value) {
    let now = crate::xrpc::compat::db_now(pool).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let n = NewNotification {
        labeler_id,
        recipient: AUTHOR,
        reason,
        section: Section::Subjects,
        target,
        source_key: key.to_owned(),
        created_at: now,
    };
    // The same key twice is one notification and one push.
    let written = insert_notifications(&mut c, &[n.clone(), n]).await.unwrap();
    assert_eq!(written, 1);
}

fn action(kind: &str) -> Value {
    json!({
        "$type": "tools.ozone.inbox.defs#subjectRef",
        "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": AUTHOR},
        "actionType": kind,
    })
}

/// Off, nothing is queued, the methods answer `501` and `push` is no
/// capability; turned off again, the queue is emptied.
#[crate::testing::cairn_test]
async fn push_is_off_by_default(pool: PgPool) {
    let e = env_with(&pool, "").await;
    let w = e.member(WORKER, Role::Moderator).await;
    take_down(&pool, 1).await;
    assert_eq!(rows(&pool, "inbox_notification").await, 1);
    assert_eq!(rows(&pool, "inbox_push_outbox").await, 0);
    for (status, v) in [
        e.post(CLAIM, &json!({}), Some(&w)).await,
        e.post(
            ACK,
            &json!({"items": [{"id": 1, "leaseToken": "x"}]}),
            Some(&w),
        )
        .await,
        e.get(
            GET_PREFERENCE,
            &format!("recipientDid={AUTHOR}&category=labels"),
            Some(&w),
        )
        .await,
    ] {
        assert_eq!(
            (status, v["error"].as_str()),
            (501, Some("MethodNotImplemented"))
        );
    }
    let channels = async |e: &Env| {
        e.get("tools.ozone.server.getCapabilities", "", None)
            .await
            .1["notifications"]["channels"]
            .clone()
    };
    assert_eq!(channels(&e).await, json!(["inApp"]));
    let (on, _) = on(&pool).await;
    assert_eq!(channels(&on).await, json!(["inApp", "push"]));
    take_down(&pool, 2).await;
    assert_eq!(rows(&pool, "inbox_push_outbox").await, 1);
    publish(&pool, false).await.unwrap();
    assert_eq!(rows(&pool, "inbox_push_outbox").await, 0);
    take_down(&pool, 3).await;
    assert_eq!(rows(&pool, "inbox_push_outbox").await, 0);
}

/// Who may call: a holder of `inbox.push` alone, before the input is read;
/// unknown keys and parameters are refused.
#[crate::testing::cairn_test]
async fn who_may_collect_and_what_is_refused(pool: PgPool) {
    let (e, w) = on(&pool).await;
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let author = e.issuer(AUTHOR);
    let bad = json!({"nope": 1});
    for nsid in [CLAIM, ACK] {
        assert_eq!(e.post(nsid, &bad, None).await.0, 401);
        assert_eq!(e.post(nsid, &bad, Some(&author)).await.0, 401);
        let (status, v) = e.post(nsid, &bad, Some(&triage)).await;
        assert_eq!(status, 401);
        assert_eq!(v["message"], "Must be a moderator to manage push work");
        assert_eq!(e.post(nsid, &bad, Some(&w)).await.0, 400);
    }
    for who in [None, Some(&author), Some(&triage)] {
        assert_eq!(e.get(GET_PREFERENCE, "nope=1", who).await.0, 401);
    }
    for r in [Role::Admin, Role::Moderator] {
        assert!(Grants::from(r).has(Permission::InboxPush));
    }
    // A role of its own with nothing else.
    sqlx::query(
        "WITH r AS (
             INSERT INTO role (name, rank, permissions, ozone_token, created_at, updated_at,
                               updated_by)
             VALUES ('push', 50, ARRAY['cases.view', 'inbox.push'],
                     'tools.ozone.team.defs#roleTriage', clock_timestamp(), clock_timestamp(),
                     'test') RETURNING id)
         UPDATE member SET instance_role_id = (SELECT id FROM r)
         WHERE did = 'did:plc:triagezaaaaaaaaaaaaaaaaa'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(e.post(CLAIM, &json!({}), Some(&triage)).await.0, 200);

    for body in [
        json!({"limit": 0}),
        json!({"limit": 101}),
        json!({"limit": "5"}),
    ] {
        assert_eq!(e.post(CLAIM, &body, Some(&w)).await.0, 400, "{body}");
    }
    let item = json!({"id": 1, "leaseToken": "x"});
    for body in [
        json!({"items": []}),
        json!({"items": vec![item; 101]}),
        json!({"items": [{"id": 1, "leaseToken": "x".repeat(65)}]}),
        json!({"items": [{"id": 1, "leaseToken": "x", "more": 1}]}),
    ] {
        assert_eq!(e.post(ACK, &body, Some(&w)).await.0, 400);
    }
    let did = format!("recipientDid={AUTHOR}");
    for q in [
        did.clone(),
        "category=labels".to_owned(),
        format!("{did}&category=push"),
        "recipientDid=someone&category=labels".to_owned(),
        format!("{did}&category=labels&more=1"),
        format!("{did}&{did}&category=labels"),
    ] {
        assert_eq!(e.get(GET_PREFERENCE, &q, Some(&w)).await.0, 400, "{q}");
    }
}

/// Each category follows its own preference, when queued and when claimed.
#[crate::testing::cairn_test]
async fn the_preferences_decide(pool: PgPool) {
    let (e, w) = on(&pool).await;
    let cases = [
        ("reportResolved", "none", "reports"),
        ("reportReopened", "none", "reports"),
        ("actionTaken", "labelApplied", "labels"),
        ("actionReversed", "labelRemoved", "labels"),
        ("actionTaken", "recordTakedown", "account"),
        ("standingChanged", "none", "account"),
        ("appealResolved", "none", "account"),
    ];
    let put = async |category: &str, on: bool| {
        super::notifications::put_preferences_as(
            &pool,
            AUTHOR,
            json!({category: on}).to_string().as_bytes(),
        )
        .await
        .unwrap();
        let q = format!("recipientDid={AUTHOR}&category={category}");
        let (_, v) = e.get(GET_PREFERENCE, &q, Some(&w)).await;
        assert_eq!(v, json!({"enabled": on}));
    };
    for (i, (reason, kind, category)) in cases.into_iter().enumerate() {
        // Off when it is made: never queued.
        put(category, false).await;
        notify(&pool, 1, &format!("off-{i}"), reason, action(kind)).await;
        assert_eq!(claim(&e, &w).await["processed"], 0, "{reason} {kind}");
        // On, then off before the claim: suppressed.
        put(category, true).await;
        notify(&pool, 1, &format!("late-{i}"), reason, action(kind)).await;
        put(category, false).await;
        let v = claim(&e, &w).await;
        assert_eq!((&v["processed"], &v["suppressed"]), (&json!(1), &json!(1)));
        put(category, true).await;
        assert_eq!(claim(&e, &w).await["processed"], 0, "suppressed for good");
        notify(&pool, 1, &format!("on-{i}"), reason, action(kind)).await;
        let v = claim(&e, &w).await;
        assert_eq!(v["notifications"][0]["category"], category, "{v}");
        assert_eq!(v["notifications"][0]["reason"], reason);
    }
}

/// A claim's shape and lease: a second claim finds nothing, a lease that ran
/// out is given again under a new token, and only that token acknowledges,
/// as often as asked.
#[crate::testing::cairn_test]
async fn a_claim_is_leased_and_acknowledged(pool: PgPool) {
    let (e, w) = on(&pool).await;
    let mut suspend = Event::new(EventType::Takedown, account(), MOD);
    suspend.duration_in_hours = Some(48);
    suspend.comment = Some("COMMENT-MARKER".into());
    write(&pool, &suspend).await;
    take_down(&pool, 1).await;
    let v = claim(&e, &w).await;
    let items = v["notifications"].as_array().unwrap();
    assert!(!v.to_string().contains("MARKER") && !v.to_string().contains(MOD));
    let suspended = items
        .iter()
        .find(|i| i["target"]["actionType"] == "accountSuspended")
        .unwrap();
    assert_eq!(suspended["suspensionDurationHours"], 48);
    assert_eq!(suspended["recipientDid"], AUTHOR);
    let other = items.iter().find(|i| i["id"] != suspended["id"]).unwrap();
    assert!(other.get("suspensionDurationHours").is_none());
    assert_eq!(claim(&e, &w).await["processed"], 0, "leased");

    // The lease runs out.
    sqlx::query("UPDATE inbox_push_outbox SET lease_until = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(ack(&e, &w, suspended).await, json!([]), "too late");
    let again = claim(&e, &w).await;
    let fresh = again["notifications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == suspended["id"])
        .unwrap();
    assert_ne!(fresh["leaseToken"], suspended["leaseToken"]);
    assert_eq!(ack(&e, &w, suspended).await, json!([]), "the old token");
    for _ in 0..2 {
        assert_eq!(ack(&e, &w, fresh).await, json!([suspended["id"]]));
    }
    let (state, attempts): (String, i32) =
        sqlx::query_as("SELECT state, attempts FROM inbox_push_outbox WHERE notification_id = $1")
            .bind(suspended["id"].as_i64())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((state.as_str(), attempts), ("handed_off", 2));
}

/// Two claims at once share no row.
#[crate::testing::cairn_test]
async fn two_claims_share_nothing(pool: PgPool) {
    let (e, w) = on(&pool).await;
    for i in 0..20 {
        notify(
            &pool,
            1,
            &format!("n{i}"),
            "standingChanged",
            action("none"),
        )
        .await;
    }
    let body = json!({"limit": 15});
    let (a, b) = tokio::join!(
        e.post(CLAIM, &body, Some(&w)),
        e.post(CLAIM, &body, Some(&w))
    );
    let mut ids: Vec<i64> = [a.1, b.1]
        .iter()
        .flat_map(|v| v["notifications"].as_array().unwrap().clone())
        .map(|i| i["id"].as_i64().unwrap())
        .collect();
    let n = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), n, "no row twice");
    assert!(n >= 15);
}

/// Work over an hour old expires; one labeler's worker sees that labeler's
/// rows alone, but clears every labeler's rows over a week old.
#[crate::testing::cairn_test]
async fn old_work_and_other_labelers(pool: PgPool) {
    let (e, w) = on(&pool).await;
    let second = e.second_labeler().await;
    let two = second.state.origin.labeler_id;
    notify(&pool, 1, "old", "standingChanged", action("none")).await;
    sqlx::query("UPDATE inbox_notification SET created_at = created_at - interval '61 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let v = claim(&e, &w).await;
    assert_eq!((&v["processed"], &v["expired"]), (&json!(1), &json!(1)));
    notify(&pool, two, "two", "standingChanged", action("none")).await;
    assert_eq!(claim(&e, &w).await["processed"], 0);
    let (_, v) = second.post(CLAIM, &json!({}), Some(&w)).await;
    assert_eq!(v["processed"], 1, "{v}");
    assert_eq!(ack(&e, &w, &v["notifications"][0]).await, json!([]));
    sqlx::query("UPDATE inbox_push_outbox SET created_at = created_at - interval '8 days'")
        .execute(&pool)
        .await
        .unwrap();
    claim(&e, &w).await;
    assert_eq!(rows(&pool, "inbox_push_outbox").await, 0);
}

/// A notification naming a kryphocron post reaches the inbox and never the
/// queue; one that would name an Umbrae post isn't queued either.
#[crate::testing::cairn_test]
async fn kryphocron_and_umbrae_posts_are_never_queued(pool: PgPool) {
    let (e, w) = on(&pool).await;
    let k = TestSubject::kryphocron_post(AUTHOR, "p").uri().unwrap();
    let subject = Subject::record(&k).unwrap();
    write(&pool, &Event::new(EventType::Takedown, subject, MOD)).await;
    assert_eq!(rows(&pool, "inbox_notification").await, 1);
    assert_eq!(rows(&pool, "inbox_push_outbox").await, 0);
    let space = format!("at:space/{AUTHOR}/tools.umbrae.space/s/{AUTHOR}/tools.umbrae.feed.post/1");
    let named = |uri: &str| {
        let mut t = action("recordTakedown");
        t["subject"] = json!({"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": ""});
        t
    };
    notify(&pool, 1, "space", "actionTaken", named(&space)).await;
    assert_eq!(rows(&pool, "inbox_push_outbox").await, 0);
    let public = post(1).uri().unwrap();
    notify(&pool, 1, "public", "actionTaken", named(&public)).await;
    let v = claim(&e, &w).await;
    assert_eq!(v["notifications"][0]["target"]["subject"]["uri"], public);
    assert_eq!(v["processed"], 1);
}
