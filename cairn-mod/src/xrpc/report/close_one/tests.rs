//! `closeReport`.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::testing::fixtures::{EventFixture, ReportFixture, TestSubject};
use crate::xrpc::report::close::link_tests::{event_on_message, on_message};
use crate::xrpc::tests::{Env, env};

const DID: &str = "did:plc:onezaaaaaaaaaaaaaaaaaaaa";

async fn close(e: &Env, t: &Issuer, body: Value) -> (u16, Value) {
    e.post(CLOSE_REPORT, &body, Some(t)).await
}

async fn triage(e: &Env) -> Issuer {
    e.member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await
}

async fn status(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

pub(crate) async fn strict_queue(pool: &PgPool) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, report_types, recommended_policies, recommended_labels,
              created_by, created_at, updated_at, enabled, strict_access)
         VALUES ('Strict', '{account}', '{}', '{}', '{}', 'did:plc:a', clock_timestamp(),
                 clock_timestamp(), true, true)
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// One close: the answer, the activity, the link once, the reporter's
/// notice; reviews need the override.
#[crate::testing::cairn_test]
async fn a_close_links_and_notifies(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let post = TestSubject::public_post(DID, "1");
    let event = EventFixture::new("modEventTakedown", &post)
        .insert(&pool)
        .await;
    let (id, _) = ReportFixture::new(&post)
        .status("assigned")
        .insert(&pool)
        .await;
    sqlx::query(
        "UPDATE report SET action_event_ids = ARRAY[$2], action_note = 'old' WHERE id = $1",
    )
    .bind(id)
    .bind(event)
    .execute(&pool)
    .await
    .unwrap();
    let mut body = json!({"reportId": id, "actionEventId": event, "internalNote": "n",
                          "isAutomated": true, "meta": {"k": 1, "resolution": "x"}});
    let (s, v) = close(&e, &t, body.clone()).await;
    assert_eq!((s, &v), (200, &json!({"closed": false})), "assigned");
    body["overrideActiveReview"] = true.into();
    let (s, v) = close(&e, &t, body.clone()).await;
    assert_eq!((s, &v), (200, &json!({"closed": true})));
    let (linked, note, meta, internal, auto): (Vec<i64>, Option<String>, Value, String, bool) =
        sqlx::query_as(
            "SELECT r.action_event_ids, r.action_note, a.meta, a.internal_note, a.is_automated
             FROM report r JOIN report_activity a ON a.report_id = r.id WHERE r.id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(linked, vec![event], "already last: not added again");
    assert_eq!(note.as_deref(), Some("old"), "the reporter's note stays");
    assert_eq!(
        meta,
        json!({"k": 1, "resolution": "linked", "actionEventId": event})
    );
    assert_eq!((internal.as_str(), auto), ("n", true));
    let notices: Vec<String> =
        sqlx::query_scalar("SELECT reason FROM inbox_notification ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(notices, ["reportResolved"]);
    let (_, v) = close(&e, &t, body).await;
    assert_eq!(v, json!({"closed": false}), "already closed");
    // An escalated and a claimed one are under review too.
    let (escalated, _) = ReportFixture::new(&post)
        .status("escalated")
        .insert(&pool)
        .await;
    let (claimed, _) = ReportFixture::new(&post).insert(&pool).await;
    sqlx::query(
        "INSERT INTO moderator_assignment (did, report_id, start_at)
         VALUES ('did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', $1, clock_timestamp())",
    )
    .bind(claimed)
    .execute(&pool)
    .await
    .unwrap();
    for id in [escalated, claimed] {
        let (_, v) = close(&e, &t, json!({"reportId": id})).await;
        assert_eq!(v, json!({"closed": false}), "{id}");
    }
    let (s, v) = close(&e, &t, json!({"reportId": claimed, "override": true})).await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("Input: unknown field override"))
    );
}

/// Which event `closeReport` links: a public action or a reversal, on the
/// report's subject or its account; every other gets one answer.
#[crate::testing::cairn_test]
async fn the_event_must_fit_the_report(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let acct = TestSubject::account(DID);
    let post = TestSubject::public_post(DID, "1");
    let second = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let ev = |a: &str, s: &TestSubject| EventFixture::new(a, s);
    let report = || ReportFixture::new(&post);
    let (id, _) = report().insert(&pool).await;
    let message = ev("modEventReverseTakedown", &acct).insert(&pool).await;
    event_on_message(&pool, message, "c1", "m1").await;
    let mut bad = vec![
        message,
        999_999,
        ev("modEventAcknowledge", &post).insert(&pool).await,
        ev("modEventComment", &acct).insert(&pool).await,
        ev("modEventLabel", &post).insert(&pool).await,
        ev("modEventTakedown", &TestSubject::public_post(DID, "2"))
            .insert(&pool)
            .await,
        ev("modEventTakedown", &acct)
            .labeler(second)
            .insert(&pool)
            .await,
    ];
    bad.push(
        ev(
            "modEventTakedown",
            &TestSubject::account("did:plc:elsezaaaaaaaaaaaaaaaaaaa"),
        )
        .insert(&pool)
        .await,
    );
    let mut answers = std::collections::BTreeSet::new();
    for b in bad {
        let (s, v) = close(&e, &t, json!({"reportId": id, "actionEventId": b})).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (400, Some("InvalidActionEvent")),
            "{b}"
        );
        answers.insert(v.to_string());
    }
    assert_eq!(answers.len(), 1, "one text for every reason: {answers:?}");
    assert_eq!(status(&pool, id).await, "open");
    // A reversal on the very message reported is refused as well.
    let (chat, chat_ev) = ReportFixture::new(&acct).insert(&pool).await;
    on_message(&pool, chat, "c1", "m1").await;
    event_on_message(&pool, chat_ev, "c1", "m1").await;
    let (s, _) = close(&e, &t, json!({"reportId": chat, "actionEventId": message})).await;
    assert_eq!(s, 400);
    for (action, s) in [
        ("modEventTakedown", &post),
        ("modEventReverseTakedown", &post),
        ("modEventEmail", &acct),
        ("modEventTakedown", &acct),
    ] {
        let (id, _) = report().insert(&pool).await;
        let event = ev(action, s).cid("bafyother").insert(&pool).await;
        let (_, v) = close(&e, &t, json!({"reportId": id, "actionEventId": event})).await;
        assert_eq!(v, json!({"closed": true}), "{action}");
    }
}

/// A closed report answers `false` before a bad event is noticed.
#[crate::testing::cairn_test]
async fn closed_answers_false_before_the_event_check(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let acct = TestSubject::account(DID);
    for status in ["closed", "escalated"] {
        let (id, _) = ReportFixture::new(&acct).status(status).insert(&pool).await;
        let (s, v) = close(&e, &t, json!({"reportId": id, "actionEventId": 999_999})).await;
        assert_eq!((s, v), (200, json!({"closed": false})), "{status}");
    }
}

/// A report in a strict queue, another labeler's and a missing one get the
/// same answer, also when the report moves into the queue while the close
/// waits for it. A member of the queue closes it.
#[crate::testing::cairn_test]
async fn close_report_answers_not_found_without_queue_access(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let acct = TestSubject::account(DID);
    let queue = strict_queue(&pool).await;
    let (hidden, _) = ReportFixture::new(&acct)
        .status("queued")
        .queue(queue)
        .insert(&pool)
        .await;
    let second = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let (foreign, _) = ReportFixture::new(&acct).insert(&pool).await;
    sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
        .bind(foreign)
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    for id in [hidden, foreign, 999_999] {
        let (s, v) = close(&e, &t, json!({"reportId": id, "actionEventId": 1})).await;
        assert_eq!(s, 400);
        assert_eq!(
            v,
            json!({"error": "ReportNotFound", "message": format!("Report {id} not found")})
        );
    }
    let (moving, _) = ReportFixture::new(&acct).insert(&pool).await;
    let mut tx = crate::db::begin(&pool).await.unwrap();
    sqlx::query("UPDATE report SET queue_id = $2, status = 'queued' WHERE id = $1")
        .bind(moving)
        .bind(queue)
        .execute(&mut *tx)
        .await
        .unwrap();
    let mover = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        tx.commit().await.unwrap();
    };
    let ((s, v), ()) = tokio::join!(close(&e, &t, json!({"reportId": moving})), mover);
    assert_eq!((s, v["error"].as_str()), (400, Some("ReportNotFound")));
    assert_eq!(status(&pool, moving).await, "queued");
    sqlx::query(
        "INSERT INTO moderator_assignment (did, queue_id, start_at)
         VALUES ('did:plc:triagezaaaaaaaaaaaaaaaaa', $1, clock_timestamp())",
    )
    .bind(queue)
    .execute(&pool)
    .await
    .unwrap();
    let (_, v) = close(&e, &t, json!({"reportId": hidden})).await;
    assert_eq!(v, json!({"closed": true}));
}

/// Two closes at once: one of them closes it.
#[crate::testing::cairn_test]
async fn two_closers_one_true(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let (id, _) = ReportFixture::new(&TestSubject::account(DID))
        .insert(&pool)
        .await;
    let body = json!({"reportId": id});
    let (a, b) = tokio::join!(close(&e, &t, body.clone()), close(&e, &t, body.clone()));
    let mut got = [a.1["closed"].as_bool(), b.1["closed"].as_bool()];
    got.sort_unstable();
    assert_eq!(got, [Some(false), Some(true)]);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM report_activity")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
}

/// The note is checked where the report closes.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_note_with_an_umbrae_uri_is_refused(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let (id, _) = ReportFixture::new(&TestSubject::account(DID))
        .insert(&pool)
        .await;
    let note = format!("at://{DID}/space/tools.umbrae.post/3kg/{DID}/tools.umbrae.post/3kp");
    let (s, v) = close(&e, &t, json!({"reportId": id, "internalNote": note})).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("UmbraePostUriInText")));
    assert_eq!(status(&pool, id).await, "open");
}
