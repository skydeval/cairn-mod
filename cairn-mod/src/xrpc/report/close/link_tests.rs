//! `closeReports` with `reportId` and `actionEventId`.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::testing::fixtures::{EventFixture, ReportFixture, TestSubject, bulk_reports};
use crate::xrpc::tests::{Env, env};

const DID: &str = "did:plc:linkzaaaaaaaaaaaaaaaaaaa";
const RUDE: &str = "tools.ozone.report.defs#reasonRude";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
const BAD_EVENT: &str =
    "actionEventId must reference a report-closing event on the subject or its owning account";

async fn close(e: &Env, t: &Issuer, body: Value) -> (u16, Value) {
    e.post(CLOSE_REPORTS, &body, Some(t)).await
}

fn ids(v: &Value) -> Vec<i64> {
    v["reportIds"]
        .as_array()
        .unwrap_or_else(|| panic!("{v}"))
        .iter()
        .map(|i| i.as_i64().unwrap())
        .collect()
}

async fn triage(e: &Env) -> Issuer {
    e.member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await
}

/// Put report `r` on message `m` of conversation `c`.
pub(crate) async fn on_message(pool: &PgPool, r: i64, c: &str, m: &str) {
    sqlx::query("UPDATE report SET convo_id = $2, subject_message_id = $3 WHERE id = $1")
        .bind(r)
        .bind(c)
        .bind(m)
        .execute(pool)
        .await
        .unwrap();
}

/// Put event `ev` on message `m` of conversation `c`.
pub(crate) async fn event_on_message(pool: &PgPool, ev: i64, c: &str, m: &str) {
    sqlx::query(
        "UPDATE moderation_event SET subject_type = 'message', subject_record_path = $3,
                subject_convo_id = $2, subject_message_id = $3 WHERE id = $1",
    )
    .bind(ev)
    .bind(c)
    .bind(m)
    .execute(pool)
    .await
    .unwrap();
}

/// `reportId` closes a report under review and of another type; an excluded
/// type wins over it; one that is elsewhere, closed or missing is no error
/// and is not in the answer.
#[crate::testing::cairn_test]
async fn report_id_overrides_review_but_not_exclusion(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let acct = TestSubject::account(DID);
    let add = |status: &'static str| ReportFixture::new(&acct).status(status);
    let (assigned, _) = add("assigned").reason(RUDE).insert(&pool).await;
    let (other, _) = add("assigned").insert(&pool).await;
    let (closed, _) = add("closed").insert(&pool).await;
    let (post, _) = ReportFixture::new(&TestSubject::public_post(DID, "1"))
        .insert(&pool)
        .await;
    let (_, v) = close(
        &e,
        &t,
        json!({"subject": DID, "reportId": assigned, "excludedReportTypes": [RUDE]}),
    )
    .await;
    assert_eq!(ids(&v), Vec::<i64>::new(), "excluded");
    let (_, v) = close(
        &e,
        &t,
        json!({"subject": DID, "reportId": assigned, "reportTypes": [APPEAL]}),
    )
    .await;
    assert_eq!(ids(&v), vec![assigned]);
    for id in [post, closed, other + 1000] {
        let (s, v) = close(&e, &t, json!({"subject": DID, "reportId": id})).await;
        assert_eq!((s, ids(&v)), (200, Vec::new()), "{id}");
    }
    for (body, want) in [
        (
            json!({"subject": DID, "reportId": 0}),
            "reportId must be at least 1",
        ),
        (
            json!({"subject": DID, "actionEventId": 0}),
            "actionEventId must be at least 1",
        ),
        (
            json!({"subject": DID, "$type": "x", "reportID": other}),
            "Input: unknown field reportID",
        ),
        (
            json!({"subject": DID, "at://did:plc:x/y/z": 1}),
            "Input: unknown field ?",
        ),
    ] {
        let (s, v) = close(&e, &t, body.clone()).await;
        assert_eq!((s, v["message"].as_str()), (400, Some(want)), "{body}");
    }
}

/// Which event `closeReports` links: a closing one of this labeler on the
/// account, or on the exact subject; and what the link writes.
#[crate::testing::cairn_test]
async fn the_event_must_fit_the_subject(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let acct = TestSubject::account(DID);
    let post = TestSubject::public_post(DID, "1");
    let uri = post.uri().unwrap();
    let second = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let ev = |action: &str, s: &TestSubject| EventFixture::new(action, s);
    let account_ack = ev("modEventAcknowledge", &acct).insert(&pool).await;
    let post_comment = ev("modEventComment", &post).insert(&pool).await;
    let other_post = ev("modEventTakedown", &TestSubject::public_post(DID, "2"))
        .insert(&pool)
        .await;
    let stranger = ev(
        "modEventTakedown",
        &TestSubject::account("did:plc:elsezaaaaaaaaaaaaaaaaaaa"),
    )
    .insert(&pool)
    .await;
    let foreign = ev("modEventTakedown", &acct)
        .labeler(second)
        .insert(&pool)
        .await;
    let mut refused = vec![other_post, stranger, foreign, 999_999];
    for a in [
        "modEventEmail",
        "modEventEscalate",
        "scheduleTakedownEvent",
        "modEventMute",
    ] {
        refused.push(ev(a, &acct).insert(&pool).await);
    }
    let (id, _) = ReportFixture::new(&post).reason(APPEAL).insert(&pool).await;
    for bad in refused {
        let (s, v) = close(&e, &t, json!({"subject": uri, "actionEventId": bad})).await;
        assert_eq!((s, v["message"].as_str()), (400, Some(BAD_EVENT)), "{bad}");
    }
    // A record's event is not the account's, and not one for all it owns.
    for body in [
        json!({"subject": DID, "actionEventId": post_comment}),
        json!({"subject": DID, "includeAllOwned": true, "actionEventId": post_comment}),
    ] {
        assert_eq!(close(&e, &t, body.clone()).await.0, 400, "{body}");
    }
    let (_, v) = close(
        &e,
        &t,
        json!({"subject": uri, "actionEventId": post_comment, "meta": {"k": 1}}),
    )
    .await;
    assert_eq!(ids(&v), vec![id]);
    let (linked, meta, note): (Vec<i64>, Value, Option<String>) = sqlx::query_as(
        "SELECT r.action_event_ids, a.meta, r.action_note FROM report r
         JOIN report_activity a ON a.report_id = r.id WHERE r.id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(linked, vec![post_comment]);
    assert_eq!(note, None);
    assert_eq!(
        meta,
        json!({"k": 1, "resolution": "linked", "actionEventId": post_comment}),
        "linked, so no appealOutcome"
    );
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let body = json!({"subject": DID, "includeAllOwned": true, "actionEventId": account_ack});
    assert_eq!(ids(&close(&e, &t, body).await.1), vec![id]);
}

/// The same message id in two conversations: the report or the event says
/// which one, and they must agree.
#[crate::testing::cairn_test]
async fn a_message_stays_in_its_conversation(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let acct = TestSubject::account(DID);
    let uri = format!("at://{DID}/chat.bsky.convo.message/m1");
    let mut reports = Vec::new();
    for convo in ["c1", "c2", "c1", "c2"] {
        let (id, _) = ReportFixture::new(&acct).insert(&pool).await;
        on_message(&pool, id, convo, "m1").await;
        reports.push(id);
    }
    let (elsewhere, _) = ReportFixture::new(&acct).insert(&pool).await;
    let event = EventFixture::new("modEventAcknowledge", &acct)
        .insert(&pool)
        .await;
    event_on_message(&pool, event, "c2", "m1").await;
    let (s, v) = close(&e, &t, json!({"subject": uri, "reportId": elsewhere})).await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("reportId must match the message subject"))
    );
    let both = json!({"subject": uri, "reportId": reports[0], "actionEventId": event});
    let (s, v) = close(&e, &t, both).await;
    assert_eq!(
        (s, v["message"].as_str()),
        (
            400,
            Some("reportId and actionEventId must target the same message")
        )
    );
    let (_, v) = close(&e, &t, json!({"subject": uri, "reportId": reports[0]})).await;
    assert_eq!(ids(&v), vec![reports[0], reports[2]], "c1 only");
    let (_, v) = close(&e, &t, json!({"subject": uri, "actionEventId": event})).await;
    assert_eq!(ids(&v), vec![reports[1], reports[3]], "c2 only");
}

/// A failure in the second batch leaves the first closed and linked, and an
/// event that is already the last link is not added again.
#[crate::testing::cairn_test]
async fn a_failed_batch_leaves_the_earlier_ones(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let all = bulk_reports(&pool, DID, 600, true).await;
    let event = EventFixture::new("modEventAcknowledge", &TestSubject::account(DID))
        .insert(&pool)
        .await;
    sqlx::query("UPDATE report SET action_event_ids = ARRAY[$2] WHERE id = $1")
        .bind(all[0])
        .bind(event)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!(
        "CREATE FUNCTION test_fail() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN IF NEW.report_id = {} THEN RAISE EXCEPTION 'injected'; END IF;
         RETURN NEW; END $$",
        all[550]
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER test_fail BEFORE INSERT ON report_activity
         FOR EACH ROW EXECUTE FUNCTION test_fail()",
    )
    .execute(&pool)
    .await
    .unwrap();
    let body = json!({"subject": DID, "includeAllOwned": true, "actionEventId": event});
    assert_eq!(close(&e, &t, body.clone()).await.0, 500);
    let linked = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM report WHERE status = 'closed' AND action_event_ids = ARRAY[$1]",
        )
        .bind(event)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(linked().await, 500);
    sqlx::query("DROP TRIGGER test_fail ON report_activity")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(ids(&close(&e, &t, body).await.1), all[500..].to_vec());
    assert_eq!(linked().await, 600, "each linked once");
}

/// A note that names an Umbrae post is refused before anything closes; an
/// Umbrae labeler's own notes may.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_note_with_an_umbrae_uri_is_refused(pool: PgPool) {
    let e = env(&pool).await;
    let t = triage(&e).await;
    let (id, _) = ReportFixture::new(&TestSubject::account(DID))
        .insert(&pool)
        .await;
    let note = format!("see at://{DID}/space/tools.umbrae.post/3kg/{DID}/tools.umbrae.post/3kp");
    let (s, v) = close(&e, &t, json!({"subject": DID, "internalNote": note})).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("UmbraePostUriInText")));
    assert!(!v.to_string().contains("3kp"), "{v}");
    let (s, v) = close(&e, &t, json!({"subject": DID, "internalNote": "a\u{0}"})).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidRequest")));
    let umbrae = crate::testing::labelers::umbrae_labeler(
        &pool,
        crate::model::labeler::registry::Kind::Moderation,
        "circle",
        "did:web:mod.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await;
    sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
        .bind(id)
        .bind(umbrae)
        .execute(&pool)
        .await
        .unwrap();
    let body = json!({"subject": DID, "internalNote": note});
    let req = parse_request(body.to_string().as_bytes()).unwrap();
    let closed = close_reports_as(&pool, umbrae, &req, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    assert_eq!(closed, vec![id]);
}
