//! The `acknowledgeAccountSubjects` cascade's reports.

use super::scope::{APPEAL, SPAM, add, closed, on_account, on_message};
use super::*;
use crate::testing::fixtures::{bulk_reports, open_reported_records};
use crate::testing::log_capture::{Statements, measured};

/// An acknowledge or takedown of the account, with the flag.
fn cascading(event: &str, ra: Option<Value>) -> Value {
    let mut b = on_account(event, &Value::Null);
    b["event"]["acknowledgeAccountSubjects"] = true.into();
    match ra {
        Some(ra) => b["reportAction"] = ra,
        None => {
            b.as_object_mut().unwrap().remove("reportAction");
        }
    }
    b
}

async fn note_left_on(pool: &PgPool, id: i64) {
    sqlx::query("UPDATE report SET action_note = 'older' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

/// Every eligible report on the account, its records and its chats closes
/// with the event, an appeal included, and an older note goes. Reports under
/// review stay, and so does another account's.
#[crate::testing::cairn_test]
async fn the_cascade_closes_owned_reports_without_the_note(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let t = e.member(TRIAGE, Role::Triage).await;
    let acct = TestSubject::account(AUTHOR);
    let post = TestSubject::public_post(AUTHOR, "1");
    let mut want = vec![
        add(&pool, &acct, "open", SPAM).await,
        add(&pool, &post, "queued", SPAM).await,
        add(&pool, &post, "open", APPEAL).await,
        add(
            &pool,
            &TestSubject::kryphocron_post(AUTHOR, "3kp"),
            "open",
            SPAM,
        )
        .await,
        on_message(&pool, "c1", "m1", SPAM).await,
    ];
    for id in &want {
        note_left_on(&pool, *id).await;
    }
    for status in ["assigned", "escalated"] {
        add(&pool, &post, status, SPAM).await;
    }
    let other = TestSubject::public_post("did:plc:otherzaaaaaaaaaaaaaaaaaaa", "1");
    add(&pool, &other, "open", SPAM).await;

    // Without the flag, or on the record alone, nothing else closes.
    let plain = json!({"event": ev("modEventAcknowledge", json!({})), "subject": account(AUTHOR)});
    emit(&r, &t, &plain).await.unwrap();
    assert_eq!(closed(&pool).await, Vec::<i64>::new());

    let b = cascading("modEventAcknowledge", None);
    let id = emit(&r, &t, &b).await.unwrap()["id"].as_i64().unwrap();
    want.sort_unstable();
    assert_eq!(closed(&pool).await, want);
    for w in want {
        let rep = rep(&pool, w).await;
        assert_eq!(
            (rep.action_event_ids, rep.action_note),
            (Some(vec![id]), None)
        );
        let (kind, note, meta) = last_activity(&pool, w).await.unwrap();
        assert_eq!((kind.as_str(), note), ("closeActivity", None));
        assert_eq!(
            meta,
            Some(json!({"resolution": "linked", "actionEventId": id}))
        );
    }
}

/// A report that `reportAction` and the cascade both reach is written once
/// and keeps the note; the others have none.
#[crate::testing::cairn_test]
async fn named_reports_keep_the_note(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post(AUTHOR, "1");
    let below = add(&pool, &post, "open", SPAM).await;
    let named = add(&pool, &post, "assigned", SPAM).await;
    let both = add(&pool, &post, "open", SPAM).await;
    let above = add(&pool, &post, "open", SPAM).await;
    let ra = json!({"ids": [named, both], "note": "done", "isAutomated": true});
    let b = cascading("modEventTakedown", Some(ra));
    let id = emit(&r, &m, &b).await.unwrap()["id"].as_i64().unwrap();
    for (report, note) in [
        (below, None),
        (named, Some("done")),
        (both, Some("done")),
        (above, None),
    ] {
        let got = rep(&pool, report).await;
        assert_eq!(got.status, "closed", "{report}");
        assert_eq!(got.action_note.as_deref(), note, "{report}");
        assert_eq!(got.action_event_ids, Some(vec![id]), "{report}");
    }
    let activities: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE is_automated) FROM report_activity",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(activities, (4, 4), "one each, all automated");
    // A bad id stops the cascade with the event.
    let late = add(&pool, &post, "open", SPAM).await;
    let b = cascading("modEventAcknowledge", Some(json!({"ids": [named]})));
    emit(&r, &m, &b).await.unwrap_err();
    assert_eq!(rep(&pool, late).await.status, "open");
}

/// On an Umbrae labeler, or on a conversation, only the subjects are
/// acknowledged.
#[crate::testing::cairn_test]
async fn the_cascade_closes_reports_on_public_accounts_only(pool: PgPool) {
    use crate::model::reports::action::{Step, apply_step};
    use crate::model::subject::Subject;
    let acct = TestSubject::account(AUTHOR);
    let public = add(&pool, &acct, "open", SPAM).await;
    let theirs = add(&pool, &acct, "open", SPAM).await;
    crate::testing::labelers::contract_uniqueness(&pool).await;
    let umbrae = crate::testing::labelers::umbrae_labeler(
        &pool,
        crate::model::labeler::registry::Kind::Moderation,
        "circle",
        "did:web:mod.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await;
    sqlx::query("UPDATE report SET labeler_id = $2 WHERE id = $1")
        .bind(theirs)
        .bind(umbrae)
        .execute(&pool)
        .await
        .unwrap();
    for (subject, labeler, want) in [
        (Subject::convo(AUTHOR, "c1").unwrap(), 1, vec![]),
        (Subject::account(AUTHOR).unwrap(), umbrae, vec![]),
        (Subject::account(AUTHOR).unwrap(), 1, vec![public]),
    ] {
        let mut ev = Event::new(EventType::Acknowledge, subject, TRIAGE);
        ev.labeler_id = labeler;
        ev.acknowledge_account_subjects = true;
        let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
        let w = crate::model::events::write_event(&mut tx, &ev)
            .await
            .unwrap();
        let step = Step {
            cascade: true,
            fired: None,
        };
        let n = apply_step(&mut tx, &ev, w.event_id, step).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(n, want.len());
        assert_eq!(closed(&pool).await, want);
    }
}

/// The report rows follow their batches inside a whole takedown too. The
/// log line has the times: the report rows, the subjects' cascade, and both
/// with the rest.
#[crate::testing::cairn_test]
async fn a_large_cascade_closes_in_batches(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let ids = bulk_reports(&pool, AUTHOR, 5000, true).await;
    open_reported_records(&pool, AUTHOR).await;
    let log = Statements::default();
    let guard = log.install();
    tracing::debug!(event = "test_began");
    emit(&r, &m, &cascading("modEventTakedown", None))
        .await
        .unwrap();
    tracing::debug!(event = "test_ended");
    drop(guard);
    let before = log.between("test_began", "report_rows_started")[0].1;
    let between = log.between("report_rows_written", "account_subjects_started")[0].1;
    let after = log.between("account_subjects_written", "test_ended")[0].1;
    let total = log.between("test_began", "test_ended")[0].1;
    let (statements, rows) = log.between("report_rows_started", "report_rows_written")[0];
    let (events, subjects) = log.between("account_subjects_started", "account_subjects_written")[0];
    measured(&format!(
        "takedown with the cascade, 5000 reports on 5000 open records: report rows \
         {statements} statements {rows:?}, subjects {events} statements {subjects:?}; \
         before {before:?}, between {between:?}, after {after:?}, total {total:?}"
    ));
    assert_eq!(closed(&pool).await, ids);
    assert!(statements <= 100, "{statements}");
    let left = count(
        &pool,
        "SELECT count(*) FROM moderation_subject_status WHERE review_state = 'open'",
    )
    .await;
    assert_eq!(left, 0);
}
