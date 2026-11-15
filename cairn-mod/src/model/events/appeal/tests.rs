//! The appeal cases against the intake's fakes, and the account cascade.

use std::time::Duration;

use serde_json::Value;
use sqlx::PgPool;
use tokio::time::Instant;

use super::*;
use crate::config::Mode;
use crate::intake::Report;
use crate::intake::tests::{
    AUTHOR, FakeIntake, cid_of, e5_version, intake, priv_uri, report, scoped, value,
};
use crate::model::scope::Path;
use crate::model::subject::POST_PRIVATE;

const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";

fn post(rkey: &str) -> String {
    format!("at://{AUTHOR}/{POST_PRIVATE}/{rkey}")
}

fn appeal_of(subject: Subject) -> Report {
    Report {
        subject,
        reason_type: APPEAL.to_owned(),
        created_by: AUTHOR.to_owned(),
        path: Path::CreateReport { appeal: true },
        ..report(&priv_uri(), None)
    }
}

fn record_appeal(uri: &str) -> Report {
    let mut r = appeal_of(Subject::record(uri).unwrap());
    r.cid = Some(cid_of(&value(POST_PRIVATE, 1)));
    r
}

fn account_appeal() -> Report {
    appeal_of(Subject::account(AUTHOR).unwrap())
}

async fn emit(pool: &PgPool, kind: EventType, subject: Subject) -> i64 {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    let w = write_event(&mut tx, &Event::new(kind, subject, MODERATOR))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.event_id
}

async fn appealed(pool: &PgPool, subject: &Subject) -> (String, Option<bool>) {
    sqlx::query_as(
        "SELECT review_state, appealed FROM moderation_subject_status
         WHERE did = $1 AND record_path = $2",
    )
    .bind(subject.did())
    .bind(subject.storage().record_path)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn events(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

fn refused_as(r: Result<crate::intake::Filed, XrpcError>, error: &str) {
    let e = r.unwrap_err();
    assert_eq!((e.status().as_u16(), &*e.body().error), (403, error));
}

fn answer(h: &FakeIntake) {
    *h.index.answer.lock().unwrap() = Some(e5_version(&value(POST_PRIVATE, 1)));
}

#[crate::testing::cairn_test]
async fn an_authors_appeal_escalates_and_a_second_is_refused(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    answer(&h);
    let uri = post("a");
    let subject = Subject::record(&uri).unwrap();
    emit(&pool, EventType::Takedown, subject.clone()).await;
    h.file_report(&record_appeal(&uri), deadline())
        .await
        .unwrap();
    assert_eq!(
        appealed(&pool, &subject).await,
        ("escalated".into(), Some(true))
    );
    let before = crate::intake::tests::rows(&pool).await;
    refused_as(
        h.file_report(&record_appeal(&uri), deadline()).await,
        "AlreadyAppealed",
    );
    assert_eq!(
        crate::intake::tests::rows(&pool).await,
        before,
        "the refusal wrote nothing"
    );
}

#[crate::testing::cairn_test]
async fn answered_appeals_do_not_block(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    answer(&h);
    let uri = post("a");
    let subject = Subject::record(&uri).unwrap();
    h.file_report(&record_appeal(&uri), deadline())
        .await
        .unwrap();
    emit(&pool, EventType::Acknowledge, subject.clone()).await;
    assert_eq!(
        appealed(&pool, &subject).await,
        ("closed".into(), Some(false))
    );
    h.file_report(&record_appeal(&uri), deadline())
        .await
        .unwrap();

    // An account suspension appealed, answered with reverseTakedown; then a
    // post's takedown and its appeal.
    let account = Subject::account(AUTHOR).unwrap();
    emit(&pool, EventType::Takedown, account.clone()).await;
    h.file_report(&account_appeal(), deadline()).await.unwrap();
    emit(&pool, EventType::ReverseTakedown, account.clone()).await;
    assert_eq!(appealed(&pool, &account).await.1, Some(false));
    let other = post("b");
    emit(&pool, EventType::Takedown, Subject::record(&other).unwrap()).await;
    h.file_report(&record_appeal(&other), deadline())
        .await
        .unwrap();
}

#[crate::testing::cairn_test]
async fn an_account_appeal_blocks_record_appeals_but_not_the_reverse(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    answer(&h);
    // Record first, then account: both accepted.
    h.file_report(&record_appeal(&post("a")), deadline())
        .await
        .unwrap();
    h.file_report(&account_appeal(), deadline()).await.unwrap();
    // The account appeal now pending blocks a record appeal.
    refused_as(
        h.file_report(&record_appeal(&post("b")), deadline()).await,
        "AlreadyAppealed",
    );
}

#[crate::testing::cairn_test]
async fn escalate_comment_and_tag_leave_the_appeal_pending(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    answer(&h);
    let uri = post("a");
    let subject = Subject::record(&uri).unwrap();
    h.file_report(&record_appeal(&uri), deadline())
        .await
        .unwrap();
    for kind in [EventType::Escalate, EventType::Comment, EventType::Tag] {
        emit(&pool, kind, subject.clone()).await;
        assert_eq!(appealed(&pool, &subject).await.1, Some(true), "{kind:?}");
        refused_as(
            h.file_report(&record_appeal(&uri), deadline()).await,
            "AlreadyAppealed",
        );
    }
}

#[crate::testing::cairn_test]
async fn concurrent_appeals_on_one_post_accept_exactly_one(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    answer(&h);
    let uri = post("a");
    let (one, two) = (record_appeal(&uri), record_appeal(&uri));
    let (a, b) = tokio::join!(
        h.file_report(&one, deadline()),
        h.file_report(&two, deadline())
    );
    let ok = [&a, &b].iter().filter(|r| r.is_ok()).count();
    assert_eq!(ok, 1, "{a:?} {b:?}");
    let refused = if a.is_err() { a } else { b };
    refused_as(refused, "AlreadyAppealed");
    let appeals: i64 =
        sqlx::query_scalar("SELECT count(*) FROM moderation_event WHERE report_type = $1")
            .bind(APPEAL)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(appeals, 1);

    // On two different posts both pass.
    let (one, two) = (record_appeal(&post("b")), record_appeal(&post("c")));
    let (a, b) = tokio::join!(
        h.file_report(&one, deadline()),
        h.file_report(&two, deadline())
    );
    assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
}

#[crate::testing::cairn_test]
async fn a_departed_authors_appeal_on_a_tracked_post_is_accepted(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    answer(&h);
    *h.membership.member.lock().unwrap() = false;
    let tracked = post("a");
    emit(
        &pool,
        EventType::Takedown,
        Subject::record(&tracked).unwrap(),
    )
    .await;
    h.file_report(&record_appeal(&tracked), deadline())
        .await
        .unwrap();
    // Untracked: checked as an ordinary report.
    let e = h
        .file_report(&record_appeal(&post("b")), deadline())
        .await
        .unwrap_err();
    assert_eq!(&*e.body().error, "SubjectOutOfScope");
}

#[crate::testing::cairn_test]
async fn the_cascade_closes_open_and_escalated_records_only(pool: PgPool) {
    let h = intake(&pool, scoped(Mode::Community));
    answer(&h);
    let open = Subject::record(&post("a")).unwrap();
    let appealed_post = Subject::record(&post("b")).unwrap();
    let closed = Subject::record(&post("c")).unwrap();
    // a: open from a report; b: escalated and appealed; c: closed.
    let mut r = report(&post("a"), Some(cid_of(&value(POST_PRIVATE, 1))));
    r.created_by = "did:plc:someonezaaaaaaaaaaaaaaaa".into();
    h.file_report(&r, deadline()).await.unwrap();
    h.file_report(&record_appeal(&post("b")), deadline())
        .await
        .unwrap();
    emit(&pool, EventType::Acknowledge, closed.clone()).await;
    let before = events(&pool).await;

    let account = Subject::account(AUTHOR).unwrap();
    let mut trigger = Event::new(EventType::Acknowledge, account, MODERATOR);
    trigger.acknowledge_account_subjects = true;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let t = write_event(&mut tx, &trigger).await.unwrap();
    let cascade = acknowledge_account_subjects(&mut tx, &trigger, t.event_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        cascade.len(),
        3,
        "resolveAppeal + acknowledge on b, acknowledge on a"
    );
    assert_eq!(events(&pool).await, before + 4);

    assert_eq!(appealed(&pool, &open).await, ("closed".into(), None));
    assert_eq!(
        appealed(&pool, &appealed_post).await,
        ("closed".into(), Some(false))
    );
    let per_subject: Vec<(String, String, Option<String>, Value)> = sqlx::query_as(
        "SELECT subject_record_path, action, comment, meta FROM moderation_event
         WHERE id > $1 ORDER BY id",
    )
    .bind(t.event_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    let got: Vec<(&str, &str)> = per_subject
        .iter()
        .map(|(p, a, _, _)| (p.as_str(), a.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            (open.storage().record_path.as_str(), "modEventAcknowledge"),
            (
                appealed_post.storage().record_path.as_str(),
                "modEventResolveAppeal"
            ),
            (
                appealed_post.storage().record_path.as_str(),
                "modEventAcknowledge"
            ),
        ]
    );
    for (_, _, comment, meta) in &per_subject {
        assert_eq!(comment.as_deref(), Some(AUTO_RESOLVE_COMMENT));
        assert_eq!(meta["triggerEventId"], t.event_id);
    }
    let closed_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM moderation_event WHERE subject_record_path = $1")
            .bind(closed.storage().record_path)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(closed_events, 1, "the closed post gets no event");
    let side: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM inbox_notification) + (SELECT count(*) FROM label)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(side, 0, "no notifications or labels");
}

#[crate::testing::cairn_test]
async fn the_pending_predicate_reads_the_account_row_for_a_record(pool: PgPool) {
    let account = Subject::account(AUTHOR).unwrap();
    let record = Subject::record(&post("a")).unwrap();
    assert!(!appeal_pending_now(&pool, 1, &record).await.unwrap());
    let mut ev = Event::new(EventType::Report, account.clone(), AUTHOR);
    ev.report_type = Some(APPEAL.into());
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
    assert!(appeal_pending_now(&pool, 1, &record).await.unwrap());
    assert!(appeal_pending_now(&pool, 1, &account).await.unwrap());
    // A record's pending appeal is not the account's.
    let other = "did:plc:otherzaaaaaaaaaaaaaaaaaa";
    let mut ev = Event::new(
        EventType::Report,
        Subject::record(&format!("at://{other}/{POST_PRIVATE}/x")).unwrap(),
        other,
    );
    ev.report_type = Some(APPEAL.into());
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
    assert!(
        !appeal_pending_now(&pool, 1, &Subject::account(other).unwrap())
            .await
            .unwrap()
    );
    assert!(check_reporter(AUTHOR, &record).is_ok());
    let e = check_reporter("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", &record).unwrap_err();
    assert_eq!((e.status().as_u16(), &*e.body().error), (403, "Forbidden"));
}
