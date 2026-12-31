//! The report-activity producer
//! over the report layer's three closing and reopening paths.

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::inbox::appeal::{self, Outcome, Resolution};
use crate::model::reports::ActivityType;
use crate::model::reports::action::ReportActionSpec;
use crate::model::reports::store::ReportRef;
use crate::model::subject::Subject;
use crate::testing::TestSubject;
use crate::testing::fixtures::ReportFixture;
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};
use crate::xrpc::report::close::{BATCH, CloseRequest, close_reports_as};

const AUTHOR: &str = "did:plc:rpauthorzaaaaaaaaaaaaaaa";
const REPORTER: &str = "did:plc:rpreporterzaaaaaaaaaaaaa";
const MOD: &str = "did:plc:rpmodzaaaaaaaaaaaaaaaaaa";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";

fn post() -> TestSubject {
    TestSubject::public_post(AUTHOR, "1")
}

async fn report(pool: &PgPool, s: &TestSubject, by: &str, reason: Option<&str>) -> (i64, i64) {
    let mut f = ReportFixture::new(s);
    f.reporter = by.to_owned();
    if let Some(r) = reason {
        f = f.reason(r);
    }
    f.insert(pool).await
}

async fn activity(pool: &PgPool, id: i64, a: ActivityType) {
    let req = ActivityRequest {
        report: ReportRef::Id(id),
        activity: a,
        internal_note: Some("INTERNAL-MARKER".into()),
        public_note: Some("PUBLIC-MARKER".into()),
        is_automated: false,
        meta: None,
    };
    create_activity_as(pool, 1, &req, MOD).await.unwrap();
}

/// `(recipient, reason, target, source_key, created_at == its activity's)`.
async fn notes(pool: &PgPool) -> Vec<(String, String, Value, String, bool)> {
    sqlx::query_as(
        "SELECT n.recipient_did, n.reason, n.target, n.source_key,
                n.created_at = a.created_at
         FROM inbox_notification n
         JOIN report_activity a ON n.source_key = 'report-activity:' || a.id || ':' || n.reason
         ORDER BY n.id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// One notification per close and reopen of a non-appeal report,
/// to the reporter, at the activity's time, with no note text.
#[crate::testing::cairn_test]
async fn create_activity_close_and_reopen(pool: PgPool) {
    let (r, _) = report(&pool, &post(), REPORTER, None).await;
    activity(&pool, r, ActivityType::Note).await;
    activity(&pool, r, ActivityType::Escalation).await;
    activity(&pool, r, ActivityType::Close).await;
    activity(&pool, r, ActivityType::Reopen).await;
    let got = notes(&pool).await;
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(
        (got[0].0.as_str(), got[0].1.as_str()),
        (REPORTER, "reportResolved")
    );
    assert_eq!(
        (got[1].0.as_str(), got[1].1.as_str()),
        (REPORTER, "reportReopened")
    );
    assert!(got.iter().all(|g| g.4), "created_at = the activity's");
    assert_eq!(
        got[0].2,
        json!({
            "$type": "tools.ozone.inbox.defs#reportRef",
            "reportId": r,
            "subject": {"$type": "com.atproto.repo.strongRef", "uri": post().uri().unwrap(), "cid": ""},
            "status": "resolved",
        })
    );
    assert_eq!(got[1].2["status"], "pending");
    let text = serde_json::to_string(&got).unwrap();
    assert!(!text.contains("MARKER"), "no note text: {text}");
}

/// An appeal report: its close writes `appealResolved` with the outcome of
/// that close; its reopen writes nothing.
#[crate::testing::cairn_test]
async fn an_appeal_close_and_reopen(pool: PgPool) {
    let (r, _) = report(&pool, &post(), AUTHOR, Some(APPEAL)).await;
    activity(&pool, r, ActivityType::Close).await;
    activity(&pool, r, ActivityType::Reopen).await;
    let got = notes(&pool).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        (got[0].0.as_str(), got[0].1.as_str()),
        (AUTHOR, "appealResolved")
    );
    assert_eq!(got[0].2["$type"], "tools.ozone.inbox.defs#subjectRef");
    assert_eq!(got[0].2["appealOutcome"], "denied");
    assert!(got[0].2.get("actionType").is_none());
}

/// `closeReports` over three reports writes three.
#[crate::testing::cairn_test]
async fn close_reports_writes_one_each(pool: PgPool) {
    for n in 0..3 {
        report(&pool, &post(), &crate::testing::plc(&format!("r{n}")), None).await;
    }
    let req = CloseRequest {
        key: crate::model::subject::ReportKey::record(AUTHOR, "app.bsky.feed.post/1"),
        include_all_owned: false,
        report_id: None,
        action_event_id: None,
        report_types: Vec::new(),
        excluded_report_types: Vec::new(),
        internal_note: Some("INTERNAL-MARKER".into()),
        is_automated: false,
        meta: None,
    };
    assert_eq!(
        close_reports_as(&pool, 1, &req, MOD).await.unwrap().len(),
        3
    );
    let got = notes(&pool).await;
    assert_eq!(got.len(), 3);
    let mut to: Vec<&str> = got.iter().map(|g| g.0.as_str()).collect();
    to.sort_unstable();
    assert_eq!(
        to,
        [
            "did:plc:r2zaaaaaaaaaaaaaaaaaaaaa",
            "did:plc:rlzaaaaaaaaaaaaaaaaaaaaa",
            "did:plc:rozaaaaaaaaaaaaaaaaaaaaa"
        ]
    );
    assert!(got.iter().all(|g| g.1 == "reportResolved" && g.4));
}

/// Each batch of `closeReports` carries its own
/// notifications; a batch whose notification fails rolls back its closes
/// and activities, leaving the earlier batch's committed.
#[crate::testing::cairn_test]
async fn batched_closes_and_a_failed_batch(pool: PgPool) {
    let failing = "did:plc:rpfailszaaaaaaaaaaaaaaaa";
    crate::model::inbox::store::fail_for(failing);
    for i in 0..(BATCH + 100) {
        let by = if i < BATCH { REPORTER } else { failing };
        report(&pool, &post(), by, None).await;
    }
    let req = CloseRequest {
        key: crate::model::subject::ReportKey::record(AUTHOR, "app.bsky.feed.post/1"),
        include_all_owned: false,
        report_id: None,
        action_event_id: None,
        report_types: Vec::new(),
        excluded_report_types: Vec::new(),
        internal_note: None,
        is_automated: false,
        meta: None,
    };
    assert!(close_reports_as(&pool, 1, &req, MOD).await.is_err());
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM inbox_notification),
                (SELECT count(*) FROM report WHERE status = 'closed'),
                (SELECT count(*) FROM report_activity)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        counts,
        (BATCH, BATCH, BATCH),
        "batch 1 committed, batch 2 not"
    );
    let times: i64 =
        sqlx::query_scalar("SELECT count(DISTINCT created_at) FROM inbox_notification")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(times, 1, "one batch, one clock read");
}

/// A failed notification on `createActivity` leaves no activity and no
/// status change.
#[crate::testing::cairn_test]
async fn a_failed_notification_fails_the_activity(pool: PgPool) {
    let failing = "did:plc:rpfails2zaaaaaaaaaaaaaaa";
    crate::model::inbox::store::fail_for(failing);
    let (r, _) = report(&pool, &post(), failing, None).await;
    let req = ActivityRequest {
        report: ReportRef::Id(r),
        activity: ActivityType::Close,
        internal_note: None,
        public_note: None,
        is_automated: false,
        meta: None,
    };
    assert!(create_activity_as(&pool, 1, &req, MOD).await.is_err());
    let (status, acts): (String, i64) = sqlx::query_as(
        "SELECT status, (SELECT count(*) FROM report_activity) FROM report WHERE id = $1",
    )
    .bind(r)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((status.as_str(), acts), ("open", 0));
}

/// `reportAction` closes inside the event transaction notify too. An appeal
/// ticket answered by a reverseTakedown reads `approved`, with what was
/// appealed and what was done; its author gets one notice, `actionReversed`.
/// Linked to an earlier event by a separate close, `appealResolved` is
/// written too.
#[crate::testing::cairn_test]
async fn report_action_closes_and_the_appeal_outcome(pool: PgPool) {
    let subject = Subject::record(&post().uri().unwrap()).unwrap();
    let write = |ev: Event| {
        let pool = pool.clone();
        async move {
            let mut tx = OrderedTx::begin(&pool).await.unwrap();
            tx.lock_uri(&ev.subject.uri().unwrap()).await.unwrap();
            let w = write_event(&mut tx, &ev).await.unwrap();
            crate::model::reports::action::apply(&mut tx, &ev, w.event_id)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            w.event_id
        }
    };
    let (plain, _) = report(&pool, &post(), REPORTER, None).await;
    let mut td = Event::new(EventType::Takedown, subject.clone(), MOD);
    td.report_action = Some(ReportActionSpec {
        ids: vec![plain],
        note: Some("ACTION-NOTE-MARKER".into()),
        ..ReportActionSpec::default()
    });
    let td = write(td).await;
    let (ticket, _) = report(&pool, &post(), AUTHOR, Some(APPEAL)).await;
    sqlx::query("UPDATE report SET action_event_ids = ARRAY[$2::bigint] WHERE id = $1")
        .bind(ticket)
        .bind(td)
        .execute(&pool)
        .await
        .unwrap();
    let mut rev = Event::new(EventType::ReverseTakedown, subject.clone(), MOD);
    rev.report_action = Some(ReportActionSpec {
        ids: vec![ticket],
        ..ReportActionSpec::default()
    });
    write(rev).await;
    // The report activities' notices: the reporter's alone.
    let got = notes(&pool).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        (got[0].0.as_str(), got[0].1.as_str()),
        (REPORTER, "reportResolved")
    );
    let reversed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inbox_notification
         WHERE recipient_did = $1 AND reason = 'actionReversed'",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reversed, 1);
    let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let s = appeal::derive(
        &mut c,
        1,
        &crate::model::subject::StatusKey::new(AUTHOR, "app.bsky.feed.post/1", ""),
        6,
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        s.resolution,
        Some(Resolution {
            outcome: Outcome::Approved,
            action: Some("takedownReversed"),
        })
    );
    assert_eq!(s.appealed_action, Some("takedown"));
    drop(c);
    // A second takedown's appeal, answered by a reversal and then closed
    // apart with a link to it.
    write(Event::new(EventType::Takedown, subject.clone(), MOD)).await;
    let (second, _) = report(&pool, &post(), AUTHOR, Some(APPEAL)).await;
    let later = write(Event::new(EventType::ReverseTakedown, subject, MOD)).await;
    let req = CloseRequest {
        key: crate::model::subject::ReportKey::record(AUTHOR, "app.bsky.feed.post/1"),
        include_all_owned: false,
        report_id: Some(second),
        action_event_id: Some(later),
        report_types: Vec::new(),
        excluded_report_types: Vec::new(),
        internal_note: None,
        is_automated: false,
        meta: None,
    };
    close_reports_as(&pool, 1, &req, MOD).await.unwrap();
    let got = notes(&pool).await;
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[1].1, "appealResolved");
    assert_eq!(got[1].2["appealOutcome"], "approved");
    assert!(!serde_json::to_string(&got).unwrap().contains("MARKER"));
}
