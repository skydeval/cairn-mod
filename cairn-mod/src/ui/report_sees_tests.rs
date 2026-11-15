//! The report screen's "What the reporter sees" line:
//! pending, resolved with a linked action, an appeal ticket that is the
//! subject's current one (pending, then resolved), an earlier one, and a
//! moderator's appeal naming where its notification goes; never a note.

use sqlx::PgPool;

use super::report::reporter_sees;
use crate::model::events::{Event, EventType, write_event};
use crate::model::reports::ActivityType;
use crate::model::subject::Subject;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};
use crate::xrpc::report::views::{ReportRow, report_by_id};

const SRC: &str = "did:web:mod.example";
const AUTHOR: &str = "did:plc:seesauthorzaaaaaaaaaaaaa";
const MOD: &str = "did:plc:seesmodzaaaaaaaaaaaaaaaa";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";

async fn row(pool: &PgPool, id: i64) -> ReportRow {
    report_by_id(pool, 1, id).await.unwrap().unwrap()
}

async fn close(pool: &PgPool, id: i64) {
    let req = ActivityRequest {
        report: crate::model::reports::store::ReportRef::Id(id),
        activity: ActivityType::Close,
        internal_note: Some("SEES-INTERNAL-NOTE".into()),
        public_note: Some("SEES-PUBLIC-NOTE".into()),
        is_automated: false,
        meta: None,
    };
    create_activity_as(pool, 1, &req, MOD).await.unwrap();
}

async fn filed(pool: &PgPool, s: &TestSubject, by: &str, reason: &str) -> i64 {
    let mut f = ReportFixture::new(s).reason(reason);
    f.reporter = by.into();
    f.insert(pool).await.0
}

async fn sees(pool: &PgPool, id: i64) -> String {
    reporter_sees(
        pool,
        crate::model::labeler::PRIMARY,
        SRC,
        &row(pool, id).await,
    )
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn a_report_pending_then_resolved_by_a_takedown(pool: PgPool) {
    let post = TestSubject::public_post(AUTHOR, "1");
    let id = filed(
        &pool,
        &post,
        "did:plc:seesreporterzaaaaaaaaaaa",
        "tools.ozone.report.defs#reasonRudeness",
    )
    .await;
    assert_eq!(sees(&pool, id).await, "What the reporter sees: pending.");
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::record(&post.uri().unwrap()).unwrap(),
        MOD,
    );
    ev.subject_cid = Some("bafyreisees1".into());
    ev.report_action = Some(crate::model::reports::action::ReportActionSpec {
        ids: vec![id],
        note: Some("SEES-ACTION-NOTE".into()),
        ..Default::default()
    });
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    tx.lock_uri(&post.uri().unwrap()).await.unwrap();
    let w = write_event(&mut tx, &ev).await.unwrap();
    crate::model::reports::action::apply(&mut tx, &ev, w.event_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let line = sees(&pool, id).await;
    assert!(
        line.starts_with("What the reporter sees: resolved, actionTaken (contentRemoved"),
        "{line}"
    );
    assert!(!line.contains("SEES-"), "{line}");
}

#[crate::testing::cairn_test]
async fn appeal_tickets(pool: PgPool) {
    let account = TestSubject::account(AUTHOR);
    let first = filed(&pool, &account, AUTHOR, APPEAL).await;
    assert_eq!(sees(&pool, first).await, "What the author sees: pending.");
    close(&pool, first).await;
    let line = sees(&pool, first).await;
    assert!(
        line.starts_with("What the author sees: resolved ("),
        "{line}"
    );
    assert!(
        !line.contains("SEES-") && !line.contains("superseded"),
        "{line}"
    );
    // A moderator's appeal on the same subject becomes the current ticket.
    let second = filed(&pool, &account, MOD, APPEAL).await;
    assert_eq!(
        sees(&pool, first).await,
        "An earlier appeal ticket, not the subject's current one; the author's inbox shows \
         the current ticket."
    );
    assert_eq!(
        sees(&pool, second).await,
        format!(
            "What the author sees: pending. Its notification goes to the filing moderator, {MOD}."
        )
    );
}
