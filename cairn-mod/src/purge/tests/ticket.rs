//! The ticket hold:
//! only a ticket someone is visibly working holds the purge; report-layer
//! rows are never purged.

use std::time::Duration;

use super::*;
use crate::model::reports::ActivityType;
use crate::model::reports::store::ReportRef;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};
use crate::xrpc::report::claims::{Claim, claim_as, unclaim_as};

async fn ticket(pool: &PgPool, status: &'static str) -> i64 {
    ReportFixture::new(&TestSubject::public_post(DID, "a"))
        .status(status)
        .insert(pool)
        .await
        .0
}

async fn due_now(pool: &PgPool) {
    sqlx::query("UPDATE tracked_account SET purge_next_at = clock_timestamp() WHERE did = $1")
        .bind(DID)
        .execute(pool)
        .await
        .unwrap();
}

fn act(report: i64, activity: ActivityType) -> ActivityRequest {
    ActivityRequest {
        report: ReportRef::Id(report),
        activity,
        internal_note: None,
        public_note: None,
        is_automated: false,
        meta: None,
    }
}

/// (a): an `open` ticket on an acknowledged account (status row
/// closed) holds nothing; the account is purged and the report-layer rows
/// are kept.
#[crate::testing::cairn_test]
async fn an_untouched_ticket_holds_nothing(pool: PgPool) {
    seed(&pool).await;
    confirmed_ago(&pool, 2).await;
    status(&pool, "closed").await;
    let t = ticket(&pool, "open").await;
    sqlx::query(
        "INSERT INTO report_activity (report_id, activity_type, is_automated, created_by,
                                      created_at)
         VALUES ($1, 'noteActivity', false, 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', clock_timestamp())",
    )
    .bind(t)
    .execute(&pool)
    .await
    .unwrap();
    let fake = Fake::new(Answer::RepoGone);
    let r = purge_pass(&pool, &fake, 1).await.unwrap();
    assert_eq!(r, [(DID.to_owned(), Purge::Purged)]);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report WHERE did = $1").await,
        1,
        "report rows are kept"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM report_activity a JOIN report r ON r.id = a.report_id
             WHERE r.did = $1"
        )
        .await,
        1
    );
}

/// (b): an escalated, an assigned or a permanently claimed ticket
/// holds; closing it (or unclaiming) releases the hold on the next run.
#[crate::testing::cairn_test]
async fn a_worked_ticket_holds_until_it_is_done(pool: PgPool) {
    seed(&pool).await;
    confirmed_ago(&pool, 2).await;
    status(&pool, "closed").await;
    let fake = Fake::new(Answer::RepoGone);
    let esc = ticket(&pool, "escalated").await;
    assert_eq!(
        purge_pass(&pool, &fake, 1).await.unwrap(),
        [(DID.to_owned(), Purge::Held)]
    );
    create_activity_as(
        &pool,
        1,
        &act(esc, ActivityType::Close),
        "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
    )
    .await
    .unwrap();
    // A permanently claimed open ticket holds too.
    let claimed = ticket(&pool, "queued").await;
    claim_as(
        &pool,
        &Claim {
            report_id: claimed,
            did: "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa".into(),
            queue_id: None,
            permanent: true,
        },
        "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
        5,
    )
    .await
    .unwrap();
    due_now(&pool).await;
    assert_eq!(
        purge_pass(&pool, &fake, 1).await.unwrap(),
        [(DID.to_owned(), Purge::Held)]
    );
    // Unclaiming releases the hold (the ticket goes back to open).
    unclaim_as(&pool, 1, claimed, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa")
        .await
        .unwrap();
    due_now(&pool).await;
    assert_eq!(
        purge_pass(&pool, &fake, 1).await.unwrap(),
        [(DID.to_owned(), Purge::Purged)]
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM report WHERE did = $1").await,
        2
    );
}

/// (c): with a purge transaction holding the `tracked_account` row,
/// each path that can make a ticket a hold waits, then clears `purging_at`,
/// so no later purge transaction commits.
#[crate::testing::cairn_test]
async fn making_a_hold_stops_a_running_purge(pool: PgPool) {
    seed(&pool).await;
    let closed_claimed = ticket(&pool, "closed").await;
    sqlx::query(
        "INSERT INTO moderator_assignment (did, report_id, start_at)
         VALUES ('did:plc:mzaaaaaaaaaaaaaaaaaaaaaa', $1, clock_timestamp())",
    )
    .bind(closed_claimed)
    .execute(&pool)
    .await
    .unwrap();
    for case in 0..4 {
        let mark = start(&pool).await;
        let open = ticket(&pool, "open").await;
        // The held purge transaction: the row locked FOR UPDATE.
        let mut held = OrderedTx::begin(&pool).await.unwrap();
        held.lock_tracked_account(DID, crate::db::RowLock::Update, false)
            .await
            .unwrap();
        let p = pool.clone();
        let path = tokio::spawn(async move {
            match case {
                0 => create_activity_as(
                    &p,
                    1,
                    &act(open, ActivityType::Escalation),
                    "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                )
                .await
                .map(|_| ()),
                1 => create_activity_as(
                    &p,
                    1,
                    &act(open, ActivityType::Assignment),
                    "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                )
                .await
                .map(|_| ()),
                2 => claim_as(
                    &p,
                    &Claim {
                        report_id: open,
                        did: "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa".into(),
                        queue_id: None,
                        permanent: true,
                    },
                    "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                    5,
                )
                .await
                .map(|_| ()),
                _ => create_activity_as(
                    &p,
                    1,
                    &act(closed_claimed, ActivityType::Reopen),
                    "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
                )
                .await
                .map(|_| ()),
            }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!path.is_finished(), "case {case}: the path waits");
        held.commit().await.unwrap();
        path.await.unwrap().unwrap();
        assert!(!marks(&pool).await.2, "case {case}: purging_at is null");
        assert!(
            !purge_uri(&pool, DID, &uri("a"), mark).await.unwrap(),
            "case {case}: no later purge transaction commits"
        );
        if case == 3 {
            // Back to closed for the next round (none follows).
            break;
        }
        create_activity_as(
            &pool,
            1,
            &act(open, ActivityType::Close),
            "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa",
        )
        .await
        .unwrap();
    }
}
