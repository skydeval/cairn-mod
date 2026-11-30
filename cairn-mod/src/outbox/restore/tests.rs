//! The restore commands (the restore cases: frozen rows, the unfreeze;
//! `restore-done` order; the window
//! read back by the own-takedown rule).

use std::sync::Arc;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::auth::key::SigningKey;
use crate::model::labels::Labelers;
use crate::outbox::own_takedown::{Covered, OwnTakedownCheck};
use crate::outbox::release::{Released, release};
use crate::testing::{EventFixture, LabelFixture, OutboxFixture, TestSubject};

const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

async fn value(pool: &PgPool, key: &str) -> Option<Value> {
    sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(key)
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn exec(pool: &PgPool, sql: &str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct Row {
    uncertain: bool,
    dead: bool,
    reconcile_failed: bool,
    attempts: i32,
    reconcile_attempts: i32,
    restore_frozen: bool,
}

async fn row(pool: &PgPool, id: i64) -> Row {
    sqlx::query_as(
        "SELECT uncertain_until <> '-infinity' AS uncertain, dead, reconcile_failed, attempts,
                reconcile_attempts, restore_frozen
         FROM enforcement_outbox WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// `restored`: both holds, a new non-zero epoch the ref reader takes, a
/// window start in RFC 3339 and the configured targets; every `applied =
/// true` row (settled, `dead` or `reconcile_failed`) made reconcile-due with
/// its flags and counters cleared; an unconfirmed `applied = false` row
/// frozen, a confirmed one left. A second `restored` refuses and changes
/// nothing; `--again` sets a new epoch.
#[crate::testing::cairn_test]
async fn restored_holds_marks_and_freezes(pool: PgPool) {
    let settled = OutboxFixture::account(AUTHOR)
        .confirmed(1, true)
        .insert(&pool)
        .await;
    let failed = OutboxFixture::record(&TestSubject::public_post(AUTHOR, "a"), "bafya")
        .confirmed(1, true)
        .insert(&pool)
        .await;
    exec(
        &pool,
        &format!(
            "UPDATE enforcement_outbox SET dead = true, reconcile_failed = true, attempts = 7,
                 reconcile_attempts = 10 WHERE id = {failed}"
        ),
    )
    .await;
    let unconfirmed = OutboxFixture::record(&TestSubject::public_post(AUTHOR, "b"), "bafyb")
        .applied(false)
        .insert(&pool)
        .await;
    let confirmed = OutboxFixture::record(&TestSubject::public_post(AUTHOR, "c"), "bafyc")
        .applied(false)
        .confirmed(1, false)
        .insert(&pool)
        .await;

    let Restored::Done {
        epoch,
        marked,
        frozen,
    } = restored(&pool, &[], false).await.unwrap()
    else {
        panic!("refused")
    };
    assert_eq!((marked, frozen), (2, 1));
    assert!(epoch > 0);
    assert_eq!(value(&pool, HOLD_KEY).await, Some(json!(true)));
    assert_eq!(value(&pool, TIMED_HOLD_KEY).await, Some(json!(true)));
    assert_eq!(value(&pool, RESTORE_EPOCH_KEY).await, Some(json!(epoch)));
    assert_eq!(value(&pool, RESTORE_TARGETS_KEY).await, Some(json!([])));
    let at = value(&pool, RESTORE_AT_KEY).await.unwrap();
    DateTime::parse_from_rfc3339(at.as_str().unwrap()).expect("RFC 3339");
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(
        crate::outbox::rows::restore_epoch(&mut c).await.unwrap(),
        epoch.to_string(),
        "refs carry the new epoch"
    );
    for id in [settled, failed] {
        assert_eq!(
            row(&pool, id).await,
            Row {
                uncertain: true,
                dead: false,
                reconcile_failed: false,
                attempts: 0,
                reconcile_attempts: 0,
                restore_frozen: false
            },
            "{id}"
        );
    }
    assert!(row(&pool, unconfirmed).await.restore_frozen);
    assert!(!row(&pool, confirmed).await.restore_frozen);

    assert_eq!(
        restored(&pool, &[], false).await.unwrap(),
        Restored::Refused
    );
    assert_eq!(value(&pool, RESTORE_EPOCH_KEY).await, Some(json!(epoch)));
    let Restored::Done { epoch: again, .. } = restored(&pool, &[], true).await.unwrap() else {
        panic!("--again refused")
    };
    assert_ne!(again, epoch, "a new epoch");
}

/// The window `restored` opens is the own-takedown rule's: a read sent to a
/// stored target in the 7 days after it falls under the rule.
#[crate::testing::cairn_test]
async fn the_restore_window_is_read_back_by_the_own_takedown_rule(pool: PgPool) {
    OutboxFixture::account("did:plc:someonezaaaaaaaaaaaaaaaa-else")
        .applied(false)
        .confirmed(1, false)
        .insert(&pool)
        .await;
    let rule = crate::testing::own_takedown_rule();
    let host = Url::parse("https://pds.example").unwrap();
    let judge = || async {
        let mut c = pool.acquire().await.unwrap();
        rule.judge(&mut c, &host, Covered::Account { did: AUTHOR }, Utc::now())
            .await
            .unwrap()
    };
    assert!(!judge().await.holds());
    restored(&pool, &[], false).await.unwrap();
    assert!(judge().await.window, "in the window at a stored target");
}

/// The order of the runbook: `restore-done` refuses while labels are held
/// (nothing changed); `release-labels` releases both labelers and leaves
/// the timed hold; `restore-done` then releases it; run twice, the second
/// is a no-op.
#[crate::testing::cairn_test]
async fn release_labels_then_restore_done(pool: PgPool) {
    restored(&pool, &[], false).await.unwrap();
    assert_eq!(restore_done(&pool).await.unwrap(), RestoreDone::LabelsHeld);
    assert_eq!(value(&pool, TIMED_HOLD_KEY).await, Some(json!(true)));
    assert!(release_labels(&pool).await.unwrap());
    let mut c = pool.acquire().await.unwrap();
    assert!(!labels_held(&mut c).await.unwrap());
    assert!(crate::workers::reverser::timed_hold(&pool).await.unwrap());
    assert_eq!(restore_done(&pool).await.unwrap(), RestoreDone::Released);
    assert!(!crate::workers::reverser::timed_hold(&pool).await.unwrap());
    assert_eq!(restore_done(&pool).await.unwrap(), RestoreDone::NoOp);
    assert!(!release_labels(&pool).await.unwrap());
}

/// While labels are held a releasable pending negation is not
/// released (no label written); after `release-labels` it is.
#[crate::testing::cairn_test]
async fn the_negation_release_waits_for_the_label_hold(pool: PgPool) {
    let labelers = Labelers::new(
        crate::testing::TEST_PUBLIC_LABELER,
        Arc::new(SigningKey::from_bytes([7; 32])),
        crate::testing::TEST_KRYPHOCRON_LABELER,
        Arc::new(SigningKey::from_bytes([9; 32])),
    );
    let reversal = EventFixture::new("modEventReverseTakedown", &TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    LabelFixture::new(
        crate::testing::TEST_PUBLIC_LABELER,
        AUTHOR,
        "!takedown",
        Utc::now() - chrono::TimeDelta::hours(1),
    )
    .insert(&pool)
    .await;
    // Its row no longer exists: releasable.
    exec(
        &pool,
        &format!(
            "INSERT INTO label_negation_pending
                 (kind, subject_did, reversal_event_id, outbox_row_id, generation_at_reversal,
                  created_at)
             VALUES ('own', '{AUTHOR}', {reversal}, 999999, 1, clock_timestamp())"
        ),
    )
    .await;
    restored(&pool, &[], false).await.unwrap();
    let labels = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM label")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(
        release(&pool, &labelers, reversal).await.unwrap(),
        Released::Waiting
    );
    assert_eq!(labels().await, 1, "nothing negated while held");
    release_labels(&pool).await.unwrap();
    assert!(matches!(
        release(&pool, &labelers, reversal).await.unwrap(),
        Released::Negated { .. }
    ));
    assert_eq!(labels().await, 2);
}

/// Unfreezing a frozen record row also unfreezes the frozen blob rows
/// of its target that its latest reversal named (clearing `dead`), not a
/// blob of another target or one it did not name; `status` lists each blob
/// under its record row; an unknown row is refused.
#[crate::testing::cairn_test]
async fn unfreeze_groups_blob_rows_under_their_record(pool: PgPool) {
    let post = TestSubject::public_post(AUTHOR, "r");
    let record = OutboxFixture::record(&post, "bafyr")
        .applied(false)
        .insert(&pool)
        .await;
    let named = OutboxFixture::blob(&post, "bafyblob1")
        .applied(false)
        .insert(&pool)
        .await;
    let other_target = OutboxFixture::blob(&post, "bafyblob1")
        .target("did:web:other.example", "https://other.example")
        .applied(false)
        .insert(&pool)
        .await;
    let not_named = OutboxFixture::blob(&post, "bafyblob2")
        .applied(false)
        .insert(&pool)
        .await;
    let ev = EventFixture::new("modEventReverseTakedown", &post)
        .insert(&pool)
        .await;
    exec(
        &pool,
        &format!("UPDATE moderation_event SET subject_blob_cids = '{{bafyblob1}}' WHERE id = {ev}"),
    )
    .await;
    restored(&pool, &[], false).await.unwrap();
    exec(
        &pool,
        &format!("UPDATE enforcement_outbox SET dead = true WHERE id = {named}"),
    )
    .await;
    for id in [record, named, other_target, not_named] {
        assert!(row(&pool, id).await.restore_frozen, "{id}");
    }
    let text = status_text(&pool, &[]).await.unwrap();
    assert!(text.contains("labels_held_after_restore: true"), "{text}");
    assert!(text.contains("frozen_rows: 4"), "{text}");
    assert!(
        text.contains(&format!("frozen_blob_under: {record} {named}")),
        "{text}"
    );
    assert!(
        !text.contains(&format!("frozen_blob_under: {record} {not_named}")),
        "{text}"
    );

    assert_eq!(
        unfreeze(&pool, record).await.unwrap(),
        Unfreeze::Done {
            row: true,
            blobs: 1
        }
    );
    assert!(!row(&pool, record).await.restore_frozen);
    let n = row(&pool, named).await;
    assert!(!n.restore_frozen && !n.dead);
    assert!(row(&pool, other_target).await.restore_frozen);
    assert!(row(&pool, not_named).await.restore_frozen);
    assert_eq!(unfreeze(&pool, 999_999).await.unwrap(), Unfreeze::NotFound);
    // A blob row unfrozen on its own.
    assert_eq!(
        unfreeze(&pool, not_named).await.unwrap(),
        Unfreeze::Done {
            row: true,
            blobs: 0
        }
    );
}

/// The 503 every label-writing path answers while labels are held.
#[test]
fn the_held_answer_is_503_labels_held_after_restore() {
    let e = held_error();
    let text = format!("{e:?}");
    assert!(
        text.contains("503") || text.contains("Service Unavailable"),
        "{text}"
    );
    assert!(text.contains(HELD_ERROR), "{text}");
}
