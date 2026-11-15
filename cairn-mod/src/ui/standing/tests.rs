//! The Standing tab.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::ui::reports_tests::{MODERATOR, TRIAGE, env, signed_in_as};

const DID: &str = "did:plc:standingauthorzaaaaaaaaa";

async fn strike(pool: &PgPool, uri: Option<&str>, n: i32) {
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    let subject = match uri {
        Some(u) => {
            tx.lock_uri(u).await.unwrap();
            Subject::record(u).unwrap()
        }
        None => Subject::account(DID).unwrap(),
    };
    let mut ev = Event::new(
        EventType::Takedown,
        subject,
        "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
    );
    ev.strike_count = Some(n);
    ev.severity_level = Some("sev-1".into());
    ev.policies = vec!["spam".into()];
    write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
}

/// Standing with its terms, `accountStrike` and the history of record and
/// account strike events; triage sees no mute forms and its forged mute is
/// `401`; viewing writes no notification.
#[crate::testing::cairn_test]
async fn the_standing_tab(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    strike(&pool, Some(&format!("at://{DID}/app.bsky.feed.post/1")), 2).await;
    strike(&pool, None, 1).await;
    let notes: i64 = sqlx::query_scalar("SELECT count(*) FROM inbox_notification")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (s, body) = e.get(&format!("{STANDING_PATH}?did={DID}"), &m).await;
    assert_eq!(s, 200);
    assert!(body.contains("atRisk"), "taken down");
    assert!(body.contains("Active strikes 3"));
    assert!(body.contains("app.bsky.feed.post/1"));
    assert!(body.contains("sev-1"));
    assert!(body.contains("Mute reporter"));
    let (_, body) = e.get(&format!("{STANDING_PATH}?did={DID}"), &t).await;
    assert!(!body.contains("Mute reporter"));
    let (s, _, _) = e
        .post(
            ACTION_PATH,
            &t,
            &[
                ("csrf", t.csrf.as_str()),
                ("subject", DID),
                ("action", "modEventMuteReporter"),
            ],
        )
        .await;
    assert_eq!(s, 401);
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM inbox_notification")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(after, notes, "no view writes a notification");
}
