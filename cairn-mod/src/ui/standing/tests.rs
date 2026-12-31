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

/// The mute form offers Permanent and no length picked in advance; a
/// permanent mute reads "permanently" and never as a date, a timed one shows
/// its end, one that gives no length lasts 24 hours, and unmuting ends any.
#[crate::testing::cairn_test]
async fn a_permanent_reporter_mute_reads_as_permanent(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let tab = format!("{STANDING_PATH}?did={DID}");
    let post = async |action: &str, duration: &str| {
        let form = [
            ("csrf", m.csrf.as_str()),
            ("subject", DID),
            ("action", action),
            ("duration", duration),
        ];
        let (s, _, body) = e.post(ACTION_PATH, &m, &form).await;
        assert!((200..400).contains(&s), "{s}: {body}");
        e.get(&tab, &m).await.1
    };
    let (_, body) = e.get(&tab, &m).await;
    assert!(body.contains("Reporting is not muted."));
    assert!(body.contains(
        "<select name=\"duration\" required><option value=\"\">pick one</option><option value=\"0\">Permanent</option>"
    ));
    let body = post("modEventMuteReporter", "0").await;
    assert!(
        body.contains("<p>Reporting muted permanently.</p>"),
        "{body}"
    );
    assert!(
        body.contains("<li>Reporting muted permanently</li>"),
        "{body}"
    );
    assert!(!body.contains("9999"), "{body}");
    assert!(body.contains("Unmute reporter"));
    // The subject screen's history says it too.
    let (_, subject) = e.get(&format!("/ui/subject?subject={DID}"), &m).await;
    assert!(subject.contains("permanent"), "{subject}");
    assert!(!subject.contains("9999"), "{subject}");
    for timed in ["168", ""] {
        let body = post("modEventMuteReporter", timed).await;
        assert!(
            body.contains("<p>Reporting muted until <time datetime=\"20"),
            "{body}"
        );
        assert!(!body.contains("muted permanently"), "{body}");
    }
    let hours: Option<i32> = sqlx::query_scalar(
        "SELECT duration_in_hours FROM moderation_event ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(hours, Some(24));
    let body = post("modEventUnmuteReporter", "").await;
    assert!(body.contains("Reporting is not muted."), "{body}");
}
