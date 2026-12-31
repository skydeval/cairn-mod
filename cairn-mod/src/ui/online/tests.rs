//! Who is online: each source lists a member, and nothing else does.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Role, add_member};
use crate::testing::fixtures::{EventFixture, ReportFixture, TestSubject};
use crate::ui::reports_tests::{TRIAGE, env, signed_in_as};

const ACTED: &str = "did:plc:onlineactedzaaaaaaaaaaaa";
const VIEWS: &str = "did:plc:onlineviewszaaaaaaaaaaaa";
const SIGNED: &str = "did:plc:onlinesignedzaaaaaaaaaaa";
const LONG_AGO: &str = "did:plc:onlinelongagozaaaaaaaaaa";
const OPENED: &str = "did:plc:onlineopenedzaaaaaaaaaaa";
const SCHEDULED: &str = "did:plc:onlinescheduledzaaaaaaaa";
const OUTSIDER: &str = "did:plc:onlineoutsiderzaaaaaaaaa";

#[crate::testing::cairn_test]
async fn the_page_lists_the_teams_recent_members(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    for did in [ACTED, VIEWS, SIGNED, LONG_AGO, OPENED, SCHEDULED] {
        add_member(&pool, did, Role::Moderator).await.unwrap();
    }
    let (report, event) = ReportFixture::new(&TestSubject::account(OUTSIDER))
        .insert(&pool)
        .await;
    let run = async |sql: &str, did: &str| {
        sqlx::query(sql).bind(did).execute(&pool).await.unwrap();
    };
    for did in [ACTED, OUTSIDER, LONG_AGO] {
        EventFixture::new("modEventComment", &TestSubject::account(OUTSIDER))
            .by(did)
            .insert(&pool)
            .await;
    }
    // A takedown and its email, scheduled days ago, that ran just now.
    let ran = EventFixture::new("modEventTakedown", &TestSubject::account(OUTSIDER))
        .by(SCHEDULED)
        .insert(&pool)
        .await;
    EventFixture::new("modEventEmail", &TestSubject::account(OUTSIDER))
        .by(SCHEDULED)
        .comment(crate::workers::scheduler::EMAIL_DELIVERED)
        .insert(&pool)
        .await;
    run(
        &format!(
            "INSERT INTO scheduled_action (labeler_id, action, did, execute_at, created_by,
                                           created_at, updated_at, status, execution_event_id)
             VALUES (1, 'takedown', '{OUTSIDER}', clock_timestamp(), $1, clock_timestamp(),
                     clock_timestamp(), 'executed', {ran})"
        ),
        SCHEDULED,
    )
    .await;
    run(
        "UPDATE moderation_event SET created_at = clock_timestamp() - interval '1 hour'
         WHERE created_by = $1",
        LONG_AGO,
    )
    .await;
    run(
        &format!(
            "INSERT INTO moderator_assignment (did, report_id, start_at, end_at)
             VALUES ($1, {report}, clock_timestamp() - interval '1 hour',
                     clock_timestamp() + interval '1 minute')"
        ),
        VIEWS,
    )
    .await;
    // Viewed a report before, not now.
    run(
        &format!(
            "INSERT INTO moderator_assignment (did, report_id, start_at, end_at)
             VALUES ($1, {report}, clock_timestamp() - interval '1 hour',
                     clock_timestamp() - interval '1 second')"
        ),
        LONG_AGO,
    )
    .await;
    crate::ui::session::create(&pool, SIGNED).await.unwrap();
    // An entry of the openings log lists nobody.
    let posts = vec![format!(
        "at://{OUTSIDER}/tools.kryphocron.feed.postPrivate/3k1"
    )];
    let mut conn = pool.acquire().await.unwrap();
    crate::model::openings::show(
        &mut conn,
        OPENED,
        crate::model::openings::How::Case,
        Some(event),
        posts,
    )
    .await
    .unwrap();
    let (status, html) = e.get(ONLINE_PATH, &t).await;
    assert_eq!(status, 200, "{html}");
    let list = html.split("class=\"online-list\"").nth(1).unwrap();
    let list = &list[..list.find("</ul>").unwrap()];
    for did in [TRIAGE, ACTED, VIEWS, SIGNED] {
        assert!(list.contains(did), "{did}: {list}");
    }
    for did in [LONG_AGO, OPENED, OUTSIDER, SCHEDULED] {
        assert!(!list.contains(did), "{did}: {list}");
    }
    assert_eq!(list.matches("<li>").count(), 4);
    assert!(html.contains("active in the last 5 minutes"), "{html}");
    let r = e.http.get(e.url(ONLINE_PATH)).send().await.unwrap();
    assert_eq!(r.headers()["location"], "/ui/login", "the team alone");
}
