//! The question every screen asks, against the table.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Role, add_member};
use crate::testing::fixtures::{EventFixture, TestSubject};

const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MEMBER: &str = "did:plc:memberzaaaaaaaaaaaaaaaaa";
const STRANGER: &str = "did:plc:strangerzaaaaaaaaaaaaaaa";

/// Only an open post is read, only by the team or a worker; what is not
/// covered is read as before, by anyone.
#[crate::testing::cairn_test]
async fn an_open_post_is_read_by_the_team_alone(pool: PgPool) {
    add_member(&pool, MEMBER, Role::Triage).await.unwrap();
    let post = |r: &str| TestSubject::kryphocron_post(AUTHOR, r);
    let ev = EventFixture::new("modEventReport", &post("3kopen"))
        .before_opened_posts()
        .insert(&pool)
        .await;
    let mut c = pool.acquire().await.unwrap();
    let open = Subject::record(&post("3kopen").uri().unwrap()).unwrap();
    let shut = Subject::record(&post("3kshut").uri().unwrap()).unwrap();
    let ask =
        async |c: &mut PgConnection, r: Reader<'_>, s: &Subject| may_read(c, r, s).await.unwrap();
    assert!(!ask(&mut c, Reader::Member(MEMBER), &open).await);
    open_reported(&mut c, ev, &open, None, false).await.unwrap();
    assert!(ask(&mut c, Reader::Member(MEMBER), &open).await);
    assert!(ask(&mut c, Reader::Worker, &open).await);
    assert!(!ask(&mut c, Reader::Member(STRANGER), &open).await);
    assert!(!ask(&mut c, Reader::Member(MEMBER), &shut).await);
    assert!(!ask(&mut c, Reader::Worker, &shut).await);
    for free in [
        Subject::account(AUTHOR).unwrap(),
        Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.post/3k")).unwrap(),
        Subject::message(AUTHOR, "convo", "message").unwrap(),
    ] {
        assert!(ask(&mut c, Reader::Member(STRANGER), &free).await);
        open_reported(&mut c, ev, &free, None, false).await.unwrap();
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM opened_post")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(rows, 1, "no other kind of subject opens anything");
    // The table takes no old-form URI.
    let old = format!("at://{AUTHOR}/space/tools.umbrae.space/3kg/{AUTHOR}/tools.umbrae.post/3kp");
    let refused = insert_first(&mut c, ev, &old, Reason::Reported, None, None, false).await;
    assert!(refused.is_err());
}
