use sqlx::PgPool;

use super::{How, image, show};
use crate::auth::roles::{Role, add_member};

const ONE: &str = "did:plc:openingsonezaaaaaaaaaaaa";
const TWO: &str = "did:plc:openingstwozaaaaaaaaaaaa";

fn post(rkey: &str) -> String {
    format!("at://{TWO}/tools.kryphocron.feed.postPrivate/{rkey}")
}

async fn all(pool: &PgPool) -> Vec<(String, String)> {
    sqlx::query_as("SELECT uri, how FROM post_opening ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Public posts are left out, a post named twice is one entry, and one
/// request writes them all.
#[crate::testing::cairn_test]
async fn only_kryphocron_and_umbrae_posts_are_logged(pool: PgPool) {
    add_member(&pool, ONE, Role::Moderator).await.unwrap();
    add_member(&pool, TWO, Role::Triage).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let public = format!("at://{TWO}/app.bsky.feed.post/a");
    show(&mut c, ONE, How::Case, None, vec![public.clone()])
        .await
        .unwrap();
    assert!(all(&pool).await.is_empty());
    let posts = vec![post("b"), public, post("a"), post("b")];
    show(&mut c, ONE, How::List, None, posts).await.unwrap();
    let mut got = all(&pool).await;
    got.sort();
    assert_eq!(
        got,
        [
            (post("a"), "list".to_owned()),
            (post("b"), "list".to_owned())
        ]
    );
}

/// Media in several open posts is one entry, for the first, and none after a
/// recent entry for any of them.
#[crate::testing::cairn_test]
async fn media_in_several_posts_is_one_entry(pool: PgPool) {
    add_member(&pool, ONE, Role::Moderator).await.unwrap();
    add_member(&pool, TWO, Role::Triage).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let posts = [post("new"), post("old")];
    image(&mut c, ONE, &posts).await.unwrap();
    image(&mut c, ONE, &posts).await.unwrap();
    assert_eq!(all(&pool).await, [(post("new"), "image".to_owned())]);
    show(&mut c, TWO, How::List, None, vec![post("old")])
        .await
        .unwrap();
    image(&mut c, TWO, &posts).await.unwrap();
    assert_eq!(all(&pool).await.len(), 2);
}
