use serde_json::json;
use sqlx::PgPool;

use super::*;

const MINE: &str = "11111111-1111-1111-1111-111111111111";
const OTHER: &str = "22222222-2222-2222-2222-222222222222";

fn row(kind: Kind) -> NewIntent<'static> {
    NewIntent {
        kind,
        labeler_id: crate::model::labeler::PRIMARY,
        subject_did: "did:plc:alice",
        subject_uri: Some("at://did:plc:alice/app.bsky.feed.post/3k"),
        host: Some("https://divert.example"),
        created_by: "did:plc:mod",
    }
}

async fn state(pool: &PgPool, id: i64) -> (Option<String>, bool) {
    sqlx::query_as("SELECT outcome, settled_at IS NOT NULL FROM outside_call_intent WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn a_true_outcome_replaces_unknown_and_is_never_replaced(pool: PgPool) {
    let id = insert(&pool, MINE, &row(Kind::Divert)).await.unwrap();
    assert_eq!(state(&pool, id).await, (None, false));
    // A later serve marks it; this serve's own rows are never marked.
    assert!(recover(&pool, MINE).await.unwrap().is_empty());
    let marked = recover(&pool, OTHER).await.unwrap();
    assert_eq!(marked.iter().map(|r| r.id).collect::<Vec<_>>(), [id]);
    assert_eq!(state(&pool, id).await, (Some("unknown".into()), true));
    // The first serve's late settlement says what happened.
    let s = Settlement::of(Outcome::NotSent, json!({"blobs": 1}));
    assert_eq!(settle(&pool, id, &s).await, Settled::Updated);
    assert_eq!(state(&pool, id).await, (Some("not_sent".into()), true));
    // Nothing settles it again, and a second recovery passes it by.
    let again = Settlement::of(Outcome::Unrecorded, json!({}));
    assert_eq!(
        settle(&pool, id, &again).await,
        Settled::Missed {
            outcome: Some("not_sent".into()),
            event_id: None
        }
    );
    assert!(recover(&pool, OTHER).await.unwrap().is_empty());
}

#[crate::testing::cairn_test]
async fn an_email_row_may_start_without_a_host_and_takes_one_when_settled(pool: PgPool) {
    let mut r = row(Kind::Email);
    r.subject_uri = None;
    r.host = None;
    let id = insert(&pool, MINE, &r).await.unwrap();
    let mut s = Settlement::of(
        Outcome::Unknown,
        json!({"delivered": false, "reason": "timeout"}),
    );
    s.host = Some("pds.example".into());
    assert_eq!(settle(&pool, id, &s).await, Settled::Updated);
    let host: Option<String> =
        sqlx::query_scalar("SELECT host FROM outside_call_intent WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(host.as_deref(), Some("pds.example"));
    // A divert's row needs its host from the insert.
    let mut d = row(Kind::Divert);
    d.host = None;
    assert!(insert(&pool, MINE, &d).await.is_err());
}

#[crate::testing::cairn_test]
async fn the_serve_id_is_drawn_by_the_database(pool: PgPool) {
    let a = draw_serve_id(&pool).await.unwrap();
    let b = draw_serve_id(&pool).await.unwrap();
    assert_ne!(a, b);
    assert_eq!(a.len(), 36);
    insert(&pool, &a, &row(Kind::Divert)).await.unwrap();
}
