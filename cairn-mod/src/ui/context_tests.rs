//! The Context section of a kryphocron post's screen and the pages of its
//! thread's earlier posts: the posts its report opened above it, the posts
//! it quotes each judged on its own, and nothing for a closed post.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::context::{ABOVE_PATH, above_url};
use super::kryphocron_tests::{
    MARK_TEXT, MODERATOR, PP, TRIAGE, all_rows, env, event_on, post, post_quoting, post_with,
    sign_in, stored, uri, views,
};
use super::nav::subject_href;
use crate::auth::roles::Role;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, intake, scoped};
use crate::model::opened::CLOSED_WORDS;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;

const OTHER: &str = "did:plc:contextnonmemberzaaaaaaa";
const PARENT_TEXT: &str = "zq-context-parent-text";

fn other_uri(rkey: &str) -> String {
    format!("at://{OTHER}/{PP}/{rkey}")
}

fn strong(u: &str) -> Value {
    json!({"uri": u, "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"})
}

/// Store `v` as a held version of the post `rkey`; returns its CID.
async fn hold(pool: &PgPool, rkey: &str, v: &Value) -> String {
    let (cid, block) = stored(v);
    VersionFixture::new(&TestSubject::kryphocron_post(AUTHOR, rkey), &cid)
        .value(block)
        .insert(pool)
        .await;
    cid
}

/// Open the posts above every reported one.
async fn climb(pool: &PgPool) {
    let h = intake(pool, scoped(Mode::Community));
    h.opened_pass(&*h.index).await.unwrap();
}

/// The Context section of a screen.
fn context_of(screen: &str) -> &str {
    let at = screen.find("id=\"context\"").expect("the Context section");
    let s = &screen[at..];
    &s[..s.find("</section>").unwrap_or(s.len())]
}

/// A reported post's parent shows decoded in its Context section with no
/// request; a post it quotes is named, closed, with no way to capture it.
#[crate::testing::cairn_test]
async fn the_parent_shows_and_a_quoted_post_stays_closed(pool: PgPool) {
    let e = env(&pool).await;
    let (p1, q1, q2) = (uri("3kc1"), uri("3kq1"), other_uri("q2"));
    event_on(&pool, AUTHOR, &format!("{PP}/3kc1")).await;
    hold(
        &pool,
        "3kc1",
        &post(
            "3kc1",
            json!({"reply": {"parent": strong(&q1), "root": strong(&q1)}, "quote": strong(&q2)}),
        ),
    )
    .await;
    hold(
        &pool,
        "3kq1",
        &post_with("3kq1", &json!({"text": PARENT_TEXT}), json!({})),
    )
    .await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    // Before the climb the parent is closed.
    assert!(!e.screen(&t.0, &p1).await.contains(PARENT_TEXT));
    climb(&pool).await;
    let before = all_rows(&pool).await;
    let screen = e.screen(&t.0, &p1).await;
    let context = context_of(&screen);
    assert!(context.contains(PARENT_TEXT), "{context}");
    assert!(context.contains(&subject_href(&q2)), "{context}");
    assert!(context.contains(CLOSED_WORDS), "{context}");
    for gone in ["action=\"/ui/capture\"", "Rationale", "encodedContentCodec"] {
        assert!(!context.contains(gone), "{gone}: {context}");
    }
    assert!(views(&pool).await.is_empty(), "no audit row");
    assert_eq!(all_rows(&pool).await, before, "a page writes nothing");
    // The parent's own screen shows it too; no capture of the quoted one.
    assert!(e.screen(&t.0, &q1).await.contains(PARENT_TEXT));
    assert_eq!(e.capture(&t, &q2, &[]).await.status, 403);
    assert_eq!(*e.index.calls.lock().unwrap(), 0);
}

/// A quote in the record-level `embed`, or only in the decoded content, is
/// named like the clear `quote`; a held quoted post shows none of its words,
/// until a report on it opens it.
#[crate::testing::cairn_test]
async fn a_quoted_post_is_judged_as_its_own_post(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    let quoted = uri("3kquoted");
    hold(
        &pool,
        "3kquoted",
        &post_with("3kquoted", &json!({"text": PARENT_TEXT}), json!({})),
    )
    .await;
    let embed = json!({"embed": {"$type": "app.bsky.embed.record", "record": strong(&quoted)}});
    hold(&pool, "3ke1", &post("3ke1", embed)).await;
    hold(&pool, "3kv1", &post_quoting("3kv1", &quoted)).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3ke1")).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kv1")).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    for a in ["3ke1", "3kv1"] {
        let screen = e.screen(&m.0, &uri(a)).await;
        assert!(
            context_of(&screen).contains(&subject_href(&quoted)),
            "{a}: {screen}"
        );
        assert!(!screen.contains(PARENT_TEXT), "{a}: {screen}");
    }
    event_on(&pool, AUTHOR, &format!("{PP}/3kquoted")).await;
    for a in ["3ke1", "3kv1"] {
        let screen = e.screen(&m.0, &uri(a)).await;
        assert!(context_of(&screen).contains(PARENT_TEXT), "{a}: {screen}");
    }
    assert!(!cap.text().contains(MARK_TEXT));
}

/// A long thread shows ten posts at a time: the page after them is a
/// fragment with the rest, whose last one says that is all. A closed post
/// has neither the section nor the page, and an event that opened another
/// thread shows none of it.
#[crate::testing::cairn_test]
async fn a_long_thread_shows_ten_posts_at_a_time(pool: PgPool) {
    let e = env(&pool).await;
    let words = |n: u32| format!("zq-above-{n:02}-words");
    for n in 0..=12u32 {
        let rkey = format!("3kn{n:02}");
        let above = uri(&format!("3kn{:02}", n.saturating_sub(1)));
        let extra = if n == 0 {
            json!({})
        } else {
            json!({"reply": {"parent": strong(&above), "root": strong(&uri("3kn00"))}})
        };
        hold(
            &pool,
            &rkey,
            &post_with(&rkey, &json!({"text": words(n)}), extra),
        )
        .await;
    }
    event_on(&pool, AUTHOR, &format!("{PP}/3kn12")).await;
    // The parents' named versions are not held: one read each asks for them.
    let h = intake(&pool, scoped(Mode::Community));
    for _ in 0..3 {
        h.opened_pass(&*h.index).await.unwrap();
        sqlx::query("UPDATE opened_post SET next_at = clock_timestamp() - interval '1 second'")
            .execute(&pool)
            .await
            .unwrap();
    }
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    let low = uri("3kn12");
    let screen = e.screen(&t.0, &low).await;
    let context = context_of(&screen);
    assert!(context.contains(&words(11)) && context.contains(&words(2)));
    assert!(!context.contains(&words(1)), "{context}");
    assert!(context.contains("Show earlier posts"), "{context}");
    let event: i64 = sqlx::query_scalar("SELECT max(event_id) FROM opened_post")
        .fetch_one(&pool)
        .await
        .unwrap();
    let link = above_url(&low, event, 1, "context");
    assert!(context.contains(&link), "{link}: {context}");
    let (s, page) = e.get(&t.0, &link, &[]).await;
    assert_eq!(s, 200, "{page}");
    assert!(page.contains(&words(1)) && page.contains(&words(0)));
    assert!(!page.contains(&words(2)), "{page}");
    assert!(page.contains(super::preview::NO_MORE), "{page}");
    // A closed post, held or not: refused alike.
    hold(&pool, "3kshut", &post("3kshut", json!({}))).await;
    for shut in ["3kshut", "3knothere"] {
        let (s, page) = e
            .get(
                &t.0,
                ABOVE_PATH,
                &[("post", &uri(shut)), ("event", &event.to_string())],
            )
            .await;
        assert_eq!(s, 403);
        assert!(page.contains(CLOSED_WORDS), "{page}");
        assert!(!e.screen(&t.0, &uri(shut)).await.contains("id=\"context\""));
    }
}
