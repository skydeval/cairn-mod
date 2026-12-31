//! The post search screen, over a service that answers from a script.

use std::sync::Arc;

use futures_util::future::BoxFuture;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Grants, Role};
use crate::error::XrpcError;
use crate::model::events::Event;
use crate::model::subject::Subject;
use crate::ui::reports_tests::{TRIAGE, env, env_serving, signed_in_as};
use crate::ui::service::UiService;
use crate::xrpc::appview_reads::{Found, Person};

const DID: &str = "did:plc:searchauthorzaaaaaaaaaaa";

#[derive(Debug)]
struct Scripted;

impl UiService for Scripted {
    fn refresh<'a>(&'a self, _subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>> {
        Box::pin(async { Ok(false) })
    }

    fn emit(
        &self,
        _role: Grants,
        _ev: Event,
        _raw_cids: Vec<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    fn search_offered(&self) -> bool {
        true
    }

    fn search_posts<'a>(
        &'a self,
        q: &'a str,
        _order: Order,
        _cursor: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Found, XrpcError>> {
        Box::pin(async move {
            if q == "broken" {
                return Err(XrpcError::internal());
            }
            if q == "barred" {
                return Err(XrpcError::new(
                    StatusCode::BAD_GATEWAY,
                    SEARCH_NOT_ALLOWED,
                    None::<&str>,
                ));
            }
            Ok(Found {
                posts: ["1", "2"]
                    .map(|k| FoundPost {
                        uri: format!("at://{DID}/app.bsky.feed.post/{k}"),
                        author: Person {
                            did: DID.to_owned(),
                            handle: "author.example".to_owned(),
                            name: String::new(),
                        },
                        text: format!("<b>cat</b> {k}"),
                        ..FoundPost::default()
                    })
                    .to_vec(),
                cursor: Some("c 2".to_owned()),
            })
        })
    }
}

/// Without a source there is no menu entry and no screen.
#[crate::testing::cairn_test]
async fn no_source_no_search(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (_, html) = e.get("/ui/activity", &t).await;
    assert!(!html.contains("href=\"/ui/search\""));
    assert_eq!(e.get(SEARCH_PATH, &t).await.0, 404);
}

/// The results are drawn as text and go to the workspace, as posts or as
/// their authors; only public posts are taken.
#[crate::testing::cairn_test]
async fn found_posts_go_to_the_workspace(pool: PgPool) {
    let e = env_serving(&pool, Arc::new(Scripted)).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (s, html) = e.get(SEARCH_PATH, &t).await;
    assert_eq!(s, 200);
    assert!(html.contains("href=\"/ui/search\"") && html.contains("Type some words"));
    let (s, html) = e.get("/ui/search?q=cat&sort=latest", &t).await;
    assert_eq!(s, 200);
    // As it is sent: `get` gives the page unescaped.
    let raw = e
        .http
        .get(e.url("/ui/search?q=cat"))
        .header("cookie", &t.cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(raw.contains("cat") && !raw.contains("<b>"), "{raw}");
    assert!(
        html.contains("author.example: <b>cat</b> 1\"")
            && html.contains("author.example: <b>cat</b> 2\"")
            && html.contains("Read from the AppView just now"),
        "two posts, two names: {html}"
    );
    assert!(
        html.contains("cursor=c+2") && html.contains("Open the post"),
        "{html}"
    );
    let (s, html) = e.get("/ui/search?q=broken", &t).await;
    assert_eq!(s, 200);
    assert!(html.contains(UNREAD), "{html}");
    assert!(!html.contains("Read from the AppView just now"), "{html}");
    let (_, html) = e.get("/ui/search?q=barred", &t).await;
    assert!(
        html.contains(NOT_ALLOWED) && !html.contains(UNREAD),
        "{html}"
    );

    let one = format!("at://{DID}/app.bsky.feed.post/1");
    let two = format!("at://{DID}/app.bsky.feed.post/2");
    let closed = format!("at://{DID}/tools.kryphocron.feed.postPrivate/1");
    let send = async |what: &str, subjects: &[&str]| {
        let mut f = vec![("csrf", t.csrf.as_str()), ("what", what)];
        f.extend(subjects.iter().map(|s| ("subject", *s)));
        e.post(ADD_PATH, &t, &f).await.0
    };
    let listed = async || -> Vec<String> {
        sqlx::query_scalar("SELECT subject FROM ui_workspace_item ORDER BY subject")
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    assert_eq!(send("posts", &[&one, &closed]).await, 400);
    assert_eq!(send("posts", &[]).await, 400);
    assert!(listed().await.is_empty());
    assert_eq!(send("authors", &[&one, &two]).await, 303);
    assert_eq!(listed().await, [DID]);
    assert_eq!(send("posts", &[&one, &two]).await, 303);
    assert_eq!(listed().await.len(), 3);
}
