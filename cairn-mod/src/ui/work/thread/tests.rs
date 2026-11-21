//! The Thread lens: the appview answers parse into the conversation and the
//! author's replies; a private post's conversation comes from E5 and what
//! cairn holds, never from the appview; the page carries only the lazy
//! partials' triggers; and each message's actions are exactly its offers.

use std::sync::Mutex;

use askama::Template;
use futures_util::future::BoxFuture;
use reqwest::header::HeaderMap as ReqHeaders;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Grants, Role};
use crate::clients::appview::{AuthorPage, parse_author_replies, parse_thread};
use crate::clients::http::Answer;
use crate::clients::prism::e5::ListedPost;
use crate::error::XrpcError;
use crate::model::events::Event;
use crate::telemetry::Redacted;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};
use crate::ui::private_tests::stored;
use crate::ui::reports_tests::{MODERATOR, env, signed_in_as, unescape};

const AUTHOR: &str = "did:plc:threadauthorzaaaaaaaaaaa";
const REPLIER: &str = "did:plc:threadreplierzaaaaaaaaaa";
const OTHER: &str = "did:plc:threadprivatezaaaaaaaaaa";

fn post(did: &str, rkey: &str) -> String {
    format!("at://{did}/app.bsky.feed.post/{rkey}")
}

fn private(did: &str, rkey: &str) -> String {
    format!("at://{did}/tools.kryphocron.feed.postPrivate/{rkey}")
}

fn answer(status: u16, body: &Value) -> Answer {
    Answer {
        status,
        headers: ReqHeaders::new(),
        body: serde_json::to_vec(body).unwrap(),
    }
}

/// A post view.
fn view(uri: &str, did: &str, text: &str, parent: Option<&str>) -> Value {
    let mut record = json!({"$type": "app.bsky.feed.post", "text": text,
                            "createdAt": "2026-11-01T09:30:00.000Z"});
    if let Some(p) = parent {
        record["reply"] =
            json!({"parent": {"uri": p, "cid": "bafy"}, "root": {"uri": p, "cid": "bafy"}});
    }
    json!({"uri": uri, "cid": "bafy", "author": {"did": did, "handle": "x.example"}, "record": record})
}

/// `getPostThread`: the posts above, oldest first (a missing one kept as
/// "not found"), the asked post, then its replies depth first (a blocked
/// one kept as "blocked"); an answer about another post, or not a `200`, is
/// none.
#[test]
fn the_thread_answer_parses_in_conversation_order() {
    let (root, parent, me) = (post(OTHER, "0"), post(REPLIER, "1"), post(AUTHOR, "2"));
    let (r1, r11, r2) = (post(REPLIER, "3"), post(OTHER, "4"), post(OTHER, "5"));
    let body = json!({"thread": {
        "$type": "app.bsky.feed.defs#threadViewPost",
        "post": view(&me, AUTHOR, "the reported words", Some(&parent)),
        "parent": {
            "$type": "app.bsky.feed.defs#threadViewPost",
            "post": view(&parent, REPLIER, "a parent", Some(&root)),
            "parent": {"$type": "app.bsky.feed.defs#notFoundPost", "uri": root, "notFound": true}
        },
        "replies": [
            {"$type": "app.bsky.feed.defs#threadViewPost",
             "post": view(&r1, REPLIER, "first reply", Some(&me)),
             "replies": [{"$type": "app.bsky.feed.defs#threadViewPost",
                          "post": view(&r11, OTHER, "nested reply", Some(&r1))}]},
            {"$type": "app.bsky.feed.defs#blockedPost", "uri": r2, "blocked": true,
             "author": {"did": OTHER}}
        ]
    }});
    let items = parse_thread(&me, &answer(200, &body)).expect("a thread");
    let got: Vec<(&str, &str, i32, &str, &str)> = items
        .iter()
        .map(|i| {
            (
                i.uri.as_str(),
                i.author.as_str(),
                i.depth,
                i.text.as_str(),
                i.gone,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (root.as_str(), "", -2, "", "not found"),
            (parent.as_str(), REPLIER, -1, "a parent", ""),
            (me.as_str(), AUTHOR, 0, "the reported words", ""),
            (r1.as_str(), REPLIER, 1, "first reply", ""),
            (r11.as_str(), OTHER, 2, "nested reply", ""),
            (r2.as_str(), OTHER, 1, "", "blocked"),
        ]
    );
    assert_eq!(items[2].parent.as_deref(), Some(parent.as_str()));
    assert_eq!(items[2].created_at, "2026-11-01T09:30:00.000Z");
    // About another post, a refusal, or no thread: none.
    assert_eq!(parse_thread(&r1, &answer(200, &body)), None);
    assert_eq!(
        parse_thread(&me, &answer(400, &json!({"error": "NotFound"}))),
        None
    );
    assert_eq!(parse_thread(&me, &answer(200, &json!({"feed": []}))), None);
}

/// The author feed keeps the author's own replies only: no repost, no post
/// replying to nothing, no other author's post; the cursor is kept.
#[test]
fn the_author_feed_keeps_the_authors_replies() {
    let reply = post(AUTHOR, "r");
    let body = json!({"cursor": "next-page", "feed": [
        {"post": view(&reply, AUTHOR, "my reply", Some(&post(OTHER, "p")))},
        {"post": view(&post(OTHER, "q"), OTHER, "reposted reply", Some(&post(AUTHOR, "x"))),
         "reason": {"$type": "app.bsky.feed.defs#reasonRepost"}},
        {"post": view(&post(AUTHOR, "t"), AUTHOR, "a top-level post", None)},
        {"post": view(&post(OTHER, "o"), OTHER, "someone else's reply", Some(&reply))}
    ]});
    let page = parse_author_replies(AUTHOR, &answer(200, &body)).expect("a page");
    assert_eq!(page.cursor.as_deref(), Some("next-page"));
    let uris: Vec<&str> = page.posts.iter().map(|p| p.uri.as_str()).collect();
    assert_eq!(uris, [reply.as_str()]);
    assert_eq!(page.posts[0].text, "my reply");
    assert_eq!(
        parse_author_replies(
            AUTHOR,
            &answer(501, &json!({"error": "MethodNotImplemented"}))
        ),
        None
    );
    let empty = parse_author_replies(AUTHOR, &answer(200, &json!({"feed": [], "cursor": ""})));
    assert_eq!(empty, Some(AuthorPage::default()));
}

/// A service that records which source each read went to.
#[derive(Default)]
struct Recording {
    e5: Mutex<Vec<ListBy>>,
    appview: Mutex<Vec<String>>,
    /// What E5 lists.
    listed: Vec<ListedPost>,
}

impl UiService for Recording {
    fn refresh<'a>(&'a self, _subject: &'a Subject) -> BoxFuture<'a, Result<bool, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    fn emit(
        &self,
        _role: Grants,
        _ev: Event,
        _raw_cids: Vec<String>,
    ) -> BoxFuture<'_, Result<i64, XrpcError>> {
        Box::pin(async { Err(XrpcError::internal()) })
    }

    fn list_e5(&self, by: ListBy, _cursor: Option<String>) -> BoxFuture<'_, ListAnswer> {
        self.e5.lock().unwrap().push(by);
        let posts = self.listed.clone();
        Box::pin(async move {
            ListAnswer::Page {
                posts,
                cursor: None,
                degraded: false,
            }
        })
    }

    fn appview_thread<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Option<Vec<ThreadItem>>> {
        self.appview.lock().unwrap().push(uri.to_owned());
        Box::pin(async move {
            Some(vec![ThreadItem {
                uri: uri.to_owned(),
                author: AUTHOR.to_owned(),
                text: "live words".to_owned(),
                ..ThreadItem::default()
            }])
        })
    }

    fn appview_author_replies<'a>(
        &'a self,
        did: &'a str,
        _cursor: Option<String>,
    ) -> BoxFuture<'a, Option<AuthorPage>> {
        self.appview.lock().unwrap().push(did.to_owned());
        Box::pin(async { Some(AuthorPage::default()) })
    }
}

fn listed(uri: &str, value: Value) -> ListedPost {
    ListedPost {
        uri: uri.to_owned(),
        cid: "bafy".to_owned(),
        created_at: Utc::now(),
        value: Redacted(value),
        verified: true,
    }
}

/// A private post's conversation and its author's private replies come from
/// E5 only, under the reveal basis; a public post's from the appview only.
#[crate::testing::cairn_test]
async fn a_private_anchor_goes_to_e5_only(pool: PgPool) {
    let anchor_uri = private(AUTHOR, "1");
    let reply = private(REPLIER, "2");
    let svc = Recording {
        listed: vec![
            listed(&reply, json!({"reply": {"parent": {"uri": anchor_uri}}})),
            // A public post in a private listing is dropped.
            listed(&post(REPLIER, "3"), json!({})),
        ],
        ..Recording::default()
    };
    let dynsvc: &dyn UiService = &svc;
    let mut conn = pool.acquire().await.unwrap();
    let anchor = Subject::record(&anchor_uri).unwrap();

    // No basis of its own: refused before any upstream read.
    let r = read_conversation(Some(dynsvc), &mut conn, &anchor).await;
    assert!(
        matches!(&r, Err(Error::Xrpc(x)) if x.body().error == "NotRevealable"),
        "{r:?}"
    );
    assert!(svc.e5.lock().unwrap().is_empty());
    assert!(svc.appview.lock().unwrap().is_empty());

    // With a report on it: E5 replyParent, never the appview.
    ReportFixture::new(&TestSubject::private_post(AUTHOR, "1"))
        .insert(&pool)
        .await;
    let f = read_conversation(Some(dynsvc), &mut conn, &anchor)
        .await
        .unwrap();
    assert_eq!(
        *svc.e5.lock().unwrap(),
        [ListBy::ReplyParent(anchor_uri.clone())]
    );
    assert!(svc.appview.lock().unwrap().is_empty(), "never the appview");
    assert!(f.stored, "private text only from cairn's copy");
    let uris: Vec<(&str, i32)> = f.items.iter().map(|i| (i.uri.as_str(), i.depth)).collect();
    assert_eq!(uris, [(anchor_uri.as_str(), 0), (reply.as_str(), 1)]);

    // The author's private replies: E5 author, under the account basis.
    svc.e5.lock().unwrap().clear();
    let r = read_author(Some(dynsvc), &mut conn, REPLIER, true, None).await;
    assert!(
        matches!(&r, Err(Error::Xrpc(x)) if x.body().error == "NoAccountBasis"),
        "{r:?}"
    );
    assert!(svc.e5.lock().unwrap().is_empty());
    ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let f = read_author(Some(dynsvc), &mut conn, AUTHOR, true, None)
        .await
        .unwrap();
    assert_eq!(*svc.e5.lock().unwrap(), [ListBy::Author(AUTHOR.to_owned())]);
    assert!(svc.appview.lock().unwrap().is_empty(), "never the appview");
    // Another author's listed post is not the author's reply.
    assert!(f.items.is_empty(), "{:?}", f.items);

    // A public post: the appview only.
    svc.e5.lock().unwrap().clear();
    let public = Subject::record(&post(AUTHOR, "9")).unwrap();
    let f = read_conversation(Some(dynsvc), &mut conn, &public)
        .await
        .unwrap();
    assert!(!f.stored);
    assert_eq!(f.items[0].text, "live words");
    assert_eq!(*svc.appview.lock().unwrap(), [post(AUTHOR, "9")]);
    assert!(svc.e5.lock().unwrap().is_empty(), "no E5 for a public post");
    read_author(Some(dynsvc), &mut conn, AUTHOR, false, None)
        .await
        .unwrap();
    assert!(svc.e5.lock().unwrap().is_empty());
}

/// Each `data-action` inside each message row of `html`, by row.
fn row_actions(html: &str) -> Vec<Vec<String>> {
    html.match_indices("<li class=\"thread-msg")
        .map(|(i, _)| {
            let row = &html[i..i + html[i..].find("</li>").expect("a closed row")];
            row.match_indices("data-action=\"")
                .map(|(j, m)| {
                    let rest = &row[j + m.len()..];
                    rest[..rest.find('"').unwrap()].to_owned()
                })
                .collect()
        })
        .collect()
}

/// A message row renders exactly its offers (its label actions, Escalate and
/// Open, as the registry gives them), over the registry's whole permission
/// matrix, and nothing else.
#[test]
fn each_message_rows_actions_are_exactly_its_offers() {
    let matrix = crate::ui::registry::tests::matrix_offers();
    let mut seen = std::collections::HashSet::new();
    let mut sections = Vec::new();
    let mut want: Vec<Vec<String>> = Vec::new();
    for (i, (_, offers)) in matrix.iter().enumerate() {
        let kept = row_offers(offers.clone());
        for o in &kept {
            assert!(
                matches!(
                    o.id,
                    ActionId::Label(_) | ActionId::LabelPick | ActionId::Escalate | ActionId::Open
                ),
                "{:?}",
                o.id
            );
            seen.insert(if matches!(o.id, ActionId::Label(_)) {
                ActionId::Label(1)
            } else {
                o.id
            });
            assert!(offers.contains(o), "an offer of the registry, unchanged");
        }
        let actions = Actions::of(&kept);
        want.push(actions.list.iter().map(|a| a.name.to_owned()).collect());
        sections.push((
            Message {
                uri: post(AUTHOR, &i.to_string()),
                did: AUTHOR.to_owned(),
                text: "words".to_owned(),
                ..Message::default()
            },
            actions,
        ));
    }
    for id in [
        ActionId::Label(1),
        ActionId::LabelPick,
        ActionId::Escalate,
        ActionId::Open,
    ] {
        assert!(seen.contains(&id), "{id:?} never offered on a row");
    }
    let html = unescape(
        &MessagesTemplate {
            sections: vec![Section {
                kind: "conversation",
                rows: sections,
                ..Section::default()
            }],
            next: String::new(),
        }
        .render()
        .unwrap(),
    );
    assert_eq!(row_actions(&html), want);
}

/// The lens's first paint reads nothing over the network: the post as
/// cairn holds it and the two partials' `hx-get` triggers, no message row;
/// the conversation partial then marks the reported post, with its actions.
#[crate::testing::cairn_test]
async fn the_lazy_partials_never_load_on_first_paint(pool: PgPool) {
    // No service at all: the page must not need one.
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let subject = TestSubject::public_post(AUTHOR, "1");
    let (cid, block) = stored(
        &json!({"$type": "app.bsky.feed.post", "text": "stored words",
                                      "createdAt": "2026-11-01T00:00:00.000Z"}),
    );
    VersionFixture::new(&subject, &cid)
        .value(block)
        .insert(&pool)
        .await;
    let (report, _) = ReportFixture::new(&subject).insert(&pool).await;
    let uri = post(AUTHOR, "1");
    let key = format!("r:{uri}");

    for path in [case_link(&key), PATH.to_owned()] {
        let (s, html) = e.get(&path, &m).await;
        assert_eq!(s, 200, "{html}");
        let conversation = link(CONVERSATION_PATH, &[("uri", &uri)]);
        assert!(
            html.contains(&format!(
                "hx-get=\"{conversation}\" hx-trigger=\"load\" hx-target=\"this\""
            )),
            "{html}"
        );
        let author = link(AUTHOR_PATH, &[("did", AUTHOR)]);
        assert!(html.contains(&format!("hx-get=\"{author}\"")), "{html}");
        assert!(!html.contains("class=\"thread-msg"), "no message yet");
        assert!(html.contains("stored words"));
        assert!(html.contains("data-action=\"open\""));
        assert!(html.contains("<div class=\"work work-thread\" data-layout=\"thread\">"));
    }

    // The partial, with no appview to read: the stored post alone, marked,
    // with its actions back to this case.
    let (s, html) = e.swap(&link(CONVERSATION_PATH, &[("uri", &uri)]), &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("The appview did not answer"), "{html}");
    assert_eq!(html.matches("<li class=\"thread-msg").count(), 1);
    assert!(html.contains("<li class=\"thread-msg level-0 reported\""));
    assert!(html.contains("stored words"));
    let rows = row_actions(&html);
    assert!(rows[0].contains(&"open".to_owned()), "{html}");
    assert!(
        html.contains(&format!("href=\"/ui/reports/{report}\"")),
        "Open goes to the report: {html}"
    );
    // Not a post: no conversation, nothing read.
    let (s, html) = e
        .swap(&link(CONVERSATION_PATH, &[("uri", AUTHOR)]), &m)
        .await;
    assert_eq!(s, 200);
    assert!(html.contains("Not a post"));
    // The author's replies with no appview: a note.
    let (s, html) = e.swap(&link(AUTHOR_PATH, &[("did", AUTHOR)]), &m).await;
    assert_eq!(s, 200);
    assert!(html.contains("cannot list the author's replies"), "{html}");
}
