//! The Thread lens: the appview answers parse into the conversation and the
//! author's replies; a kryphocron post's conversation is the posts its report
//! opened, never from the appview; the page carries only the lazy
//! partials' triggers; and each message's actions are exactly its offers.

use std::sync::Mutex;

use askama::Template;
use futures_util::future::BoxFuture;
use reqwest::header::HeaderMap as ReqHeaders;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Grants, Role, add_member};
use crate::clients::appview::{AuthorPage, parse_author_replies, parse_thread};
use crate::clients::http::Answer;
use crate::config::Mode;
use crate::error::XrpcError;
use crate::intake::tests::{intake, scoped};
use crate::model::events::Event;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};
use crate::ui::kryphocron_tests::{file_report, stored};
use crate::ui::reports_tests::{MODERATOR, env, signed_in_as, unescape};

const AUTHOR: &str = "did:plc:threadauthorzaaaaaaaaaaa";
const REPLIER: &str = "did:plc:threadreplierzaaaaaaaaaa";
const OTHER: &str = "did:plc:threadkryphocronzaaaaaaa";

fn post(did: &str, rkey: &str) -> String {
    format!("at://{did}/app.bsky.feed.post/{rkey}")
}

fn kryphocron(did: &str, rkey: &str) -> String {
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

/// A service that records what the appview was asked for.
#[derive(Default)]
struct Recording {
    appview: Mutex<Vec<String>>,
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

/// The URIs and depths of what a partial read.
fn shape(f: &Fetched) -> Vec<(&str, i32)> {
    f.items.iter().map(|i| (i.uri.as_str(), i.depth)).collect()
}

/// A kryphocron post's conversation is the posts its report opened above it,
/// from what cairn holds: never the appview, no reply below it, and refused
/// while it is closed. A public post's comes from the appview.
#[crate::testing::cairn_test]
async fn a_kryphocron_conversation_is_the_opened_posts(pool: PgPool) {
    let (top, mid, low, below) = (
        kryphocron(OTHER, "0"),
        kryphocron(REPLIER, "1"),
        kryphocron(AUTHOR, "2"),
        kryphocron(REPLIER, "3"),
    );
    for (uri, parent) in [
        (&top, None),
        (&mid, Some(&top)),
        (&low, Some(&mid)),
        (&below, Some(&low)),
    ] {
        let mut v = json!({"$type": "tools.kryphocron.feed.postPrivate",
                           "createdAt": "2026-01-02T00:00:00.000Z", "text": uri});
        if let Some(p) = parent {
            let p = json!({"uri": p,
                "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"});
            v["reply"] = json!({"parent": p, "root": p});
        }
        let (cid, block) = stored(&v);
        let mut at = uri.trim_start_matches("at://").split('/');
        let (did, rkey) = (at.next().unwrap(), at.next_back().unwrap());
        VersionFixture::new(&TestSubject::kryphocron_post(did, rkey), &cid)
            .value(block)
            .insert(&pool)
            .await;
    }
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let team = Viewing::of(&mut conn, MODERATOR).await.unwrap();
    let anchor = Subject::record(&low).unwrap();
    let r = read_opened(&mut conn, &anchor, None, 0, team).await;
    assert!(
        matches!(&r, Err(Error::Xrpc(x)) if x.body().error == "NotRevealable"),
        "{r:?}"
    );

    let event = file_report(&pool, &low).await;
    let h = intake(&pool, scoped(Mode::Community));
    h.opened_pass(&*h.index).await.unwrap();
    let f = read_opened(&mut conn, &anchor, Some(event), 0, team)
        .await
        .unwrap();
    assert!(f.stored, "its text is cairn's copy");
    assert_eq!(
        shape(&f),
        [(top.as_str(), -1), (mid.as_str(), -1), (low.as_str(), 0)]
    );
    assert_eq!(f.earlier, None);
    // From the post above: what is above that one.
    let f = read_opened(
        &mut conn,
        &Subject::record(&mid).unwrap(),
        Some(event),
        0,
        team,
    )
    .await
    .unwrap();
    assert_eq!(shape(&f), [(top.as_str(), -1), (mid.as_str(), 0)]);
    // Off the team, and the reply below: closed.
    let off = Viewing::of(&mut conn, OTHER).await.unwrap();
    assert!(
        read_opened(&mut conn, &anchor, None, 0, off).await.is_err(),
        "off the team"
    );
    let reply = Subject::record(&below).unwrap();
    assert!(
        read_opened(&mut conn, &reply, Some(event), 0, team)
            .await
            .is_err(),
        "the reply below"
    );

    // A public post and an author's replies: the appview.
    let svc = Recording::default();
    let public = Subject::record(&post(AUTHOR, "9")).unwrap();
    let f = read_conversation(Some(&svc as &dyn UiService), &public).await;
    assert!(!f.stored);
    assert_eq!(f.items[0].text, "live words");
    read_author(Some(&svc as &dyn UiService), AUTHOR, None).await;
    assert_eq!(
        *svc.appview.lock().unwrap(),
        [post(AUTHOR, "9"), AUTHOR.to_owned()]
    );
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
            more: "",
            earlier_link: String::new(),
            end: "",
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

    // A kryphocron post's case: its conversation alone, no list of its
    // author's replies nor of the posts quoting it.
    let kryphocron_uri = kryphocron(AUTHOR, "q");
    let event = file_report(&pool, &kryphocron_uri).await;
    let (_, other) = ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "q"))
        .insert(&pool)
        .await;
    let (s, html) = e.get(&case_link(&format!("r:{kryphocron_uri}")), &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(
        html.contains(&format!("hx-get=\"{CONVERSATION_PATH}?")),
        "{html}"
    );
    assert!(html.contains(&format!("event={other}")), "{html}");
    assert!(!html.contains(AUTHOR_PATH), "{html}");
    let conversation = link(
        CONVERSATION_PATH,
        &[("uri", &kryphocron_uri), ("event", &event.to_string())],
    );
    let (s, html) = e.swap(&conversation, &m).await;
    assert_eq!(s, 200, "{html}");
    assert_eq!(html.matches("<li class=\"thread-msg").count(), 1);
    // A closed one: the note alone.
    let shut = link(CONVERSATION_PATH, &[("uri", &kryphocron(AUTHOR, "shut"))]);
    let (s, html) = e.swap(&shut, &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains(opened::CLOSED_WORDS), "{html}");
    assert!(!html.contains("class=\"thread-msg"), "{html}");
    let (s, _) = e.swap("/ui/work/thread/quotes?uri=x", &m).await;
    assert_eq!(s, 404);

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

/// An author listing that names an open kryphocron post draws cairn's copy of
/// it, so it writes the openings log's entry; a public post and a closed one
/// in the same listing write none.
#[crate::testing::cairn_test]
async fn an_author_listing_logs_the_open_post_it_draws(pool: PgPool) {
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    add_member(&pool, OTHER, Role::Triage).await.unwrap();
    for rkey in ["open", "shut"] {
        let (cid, block) = stored(&json!({"$type": "tools.kryphocron.feed.postPrivate",
            "createdAt": "2026-01-02T00:00:00.000Z", "text": format!("words of {rkey}")}));
        VersionFixture::new(&TestSubject::kryphocron_post(AUTHOR, rkey), &cid)
            .value(block)
            .insert(&pool)
            .await;
    }
    let event = file_report(&pool, &kryphocron(AUTHOR, "open")).await;
    let fetched = Fetched {
        items: [
            kryphocron(AUTHOR, "open"),
            kryphocron(AUTHOR, "shut"),
            post(AUTHOR, "public"),
        ]
        .into_iter()
        .map(|uri| ThreadItem {
            uri,
            author: AUTHOR.to_owned(),
            text: "the listing's words".to_owned(),
            ..ThreadItem::default()
        })
        .collect(),
        ..Fetched::default()
    };
    let token = crate::ui::session::create(&pool, MODERATOR).await.unwrap();
    let mut headers = HeaderMap::new();
    let cookie = format!("{}={token}", crate::ui::session::COOKIE);
    headers.insert("cookie", cookie.parse().unwrap());
    let s = crate::ui::session::current(&pool, &headers)
        .await
        .unwrap()
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let rc = RowCtx::new(&pool, &mut conn, &s).await.unwrap();
    let rows = rows_of(&rc, &mut conn, &fetched, None, None, None)
        .await
        .unwrap();
    let texts: Vec<&str> = rows.iter().map(|(m, _)| m.text.as_str()).collect();
    assert_eq!(texts, ["words of open", "", "the listing's words"]);
    let got: Vec<(String, String, Option<i64>)> =
        sqlx::query_as("SELECT uri, how, event_id FROM post_opening")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        got,
        [(kryphocron(AUTHOR, "open"), "case".to_owned(), Some(event))]
    );
}
