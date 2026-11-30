//! The Thread lens: the appview answers parse into the conversation and the
//! author's replies; a kryphocron post's conversation comes from E5 and what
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
use crate::ui::kryphocron_tests::stored;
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

/// A kryphocron post's conversation and its author's kryphocron replies come from
/// E5 only, under the reveal basis; a public post's from the appview only.
#[crate::testing::cairn_test]
async fn a_kryphocron_anchor_goes_to_e5_only(pool: PgPool) {
    let anchor_uri = kryphocron(AUTHOR, "1");
    let reply = kryphocron(REPLIER, "2");
    let svc = Recording {
        listed: vec![
            listed(&reply, json!({"reply": {"parent": {"uri": anchor_uri}}})),
            // A public post in a kryphocron listing is dropped.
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
    ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "1"))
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
    assert!(f.stored, "kryphocron text only from cairn's copy");
    let uris: Vec<(&str, i32)> = f.items.iter().map(|i| (i.uri.as_str(), i.depth)).collect();
    assert_eq!(uris, [(anchor_uri.as_str(), 0), (reply.as_str(), 1)]);

    // The author's kryphocron replies: E5 author, under the account basis.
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
            more: "",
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
        // A public post's quotes are not listed: no trigger at all.
        assert!(!html.contains(QUOTES_PATH), "{html}");
    }

    // A kryphocron post's case: the quotes partial is only its trigger on
    // first paint, and with no service it lists nothing.
    let kryphocron_uri = kryphocron(AUTHOR, "q");
    ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "q"))
        .insert(&pool)
        .await;
    let (s, html) = e.get(&case_link(&format!("r:{kryphocron_uri}")), &m).await;
    assert_eq!(s, 200, "{html}");
    let quotes = link(QUOTES_PATH, &[("uri", &kryphocron_uri)]);
    assert!(
        html.contains(&format!(
            "hx-get=\"{quotes}\" hx-trigger=\"load\" hx-target=\"this\""
        )),
        "{html}"
    );
    assert!(!html.contains("class=\"thread-msg"), "no message yet");
    let (s, html) = e.swap(&quotes, &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("cannot list the posts quoting it"), "{html}");
    assert!(!html.contains("class=\"thread-msg"), "{html}");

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

/// A kryphocron post's quotes come from E5 `quoteOf` with its URI only, never
/// the appview, and only under the reveal basis: without one nothing is
/// read and no row is listed. A public post's quotes read nothing at all.
#[crate::testing::cairn_test]
async fn quotes_come_from_e5_quote_of_under_the_basis(pool: PgPool) {
    let anchor_uri = kryphocron(AUTHOR, "1");
    let quoting = kryphocron(REPLIER, "2");
    let svc = Recording {
        listed: vec![
            listed(&quoting, json!({})),
            // The anchor itself and a public post are dropped.
            listed(&anchor_uri, json!({})),
            listed(&post(REPLIER, "3"), json!({})),
        ],
        ..Recording::default()
    };
    let dynsvc: &dyn UiService = &svc;
    let mut conn = pool.acquire().await.unwrap();
    let anchor = Subject::record(&anchor_uri).unwrap();

    // No basis: refused before any upstream read.
    let r = read_quotes(Some(dynsvc), &mut conn, &anchor, None).await;
    assert!(
        matches!(&r, Err(Error::Xrpc(x)) if x.body().error == "NotRevealable"),
        "{r:?}"
    );
    assert!(svc.e5.lock().unwrap().is_empty());
    assert!(svc.appview.lock().unwrap().is_empty());

    // A public post: nothing read from any source.
    let public = Subject::record(&post(AUTHOR, "9")).unwrap();
    let f = read_quotes(Some(dynsvc), &mut conn, &public, None)
        .await
        .unwrap();
    assert!(f.items.is_empty());
    assert!(svc.e5.lock().unwrap().is_empty());
    assert!(svc.appview.lock().unwrap().is_empty(), "never the appview");

    // With a report on it: E5 quoteOf with its URI, never the appview.
    ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "1"))
        .insert(&pool)
        .await;
    let f = read_quotes(Some(dynsvc), &mut conn, &anchor, Some("c1".to_owned()))
        .await
        .unwrap();
    assert_eq!(
        *svc.e5.lock().unwrap(),
        [ListBy::QuoteOf(anchor_uri.clone())]
    );
    assert!(svc.appview.lock().unwrap().is_empty(), "never the appview");
    assert!(f.stored, "kryphocron text only from cairn's copy");
    let uris: Vec<(&str, &str)> = f
        .items
        .iter()
        .map(|i| (i.uri.as_str(), i.author.as_str()))
        .collect();
    assert_eq!(uris, [(quoting.as_str(), REPLIER)]);
}

/// An Umbrae post's quotes: E5 `quoteOf` with its URI, under the reveal
/// basis; only Umbrae posts in its own Umbrae are kept; each row shows the
/// text cairn holds, its author the quoting post's own, and carries only a
/// message row's offers.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_posts_quotes_are_its_own_umbrae_s_posts(pool: PgPool) {
    use crate::model::record::{check_version, encode_block, value_from_json};
    use crate::testing::fixtures::EventFixture;

    const OWNER: &str = "did:plc:threadownerzaaaaaaaaaaaa";
    const AT: &str = "2026-11-15T10:00:00.000Z";
    let in_group = |skey: &str, author: &str, rkey: &str| {
        format!("at:space/{OWNER}/tools.umbrae.space/{skey}/{author}/tools.umbrae.post/{rkey}")
    };
    let anchor_uri = in_group("3kgroupaaaaa2", AUTHOR, "3kpostaaaaaa2");
    let quoting = in_group("3kgroupaaaaa2", REPLIER, "3kpostaaaaaa3");
    let elsewhere = in_group("3kgroupbbbbb2", REPLIER, "3kpostaaaaaa4");
    let value = json!({
        "$type": "tools.umbrae.post", "text": "the quoting words", "createdAt": AT,
        "embed": {"$type": "app.bsky.embed.record",
                  "record": {"uri": anchor_uri,
                             "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}}
    });
    let cid = check_version(&value, None).unwrap().cid.canonical();
    sqlx::query(
        "INSERT INTO subject_snapshot
             (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
              fetched_at, observed_at)
         VALUES ($1, $2, $3, $4, 'prism_index', 'given', 'index', false,
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(&quoting)
    .bind(REPLIER)
    .bind(&cid)
    .bind(encode_block(&value_from_json(&value).unwrap()).unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let svc = Recording {
        listed: vec![
            listed(&quoting, json!({})),
            // Another Umbrae's post and a kryphocron post are dropped.
            listed(&elsewhere, json!({})),
            listed(&kryphocron(REPLIER, "5"), json!({})),
        ],
        ..Recording::default()
    };
    let dynsvc: &dyn UiService = &svc;
    let mut conn = pool.acquire().await.unwrap();
    let anchor = Subject::umbrae(&anchor_uri).unwrap();
    assert!(has_quotes(&anchor));

    // No basis: refused before any upstream read.
    let r = read_quotes(Some(dynsvc), &mut conn, &anchor, None).await;
    assert!(
        matches!(&r, Err(Error::Xrpc(x)) if x.body().error == "NotRevealable"),
        "{r:?}"
    );
    assert!(svc.e5.lock().unwrap().is_empty());

    EventFixture::new("modEventLabel", &TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let f = read_quotes(Some(dynsvc), &mut conn, &anchor, None)
        .await
        .unwrap();
    assert_eq!(
        *svc.e5.lock().unwrap(),
        [ListBy::QuoteOf(anchor_uri.clone())]
    );
    assert!(svc.appview.lock().unwrap().is_empty(), "never the appview");
    let uris: Vec<(&str, &str)> = f
        .items
        .iter()
        .map(|i| (i.uri.as_str(), i.author.as_str()))
        .collect();
    assert_eq!(uris, [(quoting.as_str(), REPLIER)]);

    // The rows, for a moderator: the held text, and a message row's offers.
    let who = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        who.cookie.parse().expect("a cookie header"),
    );
    let s = crate::ui::session::current(&pool, &headers)
        .await
        .unwrap()
        .expect("a session");
    let rc = RowCtx::new(&pool, &mut conn, &s).await.unwrap();
    let back = case_link(&format!("r:{anchor_uri}"));
    let rows = rows_of(&rc, &mut conn, &f, None, Some(&back))
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.did, REPLIER);
    assert!(
        rows[0].0.text.contains("the quoting words"),
        "{:?}",
        rows[0].0
    );
    let html = unescape(
        &MessagesTemplate {
            sections: vec![Section {
                kind: "quotes",
                rows,
                ..Section::default()
            }],
            next: String::new(),
            more: "More quotes",
        }
        .render()
        .unwrap(),
    );
    let allowed: std::collections::HashSet<String> = crate::ui::registry::tests::matrix_offers()
        .into_iter()
        .flat_map(|(_, offers)| {
            Actions::of(&row_offers(offers))
                .list
                .iter()
                .map(|a| a.name.to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let got = row_actions(&html);
    assert_eq!(got.len(), 1, "{html}");
    assert!(got[0].contains(&"open".to_owned()), "{html}");
    for name in &got[0] {
        assert!(
            allowed.contains(name),
            "{name} is not a message row's offer"
        );
    }
}
