//! The network pages, over a service that answers from a script and keeps
//! what it was asked.

use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::{Grants, Role};
use crate::model::events::Event;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::ui::reports_tests::{TRIAGE, cbor, env_serving, signed_in_as};
use crate::xrpc::appview_reads::People;

const DID: &str = "did:plc:networkauthorzaaaaaaaaaa";
const FAN: &str = "did:plc:networkfanzaaaaaaaaaaaaa";
const CID_A: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";
const CID_B: &str = "bafyreic2r5sxsrvookhn3tduwrsrzc7ymhq2e3mulvm45lurw5k7iwtkey";

/// Answers every read with its script and keeps the addresses asked.
#[derive(Debug, Default)]
struct Scripted {
    value: Value,
    people: People,
    fails: bool,
    asked: Mutex<Vec<String>>,
}

impl Scripted {
    fn ask<T: Send + 'static>(&self, what: String, v: T) -> BoxFuture<'_, Result<T, XrpcError>> {
        self.asked.lock().unwrap().push(what);
        let fails = self.fails;
        Box::pin(async move {
            if fails {
                Err(XrpcError::internal())
            } else {
                Ok(v)
            }
        })
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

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

    fn post_versions<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<Value, XrpcError>> {
        self.ask(uri.to_owned(), self.value.clone())
    }

    fn record_view<'a>(
        &'a self,
        uri: &'a str,
        cid: &'a str,
    ) -> BoxFuture<'a, Result<Value, XrpcError>> {
        self.ask(format!("{uri} {cid}"), self.value.clone())
    }

    fn network_profile<'a>(&'a self, did: &'a str) -> BoxFuture<'a, Result<Value, XrpcError>> {
        self.ask(did.to_owned(), self.value.clone())
    }

    fn people<'a>(
        &'a self,
        _list: List,
        subject: &'a str,
        _cursor: Option<&'a str>,
    ) -> BoxFuture<'a, Result<People, XrpcError>> {
        self.ask(subject.to_owned(), self.people.clone())
    }
}

fn post_uri() -> String {
    format!("at://{DID}/app.bsky.feed.post/3k1")
}

/// The words a version's text is made of, by kind.
fn pieces(old: &str, new: &str) -> Vec<(&'static str, String)> {
    diff(old, new)
        .into_iter()
        .map(|p| (p.kind, p.text))
        .collect()
}

#[test]
fn a_diff_is_by_word() {
    let p = |k, t: &str| (k, t.to_owned());
    assert_eq!(
        pieces("a red cat", "a blue cat"),
        [
            p("", "a "),
            p("del", "red"),
            p("ins", "blue"),
            p("", " cat")
        ]
    );
    assert_eq!(pieces("same", "same"), [p("", "same")]);
    assert_eq!(pieces("", "new"), [p("ins", "new")]);
    assert_eq!(pieces("old", ""), [p("del", "old")]);
    // Too long to compare: the new text alone.
    let long = "a ".repeat(2000);
    assert_eq!(pieces(&long, "b c"), pieces(&long, "b c"));
    assert_eq!(pieces(&long, &"b ".repeat(2000)).len(), 1);
}

/// Every address but an account's or a public record's gets one answer, and
/// nobody is asked about it.
#[crate::testing::cairn_test]
async fn a_guarded_post_is_refused_and_asked_of_nobody(pool: PgPool) {
    let svc = Arc::new(Scripted::default());
    let e = env_serving(&pool, svc.clone()).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    // One cairn holds, one it does not.
    let held = TestSubject::kryphocron_post(DID, "3kheld");
    VersionFixture::new(&held, CID_A)
        .value(cbor(json!({"text": "held"})))
        .insert(&pool)
        .await;
    let mut said = Vec::new();
    for uri in [
        held.uri().unwrap(),
        format!("at://{DID}/tools.kryphocron.feed.postPrivate/3kmissing"),
        format!("at:space/{DID}/x"),
        format!("at://{DID}/app.bsky.graph.block/3k1"),
    ] {
        for show in ["versions", "likes", "view", ""] {
            let q = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("subject", &uri)
                .append_pair("show", show)
                .finish();
            let (status, html) = e.get(&format!("{NETWORK_PATH}?{q}"), &t).await;
            assert_eq!(status, 400, "{uri} {show}");
            assert!(html.contains(NOT_HERE), "{html}");
            said.push(html);
        }
    }
    let subject = Subject::record(&held.uri().unwrap()).unwrap();
    assert!(links(&subject).is_empty());
    said.dedup();
    assert_eq!(said.len(), 1, "the same page for each");
    assert!(svc.asked().is_empty());
}

/// The subject screen links to the pages and asks nothing itself.
#[crate::testing::cairn_test]
async fn the_subject_screen_links_and_asks_nothing(pool: PgPool) {
    let svc = Arc::new(Scripted::default());
    let e = env_serving(&pool, svc.clone()).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (_, html) = e.get(&format!("/ui/subject?subject={DID}"), &t).await;
    assert!(html.contains("/ui/reports?account=did%3Aplc"), "{html}");
    for show in ["followers", "follows", "links"] {
        assert!(html.contains(&format!("&show={show}\"")), "{show}");
    }
    let (_, html) = e
        .get(&format!("/ui/subject?subject={}", post_uri()), &t)
        .await;
    assert!(html.contains("&show=versions\"") && html.contains("&show=likes\""));
    let (_, html) = e
        .get(
            &format!("/ui/subject?subject=at://{DID}/tools.kryphocron.feed.postPrivate/3k1"),
            &t,
        )
        .await;
    assert!(!html.contains(NETWORK_PATH), "{html}");
    assert!(svc.asked().is_empty());
}

/// A page of accounts shows hostile names as text and adds the ticked ones.
#[crate::testing::cairn_test]
async fn accounts_page_and_go_to_the_workspace(pool: PgPool) {
    let svc = Arc::new(Scripted {
        people: People {
            people: vec![Person {
                did: FAN.to_owned(),
                handle: "fan.example".to_owned(),
                name: "<script>alert(1)</script>".to_owned(),
            }],
            cursor: Some("a&b".to_owned()),
        },
        ..Scripted::default()
    });
    let e = env_serving(&pool, svc.clone()).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let here = format!("{NETWORK_PATH}?subject={DID}&show=followers");
    let raw = e
        .http
        .get(e.url(&here))
        .header("cookie", &t.cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!raw.contains("<script>alert"), "{raw}");
    let (_, html) = e.get(&here, &t).await;
    assert!(
        html.contains("@fan.example") && html.contains("cursor=a%26b"),
        "{html}"
    );
    assert_eq!(svc.asked(), [DID, DID]);
    let form = [("csrf", t.csrf.as_str()), ("subject", FAN), ("back", &here)];
    let (status, to, _) = e.post(ADD_PATH, &t, &form).await;
    assert_eq!((status, to), (303, format!("{here}&outcome=in-workspace")));
    let mine: Vec<String> =
        sqlx::query_scalar("SELECT subject FROM ui_workspace_item WHERE member_did = $1")
            .bind(TRIAGE)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(mine, [FAN]);
    // Not an account, nobody ticked, no token.
    let post = post_uri();
    for form in [
        vec![("csrf", t.csrf.as_str()), ("subject", post.as_str())],
        vec![("csrf", t.csrf.as_str())],
    ] {
        assert_eq!(e.post(ADD_PATH, &t, &form).await.0, 400);
    }
    assert_eq!(e.post(ADD_PATH, &t, &[("subject", FAN)]).await.0, 403);
}

/// Each version with its words against the one before, what changed and how
/// many reports named it.
#[crate::testing::cairn_test]
async fn versions_show_what_changed(pool: PgPool) {
    let record = |text: &str, alt: &str| {
        json!({"text": text, "langs": ["en"], "createdAt": "2026-11-01T00:00:00Z",
               "embed": {"images": [{"alt": alt, "image": {"ref": "x"}}]}})
    };
    let svc = Arc::new(Scripted {
        value: json!({"uri": post_uri(), "versions": [
            {"uri": post_uri(), "cid": CID_B, "editedAt": "2026-11-01T00:05:00Z",
             "record": record("a blue cat", "one")},
            {"uri": post_uri(), "cid": CID_A, "record": record("a red cat", "one")}]}),
        ..Scripted::default()
    });
    let e = env_serving(&pool, svc).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let post = TestSubject::public_post(DID, "3k1");
    for _ in 0..2 {
        let (_, event) = crate::testing::fixtures::ReportFixture::new(&post)
            .insert(&pool)
            .await;
        sqlx::query(
            "INSERT INTO report_snapshot (event_id, uri, reported_cid, status) VALUES ($1, $3, $2, 'matched')
             ON CONFLICT (event_id) DO UPDATE SET reported_cid = excluded.reported_cid",
        )
        .bind(event)
        .bind(CID_A)
        .bind(post_uri())
        .execute(&pool)
        .await
        .unwrap();
    }
    let (status, html) = e
        .get(
            &format!("{NETWORK_PATH}?subject={}&show=versions", post_uri()),
            &t,
        )
        .await;
    assert_eq!(status, 200);
    assert!(
        html.contains("a <del>red</del><ins>blue</ins> cat"),
        "{html}"
    );
    assert!(html.contains("Changed: text</p>"), "{html}");
    assert!(html.contains("Original") && html.contains("Edit 1"));
    assert!(html.contains("2 reports of this version"), "{html}");
    assert!(html.contains("0 reports of this version"));
}

/// Another app's record: cairn's copy as text, and the view of that version;
/// nothing remote is drawn.
#[crate::testing::cairn_test]
async fn another_apps_record_is_text_and_links(pool: PgPool) {
    let uri = format!("at://{DID}/social.grain.gallery/3k1");
    let svc = Arc::new(Scripted {
        value: json!({"view": {"$type": "app.bsky.embed.external#viewGallery",
            "uri": "https://grain.example/g", "title": "T",
            "items": [{"alt": "a cat", "thumbnail": "https://cdn.example/t.jpg"}]}}),
        ..Scripted::default()
    });
    let e = env_serving(&pool, svc.clone()).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let page = format!("{NETWORK_PATH}?subject={uri}");
    // cairn holds no version: nothing to ask about.
    let (_, html) = e.get(&page, &t).await;
    assert!(html.contains("cairn holds no version"), "{html}");
    assert!(svc.asked().is_empty());
    let s = TestSubject::record(DID, "social.grain.gallery", "3k1");
    VersionFixture::new(&s, CID_A)
        .value(cbor(
            json!({"title": "Holiday", "description": "By the sea"}),
        ))
        .insert(&pool)
        .await;
    let (_, html) = e.get(&page, &t).await;
    assert!(
        html.contains("Holiday") && html.contains("By the sea"),
        "{html}"
    );
    assert!(html.contains("href=\"https://grain.example/g\"") && html.contains("a cat"));
    assert!(!html.contains("cdn.example"));
    assert_eq!(svc.asked(), [format!("{uri} {CID_A}")]);
    // The Post card shows the same copy.
    let (_, html) = e.get(&format!("/ui/subject?subject={uri}"), &t).await;
    assert!(html.contains("Holiday"), "{html}");
}

/// Profile links: hostile addresses are text; an AppView that can't be read
/// gives a clear line.
#[crate::testing::cairn_test]
async fn profile_links_are_checked(pool: PgPool) {
    let svc = Arc::new(Scripted {
        value: json!({"did": DID, "links": [
            {"uri": format!("at://{DID}/app.bsky.actor.link/3k1"), "url": "https://shop.example/x"},
            {"uri": format!("at://{FAN}/app.bsky.actor.link/3k2"), "url": "javascript:alert(1)",
             "title": "Click"}]}),
        ..Scripted::default()
    });
    let e = env_serving(&pool, svc).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let page = format!("{NETWORK_PATH}?subject={DID}&show=links");
    let (_, html) = e.get(&page, &t).await;
    assert!(html.contains("<bdi>shop.example</bdi>"), "{html}");
    assert!(html.contains("No usable web address."));
    assert!(!html.contains("href=\"javascript"));
    assert_eq!(html.matches("Review this link's record").count(), 1);
    let down = Arc::new(Scripted {
        fails: true,
        ..Scripted::default()
    });
    let e = env_serving(&pool, down).await;
    let (status, html) = e.get(&page, &t).await;
    assert_eq!(status, 200);
    assert!(html.contains(UNREAD), "{html}");
}
