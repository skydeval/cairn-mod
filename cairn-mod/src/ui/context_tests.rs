//! Context and the Kryphocron posts listing, their bound and their
//! refusals, decoded on capture: the parent, root and quoted posts of
//! an anchor shown decoded; Capture of an uncaptured one, its edge checked
//! on stored or just-read values only (a quote from the clear `quote`, the
//! record-level `embed` or the decoded content); the listings' per-page
//! basis checks before any upstream call, their held entries decoded, and
//! listings that write nothing.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::kryphocron_tests::{
    MARK_TEXT, MODERATOR, PP, TRIAGE, count, env, event_on, post, post_with, stored, uri, views,
};
use crate::auth::roles::Role;
use crate::clients::pds::{AccountState, RecordPage, Version};
use crate::clients::prism::e5::{ListAnswer, ListBy, ListedPost};
use crate::intake::tests::{AUTHOR, e5_version};
use crate::telemetry::Redacted;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;

const OTHER: &str = "did:plc:contextnonmemberzaaaaaaa";
const PARENT_TEXT: &str = "zq-context-parent-text";

/// A context capture's fields.
fn ctx<'a>(rel: &'a str, anchor: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![("anchor", anchor), ("relation", rel)]
}

fn other_uri(rkey: &str) -> String {
    format!("at://{OTHER}/{PP}/{rkey}")
}

fn strong(u: &str) -> Value {
    json!({"uri": u, "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"})
}

fn embed_record(u: &str) -> Value {
    json!({"$type": "app.bsky.embed.record", "record": strong(u)})
}

/// A text-form `postPrivate` (clear `text`), with `extra`.
fn plain(extra: Value) -> Value {
    let mut v =
        json!({"$type": PP, "createdAt": "2026-01-02T00:00:00.000Z", "text": "plain words"});
    if let Value::Object(e) = extra {
        for (k, x) in e {
            v[k] = x;
        }
    }
    v
}

/// Store `v` as a held version of `u`; returns its CID.
async fn hold(pool: &PgPool, did: &str, rkey: &str, v: &Value) -> String {
    let (cid, block) = stored(v);
    VersionFixture::new(&TestSubject::kryphocron_post(did, rkey), &cid)
        .value(block)
        .insert(pool)
        .await;
    cid
}

/// The Context section of a screen.
fn context_of(screen: &str) -> &str {
    let at = screen.find("id=\"context\"").expect("the Context section");
    let s = &screen[at..];
    &s[..s.find("</section>").unwrap_or(s.len())]
}

/// The anchor's parent (held, encoded) shows decoded in its Context
/// section with no request; a quoted post cairn does not hold is offered
/// Capture; captures one hop from the anchor store the post and write no
/// audit row; the bound refuses the rest.
#[crate::testing::cairn_test]
async fn context_posts_show_decoded_and_capture_one_hop_from_an_anchor(pool: PgPool) {
    let e = env(&pool).await;
    let p1 = uri("3kc1");
    let q1 = uri("3kq1");
    let (q2, q3, q4, q5, q6) = (
        other_uri("q2"),
        other_uri("q3"),
        other_uri("q4"),
        other_uri("q5"),
        other_uri("q6"),
    );
    event_on(&pool, AUTHOR, &format!("{PP}/3kc1")).await;
    hold(
        &pool,
        AUTHOR,
        "3kc1",
        &post(
            "3kc1",
            json!({"reply": {"parent": strong(&q1), "root": strong(&q1)}, "quote": strong(&q2)}),
        ),
    )
    .await;
    hold(
        &pool,
        AUTHOR,
        "3kq1",
        &post_with("3kq1", &json!({"text": PARENT_TEXT}), json!({})),
    )
    .await;
    let t = super::kryphocron_tests::sign_in(&pool, TRIAGE, Role::Triage).await;

    // The parent shows decoded (as parent and root); the quote, not held,
    // is offered Capture with its anchor and relation.
    let screen = e.screen(&t.0, &p1).await;
    let context = context_of(&screen);
    assert!(context.contains(PARENT_TEXT), "{context}");
    assert!(context.contains("parent"), "{context}");
    assert!(context.contains(&q2), "{context}");
    assert!(context.contains("action=\"/ui/capture\""), "{context}");
    assert!(
        context.contains("name=\"relation\" value=\"quote\""),
        "{context}"
    );
    for gone in [
        "Rationale",
        "Reveal as context",
        "encodedContentCodec",
        "audienceList",
    ] {
        assert!(!context.contains(gone), "{gone}: {context}");
    }

    // Quote is checked on A's held versions.
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(json!({}))));
    let a = e.capture(&t, &q2, &ctx("quote", &p1)).await;
    assert_eq!(a.status, 303, "{}", a.body);
    let screen = e.screen(&t.0, &p1).await;
    assert!(context_of(&screen).contains("plain words"), "{screen}");
    // Reply and quoted-by are checked on R's versions, the fetched one
    // included.
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(
        json!({"reply": {"parent": strong(&p1), "root": strong(&p1)}}),
    )));
    assert_eq!(e.capture(&t, &q3, &ctx("reply", &p1)).await.status, 303);
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(json!({"embed": embed_record(&p1)}))));
    assert_eq!(e.capture(&t, &q4, &ctx("quoted_by", &p1)).await.status, 303);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE source = 'reveal_fetch'"
        )
        .await,
        3,
        "each context post stored as published"
    );
    assert!(views(&pool).await.is_empty(), "no audit row");

    // The bound: a reply's reply, a post in none of A's relations, Q3 as an
    // anchor (no basis of its own).
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(
        json!({"reply": {"parent": strong(&q3), "root": strong(&p1)}}),
    )));
    assert_eq!(e.capture(&t, &q5, &ctx("reply", &p1)).await.status, 403);
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM subject_snapshot WHERE uri = '{q5}'")
        )
        .await,
        0,
        "a refused context capture stores no version"
    );
    assert_eq!(e.capture(&t, &q5, &ctx("reply", &q3)).await.status, 403);
    assert_eq!(e.capture(&t, &q6, &ctx("parent", &p1)).await.status, 403);
    assert_eq!(e.capture(&t, &q6, &ctx("root", &p1)).await.status, 403);
    assert_eq!(e.capture(&t, &q6, &ctx("quote", &p1)).await.status, 403);
    // Context captures created no basis: `q2` alone is still refused.
    assert_eq!(e.capture(&t, &q2, &[]).await.status, 403);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        1
    );
}

/// A quote in A's record-level `embed`, or only in A's decoded content, is
/// a context edge like the clear `quote`, for every member.
#[crate::testing::cairn_test]
async fn an_embed_or_content_quote_on_the_anchor_is_an_edge(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    let (a1, a2) = (uri("3ke1"), uri("3kv1"));
    let (r1, r2, not_quoted) = (other_uri("re1"), other_uri("rv1"), other_uri("rv2"));
    event_on(&pool, AUTHOR, &format!("{PP}/3ke1")).await;
    event_on(&pool, AUTHOR, &format!("{PP}/3kv1")).await;
    // Content form, no payload embed; the record-level embed quotes R1.
    hold(
        &pool,
        AUTHOR,
        "3ke1",
        &post("3ke1", json!({"embed": embed_record(&r1)})),
    )
    .await;
    // The payload's embed alone quotes R2.
    hold(
        &pool,
        AUTHOR,
        "3kv1",
        &super::kryphocron_tests::post_quoting("3kv1", &r2),
    )
    .await;
    let m = super::kryphocron_tests::sign_in(&pool, MODERATOR, Role::Moderator).await;
    let t = super::kryphocron_tests::sign_in(&pool, TRIAGE, Role::Triage).await;
    assert!(context_of(&e.screen(&t.0, &a1).await).contains(&r1));
    assert!(context_of(&e.screen(&t.0, &a2).await).contains(&r2));
    for (who, r, a) in [(&m, &r1, &a1), (&t, &r2, &a2)] {
        *e.index.answer.lock().unwrap() = Some(e5_version(&plain(json!({}))));
        let ok = e.capture(who, r, &ctx("quote", a)).await;
        assert_eq!(ok.status, 303, "{}", ok.body);
    }
    // A post the content does not quote is refused, and nothing is read.
    let calls = *e.index.calls.lock().unwrap();
    assert_eq!(
        e.capture(&t, &not_quoted, &ctx("quote", &a2)).await.status,
        403
    );
    assert_eq!(*e.index.calls.lock().unwrap(), calls);
    assert!(views(&pool).await.is_empty());
    // Nothing of A's content is logged.
    assert!(!cap.text().contains(MARK_TEXT));
}

fn listed(u: &str) -> ListedPost {
    ListedPost {
        uri: u.to_owned(),
        cid: "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm".to_owned(),
        created_at: chrono::Utc::now(),
        value: Redacted(
            json!({"$type": PP, "createdAt": "2026-01-02T00:00:00.000Z", "langs": ["en"]}),
        ),
        verified: true,
    }
}

#[crate::testing::cairn_test]
async fn listings_check_the_basis_first_and_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let t = super::kryphocron_tests::sign_in(&pool, TRIAGE, Role::Triage).await;
    let p1 = uri("3kl1");
    // No basis: refused, with no upstream call.
    let (s, body) = e
        .get(
            &t.0,
            "/ui/context",
            &[("anchor", &p1), ("relation", "reply")],
        )
        .await;
    assert_eq!(s, 403);
    assert!(body.contains("NotRevealable"));
    let (s, body) = e
        .get(&t.0, "/ui/kryphocron-posts", &[("did", AUTHOR)])
        .await;
    assert_eq!(s, 403);
    assert!(body.contains("NoAccountBasis"));
    // A record event is no account basis.
    event_on(&pool, AUTHOR, &format!("{PP}/3kl1")).await;
    assert_eq!(
        e.get(&t.0, "/ui/kryphocron-posts", &[("did", AUTHOR)])
            .await
            .0,
        403
    );
    assert!(e.index.list_calls.lock().unwrap().is_empty());
    assert_eq!(*e.pds.list_calls.lock().unwrap(), 0);

    // With the basis: the context listing from prism.
    let q3 = other_uri("q3");
    *e.index.list.lock().unwrap() = Some(ListAnswer::Page {
        posts: vec![listed(&q3)],
        cursor: None,
        degraded: false,
    });
    let (s, body) = e
        .get(
            &t.0,
            "/ui/context",
            &[("anchor", &p1), ("relation", "reply")],
        )
        .await;
    assert_eq!(s, 200, "{body}");
    assert!(
        body.contains(&q3) && body.contains("action=\"/ui/capture\""),
        "{body}"
    );
    assert!(body.contains("name=\"relation\" value=\"reply\""), "{body}");
    assert!(!body.contains("Rationale"), "{body}");
    assert_eq!(
        e.index.list_calls.lock().unwrap()[0],
        ListBy::ReplyParent(p1.clone())
    );

    // The account's Kryphocron posts: prism first, then the author's PDS. A
    // listed post cairn holds shows decoded.
    event_on(&pool, AUTHOR, "").await;
    let p3 = uri("3kp3");
    hold(&pool, AUTHOR, "3kp3", &post("3kp3", json!({}))).await;
    let before = super::kryphocron_tests::all_rows(&pool).await;
    *e.index.list.lock().unwrap() = Some(ListAnswer::Page {
        posts: vec![listed(&p3), listed(&other_uri("x"))],
        cursor: None,
        degraded: false,
    });
    let (s, body) = e
        .get(&t.0, "/ui/kryphocron-posts", &[("did", AUTHOR)])
        .await;
    assert_eq!(s, 200, "{body}");
    assert!(body.contains(&crate::ui::nav::subject_href(&p3)), "{body}");
    assert!(
        body.contains(MARK_TEXT),
        "the held post shows decoded: {body}"
    );
    assert!(
        !body.contains(&other_uri("x")),
        "another author's entry is dropped"
    );
    assert!(body.contains("Continue with the author's PDS"));
    assert_eq!(*e.pds.list_calls.lock().unwrap(), 0, "prism first");
    let p4 = uri("3kp4");
    let p4v = post("3kp4", json!({}));
    let p4_bytes = p4v["encodedContent"]["$bytes"].as_str().unwrap().to_owned();
    *e.pds.page.lock().unwrap() = Some(RecordPage {
        records: vec![Version {
            uri: p4.clone(),
            cid: Some(stored(&p4v).0),
            value: Redacted(p4v),
        }],
        cursor: None,
    });
    let (s, body) = e
        .get(
            &t.0,
            "/ui/kryphocron-posts",
            &[("did", AUTHOR), ("source", "pds")],
        )
        .await;
    assert_eq!(s, 200);
    assert!(body.contains(&p4));
    assert!(
        !body.contains(&p4_bytes),
        "a listed value is never shown: {body}"
    );
    assert!(!body.contains(MARK_TEXT), "not captured: not shown");
    assert!(body.contains("action=\"/ui/capture\""), "{body}");
    // E5 failing: the section says so and lists from the PDS at once.
    *e.index.list.lock().unwrap() = None;
    let (_, body) = e
        .get(&t.0, "/ui/kryphocron-posts", &[("did", AUTHOR)])
        .await;
    assert!(body.contains("The listing from prism failed"));
    assert!(body.contains(&p4));
    // An inactive account at its PDS: nothing listed from it.
    *e.pds.account.lock().unwrap() = Some(AccountState::Takendown);
    let calls = *e.pds.list_calls.lock().unwrap();
    let (_, body) = e
        .get(
            &t.0,
            "/ui/kryphocron-posts",
            &[("did", AUTHOR), ("source", "pds")],
        )
        .await;
    assert!(body.contains("takendown"), "{body}");
    assert!(!body.contains(&p4));
    assert_eq!(*e.pds.list_calls.lock().unwrap(), calls, "no listRecords");
    // The account screen carries the section, its held post decoded; the
    // listing wrote nothing.
    let screen = e.screen(&t.0, AUTHOR).await;
    assert!(screen.contains("Kryphocron posts"));
    let section = &screen[screen.find("id=\"kryphocron-posts\"").unwrap()..];
    assert!(section.contains(MARK_TEXT), "{section}");
    assert_eq!(super::kryphocron_tests::all_rows(&pool).await, before);
}
