//! Context and the Private posts listing: context, bound and
//! refusal bullets: the five relations from stored or just-read values only,
//! the anchor-side record-level quote behind the moderator's own reveal, the
//! payload-only quote as two reveals with no stored link, the listings'
//! per-page basis checks before any upstream call, and listings that write
//! nothing.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::reveal_tests::{
    MARK_TEXT, MODERATOR, PP, TRIAGE, count, env, event_on, post, stored, uri, views,
};
use crate::auth::roles::Role;
use crate::clients::pds::{AccountState, RecordPage, Version};
use crate::clients::prism::e5::{ListAnswer, ListBy, ListedPost};
use crate::intake::tests::{AUTHOR, e5_version};
use crate::telemetry::Redacted;
use crate::testing::fixtures::{TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;

const OTHER: &str = "did:plc:contextnonmember";

/// A context reveal's fields (a reveal-time fetch).
fn ctx<'a>(rel: &'a str, anchor: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![("fetch", "1"), ("anchor", anchor), ("relation", rel)]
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
    VersionFixture::new(&TestSubject::private_post(did, rkey), &cid)
        .value(block)
        .insert(pool)
        .await;
    cid
}

async fn context_rows(pool: &PgPool) -> Vec<(String, Option<String>, Option<String>)> {
    sqlx::query_as(
        "SELECT subject_uri, anchor_uri, relation FROM private_view
         WHERE basis = 'context' ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn context_posts_reveal_one_hop_from_an_anchor(pool: PgPool) {
    let e = env(&pool).await;
    let p1 = uri("3kc1");
    let (q1, q2, q3, q4, q5, q6) = (
        other_uri("q1"),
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
    let t = super::reveal_tests::sign_in(&pool, TRIAGE, Role::Triage).await;

    // The screen lists the parent and the clear quote.
    let screen = e.screen(&t.0, &p1).await;
    assert!(screen.contains(&format!("parent: {q1}")), "{screen}");
    assert!(screen.contains(&format!("quote: {q2}")));

    // Parent, root and quote are checked on A's held versions.
    for (target, rel) in [(&q1, "parent"), (&q1, "root"), (&q2, "quote")] {
        *e.index.answer.lock().unwrap() = Some(e5_version(&plain(json!({}))));
        let a = e.reveal(&t, target, &ctx(rel, &p1)).await;
        assert_eq!(a.status, 200, "{rel}: {}", a.body);
    }
    // Reply and quoted-by are checked on R's versions, the fetched one
    // included.
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(
        json!({"reply": {"parent": strong(&p1), "root": strong(&p1)}}),
    )));
    assert_eq!(e.reveal(&t, &q3, &ctx("reply", &p1)).await.status, 200);
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(json!({"embed": embed_record(&p1)}))));
    assert_eq!(e.reveal(&t, &q4, &ctx("quoted_by", &p1)).await.status, 200);
    let rows = context_rows(&pool).await;
    assert_eq!(rows.len(), 5, "one row per context reveal");
    assert_eq!(
        rows[3],
        (q3.clone(), Some(p1.clone()), Some("reply".to_owned()))
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM subject_snapshot WHERE source = 'reveal_fetch'"
        )
        .await,
        4,
        "each context post stored as published"
    );

    // The bound: a reply's reply, the parent's parent, a post in none of
    // A's relations, Q3 as an anchor (no basis of its own).
    let before = views(&pool).await.len();
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(
        json!({"reply": {"parent": strong(&q3), "root": strong(&p1)}}),
    )));
    assert_eq!(e.reveal(&t, &q5, &ctx("reply", &p1)).await.status, 403);
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM subject_snapshot WHERE uri = '{q5}'")
        )
        .await,
        0,
        "a refused context fetch stores no version"
    );
    assert_eq!(e.reveal(&t, &q5, &ctx("reply", &q3)).await.status, 403);
    assert_eq!(e.reveal(&t, &q6, &ctx("parent", &p1)).await.status, 403);
    assert_eq!(e.reveal(&t, &q6, &ctx("root", &p1)).await.status, 403);
    assert_eq!(e.reveal(&t, &q6, &ctx("quote", &p1)).await.status, 403);
    assert_eq!(
        views(&pool).await.len(),
        before,
        "no refused request wrote a row"
    );
    // Context reveals created no basis: Q1 alone is still refused.
    assert_eq!(e.reveal(&t, &q1, &[]).await.status, 403);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        1
    );
}

#[crate::testing::cairn_test]
async fn an_embed_quote_on_the_anchor_needs_the_moderators_own_reveal(pool: PgPool) {
    let e = env(&pool).await;
    let a_uri = uri("3ke1");
    let r = other_uri("re1");
    event_on(&pool, AUTHOR, &format!("{PP}/3ke1")).await;
    // Content form, no payload embed; the record-level embed quotes R.
    let a_cid = hold(
        &pool,
        AUTHOR,
        "3ke1",
        &post("3ke1", json!({"embed": embed_record(&r)})),
    )
    .await;
    let m = super::reveal_tests::sign_in(&pool, MODERATOR, Role::Moderator).await;
    let t = super::reveal_tests::sign_in(&pool, TRIAGE, Role::Triage).await;
    let ctx = [
        ("fetch", "1"),
        ("anchor", a_uri.as_str()),
        ("relation", "quote"),
    ];
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(json!({}))));

    // Not on the screen, and refused before the moderator's reveal of A.
    assert!(!e.screen(&m.0, &a_uri).await.contains(&r));
    assert_eq!(e.reveal(&m, &r, &ctx).await.status, 403);
    let a = e.reveal(&m, &a_uri, &[("cid", &a_cid)]).await;
    assert_eq!(a.status, 200);
    assert!(a.body.contains(&format!("Quotes {r}")), "{}", a.body);
    assert_eq!(e.reveal(&m, &r, &ctx).await.status, 200);
    // Another moderator, who has not revealed that version, is refused.
    assert_eq!(e.reveal(&t, &r, &ctx).await.status, 403);
}

#[crate::testing::cairn_test]
async fn a_payload_only_quote_is_two_reveals_with_no_stored_link(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::TRACE);
    let e = env(&pool).await;
    let a_uri = uri("3kv1");
    let r = other_uri("rv1");
    let not_quoted = other_uri("rv2");
    event_on(&pool, AUTHOR, &format!("{PP}/3kv1")).await;
    let a_cid = hold(
        &pool,
        AUTHOR,
        "3kv1",
        &super::reveal_tests::post_quoting("3kv1", &r),
    )
    .await;
    let t = super::reveal_tests::sign_in(&pool, TRIAGE, Role::Triage).await;

    let a = e.reveal(&t, &a_uri, &[]).await;
    assert_eq!(a.status, 200);
    assert!(
        a.body.contains("checked by revealing this post again"),
        "{}",
        a.body
    );

    let via = |target: &str| {
        vec![
            ("fetch", "1".to_owned()),
            ("anchor", a_uri.clone()),
            ("anchor_cid", a_cid.clone()),
            ("relation", "via_reveal".to_owned()),
            ("uri", target.to_owned()),
        ]
    };
    *e.index.answer.lock().unwrap() = Some(e5_version(&plain(json!({}))));
    let ok = e.reveal_owned(&t, &via(&r)).await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    let rows: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT subject_uri, basis, anchor_uri, relation FROM private_view ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1], (a_uri.clone(), "record".to_owned(), None, None));
    assert_eq!(
        rows[2],
        (
            r.clone(),
            "context".to_owned(),
            None,
            Some("via_reveal".to_owned())
        )
    );
    // R's row is on R's screen, not on A's.
    assert!(e.screen(&t.0, &r).await.contains("via_reveal"));
    assert!(!e.screen(&t.0, &a_uri).await.contains("via_reveal"));

    // A post the payload does not quote: A's row is written, R is refused.
    let refused = e.reveal_owned(&t, &via(&not_quoted)).await;
    assert_eq!(refused.status, 403, "{}", refused.body);
    // Read before the rows are checked: the test's own queries log their
    // text.
    let log = cap.text();
    let rows = views(&pool).await;
    assert_eq!(rows.len(), 4);
    assert!(rows.iter().all(|r| r.1 != not_quoted));
    // Nothing of A's embed is logged: not the refused target, not A's text.
    assert!(log.contains("private_view_written"), "the capture works");
    assert!(!log.contains(MARK_TEXT));
    assert!(!log.contains(&not_quoted), "{log}");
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
    let t = super::reveal_tests::sign_in(&pool, TRIAGE, Role::Triage).await;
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
    let (s, body) = e.get(&t.0, "/ui/private-posts", &[("did", AUTHOR)]).await;
    assert_eq!(s, 403);
    assert!(body.contains("NoAccountBasis"));
    // A record event is no account basis.
    event_on(&pool, AUTHOR, &format!("{PP}/3kl1")).await;
    assert_eq!(
        e.get(&t.0, "/ui/private-posts", &[("did", AUTHOR)]).await.0,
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
    assert!(body.contains(&q3) && body.contains("Reveal as context"));
    assert_eq!(
        e.index.list_calls.lock().unwrap()[0],
        ListBy::ReplyParent(p1.clone())
    );

    // The account's Private posts: prism first, then the author's PDS.
    event_on(&pool, AUTHOR, "").await;
    let before = super::reveal_tests::all_rows(&pool).await;
    let p3 = uri("3kp3");
    *e.index.list.lock().unwrap() = Some(ListAnswer::Page {
        posts: vec![listed(&p3), listed(&other_uri("x"))],
        cursor: None,
        degraded: false,
    });
    let (s, body) = e.get(&t.0, "/ui/private-posts", &[("did", AUTHOR)]).await;
    assert_eq!(s, 200, "{body}");
    assert!(body.contains(&p3));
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
            "/ui/private-posts",
            &[("did", AUTHOR), ("source", "pds")],
        )
        .await;
    assert_eq!(s, 200);
    assert!(body.contains(&p4));
    assert!(
        !body.contains(&p4_bytes),
        "the gated fields are removed: {body}"
    );
    assert!(!body.contains(MARK_TEXT));
    // E5 failing: the section says so and lists from the PDS at once.
    *e.index.list.lock().unwrap() = None;
    let (_, body) = e.get(&t.0, "/ui/private-posts", &[("did", AUTHOR)]).await;
    assert!(body.contains("The listing from prism failed"));
    assert!(body.contains(&p4));
    // An inactive account at its PDS: nothing listed from it.
    *e.pds.account.lock().unwrap() = Some(AccountState::Takendown);
    let calls = *e.pds.list_calls.lock().unwrap();
    let (_, body) = e
        .get(
            &t.0,
            "/ui/private-posts",
            &[("did", AUTHOR), ("source", "pds")],
        )
        .await;
    assert!(body.contains("takendown"), "{body}");
    assert!(!body.contains(&p4));
    assert_eq!(*e.pds.list_calls.lock().unwrap(), calls, "no listRecords");
    // The account screen carries the section; the listing wrote nothing.
    let screen = e.screen(&t.0, AUTHOR).await;
    assert!(screen.contains("Private posts"));
    assert_eq!(super::reveal_tests::all_rows(&pool).await, before);
}
