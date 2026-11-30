//! The report screen's card layout, drawers and Post card: a member's
//! saved order (unknown keys ignored, missing ones after their default
//! predecessor, a card not
//! shown keeping its place), Reset, the CSRF and refusal paths, the closed
//! drawers, and the Post card of a public post (facets escaped, images with
//! alt text, the reported version when edited since) and of a kryphocron post
//! (decoded, with the thread above it).

use serde_json::json;
use sqlx::PgPool;

use super::reports_tests::{MODERATOR, TRIAGE, env, signed_in_as};
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};

fn path(id: i64, rest: &str) -> String {
    format!("/ui/reports/{id}{rest}")
}

/// The card keys of a report screen, in page order.
fn cards(html: &str) -> Vec<String> {
    html.split("data-sort-id=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap().to_owned())
        .collect()
}

async fn saved(pool: &PgPool, did: &str) -> Option<Vec<String>> {
    sqlx::query_scalar("SELECT cards FROM ui_layout WHERE member_did = $1 AND page = 'report'")
        .bind(did)
        .fetch_optional(pool)
        .await
        .unwrap()
}

const DEFAULT: [&str; 8] = [
    "post", "resolve", "summary", "actions", "claim", "activity", "reassign", "subject",
];

#[crate::testing::cairn_test]
async fn a_members_layout_is_saved_reset_and_refused(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (id, _) = ReportFixture::new(&post).insert(&pool).await;
    let (s, html) = e.get(&path(id, ""), &t).await;
    assert_eq!(s, 200, "{html}");
    assert_eq!(cards(&html), DEFAULT, "the default order");
    assert!(html.contains("data-sort-form=\"report-layout\""));
    assert!(html.contains("class=\"layout-reset\""));

    // A save: unknown and repeated keys ignored; the cards sent take the
    // places the cards they name held.
    let (s, loc, _) = e
        .post(
            &path(id, "/layout"),
            &t,
            &[
                ("csrf", &t.csrf),
                ("back", "status=open"),
                ("item", "subject"),
                ("item", "bogus"),
                ("item", "post"),
                ("item", "subject"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(loc, format!("/ui/reports/{id}?status=open"));
    let want = [
        "subject", "resolve", "summary", "actions", "claim", "activity", "reassign", "post",
    ];
    assert_eq!(saved(&pool, TRIAGE).await.unwrap(), want);
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert_eq!(cards(&html), want);
    // Per member: another member keeps the default.
    let (_, html) = e.get(&path(id, ""), &m).await;
    assert_eq!(cards(&html), DEFAULT);

    // No CSRF token: refused, nothing changed.
    let (s, _, _) = e.post(&path(id, "/layout"), &t, &[("item", "post")]).await;
    assert_eq!(s, 403);
    let (s, _, _) = e.post(&path(id, "/layout/reset"), &t, &[]).await;
    assert_eq!(s, 403);
    assert_eq!(saved(&pool, TRIAGE).await.unwrap(), want);
    // Nothing the page has: refused, nothing changed.
    let (s, _, body) = e
        .post(
            &path(id, "/layout"),
            &t,
            &[("csrf", &t.csrf), ("item", "bogus")],
        )
        .await;
    assert_eq!(s, 400);
    assert!(body.contains(super::layout::NOTHING_TO_REORDER), "{body}");
    assert_eq!(saved(&pool, TRIAGE).await.unwrap(), want);

    // A saved list with an unknown key and cards missing: the known ones in
    // their order, each missing one right after its default predecessor.
    sqlx::query("UPDATE ui_layout SET cards = '{activity,gone,post}' WHERE member_did = $1")
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert_eq!(
        cards(&html),
        [
            "activity", "reassign", "subject", "post", "resolve", "summary", "actions", "claim"
        ]
    );

    // A closed report has no Resolve, Actions or Reassign card; a save
    // there keeps their places.
    sqlx::query("UPDATE report SET status = 'closed' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert!(
        !cards(&html)
            .iter()
            .any(|c| c == "actions" || c == "resolve"),
        "{html}"
    );
    let (s, _, _) = e
        .post(
            &path(id, "/layout"),
            &t,
            &[
                ("csrf", &t.csrf),
                ("item", "subject"),
                ("item", "activity"),
                ("item", "post"),
                ("item", "summary"),
                ("item", "claim"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        saved(&pool, TRIAGE).await.unwrap(),
        [
            "subject", "reassign", "activity", "post", "resolve", "summary", "actions", "claim"
        ]
    );

    // Reset: the row goes, the default order is back.
    let (s, loc, _) = e
        .post(
            &path(id, "/layout/reset"),
            &t,
            &[("csrf", &t.csrf), ("back", "")],
        )
        .await;
    assert_eq!(s, 303);
    assert_eq!(loc, format!("/ui/reports/{id}"));
    assert!(saved(&pool, TRIAGE).await.is_none());
    sqlx::query("UPDATE report SET status = 'open' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get(&path(id, ""), &t).await;
    assert_eq!(cards(&html), DEFAULT);
}

const IMAGE: &str = "bafkreidm3nz7peth3rjf7rjdon6fq7m7kxuoc2hmryiiofneyo2hjpofmi";

#[crate::testing::cairn_test]
async fn the_report_screen_shows_the_post_and_closed_drawers(pool: PgPool) {
    use super::kryphocron_tests::stored;
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let did = "did:plc:authorzaaaaaaaaaaaaaaaaa";
    let post = TestSubject::public_post(did, "1");
    let uri = post.uri().unwrap();
    let text = "hi @bob see https://ex.example <b>x</b>";
    let v1 = json!({"$type": "app.bsky.feed.post", "text": "the first words",
                    "createdAt": "2026-01-01T00:00:00.000Z"});
    let v2 = json!({
        "$type": "app.bsky.feed.post",
        "text": text,
        "createdAt": "2026-01-02T00:00:00.000Z",
        "facets": [
            {"index": {"byteStart": 3, "byteEnd": 7},
             "features": [{"$type": "app.bsky.richtext.facet#mention", "did": "did:plc:bobzaaaaaaaaaaaaaaaaaaaa"}]},
            {"index": {"byteStart": 12, "byteEnd": 30},
             "features": [{"$type": "app.bsky.richtext.facet#link", "uri": "https://ex.example"}]}
        ],
        "embed": {"$type": "app.bsky.embed.images", "images": [
            {"alt": "a cat on a mat", "image": {"$type": "blob", "ref": {"$link": IMAGE},
                                                "mimeType": "image/png", "size": 10}}
        ]}
    });
    let (cid1, block1) = stored(&v1);
    let (cid2, block2) = stored(&v2);
    VersionFixture::new(&post, &cid1)
        .value(block1)
        .insert(&pool)
        .await;
    VersionFixture::new(&post, &cid2)
        .value(block2)
        .insert(&pool)
        .await;
    let (id, ev) = ReportFixture::new(&post).insert(&pool).await;
    sqlx::query(
        "INSERT INTO report_snapshot (event_id, uri, reported_cid, status)
         VALUES ($1, $2, $3, 'matched')",
    )
    .bind(ev)
    .bind(&uri)
    .bind(&cid1)
    .execute(&pool)
    .await
    .unwrap();
    // The raw page: what the browser gets, escaping and all.
    let r = e
        .http
        .get(e.url(&path(id, "")))
        .header("cookie", &t.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let raw = r.text().await.unwrap();
    assert!(raw.contains("id=\"post-preview\""), "{raw}");
    assert!(raw.contains("&lt;b&gt;x&lt;&#x2f;b&gt;") || raw.contains("&lt;b&gt;x&lt;/b&gt;"));
    assert!(!raw.contains("<b>x</b>"), "record text is escaped");
    let html = super::reports_tests::unescape(&raw);
    let preview = &html[html.find("id=\"post-preview\"").unwrap()..];
    let preview = &preview[..preview.find("</section>").unwrap()];
    for want in [
        "class=\"facet-mention\" href=\"/ui/subject?subject=did%3Aplc%3Abobzaaaaaaaaaaaaaaaaaaaa\">@bob</a>",
        "class=\"facet-link\" href=\"https://ex.example/\"",
        &format!("src=\"/ui/media/public/{did}/{IMAGE}\" alt=\"a cat on a mat\""),
        "2026-01-02T00:00:00.000Z",
        "edited since the report",
        "id=\"drawer-reported-version\"",
        "the first words",
    ] {
        assert!(preview.contains(want), "{want}: {preview}");
    }
    // The drawers: each action and activity form in a closed one.
    for id in [
        "drawer-acknowledge",
        "drawer-escalate",
        "drawer-comment",
        "drawer-tag",
        "drawer-resolve-appeal",
        "drawer-note",
        "drawer-public-note",
        "drawer-activity-escalate",
        "drawer-no-action",
    ] {
        assert!(
            html.contains(&format!("<details class=\"drawer\" id=\"{id}\"><summary>")),
            "{id}"
        );
    }
    for d in html.split("<details").skip(1) {
        let tag = &d[..d.find('>').unwrap()];
        assert!(!tag.contains(" open"), "no drawer starts open: {tag}");
    }
    let ack = &html[html.find("id=\"drawer-acknowledge\"").unwrap()..];
    let ack = &ack[..ack.find("</details>").unwrap()];
    assert!(ack.contains("class=\"action-acknowledge\""));
}

/// A captured kryphocron post renders decoded on the report page, with no
/// POST and no audit row; the posts it replies to show above it, oldest
/// first, a parent cairn has not captured as a stub with a link.
#[crate::testing::cairn_test]
async fn a_captured_kryphocron_post_renders_decoded_on_the_report_page(pool: PgPool) {
    use super::kryphocron_tests::{MARK_TEXT, post, post_with, sign_in, stored, views};
    let e = super::kryphocron_tests::env(&pool).await;
    let author = crate::intake::tests::AUTHOR;
    let parent = format!("at://{author}/app.bsky.feed.post/3kparent");
    let grand = "at://did:plc:elderzaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kgrand".to_owned();
    let reply = |u: &str| {
        json!({"reply": {"parent": {"uri": u, "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"},
                                           "root": {"uri": u, "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}}})
    };
    let (cid, block) = stored(&post("3kp1", reply(&parent)));
    let subject = TestSubject::kryphocron_post(author, "3kp1");
    VersionFixture::new(&subject, &cid)
        .value(block)
        .insert(&pool)
        .await;
    // The parent is a captured public post replying to one cairn never
    // captured.
    let mut pv = json!({"$type": "app.bsky.feed.post", "text": "zq-parent-words",
                        "createdAt": "2026-01-01T00:00:00.000Z"});
    pv["reply"] = reply(&grand)["reply"].clone();
    let (pcid, pblock) = stored(&pv);
    VersionFixture::new(&TestSubject::public_post(author, "3kparent"), &pcid)
        .value(pblock)
        .insert(&pool)
        .await;
    let (id, _) = ReportFixture::new(&subject).insert(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (s, html) = e.get(&m.0, &path(id, ""), &[]).await;
    assert_eq!(s, 200, "{html}");
    let preview = &html[html.find("id=\"post-preview\"").unwrap()..];
    let preview = &preview[..preview.find("</section>").unwrap()];
    // The positive control: the decoded text is on the card, with its tag
    // facet and its external card; nothing asks for a reveal.
    assert!(preview.contains(MARK_TEXT), "{preview}");
    assert!(preview.contains("class=\"facet-tag\""), "{preview}");
    assert!(preview.contains("class=\"post-external\""), "{preview}");
    assert!(!html.contains("held for a reveal"), "{html}");
    assert!(!html.contains("Rationale"), "{html}");
    assert!(!html.contains("action=\"/ui/reveal\""), "{html}");
    // The thread: the uncaptured grandparent, then the parent, then the
    // focused post.
    let stub = preview
        .find("Not captured by cairn")
        .expect("the grandparent's stub");
    let words = preview.find("zq-parent-words").expect("the parent");
    let focused = preview.find("thread-post focused").unwrap();
    assert!(stub < words && words < focused, "{preview}");
    assert!(
        preview.contains(&crate::ui::nav::subject_href(&grand)),
        "{preview}"
    );
    assert!(views(&pool).await.is_empty(), "no reveal row");

    // A block that does not decode says so.
    let broken = post_with("3kother", &json!({"text": "x"}), json!({}));
    let (bcid, bblock) = stored(&broken);
    let other = TestSubject::kryphocron_post(author, "3kp2");
    VersionFixture::new(&other, &bcid)
        .value(bblock)
        .insert(&pool)
        .await;
    let (id, _) = ReportFixture::new(&other).insert(&pool).await;
    let (s, html) = e.get(&m.0, &path(id, ""), &[]).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("The stored block does not decode."), "{html}");
}
