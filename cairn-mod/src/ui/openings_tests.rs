//! The openings log: each screen that draws an open kryphocron or Umbrae post
//! writes the entry it should and no other, a failed write shows no content,
//! and the log's own screen, which only the owner and whoever they choose may
//! open.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::kryphocron_tests::{
    BLOB, Env, MODERATOR, TRIAGE, count, env, file_report, post_with, sign_in, stored, uri,
};
use super::openings::{CLEAR_PATH, CLIENT_WORDS, EXPORT_PATH, OPENINGS_PATH};
use crate::auth::roles::Role;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, intake, scoped};
use crate::model::events::APPEAL_REASONS;
use crate::testing::fixtures::{EventFixture, ReportFixture, TestSubject, VersionFixture};
use crate::testing::log_capture::Capture;

const CID: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";
const OWNER: &str = "did:plc:openingsownerzaaaaaaaaaa";
const ALL: &str = "SELECT count(*) FROM post_opening";

/// A row of the log: the post's record key, how, the report's event, and
/// whether the member filed one.
type Row = (String, String, Option<i64>, bool);

/// The log's rows of `member`, oldest first.
pub(super) async fn rows(pool: &PgPool, member: &str) -> Vec<Row> {
    sqlx::query_as(
        "SELECT regexp_replace(uri, '^.*/', ''), how, event_id, own_report
         FROM post_opening WHERE member_did = $1 ORDER BY id",
    )
    .bind(member)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn empty(pool: &PgPool) {
    sqlx::query("DELETE FROM post_opening")
        .execute(pool)
        .await
        .unwrap();
}

/// Move every entry `minutes` into the past.
async fn age(pool: &PgPool, minutes: i32) {
    sqlx::query("UPDATE post_opening SET opened_at = opened_at - make_interval(mins => $1)")
        .bind(minutes)
        .execute(pool)
        .await
        .unwrap();
}

/// `(post, how)` of each of `rows`.
fn seen(rows: &[Row]) -> BTreeSet<(&str, &str)> {
    rows.iter().map(|r| (r.0.as_str(), r.1.as_str())).collect()
}

fn words(rkey: &str) -> String {
    format!("zq-words-of-{rkey}-end")
}

/// cairn holds the kryphocron post `rkey` with `content`, replying to
/// `parent`.
async fn hold(pool: &PgPool, rkey: &str, content: &Value, parent: Option<&str>) {
    let extra = parent.map_or_else(
        || json!({}),
        |p| {
            let r = json!({"uri": uri(p), "cid": CID});
            json!({"reply": {"parent": r, "root": r}})
        },
    );
    let (cid, block) = stored(&post_with(rkey, content, extra));
    VersionFixture::new(&TestSubject::kryphocron_post(AUTHOR, rkey), &cid)
        .value(block)
        .insert(pool)
        .await;
}

fn image_only() -> Value {
    json!({"text": "", "embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "",
        "image": {"$type": "blob", "ref": {"$link": BLOB}, "mimeType": "image/jpeg", "size": 10}}]}})
}

/// `by` reports the kryphocron post `rkey`: the report's id and event.
async fn report(pool: &PgPool, rkey: &str, by: &str) -> (i64, i64) {
    let mut r = ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, rkey));
    by.clone_into(&mut r.reporter);
    r.insert(pool).await
}

const PUBLIC_REPORTER: &str = "did:plc:reporterzaaaaaaaaaaaaaaa";

/// The posts above every reported one open.
async fn climb(pool: &PgPool) {
    let h = intake(pool, scoped(Mode::Community));
    for _ in 0..3 {
        h.opened_pass(&*h.index).await.unwrap();
        sqlx::query("UPDATE opened_post SET next_at = clock_timestamp() - interval '1 second'")
            .execute(pool)
            .await
            .unwrap();
    }
}

/// `member` works in `layout`.
async fn layout(pool: &PgPool, member: &str, layout: &str) {
    sqlx::query(
        "INSERT INTO ui_preference (member_did, layout, updated_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (member_did) DO UPDATE SET layout = EXCLUDED.layout",
    )
    .bind(member)
    .bind(layout)
    .execute(pool)
    .await
    .unwrap();
}

/// A thread and three more reported posts: `top` above `mid` above `low`,
/// which quotes `quo`; `low`, `quo`, `rep` and `pic` (an image, no text) each
/// reported, `low` first. Returns the report on `low`.
async fn posts(pool: &PgPool) -> (i64, i64) {
    hold(pool, "top", &json!({"text": words("top")}), None).await;
    hold(pool, "mid", &json!({"text": words("mid")}), Some("top")).await;
    let quoting = json!({"text": words("low"), "embed": {"$type": "app.bsky.embed.record",
        "record": {"uri": uri("quo"), "cid": CID}}});
    hold(pool, "low", &quoting, Some("mid")).await;
    hold(pool, "quo", &json!({"text": words("quo")}), None).await;
    hold(pool, "rep", &json!({"text": words("rep")}), None).await;
    hold(pool, "pic", &image_only(), None).await;
    let low = report(pool, "low", PUBLIC_REPORTER).await;
    for r in ["quo", "rep", "pic"] {
        report(pool, r, PUBLIC_REPORTER).await;
    }
    // The Queue lists subjects by their review state.
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, last_reported_at, created_at, updated_at)
         SELECT DISTINCT did, record_path, 'open', clock_timestamp(), clock_timestamp(),
                clock_timestamp()
         FROM report",
    )
    .execute(pool)
    .await
    .unwrap();
    climb(pool).await;
    low
}

/// A member whose instance role is a new one with `perms`.
async fn instance_member(pool: &PgPool, did: &str, perms: &[&str]) -> (String, String) {
    sqlx::query(
        "INSERT INTO role (name, rank, permissions, ozone_token, created_at, updated_at, updated_by)
         VALUES ($1, (SELECT max(rank) + 1 FROM role), $2, 'tools.ozone.team.defs#roleTriage',
                 clock_timestamp(), clock_timestamp(), 'operator')",
    )
    .bind(format!("role of {did}"))
    .bind(perms)
    .execute(pool)
    .await
    .unwrap();
    let m = sign_in(pool, did, Role::Moderator).await;
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE name = $2) WHERE did = $1",
    )
    .bind(did)
    .bind(format!("role of {did}"))
    .execute(pool)
    .await
    .unwrap();
    m
}

async fn owner(pool: &PgPool) -> (String, String) {
    let m = sign_in(pool, OWNER, Role::Admin).await;
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = 'owner')
         WHERE did = $1",
    )
    .bind(OWNER)
    .execute(pool)
    .await
    .unwrap();
    m
}

async fn posted(
    e: &Env,
    who: &(String, String),
    path: &str,
    fields: &[(&str, &str)],
) -> (u16, String, String) {
    let mut form = vec![("csrf", who.1.as_str())];
    form.extend_from_slice(fields);
    let r = e
        .http
        .post(format!("http://{}{path}", e.addr))
        .header("cookie", &who.0)
        .form(&form)
        .send()
        .await
        .unwrap();
    let to = r
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (r.status().as_u16(), to, r.text().await.unwrap())
}

/// Each screen writes an entry for each open kryphocron post whose content it
/// draws, and for no other: not for the cases it read to choose one, nor for
/// an image-only post in a list that draws text alone.
#[crate::testing::cairn_test]
async fn each_screen_logs_the_posts_it_draws(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    let (id, event) = posts(&pool).await;
    for r in ["low", "quo", "rep", "pic"] {
        super::workspace::add(&pool, MODERATOR, &uri(r))
            .await
            .unwrap();
    }
    let (low, ev, one) = (uri("low"), event.to_string(), id.to_string());
    let key = format!("r:{low}");
    let page = format!("/ui/reports/{id}");
    let case = |r: &'static [&'static str]| r.iter().map(|p| (*p, "case")).collect::<Vec<_>>();
    let list = |r: &'static [&'static str]| r.iter().map(|p| (*p, "list")).collect::<Vec<_>>();
    let whole = case(&["low", "quo", "mid", "top"]);
    let post = case(&["low", "quo"]);
    let texts = list(&["low", "quo", "rep"]);
    let all = list(&["low", "quo", "rep", "pic"]);
    let mut pane = post.clone();
    pane.push(("rep", "list"));
    type Screen<'a> = (&'a str, Vec<(&'a str, &'a str)>, Vec<(&'a str, &'a str)>);
    let screens: Vec<Screen<'_>> = vec![
        ("/ui/subject", vec![("subject", &low)], whole.clone()),
        ("/ui/manual", vec![("q", &low)], whole.clone()),
        (&page, vec![], whole.clone()),
        (
            "/ui/thread-above",
            vec![("post", &low), ("event", &ev), ("page", "0")],
            case(&["mid", "top"]),
        ),
        ("/ui/work/focus", vec![], post.clone()),
        ("/ui/work/case", vec![("report", &one)], post.clone()),
        ("/ui/work/stack", vec![], post.clone()),
        ("/ui/work/thumb", vec![], whole),
        ("/ui/work/thread", vec![("case", &key)], post),
        (
            "/ui/work/thread/conversation",
            vec![("uri", &low), ("event", &ev)],
            case(&["low", "mid", "top"]),
        ),
        ("/ui/work/inbox/pane", vec![("case", &key)], pane),
        ("/ui", vec![], texts.clone()),
        ("/ui/home/lanes", vec![], texts.clone()),
        ("/ui/work/rows", vec![], texts.clone()),
        ("/ui/work/board", vec![], texts),
        ("/ui/work/wall", vec![], list(&["pic"])),
        ("/ui/queue", vec![], all.clone()),
        ("/ui/reports", vec![], all.clone()),
        ("/ui/workspace", vec![], all.clone()),
        ("/ui/activity", vec![("show", "reports")], all),
    ];
    for (path, query, want) in &screens {
        empty(&pool).await;
        let (status, html) = e.get(&m.0, path, query).await;
        assert_eq!(status, 200, "{path}: {html}");
        let got = rows(&pool, MODERATOR).await;
        assert_eq!(got.len(), want.len(), "{path}: once each: {got:?}");
        assert_eq!(seen(&got), want.iter().copied().collect(), "{path}");
        for (post, how) in want {
            // The page did draw it: its words, or its image.
            let drawn = if *post == "pic" {
                html.contains(BLOB)
            } else {
                html.contains(&words(post))
            };
            assert!(drawn, "{path}: {post} {how}: {html}");
        }
        for (post, how, by, own) in &got {
            assert!(!own, "{path}: {post}");
            if how == "case" && post != "quo" {
                assert_eq!(*by, Some(event), "{path}: {post}: the report it is about");
            } else {
                assert!(by.is_some(), "{path}: {post}");
            }
        }
    }
    // A page that lists nothing opened writes nothing: activity without the
    // reports.
    empty(&pool).await;
    e.get(&m.0, "/ui/activity", &[]).await;
    assert_eq!(count(&pool, ALL).await, 0);
}

/// The lists by the member's layout: the Board and the Thread lens draw no
/// media, and an event's comment takes the text's place on the wall and the
/// Board.
#[crate::testing::cairn_test]
async fn a_list_logs_a_post_only_when_its_layout_draws_it(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    hold(&pool, "pic", &image_only(), None).await;
    hold(&pool, "txt", &json!({"text": words("txt")}), None).await;
    for r in ["pic", "txt"] {
        report(&pool, r, PUBLIC_REPORTER).await;
        EventFixture::new("modEventComment", &TestSubject::kryphocron_post(AUTHOR, r))
            .comment("a moderator's note")
            .insert(&pool)
            .await;
    }
    // (screen, layout, the posts drawn).
    let cases: [(&str, &str, &[&str]); 11] = [
        ("/ui", "classic", &["txt"]),
        ("/ui/work/rows", "classic", &["txt"]),
        ("/ui/work/board", "classic", &["txt"]),
        ("/ui/work/wall", "classic", &["pic"]),
        ("/ui/reports", "classic", &["pic", "txt"]),
        ("/ui/reports", "board", &["txt"]),
        ("/ui/reports", "thread", &["txt"]),
        ("/ui/reports", "wall", &["pic", "txt"]),
        // Every line of Activity here has a comment.
        ("/ui/activity", "board", &[]),
        ("/ui/activity", "wall", &["pic"]),
        ("/ui/activity", "thread", &["txt"]),
    ];
    for (path, shape, want) in cases {
        layout(&pool, MODERATOR, shape).await;
        empty(&pool).await;
        let (status, html) = e.get(&m.0, path, &[]).await;
        assert_eq!(status, 200, "{path} {shape}: {html}");
        assert_eq!(
            html.contains(&words("txt")),
            want.contains(&"txt"),
            "{path} {shape}: {html}"
        );
        assert_eq!(html.contains(BLOB), want.contains(&"pic"), "{path} {shape}");
        assert_eq!(
            seen(&rows(&pool, MODERATOR).await),
            want.iter().map(|p| (*p, "list")).collect(),
            "{path} {shape}"
        );
    }
}

/// A reported Umbrae repost draws the post it reposts: the entry is that
/// post's, `case` on a case's screen and `list` in a list, never the repost's.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_repost_logs_the_post_it_shows(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    let umbrae = |who: &str, collection: &str, rkey: &str| {
        format!("at:space/{OWNER}/tools.umbrae.space/3kgroupaaaaa2/{who}/{collection}/{rkey}")
    };
    let post = umbrae(AUTHOR, "tools.umbrae.post", "3kpostaaaaaa2");
    let repost = umbrae(MODERATOR, "tools.umbrae.repost", "3kpostaaaaaa4");
    let at = "2026-11-15T10:00:00.000Z";
    let (cid, block) = stored(&json!({"$type": "tools.umbrae.post", "createdAt": at,
        "langs": ["en"], "text": words("reposted")}));
    let (repost_cid, repost_block) = stored(&json!({"$type": "tools.umbrae.repost",
        "createdAt": at, "subject": {"uri": post, "cid": cid}}));
    for (uri, did, cid, block) in [
        (&post, AUTHOR, &cid, &block),
        (&repost, MODERATOR, &repost_cid, &repost_block),
    ] {
        sqlx::query(
            "INSERT INTO subject_snapshot
                 (uri, did, cid, value_cbor, source, cid_source, provenance, e5_fallback,
                  fetched_at, observed_at)
             VALUES ($1, $2, $3, $4, 'prism_index', 'given', 'index', false,
                     clock_timestamp(), clock_timestamp())",
        )
        .bind(uri)
        .bind(did)
        .bind(cid)
        .bind(block)
        .execute(&pool)
        .await
        .unwrap();
    }
    let event = file_report(&pool, &repost).await;
    sqlx::query(
        "INSERT INTO report (event_id, queue_id, is_muted, status, report_type, did, record_path,
                             reporter_did, created_at, updated_at)
         VALUES ($1, -1, false, 'open', 'tools.ozone.report.defs#reasonOther', $2, $3, $4,
                 clock_timestamp(), clock_timestamp())",
    )
    .bind(event)
    .bind(MODERATOR)
    .bind(&repost)
    .bind(PUBLIC_REPORTER)
    .execute(&pool)
    .await
    .unwrap();
    climb(&pool).await;
    type Screen<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);
    let screens: [Screen<'_>; 6] = [
        ("/ui/subject", vec![("subject", &repost)], "case"),
        ("/ui/work/focus", vec![], "case"),
        ("/ui/work/stack", vec![], "case"),
        ("/ui/work/thumb", vec![], "case"),
        ("/ui", vec![], "list"),
        ("/ui/reports", vec![], "list"),
    ];
    for (path, query, how) in screens {
        empty(&pool).await;
        let (status, html) = e.get(&m.0, path, &query).await;
        assert_eq!(status, 200, "{path}: {html}");
        assert!(html.contains(&words("reposted")), "{path}: {html}");
        assert_eq!(
            rows(&pool, MODERATOR).await,
            [(
                "3kpostaaaaaa2".to_owned(),
                how.to_owned(),
                Some(event),
                false
            )],
            "{path}"
        );
    }
}

/// A POST that loads a case draws nothing of it, so it logs nothing.
#[crate::testing::cairn_test]
async fn a_post_that_loads_a_case_logs_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    posts(&pool).await;
    let key = format!("r:{}", uri("low"));
    let (status, to, body) = posted(
        &e,
        &m,
        super::work::board::MOVE_PATH,
        &[
            ("group", "new"),
            ("group", "mine"),
            ("group", "escalated"),
            ("group", "done"),
            ("item", &key),
            ("item_group", "mine"),
        ],
    )
    .await;
    assert_eq!((status, to.contains("outcome=done")), (303, true), "{body}");
    assert_eq!(count(&pool, ALL).await, 0);
}

/// A reload inside the hour is one entry, one after it two; a list and then
/// the case are one of each, the case and then a list one.
#[crate::testing::cairn_test]
async fn repeats_write_nothing_for_a_while(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    hold(&pool, "one", &json!({"text": words("one")}), None).await;
    report(&pool, "one", PUBLIC_REPORTER).await;
    let hows = async || {
        rows(&pool, MODERATOR)
            .await
            .into_iter()
            .map(|r| r.1)
            .collect::<Vec<_>>()
    };
    let subject = async || e.screen(&m.0, &uri("one")).await;
    let list = async || e.get(&m.0, "/ui/reports", &[]).await;
    subject().await;
    subject().await;
    assert_eq!(hows().await, ["case"]);
    age(&pool, 59).await;
    subject().await;
    assert_eq!(hows().await, ["case"], "within the hour");
    age(&pool, 2).await;
    list().await;
    assert_eq!(hows().await, ["case"], "the case covers the list for a day");
    subject().await;
    assert_eq!(hows().await, ["case", "case"], "after the hour");
    // The window counts from the entry, and a day covers a list.
    age(&pool, 23 * 60).await;
    list().await;
    assert_eq!(hows().await.len(), 2);
    age(&pool, 61).await;
    list().await;
    list().await;
    assert_eq!(hows().await, ["case", "case", "list"]);
    // A list never covers the case.
    empty(&pool).await;
    list().await;
    subject().await;
    assert_eq!(hows().await, ["list", "case"]);
    // Another member's entry covers nothing.
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    e.screen(&t.0, &uri("one")).await;
    assert_eq!(rows(&pool, TRIAGE).await.len(), 1);
}

/// What is not an opening: a closed post, one cairn holds no copy of or cannot
/// read, a public one.
#[crate::testing::cairn_test]
async fn a_post_not_shown_is_not_logged(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    hold(&pool, "shut", &json!({"text": words("shut")}), None).await;
    report(&pool, "gone", PUBLIC_REPORTER).await;
    report(&pool, "bad", PUBLIC_REPORTER).await;
    VersionFixture::new(&TestSubject::kryphocron_post(AUTHOR, "bad"), CID)
        .value(b"not a block".to_vec())
        .insert(&pool)
        .await;
    let public = TestSubject::public_post(AUTHOR, "pub");
    let (cid, block) = stored(&json!({"$type": "app.bsky.feed.post", "text": words("pub"),
        "createdAt": "2026-01-01T00:00:00.000Z"}));
    VersionFixture::new(&public, &cid)
        .value(block)
        .insert(&pool)
        .await;
    ReportFixture::new(&public).insert(&pool).await;
    for r in ["shut", "gone", "bad"] {
        let html = e.screen(&m.0, &uri(r)).await;
        assert!(!html.contains(&words(r)), "{r}");
    }
    let html = e.screen(&m.0, &public.uri().unwrap()).await;
    assert!(html.contains(&words("pub")), "{html}");
    for path in ["/ui", "/ui/reports", "/ui/work/focus", "/ui/work/rows"] {
        assert_eq!(e.get(&m.0, path, &[]).await.0, 200, "{path}");
    }
    assert_eq!(count(&pool, ALL).await, 0);
}

/// Nothing is logged while one person is on the moderation team; the second
/// starts it, a disabled one stops it, and what is there stays.
#[crate::testing::cairn_test]
async fn a_team_of_one_logs_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    for r in ["a", "b", "c"] {
        hold(&pool, r, &json!({"text": words(r)}), None).await;
        report(&pool, r, PUBLIC_REPORTER).await;
    }
    // A member of a labels-only labeler cannot read these posts.
    super::kryphocron_tests::labels_only_member(&pool).await;
    assert!(e.screen(&m.0, &uri("a")).await.contains(&words("a")));
    assert_eq!(e.get(&m.0, "/ui/reports", &[]).await.0, 200);
    assert_eq!(count(&pool, ALL).await, 0);

    sign_in(&pool, TRIAGE, Role::Triage).await;
    assert!(e.screen(&m.0, &uri("b")).await.contains(&words("b")));
    assert_eq!(count(&pool, ALL).await, 1);

    sqlx::query("UPDATE member SET disabled = true WHERE did = $1")
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    assert!(e.screen(&m.0, &uri("c")).await.contains(&words("c")));
    assert_eq!(count(&pool, ALL).await, 1);
}

/// "Filed a report that opened it": for the reported post and those the
/// report opened above it, whichever report the screen is about; not for an
/// appeal.
#[crate::testing::cairn_test]
async fn an_entry_says_whether_the_member_filed_a_report(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    hold(&pool, "up", &json!({"text": words("up")}), None).await;
    hold(&pool, "down", &json!({"text": words("down")}), Some("up")).await;
    hold(&pool, "plea", &json!({"text": words("plea")}), None).await;
    let (_, mine) = report(&pool, "down", MODERATOR).await;
    let (theirs, later) = report(&pool, "down", PUBLIC_REPORTER).await;
    let mut appeal =
        ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "plea")).reason(APPEAL_REASONS[0]);
    MODERATOR.clone_into(&mut appeal.reporter);
    let (_, plea) = appeal.insert(&pool).await;
    climb(&pool).await;

    e.get(&m.0, &format!("/ui/reports/{theirs}"), &[]).await;
    let got: BTreeSet<Row> = rows(&pool, MODERATOR).await.into_iter().collect();
    let row = |p: &str, ev, own| (p.to_owned(), "case".to_owned(), Some(ev), own);
    assert_eq!(
        got,
        BTreeSet::from([row("down", later, true), row("up", later, true)]),
        "the screen's report, and the member's own filing"
    );
    empty(&pool).await;
    // No report named: the latest that opened it, and an appeal is no filing.
    e.screen(&m.0, &uri("plea")).await;
    e.screen(&t.0, &uri("down")).await;
    assert_eq!(rows(&pool, MODERATOR).await, [row("plea", plea, false)]);
    let got: BTreeSet<Row> = rows(&pool, TRIAGE).await.into_iter().collect();
    assert_eq!(
        got,
        BTreeSet::from([row("down", later, false), row("up", later, false)])
    );
    // A later appeal does not stand before a report.
    ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "down"))
        .reason(APPEAL_REASONS[0])
        .insert(&pool)
        .await;
    empty(&pool).await;
    e.screen(&t.0, &uri("down")).await;
    assert!(
        rows(&pool, TRIAGE)
            .await
            .contains(&row("down", later, false))
    );
    assert!(mine < later);
}

/// With the log unwritable, no screen shows the content of a kryphocron post,
/// and a public post still opens.
#[crate::testing::cairn_test]
async fn a_failed_write_shows_no_content(pool: PgPool) {
    let e = env(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    let (id, event) = posts(&pool).await;
    let public = TestSubject::public_post(AUTHOR, "pub");
    let (cid, block) = stored(&json!({"$type": "app.bsky.feed.post", "text": words("pub"),
        "createdAt": "2026-01-01T00:00:00.000Z"}));
    VersionFixture::new(&public, &cid)
        .value(block)
        .insert(&pool)
        .await;
    sqlx::query(
        "ALTER TABLE post_opening ADD CONSTRAINT full_disk CHECK (member_did = '') NOT VALID",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (low, ev, one) = (uri("low"), event.to_string(), id.to_string());
    let key = format!("r:{low}");
    let page = format!("/ui/reports/{id}");
    let screens: [(&str, &[(&str, &str)]); 19] = [
        ("/ui/subject", &[("subject", &low)]),
        ("/ui/manual", &[("q", &low)]),
        (&page, &[]),
        ("/ui/thread-above", &[("post", &low), ("event", &ev)]),
        ("/ui/work/focus", &[]),
        ("/ui/work/case", &[("report", &one)]),
        ("/ui/work/stack", &[]),
        ("/ui/work/thumb", &[]),
        ("/ui/work/thread", &[("case", &key)]),
        (
            "/ui/work/thread/conversation",
            &[("uri", &low), ("event", &ev)],
        ),
        ("/ui/work/inbox/pane", &[]),
        ("/ui", &[]),
        ("/ui/home/lanes", &[]),
        ("/ui/work/rows", &[]),
        ("/ui/work/board", &[]),
        ("/ui/work/wall", &[]),
        ("/ui/queue", &[]),
        ("/ui/reports", &[]),
        ("/ui/activity", &[("show", "reports")]),
    ];
    for (path, query) in screens {
        let (status, html) = e.get(&m.0, path, query).await;
        assert!(status >= 500, "{path}: {status}");
        for r in ["low", "mid", "top", "quo", "rep"] {
            assert!(!html.contains(&words(r)), "{path}: {r}");
        }
        assert!(!html.contains(BLOB), "{path}");
    }
    let html = e.screen(&m.0, &public.uri().unwrap()).await;
    assert!(html.contains(&words("pub")), "a public post still opens");
}

/// An entry of `member` on `rkey`, `minutes` ago; its id.
async fn entry(
    pool: &PgPool,
    member: &str,
    rkey: &str,
    how: &str,
    note: &str,
    minutes: i32,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO post_opening (opened_at, member_did, uri, event_id, how, own_report, note)
         VALUES (clock_timestamp() - make_interval(mins => $1), $2, $3, NULL, $4, false, $5)
         RETURNING id",
    )
    .bind(minutes)
    .bind(member)
    .bind(uri(rkey))
    .bind(how)
    .bind(note)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Without either permission on the instance role, every route answers as an
/// unknown path does, and the menu has no entry: for `admin`, and for a member
/// whose role on the labeler has both. `openings.view` reads; the changes and
/// the export need `openings.manage`, which reads too.
#[crate::testing::cairn_test]
async fn the_log_opens_to_the_instance_role_alone(pool: PgPool) {
    const VIEWER: &str = "did:plc:openingsviewerzaaaaaaaaa";
    const KEEPER: &str = "did:plc:openingskeeperzaaaaaaaaa";
    let e = env(&pool).await;
    let admin = sign_in(&pool, MODERATOR, Role::Admin).await;
    let local = sign_in(&pool, TRIAGE, Role::Triage).await;
    // The labeler's own role with both permissions is not an instance role.
    sqlx::query(
        "WITH r AS (INSERT INTO role (name, rank, permissions, ozone_token, created_at, updated_at,
                                      updated_by)
             VALUES ('local keeper', (SELECT max(rank) + 1 FROM role),
                     ARRAY['cases.view', 'openings.view', 'openings.manage'],
                     'tools.ozone.team.defs#roleTriage', clock_timestamp(), clock_timestamp(),
                     'operator') RETURNING id)
         UPDATE member_role SET role_id = (SELECT id FROM r) WHERE member_did = $1",
    )
    .bind(TRIAGE)
    .execute(&pool)
    .await
    .unwrap();
    let id = entry(&pool, TRIAGE, "x", "case", "", 5).await;
    let own = format!("{OPENINGS_PATH}/{id}");
    let gets = [
        OPENINGS_PATH,
        CLEAR_PATH,
        EXPORT_PATH,
        own.as_str(),
        // Nor does a malformed request tell it from an unknown path.
        "/ui/openings/x",
        "/ui/openings?filed=1&filed=2",
        "/ui/openings/clear?before=1&before=2",
        "/ui/openings/export?format=csv&format=csv",
    ];
    let posts = [
        format!("{own}/edit"),
        format!("{own}/delete"),
        CLEAR_PATH.to_owned(),
    ];
    let odd = [
        "/ui/openings/x/edit".to_owned(),
        "/ui/openings/x/delete".to_owned(),
    ];
    for who in [&admin, &local] {
        let unknown = e.get(&who.0, "/ui/no-such-screen", &[]).await;
        assert_eq!(unknown.0, 404);
        for path in gets {
            assert_eq!(e.get(&who.0, path, &[]).await, unknown, "{path}");
        }
        for path in posts.iter().chain(&odd) {
            let (status, _, body) = posted(&e, who, path, &[("newest", "99")]).await;
            assert_eq!((status, body), unknown, "{path}");
        }
        assert!(
            !e.get(&who.0, "/ui/team", &[])
                .await
                .1
                .contains(OPENINGS_PATH)
        );
    }
    // Signed out: the sign-in page, as everywhere.
    assert_eq!(e.get("", OPENINGS_PATH, &[]).await.0, 303);

    let viewer = instance_member(&pool, VIEWER, &["cases.view", "openings.view"]).await;
    let (status, html) = e.get(&viewer.0, OPENINGS_PATH, &[]).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains(CLIENT_WORDS), "{html}");
    assert!(html.contains(&format!("data-opening=\"{id}\"")), "{html}");
    for gone in ["/ui/openings/clear", "/ui/openings/export", &own] {
        assert!(!html.contains(gone), "{gone}: {html}");
    }
    assert!(
        e.get(&viewer.0, "/ui/team", &[])
            .await
            .1
            .contains("href=\"/ui/openings\"")
    );
    for path in [CLEAR_PATH, EXPORT_PATH, own.as_str()] {
        assert_eq!(e.get(&viewer.0, path, &[]).await.0, 403, "{path}");
    }
    for path in &posts {
        let (status, _, _) = posted(&e, &viewer, path, &[("newest", "99")]).await;
        assert_eq!(status, 403, "{path}");
    }
    assert_eq!(count(&pool, ALL).await, 1, "nothing was changed");

    let keeper = instance_member(&pool, KEEPER, &["cases.view", "openings.manage"]).await;
    let (status, html) = e.get(&keeper.0, OPENINGS_PATH, &[]).await;
    assert_eq!(status, 200);
    assert!(html.contains(&own) && html.contains(EXPORT_PATH), "{html}");
    // Without the session's token no change is made.
    let forged = (keeper.0.clone(), "wrong".to_owned());
    for path in &posts {
        let (status, _, _) = posted(&e, &forged, path, &[("newest", "99")]).await;
        assert_eq!(status, 403, "{path}");
    }
    assert_eq!(count(&pool, ALL).await, 1);
}

/// The screen: newest first, lists left out with their number said, the
/// filters, fifty a page, the report's link, and its words for a team of one.
#[crate::testing::cairn_test]
async fn the_screen_lists_and_filters(pool: PgPool) {
    let e = env(&pool).await;
    let o = owner(&pool).await;
    let only = e.get(&o.0, OPENINGS_PATH, &[]).await.1;
    assert!(only.contains("Recording starts with the second"), "{only}");
    sign_in(&pool, TRIAGE, Role::Triage).await;
    hold(&pool, "seen", &json!({"text": words("seen")}), None).await;
    let (report_id, event) = report(&pool, "seen", TRIAGE).await;
    let old = entry(&pool, TRIAGE, "old", "image", "a <note>", 3 * 24 * 60).await;
    let list = entry(&pool, TRIAGE, "listed", "list", "", 20).await;
    let new = entry(&pool, TRIAGE, "seen", "case", "", 10).await;
    sqlx::query("UPDATE post_opening SET event_id = $1, own_report = true WHERE id = $2")
        .bind(event)
        .bind(new)
        .execute(&pool)
        .await
        .unwrap();
    let ids = |html: &str| -> Vec<i64> {
        html.split("data-opening=\"")
            .skip(1)
            .map(|x| x.split('"').next().unwrap().parse().unwrap())
            .collect()
    };
    let page = async |q: &[(&str, &str)]| {
        let (status, html) = e.get(&o.0, OPENINGS_PATH, q).await;
        assert_eq!(status, 200, "{html}");
        html
    };
    let html = page(&[]).await;
    assert_eq!(ids(&html), [new, old]);
    assert!(html.contains("1 entry from lists also matches"), "{html}");
    assert!(html.contains("lists=on"), "{html}");
    assert!(!html.contains("Recording starts"), "{html}");
    assert!(
        html.contains(&format!(
            "<a href=\"/ui/reports/{report_id}\">#{report_id}</a>"
        )),
        "{html}"
    );
    assert!(!html.contains(&words("seen")), "no content");
    assert!(
        html.contains("Export 2 entries as CSV, without lists"),
        "{html}"
    );
    let html = page(&[("lists", "on")]).await;
    assert_eq!(ids(&html), [new, list, old]);
    assert!(!html.contains("from lists also"), "{html}");
    assert!(html.contains("Export 3 entries as JSON<"), "{html}");
    assert_eq!(ids(&page(&[("filed", "on")]).await), [new]);
    assert_eq!(
        ids(&page(&[("member", MODERATOR)]).await),
        Vec::<i64>::new()
    );
    assert_eq!(ids(&page(&[("member", TRIAGE)]).await), [new, old]);
    let day = |ago: i64| {
        (chrono::Utc::now() - chrono::TimeDelta::days(ago))
            .format("%Y-%m-%d")
            .to_string()
    };
    assert_eq!(ids(&page(&[("to", &day(2))]).await), [old]);
    assert_eq!(ids(&page(&[("from", &day(2))]).await), [new]);
    assert_eq!(
        ids(&page(&[("from", &day(3)), ("to", &day(3))]).await),
        [old]
    );
    assert_eq!(e.get(&o.0, OPENINGS_PATH, &[("from", "soon")]).await.0, 400);
    // Reading the log is not an opening.
    assert_eq!(count(&pool, ALL).await, 3);
    // Following an entry to its post is one, for the owner too.
    e.screen(&o.0, &uri("seen")).await;
    assert_eq!(rows(&pool, OWNER).await.len(), 1);

    // A report on another labeler is its number alone.
    let other = crate::testing::labelers::second_moderation_labeler(&pool).await;
    sqlx::query("UPDATE report SET labeler_id = $1 WHERE id = $2")
        .bind(other)
        .bind(report_id)
        .execute(&pool)
        .await
        .unwrap();
    let html = page(&[]).await;
    assert!(html.contains(&format!("<td>#{report_id}</td>")), "{html}");

    // Fifty a page, none twice, none left out.
    empty(&pool).await;
    let mut want = Vec::new();
    for i in 0..52 {
        want.push(entry(&pool, TRIAGE, "many", "case", "", i).await);
    }
    let html = page(&[]).await;
    let mut got = ids(&html);
    assert_eq!(got.len(), 50);
    let next = html
        .split("<a class=\"next\" href=\"")
        .nth(1)
        .and_then(|x| x.split('"').next())
        .unwrap()
        .to_owned();
    let (_, html) = e.get(&o.0, &next, &[]).await;
    got.extend(ids(&html));
    assert_eq!(got, want);
    assert!(!html.contains("class=\"next\""), "{html}");
}

/// Edit sets each field and marks the entry; a value that does not parse, or a
/// time in the future, is refused with what is wrong and changes nothing.
/// Delete deletes the one.
#[crate::testing::cairn_test]
async fn an_entry_is_edited_and_deleted(pool: PgPool) {
    let e = env(&pool).await;
    let o = owner(&pool).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    let (report_id, event) = report(&pool, "a", PUBLIC_REPORTER).await;
    let id = entry(&pool, TRIAGE, "a", "case", "", 5).await;
    let kept = entry(&pool, TRIAGE, "b", "case", "", 5).await;
    let own = format!("{OPENINGS_PATH}/{id}");
    let at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT opened_at FROM post_opening WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let shown = at.format("%Y-%m-%dT%H:%M:%S").to_string();
    let (status, html) = e.get(&o.0, &own, &[]).await;
    assert_eq!(status, 200);
    assert!(html.contains(&format!("value=\"{shown}\"")), "{html}");
    let (post, number) = (uri("c"), report_id.to_string());
    let good = [
        ("at", shown.as_str()),
        ("member", MODERATOR),
        ("post", post.as_str()),
        ("report", number.as_str()),
        ("how", "list"),
        ("filed", "on"),
        ("note", "checked with them"),
    ];
    let row = async || -> (chrono::DateTime<chrono::Utc>, String, String, Option<i64>, String, bool, String, bool) {
        sqlx::query_as(
            "SELECT opened_at, member_did, uri, event_id, how, own_report, note,
                    edited_at IS NOT NULL
             FROM post_opening WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = row().await;
    let public = format!("at://{AUTHOR}/app.bsky.feed.post/1");
    for (field, value, why) in [
        ("at", "yesterday", "is not a time"),
        ("at", "2999-01-01T00:00:00", "in the future"),
        ("member", "someone", "is not a member's DID"),
        (
            "post",
            public.as_str(),
            "is not the address of a kryphocron or Umbrae post",
        ),
        (
            "post",
            "nonsense",
            "is not the address of a kryphocron or Umbrae post",
        ),
        ("report", "999999", "is not a report's number"),
        ("report", "x", "is not a report's number"),
        ("how", "somehow", "Choose how"),
    ] {
        let form: Vec<(&str, &str)> = good
            .iter()
            .map(|(k, v)| (*k, if *k == field { value } else { *v }))
            .collect();
        let (status, _, html) = posted(&e, &o, &format!("{own}/edit"), &form).await;
        assert_eq!(status, 400, "{field}={value}");
        let html = html.replace("&#x27;", "'");
        assert!(html.contains(why), "{field}={value}: {html}");
        assert_eq!(row().await, before, "{field}={value}");
    }
    let (status, to, body) = posted(&e, &o, &format!("{own}/edit"), &good).await;
    assert_eq!(status, 303, "{body}");
    assert_eq!(to, format!("{own}?outcome=saved"));
    assert_eq!(
        row().await,
        (
            at,
            MODERATOR.to_owned(),
            post.clone(),
            Some(event),
            "list".to_owned(),
            true,
            "checked with them".to_owned(),
            true
        ),
        "a time left alone keeps its fraction"
    );
    let html = e.get(&o.0, OPENINGS_PATH, &[("lists", "on")]).await.1;
    assert!(html.contains("edited <time datetime=\"20"), "{html}");

    let (status, to, _) = posted(&e, &o, &format!("{own}/delete"), &[]).await;
    assert_eq!((status, to.as_str()), (303, "/ui/openings?outcome=deleted"));
    let left: Vec<i64> = sqlx::query_scalar("SELECT id FROM post_opening")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(left, [kept]);
    assert_eq!(posted(&e, &o, &format!("{own}/delete"), &[]).await.0, 404);
}

/// Clear says how many go, deletes those and not one written after the
/// confirm step, logs the count without an address, and leaves the audit chain
/// as it was.
#[crate::testing::cairn_test]
async fn a_clear_deletes_what_its_confirm_step_counted(pool: PgPool) {
    let cap = Capture::default();
    let _guard = cap.install_at(tracing::Level::INFO);
    let e = env(&pool).await;
    let o = owner(&pool).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    file_report(&pool, &uri("chained")).await;
    let verified = async || {
        let r = crate::db::audit::verify(&pool).await.unwrap();
        assert!(r.is_clean(), "{r:?}");
        format!("{r:?}")
    };
    let chain = verified().await;
    let old = entry(&pool, TRIAGE, "zqold", "case", "", 3 * 24 * 60).await;
    let new = entry(&pool, TRIAGE, "zqnew", "list", "", 5).await;
    let left = async || -> Vec<i64> {
        sqlx::query_scalar("SELECT id FROM post_opening ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    let newest = |html: &str| {
        html.split("name=\"newest\" value=\"")
            .nth(1)
            .and_then(|x| x.split('"').next())
            .unwrap()
            .to_owned()
    };
    // Before a day: the older one.
    let day = (chrono::Utc::now() - chrono::TimeDelta::days(1))
        .format("%Y-%m-%d")
        .to_string();
    let (status, html) = e.get(&o.0, CLEAR_PATH, &[("before", &day)]).await;
    assert_eq!(status, 200);
    assert!(html.contains("<strong>1</strong> entry"), "{html}");
    assert_eq!(left().await, [old, new], "the confirm step changes nothing");
    assert_eq!(
        posted(&e, &o, CLEAR_PATH, &[]).await.0,
        400,
        "no confirm step"
    );
    let (status, _, body) = posted(
        &e,
        &o,
        CLEAR_PATH,
        &[("before", &day), ("newest", &newest(&html))],
    )
    .await;
    assert_eq!(status, 303, "{body}");
    assert_eq!(left().await, [new]);
    // Everything, with one written after the count.
    let (_, html) = e.get(&o.0, CLEAR_PATH, &[]).await;
    let later = entry(&pool, TRIAGE, "zqlate", "case", "", 0).await;
    let (status, to, _) = posted(&e, &o, CLEAR_PATH, &[("newest", &newest(&html))]).await;
    assert_eq!((status, to.as_str()), (303, "/ui/openings?outcome=deleted"));
    assert_eq!(left().await, [later]);
    assert_eq!(verified().await, chain);
    let log = cap.text();
    assert!(log.contains("openings_cleared"), "{log}");
    for gone in ["zqold", "zqnew", TRIAGE] {
        for line in log.lines().filter(|l| l.contains("openings_cleared")) {
            assert!(!line.contains(gone), "{line}");
        }
    }
}

/// An export is the current filter's entries as a file, in either form, and a
/// spreadsheet runs none of its cells.
#[crate::testing::cairn_test]
async fn an_export_is_the_filtered_log(pool: PgPool) {
    let e = env(&pool).await;
    let o = owner(&pool).await;
    sign_in(&pool, TRIAGE, Role::Triage).await;
    for (i, note) in [
        "=1+1",
        "+1",
        "-1",
        "@a",
        "\tx",
        "\rx",
        "say \"hi\", then go",
    ]
    .into_iter()
    .enumerate()
    {
        let i = i32::try_from(i).unwrap();
        entry(&pool, TRIAGE, "n", "case", note, 10 - i).await;
    }
    entry(&pool, TRIAGE, "listed", "list", "", 1).await;
    entry(&pool, MODERATOR, "theirs", "case", "", 1).await;
    let q = [("member", TRIAGE), ("format", "csv")];
    let r = e
        .http
        .get(format!("http://{}{EXPORT_PATH}", e.addr))
        .query(&q)
        .header("cookie", &o.0)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "text/csv; charset=utf-8");
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(
        r.headers()["content-disposition"],
        "attachment; filename=\"openings-log.csv\""
    );
    let csv = r.text().await.unwrap();
    assert!(
        csv.starts_with("id,opened_at,member,post,report,event,"),
        "{csv}"
    );
    assert_eq!(csv.matches(&uri("n")).count(), 7, "{csv}");
    assert!(!csv.contains("listed") && !csv.contains("theirs"), "{csv}");
    for cell in [
        "\"'=1+1\"",
        "\"'+1\"",
        "\"'-1\"",
        "\"'@a\"",
        "\"'\tx\"",
        "\"'\rx\"",
        "\"say \"\"hi\"\", then go\"",
    ] {
        assert!(csv.contains(cell), "{cell}: {csv}");
    }
    let (status, body) = e
        .get(&o.0, EXPORT_PATH, &[("lists", "on"), ("format", "json")])
        .await;
    assert_eq!(status, 200);
    let rows = body.matches("\"opened_at\"").count();
    assert_eq!(rows, 9, "{body}");
    assert_eq!(e.get(&o.0, EXPORT_PATH, &[]).await.0, 400, "no format");
    assert_eq!(count(&pool, ALL).await, 9, "an export changes nothing");
}
