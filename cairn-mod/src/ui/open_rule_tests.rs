//! Which kryphocron posts open to the moderation team: a post someone
//! reported and the posts above it in its thread, nothing else. Every post
//! has words of its own, so a screen shows which of them it drew, and every
//! refusal has a control the same request passes. Each way of filing a
//! report is checked with its own route; here a report is written as every
//! route writes it.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::kryphocron_tests::{
    BLOB, Env, MODERATOR, PP, TRIAGE, all_rows, count, env, file_report, file_report_by,
    labels_only_member, post_with, session_on, sign_in, stored, uri,
};
use super::preview::NOT_SHOWN;
use crate::auth::roles::Role;
use crate::config::Mode;
use crate::intake::tests::{AUTHOR, e5_version, intake, scoped};
use crate::model::opened::CLOSED_WORDS;
use crate::testing::fixtures::{
    EventFixture, OutboxFixture, ReportFixture, TestSubject, VersionFixture,
};

const SNAPSHOTS: &str = "SELECT count(*) FROM subject_snapshot";
const OTHER: &str = "did:plc:openruleotherzaaaaaaaaaa";
const PUBLIC: &str = "app.bsky.feed.post";

/// The words of the post `rkey`.
fn words(rkey: &str) -> String {
    format!("zq-words-of-{rkey}-end")
}

fn of(did: &str, rkey: &str) -> String {
    format!("at://{did}/{PP}/{rkey}")
}

/// The record at `uri` with its own words, replying to `parent`.
fn record(uri: &str, parent: Option<&str>, extra: Value) -> Value {
    let mut at = uri.trim_start_matches("at://").split('/').skip(1);
    let (collection, rkey) = (at.next().unwrap(), at.next().unwrap());
    let mut v = if collection == PP && uri.contains(AUTHOR) {
        post_with(rkey, &json!({"text": words(rkey)}), json!({}))
    } else {
        json!({"$type": collection, "text": words(rkey), "createdAt": "2026-01-01T00:00:00.000Z"})
    };
    if let Some(p) = parent {
        let r = json!({"uri": p,
            "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"});
        v["reply"] = json!({"parent": r, "root": r});
    }
    if let Value::Object(e) = extra {
        for (k, x) in e {
            v[k] = x;
        }
    }
    v
}

/// cairn holds `v` as the record at `uri`.
async fn hold(pool: &PgPool, uri: &str, v: &Value) {
    let mut at = uri.trim_start_matches("at://").split('/');
    let (did, collection, rkey) = (at.next().unwrap(), at.next().unwrap(), at.next().unwrap());
    let (cid, block) = stored(v);
    VersionFixture::new(&TestSubject::record(did, collection, rkey), &cid)
        .value(block)
        .insert(pool)
        .await;
}

/// cairn holds the record at `uri`, replying to `parent`.
async fn held(pool: &PgPool, uri: &str, parent: Option<&str>) {
    hold(pool, uri, &record(uri, parent, json!({}))).await;
}

/// Let the worker open what is above every report. Returns the URIs it read.
async fn climb(pool: &PgPool) -> Vec<String> {
    let h = intake(pool, scoped(Mode::Community));
    for _ in 0..3 {
        h.opened_pass(&*h.index).await.unwrap();
        sqlx::query("UPDATE opened_post SET next_at = clock_timestamp() - interval '1 second'")
            .execute(pool)
            .await
            .unwrap();
    }
    h.index.uris.lock().unwrap().clone()
}

async fn refresh(e: &Env, cookie: &str, subject: &str) -> (u16, String) {
    e.get(cookie, "/ui/subject/refresh", &[("subject", subject)])
        .await
}

fn calls(e: &Env) -> usize {
    *e.index.calls.lock().unwrap() + *e.pds.get_calls.lock().unwrap()
}

/// `html` without what differs between two loads of two alike posts: their
/// keys, the token, and every number (times and row ids).
fn plain(html: &str, rkey: &str, csrf: &str) -> String {
    html.replace(rkey, "KEY")
        .replace(csrf, "CSRF")
        .chars()
        .filter(|c| !c.is_ascii_digit())
        .collect()
}

/// A refresh reads nothing and writes nothing for a post nobody reported,
/// though its author's account was. The controls: the same post once
/// reported, a public post, and the account.
#[crate::testing::cairn_test]
async fn a_refresh_reads_only_an_open_post(pool: PgPool) {
    let e = env(&pool).await;
    file_report(&pool, AUTHOR).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let p = uri("3kfresh");
    *e.index.answer.lock().unwrap() = Some(e5_version(&record(&p, None, json!({}))));
    let before = all_rows(&pool).await;
    let (status, body) = refresh(&e, &m.0, &p).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(CLOSED_WORDS), "{body}");
    assert_eq!(calls(&e), 0, "the post was read");
    assert_eq!(all_rows(&pool).await, before, "a row was written");

    file_report(&pool, &p).await;
    let (_, body) = refresh(&e, &m.0, &p).await;
    assert_eq!(count(&pool, SNAPSHOTS).await, 1, "{body}");
    assert!(e.screen(&m.0, &p).await.contains(&words("3kfresh")));
    let n = calls(&e);
    let q = format!("at://{AUTHOR}/{PUBLIC}/3kpub");
    *e.index.answer.lock().unwrap() = Some(e5_version(&record(&q, None, json!({}))));
    let (status, _) = refresh(&e, &m.0, &q).await;
    assert_eq!(status, 200);
    assert!(calls(&e) > n, "a public post is read as before");
    let (status, _) = refresh(&e, &m.0, AUTHOR).await;
    assert_eq!(status, 200);
}

/// A member with a role on a labels-only labeler alone refreshes a public
/// post, and never reads a kryphocron one, reported or not.
#[crate::testing::cairn_test]
async fn a_labels_only_member_reads_no_kryphocron_post(pool: PgPool) {
    let e = env(&pool).await;
    let only = labels_only_member(&pool).await;
    let p = uri("3kopen");
    held(&pool, &p, None).await;
    file_report(&pool, &p).await;
    let (_, body) = refresh(&e, &only.0, &p).await;
    assert!(
        body.contains(NOT_SHOWN) && !body.contains(&words("3kopen")),
        "{body}"
    );
    assert_eq!(calls(&e), 0);
    let q = format!("at://{AUTHOR}/{PUBLIC}/3kpub");
    *e.index.answer.lock().unwrap() = Some(e5_version(&record(&q, None, json!({}))));
    let (status, body) = refresh(&e, &only.0, &q).await;
    assert_eq!(status, 200, "{body}");
    assert!(calls(&e) > 0, "{body}");
    // The control: the team reads it.
    let t = sign_in(&pool, TRIAGE, Role::Triage).await;
    assert!(e.screen(&t.0, &p).await.contains(&words("3kopen")));
}

/// A report on the account opens none of its posts: not to a capture, not
/// on a screen, and no route lists them.
#[crate::testing::cairn_test]
async fn an_account_report_opens_no_post(pool: PgPool) {
    let e = env(&pool).await;
    file_report(&pool, AUTHOR).await;
    let (h, n) = (uri("3kheld"), uri("3knew"));
    held(&pool, &h, None).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    *e.index.answer.lock().unwrap() = Some(e5_version(&record(&n, None, json!({}))));
    let a = e.capture(&m, &n, &[]).await;
    assert_eq!(a.status, 403, "{}", a.body);
    assert_eq!(calls(&e), 0);
    assert_eq!(count(&pool, SNAPSHOTS).await, 1);
    for screen in [e.screen(&m.0, &h).await, e.screen(&m.0, AUTHOR).await] {
        assert!(!screen.contains(&words("3kheld")), "{screen}");
    }
    for gone in [
        "/ui/kryphocron-posts",
        "/ui/context",
        "/ui/work/thread/quotes",
    ] {
        let (status, _) = e
            .get(&m.0, gone, &[("did", AUTHOR), ("uri", &h), ("anchor", &h)])
            .await;
        assert_eq!(status, 404, "{gone}");
    }
    file_report(&pool, &n).await;
    let a = e.capture(&m, &n, &[]).await;
    assert_eq!(a.status, 303, "{}", a.body);
}

/// The screens of two closed posts with one history, taken down and reversed
/// at the end, one held and one not, are the same page, and their lines on
/// the Outbox screen are alike.
#[crate::testing::cairn_test]
async fn a_closed_post_looks_the_same_held_or_not(pool: PgPool) {
    let e = env(&pool).await;
    let (h, n) = (uri("3kaaheld"), uri("3kaanone"));
    let embed = json!({"embed": {"$type": "app.bsky.embed.images", "images": [{"alt": "",
        "image": {"$type": "blob", "ref": {"$link": BLOB}, "mimeType": "image/jpeg", "size": 10}}]}});
    hold(&pool, &h, &record(&h, None, embed)).await;
    const NONE: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    let mut rows = Vec::new();
    for (rkey, cid) in [("3kaaheld", BLOB), ("3kaanone", NONE)] {
        let post = TestSubject::kryphocron_post(AUTHOR, rkey);
        for action in [
            "modEventAcknowledge",
            "modEventComment",
            "modEventTakedown",
            "modEventReverseTakedown",
        ] {
            let id = EventFixture::new(action, &post).insert(&pool).await;
            // What a takedown of a held post lists.
            sqlx::query(
                "UPDATE moderation_event SET subject_blob_cids = ARRAY[$2]
                 WHERE id = $1 AND action LIKE '%Takedown'",
            )
            .bind(id)
            .bind(cid)
            .execute(&pool)
            .await
            .unwrap();
        }
        let id = OutboxFixture::blob(&post, cid)
            .applied(false)
            .insert(&pool)
            .await;
        sqlx::query("UPDATE enforcement_outbox SET parents = '{}' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        rows.push(id);
    }
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    for path in [
        "/ui/subject",
        "/ui/subject/refresh",
        "/ui/manual",
        "/ui/thread-above",
        "/ui/work/thread/conversation",
    ] {
        let mut pages = Vec::new();
        for (rkey, u) in [("3kaaheld", &h), ("3kaanone", &n)] {
            let (status, html) = e
                .get(
                    &m.0,
                    path,
                    &[("subject", u), ("q", u), ("post", u), ("uri", u)],
                )
                .await;
            assert!(!html.contains(&words(rkey)), "{path}: {html}");
            assert!(!html.contains(BLOB), "{path}: {html}");
            pages.push((status, plain(&html, rkey, &m.1)));
        }
        assert_eq!(pages[0], pages[1], "{path}");
    }
    let outbox = async || {
        let (status, html) = e.get(&m.0, "/ui/outbox", &[]).await;
        assert_eq!(status, 200, "{html}");
        let mut c = pool.acquire().await.unwrap();
        let mut v = super::outbox::OutboxView::gather(&mut c, MODERATOR)
            .await
            .unwrap();
        assert_eq!(v.pending.iter().map(|l| l.id).collect::<Vec<_>>(), rows);
        for l in &mut v.pending {
            l.id = 0;
        }
        (html, v.pending)
    };
    let (html, lines) = outbox().await;
    assert!(!html.contains(BLOB) && !html.contains(NONE), "{html}");
    assert_eq!(lines[0], lines[1]);
    // The control: the held one, reported.
    file_report(&pool, &h).await;
    let (html, _) = outbox().await;
    assert!(html.contains(BLOB) && !html.contains(NONE), "{html}");
    let screen = e.screen(&m.0, &h).await;
    assert!(
        screen.contains(&words("3kaaheld")) && screen.contains(BLOB),
        "{screen}"
    );
}

/// Every screen that lists cases or subjects shows a closed post's address
/// and none of its words. The control: the same screens once it is open.
#[crate::testing::cairn_test]
async fn no_list_shows_a_closed_posts_words(pool: PgPool) {
    let e = env(&pool).await;
    let p = uri("3klisted");
    held(&pool, &p, None).await;
    // A report filed before cairn kept open posts, not yet taken up.
    let (id, event) = ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "3klisted"))
        .insert(&pool)
        .await;
    let row: (i32, String, String) =
        sqlx::query_as("DELETE FROM opened_post WHERE event_id = $1 RETURNING hops, reason, climb")
            .bind(event)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, (0, "reported".to_owned(), "waiting".to_owned()));
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let case = format!("/ui/work/thread?case=r%3A{}", url_of(&p));
    let paths = [
        "/ui".to_owned(),
        "/ui/queue".to_owned(),
        "/ui/activity".to_owned(),
        "/ui/reports".to_owned(),
        format!("/ui/reports/{id}"),
        "/ui/events".to_owned(),
        "/ui/workspace".to_owned(),
        format!("/ui/inbox?did={AUTHOR}"),
        "/ui/outbox".to_owned(),
        "/ui/work/focus".to_owned(),
        "/ui/work/board".to_owned(),
        "/ui/work/inbox".to_owned(),
        "/ui/work/rows".to_owned(),
        "/ui/work/stack".to_owned(),
        "/ui/work/thumb".to_owned(),
        "/ui/work/wall".to_owned(),
        "/ui/work/thread".to_owned(),
        case,
        "/ui/home/lanes".to_owned(),
    ];
    let shown = async || {
        let mut out = Vec::new();
        for path in &paths {
            let (status, html) = e.get(&m.0, path, &[]).await;
            assert!(status < 500, "{path}: {status} {html}");
            if html.contains(&words("3klisted")) {
                out.push(path.clone());
            }
        }
        out
    };
    assert_eq!(shown().await, Vec::<String>::new());
    file_report(&pool, &p).await;
    let open = shown().await;
    for path in [
        "/ui/work/focus",
        "/ui/work/rows",
        "/ui/work/thread",
        &format!("/ui/reports/{id}"),
    ] {
        assert!(open.iter().any(|p| p == path), "{path}: {open:?}");
    }
}

fn url_of(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// The posts above a reported one open to the thread's start, whoever wrote
/// them; the reply below it, a side branch, and the author's other thread do
/// not.
#[crate::testing::cairn_test]
async fn the_posts_above_open_and_no_other(pool: PgPool) {
    let e = env(&pool).await;
    let (a, b, c, d) = (
        of(OTHER, "3ktop"),
        uri("3ksecond"),
        of(OTHER, "3kthird"),
        uri("3kreported"),
    );
    held(&pool, &a, None).await;
    held(&pool, &b, Some(&a)).await;
    held(&pool, &c, Some(&b)).await;
    held(&pool, &d, Some(&c)).await;
    let shut = [uri("3kbelow"), of(OTHER, "3kside"), uri("3kelsewhere")];
    held(&pool, &shut[0], Some(&d)).await;
    held(&pool, &shut[1], Some(&b)).await;
    held(&pool, &shut[2], None).await;
    file_report(&pool, &d).await;
    climb(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let whole = e.screen(&m.0, &d).await;
    for u in [&a, &b, &c, &d] {
        let w = words(u.rsplit('/').next().unwrap());
        assert!(whole.contains(&w), "{w} is not in the thread");
        assert!(e.screen(&m.0, u).await.contains(&w), "{w} is closed");
    }
    for u in &shut {
        let w = words(u.rsplit('/').next().unwrap());
        assert!(!whole.contains(&w), "{w} is in the thread");
        let screen = e.screen(&m.0, u).await;
        assert!(
            !screen.contains(&w) && screen.contains(CLOSED_WORDS),
            "{w} is open"
        );
    }
}

/// A post a reported post quotes, held, shows none of its words on the
/// reported post's screen; a report on it opens it there.
#[crate::testing::cairn_test]
async fn a_quoted_post_stays_closed(pool: PgPool) {
    let e = env(&pool).await;
    let (p, q) = (uri("3kquoting"), uri("3kquoted"));
    held(&pool, &q, None).await;
    let quote = json!({"quote": {"uri": q,
        "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}});
    hold(&pool, &p, &record(&p, None, quote)).await;
    file_report(&pool, &p).await;
    climb(&pool).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let screen = e.screen(&m.0, &p).await;
    assert!(screen.contains(&words("3kquoting")), "{screen}");
    assert!(!screen.contains(&words("3kquoted")), "{screen}");
    file_report(&pool, &q).await;
    assert!(e.screen(&m.0, &p).await.contains(&words("3kquoted")));
}

/// A public reply to a kryphocron post, reported: the kryphocron post stays
/// closed, is not read, and nothing above it is drawn. The control: a public
/// thread shows the posts above as before.
#[crate::testing::cairn_test]
async fn a_public_reply_opens_no_kryphocron_post(pool: PgPool) {
    let e = env(&pool).await;
    let public = |rkey: &str| format!("at://{AUTHOR}/{PUBLIC}/{rkey}");
    let (top, k, low) = (public("3kpubtop"), uri("3kmiddle"), public("3kpublow"));
    held(&pool, &top, None).await;
    held(&pool, &k, Some(&top)).await;
    held(&pool, &low, Some(&k)).await;
    file_report(&pool, &low).await;
    assert_eq!(climb(&pool).await, Vec::<String>::new());
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let screen = e.screen(&m.0, &low).await;
    assert!(screen.contains(&words("3kpublow")), "{screen}");
    assert!(screen.contains(CLOSED_WORDS), "{screen}");
    for w in ["3kmiddle", "3kpubtop"] {
        assert!(!screen.contains(&words(w)), "{w}: {screen}");
    }
    let reply = public("3kpubreply");
    held(&pool, &reply, Some(&top)).await;
    let screen = e.screen(&m.0, &reply).await;
    assert!(screen.contains(&words("3kpubtop")), "{screen}");
}

/// A kryphocron reply to a public post shows that post above it, read by the
/// worker when cairn did not hold it.
#[crate::testing::cairn_test]
async fn a_reply_to_a_public_post_shows_it(pool: PgPool) {
    let e = env(&pool).await;
    let (top, low) = (format!("at://{OTHER}/{PUBLIC}/3kpubtop"), uri("3klow"));
    held(&pool, &low, Some(&top)).await;
    file_report(&pool, &low).await;
    let h = intake(&pool, scoped(Mode::Community));
    h.index.serve(&top, &record(&top, None, json!({})));
    h.opened_pass(&*h.index).await.unwrap();
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let screen = e.screen(&m.0, &low).await;
    assert!(screen.contains(&words("3kpubtop")), "{screen}");
}

/// The media of a closed post is not offered nor served; a report opens it.
#[crate::testing::cairn_test]
async fn a_closed_posts_media_is_not_offered(pool: PgPool) {
    use crate::media::kryphocron::kryphocron_refs;
    use crate::model::opened::Reader;
    let e = env(&pool).await;
    file_report(&pool, AUTHOR).await;
    let p = uri("3kmedia");
    let v = post_with(
        "3kmedia",
        &json!({"text": words("3kmedia"), "embed": {"$type": "app.bsky.embed.images",
            "images": [{"alt": "", "image": {"$type": "blob", "ref": {"$link": BLOB},
                                             "mimeType": "image/jpeg", "size": 10}}]}}),
        json!({}),
    );
    hold(&pool, &p, &v).await;
    let m = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let refs = async || {
        kryphocron_refs(&pool, Reader::Member(MODERATOR), AUTHOR)
            .await
            .unwrap()
            .len()
    };
    assert_eq!(refs().await, 0);
    let screen = e.screen(&m.0, &p).await;
    assert!(!screen.contains("/ui/media/kryphocron/"), "{screen}");
    file_report(&pool, &p).await;
    assert_eq!(refs().await, 1);
    let screen = e.screen(&m.0, &p).await;
    assert!(screen.contains("/ui/media/kryphocron/"), "{screen}");
}

/// A report opens the post for good and to every moderation labeler's team:
/// by a muted reporter, at one labeler for another's member, with versions
/// stored since, and after its report is closed.
#[crate::testing::cairn_test]
async fn an_open_post_stays_open_to_every_moderation_team(pool: PgPool) {
    const SECOND: &str = "did:plc:openrulesecondzaaaaaaaaa";
    let e = env(&pool).await;
    let two = crate::testing::labelers::second_moderation_labeler(&pool).await;
    crate::testing::labelers::assign(&pool, SECOND, two, "triage").await;
    let other = session_on(&pool, SECOND, two).await;
    let p = uri("3kforall");
    held(&pool, &p, None).await;
    assert!(
        !e.screen(&other.0, &p).await.contains(&words("3kforall")),
        "closed to it first"
    );
    file_report_by(&pool, &p, "did:plc:mutedreporterzaaaaaaaaaa", true).await;
    assert!(e.screen(&other.0, &p).await.contains(&words("3kforall")));
    // An edit after the report, and the report closed.
    let edited = post_with("3kforall", &json!({"text": words("3kedited")}), json!({}));
    hold(&pool, &p, &edited).await;
    let (id, _) = ReportFixture::new(&TestSubject::kryphocron_post(AUTHOR, "3kforall"))
        .insert(&pool)
        .await;
    sqlx::query("UPDATE report SET status = 'closed', closed_at = clock_timestamp() WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(e.screen(&other.0, &p).await.contains(&words("3kedited")));
}
