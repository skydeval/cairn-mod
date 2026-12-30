//! The Card stack: the swipe script and its integrity hash, a button for
//! every swipe, the undo window's contract (taking the case off the card
//! writes nothing, so an undo during the hold has nothing to take back),
//! and narrow screens opening the stack by default.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{Duration, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::reports_tests::{MODERATOR, TRIAGE, env, signed_in_as};

const FIRST: &str = "did:plc:stackfirstzaaaaaaaaaaaaa";
const SECOND: &str = "did:plc:stacksecondzaaaaaaaaaaaa";

/// An open report on account `did`, made `hours` ago.
async fn report_on(pool: &PgPool, did: &str, hours: i64) -> i64 {
    let mut f = ReportFixture::new(&TestSubject::account(did));
    f.created_at = Some(Utc::now() - Duration::hours(hours));
    f.insert(pool).await.0
}

async fn status_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `name="value"`'s value in `tag`.
fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=\"");
    let at = tag.find(&key)? + key.len();
    let len = tag[at..].find('"')?;
    Some(tag[at..at + len].to_owned())
}

/// The first tag of `html` starting with `open`.
fn tag<'a>(html: &'a str, open: &str) -> &'a str {
    let i = html.find(open).unwrap_or_else(|| panic!("{open}: {html}"));
    &html[i..i + html[i..].find('>').unwrap()]
}

/// `html` without its `<template>`s (what the page shows and keys reach).
fn outside_templates(html: &str) -> String {
    let mut out = String::new();
    let mut rest = html;
    while let Some(i) = rest.find("<template") {
        out.push_str(&rest[..i]);
        let end = rest[i..].find("</template>").expect("a closed template") + i;
        rest = &rest[end + "</template>".len()..];
    }
    out.push_str(rest);
    out
}

/// The path and hidden fields of the first form in `html` holding `marker`.
fn form_of(html: &str, marker: &str) -> (String, Vec<(String, String)>) {
    let at = html
        .find(marker)
        .unwrap_or_else(|| panic!("{marker}: {html}"));
    let start = html[..at].rfind("<form").expect("its form");
    let end = at + html[at..].find("</form>").expect("a closed form");
    let body = &html[start..end];
    let head = &body[..body.find('>').unwrap()];
    let fields = body
        .match_indices("<input type=\"hidden\"")
        .map(|(i, _)| {
            let t = &body[i..i + body[i..].find('>').unwrap()];
            (attr(t, "name").unwrap(), attr(t, "value").unwrap())
        })
        .collect();
    (attr(head, "action").unwrap(), fields)
}

/// The undo template of direction `dir`.
fn undo_of<'a>(html: &'a str, dir: &str) -> &'a str {
    let open = format!("<template data-swipe-undo=\"{dir}\">");
    let i = html.find(&open).unwrap_or_else(|| panic!("{open}: {html}"));
    let end = html[i..].find("</template>").unwrap() + i;
    &html[i..end]
}

fn refs(f: &[(String, String)]) -> Vec<(&str, &str)> {
    f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

/// The case on the card.
fn card(html: &str) -> &str {
    let start = html.find("<article class=\"stack-card\"").expect("a card");
    let end = html[start..].find("</article>").unwrap() + start;
    &html[start..end]
}

#[crate::testing::cairn_test]
async fn the_swipe_script_is_served_with_its_integrity_hash(pool: PgPool) {
    use sha2::Digest;
    let e = env(&pool, false).await;
    let digest = STANDARD.encode(sha2::Sha384::digest(SCRIPT));
    assert_eq!(format!("sha384-{digest}"), SCRIPT_INTEGRITY);
    let r = e.http.get(e.url(SCRIPT_PATH)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert!(
        r.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), SCRIPT);
    // The page loads it from cairn, with the hash.
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (s, html) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{html}");
    let want = format!("<script src=\"{SCRIPT_PATH}\" integrity=\"{SCRIPT_INTEGRITY}\"></script>");
    assert!(html.contains(&want), "{html}");
}

/// Every swipe the card offers is also a button, and a swipe the registry
/// doesn't offer does nothing and says why. Taking the case off the card
/// (the list without it) and bringing it back (an undo during the hold)
/// are reads: the report stays open until the held form itself is posted,
/// and once it is, the left swipe's undo re-opens it.
#[crate::testing::cairn_test]
async fn swipes_are_buttons_and_the_hold_sends_nothing(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report_on(&pool, FIRST, 3).await;
    let b = report_on(&pool, SECOND, 2).await;

    let (s, html) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(card(&html).contains(FIRST) && !card(&html).contains(SECOND));
    // The next case peeks out behind it.
    assert!(
        html.contains("class=\"stack-peek stack-peek-1\" inert"),
        "{html}"
    );
    let shown = outside_templates(&html);
    let head = tag(&html, "<article class=\"stack-card\"");
    assert_eq!(attr(head, "data-swipe-left").as_deref(), Some("dismiss"));
    assert_eq!(attr(head, "data-swipe-up").as_deref(), Some("escalate"));
    assert_eq!(
        attr(head, "data-swipe-open"),
        Some(format!("/ui/work/case?report={a}"))
    );
    assert_eq!(attr(head, "data-swipe-hold").as_deref(), Some("5000"));
    for dir in ["left", "right", "up"] {
        let name = attr(head, &format!("data-swipe-{dir}")).expect(dir);
        if name.is_empty() {
            assert!(
                attr(head, &format!("data-swipe-{dir}-why")).is_some(),
                "{dir}"
            );
        } else {
            assert_eq!(
                shown.matches(&format!("data-action=\"{name}\"")).count(),
                1,
                "{dir}: one button for {name}"
            );
        }
    }

    // The swipe: the card goes (a GET of the list without it) while the
    // Dismiss form waits; nothing is written.
    let (path, fields) = form_of(&shown, "data-action=\"dismiss\"");
    assert_eq!(path, format!("/ui/reports/{a}/resolve"));
    let away = attr(tag(&html, "<a hidden data-swipe-away"), "href").unwrap();
    let back = attr(tag(&html, "<a hidden data-swipe-back"), "href").unwrap();
    let (s, next) = e.get(&away, &m).await;
    assert_eq!(s, 200, "{next}");
    assert!(card(&next).contains(SECOND) && !card(&next).contains(FIRST));
    assert_eq!(status_of(&pool, a).await, "open");
    // Undo during the hold: the case comes back on top, still open, with
    // the same form waiting.
    let (s, again) = e.get(&back, &m).await;
    assert_eq!(s, 200, "{again}");
    assert!(card(&again).contains(FIRST), "{again}");
    assert_eq!(status_of(&pool, a).await, "open");
    assert_eq!(status_of(&pool, b).await, "open");
    let (path2, fields2) = form_of(&outside_templates(&again), "data-action=\"dismiss\"");
    assert_eq!(path2, path);
    assert_eq!(
        fields2
            .iter()
            .filter(|(k, _)| k != "return_to")
            .collect::<Vec<_>>(),
        fields
            .iter()
            .filter(|(k, _)| k != "return_to")
            .collect::<Vec<_>>()
    );

    // The hold ends: the held form is posted as it was, and the report is
    // closed.
    let (s, _, body) = e.post(&path, &m, &refs(&fields)).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, a).await, "closed");
    // Undo after it: the left swipe's undo re-opens the report.
    let (upath, ufields) = form_of(undo_of(&html, "left"), "<button");
    assert_eq!(upath, format!("/ui/reports/{a}/activity"));
    assert!(ufields.contains(&("kind".to_owned(), "reopen".to_owned())));
    let (s, _, body) = e.post(&upath, &m, &refs(&ufields)).await;
    assert_eq!(s, 303, "{body}");
    assert_ne!(status_of(&pool, a).await, "closed");
}

/// A member with no choice of their own gets the Card stack on a narrow
/// screen (the viewport cookie, or a mobile browser before it is set), and
/// Classic on a wide one.
#[crate::testing::cairn_test]
async fn narrow_screens_open_the_card_stack(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    for (extra, header, want) in [
        ("; cairn_vw=narrow", None, PATH),
        ("", Some("?1"), PATH),
        ("; cairn_vw=wide", None, "/ui/reports"),
    ] {
        let mut r = e
            .http
            .get(e.url("/ui/work"))
            .header("cookie", format!("{}{extra}", t.cookie));
        if let Some(h) = header {
            r = r.header("sec-ch-ua-mobile", h);
        }
        let r = r.send().await.unwrap();
        assert_eq!(r.status(), 303, "{extra}");
        assert_eq!(r.headers()["location"], want, "{extra}");
    }
    let (s, html) = e.get(PATH, &t).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("Nothing to work right now"), "{html}");
    assert!(html.contains("href=\"/ui/work?force=wide\""), "{html}");
}

/// A swipe's post from a signed-out browser answers a 401, which the script
/// takes for a failure; any other post is sent to the sign-in page.
#[crate::testing::cairn_test]
async fn a_signed_out_swipe_is_not_taken_for_a_change(pool: PgPool) {
    let e = env(&pool, false).await;
    let id = report_on(&pool, FIRST, 1).await;
    let post = || e.http.post(e.url(&format!("/ui/reports/{id}/no-action")));
    let r = post().header("x-cairn-swipe", "1").send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = post().send().await.unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/ui/login");
    assert_eq!(status_of(&pool, id).await, "open");
    let script = std::str::from_utf8(SCRIPT).unwrap();
    assert!(script.contains("\"X-Cairn-Swipe\""));
}
