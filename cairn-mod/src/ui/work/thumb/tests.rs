//! The Thumb-zone case: its bar holds exactly Focus's offers on the same
//! case, acting brings the next case in on the same path, and a member who
//! chose it on a narrow screen is sent there.

use chrono::{Duration, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::live::LIVE_HEADER;
use crate::ui::prefs::{Choices, NarrowLayout, save_member};
use crate::ui::reports_tests::{MODERATOR, TRIAGE, env, signed_in_as, unescape};
use crate::ui::work::focus::FOCUS_PATH;

const FIRST: &str = "did:plc:thumbfirstzaaaaaaaaaaaaa";
const SECOND: &str = "did:plc:thumbsecondzaaaaaaaaaaaa";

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

/// Every `data-action` in `html`, in order.
fn actions_in(html: &str) -> Vec<String> {
    html.match_indices(" data-action=\"")
        .map(|(i, _)| attr(&html[i..], "data-action").unwrap())
        .collect()
}

/// The part of `html` from `from` to the next `to` (or the end).
fn between<'a>(html: &'a str, from: &str, to: &str) -> &'a str {
    let start = html.find(from).unwrap_or_else(|| panic!("{from}: {html}"));
    let end = html[start..].find(to).map_or(html.len(), |i| start + i);
    &html[start..end]
}

/// The case on screen: its head.
fn shown(html: &str) -> &str {
    between(html, "class=\"case-head\"", "</header>")
}

/// The path and hidden fields of the form that sends `action`.
fn form_of(html: &str, action: &str) -> (String, Vec<(String, String)>) {
    let at = html
        .find(&format!("data-action=\"{action}\""))
        .unwrap_or_else(|| panic!("{action} offered: {html}"));
    let start = html[..at].rfind("<form").expect("its form");
    let end = at + html[at..].find("</form>").expect("a closed form");
    let body = &html[start..end];
    let head = &body[..body.find('>').unwrap()];
    let fields = body
        .match_indices("<input type=\"hidden\"")
        .map(|(i, _)| {
            let tag = &body[i..i + body[i..].find('>').unwrap()];
            (attr(tag, "name").unwrap(), attr(tag, "value").unwrap())
        })
        .collect();
    (attr(head, "action").unwrap(), fields)
}

fn value<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

fn key_param(did: &str) -> String {
    url::form_urlencoded::byte_serialize(format!("r:{did}").as_bytes()).collect()
}

/// The bar holds the offers Focus shows on the same case, each once and in
/// the same order: the first three primary ones in the bar itself, the
/// rest in the "More" sheet. Skip stays on this layout.
#[crate::testing::cairn_test]
async fn the_bar_holds_exactly_focus_offers(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    report_on(&pool, FIRST, 3).await;

    let (s, focus_html) = e.get(FOCUS_PATH, &m).await;
    assert_eq!(s, 200, "{focus_html}");
    let (s, html) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(shown(&html).contains(FIRST), "{html}");

    let want = actions_in(&focus_html);
    assert!(want.len() > IN_BAR, "{want:?}");
    assert_eq!(actions_in(&html), want);

    let bar = between(&html, "class=\"thumb-primary\"", "class=\"thumb-more\"");
    let sheet = between(&html, "class=\"thumb-sheet\"", "class=\"viewer-claim\"");
    let in_bar = actions_in(bar);
    assert!(!in_bar.is_empty() && in_bar.len() <= IN_BAR, "{in_bar:?}");
    assert!(!bar.contains("actions-more") && !bar.contains("actions-case"));
    let mut both = in_bar.clone();
    both.extend(actions_in(sheet));
    assert_eq!(both, want);

    // Skip goes on through this layout's list, not Focus's.
    let at = html.find("data-action=\"skip\"").unwrap();
    let tag = &html[html[..at].rfind("<a ").unwrap()..at];
    assert_eq!(
        attr(tag, "href"),
        Some(format!("{PATH}?skip={}", key_param(FIRST))),
        "{tag}"
    );

    // The history and the thread are folded; no video autoplays.
    assert!(html.contains("<details class=\"thumb-fold thumb-story\">"));
    assert!(html.contains("<details class=\"thumb-fold thumb-thread\">"));
    assert!(!html.contains("autoplay"));
}

/// Dismissing the case closes its report and the next case comes in on
/// this layout's path, its actions going on along the same path.
#[crate::testing::cairn_test]
async fn acting_advances_on_the_same_path(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report_on(&pool, FIRST, 3).await;
    let b = report_on(&pool, SECOND, 2).await;

    let (_, html) = e.get(PATH, &m).await;
    assert!(shown(&html).contains(FIRST), "{html}");
    let (path, fields) = form_of(&html, "dismiss");
    assert_eq!(path, format!("/ui/reports/{a}/resolve"));
    let after = format!(
        "{PATH}?done={}&after={}",
        key_param(FIRST),
        key_param(FIRST)
    );
    assert_eq!(value(&fields, "return_to"), after);

    let r = e
        .http
        .post(e.url(&path))
        .header("cookie", &m.cookie)
        .header("hx-request", "true")
        .header(LIVE_HEADER, "1")
        .header("hx-target", "main")
        .header("hx-current-url", e.url(PATH))
        .form(&fields)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 303);
    let loc = r.headers()["location"].to_str().unwrap().to_owned();
    assert_eq!(loc, format!("{after}&outcome=done"));
    assert_eq!(status_of(&pool, a).await, "closed");

    // The browser follows it: `<main>` alone, the next case, on this path.
    let r = e
        .http
        .get(e.url(&loc))
        .header("cookie", &m.cookie)
        .header("hx-request", "true")
        .header(LIVE_HEADER, "1")
        .header("hx-target", "main")
        .header("hx-current-url", e.url(&loc))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body = unescape(&r.text().await.unwrap());
    assert!(!body.to_ascii_lowercase().contains("<!doctype"), "{body}");
    assert!(body.contains("class=\"thumb-bar\""), "{body}");
    assert!(shown(&body).contains(SECOND), "{body}");
    let (path, fields) = form_of(&body, "dismiss");
    assert_eq!(path, format!("/ui/reports/{b}/resolve"));
    assert_eq!(
        value(&fields, "return_to"),
        format!(
            "{PATH}?done={}&done={}&after={}",
            key_param(FIRST),
            key_param(SECOND),
            key_param(SECOND)
        )
    );
}

/// A member who chose the Thumb-zone case for narrow screens is sent there
/// on one, and to their wide layout on a wide one; it is in the narrow
/// layout switcher, on its own screen and on the Card stack's.
#[crate::testing::cairn_test]
async fn a_narrow_member_who_chose_it_is_sent_there(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    save_member(
        &pool,
        TRIAGE,
        &Choices {
            narrow_layout: Some(NarrowLayout::Thumb),
            ..Choices::default()
        },
    )
    .await
    .unwrap();
    for (extra, want) in [
        ("; cairn_vw=narrow", PATH),
        ("; cairn_vw=wide", "/ui/reports"),
    ] {
        let r = e
            .http
            .get(e.url("/ui/work"))
            .header("cookie", format!("{}{extra}", t.cookie))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 303, "{extra}");
        assert_eq!(r.headers()["location"], want, "{extra}");
    }
    let (s, html) = e.get(PATH, &t).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("Nothing to work right now"), "{html}");
    assert!(
        html.contains("Layout: <span class=\"layout-switch-name\">Thumb-zone case</span>"),
        "{html}"
    );
    assert!(html.contains("name=\"narrow_layout\" value=\"stack\""));
    assert!(html.contains("href=\"/ui/work?force=wide\""));
    let (_, html) = e.get(crate::ui::work::stack::PATH, &t).await;
    assert!(
        html.contains("name=\"narrow_layout\" value=\"thumb\""),
        "{html}"
    );
}
