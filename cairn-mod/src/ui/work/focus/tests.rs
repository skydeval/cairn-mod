//! The Focus layout: acting swaps the next case in on the same path, Skip
//! moves past a case, another member's viewer claim leaves a case out, and
//! the progress numbers count what was done and what is left.

use chrono::{Duration, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::live::LIVE_HEADER;
use crate::ui::reports_tests::{ADMIN, Env, MODERATOR, Who, env, signed_in_as, unescape};

const FIRST: &str = "did:plc:focusfirstzaaaaaaaaaaaaa";
const SECOND: &str = "did:plc:focussecondzaaaaaaaaaaaa";
const THIRD: &str = "did:plc:focusthirdzaaaaaaaaaaaaa";

/// An open report on account `did`, made `hours` ago.
async fn report_on(pool: &PgPool, did: &str, hours: i64) -> i64 {
    let mut f = ReportFixture::new(&TestSubject::account(did));
    f.created_at = Some(Utc::now() - Duration::hours(hours));
    f.insert(pool).await.0
}

/// `name="value"`'s value in `tag`.
fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=\"");
    let at = tag.find(&key)? + key.len();
    let len = tag[at..].find('"')?;
    Some(tag[at..at + len].to_owned())
}

/// The case on screen: from its section to the "Up next" line.
fn shown(html: &str) -> &str {
    let start = html.find("class=\"focus-case\"").unwrap_or(html.len());
    let end = html[start..]
        .find("class=\"focus-next")
        .map_or(html.len(), |i| start + i);
    &html[start..end]
}

/// The "Up next" line.
fn up_next(html: &str) -> &str {
    let start = html.find("class=\"focus-next").expect("an Up next line");
    let end = html[start..].find("</p>").map_or(html.len(), |i| start + i);
    &html[start..end]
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

/// The link of `action` and its tag.
fn link_of<'a>(html: &'a str, action: &str) -> (String, &'a str) {
    let at = html
        .find(&format!("data-action=\"{action}\""))
        .unwrap_or_else(|| panic!("{action} offered: {html}"));
    let start = html[..at].rfind("<a ").expect("its link");
    let tag = &html[start..start + html[start..].find('>').unwrap()];
    (attr(tag, "href").unwrap(), tag)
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

/// A live (htmx) POST from the page at `from`: `(status, location)`.
async fn live_post(
    e: &Env,
    who: &Who,
    path: &str,
    form: &[(String, String)],
    from: &str,
) -> (u16, String) {
    let r = e
        .http
        .post(e.url(path))
        .header("cookie", &who.cookie)
        .header("hx-request", "true")
        .header(LIVE_HEADER, "1")
        .header("hx-target", "main")
        .header("hx-current-url", e.url(from))
        .form(form)
        .send()
        .await
        .unwrap();
    let loc = r
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (r.status().as_u16(), loc)
}

/// A live GET of `path` (the browser following a redirect for htmx):
/// `(status, body, the address bar's new URL)`.
async fn live_get(e: &Env, who: &Who, path: &str) -> (u16, String, Option<String>) {
    let r = e
        .http
        .get(e.url(path))
        .header("cookie", &who.cookie)
        .header("hx-request", "true")
        .header(LIVE_HEADER, "1")
        .header("hx-target", "main")
        .header("hx-current-url", e.url(path))
        .send()
        .await
        .unwrap();
    let replace = r
        .headers()
        .get("hx-replace-url")
        .map(|v| v.to_str().unwrap().to_owned());
    let status = r.status().as_u16();
    (status, unescape(&r.text().await.unwrap()), replace)
}

async fn status_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Dismissing the case on screen closes its report and swaps the next case
/// into `<main>` on the same path: no page load, the progress moved on.
#[crate::testing::cairn_test]
async fn acting_swaps_in_the_next_case_on_the_same_path(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report_on(&pool, FIRST, 3).await;
    let b = report_on(&pool, SECOND, 2).await;

    let (s, html) = e.get(FOCUS_PATH, &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(shown(&html).contains(FIRST) && !shown(&html).contains(SECOND));
    assert!(up_next(&html).contains(SECOND), "{html}");
    assert!(html.contains("0 done today · 2 left"), "{html}");
    assert!(html.contains("<progress max=\"2\" value=\"0\">"));

    // The Dismiss form goes on to this list after the case.
    let (path, fields) = form_of(&html, "dismiss");
    assert_eq!(path, format!("/ui/reports/{a}/resolve"));
    let after = format!(
        "{FOCUS_PATH}?done={}&after={}",
        key_param(FIRST),
        key_param(FIRST)
    );
    assert_eq!(value(&fields, "return_to"), after);

    let (s, loc) = live_post(&e, &m, &path, &fields, FOCUS_PATH).await;
    assert_eq!(
        (s, loc.as_str()),
        (303, format!("{after}&outcome=done").as_str())
    );
    assert_eq!(status_of(&pool, a).await, "closed");
    assert_eq!(status_of(&pool, b).await, "open");

    // The browser follows it: `<main>` alone comes back, with the next case.
    let (s, body, replace) = live_get(&e, &m, &loc).await;
    assert_eq!(s, 200, "{body}");
    assert!(!body.to_ascii_lowercase().contains("<!doctype"), "{body}");
    assert!(body.contains("id=\"main\""), "{body}");
    assert_eq!(replace.as_deref(), Some(loc.as_str()));
    assert!(shown(&body).contains(SECOND) && !shown(&body).contains(FIRST));
    assert!(body.contains("Done."), "{body}");
    assert!(body.contains("1 done today · 1 left"), "{body}");
    assert!(body.contains("Nothing after this one."), "{body}");
    let (path, fields) = form_of(&body, "dismiss");
    assert_eq!(path, format!("/ui/reports/{b}/resolve"));
    assert_eq!(
        value(&fields, "return_to"),
        format!(
            "{FOCUS_PATH}?done={}&done={}&after={}",
            key_param(FIRST),
            key_param(SECOND),
            key_param(SECOND)
        )
    );
}

/// A case acted on but left open (escalated) does not come round again
/// when the list starts over from the top; once every case is worked the
/// list says so and offers to start over, which shows them again.
#[crate::testing::cairn_test]
async fn a_case_acted_on_does_not_come_round_again(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report_on(&pool, FIRST, 3).await;
    let b = report_on(&pool, SECOND, 2).await;

    let (_, html) = e.get(FOCUS_PATH, &m).await;
    assert!(shown(&html).contains(FIRST), "{html}");
    let (path, fields) = form_of(&html, "escalate");
    let (s, loc) = live_post(&e, &m, &path, &fields, FOCUS_PATH).await;
    assert_eq!(s, 303, "{loc}");
    assert_eq!(status_of(&pool, a).await, "escalated");

    let (_, body, _) = live_get(&e, &m, &loc).await;
    assert!(shown(&body).contains(SECOND) && !shown(&body).contains(FIRST));
    let (path, fields) = form_of(&body, "escalate");
    let (s, loc) = live_post(&e, &m, &path, &fields, FOCUS_PATH).await;
    assert_eq!(s, 303, "{loc}");
    assert_eq!(status_of(&pool, b).await, "escalated");

    // Nothing after the second case, and the first is not shown again.
    let (_, body, _) = live_get(&e, &m, &loc).await;
    assert!(!shown(&body).contains(FIRST), "{body}");
    assert!(body.contains(WORKED_THROUGH), "{body}");
    let start = format!("<a href=\"{FOCUS_PATH}\">Start over</a>");
    assert!(body.contains(&start), "{body}");

    // Starting over shows them again.
    let (_, html) = e.get(FOCUS_PATH, &m).await;
    assert!(shown(&html).contains(FIRST), "{html}");
}

/// Skip leaves the case for later: the list starts again without it, the
/// skips add up, and the progress counts the skipped cases out. One case
/// on its own has no Skip and goes back to itself.
#[crate::testing::cairn_test]
async fn skip_moves_past_a_case(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    report_on(&pool, FIRST, 3).await;
    let b = report_on(&pool, SECOND, 2).await;
    report_on(&pool, THIRD, 1).await;

    let (_, html) = e.get(FOCUS_PATH, &m).await;
    assert!(shown(&html).contains(FIRST), "{html}");
    let (skip, tag) = link_of(&html, "skip");
    assert_eq!(skip, format!("{FOCUS_PATH}?skip={}", key_param(FIRST)));
    assert!(tag.contains(&format!("hx-get=\"{skip}\"")), "a swap: {tag}");

    let (s, html) = e.get(&skip, &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(shown(&html).contains(SECOND) && !shown(&html).contains(FIRST));
    assert!(up_next(&html).contains(THIRD));
    assert!(html.contains("0 done today · 2 left"), "{html}");
    let (skip, _) = link_of(&html, "skip");
    assert_eq!(
        skip,
        format!(
            "{FOCUS_PATH}?skip={}&skip={}",
            key_param(FIRST),
            key_param(SECOND)
        )
    );
    // Acting keeps the skips.
    let (_, fields) = form_of(&html, "escalate");
    assert_eq!(
        value(&fields, "return_to"),
        format!(
            "{FOCUS_PATH}?skip={}&done={}&after={}",
            key_param(FIRST),
            key_param(SECOND),
            key_param(SECOND)
        )
    );

    let (_, html) = e.get(&skip, &m).await;
    assert!(shown(&html).contains(THIRD), "{html}");
    let (skip, _) = link_of(&html, "skip");
    let (_, html) = e.get(&skip, &m).await;
    assert!(html.contains("No cases left in this list."), "{html}");
    assert!(html.contains("0 done today · 0 left"), "{html}");

    // One case on its own: no Skip, its actions come back to it.
    let (s, html) = e.get(&format!("{CASE_PATH}?report={b}"), &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(shown(&html).contains(SECOND), "{html}");
    assert!(!html.contains("data-action=\"skip\""));
    assert!(!html.contains("<progress"));
    let (_, fields) = form_of(&html, "escalate");
    assert_eq!(
        value(&fields, "return_to"),
        format!("{CASE_PATH}?report={b}")
    );
    let (_, html) = e.get(&format!("{CASE_PATH}?subject={THIRD}"), &m).await;
    assert!(shown(&html).contains(THIRD), "{html}");
    let (_, html) = e.get(&format!("{CASE_PATH}?report=999999"), &m).await;
    assert!(html.contains("This case has no open reports you can see."));
}

/// The page asks for the member's viewer claim once the case is on screen;
/// while it holds, another member's list leaves the case out, and the
/// member's own does not.
#[crate::testing::cairn_test]
async fn a_viewer_claim_leaves_the_case_out_for_others(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let other = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let a = report_on(&pool, FIRST, 3).await;
    let b = report_on(&pool, SECOND, 2).await;

    let (_, html) = e.get(FOCUS_PATH, &m).await;
    assert!(shown(&html).contains(FIRST), "{html}");
    assert!(html.contains(&format!(
        "<form hx-post=\"/ui/reports/{a}/view\" hx-trigger=\"load\" hx-target=\"this\" \
         hx-swap=\"none\" hx-headers='{{\"X-Cairn-Live\":\"0\"}}' class=\"viewer-claim\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{}\"></form>",
        m.csrf
    )));
    // Before the claim, the other member is shown the same case.
    let (_, theirs) = e.get(FOCUS_PATH, &other).await;
    assert!(shown(&theirs).contains(FIRST), "{theirs}");

    let (s, _, _) = e
        .post(&format!("/ui/reports/{a}/view"), &m, &[("csrf", &m.csrf)])
        .await;
    assert_eq!(s, 204);
    let (_, theirs) = e.get(FOCUS_PATH, &other).await;
    assert!(
        shown(&theirs).contains(SECOND) && !shown(&theirs).contains(FIRST),
        "{theirs}"
    );
    assert!(theirs.contains("0 done today · 2 left"), "{theirs}");
    let (_, mine) = e.get(FOCUS_PATH, &m).await;
    assert!(shown(&mine).contains(FIRST), "{mine}");

    // Once every case is open for someone else, the list says so.
    let (s, _, _) = e
        .post(&format!("/ui/reports/{b}/view"), &m, &[("csrf", &m.csrf)])
        .await;
    assert_eq!(s, 204);
    let (_, theirs) = e.get(FOCUS_PATH, &other).await;
    assert!(
        theirs.contains("2 cases are left, all open for other members right now."),
        "{theirs}"
    );
}

/// The bar's length, the empty state's words, and the query: skips kept
/// once, the newest when there are too many, other fields ignored.
#[test]
fn the_progress_and_empty_words_read_plainly() {
    let p = Progress {
        done: 3,
        remaining: 5,
    };
    assert_eq!(p.total(), 8);
    assert_eq!(
        empty_words(
            Progress {
                done: 3,
                remaining: 0
            },
            false
        ),
        "No cases left in this list."
    );
    assert_eq!(
        empty_words(
            Progress {
                done: 0,
                remaining: 1
            },
            true
        ),
        "1 case is left, all open for other members right now. Check back in a few minutes."
    );
    let raw: Vec<String> = (0..MAX_SKIP + 3)
        .map(|i| format!("skip=r:did{i}"))
        .collect();
    let q = FocusQuery::parse(Some(&format!(
        "{}&skip=r:did0&queue=4&outcome=done",
        raw.join("&")
    )));
    assert_eq!(q.skip.len(), MAX_SKIP);
    assert_eq!(q.skip.first().map(String::as_str), Some("r:did3"));
    assert_eq!(q.queue_id(), Some(4));
    assert_eq!(
        q.link(&[], Some("r:x"), None),
        "/ui/work/focus?queue=4&after=r%3Ax"
    );
}
