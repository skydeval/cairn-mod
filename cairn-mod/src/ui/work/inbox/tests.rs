//! The Inbox: each tab lists its own cases, a row swaps the pane in with
//! the rows out of band, and an action goes on to the next row with the
//! rows refreshed out of band.

use chrono::{Duration, SubsecRound, Utc};
use reqwest::header::HeaderMap as Headers;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::events::APPEAL_REASONS;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::reports_tests::{Env, MODERATOR, Who, env, signed_in_as, unescape};

const A: &str = "did:plc:inboxazaaaaaaaaaaaaaaaaa";
const B: &str = "did:plc:inboxbzaaaaaaaaaaaaaaaaa";
const C: &str = "did:plc:inboxczaaaaaaaaaaaaaaaaa";
const D: &str = "did:plc:inboxdzaaaaaaaaaaaaaaaaa";

/// A report on account `did`, `hours` hours old.
async fn report(
    pool: &PgPool,
    did: &str,
    hours: i64,
    f: impl FnOnce(ReportFixture) -> ReportFixture,
) -> i64 {
    let at = Utc::now().trunc_subsecs(0) - Duration::hours(hours);
    f(ReportFixture {
        created_at: Some(at),
        ..ReportFixture::new(&TestSubject::account(did))
    })
    .insert(pool)
    .await
    .0
}

/// The case keys of the rows in `html`, in order.
fn rows_of(html: &str) -> Vec<String> {
    html.split("data-case=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap().to_owned())
        .collect()
}

/// The rows element of `html` (from its start tag to its end).
fn rows_part(html: &str) -> &str {
    let at = html.find("id=\"inbox-rows\"").expect("the rows");
    let start = html[..at].rfind('<').unwrap();
    let end = html[start..]
        .find("</ol>")
        .map_or(html.len(), |i| start + i);
    &html[start..end]
}

/// An htmx request's headers from inside the page at `here`, aimed at
/// element `target`.
fn live(e: &Env, who: &Who, here: &str, target: &str) -> Headers {
    let mut h = Headers::new();
    h.insert("cookie", who.cookie.parse().unwrap());
    h.insert("hx-request", "true".parse().unwrap());
    h.insert("x-cairn-live", "1".parse().unwrap());
    h.insert("hx-target", target.parse().unwrap());
    h.insert("hx-current-url", e.url(here).parse().unwrap());
    h
}

/// `name="value"`'s value in `tag`.
fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!(" {name}=\"");
    let at = tag.find(&key)? + key.len();
    let len = tag[at..].find('"')?;
    Some(tag[at..at + len].to_owned())
}

/// The form of action `name` in `html`: its path and fields.
fn form_of(html: &str, name: &str) -> (String, Vec<(String, String)>) {
    let at = html
        .find(&format!("data-action=\"{name}\""))
        .unwrap_or_else(|| panic!("no {name}: {html}"));
    let start = html[..at].rfind("<form").unwrap();
    let end = start + html[start..].find("</form>").unwrap();
    let form = &html[start..end];
    let path = attr(&form[..form.find('>').unwrap()], "action").unwrap();
    let fields = form
        .match_indices("<input type=\"hidden\"")
        .map(|(i, _)| {
            let tag = &form[i..i + form[i..].find('>').unwrap()];
            (attr(tag, "name").unwrap(), attr(tag, "value").unwrap())
        })
        .collect();
    (path, fields)
}

/// Each tab lists its cases only: Mine the member's claims, Escalated the
/// escalated reports, Appeals the appeals; All every case. The entry route
/// goes on to the pane route for the same list.
#[crate::testing::cairn_test]
async fn the_tabs_filter_the_rows(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    report(&pool, A, 4, |f| f).await;
    report(&pool, B, 3, |f| ReportFixture {
        assigned_to: Some(MODERATOR.to_owned()),
        ..f.status("assigned")
    })
    .await;
    report(&pool, C, 2, |f| f.status("escalated")).await;
    let appeal = report(&pool, D, 1, |f| ReportFixture {
        reporter: D.to_owned(),
        ..f.reason(APPEAL_REASONS[0])
    })
    .await;

    // The entry: on to the pane route, the list's tab and queue kept.
    let r = e
        .http
        .get(e.url("/ui/work/inbox?tab=mine&queue=3"))
        .header("cookie", &m.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(
        r.headers()["location"],
        "/ui/work/inbox/pane?tab=mine&queue=3"
    );
    assert_eq!(r.headers()["cache-control"], "no-store");

    let tab = |t: &'static str| {
        let (e, m) = (&e, &m);
        async move {
            let (s, html) = e.get(&format!("{PANE_PATH}?tab={t}"), m).await;
            assert_eq!(s, 200, "{t}: {html}");
            (rows_of(&html), html)
        }
    };
    let (all, html) = tab("all").await;
    assert_eq!(
        all,
        [
            format!("r:{A}"),
            format!("r:{B}"),
            format!("r:{C}"),
            format!("a:{appeal}"),
        ]
    );
    // The first row is open in the pane, and marked.
    assert!(html.contains(&format!(
        "data-case=\"r:{A}\" aria-selected=\"true\" aria-current=\"true\""
    )));
    assert!(html.contains("<article class=\"case\" data-key-scope aria-current=\"true\">"));
    assert!(html.contains("aria-current=\"page\">All</a>"), "{html}");
    assert_eq!(tab("mine").await.0, [format!("r:{B}")]);
    assert_eq!(tab("escalated").await.0, [format!("r:{C}")]);
    let (appeals, html) = tab("appeals").await;
    assert_eq!(appeals, [format!("a:{appeal}")]);
    assert!(html.contains("aria-current=\"page\">Appeals</a>"));
    // The appeal's own actions, not a reports case's.
    assert!(html.contains("data-action=\"appeal-keep\""), "{html}");
    assert!(!html.contains("data-action=\"dismiss\""));

    // Another member's Mine is empty; so is the pane.
    let other = signed_in_as(&pool, crate::ui::reports_tests::ADMIN, Role::Admin).await;
    let (s, html) = e.get(&format!("{PANE_PATH}?tab=mine"), &other).await;
    assert_eq!(s, 200);
    assert!(rows_of(&html).is_empty());
    assert!(html.contains(empty_words(CaseTab::Mine)), "{html}");
    assert!(!html.contains("data-key-scope"));
}

/// Picking a row swaps in its case alone: the pane, with the rows out of
/// band marking it, and no page around them. Without htmx the same link is
/// the whole page; a case no longer listed says so and opens the first.
#[crate::testing::cairn_test]
async fn a_row_swaps_the_pane_in(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    report(&pool, A, 2, |f| f).await;
    report(&pool, B, 1, |f| f).await;
    let b = format!("r:{B}");
    let link = pane_link(CaseTab::All, None, Some(&b));

    let r = e
        .http
        .get(e.url(&link))
        .headers(live(&e, &m, PANE_PATH, PANE_ID))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        r.headers().get("hx-replace-url").is_none(),
        "the row pushes it"
    );
    let html = unescape(&r.text().await.unwrap());
    assert!(
        html.trim_start()
            .starts_with("<section class=\"inbox-pane\" id=\"pane\" hx-target=\"this\""),
        "{html}"
    );
    assert!(
        !html.contains("<!doctype") && !html.contains("<main"),
        "{html}"
    );
    assert!(
        html.contains(&format!("<dt>Account</dt><dd><code>{B}</code></dd>")),
        "{html}"
    );
    let rows = rows_part(&html);
    assert!(
        rows.contains("id=\"inbox-rows\" hx-swap-oob=\"true\""),
        "{rows}"
    );
    assert!(rows.contains(&format!(
        "data-case=\"{b}\" aria-selected=\"true\" aria-current=\"true\""
    )));
    assert!(rows.contains(&format!("data-case=\"r:{A}\" aria-selected=\"false\"")));
    // Each row asks for the pane alone and pushes its address.
    assert!(rows.contains(&format!(
        "href=\"{link}\" hx-get=\"{link}\" hx-target=\"#pane\" hx-push-url=\"true\""
    )));

    // The same link without htmx: the whole page, that case open.
    let (s, page) = e.get(&link, &m).await;
    assert_eq!(s, 200);
    assert!(
        page.trim_start()
            .to_ascii_lowercase()
            .starts_with("<!doctype"),
        "{page}"
    );
    assert!(page.contains("id=\"inbox-rows\" data-oob"));
    assert!(page.contains(&format!("data-case=\"{b}\" aria-selected=\"true\"")));

    // A case no longer listed: said, and the first row is open.
    let gone = pane_link(
        CaseTab::All,
        None,
        Some("r:did:plc:inboxgonezaaaaaaaaaaaaaa"),
    );
    let (s, page) = e.get(&gone, &m).await;
    assert_eq!(s, 200);
    assert!(page.contains(GONE), "{page}");
    assert!(page.contains(&format!("data-case=\"r:{A}\" aria-selected=\"true\"")));
}

/// An action on the open case goes on to the next row: the handler's
/// redirect is the pane route the page is on, so the live layer follows it;
/// the answer is the next case's pane, with the rows and the progress out
/// of band, the acted-on case gone from them.
#[crate::testing::cairn_test]
async fn acting_goes_on_to_the_next_row_and_refreshes_the_rows(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report(&pool, A, 2, |f| f).await;
    let b = report(&pool, B, 1, |f| f).await;
    for id in [a, b] {
        let (s, _, body) = e
            .post(&format!("/ui/reports/{id}/claim"), &m, &[("csrf", &m.csrf)])
            .await;
        assert_eq!(s, 303, "{body}");
    }
    let here = pane_link(CaseTab::Mine, None, Some(&format!("r:{A}")));
    let (s, html) = e.get(&here, &m).await;
    assert_eq!(s, 200);
    assert_eq!(rows_of(&html), [format!("r:{A}"), format!("r:{B}")]);

    // Unassign posts to the claim's handler and goes on to B's pane.
    let (path, fields) = form_of(&html, "unassign");
    assert_eq!(path, format!("/ui/reports/{a}/unclaim"));
    let next = pane_link(CaseTab::Mine, None, Some(&format!("r:{B}")));
    assert!(
        fields.contains(&("return_to".to_owned(), next.clone())),
        "{fields:?}"
    );
    let r = e
        .http
        .post(e.url(&path))
        .headers(live(&e, &m, &here, PANE_ID))
        .form(&fields)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303, "{}", r.text().await.unwrap());
    let to = r.headers()["location"].to_str().unwrap().to_owned();
    assert_eq!(to, format!("{next}&outcome=done"));

    // The browser follows it with the same headers: the pane, B open, then
    // the rows and the progress as out-of-band swaps, A gone from the rows.
    let r = e
        .http
        .get(e.url(&to))
        .headers(live(&e, &m, &here, PANE_ID))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["hx-replace-url"].to_str().unwrap(), to);
    let html = unescape(&r.text().await.unwrap());
    assert!(
        html.starts_with("<section class=\"inbox-pane\" id=\"pane\" hx-target=\"this\""),
        "{html}"
    );
    assert!(html.contains("Done."), "the notice, in the pane: {html}");
    assert!(!html.contains("<!doctype") && !html.contains("<main"));
    let rows = rows_part(&html);
    assert!(rows.contains("hx-swap-oob=\"true\""), "{rows}");
    assert_eq!(rows_of(rows), [format!("r:{B}")]);
    assert!(rows.contains(&format!("data-case=\"r:{B}\" aria-selected=\"true\"")));
    assert!(html.contains("id=\"work-progress\""));
    assert_eq!(html.matches("hx-swap-oob=\"true\"").count(), 2, "{html}");
    let assigned: Option<String> =
        sqlx::query_scalar("SELECT assigned_to FROM report WHERE id = $1")
            .bind(a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(assigned, None);
}
