//! The Swipe rows: a row's actions are exactly the registry's swiped offers,
//! every swipe is a button, and the undo window's contract (the row leaving
//! the list, a tap and the list itself write nothing; the held form, once
//! posted, is undone by its undo forms).

use chrono::{Duration, Utc};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::reports_tests::{MODERATOR, env, signed_in_as, unescape};

const FIRST: &str = "did:plc:rowsfirstzaaaaaaaaaaaaaa";
const SECOND: &str = "did:plc:rowssecondzaaaaaaaaaaaaa";

/// An open report on account `did`, made `hours` ago.
async fn report_on(pool: &PgPool, did: &str, hours: i64) -> i64 {
    let mut f = ReportFixture::new(&TestSubject::account(did));
    f.created_at = Some(Utc::now() - Duration::hours(hours));
    f.insert(pool).await.0
}

async fn status_of(pool: &PgPool, id: i64) -> (String, Option<String>) {
    sqlx::query_as("SELECT status, assigned_to FROM report WHERE id = $1")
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

/// `html` without its `<template>`s (what the page shows).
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

/// The undo template of direction `dir` in `row`.
fn undo_template<'a>(row: &'a str, dir: &str) -> &'a str {
    let open = format!("<template data-swipe-undo=\"{dir}\">");
    let i = row.find(&open).unwrap_or_else(|| panic!("{open}: {row}"));
    let end = row[i..].find("</template>").unwrap() + i;
    &row[i..end]
}

fn refs(f: &[(String, String)]) -> Vec<(&str, &str)> {
    f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

/// The row of `did` in `html`.
fn row<'a>(html: &'a str, did: &str) -> &'a str {
    html.match_indices("<li class=\"rows-row")
        .map(|(i, _)| &html[i..i + html[i..].find("</li>").expect("a closed row")])
        .find(|r| r.contains(did))
        .unwrap_or_else(|| panic!("{did}: {html}"))
}

/// Each `data-action` in `html`, in order.
fn actions_in(html: &str) -> Vec<String> {
    html.match_indices("data-action=\"")
        .map(|(i, m)| {
            let rest = &html[i + m.len()..];
            rest[..rest.find('"').unwrap()].to_owned()
        })
        .collect()
}

/// A row's actions are exactly the registry's offers it swipes, unchanged,
/// on every case of the permission matrix, and the row renders those and
/// nothing else.
#[test]
fn a_rows_actions_are_exactly_its_offers() {
    let matrix = crate::ui::registry::tests::matrix_offers();
    let mut seen = std::collections::HashSet::new();
    for (what, offers) in &matrix {
        let mine = row_offers(offers);
        let want: Vec<&Offer> = offers.iter().filter(|o| SWIPED.contains(&o.id)).collect();
        assert_eq!(mine.len(), want.len(), "{what}");
        for (m, o) in mine.iter().zip(&want) {
            assert_eq!(
                (m.id, &m.path, &m.fields, m.method),
                (o.id, &o.path, &o.fields, o.method),
                "{what}"
            );
        }
        seen.extend(mine.iter().map(|o| o.id));
        let html = unescape(&rendered(&mine));
        let mut names = actions_in(&html);
        let mut offered: Vec<String> = mine.iter().map(|o| o.id.name().to_owned()).collect();
        names.sort();
        offered.sort();
        assert_eq!(names, offered, "{what}: {html}");
    }
    for id in SWIPED {
        assert!(seen.contains(&id), "{id:?} never swiped");
    }
}

/// Every swipe a row offers is also its button, and the row has no other;
/// a swipe the registry doesn't offer says why. While a swipe is held, the
/// row has left the list and nothing is sent: the list and the tap's link
/// are reads. The held form, once posted, does its action, and its undo
/// forms take it back.
#[crate::testing::cairn_test]
async fn swipes_are_buttons_and_the_hold_sends_nothing(pool: PgPool) {
    let e = env(&pool, true).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report_on(&pool, FIRST, 3).await;
    let b = report_on(&pool, SECOND, 2).await;

    let (s, html) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{html}");
    let script = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        stack::SCRIPT_PATH,
        stack::SCRIPT_INTEGRITY
    );
    assert!(html.contains(&script), "{html}");
    for (did, id) in [(FIRST, a), (SECOND, b)] {
        let r = row(&html, did);
        let head = &r[..r.find('>').unwrap()];
        assert!(head.contains(" data-swipe-scope data-swipe data-swipe-mode=\"row\""));
        assert_eq!(attr(head, "data-swipe-hold").as_deref(), Some("5000"));
        assert_eq!(
            attr(head, "data-swipe-open"),
            Some(format!("/ui/work/case?report={id}"))
        );
        assert_eq!(attr(head, "data-swipe-left").as_deref(), Some("dismiss"));
        assert_eq!(attr(head, "data-swipe-far").as_deref(), Some("assign"));
        // No suggested label: the right swipe does nothing, and says why.
        assert_eq!(attr(head, "data-swipe-right").as_deref(), Some(""));
        assert!(attr(head, "data-swipe-right-why").is_some(), "{head}");
        // A button for each swipe, and nothing else.
        let shown = outside_templates(r);
        let mut swiped: Vec<String> = ["left", "right", "far"]
            .iter()
            .filter_map(|d| attr(head, &format!("data-swipe-{d}")))
            .filter(|n| !n.is_empty())
            .collect();
        let mut buttons = actions_in(&shown);
        swiped.sort();
        buttons.sort();
        assert_eq!(buttons, swiped, "{r}");
    }

    // The tap's link and the list again: reads, while the swipes wait.
    let ra = row(&html, FIRST).to_owned();
    let rb = row(&html, SECOND).to_owned();
    let open = attr(&ra, "data-swipe-open").unwrap();
    let (s, page) = e.get(&open, &m).await;
    assert_eq!(s, 200, "{page}");
    let (s, again) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{again}");
    assert_eq!(status_of(&pool, a).await, ("open".to_owned(), None));
    assert_eq!(status_of(&pool, b).await, ("open".to_owned(), None));

    // The left swipe's hold ends: the held form is posted as it is, and its
    // undo re-opens the report.
    let (path, fields) = form_of(&outside_templates(&ra), "data-action=\"dismiss\"");
    assert_eq!(path, format!("/ui/reports/{a}/resolve"));
    let (s, _, body) = e.post(&path, &m, &refs(&fields)).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, a).await.0, "closed");
    let (upath, ufields) = form_of(undo_template(&ra, "left"), "<button");
    assert_eq!(upath, format!("/ui/reports/{a}/activity"));
    let (s, _, body) = e.post(&upath, &m, &refs(&ufields)).await;
    assert_eq!(s, 303, "{body}");
    assert_ne!(status_of(&pool, a).await.0, "closed");

    // The long swipe right: the case is assigned to the member, and its
    // undo ends the claim.
    let (path, fields) = form_of(&outside_templates(&rb), "data-action=\"assign\"");
    assert_eq!(path, format!("/ui/reports/{b}/claim"));
    let (s, _, body) = e.post(&path, &m, &refs(&fields)).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, b).await.1.as_deref(), Some(MODERATOR));
    let (upath, ufields) = form_of(undo_template(&rb, "far"), "<button");
    assert_eq!(upath, format!("/ui/reports/{b}/unclaim"));
    let (s, _, body) = e.post(&upath, &m, &refs(&ufields)).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status_of(&pool, b).await.1, None);
}
