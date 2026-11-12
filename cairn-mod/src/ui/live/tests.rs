//! Live editing: cutting a section from a page, and the layer over a real
//! save (the Configure → Policies tab), with htmx's headers and without.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::reports_tests::{ADMIN, Env, Who, env, signed_in_as, unescape};

const PAGE: &str = "<!doctype html><html><body><main id=\"main\">\
<p class=\"banner\" data-notice>Saved with a warning.</p>\
<div id=\"rows\" data-oob><table><tr><td>a</td></tr></table></div>\
<section id=\"card\"><div><div>inner</div></div><form><input name=\"x\"></form></section>\
<p id=\"other\">not asked for</p>\
</main></body></html>";

#[test]
fn a_section_is_cut_with_its_notice_and_the_parts_a_change_alters() {
    let cut = fragment(PAGE, "card").expect("the card");
    // The section whole, its nested divs balanced, the notice at its top.
    assert!(
        cut.starts_with(
            "<section id=\"card\"><p class=\"banner\" data-notice>Saved with a warning.</p><div><div>inner</div></div>"
        ),
        "{cut}"
    );
    assert!(cut.contains("<input name=\"x\"></form></section>"), "{cut}");
    // The rows come along out of band; the rest of the page does not.
    assert!(
        cut.ends_with(
            "<div hx-swap-oob=\"true\" id=\"rows\" data-oob><table><tr><td>a</td></tr></table></div>"
        ),
        "{cut}"
    );
    assert!(!cut.contains("not asked for") && !cut.contains("<main"));
    // A section that holds the oob part takes it in place, not twice.
    let main = fragment(PAGE, "main").unwrap();
    assert!(!main.contains("hx-swap-oob"), "{main}");
    assert_eq!(main.matches("data-notice").count(), 1);
    // No such section: nothing to cut.
    assert!(fragment(PAGE, "missing").is_none());
    assert!(fragment(PAGE, "car").is_none(), "ids match whole");
}

#[test]
fn paths_compare_without_host_or_query() {
    assert_eq!(
        path_of("https://cairn.example/ui/team?labeler=2"),
        "/ui/team"
    );
    assert_eq!(path_of("/ui/team?done=added#x"), "/ui/team");
    assert_eq!(path_of("http://127.0.0.1:9"), "");
}

/// htmx's headers for a live request from `current` updating `target`.
fn live(
    r: reqwest::RequestBuilder,
    e: &Env,
    target: &str,
    current: &str,
) -> reqwest::RequestBuilder {
    r.header("hx-request", "true")
        .header(LIVE_HEADER, "1")
        .header("hx-target", target)
        .header("hx-current-url", e.url(current))
}

async fn policies(pool: &PgPool) -> String {
    sqlx::query_scalar::<_, serde_json::Value>(
        "SELECT value FROM setting WHERE key = $1 AND scope = 'instance'",
    )
    .bind(crate::model::settings::POLICY_LIST)
    .fetch_optional(pool)
    .await
    .unwrap()
    .map(|v| v.to_string())
    .unwrap_or_default()
}

fn form<'a>(who: &'a Who, name: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("csrf", who.csrf.as_str()),
        ("name", name),
        ("description", "Harassment of members"),
    ]
}

/// A live save on Configure → Policies: the redirect back to the tab is the
/// browser's to follow, and following it answers the edited card alone with
/// the policy list beside it out of band; a redirect elsewhere is a
/// navigation; without htmx the save is the plain POST and redirect.
#[crate::testing::cairn_test]
async fn a_live_save_answers_the_card_alone(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let tab = "/ui/configure/policies";
    let r = live(e.http.post(e.url(tab)), &e, "add-policy", tab)
        .header("cookie", &a.cookie)
        .form(&form(&a, "Anti Harassment"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], tab);
    assert!(policies(&pool).await.contains("Anti Harassment"));
    // The followed GET keeps htmx's headers: the card, and the list.
    let r = live(e.http.get(e.url(tab)), &e, "add-policy", tab)
        .header("cookie", &a.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["hx-replace-url"], tab);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let body = unescape(&r.text().await.unwrap());
    assert!(
        body.starts_with("<section class=\"card\" id=\"add-policy\" hx-target=\"this\">"),
        "{body}"
    );
    assert!(!body.contains("<!doctype") && !body.contains("<nav class=\"sidebar\""));
    let oob = &body[body
        .find("<div hx-swap-oob=\"true\" id=\"configure-rows\"")
        .expect("the list, out of band")..];
    assert!(oob.contains("Anti Harassment"), "{oob}");
    // The same save from another screen moves to the tab, as a navigation.
    let r = live(e.http.post(e.url(tab)), &e, "main", "/ui/configure/sets")
        .header("cookie", &a.cookie)
        .form(&form(&a, "Second"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["hx-redirect"], tab);
    assert!(r.headers().get("location").is_none());
    // Without htmx: the plain redirect, the whole page after it.
    let (s, loc, _) = e.post(tab, &a, &form(&a, "Third")).await;
    assert_eq!((s, loc.as_str()), (303, tab));
    let (s, page) = e.get(tab, &a).await;
    assert_eq!(s, 200);
    assert!(page.contains("<!doctype html>") && page.contains("Third"));
}

/// A live save that is refused answers the reason as a notice at the top of
/// the card (the form keeps what was typed); the CSRF check still holds, and
/// nothing is saved.
#[crate::testing::cairn_test]
async fn a_refused_live_save_is_a_notice_in_place(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let tab = "/ui/configure/policies";
    // No CSRF token.
    let r = live(e.http.post(e.url(tab)), &e, "add-policy", tab)
        .header("cookie", &a.cookie)
        .form(&[("name", "Forged"), ("description", "d")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["hx-reswap"], "afterbegin");
    assert_eq!(
        unescape(&r.text().await.unwrap()),
        "<p class=\"banner live-notice\" data-notice role=\"alert\">The request is missing its CSRF token.</p>"
    );
    assert!(!policies(&pool).await.contains("Forged"));
    // A value the tab refuses.
    let r = live(e.http.post(e.url(tab)), &e, "add-policy", tab)
        .header("cookie", &a.cookie)
        .form(&form(&a, "A, B"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    assert!(
        body.starts_with("<p class=\"banner live-notice\""),
        "{body}"
    );
    assert!(body.contains("comma"), "{body}");
    assert!(policies(&pool).await.is_empty());
    // The same refusal without htmx is the refusal page, as before.
    let (s, _, page) = e.post(tab, &a, &form(&a, "A, B")).await;
    assert_eq!(s, 400);
    assert!(page.contains("<!doctype html>") && page.contains("comma"));
}

#[crate::testing::cairn_test]
async fn the_script_is_served_with_its_hash(pool: PgPool) {
    use base64::Engine;
    use sha2::Digest;
    let e = env(&pool, false).await;
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha384::digest(SCRIPT));
    assert_eq!(format!("sha384-{digest}"), SCRIPT_INTEGRITY);
    let r = e.http.get(e.url(SCRIPT_PATH)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), SCRIPT);
}
