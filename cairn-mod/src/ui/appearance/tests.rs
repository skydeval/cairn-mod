//! The look (Preferences → Look) and the theme on every page.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::assets::CSS;
use crate::ui::prefs::PREFS_PATH;
use crate::ui::reports_tests::{TRIAGE, env, signed_in_as};

const DEFAULT: &str = "class=\"mode-system scheme-sky font-hyperlegible\"";

#[test]
fn names_round_trip_and_unknown_is_the_default() {
    let t = Theme::from_stored("dark", "teal", "plex");
    assert_eq!(t.class(), "mode-dark scheme-teal font-plex");
    assert_eq!(Theme::from_value(&t.cookie_value()), t);
    assert_eq!(
        Theme::default().class(),
        "mode-system scheme-sky font-hyperlegible"
    );
    // Each unknown name is the default, name by name; any other shape is
    // the default whole.
    assert_eq!(
        Theme::from_value("purple.teal.comic"),
        Theme {
            scheme: Scheme::Teal,
            ..Theme::default()
        }
    );
    for bad in [
        "",
        "dark",
        "dark.teal",
        "dark.teal.plex.extra",
        "mode-dark scheme-teal font-plex",
        "DARK.TEAL.PLEX",
    ] {
        assert_eq!(Theme::from_value(bad), Theme::default(), "{bad:?}");
    }
    // Whatever comes in, only the known classes go out.
    let injected = Theme::from_value("dark.teal.plex\"><script>");
    assert_eq!(injected.class(), "mode-dark scheme-teal font-hyperlegible");
    assert_eq!(
        t.set_cookie(),
        "cairn_theme=dark.teal.plex; HttpOnly; Secure; SameSite=Lax; Path=/ui; Max-Age=31536000"
    );
}

/// Every choice the screen offers is styled; each font after `:root`,
/// which it overrides at the same specificity.
#[test]
fn every_choice_is_styled() {
    for s in Scheme::ALL {
        assert!(CSS.contains(&format!(".scheme-{}", s.as_str())), "{s:?}");
    }
    assert!(CSS.contains(".mode-dark") && CSS.contains(".mode-light"));
    assert!(CSS.contains(".swatch {") && CSS.contains("fieldset.choices"));
    let last_root = CSS.rfind("\n:root").expect(":root");
    for f in Font::ALL {
        let rule = format!("\n.font-{} {{", f.as_str());
        let at = CSS.find(&rule).unwrap_or_else(|| panic!("{rule:?}"));
        assert!(at > last_root, "{rule:?} comes before :root");
    }
}

#[test]
fn a_template_rendered_outside_a_request_gets_the_default() {
    assert_eq!(html_class(), Theme::default().class());
}

#[crate::testing::cairn_test]
async fn the_choice_round_trips_through_the_cookie_onto_every_page(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    // No cookie yet: the default, with the default choices checked, in
    // the Preferences screen's Look section.
    let r = e
        .http
        .get(e.url(PREFS_PATH))
        .header("cookie", &t.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let html = r.text().await.unwrap();
    assert!(html.contains(DEFAULT), "{html}");
    assert!(html.contains("value=\"system\" checked"));
    assert!(html.contains("value=\"sky\" checked"));
    assert!(html.contains("value=\"hyperlegible\" checked"));
    assert!(html.contains("<span class=\"swatch scheme-violet\" aria-hidden=\"true\">"));
    assert!(
        html.contains(
            "<form class=\"appearance\" method=\"post\" action=\"/ui/preferences/look\">"
        )
    );
    assert!(html.contains("href=\"/ui/preferences\" aria-current=\"page\""));
    assert!(!html.contains(" style=") && !html.contains("<style"));

    // Save: a redirect back to the Look section, and the cookie.
    let r = e
        .http
        .post(e.url(LOOK_PATH))
        .header("cookie", &t.cookie)
        .form(&[
            ("csrf", t.csrf.as_str()),
            ("mode", "dark"),
            ("scheme", "teal"),
            ("font", "plex"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/ui/preferences?saved=look#look");
    let set = r.headers()["set-cookie"].to_str().unwrap().to_owned();
    assert_eq!(
        set,
        "cairn_theme=dark.teal.plex; HttpOnly; Secure; SameSite=Lax; Path=/ui; Max-Age=31536000"
    );
    let theme = set.split(';').next().unwrap();

    // The browser sends it back: the screen shows it saved and checked,
    // and every page carries its classes.
    let cookies = format!("{}; {theme}", t.cookie);
    let r = e
        .http
        .get(e.url("/ui/preferences?saved=look"))
        .header("cookie", &cookies)
        .send()
        .await
        .unwrap();
    let html = r.text().await.unwrap();
    assert!(html.contains("class=\"mode-dark scheme-teal font-plex\""));
    assert!(html.contains("Saved."));
    assert!(html.contains("value=\"dark\" checked"));
    assert!(html.contains("value=\"teal\" checked"));
    assert!(html.contains("value=\"plex\" checked"));
    assert!(!html.contains("value=\"sky\" checked"));
    for path in ["/ui", "/ui/queue", "/ui/reports", "/ui/events"] {
        let r = e
            .http
            .get(e.url(path))
            .header("cookie", &cookies)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        let html = r.text().await.unwrap();
        assert!(
            html.contains(
                "<html lang=\"en\" class=\"mode-dark scheme-teal font-plex\" \
                 data-density=\"comfortable\" data-keys=\"on\" data-veil=\"on\">"
            ),
            "{path}"
        );
        // The menu: no account menu on the name; the foot of the side nav
        // holds Switch labeler, Preferences and Sign out, in that order; no
        // Appearance item any more.
        assert_eq!(
            html.matches("<a class=\"item\" href=\"/ui/preferences\"><span>Preferences</span></a>")
                .count(),
            1,
            "{path}"
        );
        assert!(!html.contains("who-menu"), "{path}");
        let foot = &html[html.find("<ul class=\"sidebar-foot\"").expect(path)..];
        let at = |s: &str| foot.find(s).expect(s);
        assert!(
            at("Switch labeler") < at(">Preferences<") && at(">Preferences<") < at("Sign out"),
            "{path}"
        );
        assert!(
            !html.contains("/ui/appearance") && !html.contains(">Appearance<"),
            "{path}"
        );
    }
}

/// The old screen's address: a `GET` is a `308` to Preferences, signed in
/// or not (Preferences then asks to sign in); the old form's `POST` still
/// saves and lands on the Look section.
#[crate::testing::cairn_test]
async fn the_old_address_redirects_to_preferences(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    for cookie in [Some(t.cookie.as_str()), None] {
        let mut req = e.http.get(e.url(APPEARANCE_PATH));
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), 308, "{cookie:?}");
        assert_eq!(r.headers()["location"], PREFS_PATH, "{cookie:?}");
    }
    let r = e
        .http
        .post(e.url(APPEARANCE_PATH))
        .header("cookie", &t.cookie)
        .form(&[
            ("csrf", t.csrf.as_str()),
            ("mode", "light"),
            ("scheme", "violet"),
            ("font", "system"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], SAVED_PATH);
    assert!(
        r.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .starts_with("cairn_theme=light.violet.system;")
    );
}

#[crate::testing::cairn_test]
async fn a_bad_cookie_is_the_default(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    for bad in [
        "cairn_theme=purple.nope.comic",
        "cairn_theme=dark",
        "cairn_theme=",
        "cairn_theme=x%22%3E%3Cscript%3E.sky.plex",
    ] {
        let r = e
            .http
            .get(e.url("/ui/queue"))
            .header("cookie", format!("{}; {bad}", t.cookie))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{bad}");
        let html = r.text().await.unwrap();
        let class = if bad.ends_with(".sky.plex") {
            "class=\"mode-system scheme-sky font-plex\""
        } else {
            DEFAULT
        };
        assert!(html.contains(class), "{bad}");
        assert!(!html.contains("<script>"), "{bad}");
    }
}

#[crate::testing::cairn_test]
async fn saving_needs_the_csrf_token_and_known_names(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let choice = [("mode", "dark"), ("scheme", "teal"), ("font", "plex")];
    // No token, then a wrong one: refused, and no cookie.
    for csrf in [None, Some("not-the-token")] {
        let mut form: Vec<(&str, &str)> = choice.to_vec();
        if let Some(c) = csrf {
            form.push(("csrf", c));
        }
        let r = e
            .http
            .post(e.url(LOOK_PATH))
            .header("cookie", &t.cookie)
            .form(&form)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "{csrf:?}");
        assert!(r.headers().get("set-cookie").is_none(), "{csrf:?}");
    }
    // An unknown name: refused, and no cookie.
    let r = e
        .http
        .post(e.url(LOOK_PATH))
        .header("cookie", &t.cookie)
        .form(&[
            ("csrf", t.csrf.as_str()),
            ("mode", "dark"),
            ("scheme", "purple"),
            ("font", "plex"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert!(r.headers().get("set-cookie").is_none());
    // Signed out: the sign-in page, for the screen and the post.
    let r = e.http.get(e.url(PREFS_PATH)).send().await.unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/ui/login");
    let r = e
        .http
        .post(e.url(LOOK_PATH))
        .form(&choice)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert!(r.headers().get("set-cookie").is_none());
}
