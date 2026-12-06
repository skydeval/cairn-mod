//! The Link safety tab: lists for every role, filters and
//! paging by POST, inert URLs, the moderator forms and their events,
//! triage refused, the sharing note, and the copy script.

use base64::Engine;
use sha2::Digest;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::safelink::primary::add_rule;
use crate::model::safelink::write::RuleInput;
use crate::ui::reports_tests::{MODERATOR, TRIAGE, Who, env, signed_in_as};

const M: Option<crate::auth::roles::Grants> =
    Some(crate::auth::roles::Grants::built_in(Role::Moderator));

async fn seed(pool: &PgPool, url: &str, pattern: &str, source: &str, comment: Option<&str>) {
    add_rule(
        pool,
        "did:plc:seedzaaaaaaaaaaaaaaaaaaa",
        M,
        &RuleInput {
            url: url.into(),
            pattern: pattern.into(),
            action: "block".into(),
            reason: "phishing".into(),
            source: Some(source.into()),
            comment: comment.map(Into::into),
            created_by: None,
        },
    )
    .await
    .unwrap();
}

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM safelink_rule), (SELECT count(*) FROM safelink_event)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn id_of(pool: &PgPool, url: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM safelink_rule WHERE url = $1")
        .bind(url)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn event_types(pool: &PgPool) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as("SELECT event_type, source, comment FROM safelink_event ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// The raw (still escaped) HTML of a GET.
async fn raw_get(e: &crate::ui::reports_tests::Env, path: &str, who: &Who) -> (u16, String) {
    let r = e
        .http
        .get(e.url(path))
        .header("cookie", &who.cookie)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

/// No attribute a browser follows or loads carries `needle`.
fn inert(html: &str, needle: &str) {
    for attr in ["href=\"", "src=\"", "action=\"", "formaction=\""] {
        for (at, _) in html.match_indices(attr) {
            let v = &html[at + attr.len()..];
            let v = &v[..v.find('"').unwrap_or(v.len())];
            assert!(!v.contains(needle), "{attr}{v}");
        }
    }
    for (at, _) in html.match_indices(" on") {
        let rest = &html[at + 3..];
        let name: String = rest.chars().take_while(char::is_ascii_alphabetic).collect();
        assert!(
            name.is_empty() || !rest[name.len()..].starts_with('='),
            "an event attribute: on{name}"
        );
    }
}

#[crate::testing::cairn_test]
async fn every_role_sees_the_lists_and_urls_are_inert(pool: PgPool) {
    seed(
        &pool,
        "javascript:alert(1)",
        "url",
        "ozone/default",
        Some("<script>x</script>"),
    )
    .await;
    seed(&pool, "data:text/html,<b>x</b>", "url", "feedA", None).await;
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (s, html) = raw_get(&e, SAFELINK_PATH, &t).await;
    assert_eq!(s, 200);
    assert_eq!(html.matches("<li class=\"item-card list-card rule\">").count(), 2);
    assert!(html.contains("javascript:alert(1)</code>"), "{html}");
    assert!(
        html.contains("data:text/html,&lt;b&gt;x&lt;/b&gt;</code>"),
        "{html}"
    );
    assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
    assert!(!html.contains("<script>x"));
    assert!(!html.contains("<b>x"));
    inert(&html, "javascript:");
    inert(&html, "data:");
    // Triage gets no write controls.
    assert!(!html.contains("add-form"));
    assert!(html.contains(">View</a>"));
    // The only scripts are htmx, the live-editing, reordering and viewport
    // scripts and the copy script, each with integrity.
    assert_eq!(html.matches("<script").count(), 5);
    assert!(crate::ui::reports_tests::unescape(&html).contains(&format!(
        "<script src=\"{COPY_SCRIPT_PATH}\" integrity=\"{COPY_SCRIPT_INTEGRITY}\"></script>"
    )));

    // The rule page and the events list for that rule.
    let id = id_of(&pool, "javascript:alert(1)").await;
    let (s, page) = raw_get(&e, &format!("{SAFELINK_PATH}/rules/{id}"), &t).await;
    assert_eq!(s, 200);
    inert(&page, "javascript:");
    assert!(!page.contains("edit-form") && !page.contains("remove-form"));
    let (s, _, ev) = e
        .post(
            EVENTS_PATH,
            &t,
            &[
                ("csrf", &t.csrf),
                ("url", "data:text/html,<b>x</b>"),
                ("pattern", "url"),
            ],
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(ev.matches("<li class=\"item-card list-card event\">").count(), 1, "{ev}");
    assert!(ev.contains("<span class=\"pill info kind\">Add</span>"));
    let (s, raw_ev) = raw_get(&e, EVENTS_PATH, &t).await;
    assert_eq!(s, 200);
    inert(&raw_ev, "javascript:");
    inert(&raw_ev, "data:");
    assert_eq!(raw_ev.matches("<li class=\"item-card list-card event\">").count(), 2);
}

#[crate::testing::cairn_test]
async fn filters_and_paging_go_by_post(pool: PgPool) {
    for i in 0..30 {
        seed(
            &pool,
            &format!("d{i:02}.example"),
            "domain",
            "ozone/default",
            None,
        )
        .await;
    }
    seed(&pool, "https://u.example/", "url", "feedA", None).await;
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (_, first) = e.get(SAFELINK_PATH, &t).await;
    assert_eq!(first.matches("<li class=\"item-card list-card rule\">").count(), 25);
    assert!(first.contains("https://u.example/</code>"), "newest first");
    assert!(first.contains("class=\"next-page\""));
    let cursor = {
        let at = first.find("name=\"cursor\" value=\"").unwrap() + 21;
        first[at..at + first[at..].find('"').unwrap()].to_owned()
    };
    let r = e
        .http
        .post(e.url(RULES_PATH))
        .header("cookie", &t.cookie)
        .form(&[
            ("csrf", t.csrf.as_str()),
            ("cursor", cursor.as_str()),
            ("sort", "desc"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.url().path(), RULES_PATH);
    assert_eq!(r.url().query(), None, "no filter value in the request line");
    let second = crate::ui::reports_tests::unescape(&r.text().await.unwrap());
    assert_eq!(second.matches("<li class=\"item-card list-card rule\">").count(), 6);
    assert!(!second.contains("class=\"next-page\""));

    let (s, _, f) = e
        .post(
            RULES_PATH,
            &t,
            &[
                ("csrf", &t.csrf),
                ("urls", "d01.example, d02.example"),
                ("pattern", "domain"),
            ],
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(f.matches("<li class=\"item-card list-card rule\">").count(), 2);
    assert!(
        f.contains("value=\"d01.example, d02.example\""),
        "rendered from the form"
    );
    let (s, _, f) = e
        .post(RULES_PATH, &t, &[("csrf", &t.csrf), ("source", "feedA")])
        .await;
    assert_eq!(s, 200);
    assert_eq!(f.matches("<li class=\"item-card list-card rule\">").count(), 1);
    // The filter in use is a chip whose form posts the rest.
    assert_eq!(f.matches("class=\"filter-chip-form\"").count(), 1, "{f}");
    assert!(f.contains("Source: feedA"), "{f}");
    // Without the CSRF token: refused.
    let (s, _, _) = e.post(RULES_PATH, &t, &[("urls", "d01.example")]).await;
    assert_eq!(s, 403);
}

#[crate::testing::cairn_test]
async fn the_moderator_forms_write_through_the_service(pool: PgPool) {
    seed(
        &pool,
        "feed.example",
        "domain",
        "feedA",
        Some("from the feed"),
    )
    .await;
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (_, tab) = e.get(SAFELINK_PATH, &m).await;
    assert!(tab.contains("class=\"add-form\""));
    assert!(tab.contains(SHARING_NOTE));
    assert!(tab.contains(">Edit</a>"));

    // Add: trimmed, ozone/default.
    let (s, loc, _) = e
        .post(
            ADD_PATH,
            &m,
            &[
                ("csrf", &m.csrf),
                ("url", "  https://bad.example/path  "),
                ("pattern", "url"),
                ("action", "warn"),
                ("reason", "spam"),
                ("comment", "  why  "),
            ],
        )
        .await;
    // A new rule lands on its own screen.
    assert_eq!(
        (s, loc.as_str()),
        (
            303,
            format!(
                "{SAFELINK_PATH}/rules/{}#rule",
                id_of(&pool, "https://bad.example/path").await
            )
            .as_str()
        )
    );
    let r: (String, String, Option<String>, String) = sqlx::query_as(
        "SELECT url, source, comment, created_by FROM safelink_rule WHERE pattern = 'url'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        r,
        (
            "https://bad.example/path".into(),
            DEFAULT_SOURCE.into(),
            Some("why".into()),
            MODERATOR.into()
        )
    );
    // The stock form's pattern checks.
    let before = counts(&pool).await;
    for (url, pattern, msg) in [
        ("   ", "domain", "URL/domain cannot be empty"),
        ("bad.example", "url", "must start with http:// or https://"),
        (
            "HTTPS://bad.example",
            "domain",
            "Please use only the domain name",
        ),
    ] {
        let (s, _, body) = e
            .post(
                ADD_PATH,
                &m,
                &[
                    ("csrf", &m.csrf),
                    ("url", url),
                    ("pattern", pattern),
                    ("action", "block"),
                    ("reason", "spam"),
                ],
            )
            .await;
        assert_eq!(s, 400, "{url}");
        assert!(body.contains(msg), "{body}");
    }
    assert_eq!(counts(&pool).await, before);

    // Edit of an ozone/default rule: updateRule.
    let own = id_of(&pool, "https://bad.example/path").await;
    let (_, page) = e.get(&format!("{SAFELINK_PATH}/rules/{own}"), &m).await;
    for note in [SHARING_NOTE, CLEARS_NOTE] {
        assert!(page.contains(note), "{note}");
    }
    assert!(page.contains("class=\"remove-form\""));
    // Its trail leads back to the rules.
    assert!(
        page.contains("<p class=\"back\"><a href=\"/ui/configure/safelink\">← All rules</a></p>"),
        "{page}"
    );
    let (s, loc, _) = e
        .post(
            &format!("{SAFELINK_PATH}/rules/{own}/edit"),
            &m,
            &[
                ("csrf", &m.csrf),
                ("action", "block"),
                ("reason", "phishing"),
                ("comment", ""),
            ],
        )
        .await;
    // A save stays on the rule's screen, at the form.
    assert_eq!(
        (s, loc),
        (303, format!("{SAFELINK_PATH}/rules/{own}#rule-edit"))
    );
    let c: Option<String> = sqlx::query_scalar("SELECT comment FROM safelink_rule WHERE id = $1")
        .bind(own)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(c, None, "saving without a comment clears it");

    // Edit of a feed's rule: replace, two events in one commit.
    let feed = id_of(&pool, "feed.example").await;
    let (_, page) = e.get(&format!("{SAFELINK_PATH}/rules/{feed}"), &m).await;
    for note in [SHARING_NOTE, REPLACE_NOTE, RESYNC_NOTE] {
        assert!(page.contains(note), "{note}");
    }
    let (s, _, _) = e
        .post(
            &format!("{SAFELINK_PATH}/rules/{feed}/edit"),
            &m,
            &[
                ("csrf", &m.csrf),
                ("action", "whitelist"),
                ("reason", "none"),
                ("comment", "ours"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    let ev = event_types(&pool).await;
    let n = ev.len();
    assert_eq!(
        ev[n - 2..],
        [
            (
                "removeRule".into(),
                "feedA".into(),
                Some(write::REPLACE_COMMENT.into())
            ),
            ("addRule".into(), DEFAULT_SOURCE.into(), Some("ours".into())),
        ]
    );
    let times: Vec<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT created_at FROM safelink_event ORDER BY id DESC LIMIT 2")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(times[0], times[1]);

    // Remove, with the rule's own source.
    seed(&pool, "other.example", "domain", "feedB", None).await;
    let other = id_of(&pool, "other.example").await;
    let (s, loc, _) = e
        .post(
            &format!("{SAFELINK_PATH}/rules/{other}/remove"),
            &m,
            &[("csrf", &m.csrf), ("comment", " done ")],
        )
        .await;
    // Removing lands on the list, with a notice.
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/safelink?outcome=removed")
    );
    let last = event_types(&pool).await.pop().unwrap();
    assert_eq!(
        last,
        ("removeRule".into(), "feedB".into(), Some("done".into()))
    );
    let (s, _, _) = e
        .post(
            &format!("{SAFELINK_PATH}/rules/{other}/remove"),
            &m,
            &[("csrf", &m.csrf)],
        )
        .await;
    assert_eq!(s, 404, "gone");
}

#[crate::testing::cairn_test]
async fn triage_posts_are_refused_and_write_nothing(pool: PgPool) {
    seed(&pool, "a.example", "domain", "ozone/default", None).await;
    let id = id_of(&pool, "a.example").await;
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let before = counts(&pool).await;
    for (path, form) in [
        (
            ADD_PATH.to_owned(),
            vec![
                ("url", "b.example"),
                ("pattern", "domain"),
                ("action", "block"),
                ("reason", "spam"),
            ],
        ),
        (
            format!("{SAFELINK_PATH}/rules/{id}/edit"),
            vec![("action", "warn"), ("reason", "spam")],
        ),
        (format!("{SAFELINK_PATH}/rules/{id}/remove"), vec![]),
    ] {
        let mut f = vec![("csrf", t.csrf.as_str())];
        f.extend(form);
        let (s, _, body) = e.post(&path, &t, &f).await;
        assert_eq!(s, 401, "{path}");
        assert!(body.contains("Must be a moderator"), "{body}");
    }
    assert_eq!(counts(&pool).await, before);
}

#[crate::testing::cairn_test]
async fn the_copy_script_is_served_with_its_hash(pool: PgPool) {
    let e = env(&pool, false).await;
    let r = e.http.get(e.url(COPY_SCRIPT_PATH)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    let bytes = r.bytes().await.unwrap();
    assert_eq!(bytes.as_ref(), COPY_SCRIPT);
    let digest = sha2::Sha384::digest(&bytes);
    let want = format!(
        "sha384-{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    );
    assert_eq!(want, COPY_SCRIPT_INTEGRITY);
}

#[crate::testing::cairn_test]
async fn no_other_screen_offers_a_rule_action(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    for path in [
        "/ui",
        "/ui/queue",
        "/ui/reports",
        "/ui/queues",
        "/ui/events",
    ] {
        let (s, html) = e.get(path, &m).await;
        assert_eq!(s, 200, "{path}");
        assert!(!html.contains(ADD_PATH), "{path}");
        assert!(!html.contains("/ui/configure/safelink/rules"), "{path}");
    }
    let (s, loc, _) = {
        let r = e
            .http
            .get(e.url(CONFIGURE_PATH))
            .header("cookie", &m.cookie)
            .send()
            .await
            .unwrap();
        (
            r.status().as_u16(),
            r.headers()["location"].to_str().unwrap().to_owned(),
            (),
        )
    };
    assert_eq!((s, loc.as_str()), (303, crate::ui::labelers::LIST_PATH));
}

#[test]
fn the_stock_pattern_check() {
    assert!(check_pattern_input("a.example", "domain").is_ok());
    assert!(check_pattern_input("http://a.example", "url").is_ok());
    assert!(check_pattern_input("Https://a.example", "url").is_ok());
    assert!(check_pattern_input("", "url").is_err());
    assert!(check_pattern_input("a.example", "url").is_err());
    assert!(check_pattern_input("https://a.example", "domain").is_err());
    assert!(check_pattern_input("http://", "url").is_ok());
}
