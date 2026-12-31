//! The UI's headers: every `/ui` answer carries
//! the CSP and the three security headers, a page that loads a script gets
//! `script-src 'self'` and one that loads none does not, a media answer
//! keeps its own CSP, and the stylesheet and fonts are served at their
//! hashed or versioned paths as `immutable`.

use sqlx::PgPool;

use super::assets::{self, CSP, CSP_SCRIPTS, FONTS, FONTS_PREFIX, IMMUTABLE};
use super::reports_tests::{ADMIN, TRIAGE, env, signed_in_as};
use crate::auth::roles::Role;

fn security(h: &reqwest::header::HeaderMap, what: &str) {
    assert_eq!(h["x-frame-options"], "DENY", "{what}");
    assert_eq!(h["referrer-policy"], "same-origin", "{what}");
    assert_eq!(h["x-content-type-options"], "nosniff", "{what}");
}

#[crate::testing::cairn_test]
async fn every_ui_answer_carries_the_csp_and_the_security_headers(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    // Signed-in screens: each loads htmx, so each may load scripts from
    // cairn, and nothing else.
    for (path, who) in [
        ("/ui", &t),
        ("/ui/queue", &t),
        ("/ui/reports", &t),
        ("/ui/queues", &a),
        ("/ui/activity", &t),
        ("/ui/team", &a),
        ("/ui/outbox", &t),
        ("/ui/configure/safelink", &a),
        ("/ui/configure/safelink/events", &t),
        ("/ui/preferences", &t),
    ] {
        let r = e
            .http
            .get(e.url(path))
            .header("cookie", &who.cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        let h = r.headers().clone();
        assert_eq!(h["content-security-policy"], CSP_SCRIPTS, "{path}");
        assert_eq!(h["cache-control"], "no-store", "{path}");
        security(&h, path);
        let html = r.text().await.unwrap();
        assert!(html.contains("<script"), "{path}");
        assert!(html.contains(assets::css_href()), "{path}: the stylesheet");
        assert!(
            !html.contains("<style") && !html.contains(" style="),
            "{path}"
        );
    }
    // The pages before sign-in load no script: the strict CSP.
    let r = e.http.get(e.url("/ui/login")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-security-policy"], CSP);
    security(r.headers(), "login");
    let html = r.text().await.unwrap();
    assert!(!html.contains("<script"));
    assert!(html.contains(assets::css_href()));
    // A refusal page, a redirect and an htmx fragment carry them too.
    let refused = e
        .http
        .post(e.url("/ui/team/role"))
        .header("cookie", &a.cookie)
        .form(&[("did", TRIAGE), ("role", "admin")])
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);
    assert_eq!(refused.headers()["content-security-policy"], CSP);
    security(refused.headers(), "refusal");
    let redirect = e.http.get(e.url("/ui/queue")).send().await.unwrap();
    assert_eq!(redirect.status(), 303);
    assert_eq!(redirect.headers()["content-security-policy"], CSP);
    security(redirect.headers(), "redirect");
    let swap = e
        .http
        .get(e.url("/ui/queue"))
        .header("cookie", &t.cookie)
        .header("hx-request", "true")
        .send()
        .await
        .unwrap();
    assert_eq!(swap.status(), 200);
    assert_eq!(swap.headers()["content-security-policy"], CSP);
    security(swap.headers(), "swap");
    // A media answer keeps its own sandbox CSP.
    let media = e
        .http
        .get(e.url("/ui/media/kryphocron/did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/not-a-cid"))
        .header("cookie", &t.cookie)
        .send()
        .await
        .unwrap();
    assert_ne!(
        media.headers()["content-security-policy"],
        CSP_SCRIPTS,
        "a media answer never allows scripts"
    );
}

#[crate::testing::cairn_test]
async fn the_stylesheet_and_fonts_are_immutable_at_their_paths(pool: PgPool) {
    let e = env(&pool, false).await;
    let r = e.http.get(e.url(assets::css_href())).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "text/css; charset=utf-8");
    assert_eq!(r.headers()["cache-control"], IMMUTABLE);
    security(r.headers(), "css");
    assert_eq!(r.text().await.unwrap(), assets::CSS);
    // Only the current hash is served.
    let stale = e
        .http
        .get(e.url("/ui/static/cairn-000000000000.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 404);
    for (name, bytes) in FONTS {
        let r = e
            .http
            .get(e.url(&format!("{FONTS_PREFIX}{name}")))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{name}");
        let kind = if name.ends_with(".woff2") {
            "font/woff2"
        } else {
            "text/plain; charset=utf-8"
        };
        assert_eq!(r.headers()["content-type"], kind, "{name}");
        assert_eq!(r.headers()["cache-control"], IMMUTABLE, "{name}");
        assert_eq!(r.bytes().await.unwrap().as_ref(), *bytes, "{name}");
    }
    let missing = e
        .http
        .get(e.url(&format!("{FONTS_PREFIX}nope.woff2")))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    // The versioned scripts are immutable too.
    for path in [
        super::screens::HTMX_PATH,
        super::safelink::COPY_SCRIPT_PATH,
        super::live::SCRIPT_PATH,
        super::sort::SCRIPT_PATH,
        super::times::SCRIPT_PATH,
    ] {
        let r = e.http.get(e.url(path)).send().await.unwrap();
        assert_eq!(r.status(), 200, "{path}");
        assert_eq!(r.headers()["cache-control"], IMMUTABLE, "{path}");
    }
}
