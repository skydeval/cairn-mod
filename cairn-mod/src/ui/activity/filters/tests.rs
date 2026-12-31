//! Saved Activity filters: a member's own, checked on save and on use.

use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::reports_tests::{MODERATOR, TRIAGE, env, signed_in_as};

async fn stored(pool: &PgPool, did: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT unnest(cards) FROM ui_layout WHERE member_did = $1 AND page = $2")
        .bind(did)
        .bind(PAGE)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[crate::testing::cairn_test]
async fn a_filter_is_saved_opened_and_deleted_by_its_member_alone(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let other = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    // The form comes with the filters in use, and not without any.
    let (_, html) = e.get("/ui/activity", &t).await;
    assert!(!html.contains(SAVE_PATH), "{html}");
    let (_, html) = e
        .get("/ui/activity?type=modEventLabel&show=reports", &t)
        .await;
    assert!(html.contains(SAVE_PATH), "{html}");
    let csrf = ("csrf", t.csrf.as_str());
    let form = [
        csrf,
        ("name", "Spam & <b>labels</b>"),
        ("type", "modEventLabel"),
        ("show", "reports"),
        ("by", ""),
    ];
    let query = "type=modEventLabel&show=reports";
    let (status, to, body) = e.post(SAVE_PATH, &t, &form).await;
    assert_eq!(
        (status, to),
        (303, format!("/ui/activity?{query}&outcome=saved")),
        "{body}"
    );
    let (_, html) = e.get("/ui/activity", &t).await;
    assert!(
        html.contains(&format!("href=\"/ui/activity?{query}\"")),
        "{html}"
    );
    let (_, html) = e.get(&format!("/ui/activity?{query}"), &t).await;
    assert!(
        html.contains(&format!(
            "href=\"/ui/activity?{query}\" aria-current=\"true\""
        )),
        "{html}"
    );
    // Pressing Filter swaps the results alone: "in use" goes with them.
    for (filters, used) in [(query, true), ("type=modEventTag", false)] {
        let (_, html) = e.swap(&format!("/ui/activity?{filters}"), &t).await;
        assert!(
            html.starts_with("<section id=\"activity-results\""),
            "{html}"
        );
        assert!(html.contains("Spam &"), "{html}");
        assert_eq!(html.contains("aria-current"), used, "{html}");
    }
    // The same name again replaces it.
    let again = [csrf, ("name", "Spam & <b>labels</b>"), ("tag", "x")];
    assert_eq!(e.post(SAVE_PATH, &t, &again).await.0, 303);
    assert_eq!(stored(&pool, TRIAGE).await.len(), 1);
    // Another member neither sees it nor deletes it.
    let (_, html) = e.get("/ui/activity", &other).await;
    assert!(!html.contains("Spam &"), "{html}");
    let gone = [
        ("csrf", other.csrf.as_str()),
        ("name", "Spam & <b>labels</b>"),
    ];
    assert_eq!(e.post(DELETE_PATH, &other, &gone).await.0, 303);
    assert_eq!(stored(&pool, TRIAGE).await.len(), 1);
    let gone = [csrf, ("name", "Spam & <b>labels</b>")];
    let (_, to, _) = e.post(DELETE_PATH, &t, &gone).await;
    assert_eq!(to, "/ui/activity?outcome=deleted");
    assert!(stored(&pool, TRIAGE).await.is_empty());
}

#[crate::testing::cairn_test]
async fn a_filter_is_checked_on_save_and_on_use(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let long = "x".repeat(VALUE_MAX + 1);
    let name = "n".repeat(NAME_MAX + 1);
    for bad in [
        vec![("name", "a")],
        vec![("name", ""), ("tag", "x")],
        vec![("name", name.as_str()), ("tag", "x")],
        vec![("name", "a"), ("type", "modEventNothing")],
        vec![("name", "a"), ("reason", "nope")],
        vec![("name", "a"), ("age", "nope")],
        vec![("name", "a"), ("by", "someone")],
        vec![("name", "a"), ("subject", "someone")],
        vec![("name", "a"), ("show", "openings")],
        vec![("name", "a"), ("layer", "nope")],
        vec![("name", "a"), ("before", "5")],
        vec![("name", "a"), ("tag", "x"), ("tag", "y")],
        vec![("name", "a"), ("tag", long.as_str())],
    ] {
        let mut form = vec![("csrf", t.csrf.as_str())];
        form.extend(&bad);
        assert_eq!(e.post(SAVE_PATH, &t, &form).await.0, 400, "{bad:?}");
    }
    let form = [("name", "a"), ("tag", "x")];
    assert_eq!(e.post(SAVE_PATH, &t, &form).await.0, 403, "no token");
    assert!(stored(&pool, TRIAGE).await.is_empty());
    // One stored before a reason went away: listed, said to be broken, no link.
    sqlx::query(
        "INSERT INTO ui_layout (member_did, page, cards, updated_at)
         VALUES ($1, $2, ARRAY['name=Old&reason=gone', 'junk'], clock_timestamp())",
    )
    .bind(TRIAGE)
    .bind(PAGE)
    .execute(&pool)
    .await
    .unwrap();
    let (status, html) = e.get("/ui/activity", &t).await;
    assert_eq!(status, 200);
    assert!(
        html.contains("Its report reason is not in use any more."),
        "{html}"
    );
    assert!(!html.contains("reason=gone"), "{html}");
    // Full.
    sqlx::query(
        "UPDATE ui_layout SET cards = array(
             SELECT 'name=n' || i || '&tag=x' FROM generate_series(1, $2) i)
         WHERE member_did = $1",
    )
    .bind(TRIAGE)
    .bind(MAX)
    .execute(&pool)
    .await
    .unwrap();
    let csrf = ("csrf", t.csrf.as_str());
    let more = [csrf, ("name", "one more"), ("tag", "x")];
    assert_eq!(e.post(SAVE_PATH, &t, &more).await.0, 409);
    let same = [csrf, ("name", "n3"), ("tag", "y")];
    assert_eq!(e.post(SAVE_PATH, &t, &same).await.0, 303, "a name in use");
    assert_eq!(stored(&pool, TRIAGE).await.len(), 30);
}
