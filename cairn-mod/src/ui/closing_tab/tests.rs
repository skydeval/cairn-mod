//! Configure → Report closing.

use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::ui::reports_tests::{ADMIN, Env, MODERATOR, SPAM, Who, env, signed_in_as};

async fn value(pool: &PgPool) -> Option<Value> {
    sqlx::query_scalar("SELECT value FROM setting WHERE key = $1 AND scope = 'instance'")
        .bind(settings::REPORT_CLOSURE)
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn send(e: &Env, pool: &PgPool, who: &Who, form: &[(&str, &str)]) -> (u16, String) {
    let stamp = stamp(value(pool).await.as_ref());
    let mut f = vec![("csrf", who.csrf.as_str()), ("stamp", stamp.as_str())];
    f.extend_from_slice(form);
    let (s, _, body) = e.post(PATH, who, &f).await;
    (s, body)
}

/// Rules are added, changed, moved and removed as the shared format; what
/// the forms don't show is kept; bad ones, stale ones and other roles are
/// refused.
#[crate::testing::cairn_test]
async fn rules_are_edited_in_the_shared_format(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let permanent = [
        ("op", "save"),
        ("rule", "0"),
        ("event", TAKEDOWN),
        ("subject", crate::model::report_closure::ACCOUNT),
        ("length", "permanent"),
        ("when", "all"),
        ("actioned", "on"),
        ("kind", "account"),
        ("kind", "record"),
    ];
    let (s, body) = send(&e, &pool, &a, &permanent).await;
    assert_eq!(s, 303, "{body}");
    let label = [
        ("op", "save"),
        ("rule", "0"),
        ("event", crate::model::report_closure::LABEL),
        ("subject", crate::model::report_closure::RECORD),
        ("length", "any"),
        ("when", "listed"),
        ("reasons", SPAM),
        ("others", "on"),
    ];
    let (s, body) = send(&e, &pool, &a, &label).await;
    assert_eq!(s, 303, "{body}");
    let v = value(&pool).await.unwrap();
    assert_eq!(
        v["defaults"][0],
        json!({
            "when": {"event": {"$type": TAKEDOWN, "durationInHours": 0},
                     "subject": {"$type": "com.atproto.admin.defs#repoRef"},
                     "reportTypes": "all"},
            "actioned": {"subjectTypes": ["account", "record"]},
        })
    );
    assert_eq!(v["defaults"][1]["when"]["reportTypes"], json!([SPAM]));
    assert_eq!(
        v["defaults"][1]["no-actioned"],
        json!({"includeAllOwned": false})
    );

    let (s, _) = send(&e, &pool, &a, &[("op", "never"), ("never", SPAM)]).await;
    assert_eq!(s, 303);
    let (s, _) = send(&e, &pool, &a, &[("op", "up"), ("rule", "2")]).await;
    assert_eq!(s, 303);
    let before = value(&pool).await.unwrap();
    assert_eq!(
        before["global"],
        json!({"no-actioned": {"excludedReportTypes": [SPAM]}})
    );
    assert_eq!(
        before["defaults"][0]["when"]["event"]["$type"],
        crate::model::report_closure::LABEL
    );
    let (_, html) = e.get(&format!("{PATH}?rule=2"), &a).await;
    assert!(html.contains("Change rule 2") && html.contains("Save rule 2"));

    // Refused, and nothing changes.
    let mut wide = permanent;
    wide[4] = ("length", "any");
    let (s, body) = send(&e, &pool, &a, &wide).await;
    assert_eq!(s, 400);
    assert!(body.contains("permanent takedown"), "{body}");
    let (s, _, _) = e
        .post(
            PATH,
            &a,
            &[
                ("csrf", a.csrf.as_str()),
                ("stamp", "old"),
                ("op", "remove"),
                ("rule", "1"),
            ],
        )
        .await;
    assert_eq!(s, 400, "someone else changed them");
    let (s, _) = send(&e, &pool, &m, &[("op", "remove"), ("rule", "1")]).await;
    assert_eq!(s, 401);
    assert_eq!(value(&pool).await.unwrap(), before);
    let (s, html) = e.get(PATH, &m).await;
    assert_eq!(s, 200);
    assert!(
        html.contains("Label of a post or other record") && !html.contains("Add a rule"),
        "{html}"
    );

    let (s, _) = send(&e, &pool, &a, &[("op", "remove"), ("rule", "1")]).await;
    assert_eq!(s, 303);
    assert_eq!(
        value(&pool).await.unwrap()["defaults"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// A stored value cairn can't read is said, not guessed at.
#[crate::testing::cairn_test]
async fn an_unreadable_value_is_said(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, _) = send(&e, &pool, &a, &[("op", "never"), ("never", "")]).await;
    assert_eq!(s, 303);
    sqlx::query("UPDATE setting SET value = '{\"version\": 9}' WHERE key = $1")
        .bind(settings::REPORT_CLOSURE)
        .execute(&pool)
        .await
        .unwrap();
    let (s, html) = e.get(PATH, &a).await;
    assert_eq!(s, 200);
    assert!(html.contains("can't be read"), "{html}");
}

/// An emptied list falls back to the one every rule shares, and its label
/// says so.
#[crate::testing::cairn_test]
async fn a_shared_list_is_named_where_a_rule_has_none(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (_, html) = e.get(PATH, &a).await;
    assert!(
        html.contains("(empty: the report's own)") && html.contains("(empty: every other)"),
        "{html}"
    );
    let (s, _) = send(&e, &pool, &a, &[("op", "never"), ("never", "")]).await;
    assert_eq!(s, 303);
    sqlx::query("UPDATE setting SET value = $2 WHERE key = $1")
        .bind(settings::REPORT_CLOSURE)
        .bind(json!({"version": 1, "defaults": [], "global": {
            "actioned": {"types": [SPAM]}, "no-actioned": {"reportTypes": [SPAM]}}}))
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get(PATH, &a).await;
    let shared = format!("(empty: the list shared by all rules, {SPAM})");
    assert_eq!(html.matches(&shared).count(), 2, "{html}");
}
