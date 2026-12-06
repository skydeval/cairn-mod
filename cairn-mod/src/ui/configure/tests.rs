//! The Configure tabs.

use sqlx::PgPool;

use super::*;
use crate::ui::reports_tests::{ADMIN, MODERATOR, TRIAGE, env, signed_in_as};

async fn option(pool: &PgPool, key: &str) -> Option<(Value, Option<String>)> {
    sqlx::query_as("SELECT value, manager_role FROM setting WHERE key = $1 AND scope = 'instance'")
        .bind(key)
        .fetch_optional(pool)
        .await
        .unwrap()
}

/// Configure → Import shows a committed run's counts and notes; with none,
/// it says so.
#[crate::testing::cairn_test]
async fn import_tab(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (s, body) = e.get("/ui/configure/import", &m).await;
    assert_eq!(s, 200);
    assert!(body.contains("No import from Ozone ran"), "{body}");
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO import_run (source_kind, source_version, source_schema, snapshot_at,
                                 finished_at, options, counts, label_head, summary, report_sha256)
         VALUES ('ozone', '20250101T000000000Z-test', 'public', '2026-01-01T00:00:00Z', '2026-01-01T00:01:00Z', '{}',
                 '{\"label\": {\"read\": 11, \"written\": 10, \"skipped\": 1}}', 0, '{}',
                 decode(repeat('ab', 32), 'hex'))
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO import_item (run_id, source_table, source_id, action, reason)
         VALUES ($1, 'label', '7', 'skipped', 'undefined_value_in_history')",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let (s, body) = e.get("/ui/configure/import", &m).await;
    assert_eq!(s, 200);
    assert!(
        body.contains("20250101T000000000Z-test")
            && body.contains("<td>label</td><td class=\"num\">11</td><td class=\"num\">10</td><td class=\"num\">1</td>")
            && body.contains("undefined_value_in_history")
            && body.contains(&"ab".repeat(32)),
        "{body}"
    );
}

/// A policy saved here round-trips with `managerRole` admin, keyed by
/// `nameToKey`; a comma in a name is refused; a moderator sees no edit
/// controls and a forged POST is `401`.
#[crate::testing::cairn_test]
async fn policies_tab(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let (s, loc, _) = e
        .post(
            "/ui/configure/policies",
            &a,
            &[
                ("csrf", a.csrf.as_str()),
                ("name", "Anti Harassment"),
                ("description", "Harassment of members"),
                ("url", "https://rules.example/h"),
                ("severities", "sev-1 | minor | default | pds\nsev-2 | major"),
            ],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/policies#add-policy")
    );
    let (v, role) = option(&pool, settings::POLICY_LIST).await.unwrap();
    assert_eq!(role.as_deref(), Some(ROLE_ADMIN));
    let p = &v["anti-harassment"];
    assert_eq!(p["name"], "Anti Harassment");
    assert_eq!(p["severityLevels"]["sev-1"]["isDefault"], true);
    assert_eq!(
        p["severityLevels"]["sev-1"]["targetServices"],
        json!(["pds"])
    );
    let (s, _, body) = e
        .post(
            "/ui/configure/policies",
            &a,
            &[
                ("csrf", a.csrf.as_str()),
                ("name", "A, B"),
                ("description", "d"),
            ],
        )
        .await;
    assert_eq!(s, 400);
    assert!(body.contains("comma"));
    let (s, body) = e.get("/ui/configure/policies", &m).await;
    assert_eq!(s, 200);
    assert!(body.contains("Anti Harassment"));
    assert!(
        !body.contains("Add or replace a policy"),
        "no edit controls"
    );
    let (s, _, _) = e
        .post(
            "/ui/configure/policies",
            &m,
            &[
                ("csrf", m.csrf.as_str()),
                ("name", "X"),
                ("description", "d"),
            ],
        )
        .await;
    assert_eq!(s, 401);
    // A list written elsewhere with a comma name is shown to moderators.
    sqlx::query(
        "UPDATE setting SET value = value || '{\"odd\": {\"name\": \"A, B\", \"description\": \"d\"}}'
         WHERE key = $1",
    )
    .bind(settings::POLICY_LIST)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = e.get("/ui/configure/policies", &m).await;
    assert!(body.contains("A, B"));
}

/// Protected tags and severity levels save as Ozone's shapes; the
/// thresholds tab is read-only for everyone.
#[crate::testing::cairn_test]
async fn tags_severity_and_thresholds(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, _, _) = e
        .post(
            "/ui/configure/protected-tags",
            &a,
            &[
                ("csrf", a.csrf.as_str()),
                ("tag", "vip"),
                ("roles", ROLE_ADMIN),
                (
                    "moderators",
                    "did:plc:mlzaaaaaaaaaaaaaaaaaaaaa, did:plc:m2zaaaaaaaaaaaaaaaaaaaaa",
                ),
            ],
        )
        .await;
    assert_eq!(s, 303);
    let (v, _) = option(&pool, settings::PROTECTED_TAGS).await.unwrap();
    assert_eq!(
        v,
        json!({"vip": {"roles": [ROLE_ADMIN], "moderators": ["did:plc:mlzaaaaaaaaaaaaaaaaaaaaa", "did:plc:m2zaaaaaaaaaaaaaaaaaaaaa"]}})
    );
    let (s, _, _) = e
        .post(
            "/ui/configure/severity-levels",
            &a,
            &[
                ("csrf", a.csrf.as_str()),
                ("level", "sev-2"),
                ("strike_count", "2"),
                ("expiry_days", "30"),
                ("needs_takedown", "on"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    let (v, _) = option(&pool, settings::SEVERITY_LEVELS).await.unwrap();
    assert_eq!(
        v,
        json!({"sev-2": {"strikeCount": 2, "expiryInDays": 30, "needsTakedown": true}})
    );
    let (s, _, _) = e
        .post("/ui/configure/thresholds", &a, &[("csrf", a.csrf.as_str())])
        .await;
    assert_eq!(s, 401, "read-only");
    let (s, body) = e.get("/ui/configure/thresholds", &a).await;
    assert_eq!(s, 200);
    assert!(body.contains("[strikes] suspension"));
}

/// Removing a mapped level through the form succeeds (the mapping is
/// rewritten first); a set filled with duplicates shows each value once;
/// triage sees no Sets tab and a forged POST is `401`.
#[crate::testing::cairn_test]
async fn priority_levels_and_sets(pool: PgPool) {
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let c = a.csrf.as_str();
    for form in [
        vec![
            ("csrf", c),
            ("op", "level"),
            ("level", "high"),
            ("name", "High"),
            ("target", "60"),
            ("score", "90"),
        ],
        vec![
            ("csrf", c),
            ("op", "map"),
            ("reason", "com.atproto.moderation.defs#reasonSpam"),
            ("level", "high"),
        ],
        vec![("csrf", c), ("op", "remove"), ("key", "high")],
    ] {
        let (s, _, body) = e.post("/ui/configure/priority-levels", &a, &form).await;
        assert_eq!(s, 303, "{form:?}: {body}");
    }
    let (levels, _) = option(&pool, settings::PRIORITY_LEVELS).await.unwrap();
    let (mapping, _) = option(&pool, settings::REPORT_PRIORITY_LEVELS)
        .await
        .unwrap();
    assert_eq!((levels, mapping), (json!({}), json!({})));
    // Sets, by a moderator.
    let mc = m.csrf.as_str();
    let (s, loc, _) = e
        .post(
            "/ui/configure/sets",
            &m,
            &[("csrf", mc), ("op", "create"), ("name", "blocked")],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/sets?set=blocked#set-values")
    );
    e.post(
        "/ui/configure/sets",
        &m,
        &[
            ("csrf", mc),
            ("op", "add"),
            ("name", "blocked"),
            ("values", "a\nb, a\nc"),
        ],
    )
    .await;
    let (_, body) = e.get("/ui/configure/sets?set=blocked", &m).await;
    assert_eq!(body.matches("<code class=\"chip\">a</code>").count(), 1);
    assert!(body.contains("<code class=\"chip\">c</code>"));
    let (s, _) = e.get("/ui/configure/sets", &t).await;
    assert_eq!(s, 403, "no Sets tab for triage");
    let (s, _, _) = e
        .post(
            "/ui/configure/sets",
            &t,
            &[("csrf", t.csrf.as_str()), ("op", "create"), ("name", "xyz")],
        )
        .await;
    assert_eq!(s, 401);
    // A set's screen: the trail to Configure and its Sets tab, and the way
    // back to the list.
    let body = crate::ui::reports_tests::unescape(&body);
    assert!(body.contains(
        "<p class=\"eyebrow\"><a href=\"/ui/configure\">Configure</a> · <a href=\"/ui/configure/sets\">Sets</a> · blocked</p>"
    ), "{body}");
    assert!(body.contains("<a href=\"/ui/configure/sets\">← All sets</a>"));
    // Deleting it lands on the list, with a notice.
    let (s, loc, _) = e
        .post(
            "/ui/configure/sets",
            &m,
            &[("csrf", mc), ("op", "delete"), ("name", "blocked")],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/configure/sets?outcome=deleted")
    );
    let (_, list) = e.get(&loc, &m).await;
    assert!(
        list.contains("data-notice role=\"status\">Deleted.</p>"),
        "{list}"
    );
    let (_, list) = e.get("/ui/configure/sets?outcome=%3Cb%3E", &m).await;
    assert!(
        !list.contains("class=\"banner ok outcome\""),
        "an unknown word shows nothing"
    );
}

/// The Configure tabs read and write the session's
/// selected labeler's settings and sets; the primary's are untouched and
/// not shown.
#[crate::testing::cairn_test]
async fn tabs_follow_the_selected_labeler(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let e = env(&pool, false).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let c = a.csrf.as_str();
    let (s, _, _) = e
        .post(
            "/ui/configure/protected-tags",
            &a,
            &[("csrf", c), ("tag", "primary-tag"), ("roles", ROLE_ADMIN)],
        )
        .await;
    assert_eq!(s, 303);
    let select = |l: i64| {
        let pool = pool.clone();
        async move {
            // The switcher offers only labelers the member holds a role on:
            // the same role as on the primary.
            crate::testing::labelers::same_roles_everywhere(&pool).await;
            sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
                .bind(l)
                .bind(ADMIN)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    select(l2).await;
    let (s, body) = e.get("/ui/configure/protected-tags", &a).await;
    assert_eq!(s, 200);
    assert!(
        !body.contains("primary-tag"),
        "the primary's tag is not shown"
    );
    let (s, _, _) = e
        .post(
            "/ui/configure/protected-tags",
            &a,
            &[("csrf", c), ("tag", "eu-tag"), ("roles", ROLE_ADMIN)],
        )
        .await;
    assert_eq!(s, 303);
    let (s, _, _) = e
        .post(
            "/ui/configure/sets",
            &a,
            &[("csrf", c), ("op", "create"), ("name", "eu-set")],
        )
        .await;
    assert_eq!(s, 303);
    let rows: Vec<(i64, Value)> =
        sqlx::query_as("SELECT labeler_id, value FROM setting WHERE key = $1 ORDER BY labeler_id")
            .bind(settings::PROTECTED_TAGS)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        rows,
        [
            (1, json!({"primary-tag": {"roles": [ROLE_ADMIN]}})),
            (l2, json!({"eu-tag": {"roles": [ROLE_ADMIN]}})),
        ]
    );
    let sets: Vec<(i64, String)> = sqlx::query_as("SELECT labeler_id, name FROM set_detail")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(sets, [(l2, "eu-set".to_owned())]);
    select(1).await;
    let (_, body) = e.get("/ui/configure/protected-tags", &a).await;
    assert!(body.contains("primary-tag") && !body.contains("eu-tag"));
    let (_, body) = e.get("/ui/configure/sets", &a).await;
    assert!(!body.contains("eu-set"));
}
