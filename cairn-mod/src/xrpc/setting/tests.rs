//! `tools.ozone.setting.*` end to end.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::testing::log_capture::Capture;
use crate::xrpc::tests::env;

const SVC: &str = "did:web:mod.example";
const ADMIN: &str = "did:plc:adminzaaaaaaaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:triagezaaaaaaaaaaaaaaaaa";

fn opt(key: &str, scope: &str, value: Value, role: Option<&str>) -> Value {
    let mut b = json!({"key": key, "scope": scope, "value": value});
    if let Some(r) = role {
        b["managerRole"] = r.into();
    }
    b
}

async fn rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM setting")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An admin's instance options round-trip with the service DID
/// as `did`, `createdBy` and `lastUpdatedBy`, and the log names the admin;
/// a personal option is the caller's own; `prefix` is literal; pages by id.
#[crate::testing::cairn_test]
async fn options_round_trip_and_list(pool: PgPool) {
    let e = env(&pool).await;
    let a = e.member(ADMIN, Role::Admin).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let logs = Capture::default();
    let guard = logs.install();
    let (s, v) = e
        .post(
            UPSERT_OPTION,
            &opt(
                settings::PROTECTED_TAGS,
                "instance",
                json!({"vip": {"roles": [settings::ROLE_ADMIN]}}),
                Some(settings::ROLE_ADMIN),
            ),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let o = &v["option"];
    for k in ["did", "createdBy", "lastUpdatedBy"] {
        assert_eq!(o[k], SVC, "{k}");
    }
    assert_eq!(o["managerRole"], settings::ROLE_ADMIN);
    assert!(o.get("description").is_none(), "empty is omitted");
    // The same write through the service layer, on this thread for certain.
    settings::upsert(
        &pool,
        crate::model::labeler::PRIMARY,
        SVC,
        ADMIN,
        Role::Admin,
        &Upsert {
            key: "tools.ozone.setting.logged".into(),
            scope: Scope::Instance,
            value: json!({}),
            description: None,
            manager_role: None,
        },
    )
    .await
    .unwrap();
    drop(guard);
    let text = logs.text();
    assert!(
        text.contains("setting_changed") && text.contains(ADMIN),
        "{text}"
    );

    // A personal option, then a list of each scope.
    let (s, _) = e
        .post(
            UPSERT_OPTION,
            &json!({"key": "tools.ozone.setting.client.x", "scope": "personal",
                    "value": {"a": 1}, "description": "mine"}),
            Some(&t),
        )
        .await;
    assert_eq!(s, 200);
    let (_, v) = e.get(LIST_OPTIONS, "scope=personal", Some(&t)).await;
    assert_eq!(v["options"].as_array().unwrap().len(), 1);
    assert_eq!(v["options"][0]["did"], TRIAGE);
    assert!(v["options"][0].get("managerRole").is_none());
    let (_, v) = e.get(LIST_OPTIONS, "scope=personal", Some(&a)).await;
    assert_eq!(v["options"], json!([]), "another member's personal rows");
    let (_, v) = e
        .get(
            LIST_OPTIONS,
            &format!("scope=instance&keys={}", settings::PROTECTED_TAGS),
            Some(&t),
        )
        .await;
    assert_eq!(v["options"][0]["key"], settings::PROTECTED_TAGS);
    assert!(v["cursor"].is_string(), "a non-empty page has a cursor");

    // `prefix` is a literal prefix: `a_` does not match `ab` (an NSID
    // never holds `_`, so only the unescaped LIKE would match).
    let (s, _) = e
        .post(
            UPSERT_OPTION,
            &opt("tools.ozone.abx", "instance", json!({}), None),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200);
    let keys = |v: &Value| -> Vec<String> {
        v["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["key"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, v) = e.get(LIST_OPTIONS, "prefix=tools.ozone.a_", Some(&t)).await;
    assert!(keys(&v).is_empty(), "{v}");
    let (_, v) = e.get(LIST_OPTIONS, "prefix=tools.ozone.a", Some(&t)).await;
    assert_eq!(keys(&v), ["tools.ozone.abx"]);
    // Paging by id, newest first.
    let (_, p1) = e.get(LIST_OPTIONS, "limit=2", Some(&t)).await;
    assert_eq!(p1["options"].as_array().unwrap().len(), 2);
    let c = p1["cursor"].as_str().unwrap().to_owned();
    let (_, p2) = e
        .get(LIST_OPTIONS, &format!("limit=2&cursor={c}"), Some(&t))
        .await;
    assert_eq!(keys(&p2), [settings::PROTECTED_TAGS]);
    let (s, v) = e.get(LIST_OPTIONS, "cursor=abc", Some(&t)).await;
    assert_eq!((s, v["message"].as_str()), (400, Some("invalid cursor")));
}

/// On labeler 2's origin the setting calls read and
/// write labeler 2's options (instance and personal); the primary's origin
/// never sees them, and labeler 2 never sees the primary's.
#[crate::testing::cairn_test]
async fn each_labelers_origin_has_its_own_options(pool: PgPool) {
    let e = env(&pool).await;
    let a = e.member(ADMIN, Role::Admin).await;
    let l2 = e.second_labeler().await;
    let (s, v) = e
        .post(
            UPSERT_OPTION,
            &opt(
                "tools.ozone.primary.only",
                "instance",
                json!({"p": 1}),
                Some(settings::ROLE_ADMIN),
            ),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = l2
        .post(
            UPSERT_OPTION,
            &opt("tools.ozone.eu.only", "instance", json!({"e": 1}), None),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = l2
        .post(
            UPSERT_OPTION,
            &json!({"key": "tools.ozone.setting.client.x", "scope": "personal",
                    "value": {"a": 2}}),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let keys = |v: &Value| -> Vec<String> {
        v["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["key"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, v) = e.get(LIST_OPTIONS, "scope=instance", Some(&a)).await;
    assert_eq!(keys(&v), ["tools.ozone.primary.only"]);
    let (_, v) = l2.get(LIST_OPTIONS, "scope=instance", Some(&a)).await;
    assert_eq!(keys(&v), ["tools.ozone.eu.only"]);
    let (_, v) = e.get(LIST_OPTIONS, "scope=personal", Some(&a)).await;
    assert_eq!(
        v["options"],
        json!([]),
        "the member's labeler-2 personal row"
    );
    let (_, v) = l2.get(LIST_OPTIONS, "scope=personal", Some(&a)).await;
    assert_eq!(keys(&v), ["tools.ozone.setting.client.x"]);
    // A removal on labeler 2 cannot reach the primary's key.
    let (s, _) = l2
        .post(
            REMOVE_OPTIONS,
            &json!({"keys": ["tools.ozone.primary.only"], "scope": "instance"}),
            Some(&a),
        )
        .await;
    assert_eq!(s, 200);
    let (_, v) = e.get(LIST_OPTIONS, "scope=instance", Some(&a)).await;
    assert_eq!(keys(&v), ["tools.ozone.primary.only"]);
}

/// The protected tags, the policies and the severity levels are written at
/// instance scope by a holder of `settings` alone, whatever `managerRole`
/// the caller names and with no row there yet.
#[crate::testing::cairn_test]
async fn only_settings_holders_write_the_admin_settings(pool: PgPool) {
    let e = env(&pool).await;
    let a = e.member(ADMIN, Role::Admin).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    for (key, value) in [
        (
            settings::PROTECTED_TAGS,
            json!({"vip": {"roles": [settings::ROLE_ADMIN]}}),
        ),
        (
            settings::POLICY_LIST,
            json!({"p": {"name": "P", "description": "d"}}),
        ),
        (settings::SEVERITY_LEVELS, json!({"s": {"strikeCount": 1}})),
    ] {
        let b = opt(key, "instance", value, Some(settings::ROLE_ADMIN));
        for who in [&m, &t] {
            let (s, v) = e.post(UPSERT_OPTION, &b, Some(who)).await;
            assert_eq!(s, 401, "{key}: {v}");
            assert_eq!(
                v["message"],
                format!("Not permitted to update setting {key}")
            );
        }
        assert_eq!(rows(&pool).await, 0, "{key}");
        let (s, v) = e.post(UPSERT_OPTION, &b, Some(&a)).await;
        assert_eq!(s, 200, "{key}: {v}");
        sqlx::query("DELETE FROM setting")
            .execute(&pool)
            .await
            .unwrap();
    }
}

/// The gates, each refusal writing nothing; a moderator's remove
/// of an admin row leaves it; an upsert omitting `managerRole` clears it.
#[crate::testing::cairn_test]
async fn the_setting_gates(pool: PgPool) {
    let e = env(&pool).await;
    let a = e.member(ADMIN, Role::Admin).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let key = "tools.ozone.setting.custom";
    let admin_row = opt(key, "instance", json!({"v": 1}), Some(settings::ROLE_ADMIN));
    assert_eq!(e.post(UPSERT_OPTION, &admin_row, Some(&a)).await.0, 200);
    // A moderator's upsert of an admin-managed key.
    let (s, v) = e
        .post(
            UPSERT_OPTION,
            &opt(key, "instance", json!({"v": 2}), None),
            Some(&m),
        )
        .await;
    assert_eq!(s, 401, "{v}");
    assert_eq!(
        v["message"],
        format!("Not permitted to update setting {key}")
    );
    // Triage on a moderator-managed key.
    let mkey = "tools.ozone.setting.modkey";
    let mrow = opt(mkey, "instance", json!({}), Some(settings::ROLE_MODERATOR));
    assert_eq!(e.post(UPSERT_OPTION, &mrow, Some(&m)).await.0, 200);
    assert_eq!(e.post(UPSERT_OPTION, &mrow, Some(&t)).await.0, 401);
    // Nobody hands a setting to a role above their own, on a new key or on
    // one with no manager role.
    let free = "tools.ozone.setting.free";
    let unowned = opt(free, "instance", json!({"v": 1}), None);
    assert_eq!(e.post(UPSERT_OPTION, &unowned, Some(&t)).await.0, 200);
    for (who, role) in [
        (&t, settings::ROLE_ADMIN),
        (&t, settings::ROLE_MODERATOR),
        (&m, settings::ROLE_ADMIN),
        (&m, settings::ROLE_VERIFIER),
    ] {
        for k in ["tools.ozone.setting.unset", free] {
            let b = opt(k, "instance", json!({"v": 2}), Some(role));
            let (s, v) = e.post(UPSERT_OPTION, &b, Some(who)).await;
            assert_eq!(s, 401, "{k} to {role}: {v}");
            assert_eq!(
                v["message"],
                format!("Not permitted to assign manager role for {k}")
            );
        }
    }
    let kept: (Value, Option<String>) =
        sqlx::query_as("SELECT value, manager_role FROM setting WHERE key = $1")
            .bind(free)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(kept, (json!({"v": 1}), None), "nothing written");
    let own = opt(
        free,
        "instance",
        json!({"v": 3}),
        Some(settings::ROLE_TRIAGE),
    );
    assert_eq!(e.post(UPSERT_OPTION, &own, Some(&t)).await.0, 200);
    // The priority keys: admin only, instance only.
    let levels = json!({"high": {"name": "High", "targetResolutionMinutes": 60, "score": 90}});
    let pl = opt(
        settings::PRIORITY_LEVELS,
        "instance",
        levels.clone(),
        Some(settings::ROLE_ADMIN),
    );
    let (s, v) = e.post(UPSERT_OPTION, &pl, Some(&m)).await;
    assert_eq!(
        (s, v["message"].as_str()),
        (401, Some("Only admins can manage report priorities"))
    );
    let personal = opt(settings::PRIORITY_LEVELS, "personal", levels, None);
    let (s, v) = e.post(UPSERT_OPTION, &personal, Some(&a)).await;
    assert_eq!(
        (s, v["message"].as_str()),
        (
            400,
            Some("Report priority settings must have instance scope")
        )
    );
    assert_eq!(rows(&pool).await, 3, "no refused row written");
    // Removing priorityLevels while mappings exist.
    assert_eq!(e.post(UPSERT_OPTION, &pl, Some(&a)).await.0, 200);
    let mapping = opt(
        settings::REPORT_PRIORITY_LEVELS,
        "instance",
        json!({"com.atproto.moderation.defs#reasonSpam": "high"}),
        Some(settings::ROLE_ADMIN),
    );
    assert_eq!(e.post(UPSERT_OPTION, &mapping, Some(&a)).await.0, 200);
    let (s, v) = e
        .post(
            REMOVE_OPTIONS,
            &json!({"keys": [settings::PRIORITY_LEVELS], "scope": "instance"}),
            Some(&a),
        )
        .await;
    assert_eq!(
        (s, v["message"].as_str()),
        (
            400,
            Some("Remove report priority levels before removing priority levels")
        )
    );
    // A moderator's remove of an admin-managed key: `{}`, the row stays.
    let (s, v) = e
        .post(
            REMOVE_OPTIONS,
            &json!({"keys": [key], "scope": "instance"}),
            Some(&m),
        )
        .await;
    assert_eq!((s, v), (200, json!({})));
    let still: i64 = sqlx::query_scalar("SELECT count(*) FROM setting WHERE key = $1")
        .bind(key)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(still, 1);
    // An upsert omitting managerRole clears it; then nobody removes it.
    assert_eq!(
        e.post(
            UPSERT_OPTION,
            &opt(key, "instance", json!({"v": 3}), None),
            Some(&a)
        )
        .await
        .0,
        200
    );
    let role: Option<String> =
        sqlx::query_scalar("SELECT manager_role FROM setting WHERE key = $1")
            .bind(key)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(role, None);
    e.post(
        REMOVE_OPTIONS,
        &json!({"keys": [key], "scope": "instance"}),
        Some(&a),
    )
    .await;
    let still: i64 = sqlx::query_scalar("SELECT count(*) FROM setting WHERE key = $1")
        .bind(key)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(still, 1, "a null managerRole row is never removed");
    // The moderator removes its own moderator-managed key.
    e.post(
        REMOVE_OPTIONS,
        &json!({"keys": [mkey], "scope": "instance"}),
        Some(&m),
    )
    .await;
    let gone: i64 = sqlx::query_scalar("SELECT count(*) FROM setting WHERE key = $1")
        .bind(mkey)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(gone, 0);
    // Non-member: 401.
    let o = e.issuer("did:plc:outsiderzaaaaaaaaaaaaaaa");
    assert_eq!(e.post(UPSERT_OPTION, &admin_row, Some(&o)).await.0, 401);
}

/// Each validator rule refused with Ozone's message and no row
/// written; `null` is `400`, not `500`; a moderator may create an absent
/// admin-managed key.
#[crate::testing::cairn_test]
async fn the_validators(pool: PgPool) {
    let e = env(&pool).await;
    let a = e.member(ADMIN, Role::Admin).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let admin = Some(settings::ROLE_ADMIN);
    let cases: Vec<(&str, Value, Option<&str>, &str)> = vec![
        (
            settings::REPORT_CLOSURE,
            json!({"version": 1, "global": {}, "defaults": []}),
            None,
            "Only admins should be able to manage report closure settings",
        ),
        (
            settings::REPORT_CLOSURE,
            json!({"version": 2, "global": {}, "defaults": []}),
            admin,
            "Invalid report closure settings: version must be 1",
        ),
        (
            settings::PROTECTED_TAGS,
            json!({"t": {"roles": ["x"]}}),
            None,
            "Only admins should be able to configure protected tags",
        ),
        (
            settings::PROTECTED_TAGS,
            json!(null),
            admin,
            "Invalid value",
        ),
        (settings::PROTECTED_TAGS, json!([1]), admin, "Invalid value"),
        (
            settings::PROTECTED_TAGS,
            json!({"t": 5}),
            admin,
            "Invalid configuration for tag t",
        ),
        (
            settings::PROTECTED_TAGS,
            json!({"t": {}}),
            admin,
            "Must define who a list of moderators or a role who can action subjects with t tag",
        ),
        (
            settings::PROTECTED_TAGS,
            json!({"t": {"roles": "x"}}),
            admin,
            "Roles must be an array of moderator roles for tag t",
        ),
        (
            settings::PROTECTED_TAGS,
            json!({"t": {"roles": []}}),
            admin,
            "Must define at least one role for tag t",
        ),
        (
            settings::PROTECTED_TAGS,
            json!({"t": {"moderators": []}}),
            admin,
            "Must define at least one moderator DID for tag t",
        ),
        (
            settings::POLICY_LIST,
            json!({"p": {"name": "P"}}),
            admin,
            "Must define a name and description for policy p",
        ),
        (
            settings::POLICY_LIST,
            json!({"p": {"name": "P", "description": "d",
                                              "severityLevels": 3}}),
            admin,
            "Severity levels must be an object for policy p",
        ),
        (
            settings::POLICY_LIST,
            json!({"p": {"name": "P", "description": "d",
            "severityLevels": {"a": {"isDefault": true}, "b": {"isDefault": true}}}}),
            admin,
            "Only one severity level can be the default for policy p",
        ),
        (
            settings::POLICY_LIST,
            json!({"p": {"name": "P", "description": "d",
            "severityLevels": {"a": {"targetServices": [1]}}}}),
            admin,
            "Each target service must be a string for severity level a in policy p",
        ),
        (
            settings::POLICY_LIST,
            json!({"p": {"name": "P", "description": "d",
            "severityLevels": {"a": {"description": 2}}}}),
            admin,
            "Description must be a string for severity level a in policy p",
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"s": {"strikeCount": -1}}),
            admin,
            "Strike count must be a non-negative integer for severity level s",
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"s": {"strikeOnOccurrence": 0}}),
            admin,
            "Strike on occurrence must be a positive integer for severity level s",
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"s": {"needsTakedown": "yes"}}),
            admin,
            "Needs takedown must be a boolean for severity level s",
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"s": {"expiresInDays": 3}}),
            admin,
            "Use expiryInDays instead of expiresInDays for severity level s",
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"s": {"expiryInDays": 1.5}}),
            admin,
            "Expiry in days must be an integer from 0 to 36500 for severity level s",
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"s": {"expiryInDays": 36_501}}),
            admin,
            "Expiry in days must be an integer from 0 to 36500 for severity level s",
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"s": {"firstOccurrenceStrikeCount": -2}}),
            admin,
            "First occurrence strike count must be a non-negative integer for severity level s",
        ),
        (
            settings::PRIORITY_LEVELS,
            json!([]),
            admin,
            "Invalid priority levels configuration",
        ),
        (
            settings::PRIORITY_LEVELS,
            json!(null),
            admin,
            "Invalid priority levels configuration",
        ),
        (
            settings::PRIORITY_LEVELS,
            json!({" x": {}}),
            admin,
            "Invalid priority level  x",
        ),
        (
            settings::PRIORITY_LEVELS,
            json!({"x": {"name": " ", "targetResolutionMinutes": 1,
                                                  "score": 1}}),
            admin,
            "Priority level x must define a name",
        ),
        (
            settings::PRIORITY_LEVELS,
            json!({"x": {"name": "X", "targetResolutionMinutes": 0,
                                                  "score": 1}}),
            admin,
            "Priority level x must define a positive integer targetResolutionMinutes no greater than 2147483647",
        ),
        (
            settings::PRIORITY_LEVELS,
            json!({"x": {"name": "X", "targetResolutionMinutes": 5,
                                                  "score": 101}}),
            admin,
            "Priority level x must define an integer score between 0 and 100",
        ),
        (
            settings::PRIORITY_LEVELS,
            json!({
            "x": {"name": "X", "targetResolutionMinutes": 5, "score": 10},
            "y": {"name": "Y", "targetResolutionMinutes": 5, "score": 10}}),
            admin,
            "Priority level score 10 must be unique",
        ),
        (
            settings::REPORT_PRIORITY_LEVELS,
            json!({"r": "nope"}),
            admin,
            "Unknown priority levels: r -> nope",
        ),
        (
            settings::REPORT_PRIORITY_LEVELS,
            json!({"r": ""}),
            admin,
            "Invalid priority mapping for report reason r",
        ),
        (
            "tools.ozone.setting.other",
            json!(null),
            None,
            "Invalid value",
        ),
    ];
    for (key, value, role, msg) in cases {
        let (s, v) = e
            .post(
                UPSERT_OPTION,
                &opt(key, "instance", value.clone(), role),
                Some(&a),
            )
            .await;
        assert_eq!(
            (s, v["message"].as_str()),
            (400, Some(msg)),
            "{key} {value}"
        );
    }
    assert_eq!(rows(&pool).await, 0);
    // A valid list of each.
    let ok_values = [
        (
            settings::PROTECTED_TAGS,
            json!({"vip": {"moderators": ["did:plc:mzaaaaaaaaaaaaaaaaaaaaaa"]}}),
        ),
        (
            settings::POLICY_LIST,
            json!({"harassment": {"name": "Anti-Harassment",
            "description": "d", "url": "https://x.example/h",
            "severityLevels": {"sev-1": {"isDefault": true, "targetServices": ["pds"]}}}}),
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"sev-1": {"strikeCount": 1, "expiryInDays": 30,
                                                    "needsTakedown": false}}),
        ),
    ];
    for (key, value) in ok_values {
        let (s, v) = e
            .post(UPSERT_OPTION, &opt(key, "instance", value, admin), Some(&a))
            .await;
        assert_eq!(s, 200, "{key}: {v}");
    }
    // A moderator may not change it.
    let (s, _) = e
        .post(
            UPSERT_OPTION,
            &opt(settings::PROTECTED_TAGS, "instance", json!({}), admin),
            Some(&m),
        )
        .await;
    assert_eq!(s, 401);
}
