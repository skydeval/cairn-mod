//! Templates: the server half of the permission check, the template
//! bounds, the unique key and the strike template check.

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::log_capture::Capture;
use crate::testing::skew;
use crate::xrpc::communication::{
    CREATE_TEMPLATE, DELETE_TEMPLATE, LIST_TEMPLATES, UPDATE_TEMPLATE,
};
use crate::xrpc::tests::env;

const MOD: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const TEXT: &str = "TEMPLATE-TEXT-c41";

fn body(name: &str) -> Value {
    json!({
        "name": name,
        "contentMarkdown": format!("Hi {{{{handle}}}} {TEXT}"),
        "subject": "Notice",
        "lang": "",
        "createdBy": MOD,
    })
}

async fn count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM communication_template")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `UNIQUE (name, disabled)`.
#[crate::testing::cairn_test]
async fn the_unique_key_is_name_and_disabled(pool: PgPool) {
    let insert = |name: &'static str, disabled: bool| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO communication_template
                     (name, content_markdown, disabled, created_at, updated_at, last_updated_by)
                 VALUES ($1, 'x', $2, clock_timestamp(), clock_timestamp(), 'did:plc:mzaaaaaaaaaaaaaaaaaaaaaa')",
            )
            .bind(name)
            .bind(disabled)
            .execute(&pool)
            .await
        }
    };
    insert("a", false).await.unwrap();
    let e = insert("a", false).await.unwrap_err();
    assert!(is_unique_name(&e));
    insert("a", true).await.unwrap();
    assert!(insert("a", true).await.is_err());
}

/// Each labeler's origin lists, updates and deletes
/// only its own templates, and a name taken in one labeler is free in
/// another.
#[crate::testing::cairn_test]
async fn each_labeler_has_its_own_templates(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MOD, Role::Moderator).await;
    let l2 = e.second_labeler().await;
    let (s, mine) = e.post(CREATE_TEMPLATE, &body("same"), Some(&m)).await;
    assert_eq!(s, 200, "{mine}");
    let (s, theirs) = l2.post(CREATE_TEMPLATE, &body("same"), Some(&m)).await;
    assert_eq!(s, 200, "the name is per labeler: {theirs}");
    let names = |v: Value| -> Vec<String> {
        v["communicationTemplates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, v) = e.get(LIST_TEMPLATES, "", Some(&m)).await;
    assert_eq!(names(v), [mine["id"].as_str().unwrap()]);
    let (_, v) = l2.get(LIST_TEMPLATES, "", Some(&m)).await;
    assert_eq!(names(v), [theirs["id"].as_str().unwrap()]);
    // Labeler 2's id on the primary's origin: not found, and not deleted.
    let (s, v) = e
        .post(
            UPDATE_TEMPLATE,
            &json!({"id": theirs["id"], "subject": "x", "updatedBy": MOD}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("Template not found"))
    );
    let (s, _) = e
        .post(DELETE_TEMPLATE, &json!({"id": theirs["id"]}), Some(&m))
        .await;
    assert_eq!(s, 200);
    assert_eq!(count(&pool).await, 2);
    let (s, _) = l2
        .post(DELETE_TEMPLATE, &json!({"id": theirs["id"]}), Some(&m))
        .await;
    assert_eq!(s, 200);
    assert_eq!(count(&pool).await, 1);
}

#[test]
fn language_tags() {
    for ok in [
        "en",
        "pt-BR",
        "zh-Hant-TW",
        "x-private",
        "i-klingon",
        "es-419",
    ] {
        assert!(is_language_tag(ok), "{ok}");
    }
    for bad in [
        "",
        "e",
        "en_US",
        "en--US",
        "123",
        "toolongsubtag-x",
        "en-",
        "-en",
        "eng-abcdefghi",
    ] {
        assert!(!is_language_tag(bad), "{bad}");
    }
}

/// Server half: triage gets `401` on all four calls; the row
/// records the caller whatever `createdBy` says; `lang: ""` stores null and
/// serves none; an enabled duplicate is `400 DuplicateTemplateName`, a
/// disabled one with the name is accepted; an update with only `id` and
/// `updatedBy` is `400`; an unknown id is `400` on update and `200` on
/// delete; the list is in creation order.
#[crate::testing::cairn_test]
async fn the_four_calls(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MOD, Role::Moderator).await;
    let t = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    // Triage: 401 everywhere, nothing written.
    assert_eq!(e.get(LIST_TEMPLATES, "", Some(&t)).await.0, 401);
    let (s, v) = e.post(CREATE_TEMPLATE, &body("t1"), Some(&t)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (401, Some("AuthenticationRequired"))
    );
    assert_eq!(
        v["message"],
        "Must be a moderator to create a communication template"
    );
    assert_eq!(
        e.post(
            UPDATE_TEMPLATE,
            &json!({"id": "1", "updatedBy": MOD, "name": "x"}),
            Some(&t)
        )
        .await
        .0,
        401
    );
    assert_eq!(
        e.post(DELETE_TEMPLATE, &json!({"id": "1"}), Some(&t))
            .await
            .0,
        401
    );
    assert_eq!(count(&pool).await, 0);

    // Create: the caller is recorded, `createdBy` ignored; `lang ""` null.
    let mut b = body("t1");
    b["createdBy"] = "did:plc:someonezaaaaaaaaaaaaaaaa-else".into();
    let (s, v) = e.post(CREATE_TEMPLATE, &b, Some(&m)).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["lastUpdatedBy"], MOD);
    assert_eq!(v["subject"], "Notice");
    assert!(v.get("lang").is_none());
    assert_eq!(v["disabled"], false);
    let id1 = v["id"].as_str().unwrap().to_owned();
    let lang: Option<String> = sqlx::query_scalar("SELECT lang FROM communication_template")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(lang, None);
    // createdBy is required.
    let mut b = body("t9");
    b.as_object_mut().unwrap().remove("createdBy");
    let (s, v) = e.post(CREATE_TEMPLATE, &b, Some(&m)).await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("createdBy field is required"))
    );

    // Duplicate enabled name.
    let (s, v) = e.post(CREATE_TEMPLATE, &body("t1"), Some(&m)).await;
    assert_eq!(s, 400);
    assert_eq!(v["error"], "DuplicateTemplateName");
    assert_eq!(
        v["message"],
        "t1 already exists. Please choose a different name."
    );
    // A second template, then disable the first; a disabled same-name row
    // and an enabled one coexist.
    let (_, v) = e.post(CREATE_TEMPLATE, &body("t2"), Some(&m)).await;
    let id2 = v["id"].as_str().unwrap().to_owned();
    let (s, v) = e
        .post(
            UPDATE_TEMPLATE,
            &json!({"id": id1, "updatedBy": "did:plc:xzaaaaaaaaaaaaaaaaaaaaaa", "disabled": true, "lang": "pt-BR"}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["disabled"], true);
    assert_eq!(v["lang"], "pt-BR");
    assert_eq!(v["lastUpdatedBy"], MOD);
    // The patch kept the other fields.
    assert_eq!(v["name"], "t1");
    assert_eq!(v["subject"], "Notice");
    let (s, _) = e.post(CREATE_TEMPLATE, &body("t1"), Some(&m)).await;
    assert_eq!(s, 200);
    // Renaming t2 to the enabled t1 collides, naming the resulting name.
    let (s, v) = e
        .post(
            UPDATE_TEMPLATE,
            &json!({"id": id2, "updatedBy": MOD, "name": "t1"}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (400, Some("DuplicateTemplateName"))
    );
    // Only id and updatedBy.
    let (s, v) = e
        .post(
            UPDATE_TEMPLATE,
            &json!({"id": id2, "updatedBy": MOD}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("Missing update data in request body"))
    );
    // updatedBy required; a non-decimal id refused.
    let (s, v) = e
        .post(UPDATE_TEMPLATE, &json!({"id": id2, "name": "z"}), Some(&m))
        .await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("updatedBy field is required"))
    );
    let (s, _) = e
        .post(
            UPDATE_TEMPLATE,
            &json!({"id": "abc", "updatedBy": MOD, "name": "z"}),
            Some(&m),
        )
        .await;
    assert_eq!(s, 400);
    // Unknown id: 400 on update, 200 on delete.
    let (s, v) = e
        .post(
            UPDATE_TEMPLATE,
            &json!({"id": "999", "updatedBy": MOD, "name": "z"}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["message"].as_str()),
        (400, Some("Template not found"))
    );
    assert_eq!(
        e.post(DELETE_TEMPLATE, &json!({"id": "999"}), Some(&m))
            .await
            .0,
        200
    );
    // The list, in creation order.
    let (s, v) = e.get(LIST_TEMPLATES, "", Some(&m)).await;
    assert_eq!(s, 200);
    let names: Vec<&str> = v["communicationTemplates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["t1", "t2", "t1"]);
    // Delete is hard.
    assert_eq!(
        e.post(DELETE_TEMPLATE, &json!({"id": id2}), Some(&m))
            .await
            .0,
        200
    );
    assert_eq!(count(&pool).await, 2);
}

/// Over-bound and U+0000 values are `400` with no
/// row, and the message names the field, never the value.
#[crate::testing::cairn_test]
async fn bounds_refuse_with_no_row(pool: PgPool) {
    let e = env(&pool).await;
    let m = e.member(MOD, Role::Moderator).await;
    let long = format!("{TEXT}{}", "n".repeat(2000));
    for (field, value) in [
        ("name", long.clone()),
        ("subject", long),
        ("name", format!("{TEXT}\u{0}")),
        ("contentMarkdown", format!("{TEXT}\u{0}")),
        ("contentMarkdown", "c".repeat(256 * 1024 + 1)),
        ("lang", "en_US".to_owned()),
    ] {
        let mut b = body("ok");
        b[field] = value.into();
        let (s, v) = e.post(CREATE_TEMPLATE, &b, Some(&m)).await;
        assert_eq!(s, 400, "{field}");
        let msg = v["message"].as_str().unwrap_or_default();
        assert!(msg.contains(field), "{field}: {msg}");
        assert!(!msg.contains(TEXT), "{field}: {msg}");
    }
    assert_eq!(count(&pool).await, 0);
}

/// A template write logs no template text.
#[crate::testing::cairn_test]
async fn no_template_text_in_logs(pool: PgPool) {
    let logs = Capture::default();
    let _guard = logs.install();
    create(
        &pool,
        1,
        MOD,
        &NewTemplate {
            name: "n".into(),
            content_markdown: TEXT.into(),
            subject: TEXT.into(),
            lang: None,
        },
    )
    .await
    .unwrap();
    assert!(!check_strike_template(&pool, Some(99)).await);
    let text = logs.text();
    assert!(text.contains("strike_email_template_missing"), "{text}");
    assert!(!text.contains(TEXT), "{text}");
}

async fn check_stamps(pool: &PgPool) {
    let before: DateTime<Utc> = skew::db_clock(pool).await;
    let t = create(
        pool,
        1,
        MOD,
        &NewTemplate {
            name: "s".into(),
            content_markdown: "c".into(),
            subject: "s".into(),
            lang: Some("en".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(t.created_at, t.updated_at);
    let u = update(
        pool,
        1,
        MOD,
        t.id,
        &TemplatePatch {
            subject: Some("t".into()),
            ..TemplatePatch::default()
        },
    )
    .await
    .unwrap();
    let after: DateTime<Utc> = skew::db_clock(pool).await;
    for x in [t.created_at, u.updated_at] {
        skew::assert_db_time(x, before, after);
    }
    assert!(u.updated_at >= t.updated_at);
    assert_eq!(u.created_at, t.created_at);
}

/// Template stamps are the database clock on a skewed host.
#[crate::testing::cairn_test]
async fn template_stamps_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query("TRUNCATE communication_template")
            .execute(&pool)
            .await
            .unwrap();
        skew::run_skewed(
            "communication::templates::tests::skewed_child",
            offset,
            &url,
        );
    }
}

#[tokio::test]
#[ignore = "run by template_stamps_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    check_stamps(&pool).await;
    skew::ok();
}
