//!  event fields through `emitEvent` (,,
//!; ).

use super::*;

/// : a takedown's strike fields and `policies` are stored and
/// served (`["a,b"]` serves `["a","b"]`); `[""]` stores `""` and serves
/// none; a reversal's `policies` are not stored but its strikes are; strike
/// fields on a comment are ignored; a tag's zero duration is stored as null.
#[crate::testing::cairn_test]
async fn strike_fields_and_policies_are_stored_as_ozone_stores_them(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let out = ok(
        &r,
        &m,
        &body(
            event(
                "modEventTakedown",
                json!({"policies": ["a,b"], "severityLevel": "sev-2", "strikeCount": 3,
                       "strikeExpiresAt": "2030-01-02T03:04:05.000Z"}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    let takedown = out["id"].as_i64().unwrap();
    let ev = &out["event"];
    assert_eq!(ev["policies"], json!(["a", "b"]));
    assert_eq!(ev["severityLevel"], "sev-2");
    assert_eq!(ev["strikeCount"], 3);
    assert_eq!(ev["strikeExpiresAt"], "2030-01-02T03:04:05.000Z");
    type Stored = (Option<String>, Option<i32>, Option<String>, Value);
    let stored: Stored = sqlx::query_as(
        "SELECT policies, strike_count, severity_level, meta FROM moderation_event WHERE id = $1",
    )
    .bind(takedown)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored.0.as_deref(), Some("a,b"));
    assert_eq!(stored.1, Some(3));
    assert_eq!(stored.2.as_deref(), Some("sev-2"));
    assert!(stored.3.get("policies").is_none(), "not in meta any more");

    // The reversal: its strikes stored, its policies dropped.
    let out = ok(
        &r,
        &m,
        &body(
            event(
                "modEventReverseTakedown",
                json!({"policies": ["a"], "strikeCount": -3, "severityLevel": ""}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    let reversal = out["id"].as_i64().unwrap();
    assert!(out["event"].get("policies").is_none());
    assert!(
        out["event"].get("severityLevel").is_none(),
        "empty is not stored"
    );
    assert_eq!(out["event"]["strikeCount"], -3);

    // The stock UI's takedown with no policy picked.
    let out = ok(
        &r,
        &m,
        &body(
            event(
                "modEventTakedown",
                json!({"policies": [""], "strikeCount": 0}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    let empty = out["id"].as_i64().unwrap();
    assert!(out["event"].get("policies").is_none());
    assert_eq!(out["event"]["strikeCount"], 0, "0 is stored");
    let j: Option<String> =
        sqlx::query_scalar("SELECT policies FROM moderation_event WHERE id = $1")
            .bind(empty)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(j.as_deref(), Some(""));

    // Strike fields on a comment are ignored; a tag's 0 duration is null.
    let out = ok(
        &r,
        &m,
        &body(
            event(
                "modEventComment",
                json!({"comment": "c", "strikeCount": 5, "policies": ["x"],
                       "severityLevel": "s"}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    let comment = out["id"].as_i64().unwrap();
    let out = ok(
        &r,
        &m,
        &body(
            event(
                "modEventTag",
                json!({"add": ["t"], "remove": [], "durationInHours": 0}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    let tag = out["id"].as_i64().unwrap();
    assert!(out["event"].get("durationInHours").is_none());
    type Plain = (Option<i32>, Option<String>, Option<String>, Option<i32>);
    for id in [comment, tag] {
        let p: Plain = sqlx::query_as(
            "SELECT strike_count, policies, severity_level, duration_in_hours
             FROM moderation_event WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(p, (None, None, None, None), "{id}");
    }

    // The chain verifies, and an edit of each new column is reported.
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    for (sql, id) in [
        (
            "UPDATE moderation_event SET strike_count = 4 WHERE id = $1",
            takedown,
        ),
        (
            "UPDATE moderation_event SET policies = 'a' WHERE id = $1",
            takedown,
        ),
        (
            "UPDATE moderation_event SET strike_count = -2 WHERE id = $1",
            reversal,
        ),
        (
            "UPDATE moderation_event SET reporter_muted = true WHERE id = $1",
            comment,
        ),
    ] {
        sqlx::query(sql).bind(id).execute(&pool).await.unwrap();
        let report = crate::db::audit::verify(&pool).await.unwrap();
        assert!(
            report
                .broken
                .iter()
                .any(|b| b.id == id && b.fault == crate::db::audit::LinkFault::HashMismatch),
            "{sql}: {report:?}"
        );
    }
}

///: each bound refused with `400 InvalidRequest` before any
/// transaction, writing no row.
#[crate::testing::cairn_test]
async fn strike_field_bounds_refuse_with_no_rows(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let long = "p".repeat(2001);
    for fields in [
        json!({"strikeCount": 1_000_001}),
        json!({"strikeCount": -1_000_001}),
        json!({"strikeCount": 5_000_000_000_i64}),
        json!({"policies": ["1", "2", "3", "4", "5", "6"]}),
        json!({"policies": [long.clone()]}),
        json!({"policies": ["a\u{0}b"]}),
        json!({"severityLevel": long.clone()}),
        json!({"severityLevel": "s\u{0}"}),
        json!({"strikeExpiresAt": "next week"}),
    ] {
        let err = emit(
            &r,
            &m,
            &body(event("modEventTakedown", fields.clone()), account(AUTHOR)),
        )
        .await
        .unwrap_err();
        assert_eq!(status_of(&err), (400, "InvalidRequest".into()), "{fields}");
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
    // The bounds themselves pass.
    let out = ok(
        &r,
        &m,
        &body(
            event(
                "modEventTakedown",
                json!({"strikeCount": 1_000_000, "policies": ["1", "2", "3", "4", "5"],
                       "severityLevel": "p".repeat(2000)}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(out["event"]["strikeCount"], 1_000_000);
}
