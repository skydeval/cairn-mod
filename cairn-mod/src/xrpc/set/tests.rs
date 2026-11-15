//! `tools.ozone.set.*` end to end at the XRPC level.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::xrpc::tests::env;

fn names(v: &Value) -> Vec<String> {
    v["sets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_owned())
        .collect()
}

/// Create, fill with duplicates, page, delete; triage is `401`; `addValues`
/// on a missing set has no `SetNotFound`; a `namePrefix` of `a_` does not
/// match `ab`.
#[crate::testing::cairn_test]
async fn sets_round_trip(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let t = e
        .member("did:plc:tzaaaaaaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (s, v) = e
        .post(UPSERT_SET, &json!({"name": "a_set"}), Some(&m))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["setSize"], 0);
    assert!(v.get("description").is_none());
    let (s, v) = e
        .post(
            UPSERT_SET,
            &json!({"name": "abc", "description": "d"}),
            Some(&m),
        )
        .await;
    assert_eq!((s, v["description"].as_str()), (200, Some("d")));
    // An upsert without description keeps it; with "" clears it.
    let (_, v) = e.post(UPSERT_SET, &json!({"name": "abc"}), Some(&m)).await;
    assert_eq!(v["description"], "d");
    let (_, v) = e
        .post(
            UPSERT_SET,
            &json!({"name": "abc", "description": ""}),
            Some(&m),
        )
        .await;
    assert!(v.get("description").is_none());
    // Duplicates are ignored; values keep insertion order.
    let (s, body) = e
        .post(
            ADD_VALUES,
            &json!({"name": "abc", "values": ["x", "y", "x", "z"]}),
            Some(&m),
        )
        .await;
    assert_eq!((s, body), (200, Value::Null), "an empty 200");
    e.post(
        ADD_VALUES,
        &json!({"name": "abc", "values": ["y", "w"]}),
        Some(&m),
    )
    .await;
    let (_, p1) = e.get(GET_VALUES, "name=abc&limit=2", Some(&m)).await;
    assert_eq!(p1["values"], json!(["x", "y"]));
    assert_eq!(p1["set"]["setSize"], 4);
    let c = p1["cursor"].as_str().unwrap().to_owned();
    let (_, p2) = e
        .get(
            GET_VALUES,
            &format!("name=abc&limit=2&cursor={c}"),
            Some(&m),
        )
        .await;
    assert_eq!(p2["values"], json!(["z", "w"]));
    let (s, v) = e.get(GET_VALUES, "name=abc&cursor=%%%", Some(&m)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("InvalidRequest")));
    // Missing sets.
    let (s, v) = e
        .post(
            ADD_VALUES,
            &json!({"name": "nope", "values": ["a"]}),
            Some(&m),
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str(), v["message"].as_str()),
        (
            400,
            Some("InvalidRequest"),
            Some("Set with name \"nope\" does not exist")
        )
    );
    for (nsid, body) in [
        (DELETE_VALUES, json!({"name": "nope", "values": ["a"]})),
        (DELETE_SET, json!({"name": "nope"})),
    ] {
        let (s, v) = e.post(nsid, &body, Some(&m)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (400, Some("SetNotFound")),
            "{nsid}"
        );
    }
    let (s, v) = e.get(GET_VALUES, "name=nope", Some(&m)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("SetNotFound")));
    // A literal prefix; sorts and paging.
    let (_, v) = e.get(QUERY_SETS, "namePrefix=a_", Some(&m)).await;
    assert_eq!(names(&v), ["a_set"]);
    let (_, v) = e.get(QUERY_SETS, "sortDirection=desc", Some(&m)).await;
    assert_eq!(names(&v), ["abc", "a_set"]);
    let (_, v) = e
        .get(QUERY_SETS, "limit=1&sortBy=createdAt", Some(&m))
        .await;
    assert_eq!(names(&v), ["a_set"]);
    let c = v["cursor"].as_str().unwrap().to_owned();
    let (_, v) = e
        .get(
            QUERY_SETS,
            &format!("limit=1&sortBy=createdAt&cursor={c}"),
            Some(&m),
        )
        .await;
    assert_eq!(names(&v), ["abc"]);
    // Delete values, then the set.
    e.post(
        DELETE_VALUES,
        &json!({"name": "abc", "values": ["x", "q"]}),
        Some(&m),
    )
    .await;
    let (_, v) = e.get(GET_VALUES, "name=abc", Some(&m)).await;
    assert_eq!(v["values"], json!(["y", "z", "w"]));
    let (s, v) = e.post(DELETE_SET, &json!({"name": "abc"}), Some(&m)).await;
    assert_eq!((s, v), (200, json!({})));
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM set_value")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    // Triage: 401 on every endpoint, reads included.
    assert_eq!(e.get(QUERY_SETS, "", Some(&t)).await.0, 401);
    assert_eq!(e.get(GET_VALUES, "name=a_set", Some(&t)).await.0, 401);
    assert_eq!(
        e.post(UPSERT_SET, &json!({"name": "xyz"}), Some(&t))
            .await
            .0,
        401
    );
    // The name bound.
    let (s, _) = e.post(UPSERT_SET, &json!({"name": "ab"}), Some(&m)).await;
    assert_eq!(s, 400);
}

/// Time-sorted pages with equal timestamps neither skip nor repeat (the id
/// tie-breaker in cairn's cursor).
#[crate::testing::cairn_test]
async fn equal_times_page_without_skips(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    for n in ["s01", "s02", "s03", "s04", "s05"] {
        e.post(UPSERT_SET, &json!({"name": n}), Some(&m)).await;
    }
    sqlx::query("UPDATE set_detail SET updated_at = '2030-01-01T00:00:00Z'")
        .execute(&pool)
        .await
        .unwrap();
    let mut seen = Vec::new();
    let mut cursor = String::new();
    for _ in 0..5 {
        let q = if cursor.is_empty() {
            "limit=2&sortBy=updatedAt".to_owned()
        } else {
            format!("limit=2&sortBy=updatedAt&cursor={cursor}")
        };
        let (_, v) = e.get(QUERY_SETS, &q, Some(&m)).await;
        let page = names(&v);
        if page.is_empty() {
            break;
        }
        seen.extend(page);
        cursor = v["cursor"].as_str().unwrap().to_owned();
    }
    seen.sort();
    assert_eq!(seen, ["s01", "s02", "s03", "s04", "s05"]);
}

/// A concurrent `deleteSet` and `addValues` never surfaces a foreign-key
/// error: each either finds the set or answers that it is missing.
#[crate::testing::cairn_test]
async fn delete_and_add_race_cleanly(pool: PgPool) {
    for round in 0..10 {
        let name = format!("race{round}");
        sets::upsert(&pool, 1, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", &name, None)
            .await
            .unwrap();
        let vals = vec!["v".to_owned()];
        let (a, d) = tokio::join!(
            sets::add_values(&pool, 1, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", &name, &vals),
            sets::delete_set(&pool, 1, "did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", &name),
        );
        d.unwrap();
        if let Err(e) = a {
            let x = e.to_xrpc();
            assert_eq!(x.body().error, "InvalidRequest", "{round}");
        }
    }
}

/// Each labeler's origin has its own sets. The same
/// name may be a set on both; values, sizes, queries and deletes on one
/// never touch the other's.
#[crate::testing::cairn_test]
async fn each_labelers_origin_has_its_own_sets(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let l2 = e.second_labeler().await;
    for (env_post, vals) in [(false, json!(["p1", "p2"])), (true, json!(["e1"]))] {
        let up = json!({"name": "shared"});
        let add = json!({"name": "shared", "values": vals});
        if env_post {
            assert_eq!(l2.post(UPSERT_SET, &up, Some(&m)).await.0, 200);
            assert_eq!(l2.post(ADD_VALUES, &add, Some(&m)).await.0, 200);
        } else {
            assert_eq!(e.post(UPSERT_SET, &up, Some(&m)).await.0, 200);
            assert_eq!(e.post(ADD_VALUES, &add, Some(&m)).await.0, 200);
        }
    }
    assert_eq!(
        l2.post(UPSERT_SET, &json!({"name": "eu_only"}), Some(&m))
            .await
            .0,
        200
    );
    let (_, v) = e.get(GET_VALUES, "name=shared", Some(&m)).await;
    assert_eq!(v["values"], json!(["p1", "p2"]));
    assert_eq!(v["set"]["setSize"], 2);
    let (_, v) = l2.get(GET_VALUES, "name=shared", Some(&m)).await;
    assert_eq!(v["values"], json!(["e1"]));
    assert_eq!(v["set"]["setSize"], 1);
    let (_, v) = e.get(QUERY_SETS, "", Some(&m)).await;
    assert_eq!(names(&v), ["shared"]);
    let (_, v) = l2.get(QUERY_SETS, "", Some(&m)).await;
    assert_eq!(names(&v), ["eu_only", "shared"]);
    // The primary's origin does not know labeler 2's set.
    let (s, v) = e.get(GET_VALUES, "name=eu_only", Some(&m)).await;
    assert_eq!((s, v["error"].as_str()), (400, Some("SetNotFound")));
    // Deleting labeler 2's set leaves the primary's of the same name.
    let (s, _) = l2
        .post(DELETE_SET, &json!({"name": "shared"}), Some(&m))
        .await;
    assert_eq!(s, 200);
    let (_, v) = e.get(GET_VALUES, "name=shared", Some(&m)).await;
    assert_eq!(v["values"], json!(["p1", "p2"]));
    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT labeler_id, value FROM set_value ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows, [(1, "p1".to_owned()), (1, "p2".to_owned())]);
}
