//! The canonical JSON text, the correctly rounded float parse it rests on,
//! and the cutoff of canonical `meta` hashing.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::db::OrderedTx;

/// Decimals that a float parse which is not correctly rounded reads one ulp
/// away: 17-digit significands, exponents past ±22, the normal extremes and
/// subnormals.
const HARD: [&str; 13] = [
    "0.12345678901234567",
    "1.2345678901234567",
    "9.007199254740993e15",
    "0.30000000000000004",
    "1.2345678901234567e-30",
    "9.999999999999999e22",
    "1.0000000000000001e23",
    "8.98846567431158e307",
    "2.2250738585072014e-308",
    "1.7976931348623157e308",
    "5e-324",
    "2.225073858507201e-308",
    "4.9406564584124654e-324",
];

fn canonical_of(text: &str) -> String {
    canonical_json(&serde_json::from_str::<Value>(text).unwrap())
}

#[test]
fn the_canonical_text_is_fixed_by_the_value() {
    assert_eq!(
        canonical_of(r#"{ "b": 1, "a": [true, null, "x"], "é": {} }"#),
        r#"{"a":[true,null,"x"],"b":1,"é":{}}"#
    );
    for (text, want) in [
        ("0.910", "9.1e-1"),
        ("2.0", "2"),
        ("1e15", "1000000000000000"),
        ("1000000000000000", "1000000000000000"),
        ("-0.0", "0"),
        ("1e-7", "1e-7"),
        ("1.5e-7", "1.5e-7"),
        ("1.152921504606847e18", "1.152921504606847e18"),
        // Past 2^53 an integer is its nearest f64, as a float is.
        ("9007199254740993", "9.007199254740992e15"),
        ("9007199254740992", "9007199254740992"),
        ("-9007199254740992", "-9007199254740992"),
        ("1e16", "1e16"),
        ("10000000000000000", "1e16"),
    ] {
        assert_eq!(canonical_of(text), want, "{text}");
    }
    assert_eq!(
        canonical_json(&json!("a\u{1}b\"\\é\u{7f}")),
        "\"a\\u0001b\\\"\\\\é\u{7f}\""
    );
}

/// The build parses every decimal to the nearest f64 (serde_json's
/// `float_roundtrip`), and writes floats as their shortest decimal
/// (no `arbitrary_precision`).
#[test]
fn floats_parse_correctly_rounded() {
    for s in HARD {
        for text in [s.to_owned(), format!("-{s}")] {
            let want = text.parse::<f64>().unwrap().to_bits();
            let got: f64 = serde_json::from_str(&text).unwrap();
            assert_eq!(got.to_bits(), want, "{text}");
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v.as_f64().unwrap().to_bits(), want, "{text}");
        }
    }
    let v: Value = serde_json::from_str("1e15").unwrap();
    assert_eq!(serde_json::to_string(&v).unwrap(), "1000000000000000.0");
}

fn account_event(meta: Value, tool: Option<Value>) -> NewEvent {
    NewEvent {
        action: "modEventComment".into(),
        subject_type: "account".into(),
        subject_did: "did:plc:jsontestzaaaaaaaaaaaaaaa".into(),
        subject_record_path: String::new(),
        meta,
        created_by: "did:plc:modzaaaaaaaaaaaaaaaaaaaa".into(),
        mod_tool_json: tool,
        ..NewEvent::default()
    }
}

async fn append(pool: &PgPool, e: &NewEvent) -> i64 {
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let a = append_event(&mut tx, e).await.unwrap();
    tx.commit().await.unwrap();
    a.id
}

async fn broken_at(pool: &PgPool) -> Vec<i64> {
    verify(pool)
        .await
        .unwrap()
        .broken
        .into_iter()
        .map(|b| b.id)
        .collect()
}

/// Values with floats, unsorted keys and control characters written live
/// read back from `jsonb` to the same canonical text and verify clean; a
/// float changed in `meta` or in `mod_tool_json` breaks the chain at that
/// row, which the lenient hash would not.
#[crate::testing::cairn_test]
async fn floats_in_meta_and_mod_tool_are_hashed_exactly(pool: PgPool) {
    let hard: Vec<Value> = HARD
        .iter()
        .flat_map(|s| [s.to_string(), format!("-{s}")])
        .map(|t| serde_json::from_str(&t).unwrap())
        .collect();
    let meta: Value = serde_json::from_str(
        r#"{"z": 1, "score": 0.91, "a": [0.910, 2.0, 1e15, -0.0, 1e-7, 1.152921504606847e18,
             9007199254740993], "s": "ctl\u0001 é"}"#,
    )
    .unwrap();
    let mut meta = meta;
    meta["hard"] = Value::Array(hard.clone());
    let tool = json!({"name": "t", "meta": {"score": 0.91, "hard": hard}});
    let id = append(&pool, &account_event(meta.clone(), Some(tool.clone()))).await;
    assert!(broken_at(&pool).await.is_empty());
    let (stored_meta, stored_tool): (Value, Value) =
        sqlx::query_as("SELECT meta, mod_tool_json FROM moderation_event WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(canonical_json(&stored_meta), canonical_json(&meta));
    assert_eq!(canonical_json(&stored_tool), canonical_json(&tool));

    for column in ["meta", "mod_tool_json"] {
        let path = if column == "meta" {
            "{score}"
        } else {
            "{meta,score}"
        };
        sqlx::query(&format!(
            "UPDATE moderation_event SET {column} = jsonb_set({column}, $2::text[], '0.05') WHERE id = $1"
        ))
        .bind(id)
        .bind(path)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(broken_at(&pool).await, [id], "{column}");
        sqlx::query(&format!(
            "UPDATE moderation_event SET {column} = jsonb_set({column}, $2::text[], '0.91') WHERE id = $1"
        ))
        .bind(id)
        .bind(path)
        .execute(&pool)
        .await
        .unwrap();
        assert!(broken_at(&pool).await.is_empty(), "{column} restored");
    }
}

/// An event written before the cutoff existed keeps its lenient hash; the
/// first event write of this binary records the cutoff, one past the
/// highest event id, and is hashed canonically; on an empty log it is 1.
#[crate::testing::cairn_test]
async fn the_cutoff_is_written_by_the_first_event_write(pool: PgPool) {
    // An event as the binary before the cutoff wrote it: hashed leniently,
    // with no cutoff recorded.
    let old = account_event(json!({"score": 0.91}), None);
    let first = append(&pool, &old).await;
    assert_eq!(first, 1);
    let cutoff: Value = sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(META_HASH_CANONICAL_KEY)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cutoff, json!({"event_id": 1}), "an empty log's cutoff is 1");
    let (prev, at): (Vec<u8>, DateTime<Utc>) =
        sqlx::query_as("SELECT prev_hash, created_at FROM moderation_event WHERE id = $1")
            .bind(first)
            .fetch_one(&pool)
            .await
            .unwrap();
    let prev: [u8; 32] = prev.try_into().unwrap();
    let lenient = link_hash(&prev, &event_content(&old, at, false));
    sqlx::query("UPDATE moderation_event SET hash = $2 WHERE id = $1")
        .bind(first)
        .bind(&lenient[..])
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(META_HASH_CANONICAL_KEY)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        broken_at(&pool).await.is_empty(),
        "below a cutoff not yet written"
    );

    let second = append(&pool, &account_event(json!({"score": 0.05}), None)).await;
    let cutoff: Value = sqlx::query_scalar("SELECT value FROM service_state WHERE key = $1")
        .bind(META_HASH_CANONICAL_KEY)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cutoff, json!({"event_id": second}));
    assert!(broken_at(&pool).await.is_empty());
    // The first event is lenient: its float change is hidden by the
    // truncating hash; the second is not.
    sqlx::query("UPDATE moderation_event SET meta = '{\"score\": 0.05}' WHERE id = $1")
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        broken_at(&pool).await.is_empty(),
        "lenient below the cutoff"
    );
    sqlx::query("UPDATE moderation_event SET meta = '{\"score\": 0.91}' WHERE id = $1")
        .bind(second)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(broken_at(&pool).await, [second]);
}
