use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::auth::service::tests::Issuer;
use crate::xrpc::tests::{Env, KRYPHOCRON_DID, env};

const PUBLIC_DID: &str = "did:web:mod.example";
const MARKER: &str = "MARKERq7z";

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM safelink_rule), (SELECT count(*) FROM safelink_event)",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

fn add_body(url: &str) -> Value {
    json!({"url": url, "pattern": "domain", "action": "block", "reason": "spam"})
}

/// A raw `POST` with `who`'s token for `nsid`, `aud` as given.
async fn raw(e: &Env, nsid: &str, body: Vec<u8>, who: &Issuer, aud: &str) -> (u16, Value) {
    let token = who.token(|_, c| {
        c.lxm = nsid.into();
        c.aud = aud.into();
    });
    let resp = reqwest::Client::new()
        .post(e.url(&format!("/xrpc/{nsid}")))
        .header("content-type", "application/json")
        .bearer_auth(token)
        .body(body)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

/// Each moderation labeler's origin has its own
/// rules and audit log: the same URL is a rule in each, an update or removal
/// on one leaves the other's, and each `queryEvents` lists its own events.
#[crate::testing::cairn_test]
async fn each_labeler_has_its_own_rules_and_events(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:mzaaaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let l2 = e.second_labeler().await;
    let (s, b) = e.post(ADD_RULE, &add_body("a.example"), Some(&m)).await;
    assert_eq!(s, 200, "{b}");
    let (s, b) = l2.post(ADD_RULE, &add_body("a.example"), Some(&m)).await;
    assert_eq!((s, b["eventType"].as_str()), (200, Some("addRule")), "{b}");
    assert_eq!(counts(&pool).await, (2, 2));
    let remove = json!({"url": "a.example", "pattern": "domain"});
    let (s, _) = l2.post(REMOVE_RULE, &remove, Some(&m)).await;
    assert_eq!(s, 200);
    let (s, b) = l2.post(REMOVE_RULE, &remove, Some(&m)).await;
    assert_eq!((s, b["error"].as_str()), (400, Some("RuleNotFound")));
    let rules = |v: &Value| v["rules"].as_array().unwrap().len();
    let (_, v) = e.post(QUERY_RULES, &json!({}), Some(&m)).await;
    assert_eq!(rules(&v), 1, "the primary's rule stands: {v}");
    let (_, v) = l2.post(QUERY_RULES, &json!({}), Some(&m)).await;
    assert_eq!(rules(&v), 0, "{v}");
    let types = |v: &Value| -> Vec<String> {
        v["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["eventType"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, v) = e.post(QUERY_EVENTS, &json!({}), Some(&m)).await;
    assert_eq!(types(&v), ["addRule"]);
    let (_, v) = l2.post(QUERY_EVENTS, &json!({}), Some(&m)).await;
    assert_eq!(types(&v), ["removeRule", "addRule"]);
}

/// Who can read and write, over HTTP.
#[crate::testing::cairn_test]
async fn who_can_read_and_write(pool: PgPool) {
    let e = env(&pool).await;
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let moderator = e
        .member("did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let (s, _) = e
        .post(ADD_RULE, &add_body("a.example"), Some(&moderator))
        .await;
    assert_eq!(s, 200);
    let before = counts(&pool).await;

    for nsid in METHODS {
        let (s, b) = e.post(nsid, &json!({}), Some(&stranger)).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (401, Some("AuthenticationRequired")),
            "{nsid}"
        );
        let (s, _) = e.post(nsid, &json!({}), None).await;
        assert_eq!(s, 401, "{nsid} with no token");
    }
    for nsid in [QUERY_RULES, QUERY_EVENTS] {
        let (s, _) = e.post(nsid, &json!({}), Some(&triage)).await;
        assert_eq!(s, 200, "{nsid}");
    }
    let long = format!("https://a.example/{}", "x".repeat(2000));
    let writes = [
        (
            ADD_RULE,
            add_body("b.example"),
            "Must be a moderator to add URL rules",
        ),
        (
            ADD_RULE,
            json!({"url": "b", "pattern": "glob", "action": "block", "reason": "spam"}),
            "Must be a moderator to add URL rules",
        ),
        (
            ADD_RULE,
            json!({"url": long, "pattern": "url", "action": "block", "reason": "spam"}),
            "Must be a moderator to add URL rules",
        ),
        (
            UPDATE_RULE,
            json!({"url": "a.example", "pattern": "domain", "action": "warn", "reason": "spam"}),
            "Must be a moderator to update URL rules",
        ),
        (
            REMOVE_RULE,
            json!({"url": "a.example", "pattern": "domain"}),
            "Must be a moderator to remove URL rules",
        ),
        (
            SYNC_SOURCE,
            json!({"source": "ozone/default", "rules": []}),
            "Must be a moderator to sync URL rules",
        ),
    ];
    for (nsid, body, msg) in writes {
        let (s, b) = e.post(nsid, &body, Some(&triage)).await;
        assert_eq!(
            (s, b["error"].as_str(), b["message"].as_str()),
            (401, Some("AuthenticationRequired"), Some(msg)),
            "{nsid} {body}"
        );
    }
    assert_eq!(
        counts(&pool).await,
        before,
        "no triage write wrote anything"
    );

    // The lexicon's bounds come before the role check.
    let (s, b) = e
        .post(
            ADD_RULE,
            &json!({"url": "b", "pattern": "glob", "action": "x", "reason": "y",
                    "source": "s".repeat(129)}),
            Some(&triage),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("InvalidRequest")));
    let (s, _) = e
        .post(QUERY_RULES, &json!({"limit": 0}), Some(&triage))
        .await;
    assert_eq!(s, 400);
    let (s, _) = e
        .post(QUERY_EVENTS, &json!({"limit": 101}), Some(&triage))
        .await;
    assert_eq!(s, 400);

    // No safelink call reached any upstream: the only requests the stub saw
    // are the issuers' DID documents, read by the JWT check.
    for r in e.plc.requests() {
        assert!(r.path.starts_with("/did:"), "{}", r.path);
    }
}

#[crate::testing::cairn_test]
async fn the_public_labelers_did_is_the_audience(pool: PgPool) {
    let e = env(&pool).await;
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    for aud in [
        PUBLIC_DID.to_owned(),
        format!("{PUBLIC_DID}#atproto_labeler"),
    ] {
        let (s, _) = raw(&e, QUERY_EVENTS, b"{}".to_vec(), &triage, &aud).await;
        assert_eq!(s, 200, "{aud}");
    }
    for aud in [
        KRYPHOCRON_DID.to_owned(),
        format!("{KRYPHOCRON_DID}#atproto_labeler"),
    ] {
        let (s, _) = raw(&e, QUERY_EVENTS, b"{}".to_vec(), &triage, &aud).await;
        assert_eq!(s, 401, "{aud}");
    }
}

#[crate::testing::cairn_test]
async fn a_round_trip_in_the_lexicon_shapes(pool: PgPool) {
    let e = env(&pool).await;
    let moderator = e
        .member("did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    let (s, ev) = e
        .post(
            ADD_RULE,
            &json!({"url": "https://a.example/P?q=1", "pattern": "url", "action": "warn",
                    "reason": "phishing", "comment": "c", "createdBy": "did:plc:otherzaaaaaaaaaaaaaaaaaa"}),
            Some(&moderator),
        )
        .await;
    assert_eq!(s, 200, "{ev}");
    let mut keys: Vec<&str> = ev.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "action",
            "comment",
            "createdAt",
            "createdBy",
            "eventType",
            "id",
            "pattern",
            "reason",
            "source",
            "url"
        ]
    );
    assert!(ev["id"].is_i64());
    assert_eq!(ev["eventType"], "addRule");
    assert_eq!(
        ev["createdBy"], "did:plc:modzaaaaaaaaaaaaaaaaaaaa",
        "createdBy input is ignored"
    );
    assert_eq!(ev["source"], "ozone/default");
    assert_eq!(ev["url"], "https://a.example/P?q=1", "stored as sent");
    let at = ev["createdAt"].as_str().unwrap();
    assert_eq!(at.len(), 24, "{at}");
    assert!(at.ends_with('Z'));

    let (s, b) = e.post(QUERY_RULES, &json!({}), Some(&moderator)).await;
    assert_eq!(s, 200);
    let rule = &b["rules"][0];
    assert!(rule.get("id").is_none(), "the internal id is not served");
    assert_eq!(rule["updatedAt"], rule["createdAt"]);
    assert!(b["cursor"].is_string());

    let (s, b) = e
        .post(
            UPDATE_RULE,
            &json!({"url": "https://a.example/P?q=1", "pattern": "url", "action": "block",
                    "reason": "spam"}),
            Some(&moderator),
        )
        .await;
    assert_eq!((s, b["eventType"].as_str()), (200, Some("updateRule")));
    assert!(b.get("comment").is_none());

    let (s, b) = e
        .post(
            SYNC_SOURCE,
            &json!({"source": "feedA", "rules": [
                {"url": "f.example", "pattern": "domain", "action": "block", "reason": "spam"}]}),
            Some(&moderator),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(
        b,
        json!({"added": 1, "updated": 0, "removed": 0, "events": 1})
    );

    let (s, b) = e
        .post(
            REMOVE_RULE,
            &json!({"url": "f.example", "pattern": "domain"}),
            Some(&moderator),
        )
        .await;
    assert_eq!((s, b["error"].as_str()), (400, Some("RuleNotFound")));
    let (s, b) = e
        .post(
            REMOVE_RULE,
            &json!({"url": "f.example", "pattern": "domain", "source": "feedA"}),
            Some(&moderator),
        )
        .await;
    assert_eq!((s, b["eventType"].as_str()), (200, Some("removeRule")));

    let (s, b) = e
        .post(
            QUERY_EVENTS,
            &json!({"cursor": "", "sortDirection": "asc", "limit": 100}),
            Some(&moderator),
        )
        .await;
    assert_eq!(s, 200);
    let types: Vec<&str> = b["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["addRule", "updateRule", "addRule", "removeRule"]);
    let last = b["events"][3]["id"].as_i64().unwrap();
    assert_eq!(b["cursor"], last.to_string());
    let (s, b) = e
        .post(
            QUERY_EVENTS,
            &json!({"cursor": last.to_string(), "sortDirection": "asc"}),
            Some(&moderator),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(b, json!({"events": []}), "an empty page has no cursor");
    let (s, _) = e
        .post(QUERY_EVENTS, &json!({"cursor": "abc"}), Some(&moderator))
        .await;
    assert_eq!(s, 400);
    let (s, b) = e
        .post(
            ADD_RULE,
            &json!({"url": "x", "pattern": "domain", "action": "block", "reason": "spam",
                    "createdBy": "not a did"}),
            Some(&moderator),
        )
        .await;
    assert_eq!(s, 400, "{b}");
}

#[crate::testing::cairn_test]
async fn body_limits(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    // A JSON object of exactly `len` bytes; the padding is an unknown field.
    let sized = |prefix: &str, len: usize| {
        let head = format!("{{{prefix}\"pad\":\"");
        let pad = len - head.len() - 2;
        let mut s = head;
        s.push_str(&"x".repeat(pad));
        s.push_str("\"}");
        assert_eq!(s.len(), len);
        s.into_bytes()
    };
    let add = r#""url":"a.example","pattern":"domain","action":"block","reason":"spam","#;
    let (s, _) = raw(&e, ADD_RULE, sized(add, 100 * 1024), &m, PUBLIC_DID).await;
    assert_eq!(s, 200);
    let (s, b) = raw(&e, ADD_RULE, sized(add, 100 * 1024 + 1), &m, PUBLIC_DID).await;
    assert_eq!((s, b["error"].as_str()), (413, Some("PayloadTooLarge")));
    let sync = r#""source":"feedA","rules":[],"#;
    let (s, _) = raw(
        &e,
        SYNC_SOURCE,
        sized(sync, 5 * 1024 * 1024),
        &m,
        PUBLIC_DID,
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = raw(
        &e,
        SYNC_SOURCE,
        sized(sync, 5 * 1024 * 1024 + 1),
        &m,
        PUBLIC_DID,
    )
    .await;
    assert_eq!(s, 413);
    assert_eq!(counts(&pool).await, (1, 1));
}

#[crate::testing::cairn_test]
async fn malformed_bodies_never_quote_the_value(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:modzaaaaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await;
    for (nsid, body) in [
        (
            ADD_RULE,
            json!({"url": {"m": MARKER}, "pattern": "domain", "action": "block", "reason": "spam"}),
        ),
        (
            ADD_RULE,
            json!({"url": [MARKER], "pattern": "domain", "action": "block", "reason": "spam"}),
        ),
        (
            ADD_RULE,
            json!({"url": format!("{MARKER}.example"), "pattern": [MARKER], "action": "block", "reason": "spam"}),
        ),
        (
            REMOVE_RULE,
            json!({"url": MARKER, "pattern": "domain", "comment": 7}),
        ),
        (
            SYNC_SOURCE,
            json!({"source": 5, "rules": [{"url": MARKER}]}),
        ),
        (
            SYNC_SOURCE,
            json!({"source": "f", "rules": [{"url": [MARKER], "pattern": "url", "action": "block", "reason": "spam"}]}),
        ),
        (QUERY_RULES, json!({"urls": MARKER})),
        (QUERY_EVENTS, json!({"patternType": [MARKER]})),
    ] {
        let (s, b) = e.post(nsid, &body, Some(&m)).await;
        assert_eq!(
            (s, b["error"].as_str()),
            (400, Some("InvalidRequest")),
            "{body}"
        );
        assert!(!b.to_string().contains(MARKER), "{b}");
        assert!(b["message"].as_str().unwrap().starts_with("Input"), "{b}");
    }
    assert_eq!(counts(&pool).await, (0, 0));
}
