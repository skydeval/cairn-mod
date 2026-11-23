//! Age assurance through `emitEvent` and the reads: who may write each
//! type, the fold's precedence, `privacy.view` on the attempt's IPs and
//! user agents, `ageAssuranceState` on `queryEvents` and `queryStatuses`,
//! and the purge's wire omission and timeline.

use super::*;
use crate::xrpc::moderation::{GET_EVENT, QUERY_EVENTS, QUERY_STATUSES};
use crate::xrpc::report::stats::GET_ACCOUNT_TIMELINE;

const IP: &str = "192.0.2.77";

fn attempt(status: &str, id: &str) -> Value {
    event(
        "ageAssuranceEvent",
        json!({"status": status, "createdAt": "2026-11-01T10:00:00.000Z", "attemptId": id,
               "access": "full", "initIp": IP, "initUa": "UA-INIT", "countryCode": "GB"}),
    )
}

fn overrides(status: &str) -> Value {
    event(
        "ageAssuranceOverrideEvent",
        json!({"status": status, "access": "safe", "comment": "checked by hand"}),
    )
}

fn purge() -> Value {
    event(
        "ageAssurancePurgeEvent",
        json!({"comment": "the account asked"}),
    )
}

async fn state(e: &crate::xrpc::tests::Env, who: &Issuer) -> (String, Value) {
    let (s, v) = e
        .get(QUERY_STATUSES, &format!("subject={AUTHOR}"), Some(who))
        .await;
    assert_eq!(s, 200, "{v}");
    let st = &v["subjectStatuses"][0];
    (
        st["ageAssuranceState"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        st["ageAssuranceUpdatedBy"].clone(),
    )
}

async fn ids(e: &crate::xrpc::tests::Env, who: &Issuer, q: &str) -> Vec<i64> {
    let (s, v) = e.get(QUERY_EVENTS, q, Some(who)).await;
    assert_eq!(s, 200, "{v}");
    let mut out: Vec<i64> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ev| ev["id"].as_i64().unwrap())
        .collect();
    out.sort_unstable();
    out
}

/// The three types end to end: the user flow's attempt (triage+), the
/// override and purge (moderator+, triage refused `401`), an account
/// subject only; Ozone's precedence; the attempt's IPs and user agents
/// served to `privacy.view` alone; `ageAssuranceState` over the detail row
/// and `meta`; a purged attempt gone from `queryEvents`, `getEvent` and the
/// timeline, the override and purge kept.
#[crate::testing::cairn_test]
async fn age_assurance_is_ozones(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let m = e.member(MODERATOR, Role::Moderator).await;

    // Not on a record.
    let post = record(&pub_uri(), &cid_of(&json!({"text": "x"})));
    let err = emit(&r, &t, &body(attempt("assured", "a0"), post))
        .await
        .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));
    assert_eq!(err.body().message.as_deref(), Some("Invalid subject type"));
    // A required field missing.
    let err = emit(
        &r,
        &t,
        &body(
            event("ageAssuranceEvent", json!({"status": "assured"})),
            account(AUTHOR),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));
    // Triage may not override or purge.
    for b in [overrides("blocked"), purge()] {
        let err = emit(&r, &t, &body(b, account(AUTHOR))).await.unwrap_err();
        assert_eq!(status_of(&err), (401, "AuthenticationRequired".into()));
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );

    // The first attempt, later purged. Its answer to triage hides the IP.
    let first = ok(&r, &t, &body(attempt("assured", "a1"), account(AUTHOR))).await;
    assert_eq!(first["event"]["status"], "assured");
    assert_eq!(first["event"]["attemptId"], "a1");
    assert!(first["event"].get("initIp").is_none(), "{first}");
    assert!(first["event"].get("countryCode").is_none(), "not stored");
    let first = first["id"].as_i64().unwrap();
    let (s, v) = e.get(GET_EVENT, &format!("id={first}"), Some(&m)).await;
    assert_eq!(s, 200);
    assert_eq!(v["event"]["initIp"], IP, "a moderator holds privacy.view");
    let (_, v) = e.get(GET_EVENT, &format!("id={first}"), Some(&t)).await;
    assert!(v["event"].get("initIp").is_none() && v["event"].get("initUa").is_none());
    assert_eq!(v["event"]["access"], "full");
    assert_eq!(state(&e, &t).await, ("assured".into(), json!("user")));

    let purged = ok(&r, &m, &body(purge(), account(AUTHOR))).await;
    let purged = purged["id"].as_i64().unwrap();
    assert_eq!(state(&e, &t).await, ("unknown".into(), Value::Null));
    let (s, v) = e.get(GET_EVENT, &format!("id={first}"), Some(&m)).await;
    assert_eq!(
        (s, v["message"].clone()),
        (400, json!("Moderation event not found"))
    );

    // A new attempt, an admin's state it cannot change, then a reset.
    let second = ok(&r, &t, &body(attempt("assured", "a2"), account(AUTHOR))).await;
    let second = second["id"].as_i64().unwrap();
    let over = ok(&r, &m, &body(overrides("assured"), account(AUTHOR))).await;
    assert_eq!(over["event"]["status"], "assured");
    assert_eq!(over["event"]["access"], "safe");
    let over = over["id"].as_i64().unwrap();
    let blocked = ok(&r, &m, &body(overrides("blocked"), account(AUTHOR))).await;
    let blocked = blocked["id"].as_i64().unwrap();
    ok(&r, &t, &body(attempt("pending", "a3"), account(AUTHOR))).await;
    assert_eq!(state(&e, &t).await, ("blocked".into(), json!("admin")));

    // `ageAssuranceState`: the unpurged attempt and the override, not the
    // purged attempt; nothing for a state no event names.
    let q = |s: &str| format!("subject={AUTHOR}&ageAssuranceState={s}");
    assert_eq!(ids(&e, &t, &q("assured")).await, [second, over]);
    assert_eq!(ids(&e, &t, &q("blocked")).await, [blocked]);
    assert!(ids(&e, &t, &q("reset")).await.is_empty());
    let all = ids(&e, &t, &format!("subject={AUTHOR}")).await;
    assert!(!all.contains(&first) && all.contains(&purged), "{all:?}");
    // `queryStatuses`' filter.
    let (_, v) = e
        .get(QUERY_STATUSES, "ageAssuranceState=blocked", Some(&t))
        .await;
    assert_eq!(v["subjectStatuses"].as_array().unwrap().len(), 1, "{v}");
    let (_, v) = e
        .get(QUERY_STATUSES, "ageAssuranceState=assured", Some(&t))
        .await;
    assert!(v["subjectStatuses"].as_array().unwrap().is_empty(), "{v}");

    ok(&r, &m, &body(overrides("reset"), account(AUTHOR))).await;
    ok(&r, &t, &body(attempt("pending", "a4"), account(AUTHOR))).await;
    assert_eq!(state(&e, &t).await, ("pending".into(), json!("user")));

    // The timeline counts no purged attempt.
    let (s, v) = e
        .get(GET_ACCOUNT_TIMELINE, &format!("did={AUTHOR}"), Some(&m))
        .await;
    assert_eq!(s, 200, "{v}");
    let mut counts = std::collections::BTreeMap::new();
    for day in v["timeline"].as_array().unwrap() {
        for s in day["summary"].as_array().unwrap() {
            *counts
                .entry(s["eventType"].as_str().unwrap().to_owned())
                .or_insert(0) += s["count"].as_i64().unwrap();
        }
    }
    assert_eq!(counts[&ty("ageAssuranceEvent")], 3, "{v}");
    assert_eq!(counts[&ty("ageAssuranceOverrideEvent")], 3, "{v}");
    assert_eq!(counts[&ty("ageAssurancePurgeEvent")], 1, "{v}");
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}
