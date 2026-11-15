//! The inbox with several moderation labelers: the primary's origin
//! aggregates the caller's items from every
//! moderation labeler, each naming its labeler's public DID; another
//! labeler's origin lists its own; per-item calls and `getAccountStatus`
//! answer for the origin's labeler; the taken-down screen's appeal on the
//! primary's origin is filed in every labeler whose takedown is in force.

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::appeal::{AppealRoute, appeal_as};
use super::tests::{AUTHOR, MOD, post, write};
use super::*;
use crate::auth::roles::Role;
use crate::config::Mode;
use crate::intake::tests::{FakeIntake, intake, scoped};
use crate::model::events::{Event, EventType};
use crate::model::inbox::inbox_appeal::NSID;
use crate::model::labeler::PRIMARY;
use crate::model::subject::Subject;
use crate::testing::labelers::L2_DID;
use crate::xrpc::tests::env;

const P_DID: &str = "did:web:mod.example";
const REPORTER: &str = "did:plc:inboxreporterzaaaaaaaaaa";

/// A takedown of `subject` by labeler `labeler`, through the event path.
async fn take_down_in(pool: &PgPool, labeler: i64, subject: Subject) -> i64 {
    let mut ev = Event::new(EventType::Takedown, subject.clone(), MOD);
    if subject.is_record() {
        ev.subject_cid = Some("bafyreicid".into());
    }
    ev.labeler_id = labeler;
    write(pool, &ev).await
}

/// Each listed item's subject (its URI or DID) and `src`.
fn items(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let subject = &s["subject"];
            let key = subject["uri"]
                .as_str()
                .or(subject["did"].as_str())
                .unwrap_or_default();
            (
                key.to_owned(),
                s["src"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// An author actioned by the primary and by L2 sees both items
/// from the primary's `listActionedSubjects`, each naming its labeler, on
/// one cursor over the merged stream; L2's origin lists L2's only;
/// `getActionedSubject` on L2 answers L2; a member's preview on the primary
/// reads the primary's only; notifications and unread counts follow.
#[crate::testing::cairn_test]
async fn the_primary_origin_aggregates_every_labelers_items(pool: PgPool) {
    let e = env(&pool).await;
    let l2 = e.second_labeler().await;
    let id2 = l2.state.origin.labeler_id;
    take_down_in(&pool, PRIMARY, post(1)).await;
    take_down_in(&pool, id2, post(2)).await;
    let (p1, p2) = (post(1).uri().unwrap(), post(2).uri().unwrap());
    let author = e.issuer(AUTHOR);

    let (status, v) = e.get(LIST_ACTIONED_SUBJECTS, "", Some(&author)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        items(&v["subjects"]),
        [
            (p2.clone(), L2_DID.to_owned()),
            (p1.clone(), P_DID.to_owned())
        ],
        "newest first, each naming its labeler"
    );
    let (_, v) = l2.get(LIST_ACTIONED_SUBJECTS, "", Some(&author)).await;
    assert_eq!(items(&v["subjects"]), [(p2.clone(), L2_DID.to_owned())]);

    // One cursor over the merged stream: no repeat, no gap.
    let (_, a) = e
        .get(LIST_ACTIONED_SUBJECTS, "limit=1", Some(&author))
        .await;
    assert_eq!(items(&a["subjects"]), [(p2.clone(), L2_DID.to_owned())]);
    let cursor = a["cursor"].as_str().unwrap();
    assert!(cursor.ends_with(&format!("::{id2}")), "{cursor}");
    let (_, b) = e
        .get(
            LIST_ACTIONED_SUBJECTS,
            &format!("limit=1&cursor={}", enc(cursor)),
            Some(&author),
        )
        .await;
    assert_eq!(items(&b["subjects"]), [(p1.clone(), P_DID.to_owned())]);
    assert!(b.get("cursor").is_none());

    // Per-item calls answer for the origin's labeler.
    let q = |uri: &str| format!("subject={}", enc(uri));
    let (status, v) = l2.get(GET_ACTIONED_SUBJECT, &q(&p2), Some(&author)).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["src"], L2_DID);
    assert_eq!(v["actions"][0]["type"], "contentRemoved");
    let (status, v) = l2.get(GET_ACTIONED_SUBJECT, &q(&p1), Some(&author)).await;
    assert_eq!((status, v["error"].as_str()), (400, Some("NotFound")));
    let (status, v) = e.get(GET_ACTIONED_SUBJECT, &q(&p2), Some(&author)).await;
    assert_eq!((status, v["error"].as_str()), (400, Some("NotFound")));
    let (status, v) = e.get(GET_ACTIONED_SUBJECT, &q(&p1), Some(&author)).await;
    assert_eq!((status, v["src"].as_str()), (200, Some(P_DID)));

    // Each takedown's notification is in its own labeler.
    let (_, n) = e.get(LIST_NOTIFICATIONS, "", Some(&author)).await;
    assert_eq!(n["notifications"].as_array().map(Vec::len), Some(2));
    let (_, n) = l2.get(LIST_NOTIFICATIONS, "", Some(&author)).await;
    assert_eq!(n["notifications"].as_array().map(Vec::len), Some(1));
    let (_, c) = e.get(GET_UNREAD_COUNT, "", Some(&author)).await;
    assert_eq!(c["unreadCounts"]["subjects"], 2);
    let (_, c) = l2.get(GET_UNREAD_COUNT, "", Some(&author)).await;
    assert_eq!(c["unreadCounts"]["subjects"], 1);

    // A member's preview on the primary's origin reads the primary's only.
    let triage = e
        .member("did:plc:triagezaaaaaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (_, v) = e
        .get(
            LIST_ACTIONED_SUBJECTS,
            &format!("did={AUTHOR}"),
            Some(&triage),
        )
        .await;
    assert_eq!(items(&v["subjects"]), [(p1, P_DID.to_owned())]);
}

/// `getAccountStatus` answers for the origin's labeler (one
/// standing per labeler).
#[crate::testing::cairn_test]
async fn account_status_is_the_origins_labelers(pool: PgPool) {
    let e = env(&pool).await;
    let l2 = e.second_labeler().await;
    take_down_in(
        &pool,
        l2.state.origin.labeler_id,
        Subject::account(AUTHOR).unwrap(),
    )
    .await;
    let author = e.issuer(AUTHOR);
    let (_, v) = e.get(GET_ACCOUNT_STATUS, "", Some(&author)).await;
    assert_eq!(
        (v["src"].as_str(), v["standing"].as_str()),
        (Some(P_DID), Some("good"))
    );
    let (_, v) = l2.get(GET_ACCOUNT_STATUS, "", Some(&author)).await;
    assert_eq!(
        (v["src"].as_str(), v["standing"].as_str()),
        (Some(L2_DID), Some("atRisk"))
    );
}

/// The reporter's `listReports` on the primary's origin lists the
/// reports filed with every labeler, each naming its labeler; `getReport`
/// answers for the origin's labeler only.
#[crate::testing::cairn_test]
async fn reporter_reports_aggregate_on_the_primary(pool: PgPool) {
    let e = env(&pool).await;
    let l2 = e.second_labeler().await;
    let id2 = l2.state.origin.labeler_id;
    for (labeler, n) in [(PRIMARY, 3), (id2, 4)] {
        let mut ev = Event::new(EventType::Report, post(n), REPORTER);
        ev.report_type = Some("com.atproto.moderation.defs#reasonSpam".into());
        ev.subject_cid = Some(format!("bafyreipost{n}"));
        ev.labeler_id = labeler;
        write(&pool, &ev).await;
    }
    crate::model::reports::router::run_batch(&pool, P_DID)
        .await
        .unwrap();
    let ids: Vec<(i64, i64)> = sqlx::query_as("SELECT labeler_id, id FROM report ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids.iter().map(|r| r.0).collect::<Vec<_>>(), [PRIMARY, id2]);
    let reporter = e.issuer(REPORTER);
    let (_, v) = e.get(LIST_REPORTS, "", Some(&reporter)).await;
    let srcs: Vec<(i64, String)> = v["reports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["id"].as_i64().unwrap(),
                r["src"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        srcs,
        [(ids[1].1, L2_DID.to_owned()), (ids[0].1, P_DID.to_owned())]
    );
    let (_, v) = l2.get(LIST_REPORTS, "", Some(&reporter)).await;
    assert_eq!(v["reports"].as_array().map(Vec::len), Some(1));
    let (status, v) = e
        .get(GET_REPORT, &format!("id={}", ids[1].1), Some(&reporter))
        .await;
    assert_eq!((status, v["error"].as_str()), (400, Some("NotFound")));
    let (status, v) = l2
        .get(GET_REPORT, &format!("id={}", ids[1].1), Some(&reporter))
        .await;
    assert_eq!((status, v["report"]["src"].as_str()), (200, Some(L2_DID)));
}

fn route(
    app: &crate::xrpc::AppState,
    pool: &PgPool,
) -> AppealRoute<
    crate::intake::tests::E1,
    crate::intake::tests::Index,
    crate::intake::tests::Records,
    crate::intake::tests::Appview,
    crate::intake::tests::Resolver,
> {
    let i: FakeIntake = intake(pool, scoped(Mode::Community));
    AppealRoute {
        app: app.clone(),
        intake: Arc::new(i),
    }
}

fn takedown_appeal(did: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": did},
        "action": {"$type": format!("{NSID}#takedownRef")},
    }))
    .unwrap()
}

/// Each appeal report: (labeler, the subject DID).
async fn appeals(pool: &PgPool) -> Vec<(i64, String)> {
    sqlx::query_as(
        "SELECT r.labeler_id, r.did FROM report r JOIN moderation_event e ON e.id = r.event_id
         WHERE r.report_type = 'tools.ozone.report.defs#reasonAppeal'
           AND e.labeler_id = r.labeler_id
         ORDER BY r.labeler_id, r.did",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The taken-down screen's appeal (an account `takedownRef`)
/// on the primary's origin for an L2-only takedown is filed in L2, and
/// with both labelers' takedowns in force in both, each its own report
/// event; on L2's origin an appeal is filed in L2 only.
#[crate::testing::cairn_test]
async fn the_taken_down_screens_appeal_is_filed_where_the_takedown_is(pool: PgPool) {
    let e = env(&pool).await;
    let l2 = e.second_labeler().await;
    let id2 = l2.state.origin.labeler_id;
    let primary = route(&e.state, &pool);
    let on_l2 = route(&l2.state, &pool);

    // L2 only: filed in L2, nothing in the primary.
    take_down_in(&pool, id2, Subject::account(AUTHOR).unwrap()).await;
    let v = appeal_as(&primary, AUTHOR, false, &takedown_appeal(AUTHOR))
        .await
        .unwrap();
    assert_eq!(v["src"], L2_DID);
    assert_eq!(v["appeal"]["state"], "pending");
    assert_eq!(appeals(&pool).await, [(id2, AUTHOR.to_owned())]);

    // Both labelers' takedowns in force: filed in both.
    let other = "did:plc:inboxauthortwozaaaaaaaaa";
    take_down_in(&pool, PRIMARY, Subject::account(other).unwrap()).await;
    take_down_in(&pool, id2, Subject::account(other).unwrap()).await;
    let v = appeal_as(&primary, other, false, &takedown_appeal(other))
        .await
        .unwrap();
    assert_eq!(v["src"], P_DID, "the answer is the first filing's");
    assert_eq!(
        appeals(&pool).await,
        [
            (PRIMARY, other.to_owned()),
            (id2, other.to_owned()),
            (id2, AUTHOR.to_owned()),
        ]
    );

    // On L2's origin, filed in L2 only: the primary's takedown of a third
    // account is not L2's to take an appeal for.
    let third = "did:plc:inboxauthorthreezaaaaaaa";
    take_down_in(&pool, PRIMARY, Subject::account(third).unwrap()).await;
    let err = appeal_as(&on_l2, third, false, &takedown_appeal(third))
        .await
        .unwrap_err();
    assert_eq!(err.body().error, "NotAppealable");
    assert!(!appeals(&pool).await.iter().any(|(_, d)| d == third));
}
