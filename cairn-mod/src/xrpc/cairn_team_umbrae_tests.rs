//! The PDS-proxied surface and Umbrae labelers, in every build: a member
//! whose only roles are on an Umbrae labeler is a stranger to the role API
//! and the team methods; an Umbrae labeler's roles and work leave every
//! team answer on the primary as it was; and an identity or record version
//! that only an Umbrae labeler's work stored answers as one cairn never
//! stored.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::model::labeler::registry::Kind;
use crate::testing::labelers::{assign, umbrae_labeler};
use crate::testing::{EventFixture, TestSubject, VersionFixture};
use crate::xrpc::tests::env;

const UMBRAE_ID: &str = "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz";
/// A member whose only role is on the Umbrae labeler.
const HIDDEN_ONLY: &str = "did:plc:hiddenonlyzaaaaaaaaaaaaa";
/// A DID cairn has never seen.
const STRANGER: &str = "did:plc:strangerzaaaaaaaaaaaaaaa";
/// A member with roles on the primary and on the Umbrae labeler.
const BOTH: &str = "did:plc:bothrolesxaaaaaaaaaaaaaaa";
const OWNER: &str = "did:plc:wireownerzaaaaaaaaaaaaaa";
const AUTHOR: &str = "did:plc:umbraeauthorzaaaaaaaaaaa";

async fn instance(pool: &PgPool, did: &str, built_in: &str) {
    sqlx::query(
        "UPDATE member SET instance_role_id = (SELECT id FROM role WHERE built_in = $2)
         WHERE did = $1",
    )
    .bind(did)
    .bind(built_in)
    .execute(pool)
    .await
    .unwrap();
}

/// A token from a member whose only role is on an Umbrae labeler gets,
/// from every `tools.cairn.team.*` method, a stranger's answer (`401`);
/// `listRoles` and `listAssignments` do not count or list that member;
/// `updateMember` and the no-role `setAssignment` forms answer for that DID
/// as for a stranger's.
#[crate::testing::cairn_test]
async fn an_umbrae_only_member_is_a_stranger_on_the_wire(pool: PgPool) {
    let e = env(&pool).await;
    let owner = e.member(OWNER, Role::Admin).await;
    instance(&pool, OWNER, "owner").await;
    let t = e
        .member("did:plc:wiretriagezaaaaaaaaaaaaa", Role::Triage)
        .await;
    let (_, roles_before) = e.get(LIST_ROLES, "", Some(&t)).await;
    let (_, assignments_before) = e.get(LIST_ASSIGNMENTS, "", Some(&owner)).await;
    let u = umbrae_labeler(&pool, Kind::LabelsOnly, "hidden", UMBRAE_ID).await;
    assign(&pool, HIDDEN_ONLY, u, "moderator").await;
    let hidden = e.issuer(HIDDEN_ONLY);
    let stranger = e.issuer(STRANGER);
    assert!(
        crate::auth::roles::can_sign_in(&pool, HIDDEN_ONLY)
            .await
            .unwrap()
            == crate::model::labeler::umbrae_gate::SUPPORTED,
        "the UI admits the member only in a build with Umbrae support"
    );
    for (nsid, query) in [
        (LIST_PERMISSIONS, ""),
        (LIST_ROLES, ""),
        (GET_VIEWER, ""),
        (LIST_ASSIGNMENTS, ""),
        (LIST_ASSIGNMENTS, "labeler=did:web:mod.example"),
    ] {
        let a = e.get(nsid, query, Some(&hidden)).await;
        let b = e.get(nsid, query, Some(&stranger)).await;
        assert_eq!(a.0, 401, "{nsid} {}", a.1);
        assert_eq!(a, b, "{nsid}?{query}");
    }
    let body = json!({"member": OWNER, "disabled": true});
    let a = e.post(SET_ASSIGNMENT, &body, Some(&hidden)).await;
    assert_eq!(a.0, 401);
    assert_eq!(a, e.post(SET_ASSIGNMENT, &body, Some(&stranger)).await);
    // Nothing of the Umbrae assignment is counted or listed.
    assert_eq!(e.get(LIST_ROLES, "", Some(&t)).await.1, roles_before);
    let (_, assignments) = e.get(LIST_ASSIGNMENTS, "", Some(&owner)).await;
    assert_eq!(assignments, assignments_before);
    assert!(!assignments.to_string().contains(HIDDEN_ONLY));
    // The not-found paths: the DID is a stranger's.
    let as_for = |did: &str| -> Vec<(&'static str, Value)> {
        vec![
            (
                "tools.ozone.team.updateMember",
                json!({"did": did, "disabled": true}),
            ),
            (
                SET_ASSIGNMENT,
                json!({"member": did, "labeler": "did:web:mod.example", "disabled": true}),
            ),
            (SET_ASSIGNMENT, json!({"member": did, "disabled": true})),
        ]
    };
    let changes_before: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(&pool)
        .await
        .unwrap();
    for ((nsid, h), (_, s)) in as_for(HIDDEN_ONLY).into_iter().zip(as_for(STRANGER)) {
        let a = e.post(nsid, &h, Some(&owner)).await;
        let b = e.post(nsid, &s, Some(&owner)).await;
        assert_eq!(a.0, 400, "{nsid} {h}: {}", a.1);
        assert_eq!(a.1["error"], "MemberNotFound", "{nsid} {h}");
        assert_eq!(a, b, "{nsid} {h}");
    }
    let changes_after: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(changes_after, changes_before, "nothing written");
    let roster: (bool, Option<i64>) =
        sqlx::query_as("SELECT disabled, instance_role_id FROM member WHERE did = $1")
            .bind(HIDDEN_ONLY)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(roster, (false, None));
}

/// For a member with roles on the primary and on an Umbrae labeler, an
/// Umbrae role change and Umbrae-only activity leave the primary's
/// `listMembers`, `updateMember` and `listOnlineMembers` answers unchanged.
#[crate::testing::cairn_test]
async fn umbrae_roles_and_work_leave_the_primarys_member_views(pool: PgPool) {
    let e = env(&pool).await;
    let owner = e.member(OWNER, Role::Admin).await;
    instance(&pool, OWNER, "owner").await;
    e.member(BOTH, Role::Triage).await;
    let u = umbrae_labeler(&pool, Kind::LabelsOnly, "hidden", UMBRAE_ID).await;
    let list = || e.get("tools.ozone.team.listMembers", "", Some(&owner));
    let online = || e.get("tools.ozone.team.listOnlineMembers", "", Some(&owner));
    let (_, members_before) = list().await;
    let (_, online_before) = online().await;
    // An Umbrae role given, then changed, through the service layer.
    for role in ["triage", "moderator"] {
        let mut conn = pool.acquire().await.unwrap();
        let id: i64 = sqlx::query_scalar("SELECT id FROM role WHERE built_in = $1")
            .bind(role)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        let mut tx = crate::model::team::begin(&pool).await.unwrap();
        let r = crate::model::team::set_labeler(
            &mut tx,
            crate::model::team::Actor::Operator,
            BOTH,
            u,
            crate::model::team::LabelerChange {
                role: Some(Some(id)),
                disabled: Some(false),
                create: false,
            },
        )
        .await;
        crate::model::team::finish(tx, r).await.unwrap();
    }
    // Work on the Umbrae labeler only.
    EventFixture::new("modEventLabel", &TestSubject::account(AUTHOR))
        .labeler(u)
        .by(BOTH)
        .insert(&pool)
        .await;
    assert_eq!(list().await.1, members_before);
    assert_eq!(online().await.1, online_before);
    let (s, view) = e
        .post(
            "tools.ozone.team.updateMember",
            &json!({"did": BOTH, "role": "tools.ozone.team.defs#roleTriage"}),
            Some(&owner),
        )
        .await;
    assert_eq!(s, 200, "{view}");
    let before = members_before["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["did"] == BOTH)
        .unwrap()
        .clone();
    assert_eq!(view, before, "no change: the same view");
}

/// `getProfile` of [`AUTHOR`] and `getRecord` of `uri` on the primary.
async fn answers(
    e: &crate::xrpc::tests::Env,
    m: &crate::auth::service::tests::Issuer,
    uri: &str,
) -> ((u16, Value), (u16, Value)) {
    let q: String = url::form_urlencoded::byte_serialize(uri.as_bytes()).collect();
    (
        e.get(
            "app.bsky.actor.getProfile",
            &format!("actor={AUTHOR}"),
            Some(m),
        )
        .await,
        e.get(
            "tools.ozone.moderation.getRecord",
            &format!("uri={q}"),
            Some(m),
        )
        .await,
    )
}

/// An account and a public post that only an Umbrae labeler has acted on
/// answer `getProfile` and `getRecord` on the primary's origin as subjects
/// cairn never stored.
#[crate::testing::cairn_test]
async fn umbrae_work_changes_no_stored_answer_on_the_primary(pool: PgPool) {
    let e = env(&pool).await;
    let m = e
        .member("did:plc:wiremoderatorzaaaaaaaaaa", Role::Moderator)
        .await;
    let u = umbrae_labeler(&pool, Kind::Moderation, "hidden", UMBRAE_ID).await;
    let post = TestSubject::public_post(AUTHOR, "3kumbraepost");
    let uri = post.uri().unwrap();
    let ask = || answers(&e, &m, &uri);
    let never = ask().await;
    sqlx::query(
        "INSERT INTO stored_did_document (did, document, handle, resolved_at)
         VALUES ($1, $2, 'author.example', clock_timestamp())",
    )
    .bind(AUTHOR)
    .bind(json!({"id": AUTHOR}))
    .execute(&pool)
    .await
    .unwrap();
    let block = crate::model::record::encode_block(
        &crate::model::record::value_from_json(&json!({
            "$type": "app.bsky.feed.post",
            "text": "a public post",
            "createdAt": "2026-11-01T00:00:00.000Z"
        }))
        .unwrap(),
    )
    .unwrap();
    let cid = crate::model::cid::RecordCid::of_block(&block).canonical();
    VersionFixture::new(&post, &cid)
        .value(block)
        .from_pds()
        .insert(&pool)
        .await;
    EventFixture::new("modEventLabel", &post)
        .labeler(u)
        .insert(&pool)
        .await;
    EventFixture::new("modEventLabel", &TestSubject::account(AUTHOR))
        .labeler(u)
        .insert(&pool)
        .await;
    assert_eq!(ask().await, never);
    assert_eq!(never.0.0, 400, "{}", never.0.1);
    // Once the primary acts on the record, it is the primary's to answer.
    EventFixture::new("modEventComment", &post)
        .insert(&pool)
        .await;
    let (_, record) = ask().await;
    assert_eq!(record.0, 200, "{}", record.1);
}
