//! The Activity screen: a comment written from a client is listed and
//! marked so, reports are left out, `?before=` pages back; a member with no
//! role on a labeler, or on its Umbrae layer, sees none of its rows.

use sqlx::PgPool;

use super::reports_tests::{TRIAGE, env, signed_in_as};
use crate::auth::roles::Role;
use crate::model::events::{Event, EventType, write_event};
use crate::model::subject::Subject;
use crate::testing::fixtures::{ReportFixture, TestSubject};

const AUTHOR: &str = "did:plc:activityauthorzaaaaaaaaa";
const MOD: &str = "did:plc:activitymodzaaaaaaaaaaaa";

/// A comment on `AUTHOR`'s account on labeler `labeler`, marked from a
/// client when `client`; its id.
async fn comment(pool: &PgPool, labeler: i64, text: &str, client: bool) -> i64 {
    let mut ev = Event::new(EventType::Comment, Subject::account(AUTHOR).unwrap(), MOD);
    ev.comment = Some(text.to_owned());
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    let id = write_event(&mut tx, &ev).await.unwrap().event_id;
    tx.commit().await.unwrap();
    sqlx::query(
        "UPDATE moderation_event SET labeler_id = $2,
                from_client = CASE WHEN $3 THEN true END
         WHERE id = $1",
    )
    .bind(id)
    .bind(labeler)
    .bind(client)
    .execute(pool)
    .await
    .unwrap();
    id
}

#[crate::testing::cairn_test]
async fn a_client_comment_is_listed_and_marked(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (_, report) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    let panel = comment(&pool, 1, "ACTIVITY-PANEL-NOTE", false).await;
    let client = comment(&pool, 1, "ACTIVITY-CLIENT-NOTE", true).await;
    let (status, html) = e.get("/ui/activity", &t).await;
    assert_eq!(status, 200, "{html}");
    let menu = "href=\"/ui/activity\" aria-current=\"page\"";
    assert!(html.contains(menu), "{html}");
    for id in [client, panel] {
        assert!(html.contains(&format!("data-event=\"{id}\"")), "{html}");
    }
    assert!(
        !html.contains(&format!("data-event=\"{report}\"")),
        "{html}"
    );
    // Newest first; only the client's comment is marked.
    let at = |s: &str| html.find(s).unwrap();
    let (newer, older) = (at("ACTIVITY-CLIENT-NOTE"), at("ACTIVITY-PANEL-NOTE"));
    assert!(newer < older, "{html}");
    let marks = html.matches("chip client\">from a client<").count();
    assert_eq!(marks, 1, "{html}");
    assert!(html.contains("chip action\">Comment<"), "{html}");
    // Older than the client's comment: the panel's alone.
    let (_, back) = e.swap(&format!("/ui/activity?before={client}"), &t).await;
    assert!(back.contains("ACTIVITY-PANEL-NOTE"), "{back}");
    assert!(!back.contains("ACTIVITY-CLIENT-NOTE"), "{back}");
}

#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn rows_a_member_has_no_role_on_stay_out(pool: PgPool) {
    use crate::model::labeler::registry::Kind;
    let e = env(&pool, false).await;
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let twin = crate::testing::labelers::umbrae_labeler(
        &pool,
        Kind::Moderation,
        "activity-umbrae",
        "did:web:activity.mod.example:labeler:abcdefghijklmnopqrstuvwxyz",
    )
    .await;
    sqlx::query(
        "UPDATE labeler SET umbrae_twin_of = $2, umbrae_twin_policy = '{}'::jsonb WHERE id = $1",
    )
    .bind(twin)
    .bind(l2)
    .execute(&pool)
    .await
    .unwrap();
    comment(&pool, l2, "ACTIVITY-L2-NOTE", false).await;
    comment(&pool, twin, "ACTIVITY-UMBRAE-NOTE", true).await;
    let on = |did: &'static str, labeler: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
                .bind(labeler)
                .bind(did)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    // A member of labeler 2 reads its rows and its Umbrae layer's together.
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    crate::testing::labelers::assign(&pool, TRIAGE, l2, "triage").await;
    on(TRIAGE, l2).await;
    let (status, html) = e.get("/ui/activity", &t).await;
    assert_eq!(status, 200, "{html}");
    assert!(html.contains("ACTIVITY-L2-NOTE"), "{html}");
    assert!(html.contains("ACTIVITY-UMBRAE-NOTE"), "{html}");
    // A member of the primary alone: nothing of labeler 2 or its layer,
    // on the primary, on labeler 2 or seated on the Umbrae layer's row.
    let stranger = "did:plc:activitystrangerzaaaaaa";
    let s = signed_in_as(&pool, stranger, Role::Moderator).await;
    for labeler in [1, l2, twin] {
        on(stranger, labeler).await;
        let (status, html) = e.get("/ui/activity", &s).await;
        assert_eq!(status, if labeler == 1 { 200 } else { 403 }, "{html}");
        assert!(!html.contains("ACTIVITY-L2-NOTE"), "{labeler}: {html}");
        assert!(!html.contains("ACTIVITY-UMBRAE-NOTE"), "{labeler}: {html}");
    }
}
