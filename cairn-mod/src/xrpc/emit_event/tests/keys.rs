//! `emitEvent` while the subject's labeler is unable to sign (,
//! T14): a clean `503` naming why (`LabelerKeyMismatch`,
//! `LabelerKeyUnavailable`), never a `500`, and nothing written; the other
//! labeler keeps writing.

use super::*;
use crate::model::labeler::keyring::{KeyRing, TomlKeys};
use crate::model::labeler::keys::{self, KeyDir};

#[crate::testing::cairn_test]
async fn a_labeler_unable_to_sign_refuses_its_label_events_cleanly(pool: PgPool) {
    let e = env(&pool).await;
    let uuid: String = sqlx::query_scalar("SELECT uuid::text FROM labeler_identity WHERE did = $1")
        .bind(PUB)
        .fetch_one(&pool)
        .await
        .unwrap();
    // A newer key than the database knows (a restore from before a
    // rotation): the public identity is blocked.
    let dir = crate::testing::key_dir();
    let file = format!("{uuid}-1.key");
    crate::auth::key::SigningKey::generate()
        .write_new(&dir.join(&file))
        .unwrap();
    let (ring, refusals) = KeyRing::start(
        &pool,
        Some(dir.clone()),
        TomlKeys::from(e.state.labelers.clone()),
        [true, true],
    )
    .await
    .unwrap();
    assert!(refusals.is_empty());
    let mut state = e.state.clone();
    state.labelers = state.labelers.clone().with_ring(ring.clone());
    let r = route(state, &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let takedown = body(event("modEventTakedown", json!({})), account(AUTHOR));
    let before = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let err = emit(&r, &m, &takedown).await.unwrap_err();
    assert_eq!(status_of(&err), (503, "LabelerKeyMismatch".to_owned()));
    let label = body(
        event(
            "modEventLabel",
            json!({"createLabelVals": ["parody"], "negateLabelVals": []}),
        ),
        account(AUTHOR),
    );
    let err = emit(&r, &m, &label).await.unwrap_err();
    assert_eq!(status_of(&err), (503, "LabelerKeyMismatch".to_owned()));
    for sql in [
        "SELECT count(*) FROM label",
        "SELECT count(*) FROM enforcement_outbox",
    ] {
        assert_eq!(count(&pool, sql).await, 0, "{sql}");
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        before,
        "no event written"
    );
    // An event that writes no label still goes through.
    ok(
        &r,
        &m,
        &body(
            event("modEventComment", json!({"comment": "x"})),
            account(AUTHOR),
        ),
    )
    .await;

    // Dismissed: the ring reloads (as on the registry's notification) and
    // the takedown goes through, signed.
    keys::dismiss(&pool, &KeyDir::open(Some(&dir)), PUB, &file, "operator")
        .await
        .unwrap();
    ring.reload().await;
    ok(&r, &m, &takedown).await;
    assert_eq!(active(&pool, AUTHOR).await, ["!takedown"]);

    // A key that no longer loads (the TOML key's row holds another key):
    // LabelerKeyUnavailable, nothing written.
    sqlx::query(
        "UPDATE labeler_key SET public_key = 'did:key:zQ3shSwappedSwappedSwappedSwappedSwappedSwap'
         WHERE file = 'toml' AND identity_id =
               (SELECT id FROM labeler_identity WHERE did = $1)",
    )
    .bind(PUB)
    .execute(&pool)
    .await
    .unwrap();
    ring.reload().await;
    let labels = count(&pool, "SELECT count(*) FROM label").await;
    let err = emit(
        &r,
        &m,
        &body(event("modEventReverseTakedown", json!({})), account(AUTHOR)),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (503, "LabelerKeyUnavailable".to_owned()));
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, labels);
    assert_eq!(
        active(&pool, AUTHOR).await,
        ["!takedown"],
        "still taken down"
    );
}
