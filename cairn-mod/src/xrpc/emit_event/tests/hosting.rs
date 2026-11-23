//! The hosting events through `emitEvent` (their fold into the status's
//! hosting columns and their views), and a takedown's `targetServices` with
//! an AppView target configured.

use super::*;
use crate::config::{PdsIdentity, PdsTarget};

async fn hosting(pool: &PgPool, did: &str) -> (String, bool, bool, bool) {
    sqlx::query_as(
        "SELECT hosting_status, hosting_updated_at IS NOT NULL,
                hosting_deactivated_at IS NOT NULL, hosting_reactivated_at IS NOT NULL
         FROM moderation_subject_status WHERE did = $1 AND record_path = '' AND convo_id = ''",
    )
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// An `accountEvent` folds as Ozone's: its `status` is stored, a
/// deactivation stamps its time and a later `active` event on a deactivated
/// account reactivates it; any status is accepted (`desynchronized`). The
/// view serves the fields under Ozone's keys, and a hosting event without a
/// `timestamp`, or on the wrong subject, is refused.
#[crate::testing::cairn_test]
async fn hosting_events_fold_into_the_hosting_columns(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let t = e.member(TRIAGE, Role::Triage).await;
    let ts = "2026-11-20T10:00:00.000Z";
    let out = ok(
        &r,
        &t,
        &body(
            event(
                "accountEvent",
                json!({"active": false, "status": "deactivated", "timestamp": ts}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(out["event"]["status"], "deactivated");
    assert_eq!(out["event"]["active"], false);
    assert_eq!(out["event"]["timestamp"], ts);
    assert_eq!(
        hosting(&pool, AUTHOR).await,
        ("deactivated".to_owned(), true, true, false)
    );
    ok(
        &r,
        &t,
        &body(
            event("accountEvent", json!({"active": true, "timestamp": ts})),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(
        hosting(&pool, AUTHOR).await,
        ("active".to_owned(), true, true, true)
    );
    ok(
        &r,
        &t,
        &body(
            event(
                "accountEvent",
                json!({"active": false, "status": "desynchronized", "timestamp": ts}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(hosting(&pool, AUTHOR).await.0, "desynchronized");
    // A tombstone.
    ok(
        &r,
        &t,
        &body(
            event("identityEvent", json!({"tombstone": true, "timestamp": ts})),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(hosting(&pool, AUTHOR).await.0, "tombstoned");
    for (ev, subject) in [
        (
            event("accountEvent", json!({"active": true})),
            account(AUTHOR),
        ),
        (
            event("recordEvent", json!({"op": "delete", "timestamp": ts})),
            account(AUTHOR),
        ),
    ] {
        let err = emit(&r, &t, &body(ev, subject)).await.unwrap_err();
        assert_eq!(status_of(&err), (400, "InvalidRequest".to_owned()));
    }
}

fn appview_target() -> PdsTarget {
    PdsTarget {
        current: PdsIdentity {
            url: normalize_url("https://appview.example").unwrap(),
            did: Did::parse("did:web:appview.example").unwrap(),
        },
        previous: Vec::new(),
    }
}

/// With an AppView target configured, a takedown's `targetServices` decides
/// its rows and what is stored: absent, PDS and AppView rows, stored
/// `NULL`; `["pds"]`, PDS rows, stored `pds`; `["appview"]`, AppView rows
/// only, stored `appview`; `["labeler"]`, naming neither, no row, stored
/// `appview`. Each is echoed as the caller sent it.
#[crate::testing::cairn_test]
async fn target_services_narrow_the_pushes(pool: PgPool) {
    let e = env(&pool).await;
    let mut r = route(e.state.clone(), &pool, Mode::Community, true);
    let mut h = crate::intake::tests::intake(&pool, scoped(Mode::Community));
    let mut c = (*r.intake.config).clone();
    c.enforcement.appview = vec![appview_target()];
    h.config = Arc::new(c);
    r.intake = Arc::new(h);
    let m = e.member(MODERATOR, Role::Moderator).await;
    // The account, its `targetServices`, the row kinds, the stored value.
    type Case<'a> = (&'a str, Option<Value>, &'a [&'a str], Option<&'a str>);
    let cases: [Case<'_>; 4] = [
        (
            "did:plc:bothzaaaaaaaaaaaaaaaaaaa",
            None,
            &["appview", "pds"],
            None,
        ),
        (
            "did:plc:pdsonlyzaaaaaaaaaaaaaaaa",
            Some(json!(["pds"])),
            &["pds"],
            Some("pds"),
        ),
        (
            "did:plc:appviewzaaaaaaaaaaaaaaaa",
            Some(json!(["appview"])),
            &["appview"],
            Some("appview"),
        ),
        (
            "did:plc:labelerzaaaaaaaaaaaaaaaa",
            Some(json!(["labeler"])),
            &[],
            Some("appview"),
        ),
    ];
    for (did, services, kinds, stored) in cases {
        let mut ev = json!({});
        if let Some(s) = &services {
            ev["targetServices"] = s.clone();
        }
        let out = ok(&r, &m, &body(event("modEventTakedown", ev), account(did))).await;
        let id = out["id"].as_i64().unwrap();
        let got: Vec<String> = sqlx::query_scalar(
            "SELECT target_kind FROM enforcement_outbox WHERE did = $1 ORDER BY target_kind",
        )
        .bind(did)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(got, kinds, "{did}");
        let column: Option<String> =
            sqlx::query_scalar("SELECT target_services FROM moderation_event WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(column.as_deref(), stored, "{did}");
        if let Some(s) = services {
            assert_eq!(out["event"]["targetServices"], s, "{did}");
        }
    }
}
