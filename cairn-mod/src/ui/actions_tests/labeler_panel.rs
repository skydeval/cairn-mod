//! The labeler-aware action panel and the subject screen's labels (
//!,; items 1a and 10, as tests).

use crate::auth::key::SigningKey;
use crate::model::labeler::registry::Kind;
use crate::model::labels::{Label, sign_label};
use crate::testing::labelers::{
    L2_DID, NewIdentity, insert_labeler, l2_key, second_moderation_labeler, with_second,
};

use super::*;

const SOLO_DID: &str = "did:web:solo.mod.example";

fn solo_key() -> SigningKey {
    SigningKey::from_bytes([0x61; 32])
}

/// The panels' UI over the real emit route, with labeler 2 (a twin) and
/// labeler 3 (no twin) loaded in the routing labelers: `(env, l2, l3)`.
async fn env_labelers(pool: &PgPool) -> (Env, i64, i64) {
    let xrpc = crate::xrpc::tests::env(pool).await;
    let l2 = second_moderation_labeler(pool).await;
    let l3 = insert_labeler(
        pool,
        "solo",
        Kind::Moderation,
        NewIdentity {
            did: SOLO_DID,
            origin: "https://solo.mod.example",
            key: Some(&solo_key()),
        },
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO label_definition (labeler_id, identifier, severity, blurs, default_setting,
                                       adult_only, locales, position, state, updated_at, updated_by)
         SELECT $1, identifier, severity, blurs, default_setting, adult_only, locales, position,
                state, updated_at, updated_by
         FROM label_definition WHERE labeler_id = 1",
    )
    .bind(l3)
    .execute(pool)
    .await
    .unwrap();
    for id in [l2, l3] {
        xrpc.state.registry.reload(id).await.unwrap();
    }
    let labelers = with_second(xrpc.state.labelers.clone(), l2).with_labeler(
        l3,
        (SOLO_DID, Arc::new(solo_key())),
        None,
    );
    let app = crate::xrpc::AppState {
        labelers,
        ..xrpc.state.clone()
    };
    let mut h = intake(pool, scoped(Mode::Community));
    let mut c = (*h.config).clone();
    c.enforcement.pds = vec![target(PDS)];
    h.config = Arc::new(c);
    let h = Arc::new(h);
    let route = Arc::new(EmitRoute {
        app,
        intake: h,
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: None,
    });
    let loaded = config_with("postgres://u@h/d", "/k", "");
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let resolver = DidResolver::with(
        http.clone(),
        Url::parse("http://127.0.0.1:9").unwrap(),
        Arc::new(ManualClock::at(Utc::now())),
    );
    let client = Arc::new(Client::new(
        &loaded.config,
        EcKey::from_bytes(&[9u8; 32]).unwrap(),
    ));
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(client, http, resolver),
        status: StatusSources {
            scope: route.intake.scope.clone(),
            prism: None,
            relays: Arc::new(crate::relay::RelayStatus::new(false)),
            started: tokio::time::Instant::now(),
            doc_check: None,
            keys: None,
        },
        reasons: ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        private_labeler_did: loaded.config.private_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: Some(route.clone()),
        refresh_gate: Arc::default(),
        panel: Arc::new(with_targets()),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    (
        Env {
            _xrpc: xrpc,
            addr,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        },
        l2,
        l3,
    )
}

/// Select labeler `id` on `did`'s sessions (the switcher's write, issue
/// 9-3b).
async fn select(pool: &PgPool, did: &str, id: i64) {
    // The switcher offers only labelers the member holds a role on (
    //): the same role as on the primary.
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT member_did, $2, role_id, false, 'operator', clock_timestamp()
         FROM member_role WHERE member_did = $1 AND labeler_id = 1
         ON CONFLICT DO NOTHING",
    )
    .bind(did)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE ui_session SET labeler_id = $2 WHERE did = $1")
        .bind(did)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

/// Every stored label with `src`, verified against `key` (RFC 6979: the
/// same input signs the same bytes).
async fn signed_by(pool: &PgPool, src: &str, key: &SigningKey) -> usize {
    type Row = (
        String,
        String,
        String,
        bool,
        String,
        Option<String>,
        Vec<u8>,
    );
    let rows: Vec<Row> =
        sqlx::query_as("SELECT uri, cid, val, neg, cts, exp, sig FROM label WHERE src = $1")
            .bind(src)
            .fetch_all(pool)
            .await
            .unwrap();
    for (uri, cid, val, neg, cts, exp, sig) in &rows {
        let unsigned = Label {
            ver: 1,
            src: src.to_owned(),
            uri: uri.clone(),
            cid: (!cid.is_empty()).then(|| cid.clone()),
            val: val.clone(),
            neg: *neg,
            cts: cts.clone(),
            exp: exp.clone(),
            sig: None,
        };
        assert_eq!(
            sign_label(key, &unsigned).unwrap().to_vec(),
            *sig,
            "{val} signed by {src}'s key"
        );
    }
    rows.len()
}

///: the panel acts for the selected labeler: shown at its top, its
/// definitions offered as checkboxes; a takedown and a label as labeler 2
/// are signed and recorded as labeler 2, never the primary; a value only
/// the primary defines is refused for it; the negation list is its own.
#[crate::testing::cairn_test]
async fn the_panel_acts_as_the_selected_labeler(pool: PgPool) {
    let (e, l2, _) = env_labelers(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    crate::model::labeler::setup::save_definition(
        &pool,
        "operator",
        1,
        &crate::model::label_values::LabelDefinition {
            identifier: "primary-only".into(),
            severity: crate::model::label_values::Severity::Alert,
            blurs: crate::model::label_values::Blurs::None,
            default_setting: crate::model::label_values::DefaultSetting::Warn,
            adult_only: false,
            locales: crate::model::labeler::setup::parse_locales("en | Primary only | x").unwrap(),
        },
    )
    .await
    .unwrap();
    e._xrpc.state.registry.reload(1).await.unwrap();
    select(&pool, MODERATOR, l2).await;
    let first = LabelValues::default_set().values[0].identifier.clone();
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(page.contains("Acting as eu"), "{page}");
    let label = form(&page, "action-label");
    assert!(
        label.contains(&format!("name=\"create\" value=\"{first}\"")),
        "{label}"
    );
    assert!(label.contains("value=\"!hide\""));
    assert!(!label.contains("primary-only"));
    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", &csrf),
                ("subject", AUTHOR),
                ("action", "modEventLabel"),
                ("create", &first),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", &csrf),
                ("subject", AUTHOR),
                ("action", "modEventLabel"),
                ("create", "primary-only"),
            ],
        )
        .await;
    assert_eq!(status, 400, "{body}");
    let (status, _, body) = e
        .post(
            &cookie,
            &[
                ("csrf", &csrf),
                ("subject", AUTHOR),
                ("action", "modEventTakedown"),
                ("duration", "0"),
            ],
        )
        .await;
    assert_eq!(status, 303, "{body}");
    let events: Vec<i64> = sqlx::query_scalar("SELECT labeler_id FROM moderation_event")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(events, [l2, l2]);
    assert_eq!(signed_by(&pool, L2_DID, &l2_key()).await, 2);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM label WHERE src <> 'did:web:eu.mod.example'"
        )
        .await,
        0,
        "nothing signed as another labeler"
    );
    // The negation list is labeler 2's labels in force; the primary's
    // panel has none.
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(
        form(&page, "action-label").contains(&format!("name=\"negate\" value=\"{first}\"")),
        "{page}"
    );
    select(&pool, MODERATOR, 1).await;
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(!form(&page, "action-label").contains("name=\"negate\""));
    assert!(form(&page, "action-label").contains("primary-only"));
    //: the labels grouped by labeler and identity, to every member,
    // and the line naming labeler 2's case.
    assert!(
        page.contains("eu · public · did:web:eu.mod.example"),
        "{page}"
    );
    assert!(page.contains("Also a case at"), "{page}");
    // It opens the subject there through the switcher (the member holds a
    // role on labeler 2).
    assert!(
        page.contains(&format!("href=\"/ui/labeler?labeler={l2}&to=")),
        "{page}"
    );
}

///: a private post on a labeler with no twin shows "this labeler does
/// not moderate private posts" and no label or takedown control; the
/// server refuses the hidden control too, writing nothing. A triage member
/// sees no label control on labeler 2 and is refused it.
#[crate::testing::cairn_test]
async fn hidden_controls_are_refused_server_side(pool: PgPool) {
    let (e, l2, l3) = env_labelers(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    select(&pool, MODERATOR, l3).await;
    let private = format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kprivate");
    let page = e.screen(&cookie, &private).await;
    assert!(
        page.contains(super::super::actions::NO_TWIN_PANEL),
        "{page}"
    );
    for f in ["action-label", "action-takedown", "action-mute"] {
        assert!(form(&page, f).is_empty(), "{f}");
    }
    for (action, extra) in [
        ("modEventTakedown", ("duration", "0")),
        ("modEventLabel", ("create", "!hide")),
    ] {
        let (status, _, body) = e
            .post(
                &cookie,
                &[
                    ("csrf", &csrf),
                    ("subject", &private),
                    ("action", action),
                    ("cid", "bafyreib2rxk3rh6kzwq"),
                    extra,
                ],
            )
            .await;
        assert_eq!(status, 400, "{action}: {body}");
        assert!(body.contains("SubjectOutOfScope"), "{body}");
    }
    // Labeler 3's panel on a public subject is complete.
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(!form(&page, "action-takedown").is_empty());
    // Triage on labeler 2: no label control, and the POST is refused.
    let (t_cookie, t_csrf) = sign_in(&pool, TRIAGE, Role::Triage).await;
    select(&pool, TRIAGE, l2).await;
    let page = e.screen(&t_cookie, AUTHOR).await;
    assert!(form(&page, "action-label").is_empty());
    let (status, _, _) = e
        .post(
            &t_cookie,
            &[
                ("csrf", &t_csrf),
                ("subject", AUTHOR),
                ("action", "modEventLabel"),
                ("create", "!hide"),
            ],
        )
        .await;
    assert_eq!(status, 401);
    for t in ["moderation_event", "label", "enforcement_outbox"] {
        assert_eq!(
            count(&pool, &format!("SELECT count(*) FROM {t}")).await,
            0,
            "{t}"
        );
    }
}
