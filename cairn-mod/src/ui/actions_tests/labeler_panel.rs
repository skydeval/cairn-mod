//! The labeler-aware action panel and the subject screen's labels.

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
    env_labelers_with(pool, false).await
}

/// [`env_labelers`]; with `layer`, labeler 2's Umbrae layer is on and loaded
/// in the routing labelers, and Umbrae posts are read.
async fn env_labelers_with(pool: &PgPool, layer: bool) -> (Env, i64, i64) {
    let xrpc = crate::xrpc::tests::env(pool).await;
    let l2 = second_moderation_labeler(pool).await;
    #[cfg(feature = "umbrae")]
    let umbrae_layer = if layer {
        let id = crate::umbrae_labeler::twin::enable(
            pool,
            "operator",
            l2,
            &crate::umbrae_labeler::twin::Settings {
                apps: vec!["https://prism.example/umbrae/client-metadata.json".to_owned()],
                communities: Vec::new(),
            },
        )
        .await
        .unwrap();
        Some(id)
    } else {
        None
    };
    #[cfg(not(feature = "umbrae"))]
    let umbrae_layer: Option<i64> = {
        let _ = layer;
        None
    };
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
    let labelers = match umbrae_layer {
        Some(id) => labelers.with_umbrae(id, L2_DID),
        None => labelers,
    };
    let app = crate::xrpc::AppState {
        labelers,
        ..xrpc.state.clone()
    };
    let mut h = intake(pool, scoped(Mode::Community));
    let mut c = (*h.config).clone();
    c.enforcement.pds = vec![target(PDS)];
    if umbrae_layer.is_some() {
        c.prism.umbrae_posts = crate::config::UmbraePosts::Read;
        *h.index.umbrae.lock().unwrap() = true;
    }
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
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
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

/// Select labeler `id` on `did`'s sessions (the switcher's write).
async fn select(pool: &PgPool, did: &str, id: i64) {
    // The switcher offers only labelers the member holds a role on:
    // the same role as on the primary.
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

/// The panel acts for the selected labeler: shown at its top, its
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
    // The labels grouped by labeler and identity, to every member,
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

/// A kryphocron post on a labeler with no twin shows "this labeler does
/// not moderate kryphocron posts" and no label or takedown control; the
/// server refuses the hidden control too, writing nothing. A triage member
/// sees no label control on labeler 2 and is refused it.
#[crate::testing::cairn_test]
async fn hidden_controls_are_refused_server_side(pool: PgPool) {
    let (e, l2, l3) = env_labelers(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    select(&pool, MODERATOR, l3).await;
    let kryphocron = format!("at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kkryphocron");
    let page = e.screen(&cookie, &kryphocron).await;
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
                    ("subject", &kryphocron),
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

/// One labeler, three layers. With labeler 2 selected (never its Umbrae
/// layer), a label with a value only labeler 2 defines on an Umbrae post in a
/// followers Umbrae is taken: the panel offers the value, the event and the
/// label are stored on the Umbrae layer's row, and nothing of it is on
/// labeler 2's own row or in `label` (so nothing reaches its public API or
/// label stream). The Manual labeling page pulls the post up by its address,
/// with the same panel, and an account by its DID or a post by its link on
/// labeler 2 itself; what is not an address is refused with why. With the
/// layer off the same label is refused, saying to turn the layer on, and
/// nothing is written.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_post_is_handled_on_the_umbrae_layer(pool: PgPool) {
    use crate::model::labeler::umbrae_gate::NO_UMBRAE_LAYER;
    use crate::ui::manual::MANUAL_PATH;
    let (e, l2, _) = env_labelers_with(&pool, true).await;
    let layer: i64 = sqlx::query_scalar("SELECT id FROM labeler WHERE umbrae_twin_of = $1")
        .bind(l2)
        .fetch_one(&pool)
        .await
        .unwrap();
    crate::model::labeler::setup::save_definition(
        &pool,
        "operator",
        l2,
        &crate::model::label_values::LabelDefinition {
            identifier: "misogyny".into(),
            severity: crate::model::label_values::Severity::Alert,
            blurs: crate::model::label_values::Blurs::Content,
            default_setting: crate::model::label_values::DefaultSetting::Warn,
            adult_only: false,
            locales: crate::model::labeler::setup::parse_locales("en | Misogyny | x").unwrap(),
        },
    )
    .await
    .unwrap();
    e._xrpc.state.registry.reload(l2).await.unwrap();
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    select(&pool, MODERATOR, l2).await;
    let post = umbrae::space::followers_space(AUTHOR)
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2")
        .unwrap()
        .to_string();
    let label = [
        ("csrf", csrf.as_str()),
        ("subject", post.as_str()),
        ("action", "modEventLabel"),
        ("create", "misogyny"),
    ];

    // The panel on the Umbrae post, labeler 2 selected: its own value.
    let page = e.screen(&cookie, &post).await;
    assert!(
        form(&page, "action-label").contains("name=\"create\" value=\"misogyny\""),
        "{page}"
    );
    assert!(!page.contains(NO_UMBRAE_LAYER), "{page}");
    let (status, _, body) = e.post(&cookie, &label).await;
    assert_eq!(status, 303, "{body}");
    let on: Vec<i64> = sqlx::query_scalar("SELECT labeler_id FROM moderation_event")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(!on.is_empty() && on.iter().all(|l| *l == layer), "{on:?}");
    let stored: Vec<(i64, serde_json::Value)> = sqlx::query_as(
        "SELECT labeler_id, value FROM umbrae_record WHERE collection = 'tools.umbrae.label'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].0, layer);
    assert_eq!(stored[0].1["val"], "misogyny");
    assert_eq!(stored[0].1["src"], L2_DID);
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM moderation_subject_status WHERE labeler_id = {l2}")
        )
        .await,
        0,
        "no case on labeler 2's own row"
    );

    // Manual labeling: the Umbrae post by its address, on the Umbrae layer.
    let (status, page) = e.get(&cookie, MANUAL_PATH, &[("q", post.as_str())]).await;
    assert_eq!(status, 200, "{page}");
    assert!(page.contains("<h1>Manual labeling</h1>"), "{page}");
    assert!(
        form(&page, "action-label").contains("name=\"negate\" value=\"misogyny\""),
        "{page}"
    );
    // An account by its DID and a post by its link: labeler 2 itself.
    let link = format!("https://bsky.app/profile/{AUTHOR}/post/3kabcdefghij2");
    for q in [AUTHOR, link.as_str()] {
        let (status, page) = e.get(&cookie, MANUAL_PATH, &[("q", q)]).await;
        assert_eq!(status, 200, "{q}: {page}");
        assert!(page.contains("Acting as eu"), "{q}: {page}");
        assert!(!form(&page, "action-label").is_empty(), "{q}: {page}");
    }
    // Not an address: why, and the input again.
    let (status, page) = e.get(&cookie, MANUAL_PATH, &[("q", "just words")]).await;
    assert_eq!(status, 400, "{page}");
    assert!(
        page.contains(crate::ui::manual::Unreadable::Other.words()) && page.contains("name=\"q\""),
        "{page}"
    );
    let (status, page) = e.get(&cookie, MANUAL_PATH, &[]).await;
    assert_eq!(status, 200, "{page}");
    assert!(page.contains("name=\"q\""), "{page}");

    // The layer off: the refusal says what to do, and nothing is written.
    let events = count(&pool, "SELECT count(*) FROM moderation_event").await;
    crate::umbrae_labeler::twin::disable(&pool, "operator", l2)
        .await
        .unwrap();
    let (status, _, body) = e.post(&cookie, &label).await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains(NO_UMBRAE_LAYER), "{body}");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        events
    );
    let page = e.screen(&cookie, &post).await;
    assert!(page.contains(NO_UMBRAE_LAYER), "{page}");
    assert!(form(&page, "action-label").is_empty(), "{page}");
}

/// POST `form` to `path`: `(status, body)`.
async fn post_to(e: &Env, path: &str, cookie: &str, form: &[(&str, &str)]) -> (u16, String) {
    let r = e
        .http
        .post(format!("http://{}{path}", e.addr))
        .header("cookie", cookie)
        .form(form)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

/// The workspace's bulk actions, its Scheduled run and the appeal form
/// act for the selected labeler: with the session on labeler 2, every
/// event, label, schedule and appeal is labeler 2's and none is the
/// primary's; the appeal form lists labeler 2's events only there.
#[crate::testing::cairn_test]
async fn the_workspace_and_the_appeal_form_act_as_the_selected_labeler(pool: PgPool) {
    use crate::ui::inbox::APPEAL_PATH;
    use crate::ui::workspace::SUBMIT_PATH;
    let (e, l2, _) = env_labelers(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    select(&pool, MODERATOR, l2).await;
    let first = LabelValues::default_set().values[0].identifier.clone();
    for (k, v) in [("create", first.as_str()), ("comment", "bulk")] {
        let action = if k == "create" {
            "modEventLabel"
        } else {
            "modEventComment"
        };
        let (status, body) = post_to(
            &e,
            SUBMIT_PATH,
            &cookie,
            &[
                ("csrf", &csrf),
                ("action", action),
                (k, v),
                ("subject", AUTHOR),
            ],
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("1 of 1 done"), "{action}: {body}");
    }
    let (status, body) = post_to(
        &e,
        SUBMIT_PATH,
        &cookie,
        &[
            ("csrf", &csrf),
            ("action", "modEventTakedown"),
            ("mode", "scheduled"),
            ("days", "1"),
            ("subject", AUTHOR),
        ],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("1 of 1 done"), "scheduled: {body}");
    let events: Vec<(String, i64)> =
        sqlx::query_as("SELECT action, labeler_id FROM moderation_event ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    for want in ["modEventLabel", "modEventComment"] {
        assert!(events.iter().any(|(a, _)| a == want), "{events:?}");
    }
    assert!(events.iter().all(|(_, l)| *l == l2), "{events:?}");
    assert_eq!(signed_by(&pool, L2_DID, &l2_key()).await, 1);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM label WHERE src <> 'did:web:eu.mod.example'"
        )
        .await,
        0,
        "nothing signed as another labeler"
    );
    let scheduled: Vec<i64> = sqlx::query_scalar("SELECT labeler_id FROM scheduled_action")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(scheduled, [l2]);

    // The appeal form: labeler 2's label event, on labeler 2 only.
    let label_event: i64 =
        sqlx::query_scalar("SELECT id FROM moderation_event WHERE action = 'modEventLabel'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let choice = format!("<option value=\"{label_event}\">");
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(page.contains("class=\"appeal-form\""), "{page}");
    assert!(page.contains(&choice), "{page}");
    select(&pool, MODERATOR, 1).await;
    let page = e.screen(&cookie, AUTHOR).await;
    assert!(!page.contains("class=\"appeal-form\""), "{page}");
    select(&pool, MODERATOR, l2).await;
    let id = label_event.to_string();
    let (status, body) = post_to(
        &e,
        APPEAL_PATH,
        &cookie,
        &[
            ("csrf", &csrf),
            ("subject", AUTHOR),
            ("cid", ""),
            ("reason", "on their behalf"),
            ("action", &id),
        ],
    )
    .await;
    assert_eq!(status, 303, "{body}");
    let reports: Vec<i64> = sqlx::query_scalar("SELECT labeler_id FROM report")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(reports, [l2]);
    let appeals: Vec<i64> = sqlx::query_scalar(
        "SELECT labeler_id FROM moderation_event WHERE action = 'modEventReport'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(appeals, [l2]);
}

/// The report screen's action form writes on the report's labeler, the
/// session's: a comment on labeler 2's report is labeler 2's event.
#[crate::testing::cairn_test]
async fn the_report_action_form_acts_as_the_selected_labeler(pool: PgPool) {
    use crate::testing::fixtures::ReportFixture;
    let (e, l2, _) = env_labelers(&pool).await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    select(&pool, MODERATOR, l2).await;
    let (report, report_event) = ReportFixture::new(&TestSubject::account(AUTHOR))
        .insert(&pool)
        .await;
    for (table, id) in [("report", report), ("moderation_event", report_event)] {
        sqlx::query(&format!("UPDATE {table} SET labeler_id = $2 WHERE id = $1"))
            .bind(id)
            .bind(l2)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (status, body) = post_to(
        &e,
        &format!("/ui/reports/{report}/action"),
        &cookie,
        &[
            ("csrf", &csrf),
            ("action", "modEventComment"),
            ("comment", "on the report"),
        ],
    )
    .await;
    assert!(status == 303 || status == 200, "{status}: {body}");
    let comments: Vec<i64> = sqlx::query_scalar(
        "SELECT labeler_id FROM moderation_event WHERE action = 'modEventComment'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(comments, [l2]);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE labeler_id = 1"
        )
        .await,
        0
    );
}

/// The workspace refuses a batch while the session is on a labels-only
/// labeler, writing nothing.
#[crate::testing::cairn_test]
async fn the_workspace_refuses_a_labels_only_session(pool: PgPool) {
    use crate::ui::workspace::SUBMIT_PATH;
    let (e, _, _) = env_labelers(&pool).await;
    let lo = insert_labeler(
        &pool,
        "tags",
        Kind::LabelsOnly,
        NewIdentity {
            did: "did:web:tags.mod.example",
            origin: "https://tags.mod.example",
            key: Some(&SigningKey::from_bytes([0x71; 32])),
        },
        None,
    )
    .await;
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    select(&pool, MODERATOR, lo).await;
    let (status, body) = post_to(
        &e,
        SUBMIT_PATH,
        &cookie,
        &[
            ("csrf", &csrf),
            ("action", "modEventComment"),
            ("comment", "bulk"),
            ("subject", AUTHOR),
        ],
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
}

/// An Umbrae session is offered nothing the server refuses there: no
/// Scheduled mode in the workspace, no email composer (the workspace's, the
/// account screen's or the action panel's) and no appeal form. The same
/// member on the primary is offered all three.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_umbrae_session_is_offered_no_schedule_email_or_appeal(pool: PgPool) {
    use crate::ui::workspace::{ADD_PATH, WORKSPACE_PATH};
    let (e, _, _) = env_labelers(&pool).await;
    let u = crate::testing::labelers::umbrae_labeler(
        &pool,
        Kind::Moderation,
        "hidden",
        "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz",
    )
    .await;
    e._xrpc.state.registry.reload(u).await.unwrap();
    let (cookie, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    // An appealable label event on the account, on each labeler.
    for labeler in [1, u] {
        let id = crate::testing::EventFixture::new("modEventLabel", &TestSubject::account(AUTHOR))
            .labeler(labeler)
            .insert(&pool)
            .await;
        sqlx::query("UPDATE moderation_event SET create_label_vals = '{spam}' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (status, body) = post_to(
        &e,
        ADD_PATH,
        &cookie,
        &[("csrf", &csrf), ("subject", AUTHOR)],
    )
    .await;
    assert!(status == 303 || status == 200, "{status}: {body}");
    let offered = |workspace: &str, screen: &str| {
        [
            workspace.contains("value=\"scheduled\""),
            workspace.contains("workspace-email"),
            screen.contains("/ui/email/stage"),
            screen.contains("class=\"appeal-form\""),
        ]
    };
    // The primary offers each (the control).
    let (_, workspace) = e.get(&cookie, WORKSPACE_PATH, &[]).await;
    let screen = e.screen(&cookie, AUTHOR).await;
    assert_eq!(
        offered(&workspace, &screen),
        [true; 4],
        "{workspace}\n{screen}"
    );
    // The Umbrae labeler offers none.
    select(&pool, MODERATOR, u).await;
    let (status, workspace) = e.get(&cookie, WORKSPACE_PATH, &[]).await;
    assert_eq!(status, 200, "{workspace}");
    let screen = e.screen(&cookie, AUTHOR).await;
    assert_eq!(
        offered(&workspace, &screen),
        [false; 4],
        "{workspace}\n{screen}"
    );
    assert!(!workspace.contains("Scheduled is offered"), "{workspace}");
}
