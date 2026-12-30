//! The screens: Configure → Verification shows both URLs; a labels-only
//! labeler's team grants from the UI into the one table (acted via that
//! labeler, on its chain); the permission; the subject's card; a revoke.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::auth::roles::Role;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::model::labeler::registry::Kind;
use crate::model::reasons::ReasonList;
use crate::testing::Reply;
use crate::testing::config_with;
use crate::testing::identity::Identity;
use crate::testing::labelers::{NewIdentity, assign, insert_labeler};
use crate::ui::oauth::{Client, EcKey, Flows};
use crate::ui::reports_tests::{Who, signed_in_as, unescape};
use crate::ui::status::StatusSources;
use crate::verification::tests::{Fixed, config, doc, pds};

struct Env {
    addr: SocketAddr,
    http: reqwest::Client,
}

impl Env {
    async fn get(&self, path: &str, who: &Who) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{path}", self.addr))
            .header("cookie", &who.cookie)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, unescape(&r.text().await.unwrap()))
    }

    async fn post(&self, path: &str, who: &Who, form: &[(&str, &str)]) -> (u16, String, String) {
        let r = self
            .http
            .post(format!("http://{}{path}", self.addr))
            .header("cookie", &who.cookie)
            .form(form)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        let loc = r
            .headers()
            .get("location")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (status, loc, unescape(&r.text().await.unwrap()))
    }
}

async fn env(pool: &PgPool, ui: VerificationUi) -> Env {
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
    let scope = crate::model::scope::ScopeHandle::fixed(crate::intake::tests::scoped(
        crate::config::Mode::Community,
    ));
    let state = UiState {
        pool: pool.clone(),
        flows: Flows::new(client, http, resolver),
        status: StatusSources {
            scope,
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
        service: None,
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let app = crate::ui::router(state).layer(Extension(Arc::new(ui)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Env {
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

const ADMIN: &str = "did:plc:uiverifyadminzaaaaaaaaaa";
const VERIFIER_MEMBER: &str = "did:plc:uiverifymemberzaaaaaaaaa";
const TRIAGE: &str = "did:plc:uiverifytriagezaaaaaaaaa";

#[crate::testing::cairn_test]
async fn a_labels_only_labelers_team_grants_from_the_ui(pool: PgPool) {
    let did = crate::testing::plc("uiverifier");
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    a.update(|s| {
        s["accounts"][did.as_str()] =
            serde_json::json!({"handle": "verifier.test", "password": "app-pass"});
    });
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let profiles = Arc::new(Fixed::default());
    let subject = crate::testing::plc("uisubject");
    profiles.set(&subject, "subject.test", "The Subject");
    let v = crate::verification::tests::verifier(
        &pool,
        &id,
        config(&did, &a_url),
        None,
        Some("app-pass"),
        profiles.clone(),
    );
    let e = env(
        &pool,
        VerificationUi {
            verifier: Live::file(v.clone()),
            signin: None,
            profiles: profiles.clone(),
        },
    )
    .await;

    // Configure → Verification: the login service and the records' PDS.
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, page) = e.get(CONFIGURE_PATH, &admin).await;
    assert_eq!(s, 200, "{page}");
    assert!(
        page.contains("Login service") && page.contains(&a_url),
        "{page}"
    );
    assert!(page.contains("Records written to"), "{page}");
    assert!(page.contains("name=\"note\""), "an admin edits the note");
    let (s, loc, _) = e
        .post(
            NOTE_PATH,
            &admin,
            &[
                ("csrf", admin.csrf.as_str()),
                ("note", "Trusted by Horizon"),
            ],
        )
        .await;
    assert_eq!(s, 303, "{loc}");
    assert_eq!(
        store::trust_note(&pool).await.unwrap(),
        "Trusted by Horizon"
    );

    // A verifier on a labels-only labeler, acting there.
    let l3 = insert_labeler(
        &pool,
        "badges",
        Kind::LabelsOnly,
        NewIdentity {
            did: "did:web:badges.mod.example",
            origin: "https://badges.mod.example",
            key: None,
        },
        None,
    )
    .await;
    assign(&pool, VERIFIER_MEMBER, l3, "verifier").await;
    let member = signed_in_as(&pool, VERIFIER_MEMBER, Role::Verifier).await;
    sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
        .bind(l3)
        .bind(VERIFIER_MEMBER)
        .execute(&pool)
        .await
        .unwrap();
    let (s, page) = e
        .get(&nav::href(LIST_PATH, "grant", &subject), &member)
        .await;
    assert_eq!(s, 200, "{page}");
    assert!(page.contains("value=\"subject.test\""), "prefilled: {page}");
    assert!(page.contains("Acting on badges"), "{page}");
    let (s, loc, body) = e
        .post(
            GRANT_PATH,
            &member,
            &[
                ("csrf", member.csrf.as_str()),
                ("subject", subject.as_str()),
                ("handle", "subject.test"),
                ("display_name", "The Subject"),
                ("return_to", LIST_PATH),
            ],
        )
        .await;
    assert_eq!(
        (s, loc.as_str()),
        (303, "/ui/verifications?outcome=granted"),
        "{body}"
    );
    let (rows, _) = store::list(
        &pool,
        &Filter {
            subjects: vec![subject.clone()],
            limit: 10,
            ..Filter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].acted_via, Some(l3));
    let on_l3: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM config_change WHERE kind = $1 AND labeler_id = $2",
    )
    .bind(store::GRANTED)
    .bind(l3)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(on_l3, 1);

    // Triage holds no verification.manage: refused, nothing written.
    let triage = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (s, _, _) = e
        .post(
            GRANT_PATH,
            &triage,
            &[
                ("csrf", triage.csrf.as_str()),
                ("subject", "did:plc:otheruisubjectzaaaaaaaaa"),
                ("handle", "o.test"),
            ],
        )
        .await;
    assert_eq!(s, 401);
    let (s, page) = e.get(LIST_PATH, &triage).await;
    assert_eq!(s, 200);
    assert!(
        !page.contains("Bulk grant") && !page.contains(">Revoke<"),
        "read only"
    );
    let (s, _) = e.get(CONFIGURE_PATH, &triage).await;
    assert_eq!(s, 403, "Configure → Verification needs verification.manage");

    // The subject's card (on the primary, an admin's): valid with a Revoke,
    // then stale once the profile changes.
    let subject_page = nav::subject_href(&subject);
    let (s, page) = e.get(&subject_page, &admin).await;
    assert_eq!(s, 200, "{page}");
    assert!(
        page.contains("id=\"verification-card\"") && page.contains("pill fine"),
        "{page}"
    );
    assert!(
        page.contains("action=\"/ui/verifications/revoke\""),
        "{page}"
    );
    profiles.set(&subject, "moved.test", "The Subject");
    let (_, page) = e.get(&subject_page, &admin).await;
    assert!(page.contains("the handle is now moved.test"), "{page}");

    // Revoked from the card's form.
    let (s, loc, body) = e
        .post(
            REVOKE_PATH,
            &member,
            &[
                ("csrf", member.csrf.as_str()),
                ("uri", rows[0].uri.as_str()),
                ("reason", "moved"),
                ("return_to", subject_page.as_str()),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    assert!(loc.ends_with("outcome=revoked"), "{loc}");
    let row = store::by_uri(&pool, &rows[0].uri).await.unwrap().unwrap();
    assert_eq!(row.revoked_by.as_deref(), Some(VERIFIER_MEMBER));
    assert_eq!(row.acted_via, Some(l3));
}

/// The grant form offers prism's badges; a badge granted from the UI names
/// the profile's values, shows with its name and colour, filters by badge,
/// and is removed from its own collection; a badge prism no longer lists
/// shows its raw id.
#[crate::testing::cairn_test]
async fn a_badge_is_granted_shown_and_removed_from_the_ui(pool: PgPool) {
    let did = crate::testing::plc("uibadgeverifier");
    let id = Identity::start().await;
    let (a, a_url) = pds().await;
    a.update(|s| {
        s["accounts"][did.as_str()] =
            serde_json::json!({"handle": "verifier.test", "password": "app-pass"});
    });
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let profiles = Arc::new(Fixed::default());
    let subject = crate::testing::plc("uibadgesubject");
    profiles.set(&subject, "subject.test", "The Subject");
    let badges = crate::verification::tests::prism_badges(
        &id,
        "uibadgeprism",
        Some(crate::verification::tests::badge_list()),
    )
    .await;
    let v = Arc::new(
        Verifier::new(
            pool.clone(),
            config(&did, &a_url),
            crate::verification::tests::http(),
            id.resolver.clone(),
            None,
            Some(zeroize::Zeroizing::new("app-pass".to_owned())),
            profiles.clone(),
        )
        .with_badges(badges),
    );
    let e = env(
        &pool,
        VerificationUi {
            verifier: Live::file(v.clone()),
            signin: None,
            profiles: profiles.clone(),
        },
    )
    .await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, page) = e
        .get(&nav::href(LIST_PATH, "grant", &subject), &admin)
        .await;
    assert_eq!(s, 200, "{page}");
    assert!(
        page.contains("<option value=\"verified\" selected>"),
        "the default first and chosen: {page}"
    );
    assert!(page.contains("<option value=\"founder\">Founder"), "{page}");
    let (s, loc, body) = e
        .post(
            GRANT_PATH,
            &admin,
            &[
                ("csrf", admin.csrf.as_str()),
                ("subject", subject.as_str()),
                ("handle", "typed.test"),
                ("display_name", "Typed"),
                ("badge", "founder"),
                ("return_to", LIST_PATH),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    assert!(loc.ends_with("outcome=granted"), "{loc}");
    let (rows, _) = store::list(
        &pool,
        &Filter {
            badge: Some("founder".into()),
            limit: 10,
            ..Filter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].handle.as_str(), rows[0].display_name.as_str()),
        ("subject.test", "The Subject"),
        "the profile's values, not the typed ones"
    );
    let (_, page) = e.get(LIST_PATH, &admin).await;
    assert!(page.contains("fill=\"#AABBCC\""), "{page}");
    assert!(page.contains(">Founder</span>"), "{page}");
    let (_, page) = e.get(&format!("{LIST_PATH}?badge=verified"), &admin).await;
    assert!(page.contains("No verifications."), "{page}");

    // A badge prism no longer lists: its raw id.
    store::insert_indexed(
        &pool,
        &crate::verification::record::uri_in(
            "did:plc:otherbadgeissuerzaaaaaaa",
            crate::verification::record::BADGE_COLLECTION,
            "3kabcdefghij2",
        ),
        "bafyreiold",
        "did:plc:otherbadgeissuerzaaaaaaa",
        &crate::verification::record::Fields {
            subject: subject.clone(),
            handle: "subject.test".into(),
            display_name: "The Subject".into(),
            created_at: "2026-11-23T00:00:00.000Z".into(),
            badge: Some("retired".into()),
        },
    )
    .await
    .unwrap();
    let (_, page) = e.get(&nav::subject_href(&subject), &admin).await;
    assert!(page.contains(">retired</span>"), "{page}");

    // Removed from its own collection.
    let (s, loc, body) = e
        .post(
            REVOKE_PATH,
            &admin,
            &[
                ("csrf", admin.csrf.as_str()),
                ("uri", rows[0].uri.as_str()),
                ("return_to", LIST_PATH),
            ],
        )
        .await;
    assert_eq!(s, 303, "{body}");
    assert!(loc.ends_with("outcome=revoked"), "{loc}");
    assert!(a.state()["records"].get(&rows[0].uri).is_none());
}

/// Without a verifier the screens say so and offer nothing to change.
#[crate::testing::cairn_test]
async fn without_a_verifier_the_screens_say_how_to_set_one_up(pool: PgPool) {
    let e = env(
        &pool,
        VerificationUi {
            verifier: Live::none(),
            signin: None,
            profiles: Arc::new(Fixed::default()),
        },
    )
    .await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, page) = e.get(CONFIGURE_PATH, &admin).await;
    assert_eq!(s, 200);
    assert!(page.contains("No verifier"), "{page}");
    assert!(page.contains("none: no verifier is configured"), "{page}");
    let (s, page) = e.get(LIST_PATH, &admin).await;
    assert_eq!(s, 200);
    assert!(page.contains("No verifier is configured"), "{page}");
    assert!(!page.contains("Bulk grant"));
}

/// The prism card: pending until prism reads the current value, confirmed
/// after, pending again once the value changes.
#[crate::testing::cairn_test]
async fn the_prism_card_is_pending_until_prism_reads_the_value(pool: PgPool) {
    use crate::verification::trusted;
    let did = crate::testing::plc("uiprismverifier");
    let id = Identity::start().await;
    let profiles = Arc::new(Fixed::default());
    let ui = |publish: bool| {
        let mut c = config(&did, "https://login.example");
        c.publish_to_prism = publish;
        VerificationUi {
            signin: None,
            verifier: Live::file(crate::verification::tests::verifier(
                &pool,
                &id,
                c,
                None,
                None,
                profiles.clone(),
            )),
            profiles: profiles.clone(),
        }
    };
    let e = env(&pool, ui(true)).await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, page) = e.get(CONFIGURE_PATH, &admin).await;
    assert_eq!(s, 200, "{page}");
    assert!(page.contains("Pending: prism has not read"), "{page}");
    assert!(
        page.contains("<span class=\"muted\">never</span>"),
        "{page}"
    );

    // prism reads: what the route does on an authenticated read.
    let at = trusted::updated_at(&pool, Some(did.as_str()))
        .await
        .unwrap();
    trusted::record_read(&pool, Some(did.as_str()), &at)
        .await
        .unwrap();
    let (_, page) = e.get(CONFIGURE_PATH, &admin).await;
    assert!(
        page.contains("Confirmed: prism has read this value."),
        "{page}"
    );
    assert!(!page.contains(">never<"), "{page}");

    // publish_to_prism turned off: none named, pending until read.
    let off = env(&pool, ui(false)).await;
    let (_, page) = off.get(CONFIGURE_PATH, &admin).await;
    assert!(page.contains("none: publish_to_prism is off"), "{page}");
    assert!(page.contains("Pending: prism has not read"), "{page}");
}

/// A verification acted via an Umbrae labeler names it only to a member who
/// sees it, on the list, in the filter and on the subject's card; the
/// filter by its id finds what an unused id finds.
#[crate::testing::cairn_test]
async fn acted_via_names_no_labeler_the_member_does_not_see(pool: PgPool) {
    use crate::testing::labelers::{UMBRAE_NAME, umbrae_labeler};
    let e = env(
        &pool,
        VerificationUi {
            verifier: Live::none(),
            signin: None,
            profiles: Arc::new(Fixed::default()),
        },
    )
    .await;
    let u = umbrae_labeler(
        &pool,
        Kind::LabelsOnly,
        "umbrae",
        "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz",
    )
    .await;
    let subject = crate::testing::plc("uiviasubject");
    let issuer = crate::testing::plc("uiviaissuer");
    let fields = crate::verification::record::Fields {
        subject: subject.clone(),
        handle: "subject.test".into(),
        display_name: "The Subject".into(),
        created_at: "2026-11-23T00:00:00.000Z".into(),
        badge: None,
    };
    let uri = crate::verification::record::uri_in(&issuer, fields.collection(), "3kabcdefghij2");
    store::record_grant(
        &pool,
        &store::Granted {
            uri: &uri,
            cid: "bafyreivia",
            issuer: &issuer,
            fields: &fields,
            by: VERIFIER_MEMBER,
            acted_via: u,
        },
    )
    .await
    .unwrap();
    let outsider = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let holder = signed_in_as(&pool, VERIFIER_MEMBER, Role::Verifier).await;
    assign(&pool, VERIFIER_MEMBER, u, "verifier").await;
    let card = nav::subject_href(&subject);
    for path in [LIST_PATH, card.as_str()] {
        let (s, page) = e.get(path, &outsider).await;
        assert_eq!(s, 200, "{page}");
        assert!(page.contains("subject.test"), "{path}: {page}");
        assert!(!page.contains(UMBRAE_NAME), "{path}: {page}");
        let (_, page) = e.get(path, &holder).await;
        assert_eq!(
            page.contains(UMBRAE_NAME),
            crate::model::labeler::umbrae_gate::SUPPORTED,
            "{path}"
        );
    }
    let (_, page) = e.get(&format!("{LIST_PATH}?via={u}"), &outsider).await;
    assert!(page.contains("No verifications."), "{page}");
}

/// A bulk grant that cannot reach the verifier's PDS says so for each
/// account, tried or not, in place of a bare error.
#[crate::testing::cairn_test]
async fn a_bulk_grant_that_stops_reports_every_line(pool: PgPool) {
    let did = crate::testing::plc("uibulkverifier");
    let id = Identity::start().await;
    let (_a, a_url) = pds().await;
    id.answer(&did, [Reply::json(200, &doc(&did, Some(&a_url)))]);
    let profiles = Arc::new(Fixed::default());
    let (first, second) = (
        crate::testing::plc("uibulkfirst"),
        crate::testing::plc("uibulksecond"),
    );
    profiles.set(&first, "first.test", "First");
    profiles.set(&second, "second.test", "Second");
    // No password and no sign-in: no path to the PDS.
    let v = crate::verification::tests::verifier(
        &pool,
        &id,
        config(&did, &a_url),
        None,
        None,
        profiles.clone(),
    );
    let e = env(
        &pool,
        VerificationUi {
            verifier: Live::file(v),
            signin: None,
            profiles,
        },
    )
    .await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let (s, _, page) = e
        .post(
            BULK_PATH,
            &admin,
            &[
                ("csrf", admin.csrf.as_str()),
                ("accounts", &format!("{first}\n{second}")),
            ],
        )
        .await;
    assert_eq!(s, 200, "{page}");
    assert_eq!(page.matches("The grant failed: ").count(), 1, "{page}");
    assert_eq!(page.matches("Not tried.").count(), 1, "{page}");
    assert!(
        page.contains(&format!("<code>{first}</code>"))
            && page.contains(&format!("<code>{second}</code>")),
        "{page}"
    );
}
