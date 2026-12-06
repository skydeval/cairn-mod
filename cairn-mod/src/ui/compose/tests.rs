//! The composer, the Communication section and the templates screen:
//! every step through the real
//! router and `emitEvent` route, the send path the scripted [`FakeMailer`].

use std::sync::Arc;

use chrono::Utc;
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::auth::roles::{self, Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::communication::send::fake::FakeMailer;
use crate::config::Mode as ScopeMode;
use crate::intake::tests::{AUTHOR, Index, author_doc, intake, scoped};
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::outbox::pusher::PusherHandle;
use crate::testing::config_with;
use crate::ui::actions::PanelConfig;
use crate::ui::communication::{PLACEHOLDERS, TEMPLATE_NOTE, TEMPLATES_PATH};
use crate::ui::oauth::{Client, EcKey};
use crate::ui::status::StatusSources;
use crate::ui::{Flows, LONG_READ_ROUTES, router, session};
use crate::xrpc::emit_event::EmitRoute;

const MODERATOR: &str = "did:plc:mailmoderatorzaaaaaaaaaa";
const TRIAGE: &str = "did:plc:mailtriagezaaaaaaaaaaaaa";

struct Env {
    _xrpc: crate::xrpc::tests::Env,
    addr: std::net::SocketAddr,
    http: reqwest::Client,
    mailer: Arc<FakeMailer>,
    ui: UiState,
}

async fn sign_in(pool: &PgPool, did: &str, role: Role) -> (String, String) {
    if roles::lookup(pool, did).await.unwrap().is_none() {
        add_member(pool, did, role).await.unwrap();
    }
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

async fn env(pool: &PgPool, domains: &[&str]) -> Env {
    env_with(
        pool,
        PanelConfig {
            email_pds_domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            ..PanelConfig::default()
        },
    )
    .await
}

async fn env_with(pool: &PgPool, panel: PanelConfig) -> Env {
    let xrpc = crate::xrpc::tests::env(pool).await;
    let mailer = Arc::new(FakeMailer::default());
    let route = EmitRoute {
        app: xrpc.state.clone(),
        intake: Arc::new(intake(pool, scoped(ScopeMode::Community))),
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: Some(mailer.clone()),
    };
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
        service: Some(Arc::new(route)),
        refresh_gate: Arc::default(),
        panel: Arc::new(panel),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ui = state.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    // The account's stored DID document (its PDS and handle).
    let mut c = pool.acquire().await.unwrap();
    did::store_with_snapshot(&mut c, &author_doc(AUTHOR))
        .await
        .unwrap();
    Env {
        _xrpc: xrpc,
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        mailer,
        ui,
    }
}

fn unescape(s: &str) -> String {
    s.replace("&#x2f;", "/")
        .replace("&#x27;", "'")
        .replace("&#x60;", "`")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

impl Env {
    async fn get(&self, cookie: &str, path: &str, query: &[(&str, &str)]) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{path}", self.addr))
            .query(query)
            .header("cookie", cookie)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    async fn post(&self, cookie: &str, path: &str, form: &[(&str, &str)]) -> (u16, String) {
        let r = self
            .http
            .post(format!("http://{}{path}", self.addr))
            .header("cookie", cookie)
            .form(form)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }
}

async fn emails(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM moderation_event WHERE action = 'modEventEmail'")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The routes every email form posts to are under `/ui/email/`, a long-read
/// prefix of the shipped proxy templates.
#[test]
fn every_email_post_is_a_long_read_route() {
    for p in [
        COMPOSE_PATH,
        STAGE_PATH,
        SEND_PATH,
        crate::ui::workspace::EMAIL_PATH,
    ] {
        assert!(
            LONG_READ_ROUTES
                .iter()
                .any(|r| r.ends_with('/') && p.starts_with(r)),
            "{p}"
        );
    }
}

#[test]
fn the_receive_check_is_a_host_suffix_test() {
    let u = |s: &str| Url::parse(s).unwrap();
    let d = vec!["pds-host.example".to_owned()];
    assert!(can_receive(Some(&u("https://pds.pds-host.example")), &d));
    assert!(can_receive(Some(&u("https://PDS-HOST.example/x")), &d));
    assert!(!can_receive(Some(&u("https://bsky.social")), &d));
    assert!(!can_receive(None, &d));
    assert!(!can_receive(Some(&u("https://pds.pds-host.example")), &[]));
}

/// The account screen shows a moderator the composer under the fixed
/// warning; triage gets neither composer nor panel form; no record text is
/// pre-filled.
#[crate::testing::cairn_test]
async fn the_composer_is_for_moderators(pool: PgPool) {
    let e = env(&pool, &["pds.example"]).await;
    let (m, _) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (t, _) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let (s, page) = e.get(&m, "/ui/subject", &[("subject", AUTHOR)]).await;
    assert_eq!(s, 200, "{page}");
    let page = unescape(&page);
    assert!(page.contains("Communication"));
    assert!(page.contains(EMAIL_WARNING), "{page}");
    assert!(page.contains("id=\"email-account\""));
    assert!(page.contains("id=\"email-panel\""));
    assert!(page.contains(&format!("hx-post=\"{STAGE_PATH}\"")));
    let (_, page) = e.get(&t, "/ui/subject", &[("subject", AUTHOR)]).await;
    assert!(!page.contains("id=\"email-account\""));
    assert!(!page.contains("id=\"email-panel\""));
    let (s, _) = e
        .get(&t, COMPOSE_PATH, &[("did", AUTHOR), ("mode", "account")])
        .await;
    assert_eq!(s, 403);
}

/// The receive check: an account whose PDS is not listed gets the
/// sentence and Send anyway in place of the composer; Send anyway opens it.
#[crate::testing::cairn_test]
async fn an_unlisted_pds_offers_send_anyway(pool: PgPool) {
    let e = env(&pool, &["pds-host.example"]).await;
    let (m, _) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (_, page) = e.get(&m, "/ui/subject", &[("subject", AUTHOR)]).await;
    let page = unescape(&page);
    assert!(page.contains(CANT_RECEIVE));
    assert!(page.contains("Send anyway"));
    let (s, frag) = e
        .get(
            &m,
            COMPOSE_PATH,
            &[("did", AUTHOR), ("mode", "account"), ("anyway", "on")],
        )
        .await;
    assert_eq!(s, 200);
    assert!(frag.contains("name=\"subject_line\""));
}

/// Staging sends nothing and writes nothing (the countdown
/// box carries the send form, triggered after 10 s); Undo puts the
/// composer back, again sending nothing; the countdown's own post sends
/// once, rendered from markdown.
#[crate::testing::cairn_test]
async fn undo_sends_nothing_and_the_countdown_sends_once(pool: PgPool) {
    let e = env(&pool, &["pds.example"]).await;
    let (m, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let draft = [
        ("csrf", csrf.as_str()),
        ("did", AUTHOR),
        ("mode", "account"),
        ("subject_line", "Hello"),
        ("content", "Hi **{{handle}}**\n\n<script>x</script>"),
        ("comment", "note"),
    ];
    let (s, frag) = e.post(&m, STAGE_PATH, &draft).await;
    assert_eq!(s, 200, "{frag}");
    assert!(frag.contains("hx-trigger=\"load delay:10s\""), "{frag}");
    assert!(frag.contains(SENDING));
    assert!(frag.contains("Undo"));
    assert!(e.mailer.sends().is_empty());
    assert_eq!(emails(&pool).await, 0);
    let (s, frag) = e.post(&m, COMPOSE_PATH, &draft).await;
    assert_eq!(s, 200);
    assert!(
        frag.contains("name=\"subject_line\" value=\"Hello\""),
        "{frag}"
    );
    assert!(e.mailer.sends().is_empty());
    assert_eq!(emails(&pool).await, 0);
    // The countdown ends.
    let (s, frag) = e.post(&m, SEND_PATH, &draft).await;
    assert_eq!(s, 200, "{frag}");
    assert!(frag.contains(DELIVERED), "{frag}");
    let sends = e.mailer.sends();
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].subject, "Hello");
    assert!(
        sends[0].content.contains("<strong>author.example</strong>"),
        "{}",
        sends[0].content
    );
    assert!(!sends[0].content.contains("<script"), "raw HTML dropped");
    assert_eq!(emails(&pool).await, 1);
    // A CSRF-less send is refused before anything.
    let (s, _) = e.post(&m, SEND_PATH, &draft[1..]).await;
    assert_eq!(s, 403);
    assert_eq!(e.mailer.sends().len(), 1);
}

/// The `###…###` guard must be confirmed before the countdown.
#[crate::testing::cairn_test]
async fn the_placeholder_guard_must_be_confirmed(pool: PgPool) {
    let e = env(&pool, &["pds.example"]).await;
    let (m, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let mut draft = vec![
        ("csrf", csrf.as_str()),
        ("did", AUTHOR),
        ("mode", "account"),
        ("subject_line", "s"),
        ("content", "Dear ### name ###"),
    ];
    let (_, frag) = e.post(&m, STAGE_PATH, &draft).await;
    assert!(frag.contains("email-guard"), "{frag}");
    assert!(!frag.contains("load delay:10s"));
    draft.push(("confirmed", "on"));
    let (_, frag) = e.post(&m, STAGE_PATH, &draft).await;
    assert!(frag.contains("load delay:10s"), "{frag}");
}

/// A `busy` outcome says Not attempted and offers Send again,
/// which carries the same text and no strike fields (the panel's policy and
/// severity are dropped), so the strikes count once.
#[crate::testing::cairn_test]
async fn send_again_after_busy_carries_no_strikes(pool: PgPool) {
    let e = env(&pool, &["pds.example"]).await;
    let (m, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    e.mailer.answer(Outcome::NotDelivered(NotDelivered::Busy));
    let draft = [
        ("csrf", csrf.as_str()),
        ("did", AUTHOR),
        ("mode", "panel"),
        ("subject_line", "s"),
        ("content", "c"),
    ];
    let (s, frag) = e.post(&m, SEND_PATH, &draft).await;
    assert_eq!(s, 200, "{frag}");
    assert!(frag.contains(NOT_ATTEMPTED), "{frag}");
    assert!(frag.contains("Send again"));
    assert!(frag.contains("name=\"resend\" value=\"on\""));
    assert!(unescape(&frag).contains(RESEND_NOTE));
    // Send again, even with strike fields posted, sends none.
    let again = [
        ("csrf", csrf.as_str()),
        ("did", AUTHOR),
        ("mode", "panel"),
        ("subject_line", "s"),
        ("content", "c"),
        ("policy", "spam"),
        ("severity", "sev-1"),
        ("resend", "on"),
    ];
    let (s, frag) = e.post(&m, STAGE_PATH, &again).await;
    assert_eq!(s, 200);
    assert!(frag.contains("name=\"policy\" value=\"\""), "{frag}");
    let (s, frag) = e.post(&m, SEND_PATH, &again).await;
    assert_eq!(s, 200, "{frag}");
    assert!(frag.contains(DELIVERED));
    let strikes: Vec<Option<i32>> = sqlx::query_scalar(
        "SELECT strike_count FROM moderation_event WHERE action = 'modEventEmail' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(strikes, vec![None, None]);
    assert_eq!(e.mailer.sends().len(), 2);
}

/// An email event's content is shown as escaped
/// source text, never markup; a not-delivered latest email gets the
/// account screen's sentence; an email logged without content says so;
/// the Activity screen's "Email not delivered" filter keeps only those.
#[crate::testing::cairn_test]
async fn email_events_show_as_text_with_their_badges(pool: PgPool) {
    let e = env(&pool, &["pds.example"]).await;
    let (m, _) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let write = |content: Option<&'static str>, delivered: bool| {
        let pool = pool.clone();
        async move {
            let mut ev = Event::new(
                EventType::Email,
                Subject::account(AUTHOR).unwrap(),
                MODERATOR,
            );
            ev.email_subject_line = Some("Subj".into());
            ev.email_content = content.map(str::to_owned);
            ev.email_is_delivered = delivered;
            let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
            let w = crate::model::events::write_event(&mut tx, &ev)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            w.event_id
        }
    };
    let logged = write(None, true).await;
    let delivered = write(Some("<p>fine</p>"), true).await;
    let failed = write(
        Some("<script>alert(1)</script><img src=x onerror=alert(2)>"),
        false,
    )
    .await;
    let (_, page) = e.get(&m, "/ui/subject", &[("subject", AUTHOR)]).await;
    assert!(!page.contains("<script>alert"), "never markup");
    assert!(!page.contains("<img src=x"), "never markup");
    assert!(
        page.contains("&lt;script&gt;alert(1)&lt;"),
        "escaped source"
    );
    let text = unescape(&page);
    assert!(text.contains(LAST_NOT_DELIVERED), "{text}");
    assert!(text.contains(crate::ui::screens::LOGGED_ONLY));
    assert!(text.contains("Not delivered"));
    let (_, all) = e.get(&m, "/ui/activity", &[]).await;
    let cell = |id: i64| format!("data-event=\"{id}\"");
    for id in [logged, delivered, failed] {
        assert!(all.contains(&cell(id)), "{id}");
    }
    let (_, only) = e.get(&m, "/ui/activity", &[("undelivered", "on")]).await;
    assert!(only.contains(&cell(failed)));
    assert!(!only.contains(&cell(delivered)));
    assert!(!only.contains(&cell(logged)));
}

/// The email bodies are for `privacy.view` holders on every screen: the
/// subject screen, the Activity screen and the Scheduled actions screen show a
/// moderator the email event's and the scheduled takedown's bodies, and show
/// triage their lengths instead; both see the subject lines. The work
/// layouts' case history names the email and quotes neither body, for
/// either role.
#[crate::testing::cairn_test]
async fn the_email_bodies_are_shown_to_privacy_view_holders_only(pool: PgPool) {
    const BODY: &str = "KRYPHOCRON-BODY-MARK-83";
    const SCHEDULED: &str = "SCHEDULED-BODY-MARK-91";
    let e = env(&pool, &["pds.example"]).await;
    let (m, _) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (t, _) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let mut ev = Event::new(
        EventType::Email,
        Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    ev.email_subject_line = Some("Subj-line".into());
    ev.email_content = Some(BODY.into());
    ev.email_is_delivered = true;
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    crate::model::events::write_event(&mut tx, &ev)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    sqlx::query(
        "INSERT INTO scheduled_action
             (action, event_data, did, execute_at, created_by, created_at, updated_at, status)
         VALUES ('takedown', $1, $2, clock_timestamp() + interval '1 day', $3,
                 clock_timestamp(), clock_timestamp(), 'pending')",
    )
    .bind(serde_json::json!({
        "$type": crate::model::scheduled::TAKEDOWN_TYPE,
        "emailSubject": "Sched-line",
        "emailContent": SCHEDULED,
    }))
    .bind(AUTHOR)
    .bind(MODERATOR)
    .execute(&pool)
    .await
    .unwrap();
    // An open report, so the account has a case.
    crate::testing::fixtures::ReportFixture::new(&crate::testing::fixtures::TestSubject::account(
        AUTHOR,
    ))
    .insert(&pool)
    .await;
    let body_note = crate::auth::privacy::hidden_note(BODY);
    let scheduled_note = crate::auth::privacy::hidden_note(SCHEDULED);

    type Screen<'a> = (&'a str, Vec<(&'a str, &'a str)>, bool, bool);
    let screens: [Screen; 3] = [
        ("/ui/subject", vec![("subject", AUTHOR)], true, true),
        ("/ui/activity", vec![], true, false),
        ("/ui/scheduled-actions", vec![], false, true),
    ];
    for (path, query, email, scheduled) in &screens {
        let (s, page) = e.get(&m, path, query).await;
        assert_eq!(s, 200, "{path}: {page}");
        let page = unescape(&page);
        if *email {
            assert!(page.contains(BODY), "{path}: {page}");
            assert!(page.contains("Subj-line"), "{path}");
        }
        if *scheduled {
            assert!(page.contains(SCHEDULED), "{path}: {page}");
            assert!(page.contains("Sched-line"), "{path}");
        }
        assert!(
            !page.contains(&body_note) && !page.contains(&scheduled_note),
            "{path}"
        );

        let (s, page) = e.get(&t, path, query).await;
        assert_eq!(s, 200, "{path}: {page}");
        let page = unescape(&page);
        assert!(
            !page.contains(BODY) && !page.contains(SCHEDULED),
            "{path}: {page}"
        );
        if *email {
            assert!(page.contains(&body_note), "{path}: {page}");
            assert!(page.contains("Subj-line"), "{path}");
        }
        if *scheduled {
            assert!(page.contains(&scheduled_note), "{path}: {page}");
            assert!(page.contains("Sched-line"), "{path}");
        }
    }

    // The work layouts' case history.
    for who in [&m, &t] {
        let (s, page) = e
            .get(
                who,
                crate::ui::work::focus::CASE_PATH,
                &[("subject", AUTHOR)],
            )
            .await;
        assert_eq!(s, 200, "{page}");
        let page = unescape(&page);
        assert!(page.contains("emailed the account"), "{page}");
        assert!(!page.contains(BODY) && !page.contains(SCHEDULED), "{page}");
    }
}

/// Triage gets no templates screen; a moderator creates a template
/// (the note and placeholders shown), sees a duplicate refused on the form,
/// edits it keeping its language, and deletes it once confirmed.
#[crate::testing::cairn_test]
async fn the_templates_screen(pool: PgPool) {
    let e = env(&pool, &[]).await;
    let (m, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (t, _) = sign_in(&pool, TRIAGE, Role::Triage).await;
    assert_eq!(e.get(&t, TEMPLATES_PATH, &[]).await.0, 403);
    let (s, page) = e.get(&m, TEMPLATES_PATH, &[]).await;
    assert_eq!(s, 200);
    let page = unescape(&page);
    assert!(page.contains(TEMPLATE_NOTE));
    assert!(page.contains(PLACEHOLDERS));
    let create = [
        ("csrf", csrf.as_str()),
        ("name", "Warn"),
        ("subject", "Notice"),
        ("lang", "pt-BR"),
        ("content", "Hi {{handle}}"),
    ];
    let (s, _) = e
        .post(&m, "/ui/communication-templates/create", &create)
        .await;
    assert_eq!(s, 303);
    let (s, page) = e
        .post(&m, "/ui/communication-templates/create", &create)
        .await;
    assert_eq!(s, 400);
    assert!(unescape(&page).contains("Warn already exists. Please choose a different name."));
    let id: i64 = sqlx::query_scalar("SELECT id FROM communication_template")
        .fetch_one(&pool)
        .await
        .unwrap();
    let path = format!("/ui/communication-templates/{id}");
    let (s, page) = e.get(&m, &path, &[]).await;
    assert_eq!(s, 200);
    assert!(page.contains("value=\"pt-BR\""), "the language is kept");
    let (s, _) = e
        .post(
            &m,
            &format!("{path}/edit"),
            &[
                ("csrf", csrf.as_str()),
                ("name", "Warn"),
                ("subject", "Notice 2"),
                ("lang", "pt-BR"),
                ("content", "Hi"),
            ],
        )
        .await;
    assert_eq!(s, 303);
    let (lang, subject, by): (Option<String>, Option<String>, String) = sqlx::query_as(
        "SELECT lang, subject, last_updated_by FROM communication_template WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (lang.as_deref(), subject.as_deref(), by.as_str()),
        (Some("pt-BR"), Some("Notice 2"), MODERATOR)
    );
    // The composer's picker fills from it.
    let (_, frag) = e
        .get(
            &m,
            COMPOSE_PATH,
            &[
                ("did", AUTHOR),
                ("mode", "account"),
                ("anyway", "on"),
                ("template", &id.to_string()),
            ],
        )
        .await;
    assert!(frag.contains("value=\"Notice 2\""), "{frag}");
    // Delete needs the box.
    let (s, _) = e
        .post(&m, &format!("{path}/delete"), &[("csrf", csrf.as_str())])
        .await;
    assert_eq!(s, 400);
    let (s, _) = e
        .post(
            &m,
            &format!("{path}/delete"),
            &[("csrf", csrf.as_str()), ("confirm", "on")],
        )
        .await;
    assert_eq!(s, 303);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM communication_template")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// The instance policy list and severity levels, with `{{recordContent}}`
/// in operator text.
async fn configure_policies(pool: &PgPool) {
    use crate::model::settings::{self, ROLE_ADMIN, Scope, Upsert};
    use serde_json::json;
    let svc = config_with("postgres://u@h/d", "/k", "")
        .config
        .service
        .did
        .as_str()
        .to_owned();
    for (key, value) in [
        (
            settings::POLICY_LIST,
            json!({"spam": {"name": "spam", "description": "d",
                            "url": "https://rules.example/spam",
                            "emailSummary": "About spam.",
                            "emailBullets": "- quoting {{recordContent}} here",
                            "emailExtraNotes": "Extra notes."}}),
        ),
        (
            settings::SEVERITY_LEVELS,
            json!({"minor": {"strikeCount": 1,
                             "accountEmailSummary": "Account summary {{RecordContent}}.",
                             "contentEmailSummary": "This post {{recordContent}} broke rules."}}),
        ),
    ] {
        settings::upsert(
            pool,
            crate::model::labeler::PRIMARY,
            &svc,
            "did:plc:configadminzaaaaaaaaaaaa",
            Role::Admin,
            &Upsert {
                key: key.into(),
                scope: Scope::Instance,
                value,
                description: None,
                manager_role: Some(ROLE_ADMIN.into()),
            },
        )
        .await
        .unwrap();
    }
}

/// With the strike-email template configured and the
/// account's PDS listed, the takedown form carries the automated email
/// slot; the composed email names the handle and the linked policy, carries
/// no "Bluesky" string and no `{{recordContent}}` value; after the takedown
/// the page shows it in its countdown (nothing sent yet); its send is an
/// account email with the takedown's comment and no strike fields. With
/// the PDS not listed, the form says the account cannot be emailed.
#[crate::testing::cairn_test]
async fn the_automated_strike_email(pool: PgPool) {
    use crate::ui::actions::ACTION_PATH;
    use crate::ui::automated::{AUTOMATED_PATH, CANT_EMAIL};
    configure_policies(&pool).await;
    let t = crate::communication::templates::create(
        &pool,
        1,
        MODERATOR,
        &crate::communication::templates::NewTemplate {
            name: "strike".into(),
            content_markdown: "unused".into(),
            subject: "s".into(),
            lang: None,
        },
    )
    .await
    .unwrap();
    let panel = |domain: &str| PanelConfig {
        email_pds_domains: vec![domain.to_owned()],
        strike_email_template_id: Some(t.id),
        service_name: "Example Moderation".to_owned(),
        ..PanelConfig::default()
    };
    let e = env_with(&pool, panel("pds.example")).await;
    let (m, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (_, page) = e.get(&m, "/ui/subject", &[("subject", AUTHOR)]).await;
    let page = unescape(&page);
    assert!(page.contains("auto-email-slot"), "{page}");
    assert!(page.contains(AUTOMATED_PATH));
    let (s, frag) = e
        .get(
            &m,
            AUTOMATED_PATH,
            &[
                ("subject", AUTHOR),
                ("policy", "spam"),
                ("severity", "minor"),
                ("duration", "24"),
            ],
        )
        .await;
    assert_eq!(s, 200, "{frag}");
    let frag = unescape(&frag);
    assert!(
        frag.contains("Account Notice - Community Guidelines Violation"),
        "{frag}"
    );
    assert!(frag.contains("@author.example"), "{frag}");
    assert!(frag.contains("[spam](https://rules.example/spam)"));
    assert!(frag.contains("you can appeal in the app"));
    assert!(frag.contains("Example Moderation"));
    assert!(frag.contains("You now have 1 total strikes."), "{frag}");
    assert!(!frag.contains("Bluesky"), "{frag}");
    assert!(!frag.to_lowercase().contains("recordcontent"), "{frag}");
    // No policy picked: nothing composed.
    let (_, empty) = e.get(&m, AUTOMATED_PATH, &[("subject", AUTHOR)]).await;
    assert!(empty.trim().is_empty());

    // The takedown, then the countdown page.
    let content = "Hi @author.example, policy spam.";
    let r = e
        .http
        .post(format!("http://{}{ACTION_PATH}", e.addr))
        .header("cookie", &m)
        .form(&[
            ("csrf", csrf.as_str()),
            ("subject", AUTHOR),
            ("action", "modEventTakedown"),
            ("duration", "24"),
            ("policy", "spam"),
            ("severity", "minor"),
            ("comment", "td note"),
            ("auto_email", "on"),
            ("auto_subject", "Account Notice"),
            ("auto_content", content),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body = r.text().await.unwrap();
    assert!(body.contains("id=\"email-auto\""), "{body}");
    assert!(body.contains("load delay:10s"), "{body}");
    assert!(
        e.mailer.sends().is_empty(),
        "nothing sent before the countdown"
    );
    let (s, frag) = e
        .post(
            &m,
            SEND_PATH,
            &[
                ("csrf", csrf.as_str()),
                ("did", AUTHOR),
                ("mode", "auto"),
                ("subject_line", "Account Notice"),
                ("content", content),
                ("comment", "td note"),
            ],
        )
        .await;
    assert_eq!(s, 200, "{frag}");
    let (comment, strikes, record_path): (Option<String>, Option<i32>, String) = sqlx::query_as(
        "SELECT comment, strike_count, subject_record_path FROM moderation_event
         WHERE action = 'modEventEmail'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (comment.as_deref(), strikes, record_path.as_str()),
        (Some("td note"), None, "")
    );
    let takedown_strikes: Option<i32> = sqlx::query_scalar(
        "SELECT strike_count FROM moderation_event WHERE action = 'modEventTakedown'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        takedown_strikes,
        Some(1),
        "the takedown carries the strikes"
    );

    // An unlisted PDS: the form says the account cannot be emailed.
    let other = env_with(&pool, panel("pds-host.example")).await;
    let fresh = "did:plc:freshauthorzaaaaaaaaaaaa";
    let mut c = pool.acquire().await.unwrap();
    did::store_with_snapshot(&mut c, &author_doc(fresh))
        .await
        .unwrap();
    drop(c);
    let (_, page) = other.get(&m, "/ui/subject", &[("subject", fresh)]).await;
    let page = unescape(&page);
    assert!(page.contains(CANT_EMAIL), "{page}");
    assert!(!page.contains("auto-email-slot"));
}

// ---- The workspace's email ----

/// A stored identity for `did` with `handle`.
async fn stored(pool: &PgPool, did: &str, handle: &str) {
    let doc = crate::clients::did::DidDocument {
        also_known_as: vec![format!("at://{handle}")],
        ..author_doc(did)
    };
    let mut c = pool.acquire().await.unwrap();
    did::store_with_snapshot(&mut c, &doc).await.unwrap();
}

/// The PLC stub serves `did`'s document with `handle`; cairn stores none.
fn resolvable(e: &Env, did: &str, handle: &str) {
    let doc = crate::clients::did::DidDocument {
        also_known_as: vec![format!("at://{handle}")],
        ..author_doc(did)
    };
    e._xrpc.plc.script(
        "GET",
        &format!("/{did}"),
        [crate::testing::Reply::json(
            200,
            &serde_json::to_value(&doc).unwrap(),
        )],
    );
}

async fn ws_post(e: &Env, cookie: &str, form: &[(String, String)]) -> (u16, String) {
    let refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    e.post(cookie, crate::ui::workspace::EMAIL_PATH, &refs)
        .await
}

fn ws_form(csrf: &str, content: &str, subjects: &[String]) -> Vec<(String, String)> {
    let mut f: Vec<(String, String)> = [
        ("csrf", csrf),
        ("action", "modEventComment"),
        ("comment", "note"),
        ("subject_line", "Notice"),
        ("content", content),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for s in subjects {
        f.push(("subject".to_owned(), s.clone()));
    }
    f
}

#[test]
fn a_handle_placeholder_is_found_case_insensitively() {
    use crate::ui::workspace::needs_handle;
    assert!(needs_handle("Hi {{handle}}"));
    assert!(needs_handle("Hi {{HanDle}}"));
    assert!(!needs_handle("Hi {{ handle }}"));
    assert!(!needs_handle("Hi handle"));
}

/// The workspace's email posts one chunk of 25 at a
/// time under `/ui/email/`, the next carried in the answer; every account
/// gets its own `{{handle}}` (any case), from the stored identity or, for an
/// account cairn stores none for, an identity resolution; an account with
/// neither is refused, as is a record subject; each email carries only the
/// subject line, the content and the comment, with the workspace `modTool`.
#[crate::testing::cairn_test]
async fn the_workspace_emails_in_chunks_of_25(pool: PgPool) {
    use crate::ui::workspace::{EMAIL_PATH, NO_HANDLE, TOOL, set_batch_id};
    let e = env(&pool, &["pds.example"]).await;
    let (m, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    set_batch_id(&pool, MODERATOR, "mail-batch").await.unwrap();
    let mut subjects: Vec<String> = Vec::new();
    for i in 0..24 {
        let did = crate::testing::plc(&format!("wsmail{i:02}"));
        stored(&pool, &did, &format!("h{i}.example")).await;
        subjects.push(did);
    }
    resolvable(&e, "did:plc:wsresolvedzaaaaaaaaaaaaa", "resolved.example");
    subjects.push("did:plc:wsresolvedzaaaaaaaaaaaaa".to_owned());
    // The second chunk.
    subjects.push("did:plc:wsnohandlezaaaaaaaaaaaaa".to_owned());
    subjects.push("at://did:plc:wsmailoozaaaaaaaaaaaaaaa/app.bsky.feed.post/1".to_owned());
    stored(&pool, "did:plc:wsmail24zaaaaaaaaaaaaaaa", "h24.example").await;
    subjects.push("did:plc:wsmail24zaaaaaaaaaaaaaaa".to_owned());

    let (s, body) = ws_post(&e, &m, &ws_form(&csrf, "Hi {{HANDLE}}!", &subjects)).await;
    assert_eq!(s, 200, "{body}");
    let body = unescape(&body);
    assert!(body.contains("25 of 25 done"), "{body}");
    assert!(body.contains("3 more selected"), "{body}");
    assert!(body.contains(&format!("action=\"{EMAIL_PATH}\"")), "{body}");
    assert!(body.contains("name=\"total\" value=\"28\""), "{body}");
    let sends = e.mailer.sends();
    assert_eq!(sends.len(), 25, "no post exceeds one chunk");
    for send in &sends {
        let want = match send.did.as_str() {
            "did:plc:wsresolvedzaaaaaaaaaaaaa" => "resolved.example".to_owned(),
            d => format!(
                "h{}.example",
                d.trim_start_matches("did:plc:wsmail")
                    .trim_end_matches('a')
                    .trim_end_matches('z')
                    .replace('o', "0")
                    .replace('l', "1")
                    .replace('b', "8")
                    .replace('g', "9")
                    .parse::<u32>()
                    .unwrap()
            ),
        };
        assert_eq!(send.content, format!("<p>Hi {want}!</p>\n"), "{}", send.did);
        assert_eq!(send.subject, "Notice");
        assert_eq!(send.wait, crate::communication::send::INTERACTIVE_WAIT);
    }
    type Row = (
        Option<i32>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT strike_count, severity_level, policies, comment, mod_tool_name, mod_tool_batch_id
             FROM moderation_event WHERE action = 'modEventEmail'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 25);
    for r in &rows {
        assert_eq!(
            r,
            &(
                None,
                None,
                None,
                Some("note".to_owned()),
                Some(TOOL.to_owned()),
                Some("mail-batch".to_owned())
            )
        );
    }

    // The next chunk, as the answer carries it.
    let mut next = ws_form(&csrf, "Hi {{HANDLE}}!", &subjects[25..]);
    next.push(("total".to_owned(), "28".to_owned()));
    let (s, body) = ws_post(&e, &m, &next).await;
    assert_eq!(s, 200, "{body}");
    let body = unescape(&body);
    assert!(body.contains("1 of 3 done"), "{body}");
    assert!(!body.contains("more selected"));
    assert!(body.contains(NO_HANDLE), "{body}");
    assert!(
        body.contains(crate::model::events::EMAIL_REPO_ONLY),
        "{body}"
    );
    assert_eq!(e.mailer.sends().len(), 26);
    assert_eq!(emails(&pool).await, 26, "a refused account writes nothing");
}

/// Empty content refuses the whole submit, triage cannot email, and a
/// `busy` account says not attempted with Send again, which posts that
/// account alone; the screen offers the Email button to moderators only.
#[crate::testing::cairn_test]
async fn the_workspace_email_refusals_and_send_again(pool: PgPool) {
    use crate::ui::workspace::{EMAIL_PATH, NO_CONTENT, WORKSPACE_PATH, add};
    let e = env(&pool, &["pds.example"]).await;
    let (m, csrf) = sign_in(&pool, MODERATOR, Role::Moderator).await;
    let (t, tcsrf) = sign_in(&pool, TRIAGE, Role::Triage).await;
    let one = [AUTHOR.to_owned()];
    let (s, body) = ws_post(&e, &m, &ws_form(&csrf, "  \n", &one)).await;
    assert_eq!(s, 400);
    assert!(body.contains(NO_CONTENT), "{body}");
    let (s, _) = ws_post(&e, &t, &ws_form(&tcsrf, "Hi", &one)).await;
    assert_eq!(s, 403);
    assert!(e.mailer.sends().is_empty());
    assert_eq!(emails(&pool).await, 0);

    e.mailer.answer(Outcome::NotDelivered(NotDelivered::Busy));
    let (s, body) = ws_post(&e, &m, &ws_form(&csrf, "Hi", &one)).await;
    assert_eq!(s, 200, "{body}");
    let body = unescape(&body);
    assert!(body.contains("not attempted"), "{body}");
    assert!(body.contains("Send again"), "{body}");
    assert!(
        body.contains(&format!("name=\"subject\" value=\"{AUTHOR}\"")),
        "{body}"
    );
    assert!(body.contains("name=\"total\" value=\"1\""), "{body}");
    let mut again = ws_form(&csrf, "Hi", &[]);
    again.push(("total".to_owned(), "1".to_owned()));
    again.push(("subject".to_owned(), AUTHOR.to_owned()));
    let (s, body) = ws_post(&e, &m, &again).await;
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("delivered (event"), "{body}");
    assert_eq!(e.mailer.sends().len(), 2);

    add(&pool, MODERATOR, AUTHOR).await.unwrap();
    add(&pool, TRIAGE, AUTHOR).await.unwrap();
    let (_, page) = e.get(&m, WORKSPACE_PATH, &[]).await;
    let page = unescape(&page);
    assert!(
        page.contains(&format!("formaction=\"{EMAIL_PATH}\"")),
        "{page}"
    );
    assert!(page.contains(EMAIL_WARNING));
    let (_, page) = e.get(&t, WORKSPACE_PATH, &[]).await;
    assert!(!page.contains(EMAIL_PATH));
}

/// The per-recipient handle lookup writes no row, whether it
/// reads the stored identity or resolves the DID.
#[crate::testing::cairn_test]
async fn the_handle_lookup_writes_no_rows(pool: PgPool) {
    use crate::ui::workspace::recipient_handle;
    let e = env(&pool, &["pds.example"]).await;
    resolvable(&e, "did:plc:wslookupzaaaaaaaaaaaaaaa", "lookup.example");
    let rows = |pool: PgPool| async move {
        let n: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM stored_did_document),
                    (SELECT count(*) FROM tracked_account),
                    (SELECT count(*) FROM moderation_event)",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        n
    };
    let before = rows(pool.clone()).await;
    assert_eq!(
        recipient_handle(&e.ui, "did:plc:wslookupzaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .as_deref(),
        Some("lookup.example")
    );
    assert_eq!(
        recipient_handle(&e.ui, AUTHOR).await.unwrap().as_deref(),
        Some("author.example"),
        "the stored identity"
    );
    assert_eq!(
        recipient_handle(&e.ui, "did:plc:wsnobodyzaaaaaaaaaaaaaaa")
            .await
            .unwrap(),
        None
    );
    assert_eq!(rows(pool.clone()).await, before);
}
