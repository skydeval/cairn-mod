//! The Team screen's actions and the labeler switcher over HTTP.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use sqlx::PgPool;
use url::Url;

use super::super::oauth::{Client, EcKey};
use super::super::session;
use super::super::status::StatusSources;
use super::super::{Flows, UiState, router};
use crate::auth::roles::{Role, add_member, lookup};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::config_with;

const OWNER: &str = "did:plc:teamownerzaaaaaaaaaaaaaa";
const ADMIN: &str = "did:plc:teamadminzaaaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:teammoderatorzaaaaaaaaaa";
const NEWCOMER: &str = "did:plc:teamnewcomerzaaaaaaaaaaa";

struct Env {
    addr: SocketAddr,
    http: reqwest::Client,
}

async fn env(pool: &PgPool) -> Env {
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
    let scope = crate::model::scope::ScopeHandle::fixed(crate::model::scope::ModeView::Scoped {
        effective: crate::config::Mode::Community,
        observed: crate::config::Mode::Community,
        ceiling: None,
        confirmed_at: Utc::now(),
    });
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
        reasons: crate::model::reasons::ReasonList::default_list().into(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: None,
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(state)).await;
    });
    Env {
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
    }
}

/// `(cookie, csrf)`.
async fn session_of(pool: &PgPool, did: &str) -> (String, String) {
    let token = session::create(pool, did).await.unwrap();
    (
        format!("{}={token}", session::COOKIE),
        session::csrf_of(&token),
    )
}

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

impl Env {
    async fn get(&self, who: &(String, String), p: &str) -> (u16, String) {
        let r = self
            .http
            .get(format!("http://{}{p}", self.addr))
            .header("cookie", &who.0)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    async fn post(&self, who: &(String, String), p: &str, form: &[(&str, &str)]) -> (u16, String) {
        let mut f: Vec<(&str, &str)> = vec![("csrf", who.1.as_str())];
        f.extend_from_slice(form);
        let r = self
            .http
            .post(format!("http://{}{p}", self.addr))
            .header("cookie", &who.0)
            .form(&f)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        match r.headers().get("location") {
            Some(l) => (status, l.to_str().unwrap().to_owned()),
            None => (status, r.text().await.unwrap()),
        }
    }
}

async fn changes(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// From cairn's own Team screen, add a member
/// (DID) with an instance role and a labeler role, change a role, disable
/// and re-enable, remove; each a `config_change` row; refusals for a member
/// without the permission and for a rank violation write nothing.
#[crate::testing::cairn_test]
async fn the_team_screen_adds_changes_disables_and_removes(pool: PgPool) {
    let e = env(&pool).await;
    add_member(&pool, OWNER, Role::Admin).await.unwrap();
    instance(&pool, OWNER, "owner").await;
    add_member(&pool, ADMIN, Role::Admin).await.unwrap();
    instance(&pool, ADMIN, "admin").await;
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    let owner = session_of(&pool, OWNER).await;
    let admin = session_of(&pool, ADMIN).await;
    let moderator = session_of(&pool, MODERATOR).await;

    // Refused: no team.assign; a rank violation (an admin gives admin).
    let before = changes(&pool).await;
    let (code, _) = e
        .post(
            &moderator,
            "/ui/team/add",
            &[("who", NEWCOMER), ("role", "triage")],
        )
        .await;
    assert_eq!(code, 403);
    let (code, body) = e
        .post(
            &admin,
            "/ui/team/add",
            &[("who", NEWCOMER), ("role", "admin")],
        )
        .await;
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("ranked below you"), "{body}");
    let (code, _) = e
        .post(
            &admin,
            "/ui/team/add",
            &[("who", "not a handle!"), ("role", "triage")],
        )
        .await;
    assert_eq!(code, 400, "an unresolvable name is refused, never guessed");
    assert_eq!(changes(&pool).await, before, "no rows on refusal");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM member WHERE did = $1")
        .bind(NEWCOMER)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);

    // Added by the owner: an instance role and a role on the primary.
    let (code, to) = e
        .post(
            &owner,
            "/ui/team/add",
            &[
                ("who", NEWCOMER),
                ("role", "moderator"),
                ("instance_role", "triage"),
            ],
        )
        .await;
    assert_eq!(code, 303, "{to}");
    assert!(to.contains("done="), "{to}");
    let (_, page) = e.get(&owner, &to).await;
    assert!(
        page.contains(&format!("{NEWCOMER} is on the team")),
        "{page}"
    );
    assert_eq!(
        lookup(&pool, NEWCOMER).await.unwrap().map(|g| g.token),
        Some(Role::Moderator)
    );
    // Changed, disabled, re-enabled and removed, by the admin.
    let (code, _) = e
        .post(
            &admin,
            "/ui/team/role",
            &[("did", NEWCOMER), ("role", "triage"), ("labeler", "1")],
        )
        .await;
    assert_eq!(code, 303);
    let (code, _) = e
        .post(
            &admin,
            "/ui/team/flag",
            &[("did", NEWCOMER), ("disabled", "true"), ("labeler", "1")],
        )
        .await;
    assert_eq!(code, 303);
    assert_eq!(
        lookup(&pool, NEWCOMER).await.unwrap(),
        None,
        "disabled here"
    );
    let (code, _) = e
        .post(
            &admin,
            "/ui/team/flag",
            &[("did", NEWCOMER), ("disabled", "false"), ("labeler", "1")],
        )
        .await;
    assert_eq!(code, 303);
    assert!(lookup(&pool, NEWCOMER).await.unwrap().is_some());
    let (code, _) = e
        .post(
            &admin,
            "/ui/team/remove",
            &[("did", NEWCOMER), ("scope", "instance")],
        )
        .await;
    assert_eq!(code, 303);
    assert_eq!(lookup(&pool, NEWCOMER).await.unwrap(), None, "no role left");
    // The admin cannot act on the owner or another admin.
    let (code, _) = e
        .post(
            &admin,
            "/ui/team/roster",
            &[("did", OWNER), ("disabled", "true")],
        )
        .await;
    assert_eq!(code, 400);
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM config_change WHERE id > $1 ORDER BY id")
            .bind(before)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        kinds,
        [
            "assignment_set",
            "assignment_set",
            "assignment_set",
            "assignment_disabled",
            "assignment_enabled",
            "assignment_removed",
            "assignment_removed",
        ]
    );
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    // A member with no role left is gone from both views.
    let (_, page) = e.get(&owner, "/ui/team?scope=instance").await;
    assert!(!page.contains(NEWCOMER), "{page}");
    let (_, page) = e.get(&owner, "/ui/team?labeler=1").await;
    assert!(!page.contains(NEWCOMER), "{page}");
}

/// The switcher lists and selects only labelers where the member has
/// an effective assignment.
#[crate::testing::cairn_test]
async fn the_switcher_selects_only_a_labeler_with_a_role(pool: PgPool) {
    let e = env(&pool).await;
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    let m = session_of(&pool, MODERATOR).await;
    let (code, page) = e.get(&m, "/ui/labeler").await;
    assert_eq!(code, 200);
    assert!(page.contains("value=\"1\""));
    assert!(!page.contains(&format!("value=\"{l2}\"")));
    let (code, _) = e
        .post(
            &m,
            "/ui/labeler",
            &[("labeler", &l2.to_string()), ("to", "/ui/queue")],
        )
        .await;
    assert_eq!(code, 403);
    let selected: i64 = sqlx::query_scalar("SELECT labeler_id FROM ui_session WHERE did = $1")
        .bind(MODERATOR)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(selected, 1);
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT $1, $2, id, false, 'operator', clock_timestamp() FROM role WHERE built_in = 'triage'",
    )
    .bind(MODERATOR)
    .bind(l2)
    .execute(&pool)
    .await
    .unwrap();
    let (code, to) = e
        .post(
            &m,
            "/ui/labeler",
            &[
                ("labeler", &l2.to_string()),
                ("to", "https://evil.example/"),
            ],
        )
        .await;
    assert_eq!(
        (code, to.as_str()),
        (303, "/ui"),
        "an outside `to` goes home"
    );
    let selected: i64 = sqlx::query_scalar("SELECT labeler_id FROM ui_session WHERE did = $1")
        .bind(MODERATOR)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(selected, l2);
}

/// Roles: every member reads it, controls locked with the reason; an
/// owner creates and moves a role; an admin (no `instance.roles`) is
/// refused and nothing is written.
#[crate::testing::cairn_test]
async fn the_roles_tab_edits_with_instance_roles_only(pool: PgPool) {
    let e = env(&pool).await;
    add_member(&pool, OWNER, Role::Admin).await.unwrap();
    instance(&pool, OWNER, "owner").await;
    add_member(&pool, ADMIN, Role::Admin).await.unwrap();
    instance(&pool, ADMIN, "admin").await;
    let owner = session_of(&pool, OWNER).await;
    let admin = session_of(&pool, ADMIN).await;
    let (code, page) = e.get(&admin, "/ui/configure/roles").await;
    assert_eq!(code, 200);
    assert!(page.contains("needs instance.roles"), "{page}");
    assert!(!page.contains("New role"));
    let (_, page) = e.get(&owner, "/ui/configure/roles").await;
    assert!(page.contains("the owner role cannot be changed"));
    assert!(page.contains("New role"));
    let before = changes(&pool).await;
    let (code, _) = e
        .post(
            &admin,
            "/ui/roles/create",
            &[("name", "x"), ("perm", "cases.triage")],
        )
        .await;
    assert_eq!(code, 403);
    assert_eq!(changes(&pool).await, before);
    let (code, _) = e
        .post(
            &owner,
            "/ui/roles/create",
            &[("name", "watchers"), ("perm", "cases.triage")],
        )
        .await;
    assert_eq!(code, 303);
    let (id, rank): (i64, i32) =
        sqlx::query_as("SELECT id, rank FROM role WHERE name = 'watchers'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (code, _) = e
        .post(
            &owner,
            "/ui/roles/move",
            &[("id", &id.to_string()), ("dir", "up")],
        )
        .await;
    assert_eq!(code, 303);
    let moved: i32 = sqlx::query_scalar("SELECT rank FROM role WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(moved, rank - 1);
    assert_eq!(changes(&pool).await, before + 2);
}

/// A member without the permission gets, on each roster route, the same
/// answer for a roster DID and one that is not on it, and for a role name
/// that exists and one that does not. Nothing is written.
#[crate::testing::cairn_test]
async fn roster_routes_refuse_before_reading_the_target(pool: PgPool) {
    let e = env(&pool).await;
    add_member(&pool, OWNER, Role::Admin).await.unwrap();
    instance(&pool, OWNER, "owner").await;
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    let m = session_of(&pool, MODERATOR).await;
    let before = changes(&pool).await;
    let routes: [(&str, &[(&str, &str)]); 6] = [
        ("/ui/team/role", &[("labeler", "1")]),
        ("/ui/team/instance-role", &[]),
        ("/ui/team/flag", &[("labeler", "1"), ("disabled", "true")]),
        ("/ui/team/roster", &[("disabled", "true")]),
        ("/ui/team/remove", &[("scope", "instance")]),
        ("/ui/team/remove", &[("labeler", "1")]),
    ];
    for (route, extra) in routes {
        let mut answers = Vec::new();
        for did in [OWNER, NEWCOMER] {
            for role in ["triage", "no-such-role"] {
                let mut form = vec![("did", did), ("role", role)];
                form.extend_from_slice(extra);
                answers.push(e.post(&m, route, &form).await);
            }
        }
        assert_eq!(answers[0].0, 403, "{route}: {}", answers[0].1);
        for a in &answers {
            assert_eq!(a, &answers[0], "{route}");
        }
    }
    let mut answers = Vec::new();
    for did in [OWNER, NEWCOMER] {
        for role in ["triage", "no-such-role"] {
            answers.push(
                e.post(
                    &m,
                    "/ui/team/add",
                    &[("who", did), ("role", role), ("instance_role", role)],
                )
                .await,
            );
        }
    }
    assert_eq!(answers[0].0, 403, "{}", answers[0].1);
    for a in &answers {
        assert_eq!(a, &answers[0], "add");
    }
    assert_eq!(changes(&pool).await, before, "no rows on refusal");
}

/// The roster lists a member by verified handle, the DID kept as the
/// tooltip and in every form; a handle only stored, never verified, is not
/// shown: the DID is.
#[crate::testing::cairn_test]
async fn the_roster_shows_members_by_verified_handle(pool: PgPool) {
    const SHOWN: &str = "did:plc:teamhandleshownzaaaaaaaa";
    const STORED: &str = "did:plc:teamhandlestoredzaaaaaaa";
    let e = env(&pool).await;
    add_member(&pool, ADMIN, Role::Admin).await.unwrap();
    add_member(&pool, SHOWN, Role::Moderator).await.unwrap();
    add_member(&pool, STORED, Role::Moderator).await.unwrap();
    sqlx::query("UPDATE member SET handle = 'unverified.test' WHERE did = $1")
        .bind(STORED)
        .execute(&pool)
        .await
        .unwrap();
    super::super::handles::names().note(SHOWN, Some("shown.test".to_owned()));
    let admin = session_of(&pool, ADMIN).await;
    let (code, page) = e.get(&admin, "/ui/team").await;
    assert_eq!(code, 200);
    assert!(
        page.contains(&format!(
            "<code class=\"did\"><span class=\"acct\" title=\"{SHOWN}\">@shown.test</span></code>"
        )),
        "{page}"
    );
    assert!(page.contains(&format!(
        "<input type=\"hidden\" name=\"did\" value=\"{SHOWN}\">"
    )));
    assert!(
        page.contains(&format!("<code class=\"did\">{STORED}</code>")),
        "{page}"
    );
    assert!(!page.contains("unverified.test"), "{page}");
}
