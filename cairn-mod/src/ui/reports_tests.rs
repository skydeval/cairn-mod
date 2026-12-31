//! The Reports screen: each filter against rows that must and must
//! not match, the status tabs, paging and the htmx swap, no gated field in
//! any response, strict queues hidden from the selector, the former-member
//! mark, and the sign-in redirect. The shared env serves the report
//! detail's tests too.

use std::net::SocketAddr;
use std::sync::Arc;

use chrono::{Duration, SubsecRound, Utc};
use serde_json::json;
use sqlx::PgPool;
use url::Url;

use super::oauth::{Client, EcKey};
use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::config::Mode;
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::model::record::{encode_block, value_from_json};
use crate::outbox::pusher::PusherHandle;
use crate::testing::config_with;
use crate::testing::fixtures::{ReportFixture, TestSubject, VersionFixture};
use crate::xrpc::emit_event::EmitRoute;

pub(super) const ADMIN: &str = "did:plc:reportsadminzaaaaaaaaaaa";
pub(super) const MODERATOR: &str = "did:plc:reportsmoderatorzaaaaaaa";
pub(super) const TRIAGE: &str = "did:plc:reportstriagezaaaaaaaaaa";
pub(super) const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
pub(super) const RUDE: &str = "tools.ozone.report.defs#reasonRude";
pub(super) const SECRET_TEXT: &str = "SECRET-REPORT-WORDS";
const CID_A: &str = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm";

#[derive(Debug)]
struct NoE1;

impl crate::model::scope::MembershipSource for NoE1 {
    async fn memberships(
        &self,
        _dids: &[String],
        _caller: crate::model::scope::E1Caller,
    ) -> Result<crate::model::scope::Memberships, crate::model::scope::E1Failed> {
        Err(crate::model::scope::E1Failed)
    }
}

pub(super) struct Env {
    /// Kept for the PLC stub's life (with the emit route).
    _xrpc: Option<crate::xrpc::tests::Env>,
    pub(super) addr: SocketAddr,
    pub(super) http: reqwest::Client,
    /// The intake's E5 fake (with the emit route).
    index: Option<Arc<crate::intake::tests::Index>>,
    /// The intake's E1 fake (with the emit route).
    pub(super) e1: Option<Arc<crate::intake::tests::E1>>,
}

/// A signed-in member: the cookie header and the CSRF token.
pub(super) struct Who {
    pub(super) cookie: String,
    pub(super) csrf: String,
}

pub(super) async fn signed_in_as(pool: &PgPool, did: &str, role: Role) -> Who {
    if roles::lookup(pool, did).await.unwrap().is_none() {
        add_member(pool, did, role).await.unwrap();
    }
    let token = session::create(pool, did).await.unwrap();
    Who {
        cookie: format!("{}={token}", session::COOKIE),
        csrf: session::csrf_of(&token),
    }
}

/// The UI; with `emit`, over the real `emitEvent` route (intake fakes, as
/// the action panels' tests).
pub(super) async fn env(pool: &PgPool, emit: bool) -> Env {
    env_with(pool, emit, None, None, None).await
}

/// The UI over the real `emitEvent` route, with a verifier.
pub(super) async fn env_verifying(pool: &PgPool, ui: verification::VerificationUi) -> Env {
    env_with(pool, true, None, None, Some(ui)).await
}

/// The UI over `service` in place of the source clients.
pub(super) async fn env_serving(pool: &PgPool, service: Arc<dyn service::UiService>) -> Env {
    env_with(pool, false, None, Some(service), None).await
}

/// The UI without the emit route, its header and screens reading `mode`.
pub(super) async fn env_in(pool: &PgPool, mode: Mode) -> Env {
    env_with(pool, false, Some(mode), None, None).await
}

async fn env_with(
    pool: &PgPool,
    emit: bool,
    mode: Option<Mode>,
    given: Option<Arc<dyn service::UiService>>,
    verifying: Option<verification::VerificationUi>,
) -> Env {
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
    let (xrpc, service, scope, index, e1): (_, Option<Arc<dyn service::UiService>>, _, _, _) =
        if emit {
            let xrpc = crate::xrpc::tests::env(pool).await;
            let h =
                crate::intake::tests::intake(pool, crate::intake::tests::scoped(Mode::Community));
            let scope = h.scope.clone();
            let index = h.index.clone();
            let e1 = h.membership.clone();
            let route = EmitRoute {
                app: xrpc.state.clone(),
                intake: Arc::new(h),
                background: Arc::new(crate::intake::tests::Index::default()),
                reasons: ReasonList::default_list().into(),
                label_values: LabelValues::default_set().into(),
                pusher: Some(PusherHandle::new()),
                mailer: None,
            };
            let service: Arc<dyn service::UiService> = Arc::new(route);
            (Some(xrpc), Some(service), scope, Some(index), Some(e1))
        } else if let Some(m) = mode {
            let scope = crate::model::scope::ScopeHandle::fixed(crate::intake::tests::scoped(m));
            (None, None, scope, None, None)
        } else {
            let (_w, scope) =
                crate::model::scope::ScopeWatcher::new(pool.clone(), Arc::new(NoE1), None);
            (None, None, scope, None, None)
        };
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
        service: given.or(service),
        refresh_gate: Arc::default(),
        panel: Arc::default(),
        media: crate::media::Media::default(),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut app = router(state);
    if let Some(ui) = verifying {
        app = app.layer(axum::Extension(Arc::new(ui)));
    }
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Env {
        _xrpc: xrpc,
        addr,
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        index,
        e1,
    }
}

impl Env {
    pub(super) fn url(&self, p: &str) -> String {
        format!("http://{}{p}", self.addr)
    }

    /// The intake's E5 fake (an env with the emit route).
    pub(super) fn index(&self) -> &crate::intake::tests::Index {
        self.index.as_deref().expect("an env with the emit route")
    }

    /// GET `path`: `(status, unescaped body)`.
    pub(super) async fn get(&self, path: &str, who: &Who) -> (u16, String) {
        let r = self
            .http
            .get(self.url(path))
            .header("cookie", &who.cookie)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, unescape(&r.text().await.unwrap()))
    }

    /// An htmx GET of `path`.
    pub(super) async fn swap(&self, path: &str, who: &Who) -> (u16, String) {
        let r = self
            .http
            .get(self.url(path))
            .header("cookie", &who.cookie)
            .header("hx-request", "true")
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, unescape(&r.text().await.unwrap()))
    }

    /// POST `form` to `path`: `(status, location, unescaped body)`.
    pub(super) async fn post(
        &self,
        path: &str,
        who: &Who,
        form: &[(&str, &str)],
    ) -> (u16, String, String) {
        let r = self
            .http
            .post(self.url(path))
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

pub(super) fn unescape(s: &str) -> String {
    s.replace("&#x2f;", "/")
        .replace("&#x27;", "'")
        .replace("&#x60;", "`")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

pub(super) fn cbor(v: serde_json::Value) -> Vec<u8> {
    encode_block(&value_from_json(&v).unwrap()).unwrap()
}

/// Every report card's id, in order.
fn cards(html: &str) -> Vec<String> {
    html.split("data-card=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap().to_owned())
        .collect()
}

/// Every report card's subject, in order.
fn subjects(html: &str) -> Vec<String> {
    html.split("data-subject=\"")
        .skip(1)
        .map(|s| unescape(s.split('"').next().unwrap()))
        .collect()
}

/// The words of every `<span class="{class}">` (a chip, a fact), tags
/// stripped, in order.
fn spans(html: &str, class: &str) -> Vec<String> {
    html.split(&format!("<span class=\"{class}\">"))
        .skip(1)
        .map(|s| unescape(&strip_tags(s.split("</span>").next().unwrap())))
        .collect()
}

fn strip_tags(s: &str) -> String {
    let mut out = String::new();
    let mut tag = false;
    for c in s.chars() {
        match c {
            '<' => tag = true,
            '>' => tag = false,
            c if !tag => out.push(c),
            _ => {}
        }
    }
    out
}

fn ids(html: &str) -> Vec<i64> {
    let mut v: Vec<i64> = cards(html).iter().map(|s| s.parse().unwrap()).collect();
    v.sort_unstable();
    v
}

fn next_link(html: &str) -> Option<String> {
    html.split("class=\"next\" href=\"")
        .nth(1)
        .map(|s| s.split('"').next().unwrap().to_owned())
}

pub(super) async fn queue(pool: &PgPool, name: &str, strict: bool) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue
             (name, subject_types, report_types, recommended_policies, recommended_labels,
              created_by, created_at, updated_at, enabled, strict_access)
         VALUES ($1, '{account,record}', $2, '{}', '{}', 'did:plc:adminzaaaaaaaaaaaaaaaaaa', clock_timestamp(),
                 clock_timestamp(), true, $3)
         RETURNING id",
    )
    .bind(name)
    .bind(vec![SPAM])
    .bind(strict)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[crate::testing::cairn_test]
async fn each_filter_and_tab_lists_what_it_should(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let q = queue(&pool, "Spam queue", false).await;
    let base = Utc::now().trunc_subsecs(0) - Duration::hours(10);
    let at = |h: i64| Some(base + Duration::hours(h));
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let kryphocron = TestSubject::kryphocron_post("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "2");
    let acct = TestSubject::account("did:plc:czaaaaaaaaaaaaaaaaaaaaaa");
    let (p1, _) = ReportFixture {
        created_at: at(0),
        ..ReportFixture::new(&post)
    }
    .insert(&pool)
    .await;
    let (p2, _) = ReportFixture {
        created_at: at(1),
        ..ReportFixture::new(&kryphocron).reason(RUDE)
    }
    .insert(&pool)
    .await;
    let (a1, _) = ReportFixture {
        created_at: at(2),
        updated_at: at(9),
        ..ReportFixture::new(&acct)
    }
    .insert(&pool)
    .await;
    let (queued, _) = ReportFixture {
        created_at: at(3),
        ..ReportFixture::new(&post).status("queued").queue(q)
    }
    .insert(&pool)
    .await;
    let (mine, _) = ReportFixture {
        created_at: at(4),
        assigned_to: Some(TRIAGE.to_owned()),
        ..ReportFixture::new(&post).status("assigned")
    }
    .insert(&pool)
    .await;
    let (theirs, _) = ReportFixture {
        created_at: at(5),
        assigned_to: Some(MODERATOR.to_owned()),
        ..ReportFixture::new(&acct).status("assigned")
    }
    .insert(&pool)
    .await;
    let (muted, _) = ReportFixture {
        created_at: at(6),
        is_muted: true,
        ..ReportFixture::new(&post)
    }
    .insert(&pool)
    .await;
    let (closed, _) = ReportFixture {
        created_at: at(7),
        ..ReportFixture::new(&acct).status("closed")
    }
    .insert(&pool)
    .await;
    let (escalated, _) = ReportFixture {
        created_at: at(8),
        ..ReportFixture::new(&kryphocron).status("escalated")
    }
    .insert(&pool)
    .await;

    let list = |q: String| {
        let (e, t) = (&e, &t);
        async move {
            let (status, html) = e.get(&format!("/ui/reports{q}"), t).await;
            assert_eq!(status, 200, "{q}: {html}");
            ids(&html)
        }
    };
    let s = |v: &[i64]| {
        let mut v = v.to_vec();
        v.sort_unstable();
        v
    };
    // The default tab is open; muted reports are left out.
    assert_eq!(list(String::new()).await, s(&[p1, p2, a1]));
    assert_eq!(list("?status=queued".into()).await, [queued]);
    assert_eq!(list("?status=assigned".into()).await, s(&[mine, theirs]));
    assert_eq!(list("?status=escalated".into()).await, [escalated]);
    assert_eq!(list("?status=closed".into()).await, [closed]);
    assert_eq!(list(format!("?status=queued&queue={q}")).await, [queued]);
    assert!(list(format!("?queue={q}")).await.is_empty());
    assert_eq!(list("?queue=-1".into()).await, s(&[p1, p2, a1]));
    assert_eq!(
        list(format!("?reason={}", RUDE.replace('#', "%23"))).await,
        [p2]
    );
    assert_eq!(list("?subject_type=account".into()).await, [a1]);
    assert_eq!(list("?subject_type=record".into()).await, s(&[p1, p2]));
    assert_eq!(
        list("?collection=tools.kryphocron.feed.postPrivate".into()).await,
        [p2]
    );
    // The reports an account and its records received.
    assert_eq!(list(format!("?account={}", post.did)).await, [p1]);
    assert_eq!(list(format!("?account={}", acct.did)).await, [a1]);
    assert_eq!(
        list(format!("?status=closed&account={}", acct.did)).await,
        [closed]
    );
    assert_eq!(list("?status=assigned&mine=on".into()).await, [mine]);
    assert_eq!(list("?muted=on".into()).await, [muted]);
    assert!(
        list("?subject_type=account&reason=tools.ozone.report.defs%23reasonRude".into())
            .await
            .is_empty(),
        "filters combine"
    );
    // Sort: created (default) or updated, newest first.
    let (_, html) = e.get("/ui/reports", &t).await;
    let order: Vec<String> = cards(&html);
    assert_eq!(order, [a1, p2, p1].map(|i| i.to_string()));
    let (_, html) = e.get("/ui/reports?sort=updatedAt", &t).await;
    assert_eq!(cards(&html)[0], a1.to_string(), "updated last");
    // The card's chips and facts.
    let (_, html) = e.get("/ui/reports?status=queued", &t).await;
    assert_eq!(subjects(&html), [post.uri_or_did()]);
    assert_eq!(spans(&html, "chip reason"), ["misleading spam"]);
    assert_eq!(
        spans(&html, "fact reporter"),
        ["did:plc:reporterzaaaaaaaaaaaaaaa"]
    );
    assert_eq!(spans(&html, "chip state amber"), ["queued"]);
    assert_eq!(spans(&html, "chip queue"), ["Spam queue"]);
    assert_eq!(spans(&html, "fact age"), ["7h ago"]);
    let (_, html) = e.get("/ui/reports", &t).await;
    assert_eq!(spans(&html, "chip queue"), ["Unmatched"; 3]);
    // A filter in use is a chip that removes it, the tab kept; the folded
    // filters open when one of them is in use.
    let (_, html) = e
        .get(&format!("/ui/reports?status=queued&queue={q}"), &t)
        .await;
    let chip = "href=\"/ui/reports?status=queued\" title=\"Remove this filter\">Queue: Spam";
    assert!(html.contains(chip), "{html}");
    assert!(!html.contains("<details class=\"more-filters\" open>"));
    let (_, html) = e.get("/ui/reports?collection=app.bsky.feed.post", &t).await;
    assert!(html.contains("<details class=\"more-filters\" open>"));
    // Each row links to its detail with the list's filters.
    let (_, html) = e.get("/ui/reports?status=assigned&mine=on", &t).await;
    assert!(
        html.contains(&format!(
            "href=\"/ui/reports/{mine}?status=assigned&mine=on\""
        )),
        "{html}"
    );
    // Tabs keep the other filters; the form keeps them too.
    let (_, html) = e.get("/ui/reports?subject_type=account", &t).await;
    assert!(html.contains("href=\"/ui/reports?status=closed&subject_type=account\""));
    assert!(html.contains("value=\"account\" selected"));
    let (status, _) = e.get("/ui/reports?account=not-an-account", &t).await;
    assert_eq!(status, 400);
    // A bad filter is the member's error.
    let (status, _) = e.get("/ui/reports?status=open&cursor=junk", &t).await;
    assert_eq!(status, 400);
    let (status, _) = e.get("/ui/reports?queue=x", &t).await;
    assert_eq!(status, 400);
    // Signed out: to the sign-in page.
    let r = e.http.get(e.url("/ui/reports")).send().await.unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], "/ui/login");
}

#[crate::testing::cairn_test]
async fn the_list_pages_and_swaps_its_results(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let post = TestSubject::public_post("did:plc:bulkzaaaaaaaaaaaaaaaaaaa", "1");
    let base = Utc::now().trunc_subsecs(0) - Duration::hours(2);
    let mut made = Vec::new();
    for i in 0..53 {
        let (id, _) = ReportFixture {
            // Some share a time: the id breaks the tie.
            created_at: Some(base + Duration::minutes(i / 2)),
            ..ReportFixture::new(&post)
        }
        .insert(&pool)
        .await;
        made.push(id);
    }
    // A closed one the open tab must keep off both pages.
    ReportFixture::new(&post)
        .status("closed")
        .insert(&pool)
        .await;
    let (status, page1) = e.get("/ui/reports?subject_type=record", &t).await;
    assert_eq!(status, 200);
    assert!(page1.contains("<header"));
    let first = cards(&page1);
    assert_eq!(first.len(), 50);
    let next = next_link(&page1).expect("a next link");
    assert!(
        next.starts_with("/ui/reports?subject_type=record&cursor="),
        "{next}"
    );
    let (status, page2) = e.swap(&next, &t).await;
    assert_eq!(status, 200);
    assert!(
        page2.starts_with("<section id=\"reports-results\""),
        "{page2}"
    );
    assert!(!page2.contains("<header class=\"top\""));
    assert_eq!(next_link(&page2), None);
    let mut all: Vec<i64> = first
        .into_iter()
        .chain(cards(&page2))
        .map(|s| s.parse().unwrap())
        .collect();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all, made, "no row twice, none lost");
}

/// The reports screens show the session's selected labeler's
/// case space only: its reports in the list, its report's detail, another
/// labeler's report answered as a missing one.
#[crate::testing::cairn_test]
async fn the_list_and_detail_show_the_selected_labelers_reports(pool: PgPool) {
    let e = env(&pool, false).await;
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let (r1, _) = ReportFixture::new(&TestSubject::account("did:plc:onezaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    let (r2, ev2) = ReportFixture::new(&TestSubject::account("did:plc:twozaaaaaaaaaaaaaaaaaaaa"))
        .insert(&pool)
        .await;
    for (table, id) in [("report", r2), ("moderation_event", ev2)] {
        sqlx::query(&format!("UPDATE {table} SET labeler_id = $2 WHERE id = $1"))
            .bind(id)
            .bind(l2)
            .execute(&pool)
            .await
            .unwrap();
    }
    let (_, html) = e.get("/ui/reports", &t).await;
    assert_eq!(ids(&html), [r1]);
    let (status, _) = e.get(&format!("/ui/reports/{r2}"), &t).await;
    assert_eq!(status, 400, "another labeler's report is not found");
    // The member holds its role on labeler 2 too, and the
    // session selects it.
    sqlx::query(
        "INSERT INTO member_role (member_did, labeler_id, role_id, disabled, granted_by, granted_at)
         SELECT member_did, $1, role_id, false, 'operator', clock_timestamp()
         FROM member_role WHERE member_did = $2 AND labeler_id = 1",
    )
    .bind(l2)
    .bind(TRIAGE)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
        .bind(l2)
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get("/ui/reports", &t).await;
    assert_eq!(ids(&html), [r2]);
    let (status, _) = e.get(&format!("/ui/reports/{r1}"), &t).await;
    assert_eq!(status, 400);
}

/// A card's IDs show a record's clear fields only: a kryphocron post's
/// gated fields never reach them, and it is marked kryphocron. Its text
/// reaches the team as the card's excerpt, as on the Work screen, and
/// nothing else of it does.
#[crate::testing::cairn_test]
async fn no_gated_field_reaches_the_list(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let kryphocron = TestSubject::kryphocron_post("did:plc:authorzaaaaaaaaaaaaaaaaa", "3kpriv");
    let public = TestSubject::public_post("did:plc:authorzaaaaaaaaaaaaaaaaa", "3kpub");
    VersionFixture::new(&kryphocron, CID_A)
        .value(cbor(json!({
            "$type": "tools.kryphocron.feed.postPrivate",
            "text": SECRET_TEXT,
            "facets": [{"secret": SECRET_TEXT}],
            "embed": {"$type": "app.bsky.embed.external", "external": {"uri": "https://leak.example", "title": SECRET_TEXT, "description": ""}},
            "createdAt": "2026-01-02T00:00:00Z"
        })))
        .insert(&pool)
        .await;
    VersionFixture::new(&public, CID_A)
        .value(cbor(json!({
            "$type": "app.bsky.feed.post",
            "text": "public words",
            "createdAt": "2026-01-03T00:00:00Z"
        })))
        .insert(&pool)
        .await;
    ReportFixture::new(&kryphocron).insert(&pool).await;
    ReportFixture::new(&public).insert(&pool).await;
    for path in ["/ui/reports", "/ui/reports?subject_type=record"] {
        for (status, html) in [e.get(path, &t).await, e.swap(path, &t).await] {
            assert_eq!(status, 200);
            assert!(!html.contains("leak.example"), "{path} leaks the embed");
            let fields: Vec<&str> = html
                .split("<dd class=\"clear-fields\">")
                .skip(1)
                .map(|f| f.split("</dd>").next().unwrap())
                .collect();
            assert_eq!(fields.len(), 2, "{html}");
            assert!(fields.iter().all(|f| !f.contains(SECRET_TEXT)), "{path}");
            assert_eq!(html.matches(SECRET_TEXT).count(), 1, "{path}: the excerpt");
            assert!(html.contains("2026-01-02T00:00:00Z"), "the clear createdAt");
            // Its mark: the layer's, where the labeler has more than one.
            assert_eq!(
                html.matches("chip kryphocron\">kryphocron<").count()
                    + html.matches("chip layer\">Kryphocron<").count(),
                1
            );
            assert!(html.contains("text: public words"), "a public post's text");
        }
    }
}

/// Every report of the selected labeler is in one place. Labeler 2 has a
/// kryphocron twin and an Umbrae layer (a labeler row of its own). With
/// labeler 2 selected, Reports lists every layer's reports together, the
/// one stored on the Umbrae layer's row included, each row marked with its
/// layer. The side menu has a Kryphocron and an Umbrae link under Home and
/// under Reports: each lists its own layer's reports and nothing of
/// another's (the Umbrae report is under Umbrae and never under
/// Kryphocron), filters, pages' links and the htmx swap included. Any
/// report opens from any of them, and the session stays on labeler 2. A
/// layer the labeler does not have has no link, and its `?layer=` shows
/// everything.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn every_layers_reports_are_in_one_list_with_menu_links_per_layer(pool: PgPool) {
    use crate::model::labeler::registry::Kind;
    let e = env(&pool, false).await;
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let twin = crate::testing::labelers::umbrae_labeler(
        &pool,
        Kind::Moderation,
        "eu-umbrae",
        "did:web:eu.mod.example:labeler:abcdefghijklmnopqrstuvwxyz",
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
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    // The primary has no Umbrae layer: no Umbrae link in its menu.
    let (_, html) = e.get("/ui/reports", &t).await;
    assert!(!html.contains("/ui/reports?layer=umbrae"), "{html}");
    crate::testing::labelers::assign(&pool, TRIAGE, l2, "triage").await;
    sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
        .bind(l2)
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    let author = "did:plc:layerauthorzaaaaaaaaaaaa";
    let mut made = Vec::new();
    for (subject, on) in [
        (TestSubject::account(author), l2),
        (TestSubject::kryphocron_post(author, "3klayer"), l2),
        (
            TestSubject::account("did:plc:layerumbraezaaaaaaaaaaaa"),
            twin,
        ),
    ] {
        let (r, ev) = ReportFixture::new(&subject).insert(&pool).await;
        for (table, id) in [("report", r), ("moderation_event", ev)] {
            sqlx::query(&format!("UPDATE {table} SET labeler_id = $2 WHERE id = $1"))
                .bind(id)
                .bind(on)
                .execute(&pool)
                .await
                .unwrap();
        }
        made.push(r);
    }
    let (public, kryphocron, umbrae) = (made[0], made[1], made[2]);

    // Reports: every layer together, rows marked, the menu's links there.
    let (status, html) = e.get("/ui/reports", &t).await;
    assert_eq!(status, 200, "{html}");
    assert_eq!(ids(&html), made, "{html}");
    assert!(html.contains("layer\">Kryphocron<"), "{html}");
    assert!(html.contains("layer\">Public<"), "{html}");
    for link in [
        "class=\"item sub\" href=\"/ui?layer=kryphocron\"",
        "class=\"item sub\" href=\"/ui?layer=umbrae\"",
        "class=\"item sub\" href=\"/ui/reports?layer=kryphocron\"",
        "class=\"item sub\" href=\"/ui/reports?layer=umbrae\"",
    ] {
        assert!(html.contains(link), "{link}: {html}");
    }
    assert!(
        html.contains("href=\"/ui/reports\" aria-current=\"page\""),
        "{html}"
    );

    for (layer, want) in [("kryphocron", kryphocron), ("umbrae", umbrae)] {
        for path in [
            format!("/ui/reports?layer={layer}"),
            format!("/ui/reports?layer={layer}&sort=updatedAt"),
        ] {
            let (status, html) = e.get(&path, &t).await;
            assert_eq!(status, 200, "{layer}: {html}");
            assert_eq!(ids(&html), [want], "{path}: {html}");
            // The link shown is this layer's, not Reports itself, and the
            // filter form and the status tabs keep the layer.
            assert!(
                html.contains(&format!(
                    "href=\"/ui/reports?layer={layer}\" aria-current=\"page\""
                )),
                "{html}"
            );
            assert!(
                !html.contains("href=\"/ui/reports\" aria-current=\"page\""),
                "{html}"
            );
            assert!(
                html.contains(&format!("name=\"layer\" value=\"{layer}\"")),
                "{html}"
            );
            assert!(
                html.contains(&format!("layer={layer}\">closed</a>")),
                "{html}"
            );
            let (_, swapped) = e.swap(&path, &t).await;
            assert_eq!(ids(&swapped), [want], "{path} swapped");
        }
        // Any report opens, whichever layer is listed.
        for r in &made {
            let (status, page) = e.get(&format!("/ui/reports/{r}?layer={layer}"), &t).await;
            assert_eq!(status, 200, "{layer} report {r}: {page}");
        }
    }
    let (_, html) = e.get("/ui/reports?layer=public", &t).await;
    assert_eq!(ids(&html), [public], "{html}");
    // Home answers on a layer too.
    for path in ["/ui", "/ui?layer=umbrae", "/ui?layer=kryphocron"] {
        let (status, page) = e.get(path, &t).await;
        assert_eq!(status, 200, "{path}: {page}");
    }

    // The stored selection never moved to the layer's row.
    let stored: i64 = sqlx::query_scalar("SELECT labeler_id FROM ui_session WHERE did = $1")
        .bind(TRIAGE)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, l2);

    // A session stored on the layer's row
    // reads as the labeler's: every layer, not the Umbrae one alone.
    sqlx::query("UPDATE ui_session SET labeler_id = $1 WHERE did = $2")
        .bind(twin)
        .bind(TRIAGE)
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get("/ui/reports", &t).await;
    assert_eq!(ids(&html), made, "{html}");

    // The layer off: its link goes, and `?layer=umbrae` shows what is left.
    sqlx::query(
        "UPDATE labeler SET state = 'retired', retired_at = clock_timestamp() WHERE id = $1",
    )
    .bind(twin)
    .execute(&pool)
    .await
    .unwrap();
    let (_, html) = e.get("/ui/reports?layer=umbrae", &t).await;
    assert_eq!(ids(&html), [public, kryphocron], "{html}");
    assert!(
        !html.contains("class=\"item sub\" href=\"/ui/reports?layer=umbrae\""),
        "{html}"
    );
    assert_eq!(layer::Layer::parse("nonsense"), layer::Layer::All);
}

/// No template says "kryphocron post" or "hidden post" (or the like) for the
/// kryphocron and Umbrae layers.
#[test]
fn no_template_uses_the_old_layer_words() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|x| x == "html") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates"),
        &mut files,
    );
    assert!(files.len() > 50, "the templates were found");
    const OLD: [&str; 12] = [
        "private post",
        "private-post",
        "private repost",
        "private labeler",
        "private twin",
        "private layer",
        "private content",
        "hidden post",
        "hidden-post",
        "hidden repost",
        "hidden layer",
        "hidden content",
    ];
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap().to_lowercase();
        for word in OLD {
            assert!(!text.contains(word), "{}: {word:?}", f.display());
        }
        for badge in [">private</span>", ">hidden</span>"] {
            assert!(!text.contains(badge), "{}: {badge:?}", f.display());
        }
    }
}

/// A strict queue is left out of a triage member's selector and
/// choosing it is `QueueNotFound`; a member of it and an admin see it.
#[crate::testing::cairn_test]
async fn strict_queues_are_hidden_from_the_selector(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let a = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let open = queue(&pool, "Open queue", false).await;
    let strict = queue(&pool, "Strict queue", true).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let (in_strict, _) = ReportFixture::new(&post)
        .status("queued")
        .queue(strict)
        .insert(&pool)
        .await;
    let (_, html) = e.get("/ui/reports", &t).await;
    assert!(html.contains("Open queue"));
    assert!(!html.contains("Strict queue"), "hidden from triage");
    assert!(html.contains("Unmatched"));
    let (status, html) = e
        .get(&format!("/ui/reports?status=queued&queue={strict}"), &t)
        .await;
    assert_eq!(status, 400);
    assert!(html.contains("Queue not found"));
    let (status, _) = e.get(&format!("/ui/reports?queue={open}"), &t).await;
    assert_eq!(status, 200);
    // As queryReports without a queueId: the report is still listed.
    let (_, html) = e.get("/ui/reports?status=queued", &t).await;
    assert_eq!(ids(&html), [in_strict]);
    // An admin sees and filters by it.
    let (_, html) = e.get("/ui/reports", &a).await;
    assert!(html.contains("Strict queue"));
    let (status, html) = e
        .get(&format!("/ui/reports?status=queued&queue={strict}"), &a)
        .await;
    assert_eq!(status, 200);
    assert_eq!(ids(&html), [in_strict]);
    // A member of the strict queue sees it too.
    sqlx::query(
        "INSERT INTO moderator_assignment (did, queue_id, start_at)
         VALUES ($1, $2, clock_timestamp() - interval '1 minute')",
    )
    .bind(TRIAGE)
    .bind(strict)
    .execute(&pool)
    .await
    .unwrap();
    let (_, html) = e.get("/ui/reports", &t).await;
    assert!(html.contains("Strict queue"));
}

/// A permanent assignee who is no longer an active member is marked.
#[crate::testing::cairn_test]
async fn a_former_members_claim_is_marked(pool: PgPool) {
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    add_member(&pool, MODERATOR, Role::Moderator).await.unwrap();
    add_member(&pool, "did:plc:leaverzaaaaaaaaaaaaaaaaa", Role::Moderator)
        .await
        .unwrap();
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    for who in [
        MODERATOR,
        "did:plc:leaverzaaaaaaaaaaaaaaaaa",
        "did:plc:nevermemberzaaaaaaaaaaaa",
    ] {
        ReportFixture {
            assigned_to: Some(who.to_owned()),
            ..ReportFixture::new(&post).status("assigned")
        }
        .insert(&pool)
        .await;
    }
    sqlx::query("UPDATE member SET disabled = true WHERE did = 'did:plc:leaverzaaaaaaaaaaaaaaaaa'")
        .execute(&pool)
        .await
        .unwrap();
    let (_, html) = e.get("/ui/reports?status=assigned", &t).await;
    let mut claimed = spans(&html, "fact claimed");
    claimed.sort();
    assert_eq!(
        claimed,
        [
            "did:plc:leaverzaaaaaaaaaaaaaaaaa (former member)",
            "did:plc:nevermemberzaaaaaaaaaaaa (former member)",
            MODERATOR,
        ]
    );
}

/// A reporter whose handle verified is listed by `@handle`, the DID as its
/// tooltip; one whose handle is not known stays its DID.
#[crate::testing::cairn_test]
async fn the_list_shows_reporters_by_verified_handle(pool: PgPool) {
    const SHOWN: &str = "did:plc:reportshandleshownzaaaaa";
    const UNKNOWN: &str = "did:plc:reportshandleunknownzaaa";
    let e = env(&pool, false).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let post = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    for reporter in [SHOWN, UNKNOWN] {
        ReportFixture {
            reporter: reporter.to_owned(),
            ..ReportFixture::new(&post)
        }
        .insert(&pool)
        .await;
    }
    super::handles::names().note(SHOWN, Some("reporter.test".to_owned()));
    let (_, html) = e.get("/ui/reports", &t).await;
    let mut reporters = spans(&html, "fact reporter");
    reporters.sort();
    assert_eq!(reporters, ["@reporter.test", UNKNOWN], "{html}");
    assert!(html.contains(&format!(
        "<span class=\"acct\" title=\"{SHOWN}\">@reporter.test</span>"
    )));
}
