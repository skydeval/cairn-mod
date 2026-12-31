//! The Queue, Team and Activity screens: each filter against rows that
//! must and must not match, Activity's Show choice and its old Events
//! address, paging, the htmx swap, the vendored script and its integrity
//! hash, role changes (admin only, nothing changed otherwise), and the
//! queue's mute hiding on the database clock, also on a skewed host.

use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use url::Url;

use super::oauth::{Client, EcKey};
use super::*;
use crate::auth::roles::{Role, add_member};
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::testing::{EventFixture, TestSubject, config_with, skew};

const ADMIN: &str = "did:plc:adminonezaaaaaaaaaaaaaaa";
const MODERATOR: &str = "did:plc:moderatoronezaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:triageonezaaaaaaaaaaaaaa";
const SERVICE: &str = "did:web:mod.example";
const SPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
const OTHER: &str = "tools.cairn.report.defs#reasonOther";

/// E1 that never answers (the header shows unscoped).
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
    let (_watcher, scope) =
        crate::model::scope::ScopeWatcher::new(pool.clone(), Arc::new(NoE1), None);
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

/// A signed-in member: the cookie header and the CSRF token.
struct Who {
    cookie: String,
    csrf: String,
}

async fn signed_in_as(pool: &PgPool, did: &str, role: Role) -> Who {
    add_member(pool, did, role).await.unwrap();
    let token = session::create(pool, did).await.unwrap();
    Who {
        cookie: format!("{}={token}", session::COOKIE),
        csrf: session::csrf_of(&token),
    }
}

impl Env {
    fn url(&self, p: &str) -> String {
        format!("http://{}{p}", self.addr)
    }

    async fn get(&self, path: &str, who: &Who) -> (u16, String) {
        let r = self
            .http
            .get(self.url(path))
            .header("cookie", &who.cookie)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.text().await.unwrap())
    }

    async fn swap(&self, path: &str, who: &Who) -> (u16, String) {
        let r = self
            .http
            .get(self.url(path))
            .header("cookie", &who.cookie)
            .header("hx-request", "true")
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.text().await.unwrap())
    }

    async fn post_role(&self, who: &Who, csrf: Option<&str>, did: &str, role: &str) -> u16 {
        let mut form = vec![("did", did), ("role", role)];
        if let Some(c) = csrf {
            form.push(("csrf", c));
        }
        self.http
            .post(self.url("/ui/team/role"))
            .header("cookie", &who.cookie)
            .form(&form)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

fn unescape(s: &str) -> String {
    s.replace("&#x2f;", "/")
        .replace("&#x27;", "'")
        .replace("&quot;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Every member card of the Team screen, in order: its account as shown
/// (a DID without a verified handle) and its role pill.
fn member_cards(html: &str) -> Vec<(String, String)> {
    html.split("<article class=\"card list-card member-card\">")
        .skip(1)
        .map(|card| {
            let between = |start: &str, end: &str| {
                let at = card.split_once(start).unwrap().1;
                unescape(at.split_once(end).unwrap().0)
            };
            (
                between("<code class=\"did\">", "</code>"),
                between("<span class=\"pill role\">", "</span>"),
            )
        })
        .collect()
}

/// The subject of every subject card (the Queue's), in order.
fn card_subjects(html: &str) -> Vec<String> {
    html.split("data-subject=\"")
        .skip(1)
        .map(|s| unescape(s.split('"').next().unwrap()))
        .collect()
}

/// The words of every chip of class `class` (`state amber`, `tag`).
fn chips(html: &str, class: &str) -> Vec<String> {
    html.split(&format!("<span class=\"chip {class}\">"))
        .skip(1)
        .map(|s| unescape(s.split("</span>").next().unwrap()))
        .collect()
}

/// The event cards' ids, in order.
fn event_ids(html: &str) -> Vec<i64> {
    html.split("data-event=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap().parse().unwrap())
        .collect()
}

/// The next-page link, if any.
fn next_link(html: &str) -> Option<String> {
    html.split("class=\"next\" href=\"")
        .nth(1)
        .map(|s| unescape(s.split('"').next().unwrap()))
}

async fn add_status(pool: &PgPool, s: &TestSubject, state: &str, minutes_ago: i64) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, last_reported_at, created_at, updated_at)
         VALUES ($1, $2, $3, clock_timestamp() - make_interval(mins => $4::int),
                 clock_timestamp(), clock_timestamp())
         RETURNING id",
    )
    .bind(&s.did)
    .bind(&s.record_path)
    .bind(state)
    .bind(minutes_ago as i32)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn exec(pool: &PgPool, sql: &str, id: i64) {
    sqlx::query(sql).bind(id).execute(pool).await.unwrap();
}

async fn report(pool: &PgPool, s: &TestSubject, reason: &str) -> i64 {
    EventFixture::new("modEventReport", s)
        .by("did:plc:reporterzaaaaaaaaaaaaaaa")
        .report_type(reason)
        .insert(pool)
        .await
}

#[crate::testing::cairn_test]
async fn the_queue_filters_by_collection_reason_and_tag_and_hides_muted(pool: PgPool) {
    let e = env(&pool).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let acct = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let p1 = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let p2 = TestSubject::kryphocron_post("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "2");
    let closed = TestSubject::public_post("did:plc:czaaaaaaaaaaaaaaaaaaaaaa", "3");
    let muted = TestSubject::public_post("did:plc:dzaaaaaaaaaaaaaaaaaaaaaa", "4");
    let unreviewed = TestSubject::public_post("did:plc:ezaaaaaaaaaaaaaaaaaaaaaa", "5");
    add_status(&pool, &acct, "open", 30).await;
    let p1_id = add_status(&pool, &p1, "open", 20).await;
    add_status(&pool, &p2, "escalated", 10).await;
    add_status(&pool, &closed, "closed", 1).await;
    let muted_id = add_status(&pool, &muted, "open", 1).await;
    add_status(&pool, &unreviewed, "none", 1).await;
    exec(
        &pool,
        "UPDATE moderation_subject_status SET tags = '{lang:en,x}' WHERE id = $1",
        p1_id,
    )
    .await;
    exec(&pool, "UPDATE moderation_subject_status SET mute_until = clock_timestamp() + interval '1 hour', tags = '{lang:en}' WHERE id = $1", muted_id).await;
    // The account has no report; its record (same DID) has a spam one: the
    // reason filter must not carry the record's reason to the account.
    report(&pool, &p1, SPAM).await;
    report(&pool, &p2, OTHER).await;
    report(&pool, &closed, SPAM).await;
    report(&pool, &muted, SPAM).await;
    report(&pool, &unreviewed, SPAM).await;

    let subjects = |q: &'static str| {
        let (e, t) = (&e, &t);
        async move {
            let (status, html) = e.get(&format!("/ui/queue{q}"), t).await;
            assert_eq!(status, 200, "{q}: {html}");
            card_subjects(&html)
        }
    };
    let (a, r1, r2) = (acct.uri_or_did(), p1.uri_or_did(), p2.uri_or_did());
    let (a, r1, r2) = (a.as_str(), r1.as_str(), r2.as_str());
    // Open and escalated only, last reported first, the muted one hidden.
    assert_eq!(subjects("").await, [r2, r1, a]);
    assert_eq!(subjects("?collection=app.bsky.feed.post").await, [r1]);
    assert_eq!(
        subjects("?collection=tools.kryphocron.feed.postPrivate").await,
        [r2]
    );
    assert_eq!(
        subjects("?reason=tools.ozone.report.defs%23reasonMisleadingSpam").await,
        [r1]
    );
    assert_eq!(
        subjects("?reason=tools.cairn.report.defs%23reasonOther").await,
        [r2]
    );
    assert_eq!(subjects("?tag=lang:en").await, [r1]);
    assert_eq!(subjects("?tag=lang:en%26%26x").await, [r1]);
    assert!(subjects("?tag=lang:en%26%26y").await.is_empty());
    assert!(
        subjects("?collection=app.bsky.feed.post&reason=tools.cairn.report.defs%23reasonOther")
            .await
            .is_empty(),
        "filters combine"
    );
    // The card's state and tags as chips, the tag filter as a chip that
    // removes it.
    let (_, html) = e.get("/ui/queue?tag=lang:en", &t).await;
    assert_eq!(chips(&html, "state amber"), ["open"]);
    assert_eq!(chips(&html, "tag"), ["lang:en", "x"]);
    let chip = "filter-chip\" href=\"/ui/queue\" title=\"Remove this filter\">Tags: lang:en";
    assert!(html.contains(chip), "{html}");
    assert!(!html.contains("<details class=\"more-filters\" open>"));
    let (_, html) = e.get("/ui/queue?tag=lang:en&min_strikes=1", &t).await;
    assert!(html.contains("<details class=\"more-filters\" open>"));
    // The filter form keeps the chosen reason.
    let (_, html) = e
        .get(
            "/ui/queue?reason=tools.ozone.report.defs%23reasonMisleadingSpam",
            &t,
        )
        .await;
    assert!(
        html.contains("reasonMisleadingSpam\" selected"),
        "the select keeps the reason"
    );
    // A mute that has ended no longer hides.
    exec(&pool, "UPDATE moderation_subject_status SET mute_until = clock_timestamp() - interval '1 minute' WHERE id = $1", muted_id).await;
    assert_eq!(
        subjects("?reason=tools.ozone.report.defs%23reasonMisleadingSpam").await,
        [muted.uri_or_did().as_str(), r1]
    );
    // A bad cursor is the member's error, not a 500.
    let (status, _) = e.get("/ui/queue?cursor=junk", &t).await;
    assert_eq!(status, 400);
    // Signed out: to the sign-in page.
    let r = e.http.get(e.url("/ui/queue")).send().await.unwrap();
    assert_eq!(r.status(), 303);
}

#[crate::testing::cairn_test]
async fn the_queue_pages_and_swaps_its_results(pool: PgPool) {
    let e = env(&pool).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, last_reported_at, tags, created_at, updated_at)
         SELECT 'did:plc:bulk' || translate(lpad(g::text, 2, '0'), '0189', 'olbg') || 'zaaaaaaaaaaaaaaaaa', '', 'open', clock_timestamp() - g * interval '1 minute',
                '{bulk}', clock_timestamp(), clock_timestamp()
         FROM generate_series(1, 53) g",
    )
    .execute(&pool)
    .await
    .unwrap();
    // An untagged open subject the tag filter must keep off both pages.
    add_status(
        &pool,
        &TestSubject::account("did:plc:untaggedzaaaaaaaaaaaaaaa"),
        "open",
        0,
    )
    .await;
    let (status, page1) = e.get("/ui/queue?tag=bulk", &t).await;
    assert_eq!(status, 200);
    assert!(page1.contains("<header"), "a full page carries the header");
    let first = card_subjects(&page1);
    assert_eq!(first.len(), 50);
    assert_eq!(
        first[0], "did:plc:bulkolzaaaaaaaaaaaaaaaaa",
        "last reported first"
    );
    let next = next_link(&page1).expect("a next link on a full page");
    assert!(
        next.starts_with("/ui/queue?tag=bulk&cursor="),
        "the link keeps the filter: {next}"
    );
    // The swap answers the results section alone.
    let (status, page2) = e.swap(&next, &t).await;
    assert_eq!(status, 200);
    assert!(
        page2.starts_with("<section id=\"queue-results\""),
        "{page2}"
    );
    assert!(!page2.contains("<header class=\"top\""));
    let second = card_subjects(&page2);
    assert_eq!(second.len(), 3);
    assert_eq!(next_link(&page2), None);
    let mut all: Vec<String> = first.into_iter().chain(second).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 53, "no row twice, none lost");
    assert!(!all.contains(&"did:plc:untaggedzaaaaaaaaaaaaaaa".to_owned()));
    // A history restore wants the whole page.
    let r = e
        .http
        .get(e.url("/ui/queue"))
        .header("cookie", &t.cookie)
        .header("hx-request", "true")
        .header("hx-history-restore-request", "true")
        .send()
        .await
        .unwrap();
    assert!(r.text().await.unwrap().contains("<header"));
}

#[crate::testing::cairn_test]
async fn the_event_log_filters_and_pages(pool: PgPool) {
    let e = env(&pool).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let acct = TestSubject::account("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let p1 = TestSubject::public_post("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "1");
    let p2 = TestSubject::public_post("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa", "2");
    let other = TestSubject::account("did:plc:zzaaaaaaaaaaaaaaaaaaaaaa");
    let e1 = report(&pool, &p1, SPAM).await;
    let e2 = EventFixture::new("modEventTakedown", &acct)
        .by(MODERATOR)
        .comment("bad actor")
        .insert(&pool)
        .await;
    let e3 = EventFixture::new("modEventLabel", &p2)
        .by(MODERATOR)
        .insert(&pool)
        .await;
    exec(
        &pool,
        "UPDATE moderation_event SET create_label_vals = '{porn}' WHERE id = $1",
        e3,
    )
    .await;
    let e4 = EventFixture::new("modEventTag", &p1)
        .by(ADMIN)
        .insert(&pool)
        .await;
    exec(
        &pool,
        "UPDATE moderation_event SET added_tags = '{lang:en}' WHERE id = $1",
        e4,
    )
    .await;
    let e5 = EventFixture::new("modEventComment", &other)
        .by(ADMIN)
        .comment("note")
        .insert(&pool)
        .await;

    let ids = |q: &'static str| {
        let (e, t) = (&e, &t);
        async move {
            let path = format!("/ui/activity?show=reports,hosting{q}");
            let (status, html) = e.get(&path, t).await;
            assert_eq!(status, 200, "{q}: {html}");
            event_ids(&html)
        }
    };
    assert_eq!(ids("").await, [e5, e4, e3, e2, e1], "newest first");
    // Without Show, the team's actions alone; a Type filter lists its type
    // whatever Show says.
    let (_, html) = e.get("/ui/activity", &t).await;
    assert_eq!(event_ids(&html), [e5, e4, e3, e2]);
    let (_, html) = e.get("/ui/activity?type=modEventReport", &t).await;
    assert_eq!(event_ids(&html), [e1]);
    assert_eq!(ids("&type=modEventTakedown").await, [e2]);
    assert_eq!(
        ids("&subject=did:plc:azaaaaaaaaaaaaaaaaaaaaaa").await,
        [e4, e2, e1],
        "a DID matches its account and its records"
    );
    assert_eq!(
        ids("&subject=at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1").await,
        [e4, e1]
    );
    assert_eq!(ids("&by=did:plc:moderatoronezaaaaaaaaaaa").await, [e3, e2]);
    assert_eq!(
        ids("&reason=tools.ozone.report.defs%23reasonMisleadingSpam").await,
        [e1]
    );
    assert_eq!(ids("&label=porn").await, [e3]);
    assert_eq!(ids("&tag=lang:en").await, [e4]);
    assert_eq!(ids("&comment=bad").await, [e2]);
    assert_eq!(ids("&comment=bad%7C%7Cnote").await, [e5, e2]);
    assert!(
        ids("&type=modEventTag&by=did:plc:moderatoronezaaaaaaaaaaa")
            .await
            .is_empty()
    );
    let (status, _) = e.get("/ui/activity?type=modEventBogus", &t).await;
    assert_eq!(status, 400);
    // The card: the action, the subject, what changed.
    let (_, html) = e.get("/ui/activity?type=modEventLabel", &t).await;
    let html = unescape(&html);
    assert!(html.contains("chip action\">Label<"), "{html}");
    let subject = format!("name=\"subject\" value=\"{}\"", p2.uri_or_did());
    assert!(html.contains(&subject), "{html}");
    assert!(html.contains("chip label add\">+ porn<"), "{html}");
    let (_, html) = e.get("/ui/activity?type=modEventReport", &t).await;
    let reason = crate::ui::case::story::short_reason(SPAM);
    assert!(
        unescape(&html).contains(&format!("chip reason\">{reason}<")),
        "{html}"
    );
    // A folded filter in use: "More filters" open, the filter a chip that
    // removes it.
    let (_, html) = e
        .get("/ui/activity?label=porn&type=modEventLabel", &t)
        .await;
    assert!(html.contains("class=\"more-filters\" open"), "{html}");
    let chip = "class=\"filter-chip\" href=\"/ui/activity?type=modEventLabel\"";
    assert!(html.contains(chip), "{html}");
    // The Events screen's old address: Activity with its filters, the
    // reports and hosting changes shown.
    let r = e
        .http
        .get(e.url("/ui/events?label=porn&type=modEventLabel&cursor=1::2"))
        .header("cookie", &t.cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(
        r.headers()["location"],
        "/ui/activity?type=modEventLabel&label=porn&show=reports%2Chosting"
    );

    // Paging: 50 per page, the swap answers the section alone.
    for _ in 0..50 {
        EventFixture::new("modEventComment", &other)
            .insert(&pool)
            .await;
    }
    let (_, page1) = e
        .get("/ui/activity?subject=did:plc:zzaaaaaaaaaaaaaaaaaaaaaa", &t)
        .await;
    assert_eq!(event_ids(&page1).len(), 50);
    let next = next_link(&page1).expect("next link");
    assert!(next.contains("subject=did%3Aplc%3Az"), "{next}");
    let (_, page2) = e.swap(&next, &t).await;
    assert!(page2.starts_with("<section id=\"activity-results\""));
    assert_eq!(
        event_ids(&page2),
        [e5],
        "the oldest of the subject's 51 events"
    );
}

#[crate::testing::cairn_test]
async fn only_an_admin_changes_roles(pool: PgPool) {
    let e = env(&pool).await;
    let admin = signed_in_as(&pool, ADMIN, Role::Admin).await;
    let moderator = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let triage = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    add_member(&pool, SERVICE, Role::Admin).await.unwrap();
    type Row = (String, Option<String>, DateTime<Utc>);
    let row = |did: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, Row>(
                "SELECT coalesce(r.name, ''), m.last_updated_by, m.updated_at
                 FROM member m
                 LEFT JOIN member_role mr ON mr.member_did = m.did AND mr.labeler_id = 1
                 LEFT JOIN role r ON r.id = mr.role_id
                 WHERE m.did = $1",
            )
            .bind(did)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let before = row(MODERATOR).await;

    // Every role sees the list; only an admin gets the forms.
    for who in [&triage, &moderator] {
        let (status, html) = e.get("/ui/team", who).await;
        assert_eq!(status, 200);
        assert_eq!(member_cards(&html).len(), 4);
        assert!(!html.contains("role-form"), "no role form below admin");
    }
    // An admin's Team link opens on the whole team; the role forms are on
    // a labeler's page.
    let (_, html) = e.get("/ui/team?labeler=1", &admin).await;
    assert_eq!(
        html.matches("class=\"role-form\"").count(),
        4,
        "a form per member (the service DID's is refused on submit)"
    );
    assert_eq!(
        member_cards(&html),
        [
            (ADMIN, "admin"),
            (MODERATOR, "moderator"),
            (TRIAGE, "triage"),
            (SERVICE, "admin"),
        ]
        .map(|(d, r)| (d.to_owned(), r.to_owned()))
    );

    // Triage and moderator: refused with a valid CSRF token; nothing changes.
    for who in [&triage, &moderator] {
        assert_eq!(
            e.post_role(who, Some(who.csrf.as_str()), MODERATOR, "admin")
                .await,
            403
        );
        assert_eq!(
            e.post_role(who, Some(who.csrf.as_str()), TRIAGE, "admin")
                .await,
            403
        );
    }
    assert_eq!(row(MODERATOR).await, before);
    assert_eq!(row(TRIAGE).await.0, "triage");
    // An admin without the CSRF token: refused.
    assert_eq!(e.post_role(&admin, None, MODERATOR, "triage").await, 403);
    assert_eq!(
        e.post_role(&admin, Some("forged"), MODERATOR, "triage")
            .await,
        403
    );
    assert_eq!(row(MODERATOR).await, before);
    // Bad role, unknown member, the service DID.
    assert_eq!(
        e.post_role(&admin, Some(admin.csrf.as_str()), MODERATOR, "owner")
            .await,
        400
    );
    assert_eq!(
        e.post_role(
            &admin,
            Some(admin.csrf.as_str()),
            "did:plc:nobodyzaaaaaaaaaaaaaaaaa",
            "triage"
        )
        .await,
        404
    );
    assert_eq!(
        e.post_role(&admin, Some(admin.csrf.as_str()), SERVICE, "triage")
            .await,
        400
    );
    assert_eq!(row(SERVICE).await.0, "admin");
    assert_eq!(row(MODERATOR).await, before);
    // The admin's change lands, recorded as theirs.
    assert_eq!(
        e.post_role(&admin, Some(admin.csrf.as_str()), TRIAGE, "moderator")
            .await,
        303
    );
    let after = row(TRIAGE).await;
    assert_eq!(after.0, "moderator");
    assert_eq!(after.1.as_deref(), Some(ADMIN));
    // The promoted member's next request carries the new role.
    let (_, html) = e.get("/ui/team", &triage).await;
    assert!(html.contains(&format!(
        "<span class=\"who-name\">{TRIAGE}</span> <span class=\"pill role\">moderator</span>"
    )));
}

/// Every screen's side menu names the labeler the member is working on,
/// linking to the switcher.
#[crate::testing::cairn_test]
async fn every_screen_names_the_labeler_worked_on(pool: PgPool) {
    let e = env(&pool).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    let name: String = sqlx::query_scalar("SELECT display_name FROM labeler WHERE is_primary")
        .fetch_one(&pool)
        .await
        .unwrap();
    let line = format!(
        "<a class=\"working-on\" href=\"/ui/labeler\" title=\"Switch labeler\"><span class=\"working-on-label\">Working on</span> <strong>{name}</strong></a>"
    );
    for path in ["/ui", "/ui/reports", "/ui/activity", "/ui/team"] {
        let (status, html) = e.get(path, &t).await;
        assert_eq!(status, 200, "{path}");
        assert!(html.contains(&line), "{path}");
    }
}

#[crate::testing::cairn_test]
async fn htmx_is_served_by_cairn_with_its_integrity_hash(pool: PgPool) {
    use sha2::Digest;
    let e = env(&pool).await;
    let t = signed_in_as(&pool, TRIAGE, Role::Triage).await;
    // The vendored bytes hash to the pinned integrity value.
    let digest = STANDARD.encode(sha2::Sha384::digest(screens::HTMX));
    assert_eq!(format!("sha384-{digest}"), screens::HTMX_INTEGRITY);
    let r = e.http.get(e.url(screens::HTMX_PATH)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert!(
        r.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), screens::HTMX);
    // Every screen loads it from cairn, with the hash.
    let tag = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        screens::HTMX_PATH,
        screens::HTMX_INTEGRITY
    );
    // And the live-editing script beside it, with its hash.
    let digest = STANDARD.encode(sha2::Sha384::digest(super::live::SCRIPT));
    assert_eq!(format!("sha384-{digest}"), super::live::SCRIPT_INTEGRITY);
    let live_tag = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        super::live::SCRIPT_PATH,
        super::live::SCRIPT_INTEGRITY
    );
    // And the reordering script, with its hash.
    let digest = STANDARD.encode(sha2::Sha384::digest(super::sort::SCRIPT));
    assert_eq!(format!("sha384-{digest}"), super::sort::SCRIPT_INTEGRITY);
    let sort_tag = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        super::sort::SCRIPT_PATH,
        super::sort::SCRIPT_INTEGRITY
    );
    // And the viewport hint, with its hash.
    let digest = STANDARD.encode(sha2::Sha384::digest(super::prefs::SCRIPT));
    assert_eq!(format!("sha384-{digest}"), super::prefs::SCRIPT_INTEGRITY);
    let viewport_tag = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        super::prefs::SCRIPT_PATH,
        super::prefs::SCRIPT_INTEGRITY
    );
    // And the reported moment's button, with its hash.
    let moment_tag = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        super::moment::SCRIPT_PATH,
        super::moment::SCRIPT_INTEGRITY
    );
    // And the reader's time zone, with its hash.
    let times_tag = format!(
        "<script src=\"{}\" integrity=\"{}\"></script>",
        super::times::SCRIPT_PATH,
        super::times::SCRIPT_INTEGRITY
    );
    for path in ["/ui", "/ui/queue", "/ui/activity", "/ui/team"] {
        let (status, html) = e.get(path, &t).await;
        assert_eq!(status, 200, "{path}");
        assert!(html.contains(&times_tag), "{path}");
        assert!(html.contains(&tag), "{path}");
        assert!(html.contains(&live_tag), "{path}");
        assert!(html.contains(&sort_tag), "{path}");
        assert!(html.contains(&viewport_tag), "{path}");
        assert!(html.contains(&moment_tag), "{path}");
        assert_eq!(
            html.matches("<script").count(),
            6,
            "{path}: no other script"
        );
    }
    let r = e
        .http
        .get(e.url(super::sort::SCRIPT_PATH))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["content-type"],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), super::sort::SCRIPT);
}

/// The queue hides a mute ending 2 minutes after the database's now and
/// shows one that ended 2 minutes before it.
async fn check_queue_mute_on_db_clock(e: &Env, pool: &PgPool) {
    let t = signed_in_as(pool, TRIAGE, Role::Triage).await;
    let running = TestSubject::account("did:plc:runningzaaaaaaaaaaaaaaaa");
    let ended = TestSubject::account("did:plc:endedzaaaaaaaaaaaaaaaaaa");
    let ids = [
        add_status(pool, &running, "open", 1).await,
        add_status(pool, &ended, "open", 1).await,
    ];
    exec(pool, "UPDATE moderation_subject_status SET mute_until = clock_timestamp() + interval '2 minutes' WHERE id = $1", ids[0]).await;
    exec(pool, "UPDATE moderation_subject_status SET mute_until = clock_timestamp() - interval '2 minutes' WHERE id = $1", ids[1]).await;
    let (_, html) = e.get("/ui/queue", &t).await;
    assert_eq!(card_subjects(&html), ["did:plc:endedzaaaaaaaaaaaaaaaaaa"]);
}

#[crate::testing::cairn_test]
async fn the_queue_mute_reads_the_database_clock(pool: PgPool) {
    let e = env(&pool).await;
    check_queue_mute_on_db_clock(&e, &pool).await;
}

#[crate::testing::cairn_test]
async fn the_queue_mute_on_a_skewed_host(pool: PgPool) {
    let url = crate::testing::db_url(&pool).await;
    for offset in skew::SKEWS {
        sqlx::query("TRUNCATE moderation_subject_status, member_role, member, ui_session")
            .execute(&pool)
            .await
            .unwrap();
        skew::run_skewed("ui::screens_tests::skewed_child", offset, &url);
    }
}

#[tokio::test]
#[ignore = "run by the_queue_mute_on_a_skewed_host in a child process"]
async fn skewed_child() {
    let Some((url, offset)) = skew::child_env() else {
        return;
    };
    let pool = crate::db::connect(&url).await.unwrap();
    skew::assert_skewed(&pool, offset).await;
    let e = env(&pool).await;
    check_queue_mute_on_db_clock(&e, &pool).await;
    skew::ok();
}
