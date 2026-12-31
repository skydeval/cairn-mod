//! Horizon's moderation methods: the member's own token alone; one answer,
//! and nothing written, for every labeler that is not there for the caller;
//! the permission per event type as the action panel checks it; a label's
//! audience in its record and in prism's pull; CORS for any origin, with no
//! credentials; and one case per method.

#![cfg_attr(not(feature = "umbrae"), allow(dead_code, unused_imports))]

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::service::tests::Issuer;
use crate::config::{Did, Mode, UmbraePosts};
use crate::intake::tests::{
    AUTHOR, E1, Index, REASON, REPORTER, Records, Resolver, intake, scoped,
};
use crate::model::label_values::LabelValues;
use crate::model::reasons::ReasonList;
use crate::model::scope::E1Caller;
use crate::outbox::pusher::PusherHandle;
use crate::testing::config_with;
use crate::testing::labelers::{assign, umbrae_labeler};
use crate::xrpc::tests::{Env, KRYPHOCRON_DID, env_of};

const SERVICE: &str = "did:web:mod.example";
const PRISM: &str = "did:plc:prismprismprismprismpris";
const HORIZON: &str = "https://horizon.example";
const UMBRAE: &str = "did:web:mod.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa";
const TAGS: &str = "did:web:mod.example:labeler:cccccccccccccccccccccccccc";
const UNUSED: &str = "did:web:mod.example:labeler:bbbbbbbbbbbbbbbbbbbbbbbbbb";
const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:triagezaaaaaaaaaaaaaaaaa";
const VERIFIER: &str = "did:plc:verifierzaaaaaaaaaaaaaaa";
const ADMIN: &str = "did:plc:adminzaaaaaaaaaaaaaaaaaa";
const STRANGER: &str = "did:plc:strangerzaaaaaaaaaaaaaaa";
const NOBODY: &str = "did:plc:nobodyzaaaaaaaaaaaaaaaaa";

const DEFS: &str = "tools.ozone.moderation.defs";
const ALL: [&str; 4] = [
    GET_DIRECT_PERMISSIONS,
    EMIT_DIRECT_EVENT,
    GET_DIRECT_SUBJECT,
    GET_DIRECT_LABELER,
];

type Route = DirectModerationRoute<E1, Index, Records, crate::intake::tests::Appview, Resolver>;

struct T {
    e: Env,
    route: Route,
    base: String,
    umbrae: i64,
}

fn config(enabled: bool) -> Config {
    let mut config = config_with("postgres://u@h/d", "/k", "").config;
    config.prism.did = Did::parse(PRISM).unwrap();
    config.umbrae.enabled = enabled;
    config.service.horizon_url = Some(HORIZON.to_owned());
    config.prism.umbrae_posts = UmbraePosts::Read;
    config
}

/// The primary (a public moderation labeler, [`SERVICE`]), an active Umbrae
/// moderation labeler [`UMBRAE`] with the primary's reasons and an active
/// labels-only Umbrae labeler [`TAGS`], each defining `spam`; the team:
/// [`MODERATOR`] and [`TRIAGE`] on both, [`VERIFIER`] and [`ADMIN`] on the
/// moderation one, [`STRANGER`] on the primary alone; and the methods served
/// as serve composes them, with prism's direct methods beside them.
async fn setup(pool: &PgPool, enabled: bool) -> T {
    let e = env_of(pool, config(enabled)).await;
    crate::testing::labelers::contract_uniqueness(pool).await;
    let umbrae = umbrae_labeler(pool, Kind::Moderation, "circle", UMBRAE).await;
    let tags = umbrae_labeler(pool, Kind::LabelsOnly, "tags", TAGS).await;
    sqlx::query(
        "INSERT INTO report_reason (labeler_id, token, group_id, group_position, group_locales,
                                    locales, position, state, updated_at, updated_by)
         SELECT $1, token, group_id, group_position, group_locales, locales, position, state,
                updated_at, updated_by
         FROM report_reason WHERE labeler_id = 1",
    )
    .bind(umbrae)
    .execute(pool)
    .await
    .unwrap();
    let defs = LabelValues::from_toml(
        "[[values]]\nidentifier = \"spam\"\nseverity = \"inform\"\nblurs = \"none\"\n",
    )
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    for id in [umbrae, tags] {
        crate::model::labeler::store::insert_definitions(
            &mut conn,
            id,
            &defs,
            "operator",
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    }
    drop(conn);
    for id in [umbrae, tags] {
        e.state.registry.reload(id).await.unwrap();
    }
    for (did, labeler, role) in [
        (MODERATOR, umbrae, "moderator"),
        (MODERATOR, tags, "moderator"),
        (TRIAGE, umbrae, "triage"),
        (TRIAGE, tags, "triage"),
        (VERIFIER, umbrae, "verifier"),
        (ADMIN, umbrae, "admin"),
        (STRANGER, 1, "moderator"),
    ] {
        assign(pool, did, labeler, role).await;
    }
    let mut app = e.state.clone();
    app.labelers = app
        .labelers
        .clone()
        .with_umbrae(umbrae, UMBRAE)
        .with_umbrae(tags, TAGS);
    let mut h = intake(pool, scoped(Mode::Community));
    let mut c = (*h.config).clone();
    c.prism.umbrae_posts = UmbraePosts::Read;
    // The author's PDS is a takedown target, so a takedown writes outbox rows.
    c.enforcement.pds = vec![crate::config::PdsTarget {
        current: crate::config::PdsIdentity {
            url: crate::config::normalize_url(crate::intake::tests::PDS).unwrap(),
            did: Did::parse("did:web:pds.example").unwrap(),
        },
        previous: Vec::new(),
    }];
    h.config = Arc::new(c);
    *h.index.umbrae.lock().unwrap() = true;
    *h.index.answer.lock().unwrap() =
        Some(crate::model::snapshot::chain::IndexAnswer::NotFound { degraded: false });
    let route = Route {
        emit: EmitRoute {
            app,
            intake: Arc::new(h),
            background: Arc::new(Index::default()),
            reasons: ReasonList::default_list().into(),
            label_values: LabelValues::default_set().into(),
            pusher: Some(PusherHandle::new()),
            mailer: None,
        },
    };
    let base = serve(&route).await;
    T {
        e,
        route,
        base,
        umbrae,
    }
}

async fn serve(route: &Route) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = routes(route.clone()).merge(crate::xrpc::direct::router(route.emit.app.clone()));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// `t`'s route with its configuration changed by `f`, served anew.
async fn with_config(t: &T, f: impl FnOnce(&mut Config)) -> String {
    let mut route = t.route.clone();
    let mut c = (*route.emit.app.config).clone();
    f(&mut c);
    route.emit.app.config = Arc::new(c);
    serve(&route).await
}

fn tok(i: &Issuer, aud: &str, lxm: &str) -> String {
    i.token(|_, c| {
        c.aud = aud.into();
        c.lxm = lxm.into();
    })
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    bytes: Vec<u8>,
    body: Value,
}

async fn send(
    base: &str,
    method: reqwest::Method,
    nsid: &str,
    token: Option<String>,
    body: Option<&Value>,
    origin: Option<&str>,
) -> Answer {
    let mut req = reqwest::Client::new().request(method, format!("{base}/direct/xrpc/{nsid}"));
    if let Some(b) = body {
        req = req.json(b);
    }
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    if let Some(o) = origin {
        req = req.header("origin", o);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let bytes = resp.bytes().await.unwrap().to_vec();
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        bytes,
    }
}

/// `who`'s call of `nsid` at `base`, with its own token.
async fn ask_at(base: &str, who: &Issuer, nsid: &str, body: &Value) -> Answer {
    send(
        base,
        reqwest::Method::POST,
        nsid,
        Some(tok(who, SERVICE, nsid)),
        Some(body),
        None,
    )
    .await
}

async fn ask(t: &T, who: &Issuer, nsid: &str, body: &Value) -> Answer {
    ask_at(&t.base, who, nsid, body).await
}

fn header(a: &Answer, name: &str) -> Option<String> {
    a.headers.get(name).map(|v| v.to_str().unwrap().to_owned())
}

fn repo_ref() -> Value {
    json!({"$type": "com.atproto.admin.defs#repoRef", "did": AUTHOR})
}

fn ev(labeler: &str, event: Value) -> Value {
    json!({"labeler": labeler, "subject": repo_ref(), "event": event})
}

fn comment() -> Value {
    json!({"$type": format!("{DEFS}#modEventComment"), "comment": "look"})
}

fn label(create: &[&str], negate: &[&str]) -> Value {
    json!({
        "$type": format!("{DEFS}#modEventLabel"),
        "createLabelVals": create,
        "negateLabelVals": negate,
    })
}

fn flag_event() -> Value {
    json!({
        "$type": FLAG_EVENT, "target": SERVICE, "reasonType": REASON,
        "comment": "please look", "escalateTarget": true,
    })
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// The primary's report and escalation events.
async fn target_events(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE action = 'modEventReport'),
                count(*) FILTER (WHERE action = 'modEventEscalate')
         FROM moderation_event WHERE labeler_id = 1",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every write these methods can make: events, Umbrae records, flags,
/// holdings.
async fn writes(pool: &PgPool) -> [i64; 4] {
    [
        count(pool, "SELECT count(*) FROM moderation_event").await,
        count(pool, "SELECT count(*) FROM umbrae_record").await,
        count(pool, "SELECT count(*) FROM umbrae_flag").await,
        count(pool, "SELECT count(*) FROM label_holding").await,
    ]
}

/// Every method answers the member's own token alone, for this method and
/// with `aud` exactly the service DID; every other token is the one `401`,
/// with `no-store`, before membership is asked or the body read.
#[crate::testing::cairn_test]
async fn only_the_members_own_token_is_answered(pool: PgPool) {
    let t = setup(&pool, true).await;
    let m = t.e.issuer(MODERATOR);
    let before = writes(&pool).await;
    for nsid in ALL {
        let other = if nsid == EMIT_DIRECT_EVENT {
            GET_DIRECT_SUBJECT
        } else {
            EMIT_DIRECT_EVENT
        };
        let body = ev(UMBRAE, comment());
        for (why, token) in [
            ("no token", None),
            ("another lxm", Some(tok(&m, SERVICE, other))),
            ("aud the twin", Some(tok(&m, KRYPHOCRON_DID, nsid))),
            (
                "aud the labeler form",
                Some(tok(&m, &format!("{SERVICE}#atproto_labeler"), nsid)),
            ),
            ("aud an Umbrae id", Some(tok(&m, UMBRAE, nsid))),
        ] {
            let a = send(
                &t.base,
                reqwest::Method::POST,
                nsid,
                token,
                Some(&body),
                None,
            )
            .await;
            assert_eq!(a.status, 401, "{nsid}: {why}");
            assert_eq!(a.body["error"], "AuthenticationRequired", "{nsid}: {why}");
            assert_eq!(header(&a, "cache-control").as_deref(), Some("no-store"));
        }
    }
    assert!(
        t.route
            .emit
            .intake
            .membership
            .calls
            .lock()
            .unwrap()
            .is_empty()
    );
    assert_eq!(writes(&pool).await, before);
    // The team is cairn's own roster: prism is never asked, and a member
    // prism does not count (or cannot answer for) is still answered.
    *t.route.emit.intake.membership.member.lock().unwrap() = false;
    *t.route.emit.intake.membership.fail.lock().unwrap() = true;
    if cfg!(feature = "umbrae") {
        let a = ask(&t, &m, GET_DIRECT_PERMISSIONS, &json!({})).await;
        assert_eq!(a.status, 200, "{}", a.body);
        assert_eq!(
            a.body["labelers"].as_array().unwrap().len(),
            2,
            "{}",
            a.body
        );
        let a = ask(&t, &m, EMIT_DIRECT_EVENT, &ev(UMBRAE, comment())).await;
        assert_eq!(a.status, 200, "{}", a.body);
    }
    assert!(
        t.route
            .emit
            .intake
            .membership
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|(c, _)| *c != E1Caller::Request),
        "no membership asked for the caller"
    );
}

/// One byte-identical answer, and nothing written, for a member who does not
/// see the labeler, a non-member, every id while Umbrae labelers are off (and
/// in a build without them), an unknown id, a public labeler's DID, and a
/// body naming none; the permissions list is empty for each.
#[crate::testing::cairn_test]
async fn a_caller_the_labeler_is_not_there_for_learns_nothing(pool: PgPool) {
    let t = setup(&pool, true).await;
    let stranger = t.e.issuer(STRANGER);
    let moderator = t.e.issuer(MODERATOR);
    let before = writes(&pool).await;
    let bodies = |labeler: Value| {
        [
            (
                EMIT_DIRECT_EVENT,
                json!({"labeler": labeler, "subject": repo_ref(), "event": comment()}),
            ),
            (
                EMIT_DIRECT_EVENT,
                json!({"labeler": labeler, "subject": repo_ref(), "event": label(&["spam"], &[])}),
            ),
            (
                EMIT_DIRECT_EVENT,
                json!({"labeler": labeler, "subject": repo_ref(), "event": flag_event()}),
            ),
            (
                GET_DIRECT_SUBJECT,
                json!({"labeler": labeler, "subject": repo_ref()}),
            ),
            (GET_DIRECT_LABELER, json!({"labeler": labeler})),
        ]
    };
    let mut answers = Vec::new();
    let named = [
        json!(UMBRAE),
        json!(TAGS),
        json!(UNUSED),
        json!(KRYPHOCRON_DID),
        json!(3),
        Value::Null,
    ];
    // Someone with no role anywhere, whatever the body names.
    let nobody = t.e.issuer(NOBODY);
    for l in named.iter().chain([&json!(SERVICE)]) {
        for (nsid, b) in bodies(l.clone()) {
            answers.push((
                format!("nobody {nsid} {l}"),
                ask(&t, &nobody, nsid, &b).await,
            ));
        }
    }
    // A member with no role on the primary, asking for it.
    for (nsid, b) in bodies(json!(SERVICE)) {
        answers.push((
            format!("moderator {nsid} primary"),
            ask(&t, &moderator, nsid, &b).await,
        ));
    }
    // A member with no role on the Umbrae labelers and no instance role.
    for l in &named {
        for (nsid, b) in bodies(l.clone()) {
            answers.push((
                format!("stranger {nsid} {l}"),
                ask(&t, &stranger, nsid, &b).await,
            ));
        }
    }
    // Their own labelers, with Umbrae labelers off (and every one in a build
    // without them).
    let off = with_config(&t, |c| c.umbrae.enabled = false).await;
    for l in [UMBRAE, TAGS] {
        for (nsid, b) in bodies(json!(l)) {
            answers.push((
                format!("off {nsid} {l}"),
                ask_at(&off, &moderator, nsid, &b).await,
            ));
        }
    }
    if !cfg!(feature = "umbrae") {
        for (nsid, b) in bodies(json!(UMBRAE)) {
            answers.push((
                format!("no feature {nsid}"),
                ask(&t, &moderator, nsid, &b).await,
            ));
        }
    }
    let one = &answers[0].1.bytes;
    for (why, a) in &answers {
        assert_eq!(a.status, 400, "{why}");
        assert_eq!(&a.bytes, one, "{why}: {}", a.body);
    }
    assert_eq!(
        serde_json::from_slice::<Value>(one).unwrap(),
        json!({"error": "InvalidRequest", "message": "labeler not available"})
    );
    assert_eq!(writes(&pool).await, before, "nothing written");
    for (who, base) in [(&nobody, &t.base), (&moderator, &off)] {
        let a = ask_at(base, who, GET_DIRECT_PERMISSIONS, &json!({})).await;
        assert_eq!((a.status, a.body), (200, json!({"labelers": []})));
    }
    // The stranger sees the primary alone, where they hold a role.
    let a = ask(&t, &stranger, GET_DIRECT_PERMISSIONS, &json!({})).await;
    let list = a.body["labelers"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{}", a.body);
    assert_eq!(list[0]["labeler"], SERVICE);
    assert_eq!(writes(&pool).await, before);
}

/// CORS: any origin may call; a preflight allows `POST` with the two headers
/// and no credentials; every answer carries `*` and is `no-store`.
#[crate::testing::cairn_test]
async fn cors_allows_any_origin_without_credentials(pool: PgPool) {
    let t = setup(&pool, true).await;
    for nsid in ALL {
        for origin in [HORIZON, "https://client.example", "http://127.0.0.1:5180"] {
            let a = send(
                &t.base,
                reqwest::Method::OPTIONS,
                nsid,
                None,
                None,
                Some(origin),
            )
            .await;
            assert_eq!(a.status, 204);
            assert_eq!(
                header(&a, "access-control-allow-origin").as_deref(),
                Some("*")
            );
            assert_eq!(
                header(&a, "access-control-allow-methods").as_deref(),
                Some("POST, OPTIONS")
            );
            assert_eq!(
                header(&a, "access-control-allow-headers").as_deref(),
                Some("authorization, content-type")
            );
            assert!(header(&a, "access-control-allow-credentials").is_none());
            assert_eq!(header(&a, "cache-control").as_deref(), Some("no-store"));
            let a = send(
                &t.base,
                reqwest::Method::POST,
                nsid,
                None,
                Some(&json!({})),
                Some(origin),
            )
            .await;
            assert_eq!(a.status, 401);
            assert_eq!(
                header(&a, "access-control-allow-origin").as_deref(),
                Some("*")
            );
        }
    }
}

/// The permission per event type is the action panel's, on the member's
/// grants on that labeler: `cases.triage` for a comment and a flag (triage
/// passes, the verifier role does not), `labels.apply` for a label on either
/// kind of labeler (a moderator passes, triage does not). Every refusal
/// writes nothing, and so do an Umbrae labeler's own refusals.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn the_permission_per_event_type_is_the_panels(pool: PgPool) {
    let t = setup(&pool, true).await;
    let moderator = t.e.issuer(MODERATOR);
    let triage = t.e.issuer(TRIAGE);
    let verifier = t.e.issuer(VERIFIER);
    let cases = [
        ("comment", &triage, ev(UMBRAE, comment()), Ok(())),
        (
            "comment",
            &verifier,
            ev(UMBRAE, comment()),
            Err("cases.triage"),
        ),
        ("flag", &triage, ev(UMBRAE, flag_event()), Ok(())),
        (
            "flag",
            &verifier,
            ev(UMBRAE, flag_event()),
            Err("cases.triage"),
        ),
        (
            "label",
            &moderator,
            ev(UMBRAE, label(&["spam"], &[])),
            Ok(()),
        ),
        (
            "label",
            &triage,
            ev(UMBRAE, label(&["spam"], &[])),
            Err("labels.apply"),
        ),
        (
            "labels-only label",
            &moderator,
            ev(TAGS, label(&["spam"], &[])),
            Ok(()),
        ),
        (
            "labels-only label",
            &triage,
            ev(TAGS, label(&["spam"], &[])),
            Err("labels.apply"),
        ),
    ];
    for (what, who, body, want) in cases {
        let before = writes(&pool).await;
        let a = ask(&t, who, EMIT_DIRECT_EVENT, &body).await;
        match want {
            Ok(()) => {
                assert_eq!(a.status, 200, "{what}: {}", a.body);
                assert_ne!(writes(&pool).await, before, "{what} wrote");
            }
            Err(p) => {
                assert_eq!(a.status, 401, "{what}: {}", a.body);
                assert_eq!(a.body["error"], "AuthenticationRequired");
                assert!(
                    a.body["message"].as_str().unwrap().contains(p),
                    "{what}: {}",
                    a.body
                );
                assert_eq!(writes(&pool).await, before, "{what} wrote nothing");
            }
        }
    }
    // The same grants as the action panel's session on the labeler.
    let mut conn = pool.acquire().await.unwrap();
    for (did, p, held) in [
        (TRIAGE, Permission::CasesTriage, true),
        (VERIFIER, Permission::CasesTriage, false),
        (MODERATOR, Permission::LabelsApply, true),
        (TRIAGE, Permission::LabelsApply, false),
    ] {
        let g = roles::grants_on(&mut conn, did, t.umbrae).await.unwrap();
        assert_eq!(g.is_some_and(|g| g.has(p)), held, "{did} {p:?}");
    }
    drop(conn);
    // Refused whatever the role: the Umbrae labeler's own refusals, an event
    // taken nowhere here, anything but a label on a labels-only labeler.
    let before = writes(&pool).await;
    for (labeler, event, error) in [
        (
            UMBRAE,
            json!({"$type": format!("{DEFS}#modEventTakedown")}),
            "UmbraeLabelerCannotTakeDown",
        ),
        (
            UMBRAE,
            json!({"$type": format!("{DEFS}#modEventEmail"), "subjectLine": "x"}),
            "UmbraeLabelerNoEmail",
        ),
        (TAGS, comment(), "UnsupportedEvent"),
        (TAGS, flag_event(), "UnsupportedEvent"),
        (
            TAGS,
            json!({"$type": format!("{DEFS}#modEventTakedown")}),
            "UmbraeLabelerCannotTakeDown",
        ),
    ] {
        let a = ask(
            &t,
            &moderator,
            EMIT_DIRECT_EVENT,
            &ev(labeler, event.clone()),
        )
        .await;
        assert_eq!(a.status, 400, "{event}: {}", a.body);
        assert_eq!(a.body["error"], error, "{event}");
    }
    // A policy or severity level goes only with a takedown or its reversal,
    // which an Umbrae labeler refuses first.
    let mut with_policy = comment();
    with_policy["policies"] = json!(["spam"]);
    let mut flag_with_severity = flag_event();
    flag_with_severity["severityLevel"] = json!("sev-1");
    let mut label_with_severity = label(&["spam"], &[]);
    label_with_severity["severityLevel"] = json!("sev-1");
    let mut takedown_with_policy = json!({"$type": format!("{DEFS}#modEventTakedown")});
    takedown_with_policy["policies"] = json!(["spam"]);
    for (labeler, event, error) in [
        (UMBRAE, with_policy, "InvalidRequest"),
        (UMBRAE, flag_with_severity, "InvalidRequest"),
        (TAGS, label_with_severity, "InvalidRequest"),
        (UMBRAE, takedown_with_policy, "UmbraeLabelerCannotTakeDown"),
    ] {
        let a = ask(
            &t,
            &moderator,
            EMIT_DIRECT_EVENT,
            &ev(labeler, event.clone()),
        )
        .await;
        assert_eq!(a.status, 400, "{event}: {}", a.body);
        assert_eq!(a.body["error"], error, "{event}: {}", a.body);
    }
    assert_eq!(writes(&pool).await, before);
}

/// A label created with an audience is a `tools.umbrae.label` record
/// carrying that audience, shown with it by `getDirectSubject`, and leaves
/// cairn through prism's pull with it.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn an_audience_label_is_a_record_with_its_audience_and_is_pulled(pool: PgPool) {
    use std::collections::BTreeSet;
    let t = setup(&pool, true).await;
    let moderator = t.e.issuer(MODERATOR);
    let members: BTreeSet<String> = [MODERATOR.to_owned()].into();
    let audience = crate::umbrae_labeler::settings::save_audience(
        &pool, ADMIN, t.umbrae, None, "Trusted", &members,
    )
    .await
    .unwrap();
    let mut body = ev(UMBRAE, label(&["spam"], &[]));
    body["audience"] = json!(audience);
    let a = ask(&t, &moderator, EMIT_DIRECT_EVENT, &body).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body["eventId"].is_i64());
    let (value, event): (Value, Option<i64>) = sqlx::query_as(
        "SELECT value, event_id FROM umbrae_record
         WHERE labeler_id = $1 AND collection = 'tools.umbrae.label'",
    )
    .bind(t.umbrae)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(event, a.body["eventId"].as_i64());
    assert_eq!(
        (&value["val"], &value["uri"]),
        (&json!("spam"), &json!(AUTHOR))
    );
    assert_eq!(value["audience"], audience.as_str());
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
    // An unknown audience is refused, writing nothing.
    let before = writes(&pool).await;
    body["audience"] = json!("3kunknownaud2");
    let a = ask(&t, &moderator, EMIT_DIRECT_EVENT, &body).await;
    assert_eq!(a.body["error"], "UnknownAudience", "{}", a.body);
    assert_eq!(writes(&pool).await, before);
    // Shown with its audience.
    let a = ask(
        &t,
        &moderator,
        GET_DIRECT_SUBJECT,
        &json!({"labeler": UMBRAE, "subject": repo_ref()}),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["labels"].as_array().unwrap().len(), 1, "{}", a.body);
    assert_eq!(a.body["labels"][0]["val"], "spam");
    assert_eq!(a.body["labels"][0]["audience"], audience.as_str());
    // prism's pull carries it.
    let prism = t.e.issuer(PRISM);
    let pull = crate::xrpc::direct::PULL_RECORDS;
    let p = send(
        &t.base,
        reqwest::Method::POST,
        pull,
        Some(tok(&prism, SERVICE, pull)),
        Some(&json!({})),
        None,
    )
    .await;
    assert_eq!(p.status, 200, "{}", p.body);
    let pulled: Vec<&Value> = p.body["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["labeler"] == UMBRAE && r["collection"] == "tools.umbrae.label")
        .collect();
    assert_eq!(pulled.len(), 1, "{}", p.body);
    assert_eq!(pulled[0]["value"]["audience"], audience.as_str());
    assert_eq!(pulled[0]["value"]["val"], "spam");
}

/// One case per method: the permissions list, the labeler's values,
/// audiences and flag targets, the subject's labels, status and open
/// reports, a flag, a labels-only label, and an Umbrae post while Umbrae-post
/// reads are off.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn each_method_answers_for_the_labeler(pool: PgPool) {
    use std::collections::BTreeSet;
    let t = setup(&pool, true).await;
    let moderator = t.e.issuer(MODERATOR);
    let triage = t.e.issuer(TRIAGE);
    let admin = t.e.issuer(ADMIN);
    // getDirectPermissions: both labelers, with the member's permissions.
    let a = ask(&t, &moderator, GET_DIRECT_PERMISSIONS, &json!({})).await;
    let list = a.body["labelers"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{}", a.body);
    let by = |id: &str| list.iter().find(|l| l["labeler"] == id).unwrap().clone();
    assert_eq!(by(UMBRAE)["kind"], "moderation");
    assert_eq!(by(TAGS)["kind"], "labels_only");
    for l in [by(UMBRAE), by(TAGS)] {
        assert_eq!((&l["did"], &l["member"]), (&json!(MODERATOR), &json!(true)));
        let p: Vec<&str> = l["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(
            p.contains(&"labels.apply") && !p.contains(&"labeler.setup"),
            "{p:?}"
        );
    }
    // getDirectLabeler: the values; audiences, their members for
    // labeler.setup alone; the flag targets for cases.triage.
    let members: BTreeSet<String> = [MODERATOR.to_owned()].into();
    let audience = crate::umbrae_labeler::settings::save_audience(
        &pool, ADMIN, t.umbrae, None, "Trusted", &members,
    )
    .await
    .unwrap();
    // Its reasons record as stored, and its policy and severity settings.
    let mut reasons: Value = sqlx::query_scalar(
        "SELECT value FROM umbrae_record
         WHERE labeler_id = $1 AND collection = 'tools.umbrae.labelerReasons' AND rkey = 'self'",
    )
    .bind(t.umbrae)
    .fetch_one(&pool)
    .await
    .unwrap();
    reasons.as_object_mut().unwrap().remove("$type");
    assert!(reasons.to_string().contains(REASON), "{reasons}");
    for (key, value) in [
        (
            crate::model::settings::POLICY_LIST,
            json!({"spam": {"name": "Spam policy"}}),
        ),
        (
            crate::model::settings::SEVERITY_LEVELS,
            json!({"sev-1": {"strikeCount": 1}}),
        ),
    ] {
        sqlx::query(
            "INSERT INTO setting (key, did, value, scope, created_by, last_updated_by,
                                  created_at, updated_at, labeler_id)
             VALUES ($1, $2, $3, 'instance', $2, $2, clock_timestamp(), clock_timestamp(), $4)",
        )
        .bind(key)
        .bind(SERVICE)
        .bind(value)
        .bind(t.umbrae)
        .execute(&pool)
        .await
        .unwrap();
    }
    let body = json!({"labeler": UMBRAE});
    let a = ask(&t, &moderator, GET_DIRECT_LABELER, &body).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["reasons"], reasons);
    assert_eq!(a.body["policies"], json!(["Spam policy"]));
    assert_eq!(a.body["severityLevels"], json!(["sev-1"]));
    assert_eq!(a.body["labelValues"][0]["identifier"], "spam");
    assert_eq!(a.body["labelValues"][0]["severity"], "inform");
    assert_eq!(a.body["labelValues"][0]["blurs"], "none");
    assert_eq!(a.body["labelValues"][0]["defaultSetting"], "warn");
    assert_eq!(
        a.body["audiences"],
        json!([{"id": audience, "name": "Trusted"}])
    );
    let targets = a.body["flagTargets"].as_array().unwrap();
    assert_eq!(targets[0]["did"], SERVICE);
    assert!(
        targets[0]["reasonTypes"]
            .as_array()
            .unwrap()
            .contains(&json!(REASON))
    );
    let a = ask(&t, &admin, GET_DIRECT_LABELER, &body).await;
    assert_eq!(a.body["audiences"][0]["members"], json!([MODERATOR]));
    // getDirectSubject: a member's report, routed, then a comment.
    let mut report = crate::model::events::Event::new(
        EventType::Report,
        crate::model::subject::Subject::account(AUTHOR).unwrap(),
        REPORTER,
    );
    report.labeler_id = t.umbrae;
    report.report_type = Some(REASON.to_owned());
    let background = Index::default();
    let opts = crate::intake::emit::EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers: &t.route.emit.app.labelers,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 0,
        background: &background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience: None,
    };
    t.route.emit.intake.emit(&report, &opts).await.unwrap();
    crate::model::reports::router::run_batch(&pool, SERVICE)
        .await
        .unwrap();
    let a = ask(&t, &moderator, EMIT_DIRECT_EVENT, &ev(UMBRAE, comment())).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let a = ask(
        &t,
        &moderator,
        GET_DIRECT_SUBJECT,
        &json!({"labeler": UMBRAE, "subject": repo_ref()}),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["openReportCount"], 1, "{}", a.body);
    assert_eq!(a.body["reports"][0]["reportedBy"], REPORTER);
    assert_eq!(a.body["reports"][0]["reasonType"], REASON);
    assert_eq!(a.body["status"]["subject"], repo_ref());
    assert_eq!(a.body["labels"], json!([]));
    // A flag to the primary: the escalation, the report and the flag row;
    // the target's case is not escalated, as triage holds no role there.
    let (reports, escalations) = target_events(&pool).await;
    let a = ask(&t, &triage, EMIT_DIRECT_EVENT, &ev(UMBRAE, flag_event())).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.body["flagId"].is_i64());
    assert_eq!(count(&pool, "SELECT count(*) FROM umbrae_flag").await, 1);
    assert_eq!(
        target_events(&pool).await,
        (reports + 1, escalations),
        "the target's report, and no escalation there"
    );
    // A labels-only labeler's label: one value, applied then negated.
    let tags_subject = json!({"labeler": TAGS, "subject": repo_ref()});
    let a = ask(
        &t,
        &moderator,
        EMIT_DIRECT_EVENT,
        &ev(TAGS, label(&["spam"], &[])),
    )
    .await;
    assert_eq!((a.status, &a.body), (200, &json!({})));
    let a = ask(&t, &moderator, GET_DIRECT_SUBJECT, &tags_subject).await;
    assert_eq!(a.body["labels"][0]["val"], "spam", "{}", a.body);
    assert_eq!(
        (&a.body["reports"], &a.body["openReportCount"]),
        (&json!([]), &json!(0))
    );
    assert!(a.body.get("status").is_none());
    let a = ask(
        &t,
        &moderator,
        EMIT_DIRECT_EVENT,
        &ev(TAGS, label(&["spam"], &["spam"])),
    )
    .await;
    assert_eq!(a.status, 400, "{}", a.body);
    let a = ask(
        &t,
        &moderator,
        EMIT_DIRECT_EVENT,
        &ev(TAGS, label(&[], &["spam"])),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    let a = ask(&t, &moderator, GET_DIRECT_SUBJECT, &tags_subject).await;
    assert_eq!(a.body["labels"], json!([]), "{}", a.body);
    // Umbrae-post reads off: an umbraePostRef is refused, writing nothing.
    let off = with_config(&t, |c| c.prism.umbrae_posts = UmbraePosts::Off).await;
    let umbrae = json!({
        "$type": crate::xrpc::direct_report::UMBRAE_POST_REF,
        "uri": format!(
            "at:space/{AUTHOR}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
        ),
    });
    let before = writes(&pool).await;
    let a = ask_at(
        &off,
        &moderator,
        EMIT_DIRECT_EVENT,
        &json!({"labeler": UMBRAE, "subject": umbrae, "event": comment()}),
    )
    .await;
    assert_eq!(a.body["error"], "UmbraePostsUnavailable", "{}", a.body);
    assert_eq!(writes(&pool).await, before);
}

fn takedown() -> Value {
    json!({"$type": format!("{DEFS}#modEventTakedown")})
}

/// What a takedown of account `did` left: its events, outbox rows and
/// labels, without ids or times.
async fn takedown_rows(pool: &PgPool, did: &str) -> Vec<Value> {
    let events: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT action, labeler_id, created_by FROM moderation_event
         WHERE subject_did = $1 ORDER BY id",
    )
    .bind(did)
    .fetch_all(pool)
    .await
    .unwrap();
    let outbox: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT kind, target_did, applied FROM enforcement_outbox WHERE did = $1 ORDER BY id",
    )
    .bind(did)
    .fetch_all(pool)
    .await
    .unwrap();
    let labels: Vec<(String, String, bool)> =
        sqlx::query_as("SELECT src, val, neg FROM label WHERE uri = $1 ORDER BY id")
            .bind(did)
            .fetch_all(pool)
            .await
            .unwrap();
    vec![json!(events), json!(outbox), json!(labels)]
}

/// On a public moderation labeler the role gates each action as the panel
/// does (triage may comment but not take down; a moderator may), the
/// actions listed say the same, and a takedown through the direct method
/// leaves the same events, outbox rows and labels as the UI's service
/// layer writing it.
#[crate::testing::cairn_test]
async fn a_public_labelers_takedown_is_the_panels(pool: PgPool) {
    let t = setup(&pool, true).await;
    assign(&pool, MODERATOR, 1, "moderator").await;
    assign(&pool, TRIAGE, 1, "triage").await;
    let moderator = t.e.issuer(MODERATOR);
    let triage = t.e.issuer(TRIAGE);
    // The actions each is offered.
    let offered = |a: &Answer| -> Vec<String> {
        let l = a.body["labelers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["labeler"] == SERVICE)
            .unwrap()
            .clone();
        assert_eq!(l["kind"], "moderation");
        assert!(
            l["layers"]
                .as_array()
                .unwrap()
                .contains(&json!("kryphocron"))
        );
        serde_json::from_value(l["actions"].clone()).unwrap()
    };
    let tr = offered(&ask(&t, &triage, GET_DIRECT_PERMISSIONS, &json!({})).await);
    assert!(tr.contains(&"comment".to_owned()) && !tr.contains(&"takedown".to_owned()));
    let mo = offered(&ask(&t, &moderator, GET_DIRECT_PERMISSIONS, &json!({})).await);
    assert!(mo.contains(&"takedown".to_owned()) && mo.contains(&"label".to_owned()));
    // Triage: a comment is written, a takedown refused with nothing written.
    let mut on_reporter = ev(SERVICE, comment());
    on_reporter["subject"]["did"] = json!(REPORTER);
    let a = ask(&t, &triage, EMIT_DIRECT_EVENT, &on_reporter).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let before = writes(&pool).await;
    let a = ask(&t, &triage, EMIT_DIRECT_EVENT, &ev(SERVICE, takedown())).await;
    assert_eq!(a.status, 401, "{}", a.body);
    assert_eq!(a.body["error"], "AuthenticationRequired");
    assert_eq!(writes(&pool).await, before);
    // The moderator's takedown, directly and through the UI's service layer.
    let a = ask(&t, &moderator, EMIT_DIRECT_EVENT, &ev(SERVICE, takedown())).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let mut conn = pool.acquire().await.unwrap();
    let grants = roles::grants_on(&mut conn, MODERATOR, 1)
        .await
        .unwrap()
        .unwrap();
    drop(conn);
    let other = "did:plc:otherzaaaaaaaaaaaaaaaaaa";
    let mut ui = Event::new(
        EventType::Takedown,
        crate::model::subject::Subject::account(other).unwrap(),
        MODERATOR,
    );
    ui.labeler_id = 1;
    crate::ui::service::UiService::emit_to(&t.route.emit, grants, ui, Vec::new(), None)
        .await
        .unwrap();
    let direct = takedown_rows(&pool, AUTHOR).await;
    assert_eq!(direct, takedown_rows(&pool, other).await);
    assert_ne!(direct[1], json!([]), "outbox rows written: {direct:?}");
    // The direct events are marked as from a client; the UI's is not.
    let marked = |did: &str, action: &str| {
        format!(
            "SELECT count(*) FROM moderation_event
             WHERE subject_did = '{did}' AND action = '{action}' AND from_client"
        )
    };
    assert_eq!(count(&pool, &marked(REPORTER, "modEventComment")).await, 1);
    assert_eq!(count(&pool, &marked(AUTHOR, "modEventTakedown")).await, 1);
    assert_eq!(count(&pool, &marked(other, "modEventTakedown")).await, 0);
    // getDirectSubject: taken down, the takedown among its events, and the
    // moderator offered the reversal while triage is not.
    let body = json!({"labeler": SERVICE, "subject": repo_ref()});
    let a = ask(&t, &moderator, GET_DIRECT_SUBJECT, &body).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["layer"], "public");
    assert_eq!(a.body["status"]["takendown"], true, "{}", a.body);
    assert_eq!(a.body["events"][0]["action"], "modEventTakedown");
    assert!(
        a.body["actions"]
            .as_array()
            .unwrap()
            .contains(&json!("reverseTakedown"))
    );
    let a = ask(&t, &triage, GET_DIRECT_SUBJECT, &body).await;
    assert!(
        !a.body["actions"]
            .as_array()
            .unwrap()
            .contains(&json!("reverseTakedown"))
    );
}

/// On the primary a kryphocron post's label is its kryphocron identity's,
/// and an Umbrae post's event is its Umbrae layer's: refused, saying so,
/// while that layer is off, and written on the layer's row once it is on.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn the_primarys_layers_act_on_their_subjects(pool: PgPool) {
    use crate::intake::tests::{cid_of, e5_version};
    use crate::model::subject::POST_PRIVATE;
    let t = setup(&pool, true).await;
    assign(&pool, MODERATOR, 1, "moderator").await;
    let moderator = t.e.issuer(MODERATOR);
    // A kryphocron post: the label is signed as the kryphocron identity.
    let uri = format!("at://{AUTHOR}/{POST_PRIVATE}/3kp");
    let v = json!({"$type": POST_PRIVATE, "n": 1});
    *t.route.emit.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let subject = json!({"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": cid_of(&v)});
    let a = ask(
        &t,
        &moderator,
        EMIT_DIRECT_EVENT,
        &json!({"labeler": SERVICE, "subject": subject, "event": label(&["!warn"], &[])}),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    let src: Vec<String> = sqlx::query_scalar("SELECT src FROM label WHERE uri = $1")
        .bind(&uri)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(src, [KRYPHOCRON_DID]);
    let a = ask(
        &t,
        &moderator,
        GET_DIRECT_SUBJECT,
        &json!({"labeler": SERVICE, "subject": subject}),
    )
    .await;
    assert_eq!(a.body["layer"], "kryphocron", "{}", a.body);
    assert_eq!(a.body["labels"][0]["val"], "!warn", "{}", a.body);
    // An Umbrae post: refused while the primary's Umbrae layer is off.
    let post = json!({
        "$type": crate::xrpc::direct_report::UMBRAE_POST_REF,
        "uri": format!(
            "at:space/{AUTHOR}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
        ),
    });
    let on_post = json!({"labeler": SERVICE, "subject": post, "event": comment()});
    let before = writes(&pool).await;
    let a = ask(&t, &moderator, EMIT_DIRECT_EVENT, &on_post).await;
    assert_eq!(a.status, 400, "{}", a.body);
    assert_eq!(a.body["error"], "SubjectOutOfScope", "{}", a.body);
    assert_eq!(writes(&pool).await, before);
    // With it on, the event is the layer's.
    let twin = crate::umbrae_labeler::twin::enable(
        &pool,
        "operator",
        1,
        &crate::umbrae_labeler::twin::Settings {
            apps: vec!["https://prism.example/umbrae/client-metadata.json".to_owned()],
            communities: Vec::new(),
        },
    )
    .await
    .unwrap();
    t.e.state.registry.reload(twin).await.unwrap();
    // As serve loads it: the layer among the labelers events route to.
    let mut route = t.route.clone();
    route.emit.app.labelers = route.emit.app.labelers.clone().with_umbrae(twin, SERVICE);
    let base = serve(&route).await;
    let a = ask_at(&base, &moderator, EMIT_DIRECT_EVENT, &on_post).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let on: i64 = sqlx::query_scalar("SELECT labeler_id FROM moderation_event WHERE id = $1")
        .bind(a.body["eventId"].as_i64().unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(on, twin);
    let a = ask(&t, &moderator, GET_DIRECT_PERMISSIONS, &json!({})).await;
    let primary = a.body["labelers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["labeler"] == SERVICE)
        .unwrap()
        .clone();
    assert_eq!(primary["layers"], json!(["public", "kryphocron", "umbrae"]));
}

/// Of more open reports than are listed, the newest are, with how many
/// there are in all; closed ones are not counted.
#[crate::testing::cairn_test]
async fn open_reports_are_counted_past_what_is_listed(pool: PgPool) {
    use crate::testing::fixtures::{ReportFixture, TestSubject};
    let subject = TestSubject::account(AUTHOR);
    let mut last = 0;
    for _ in 0..MAX_REPORTS + 2 {
        (last, _) = ReportFixture::new(&subject).insert(&pool).await;
    }
    ReportFixture::new(&subject)
        .status("closed")
        .insert(&pool)
        .await;
    let key = crate::model::subject::Subject::account(AUTHOR)
        .unwrap()
        .status_key();
    let mut conn = pool.acquire().await.unwrap();
    let rows = open_reports(&mut conn, crate::model::labeler::PRIMARY, &key)
        .await
        .unwrap();
    assert_eq!(rows.len(), MAX_REPORTS);
    assert_eq!(rows[0].0, last, "newest first");
    assert_eq!(rows[0].6, i64::try_from(MAX_REPORTS).unwrap() + 2);
}

/// `getDirectSubject` lists no blob CID of a closed post; once reported, it
/// does.
#[crate::testing::cairn_test]
async fn a_closed_posts_blobs_are_not_listed(pool: PgPool) {
    use crate::testing::fixtures::{EventFixture, TestSubject};
    let t = setup(&pool, true).await;
    let member = t.e.issuer(STRANGER);
    let post = TestSubject::kryphocron_post(AUTHOR, "3kblobs");
    EventFixture::new("modEventTakedown", &post)
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, blob_cids, review_state, created_at, updated_at)
         VALUES ($1, $2, '{bafkclosedblob}', 'closed', clock_timestamp(), clock_timestamp())
         ON CONFLICT DO NOTHING",
    )
    .bind(&post.did)
    .bind(&post.record_path)
    .execute(&pool)
    .await
    .unwrap();
    let body = json!({"labeler": SERVICE, "subject": {
        "$type": "com.atproto.repo.strongRef", "uri": post.uri(),
        "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}});
    let a = ask(&t, &member, GET_DIRECT_SUBJECT, &body).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["status"]["subjectBlobCids"], json!([]), "{}", a.body);
    EventFixture::new("modEventReport", &post)
        .insert(&pool)
        .await;
    let a = ask(&t, &member, GET_DIRECT_SUBJECT, &body).await;
    assert_eq!(
        a.body["status"]["subjectBlobCids"],
        json!(["bafkclosedblob"]),
        "{}",
        a.body
    );
}

/// A comment on a closed Umbrae repost reads nothing; a label after it reads
/// the repost, so it is not refused for want of a version.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_comment_on_a_closed_repost_reads_nothing_and_a_label_still_works(pool: PgPool) {
    let t = setup(&pool, true).await;
    let moderator = t.e.issuer(MODERATOR);
    let at = |kind: &str, rkey: &str| {
        format!(
            "at:space/{AUTHOR}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.{kind}/{rkey}"
        )
    };
    let repost = at("repost", "3kpostaaaaaa4");
    let index = t.route.emit.intake.index.clone();
    index.serve(
        &repost,
        &json!({"$type": "tools.umbrae.repost", "createdAt": "2026-01-01T00:00:00.000Z",
                "subject": {"uri": at("post", "3kpostaaaaaa2"),
                    "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}}),
    );
    let on = |event: Value| {
        json!({"labeler": UMBRAE, "event": event, "subject": {
            "$type": crate::xrpc::direct_report::UMBRAE_POST_REF, "uri": repost}})
    };
    let a = ask(&t, &moderator, EMIT_DIRECT_EVENT, &on(comment())).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(index.umbrae_calls.lock().unwrap().is_empty());
    const HELD: &str = "SELECT count(*) FROM subject_snapshot";
    assert_eq!(count(&pool, HELD).await, 0);
    let a = ask(
        &t,
        &moderator,
        EMIT_DIRECT_EVENT,
        &on(label(&["spam"], &[])),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(count(&pool, HELD).await, 1);
}
