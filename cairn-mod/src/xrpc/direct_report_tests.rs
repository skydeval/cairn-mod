//! Horizon's member methods: the member's own token alone, with `aud`
//! exactly the service DID; membership before anything the body names, so
//! a non-member learns nothing; CORS for `[service] horizon_url` alone; an
//! Umbrae post never in a public labeler's report text; and the reports
//! each kind of labeler files and lists.

#![cfg_attr(not(feature = "umbrae"), allow(dead_code, unused_imports))]

use std::sync::Arc;

use axum::http::HeaderMap;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::service::tests::Issuer;
use crate::config::{Config, Did, HiddenPosts, Mode};
use crate::intake::tests::{
    AUTHOR, E1, Index, REASON, REPORTER, Records, Resolver, intake, scoped,
};
use crate::model::labeler::registry::Kind;
use crate::testing::config_with;
use crate::xrpc::tests::{Env, PRIVATE_DID, env_of};

const SERVICE: &str = "did:web:mod.example";
const PRISM: &str = "did:plc:prismprismprismprismpris";
const HORIZON: &str = "https://horizon.example";
const UMBRAE: &str = "did:web:mod.example:labeler:aaaaaaaaaaaaaaaaaaaaaaaaaa";
const UNUSED: &str = "did:web:mod.example:labeler:bbbbbbbbbbbbbbbbbbbbbbbbbb";
const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";

type Route = DirectReportRoute<E1, Index, Records, crate::intake::tests::Appview, Resolver>;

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
    config.prism.hidden_posts = HiddenPosts::Read;
    config
}

fn hidden_uri() -> String {
    format!(
        "at:space/{OWNER}/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
    )
}

/// The primary (a public moderation labeler, [`SERVICE`]) and an active
/// Umbrae moderation labeler [`UMBRAE`] with the primary's reasons, and the
/// member methods served as serve composes them.
async fn setup(pool: &PgPool, enabled: bool) -> T {
    let e = env_of(pool, config(enabled)).await;
    // One subject's status rows on two labelers.
    crate::testing::labelers::contract_uniqueness(pool).await;
    let umbrae =
        crate::testing::labelers::umbrae_labeler(pool, Kind::Moderation, "circle", UMBRAE).await;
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
    e.state.registry.reload(umbrae).await.unwrap();
    let mut app = e.state.clone();
    app.labelers = app.labelers.clone().with_umbrae(umbrae, UMBRAE);
    let mut h = intake(pool, scoped(Mode::Community));
    let mut c = (*h.config).clone();
    c.prism.hidden_posts = HiddenPosts::Read;
    h.config = Arc::new(c);
    *h.index.hidden.lock().unwrap() = true;
    *h.index.answer.lock().unwrap() =
        Some(crate::model::snapshot::chain::IndexAnswer::NotFound { degraded: false });
    let route = Route {
        app,
        intake: Arc::new(h),
        background: Arc::new(Index::default()),
    };
    let base = serve(&route).await;
    T {
        e,
        route,
        base,
        umbrae,
    }
}

/// The member methods for `route`, served as serve composes them; their
/// base URL.
async fn serve(route: &Route) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = routes(route.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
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

/// The member `who`'s call of `nsid` with `body`.
async fn ask(t: &T, who: &Issuer, nsid: &str, body: &Value) -> Answer {
    send(
        &t.base,
        reqwest::Method::POST,
        nsid,
        Some(tok(who, SERVICE, nsid)),
        Some(body),
        None,
    )
    .await
}

fn header(a: &Answer, name: &str) -> Option<String> {
    a.headers.get(name).map(|v| v.to_str().unwrap().to_owned())
}

fn repo_ref() -> Value {
    json!({"$type": "com.atproto.admin.defs#repoRef", "did": AUTHOR})
}

fn hidden_ref() -> Value {
    json!({"$type": HIDDEN_POST_REF, "uri": hidden_uri()})
}

fn report(labeler: &str, subject: Value) -> Value {
    json!({"labeler": labeler, "subject": subject, "reasonType": REASON, "reason": "look"})
}

async fn events(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Both methods answer the member's own token alone, for this method and
/// with `aud` exactly the service DID; every other token is the one `401`,
/// with `no-store`, before membership is asked or the body read.
#[crate::testing::cairn_test]
async fn only_the_members_own_token_is_answered(pool: PgPool) {
    let t = setup(&pool, true).await;
    let member = t.e.issuer(REPORTER);
    for (nsid, other) in [
        (CREATE_DIRECT_REPORT, GET_MY_DIRECT_REPORTS),
        (GET_MY_DIRECT_REPORTS, CREATE_DIRECT_REPORT),
    ] {
        let body = report(UMBRAE, repo_ref());
        for (why, token) in [
            ("no token", None),
            ("another lxm", Some(tok(&member, SERVICE, other))),
            ("aud the twin", Some(tok(&member, PRIVATE_DID, nsid))),
            (
                "aud the labeler form",
                Some(tok(&member, &format!("{SERVICE}#atproto_labeler"), nsid)),
            ),
            ("aud an Umbrae id", Some(tok(&member, UMBRAE, nsid))),
            (
                "aud another labeler",
                Some(tok(&member, crate::testing::labelers::L2_DID, nsid)),
            ),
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
    assert!(t.route.intake.membership.calls.lock().unwrap().is_empty());
    assert_eq!(events(&pool).await, 0);
    // The member's own token is answered, after one E1 call on the
    // interactive class for the member's DID.
    let a = ask(&t, &member, GET_MY_DIRECT_REPORTS, &json!({})).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let calls = t.route.intake.membership.calls.lock().unwrap().clone();
    assert_eq!(calls, [(E1Caller::Request, vec![REPORTER.to_owned()])]);
}

/// A non-member's `createDirectReport` gets byte-identical answers whatever
/// the body names (a live Umbrae id, an unused one, a public labeler's DID,
/// an Umbrae post, no body worth reading), and writes nothing;
/// `getMyDirectReports` gives a non-member, and an ex-member, no entries.
/// When E1 cannot answer, the first is `503 MembershipUnavailable` and the
/// second still has no entries.
#[crate::testing::cairn_test]
async fn a_non_member_learns_nothing(pool: PgPool) {
    let t = setup(&pool, true).await;
    let who = t.e.issuer(REPORTER);
    // A member's report first, so an ex-member has one to not see.
    #[cfg(feature = "umbrae")]
    {
        let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, repo_ref())).await;
        assert_eq!(a.status, 200, "{}", a.body);
        let a = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
        assert_eq!(a.body["reports"].as_array().unwrap().len(), 1, "{}", a.body);
    }
    let before = events(&pool).await;
    *t.route.intake.membership.member.lock().unwrap() = false;
    let bodies = [
        report(UMBRAE, repo_ref()),
        report(UNUSED, repo_ref()),
        report(SERVICE, hidden_ref()),
        report(UMBRAE, hidden_ref()),
        json!({}),
        json!({"labeler": 3}),
    ];
    let mut answers = Vec::new();
    for b in &bodies {
        let a = ask(&t, &who, CREATE_DIRECT_REPORT, b).await;
        assert_eq!(a.status, 400, "{b}");
        answers.push(a.bytes);
    }
    assert!(answers.windows(2).all(|w| w[0] == w[1]), "one answer");
    let one: Value = serde_json::from_slice(&answers[0]).unwrap();
    assert_eq!(
        one,
        json!({"error": "InvalidRequest", "message": "labeler not available"})
    );
    assert_eq!(events(&pool).await, before, "nothing written");
    let none = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
    assert_eq!(none.status, 200);
    assert_eq!(
        none.body,
        json!({"reports": []}),
        "an ex-member sees no entry"
    );
    let bad = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({"limit": "x"})).await;
    assert_eq!(
        bad.bytes, none.bytes,
        "the body is not read for a non-member"
    );
    // E1 down.
    *t.route.intake.membership.fail.lock().unwrap() = true;
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, repo_ref())).await;
    assert_eq!(a.status, 503);
    assert_eq!(a.body["error"], "MembershipUnavailable");
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UNUSED, repo_ref())).await;
    assert_eq!(a.body["error"], "MembershipUnavailable");
    let a = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
    assert_eq!(a.body, json!({"reports": []}));
    assert_eq!(events(&pool).await, before);
}

/// CORS: `[service] horizon_url` alone, exactly; a preflight from it is
/// allowed `POST` with the two headers; any other origin gets no CORS
/// header, on the preflight and on the answer.
#[crate::testing::cairn_test]
async fn cors_allows_horizon_alone(pool: PgPool) {
    let t = setup(&pool, true).await;
    for nsid in [CREATE_DIRECT_REPORT, GET_MY_DIRECT_REPORTS] {
        let a = send(
            &t.base,
            reqwest::Method::OPTIONS,
            nsid,
            None,
            None,
            Some(HORIZON),
        )
        .await;
        assert_eq!(a.status, 204);
        assert_eq!(
            header(&a, "access-control-allow-origin").as_deref(),
            Some(HORIZON)
        );
        assert_eq!(
            header(&a, "access-control-allow-methods").as_deref(),
            Some("POST")
        );
        assert_eq!(
            header(&a, "access-control-allow-headers").as_deref(),
            Some("authorization, content-type")
        );
        assert!(header(&a, "access-control-allow-credentials").is_none());
        assert_eq!(header(&a, "vary").as_deref(), Some("Origin"));
        for other in [
            "https://evil.example",
            "http://horizon.example",
            "https://horizon.example:8443",
            "https://horizon.example.evil.example",
            "null",
        ] {
            let a = send(
                &t.base,
                reqwest::Method::OPTIONS,
                nsid,
                None,
                None,
                Some(other),
            )
            .await;
            assert!(
                a.headers
                    .keys()
                    .all(|k| !k.as_str().starts_with("access-control-")),
                "{other}: {:?}",
                a.headers
            );
            let a = send(
                &t.base,
                reqwest::Method::POST,
                nsid,
                None,
                Some(&json!({})),
                Some(other),
            )
            .await;
            assert!(
                header(&a, "access-control-allow-origin").is_none(),
                "{other}"
            );
        }
        // The answer itself, a refusal included, carries Horizon's origin.
        let a = send(
            &t.base,
            reqwest::Method::POST,
            nsid,
            None,
            Some(&json!({})),
            Some(HORIZON),
        )
        .await;
        assert_eq!(a.status, 401);
        assert_eq!(
            header(&a, "access-control-allow-origin").as_deref(),
            Some(HORIZON)
        );
        let a = send(
            &t.base,
            reqwest::Method::POST,
            nsid,
            None,
            Some(&json!({})),
            None,
        )
        .await;
        assert!(header(&a, "access-control-allow-origin").is_none());
    }
}

/// CORS with `[service] horizon_origins`: each extra origin is allowed,
/// exactly; a lookalike of one is refused; `horizon_url` is still allowed.
#[crate::testing::cairn_test]
async fn cors_allows_each_extra_horizon_origin(pool: PgPool) {
    const PREVIEW: &str = "https://preview.horizon.example";
    const TEST_HOST: &str = "https://horizon-test.example";
    let t = setup(&pool, true).await;
    let mut route = t.route.clone();
    let mut c = (*route.app.config).clone();
    c.service.horizon_origins = vec![PREVIEW.to_owned(), TEST_HOST.to_owned()];
    route.app.config = Arc::new(c);
    let base = serve(&route).await;
    let allowed = |a: &Answer| header(a, "access-control-allow-origin");
    for origin in [PREVIEW, TEST_HOST, HORIZON] {
        let a = send(
            &base,
            reqwest::Method::OPTIONS,
            CREATE_DIRECT_REPORT,
            None,
            None,
            Some(origin),
        )
        .await;
        assert_eq!(allowed(&a).as_deref(), Some(origin), "{origin}");
        assert_eq!(
            header(&a, "access-control-allow-methods").as_deref(),
            Some("POST")
        );
        assert_eq!(header(&a, "vary").as_deref(), Some("Origin"));
        let a = send(
            &base,
            reqwest::Method::POST,
            GET_MY_DIRECT_REPORTS,
            None,
            Some(&json!({})),
            Some(origin),
        )
        .await;
        assert_eq!(allowed(&a).as_deref(), Some(origin), "{origin}");
    }
    for lookalike in [
        "https://preview.horizon.example.evil.example",
        "https://preview.horizon.example:8443",
        "http://preview.horizon.example",
        "https://preview.horizon.example/",
        "https://Preview.horizon.example",
        "https://xpreview.horizon.example",
    ] {
        let a = send(
            &base,
            reqwest::Method::OPTIONS,
            CREATE_DIRECT_REPORT,
            None,
            None,
            Some(lookalike),
        )
        .await;
        assert!(
            a.headers
                .keys()
                .all(|k| !k.as_str().starts_with("access-control-")),
            "{lookalike}: {:?}",
            a.headers
        );
        assert_eq!(header(&a, "vary").as_deref(), Some("Origin"));
    }
    // Without the key, an extra origin is not allowed.
    let a = send(
        &t.base,
        reqwest::Method::OPTIONS,
        CREATE_DIRECT_REPORT,
        None,
        None,
        Some(PREVIEW),
    )
    .await;
    assert!(allowed(&a).is_none());
}

/// The PDS-proxied `createReport` cannot reach an Umbrae labeler: the
/// labeler is chosen by the proxy's DID, and a token addressed to an Umbrae
/// id (bare or as `#atproto_labeler`) is refused exactly as one addressed
/// to an unused id, writing nothing.
#[crate::testing::cairn_test]
async fn a_pds_proxied_report_cannot_reach_an_umbrae_labeler(pool: PgPool) {
    let t = setup(&pool, true).await;
    let who = t.e.issuer(REPORTER);
    let route = crate::xrpc::create_report::ReportRoute {
        app: t.route.app.clone(),
        intake: t.route.intake.clone(),
        reasons: crate::model::reasons::ReasonList::default_list().into(),
    };
    let body =
        serde_json::to_vec(&json!({"reasonType": REASON, "reason": "look", "subject": repo_ref()}))
            .unwrap();
    let refusal = |aud: String| {
        let (route, who, body) = (&route, &who, &body);
        async move {
            let mut h = HeaderMap::new();
            let tok = tok(who, &aud, crate::xrpc::create_report::CREATE_REPORT);
            h.insert(
                axum::http::header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
            );
            let e = crate::xrpc::create_report::handle_for(
                route,
                crate::model::labeler::PRIMARY,
                &h,
                body,
            )
            .await
            .unwrap_err();
            let b = e.body();
            (
                e.status().as_u16(),
                b.error.to_string(),
                b.message.as_deref().map(str::to_owned),
            )
        }
    };
    let unused = refusal(UNUSED.to_owned()).await;
    assert_eq!(unused.0, 401, "{unused:?}");
    for aud in [UMBRAE.to_owned(), format!("{UMBRAE}#atproto_labeler")] {
        assert_eq!(refusal(aud.clone()).await, unused, "{aud}");
    }
    assert_eq!(events(&pool).await, 0);
}

/// No Umbrae post reaches a public labeler's report text: a `reason`
/// naming one is refused on `createDirectReport` to a public labeler and on
/// the PDS-proxied `createReport`, and a PDS-proxied report naming an
/// Umbrae post is refused outright.
#[crate::testing::cairn_test]
async fn a_hidden_uri_never_lands_in_public_report_text(pool: PgPool) {
    let t = setup(&pool, true).await;
    let who = t.e.issuer(REPORTER);
    let route = crate::xrpc::create_report::ReportRoute {
        app: t.route.app.clone(),
        intake: t.route.intake.clone(),
        reasons: crate::model::reasons::ReasonList::default_list().into(),
    };
    let pds = |subject: Value, reason: String| {
        serde_json::to_vec(&json!({"reasonType": REASON, "reason": reason, "subject": subject}))
            .unwrap()
    };
    let headers = |i: &Issuer| {
        let mut h = HeaderMap::new();
        let t = tok(i, SERVICE, crate::xrpc::create_report::CREATE_REPORT);
        h.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {t}")).unwrap(),
        );
        h
    };
    for subject in [
        hidden_ref(),
        json!({"$type": "com.atproto.repo.strongRef", "uri": hidden_uri(), "cid": "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"}),
    ] {
        let e = crate::xrpc::create_report::handle_for(
            &route,
            crate::model::labeler::PRIMARY,
            &headers(&who),
            &pds(subject.clone(), "look".into()),
        )
        .await
        .unwrap_err();
        assert_eq!(e.body().error, "HiddenPostReportDirect", "{subject}");
    }
    if cfg!(feature = "umbrae") {
        let e = crate::xrpc::create_report::handle_for(
            &route,
            crate::model::labeler::PRIMARY,
            &headers(&who),
            &pds(repo_ref(), format!("see {}", hidden_uri())),
        )
        .await
        .unwrap_err();
        assert_eq!(e.body().error, "HiddenPostUriInText");
        let mut b = report(SERVICE, hidden_ref());
        b["reason"] = Value::String(format!("also {} here", hidden_uri()));
        let a = ask(&t, &who, CREATE_DIRECT_REPORT, &b).await;
        assert_eq!(a.status, 400);
        assert_eq!(a.body["error"], "HiddenPostUriInText");
        // An Umbrae labeler's moderators may read it.
        let a = ask(
            &t,
            &who,
            CREATE_DIRECT_REPORT,
            &json!({
                "labeler": UMBRAE, "subject": repo_ref(), "reasonType": REASON,
                "reason": format!("see {}", hidden_uri()),
            }),
        )
        .await;
        assert_eq!(a.status, 200, "{}", a.body);
    }
    let public: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM moderation_event WHERE labeler_id = 1 AND (comment LIKE '%/space/%' OR comment ILIKE '%at:space%')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(public, 0);
}

/// A Horizon member's Umbrae-post reports after a router batch: the public
/// labeler's report row joins its `hidden_evidence` on `event_id`, and the
/// Umbrae moderation labeler's is one report row in its queue, keyed by
/// the author's DID and the full URI. No `tools.ozone.*` answer on the
/// primary's origin carries the URI, and each method that takes a subject
/// refuses the URI by its syntax.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn hidden_post_reports_route_and_no_ozone_answer_names_them(pool: PgPool) {
    use crate::auth::roles::Role;
    let t = setup(&pool, true).await;
    let who = t.e.issuer(REPORTER);
    let public = ask(
        &t,
        &who,
        CREATE_DIRECT_REPORT,
        &report(SERVICE, hidden_ref()),
    )
    .await;
    assert_eq!(public.status, 200, "{}", public.body);
    let hidden = ask(
        &t,
        &who,
        CREATE_DIRECT_REPORT,
        &report(UMBRAE, hidden_ref()),
    )
    .await;
    assert_eq!(hidden.status, 200, "{}", hidden.body);
    crate::model::reports::router::run_batch(&pool, SERVICE)
        .await
        .unwrap();
    // The public labeler's report joins its evidence on event_id.
    let joined: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT r.labeler_id, r.did, r.record_path, h.uri
         FROM report r JOIN hidden_evidence h ON h.event_id = r.event_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        joined,
        [(1, AUTHOR.to_owned(), String::new(), hidden_uri())],
        "the account report, with the post as evidence"
    );
    // The Umbrae labeler's: one row, the author and the full URI.
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT did, record_path FROM report WHERE labeler_id = $1")
            .bind(t.umbrae)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows, [(AUTHOR.to_owned(), hidden_uri())]);
    // The primary's tools.ozone.* answers name no Umbrae post.
    let m =
        t.e.member("did:plc:ozonemoderatorzaaaaaaaaa", Role::Moderator)
            .await;
    let event = public.body["id"].as_i64().unwrap();
    for (nsid, query) in [
        ("tools.ozone.moderation.queryStatuses", String::new()),
        ("tools.ozone.moderation.queryEvents", String::new()),
        ("tools.ozone.moderation.getEvent", format!("id={event}")),
        ("tools.ozone.report.queryReports", "status=open".to_owned()),
        ("tools.ozone.moderation.getRepo", format!("did={AUTHOR}")),
        (
            "tools.ozone.moderation.getAccountTimeline",
            format!("did={AUTHOR}"),
        ),
    ] {
        let (s, body) = t.e.get(nsid, &query, Some(&m)).await;
        assert_eq!(s, 200, "{nsid}: {body}");
        let text = body.to_string();
        assert!(
            !text.contains("/space/")
                && !text.to_ascii_lowercase().contains("at:space")
                && !text.contains("3kpostaaaaaa2"),
            "{nsid}: {text}"
        );
    }
    let (_, statuses) =
        t.e.get("tools.ozone.moderation.queryStatuses", "", Some(&m))
            .await;
    assert!(
        statuses.to_string().contains(AUTHOR),
        "the author's account case is listed: {statuses}"
    );
    // The URI as a parameter: refused by its syntax, or, for queryEvents
    // (which answers a subject it cannot parse with no events, as Ozone
    // does), nothing.
    let q: String = url::form_urlencoded::byte_serialize(hidden_uri().as_bytes()).collect();
    for (nsid, query) in [
        ("tools.ozone.moderation.getRecord", format!("uri={q}")),
        (
            "tools.ozone.moderation.queryStatuses",
            format!("subject={q}"),
        ),
        (
            "tools.ozone.report.queryReports",
            format!("status=open&subject={q}"),
        ),
    ] {
        let (s, body) = t.e.get(nsid, &query, Some(&m)).await;
        assert_eq!(s, 400, "{nsid}: {body}");
    }
    let (s, body) =
        t.e.get(
            "tools.ozone.moderation.queryEvents",
            &format!("subject={q}"),
            Some(&m),
        )
        .await;
    assert_eq!((s, body), (200, json!({"events": []})));
}

/// Close then reopen report `id` of labeler `labeler`, through the report
/// layer's activity writer (which runs the notification producer).
async fn close_and_reopen(pool: &PgPool, labeler: i64, id: i64) {
    use crate::model::reports::ActivityType;
    use crate::xrpc::report::activities::{ActivityRequest, create_activity_as};
    for activity in [ActivityType::Close, ActivityType::Reopen] {
        let req = ActivityRequest {
            report: crate::model::reports::store::ReportRef::Id(id),
            activity,
            internal_note: None,
            public_note: None,
            is_automated: false,
            meta: None,
        };
        create_activity_as(pool, labeler, &req, "did:plc:closermoderatorzaaaaaaaa")
            .await
            .unwrap();
    }
}

/// An Umbrae labeler notifies no one, and its work leaves the reporter's
/// and the author's inbox on the primary as it was: after a Horizon
/// member's report to it is closed and reopened, a mute and a label on the
/// author's account and public post, the reporter's `listReports`,
/// `listNotifications` and `getUnreadCount` and the author's
/// `listActionedSubjects` and `listNotifications` answer as before, and no
/// `inbox_notification` row names the Umbrae labeler. The same close on a
/// public labeler's report does notify (the control).
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn umbrae_work_notifies_no_one_and_leaves_the_inbox(pool: PgPool) {
    use crate::model::events::{Event, EventType};
    use crate::model::subject::Subject;
    let t = setup(&pool, true).await;
    let reporter = t.e.issuer(REPORTER);
    let author = t.e.issuer(AUTHOR);
    let inbox = |who: &'static str| {
        let (e, i) = (&t.e, if who == REPORTER { &reporter } else { &author });
        async move {
            let mut out = Vec::new();
            for nsid in [
                "tools.ozone.inbox.listReports",
                "tools.ozone.inbox.listNotifications",
                "tools.ozone.inbox.getUnreadCount",
                "tools.ozone.inbox.listActionedSubjects",
            ] {
                out.push((nsid, e.get(nsid, "", Some(i)).await));
            }
            out
        }
    };
    let reporter_before = inbox(REPORTER).await;
    let author_before = inbox(AUTHOR).await;
    for (_, (s, b)) in reporter_before.iter().chain(&author_before) {
        assert_eq!(*s, 200, "{b}");
    }
    // A Horizon member's report to the Umbrae labeler, routed, closed and
    // reopened.
    let a = ask(
        &t,
        &reporter,
        CREATE_DIRECT_REPORT,
        &report(UMBRAE, repo_ref()),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    crate::model::reports::router::run_batch(&pool, SERVICE)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM report WHERE labeler_id = $1")
        .bind(t.umbrae)
        .fetch_one(&pool)
        .await
        .unwrap();
    close_and_reopen(&pool, t.umbrae, id).await;
    // A mute and labels on the author's account and a public post.
    let defs = crate::model::label_values::LabelValues::from_toml(
        "[[values]]\nidentifier = \"spam\"\nseverity = \"inform\"\nblurs = \"none\"\n",
    )
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    crate::model::labeler::store::insert_definitions(
        &mut conn,
        t.umbrae,
        &defs,
        "operator",
        chrono::Utc::now(),
    )
    .await
    .unwrap();
    drop(conn);
    t.e.state.registry.reload(t.umbrae).await.unwrap();
    let background = Index::default();
    let labelers = t.route.app.labelers.clone();
    let opts = crate::intake::emit::EmitOptions {
        outside: Default::default(),
        hidden_evidence: None,
        labelers: &labelers,
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 8,
        background: &background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience: None,
    };
    let post = format!("at://{AUTHOR}/app.bsky.feed.post/3kumbraepost2");
    let mut events = Vec::new();
    let mut mute = Event::new(
        EventType::Mute,
        Subject::account(AUTHOR).unwrap(),
        "did:plc:umbraemoderatorzaaaaaaaa",
    );
    mute.duration_in_hours = Some(24);
    events.push(mute);
    for subject in [
        Subject::account(AUTHOR).unwrap(),
        Subject::record(&post).unwrap(),
    ] {
        let mut ev = Event::new(
            EventType::Label,
            subject,
            "did:plc:umbraemoderatorzaaaaaaaa",
        );
        ev.create_label_vals = vec!["spam".to_owned()];
        ev.subject_cid = None;
        events.push(ev);
    }
    for mut ev in events {
        ev.labeler_id = t.umbrae;
        t.route.intake.emit(&ev, &opts).await.unwrap();
    }
    assert_eq!(inbox(REPORTER).await, reporter_before);
    assert_eq!(inbox(AUTHOR).await, author_before);
    let umbrae_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM inbox_notification WHERE labeler_id = $1")
            .bind(t.umbrae)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(umbrae_rows, 0);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM label")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    // The control: a public labeler's report, closed, notifies its reporter.
    let a = ask(
        &t,
        &reporter,
        CREATE_DIRECT_REPORT,
        &report(SERVICE, hidden_ref()),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    crate::model::reports::router::run_batch(&pool, SERVICE)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM report WHERE labeler_id = 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    close_and_reopen(&pool, 1, id).await;
    let public_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM inbox_notification WHERE labeler_id = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(public_rows, 2, "resolved, then reopened");
}

/// A member's report to an Umbrae labeler lands in its case space by the
/// member, and is listed with its Umbrae id; an Umbrae-post report to a
/// public labeler is its author's account report with the post as
/// evidence, listed as the `hiddenPostRef`; a public labeler takes nothing
/// else here; a kryphocron post is refused on an Umbrae labeler; with Umbrae
/// labelers off, the Umbrae id is not available and its entry is left out.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn reports_are_filed_and_listed_by_labeler(pool: PgPool) {
    let t = setup(&pool, true).await;
    let who = t.e.issuer(REPORTER);
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, repo_ref())).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["labeler"], UMBRAE);
    let (labeler, by): (i64, String) =
        sqlx::query_as("SELECT labeler_id, created_by FROM moderation_event WHERE id = $1")
            .bind(a.body["id"].as_i64().unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((labeler, by.as_str()), (t.umbrae, REPORTER));
    let a = ask(
        &t,
        &who,
        CREATE_DIRECT_REPORT,
        &report(SERVICE, hidden_ref()),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(a.body["subject"]["uri"], hidden_uri());
    let id = a.body["id"].as_i64().unwrap();
    let (labeler, did, path): (i64, String, String) = sqlx::query_as(
        "SELECT labeler_id, subject_did, subject_record_path FROM moderation_event WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((labeler, did.as_str(), path.as_str()), (1, AUTHOR, ""));
    let evidence: String =
        sqlx::query_scalar("SELECT uri FROM hidden_evidence WHERE event_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(evidence, hidden_uri());
    // A public labeler takes only an Umbrae post here; an unknown or
    // labels-only id is not available; a kryphocron post not on Umbrae.
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(SERVICE, repo_ref())).await;
    assert_eq!(a.body["error"], "InvalidRequest");
    assert_ne!(a.body["message"], "labeler not available");
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UNUSED, repo_ref())).await;
    assert_eq!(a.body["message"], "labeler not available");
    let private = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": crate::intake::tests::priv_uri(),
        "cid": crate::intake::tests::cid_of(&crate::intake::tests::value(
            crate::model::subject::POST_PRIVATE,
            1
        )),
    });
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, private)).await;
    assert_eq!(a.body["error"], "SubjectOutOfScope", "{}", a.body);
    // The listing: newest first, the Umbrae post as its hiddenPostRef.
    let a = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
    let reports = a.body["reports"].as_array().unwrap().clone();
    assert_eq!(reports.len(), 2, "{}", a.body);
    assert_eq!(reports[0]["labeler"], SERVICE);
    assert_eq!(reports[0]["subject"]["$type"], HIDDEN_POST_REF);
    assert_eq!(reports[0]["subject"]["uri"], hidden_uri());
    assert_eq!(reports[0]["state"], "open");
    assert_eq!(reports[1]["labeler"], UMBRAE);
    assert_eq!(reports[1]["subject"]["did"], AUTHOR);
    let page = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({"limit": 1})).await;
    assert_eq!(page.body["reports"].as_array().unwrap().len(), 1);
    let next = ask(
        &t,
        &who,
        GET_MY_DIRECT_REPORTS,
        &json!({"limit": 1, "cursor": page.body["cursor"]}),
    )
    .await;
    assert_eq!(next.body["reports"][0]["labeler"], UMBRAE);
    // Umbrae-post reads off: a hiddenPostRef is refused before any write.
    let before = events(&pool).await;
    let mut off = t.route.clone();
    let mut c = (*off.app.config).clone();
    c.prism.hidden_posts = HiddenPosts::Off;
    off.app.config = Arc::new(c);
    let headers = |nsid: &str| {
        let mut h = HeaderMap::new();
        h.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", tok(&who, SERVICE, nsid))).unwrap(),
        );
        h
    };
    let body = Bytes::from(serde_json::to_vec(&report(UMBRAE, hidden_ref())).unwrap());
    let e = create(&off, &headers(CREATE_DIRECT_REPORT), &body)
        .await
        .unwrap_err();
    assert_eq!(e.body().error, "HiddenPostsUnavailable");
    assert_eq!(events(&pool).await, before);
    // Umbrae labelers off: the id is not available, and its entry is gone.
    let mut c = (*off.app.config).clone();
    c.prism.hidden_posts = HiddenPosts::Read;
    c.umbrae.enabled = false;
    off.app.config = Arc::new(c);
    let body = Bytes::from(serde_json::to_vec(&report(UMBRAE, repo_ref())).unwrap());
    let e = create(&off, &headers(CREATE_DIRECT_REPORT), &body)
        .await
        .unwrap_err();
    assert_eq!(e.body().message.as_deref(), Some("labeler not available"));
    let v = mine(
        &off,
        &headers(GET_MY_DIRECT_REPORTS),
        &Bytes::from_static(b"{}"),
    )
    .await
    .unwrap();
    let left = v["reports"].as_array().unwrap();
    assert_eq!(left.len(), 1, "{v}");
    assert_eq!(left[0]["labeler"], SERVICE);
}

/// Make [`UMBRAE`] a community labeler.
#[cfg(feature = "umbrae")]
async fn make_community(pool: &PgPool, id: i64) {
    let app = "did:web:prism.example#umbrae_app";
    sqlx::query(
        "UPDATE labeler SET umbrae_community_app = $2, umbrae_community_key = 'art',
                            umbrae_policy = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(app)
    .bind(crate::private_labeler::community::policy_for(app))
    .execute(pool)
    .await
    .unwrap();
}

/// A community labeler takes reports from its community's members alone,
/// by prism's answer: a non-member is `403 NotCommunityMember` and no
/// answer is `503 MembershipUnavailable`, both with nothing stored. The
/// list leaves its entries out unless prism says yes, asking once per
/// labeler however many reports there are.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_community_labeler_takes_reports_from_its_members_alone(pool: PgPool) {
    let t = setup(&pool, true).await;
    make_community(&pool, t.umbrae).await;
    let who = t.e.issuer(REPORTER);
    let e1 = &t.route.intake.membership;
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, repo_ref())).await;
    assert_eq!(a.status, 403, "{}", a.body);
    assert_eq!(a.body["error"], "NotCommunityMember");
    assert_eq!(
        *e1.community_calls.lock().unwrap(),
        [(UMBRAE.to_owned(), REPORTER.to_owned())]
    );
    *e1.community_fail.lock().unwrap() = true;
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, repo_ref())).await;
    assert_eq!(a.status, 503, "{}", a.body);
    assert_eq!(a.body["error"], "MembershipUnavailable");
    assert_eq!(events(&pool).await, 0, "nothing stored");
    // A member's reports are stored.
    *e1.community_fail.lock().unwrap() = false;
    e1.community_members
        .lock()
        .unwrap()
        .push(REPORTER.to_owned());
    for _ in 0..2 {
        let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, repo_ref())).await;
        assert_eq!(a.status, 200, "{}", a.body);
    }
    let reports: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM moderation_event WHERE action = 'modEventReport' AND labeler_id = $1",
    )
    .bind(t.umbrae)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reports, 2);
    let asked = || {
        t.route
            .intake
            .membership
            .community_calls
            .lock()
            .unwrap()
            .len()
    };
    let before = asked();
    let a = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
    assert_eq!(a.body["reports"].as_array().unwrap().len(), 2, "{}", a.body);
    assert_eq!(asked(), before + 1, "one check for the labeler");
    // No longer a member, or no answer: its entries are left out.
    e1.community_members.lock().unwrap().clear();
    let a = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
    assert_eq!(a.body, json!({"reports": []}));
    e1.community_members
        .lock()
        .unwrap()
        .push(REPORTER.to_owned());
    *e1.community_fail.lock().unwrap() = true;
    let a = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
    assert_eq!(a.body, json!({"reports": []}));
}

/// A report to a labeler without a community, and the list of reports on
/// one, ask prism nothing beyond the membership check they always made.
#[cfg(feature = "umbrae")]
#[crate::testing::cairn_test]
async fn a_labeler_without_a_community_asks_no_community_check(pool: PgPool) {
    let t = setup(&pool, true).await;
    let who = t.e.issuer(REPORTER);
    let a = ask(&t, &who, CREATE_DIRECT_REPORT, &report(UMBRAE, repo_ref())).await;
    assert_eq!(a.status, 200, "{}", a.body);
    let a = ask(&t, &who, GET_MY_DIRECT_REPORTS, &json!({})).await;
    assert_eq!(a.body["reports"].as_array().unwrap().len(), 1, "{}", a.body);
    assert!(
        t.route
            .intake
            .membership
            .community_calls
            .lock()
            .unwrap()
            .is_empty()
    );
}
