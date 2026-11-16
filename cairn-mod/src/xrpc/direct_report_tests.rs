//! Horizon's member methods: the member's own token alone, with `aud`
//! exactly the service DID; membership before anything the body names, so
//! a non-member learns nothing; CORS for `[service] horizon_url` alone; a
//! hidden post never in a public labeler's report text; and the reports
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
        "at://{OWNER}/space/tools.umbrae.space/3kgroupaaaaa2/{AUTHOR}/tools.umbrae.post/3kpostaaaaaa2"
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
/// a hidden post, no body worth reading), and writes nothing;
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

/// No hidden post reaches a public labeler's report text: a `reason`
/// naming one is refused on `createDirectReport` to a public labeler and on
/// the PDS-proxied `createReport`, and a PDS-proxied report naming a
/// hidden post is refused outright.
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
        "SELECT count(*) FROM moderation_event WHERE labeler_id = 1 AND comment LIKE '%/space/%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(public, 0);
}

/// A member's report to an Umbrae labeler lands in its case space by the
/// member, and is listed with its Umbrae id; a hidden-post report to a
/// public labeler is its author's account report with the post as
/// evidence, listed as the `hiddenPostRef`; a public labeler takes nothing
/// else here; a private post is refused on an Umbrae labeler; with Umbrae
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
    // A public labeler takes only a hidden post here; an unknown or
    // labels-only id is not available; a private post not on Umbrae.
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
    // The listing: newest first, the hidden post as its hiddenPostRef.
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
    // Hidden-post reads off: a hiddenPostRef is refused before any write.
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
