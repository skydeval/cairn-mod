//! `createReport` end to end through its handler: the JWT, the body, the
//! reason list, the `AccountTakedown` rule and the answer.

use axum::http::HeaderValue;
use serde_json::json;
use sqlx::PgPool;

use super::*;
use crate::config::Mode;
use crate::intake::tests::{
    AUTHOR, REASON, REPORTER, cid_of, e5_version, intake, no_rows, priv_uri, rows, scoped, value,
};
use crate::model::subject::POST_PRIVATE;
use crate::xrpc::tests::{KRYPHOCRON_DID, env};

type Route = ReportRoute<
    crate::intake::tests::E1,
    crate::intake::tests::Index,
    crate::intake::tests::Records,
    crate::intake::tests::Appview,
    crate::intake::tests::Resolver,
>;

fn route(app: AppState, pool: &PgPool) -> Route {
    ReportRoute {
        app,
        intake: Arc::new(intake(pool, scoped(Mode::Community))),
        reasons: ReasonList::default_list().into(),
    }
}

fn bearer(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

fn body(reason_type: &str, subject: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "reasonType": reason_type,
        "reason": "look at this",
        "subject": subject,
    }))
    .unwrap()
}

fn post_subject(cid: &str) -> Value {
    json!({"$type": STRONG_REF, "uri": priv_uri(), "cid": cid})
}

#[crate::testing::cairn_test]
async fn a_report_is_answered_as_ozone_answers_it(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let v1 = value(POST_PRIVATE, 1);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let who = e.issuer(REPORTER);
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let out = handle(&r, &headers, &body(REASON, post_subject(&cid_of(&v1))))
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(out["id"], id);
    assert_eq!(out["reasonType"], REASON);
    assert_eq!(out["reason"], "look at this");
    assert_eq!(out["reportedBy"], REPORTER);
    assert_eq!(out["subject"]["$type"], STRONG_REF);
    assert_eq!(out["subject"]["uri"], priv_uri());
    assert_eq!(out["subject"]["cid"], cid_of(&v1));
    assert!(out["createdAt"].as_str().unwrap().ends_with('Z'));
    let status: String = sqlx::query_scalar("SELECT status FROM report_snapshot")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "matched");
    assert_eq!(
        crate::testing::fixtures::opened_posts(&pool).await,
        [(id, priv_uri(), "reported".to_owned())],
        "the report opens its post"
    );
}

/// A moderation labeler with no kryphocron
/// twin refuses a report on a `postPrivate` with `400 SubjectOutOfScope`,
/// before any read, and writes nothing.
#[crate::testing::cairn_test]
async fn a_labeler_without_a_twin_refuses_a_kryphocron_post_report(pool: PgPool) {
    let e = env(&pool).await;
    let mut app = e.state.clone();
    app.labelers = app.labelers.clone().with_labeler(
        3,
        (
            "did:web:notwin.example",
            Arc::new(crate::auth::key::SigningKey::from_bytes([5; 32])),
        ),
        None,
    );
    let r = route(app, &pool);
    let v1 = value(POST_PRIVATE, 1);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let who = e.issuer(REPORTER);
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let err = handle_for(&r, 3, &headers, &body(REASON, post_subject(&cid_of(&v1))))
        .await
        .unwrap_err();
    assert_eq!(err.body().error, "SubjectOutOfScope");
    assert_eq!(
        err.body().message.as_deref(),
        Some(crate::model::labels::identity::NO_KRYPHOCRON_TWIN)
    );
    no_rows(&pool).await;
    // The primary, with its twin, takes the same report.
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    handle(&r, &headers, &body(REASON, post_subject(&cid_of(&v1))))
        .await
        .unwrap();
}

/// In `kryphocron_only`, with E1 saying
/// "not a member", `createReport` on the public labeler takes a
/// non-member's public post (prism does not hold it), a like and an
/// account, with no E1 call. A kryphocron post still needs its author's
/// membership.
#[crate::testing::cairn_test]
async fn a_non_members_public_subjects_are_reportable_in_kryphocron_only(pool: PgPool) {
    use crate::model::snapshot::chain::IndexAnswer;
    let e = env(&pool).await;
    let mut r = route(e.state.clone(), &pool);
    r.intake = Arc::new(intake(&pool, scoped(Mode::KryphocronOnly)));
    *r.intake.membership.member.lock().unwrap() = false;
    *r.intake.index.answer.lock().unwrap() = Some(IndexAnswer::NotFound { degraded: false });
    let who = e.issuer(REPORTER);
    let post = format!("at://{AUTHOR}/app.bsky.feed.post/3kpub");
    let like = format!("at://{AUTHOR}/app.bsky.feed.like/3klike");
    let cid = cid_of(&value("app.bsky.feed.post", 1));
    for subject in [
        json!({"$type": STRONG_REF, "uri": post, "cid": cid}),
        json!({"$type": STRONG_REF, "uri": like, "cid": cid}),
        json!({"$type": "com.atproto.admin.defs#repoRef", "did": AUTHOR}),
    ] {
        let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
        handle(&r, &headers, &body(REASON, subject.clone()))
            .await
            .unwrap_or_else(|e| panic!("{subject}: {e:?}"));
    }
    assert!(r.intake.membership.calls.lock().unwrap().is_empty());
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT subject_record_path FROM moderation_event WHERE action = 'modEventReport'
         ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        ["app.bsky.feed.post/3kpub", "app.bsky.feed.like/3klike", ""]
    );
    // The kryphocron post: its author is no member, so it is refused.
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let err = handle(&r, &headers, &body(REASON, post_subject(&cid)))
        .await
        .unwrap_err();
    assert_eq!(err.body().error, "SubjectOutOfScope");
}

/// A report's `modTool` is stored on
/// its event as canonical DAG-CBOR, never in `meta`, and `getEvent` shows
/// it.
#[crate::testing::cairn_test]
async fn a_reports_mod_tool_is_stored_on_its_event(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let v1 = value(POST_PRIVATE, 1);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let who = e.issuer(REPORTER);
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let tool = json!({"name": "reporter-app", "meta": {"queueId": 4, "isAutomated": true}});
    let b = serde_json::to_vec(&json!({
        "reasonType": REASON,
        "subject": post_subject(&cid_of(&v1)),
        "modTool": tool,
    }))
    .unwrap();
    let out = handle(&r, &headers, &b).await.unwrap();
    let id = out["id"].as_i64().unwrap();
    let (bytes, meta): (Option<Vec<u8>>, Value) =
        sqlx::query_as("SELECT mod_tool, meta FROM moderation_event WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        bytes.as_deref(),
        Some(mod_tool::parse(&tool).unwrap().bytes()),
        "the canonical bytes"
    );
    assert!(meta.get("modTool").is_none(), "never in meta: {meta}");
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    let t = e
        .member(
            "did:plc:triagezaaaaaaaaaaaaaaaaa",
            crate::auth::roles::Role::Triage,
        )
        .await;
    let (_, v) = e
        .get(
            crate::xrpc::moderation::GET_EVENT,
            &format!("id={id}"),
            Some(&t),
        )
        .await;
    assert_eq!(v["modTool"], tool);

    // Without one, the column stays null.
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let out = handle(&r, &headers, &body(REASON, post_subject(&cid_of(&v1))))
        .await
        .unwrap();
    let bytes: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT mod_tool FROM moderation_event WHERE id = $1")
            .bind(out["id"].as_i64().unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(bytes, None);
}

/// A report the reporter's PDS proxies to a second labeler (its token's
/// `aud` that labeler) lands in that labeler's case space only: its event,
/// status row, snapshot row and, after the router, its report; the primary's
/// case space holds nothing. A token for the primary is refused on the
/// second labeler's origin.
#[crate::testing::cairn_test]
async fn a_report_to_a_second_labeler_lands_in_its_case_space_only(pool: PgPool) {
    use crate::testing::labelers::L2_DID;
    let e = env(&pool).await;
    let l2 = e.second_labeler().await;
    let id2 = l2.state.origin.labeler_id;
    let mut r = route(l2.state.clone(), &pool);
    r.reasons = l2.state.reasons.clone();
    let v1 = value(POST_PRIVATE, 1);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let who = e.issuer(REPORTER);
    let primary_token = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let err = handle(
        &r,
        &primary_token,
        &body(REASON, post_subject(&cid_of(&v1))),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status().as_u16(), 401);
    no_rows(&pool).await;
    let headers = bearer(&who.token(|_, c| {
        c.lxm = CREATE_REPORT.into();
        c.aud = L2_DID.into();
    }));
    handle(&r, &headers, &body(REASON, post_subject(&cid_of(&v1))))
        .await
        .unwrap();
    crate::model::reports::router::run_batch(&pool, "did:web:mod.example")
        .await
        .unwrap();
    for table in [
        "moderation_event",
        "moderation_subject_status",
        "report_snapshot",
        "report",
    ] {
        let labelers: Vec<i64> =
            sqlx::query_scalar(&format!("SELECT DISTINCT labeler_id FROM {table}"))
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(labelers, [id2], "{table}");
    }
}

#[crate::testing::cairn_test]
async fn a_token_for_the_kryphocron_labeler_is_the_one_401(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let who = e.issuer(REPORTER);
    for aud in [
        KRYPHOCRON_DID.to_owned(),
        format!("{KRYPHOCRON_DID}#atproto_labeler"),
    ] {
        let headers = bearer(&who.token(|_, c| {
            c.lxm = CREATE_REPORT.into();
            c.aud = aud.clone();
        }));
        let err = handle(&r, &headers, &body(REASON, post_subject("bafyx")))
            .await
            .unwrap_err();
        assert_eq!(err.status().as_u16(), 401, "{aud}");
    }
    let err = handle(&r, &HeaderMap::new(), &body(REASON, post_subject("bafyx")))
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 401, "no token");
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0);
    no_rows(&pool).await;
}

#[crate::testing::cairn_test]
async fn bad_bodies_and_unlisted_reasons_write_no_rows(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let who = e.issuer(REPORTER);
    let cid = cid_of(&value(POST_PRIVATE, 1));
    let cases: Vec<(&str, Vec<u8>, u16, &str)> =
        vec![
        (
            "unlisted reason",
            body("tools.ozone.report.defs#reasonNope", post_subject(&cid)),
            400,
            "InvalidReasonType",
        ),
        (
            "postPublic is not moderated",
            body(
                REASON,
                json!({"$type": STRONG_REF,
                       "uri": format!("at://{AUTHOR}/tools.kryphocron.feed.postPublic/1"),
                       "cid": cid}),
            ),
            400,
            "UnknownCollection",
        ),
        (
            "not a record CID",
            body(REASON, post_subject("not-a-cid")),
            400,
            "InvalidRequest",
        ),
        (
            "a strongRef without a CID",
            body(REASON, json!({"$type": STRONG_REF, "uri": priv_uri()})),
            400,
            "InvalidRequest",
        ),
        (
            "another subject type",
            body(REASON, json!({"$type": "com.atproto.admin.defs#repoBlobRef", "did": AUTHOR})),
            400,
            "InvalidRequest",
        ),
        (
            "a NUL in the reason",
            serde_json::to_vec(&json!({
                "reasonType": REASON, "reason": "a\u{0}b", "subject": post_subject(&cid)
            }))
            .unwrap(),
            400,
            "InvalidRequest",
        ),
        (
            "a modTool with U+0000",
            serde_json::to_vec(&json!({
                "reasonType": REASON, "subject": post_subject(&cid),
                "modTool": {"name": "t\u{0}", "meta": {"x": 1.5}}
            }))
            .unwrap(),
            400,
            "InvalidRequest",
        ),
        (
            "a modTool without a name",
            serde_json::to_vec(&json!({
                "reasonType": REASON, "subject": post_subject(&cid),
                "modTool": {"meta": {}}
            }))
            .unwrap(),
            400,
            "InvalidRequest",
        ),
        (
            "a reason over 20,000 bytes",
            serde_json::to_vec(&json!({
                "reasonType": REASON, "reason": "x".repeat(20_001), "subject": post_subject(&cid)
            }))
            .unwrap(),
            400,
            "InvalidRequest",
        ),
    ];
    for (name, b, status, error) in cases {
        let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
        let err = handle(&r, &headers, &b).await.unwrap_err();
        assert_eq!(
            (err.status().as_u16(), &*err.body().error),
            (status, error),
            "{name}"
        );
    }
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0);
    no_rows(&pool).await;
}

#[crate::testing::cairn_test]
async fn a_taken_down_reporter_may_only_appeal(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    sqlx::query(
        "INSERT INTO moderation_subject_status
             (did, record_path, review_state, takendown, created_at, updated_at)
         VALUES ($1, '', 'closed', true, clock_timestamp(), clock_timestamp())",
    )
    .bind(REPORTER)
    .execute(&pool)
    .await
    .unwrap();
    let before = rows(&pool).await;
    let who = e.issuer(REPORTER);
    let cid = cid_of(&value(POST_PRIVATE, 1));
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let err = handle(&r, &headers, &body(REASON, post_subject(&cid)))
        .await
        .unwrap_err();
    assert_eq!(
        (err.status().as_u16(), &*err.body().error),
        (403, "AccountTakedown")
    );
    assert_eq!(rows(&pool).await, before, "no rows written");
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0);

    // Its appeal of its own account is accepted.
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let appeal = json!({"$type": REPO_REF, "did": REPORTER});
    let out = handle(&r, &headers, &body(APPEAL, appeal)).await.unwrap();
    assert_eq!(out["reasonType"], APPEAL);
    let (state, appealed): (String, Option<bool>) = sqlx::query_as(
        "SELECT review_state, appealed FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(REPORTER)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state.as_str(), appealed), ("escalated", Some(true)));
}

const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";

/// The "community only" setting: by default a report with no community
/// claim is taken; once set, only a token whose claim is an accepted client
/// is, and every other report is `403 CommunityOnly` with nothing written.
#[crate::testing::cairn_test]
async fn a_community_only_labeler_takes_reports_only_with_an_accepted_claim(pool: PgPool) {
    use crate::auth::service::COMMUNITY_CLAIM;
    use crate::model::labeler::reporting::{self, DEFAULT_CLIENTS, Reporting};
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let v1 = value(POST_PRIVATE, 1);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v1));
    let who = e.issuer(REPORTER);
    let report = || body(REASON, post_subject(&cid_of(&v1)));
    let plain = || bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let with_client = |client: &str| {
        bearer(&who.token_with(json!({ COMMUNITY_CLAIM: client }), |c| {
            c.lxm = CREATE_REPORT.into();
        }))
    };

    // The default: any app, any PDS.
    handle(&r, &plain(), &report()).await.unwrap();

    reporting::save(
        &pool,
        "did:plc:adminzaaaaaaaaaaaaaaaaaa",
        1,
        &Reporting {
            community_only: true,
            ..Reporting::default()
        },
    )
    .await
    .unwrap();
    e.state.registry.reload(1).await.unwrap();
    let audit: i64 =
        sqlx::query_scalar("SELECT count(*) FROM config_change WHERE kind = $1 AND labeler_id = 1")
            .bind(reporting::AUDIT_KIND)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(audit, 1, "the change is audited");

    let before = rows(&pool).await;
    let calls = *r.intake.index.calls.lock().unwrap();
    for (name, headers) in [
        ("no claim", plain()),
        (
            "another app",
            with_client("https://other.example/client.json"),
        ),
    ] {
        let err = handle(&r, &headers, &report()).await.unwrap_err();
        assert_eq!(
            (err.status().as_u16(), &*err.body().error),
            (403, "CommunityOnly"),
            "{name}"
        );
        assert_eq!(
            err.body().message.as_deref(),
            Some(reporting::REFUSAL_MESSAGE)
        );
    }
    assert_eq!(rows(&pool).await, before, "nothing written on a refusal");
    assert_eq!(*r.intake.index.calls.lock().unwrap(), calls, "nothing read");

    // Horizon's client, signed in through a Locus PDS.
    let out = handle(&r, &with_client(DEFAULT_CLIENTS[0]), &report())
        .await
        .unwrap();
    assert_eq!(out["reportedBy"], REPORTER);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

#[crate::testing::cairn_test]
async fn an_appeal_needs_its_own_subject_and_no_listed_reason(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool);
    let who = e.issuer(REPORTER);
    let cid = cid_of(&value(POST_PRIVATE, 1));
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let err = handle(&r, &headers, &body(APPEAL, post_subject(&cid)))
        .await
        .unwrap_err();
    assert_eq!(
        (err.status().as_u16(), &*err.body().error),
        (403, "Forbidden")
    );
    // With no appeal reason listed: still Forbidden for a third party, and
    // taken from the subject itself, while another unlisted reason is not.
    let list = ReasonList::from_toml(
        "[[groups]]\nid = \"other\"\nlocales = [{ lang = \"en\", name = \"Other\" }]\n\
         [[reasons]]\ntoken = \"tools.ozone.report.defs#reasonOther\"\ngroup = \"other\"\n\
         locales = [{ lang = \"en\", name = \"Other\" }]\n",
    )
    .unwrap();
    assert!(!list.accepts(APPEAL), "the appeal reason is not listed");
    let r = ReportRoute {
        reasons: list.into(),
        ..r
    };
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let err = handle(&r, &headers, &body(APPEAL, post_subject(&cid)))
        .await
        .unwrap_err();
    assert_eq!(&*err.body().error, "Forbidden");
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0);
    no_rows(&pool).await;
    let mine = json!({"$type": REPO_REF, "did": REPORTER});
    let headers = || bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let spam = "tools.ozone.report.defs#reasonMisleadingSpam";
    let err = handle(&r, &headers(), &body(spam, mine.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (err.status().as_u16(), &*err.body().error),
        (400, "InvalidReasonType")
    );
    no_rows(&pool).await;
    let out = handle(&r, &headers(), &body(APPEAL, mine)).await.unwrap();
    assert_eq!(out["reasonType"], APPEAL);
}

/// Until the contract step has dropped the old status uniquenesses, a chat
/// subject answers `503 ContractPending` and writes nothing; once the gate
/// reads the catalog open, the same report is taken.
#[crate::testing::cairn_test]
async fn the_chat_gate_holds_chat_reports_until_the_contract_step(pool: PgPool) {
    let e = env(&pool).await;
    let mut app = e.state.clone();
    app.chat_gate = crate::xrpc::ChatGate::closed();
    let gate = app.chat_gate.clone();
    let r = route(app, &pool);
    let who = e.issuer(REPORTER);
    let convo = json!({"$type": "chat.bsky.convo.defs#convoRef", "did": AUTHOR, "convoId": "c1"});
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let err = handle(&r, &headers, &body(REASON, convo.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        (err.status().as_u16(), &*err.body().error),
        (503, "ContractPending")
    );
    no_rows(&pool).await;
    assert!(!gate.read(&pool).await.unwrap(), "still closed");
    crate::testing::labelers::contract_uniqueness(&pool).await;
    assert!(
        gate.read(&pool).await.unwrap(),
        "open after the contract step"
    );
    let headers = bearer(&who.token(|_, c| c.lxm = CREATE_REPORT.into()));
    let out = handle(&r, &headers, &body(REASON, convo)).await.unwrap();
    assert_eq!(out["subject"]["$type"], "chat.bsky.convo.defs#convoRef");
    assert_eq!(out["subject"]["convoId"], "c1");
}
