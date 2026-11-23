//! `emitEvent` end to end through its handler (the role cases, the
//! stock UI's acknowledge + resolveAppeal pair, the permanent takedown): the
//! JWT, the body, the role and value checks, then the event path with its
//! labels, outbox rows, captures and reversals.

use axum::http::HeaderValue;
use serde_json::json;
use sha2::Digest;
use sqlx::PgPool;

use super::*;
use crate::auth::service::tests::Issuer;
use crate::config::{Did, Mode, PdsIdentity, PdsTarget, normalize_url};
use crate::intake::tests::{
    AUTHOR, Appview, E1, Index, Records, Resolver, cid_of, e5_version, intake, no_rows, pub_uri,
    rows, scoped,
};
use crate::model::events::is_already_taken_down;
use crate::model::labels::active_rows;
use crate::model::labels::sequencer::HOLD_KEY;
use crate::model::subject::POST_PRIVATE;
use crate::workers::reverser::{Reverser, ReverserReport};
use crate::xrpc::tests::env;

mod chat;
mod divert;
mod email;
mod hosting;
mod keys;
mod policy;
mod revoke;
mod strikes;

const PUB: &str = "did:web:mod.example";
const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const TRIAGE: &str = "did:plc:triagezaaaaaaaaaaaaaaaaa";
const ADMIN: &str = "did:plc:adminzaaaaaaaaaaaaaaaaaa";
const T_URL: &str = "https://pds.example";
const T_DID: &str = "did:web:pds.example";
const APPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
const SPAM: &str = crate::intake::tests::REASON;
const REPO_REF: &str = "com.atproto.admin.defs#repoRef";
const STRONG_REF: &str = "com.atproto.repo.strongRef";

type Route = EmitRoute<E1, Index, Records, Appview, Resolver>;

fn target() -> PdsTarget {
    PdsTarget {
        current: PdsIdentity {
            url: normalize_url(T_URL).unwrap(),
            did: Did::parse(T_DID).unwrap(),
        },
        previous: Vec::new(),
    }
}

/// A route over the intake fakes in `mode`, with the author's PDS a
/// configured target when `targets`.
fn route(app: AppState, pool: &PgPool, mode: Mode, targets: bool) -> Route {
    let mut h = intake(pool, scoped(mode));
    if targets {
        let mut c = (*h.config).clone();
        c.enforcement.pds = vec![target()];
        h.config = Arc::new(c);
    }
    EmitRoute {
        app,
        intake: Arc::new(h),
        background: Arc::new(Index::default()),
        reasons: ReasonList::default_list().into(),
        label_values: LabelValues::default_set().into(),
        pusher: Some(PusherHandle::new()),
        mailer: None,
    }
}

fn bearer(who: &Issuer) -> HeaderMap {
    let mut h = HeaderMap::new();
    let token = who.token(|_, c| c.lxm = EMIT_EVENT.into());
    h.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

fn ty(name: &str) -> String {
    format!("tools.ozone.moderation.defs#{name}")
}

fn event(name: &str, fields: Value) -> Value {
    let mut e = fields;
    e["$type"] = ty(name).into();
    e
}

fn account(did: &str) -> Value {
    json!({"$type": REPO_REF, "did": did})
}

fn record(uri: &str, cid: &str) -> Value {
    json!({"$type": STRONG_REF, "uri": uri, "cid": cid})
}

fn body(event: Value, subject: Value) -> Value {
    json!({"event": event, "subject": subject, "createdBy": "did:plc:ignoredzaaaaaaaaaaaaaaaa"})
}

async fn emit(r: &Route, who: &Issuer, b: &Value) -> Result<Value, XrpcError> {
    handle(r.clone(), &bearer(who), &serde_json::to_vec(b).unwrap()).await
}

async fn ok(r: &Route, who: &Issuer, b: &Value) -> Value {
    match emit(r, who, b).await {
        Ok(v) => v,
        Err(e) => panic!("refused: {e} {:?}", e.body()),
    }
}

fn status_of(e: &XrpcError) -> (u16, String) {
    (e.status().as_u16(), e.body().error.to_string())
}

async fn active(pool: &PgPool, uri: &str) -> Vec<String> {
    let mut c = pool.acquire().await.unwrap();
    active_rows(&mut c, PUB, uri, &[], None)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| v)
        .collect()
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// A blob CIDv1 (raw, sha2-256) over `[n]`, canonical.
fn blob(n: u16) -> String {
    let mut b = vec![0x01, 0x55, 0x12, 0x20];
    b.extend_from_slice(&sha2::Sha256::digest(n.to_be_bytes()));
    multibase::encode(multibase::Base::Base32Lower, b)
}

/// A public post with one image naming `cid`.
fn post_with_image(cid: &str) -> Value {
    json!({
        "$type": "app.bsky.feed.post",
        "text": "post",
        "createdAt": "2026-01-01T00:00:00.000Z",
        "embed": {"$type": "app.bsky.embed.images", "images": [
            {"alt": "", "image": {"$type": "blob", "ref": {"$link": cid},
                                  "mimeType": "image/jpeg", "size": 10}}
        ]},
    })
}

/// A takedown with
/// `durationInHours` 0 (the stock UI's Permanent) is a permanent
/// `!takedown` with a `CAIRN-TAKEDOWN` ref, no `suspend_until`, no
/// `expires_at`, the 0 kept on the stored event, and nothing for the timed
/// reverser; a positive duration is a `!suspend` the reverser reverses.
#[crate::testing::cairn_test]
async fn a_zero_duration_takedown_is_permanent(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let out = ok(
        &r,
        &m,
        &body(
            event("modEventTakedown", json!({"durationInHours": 0})),
            account(AUTHOR),
        ),
    )
    .await;
    let id = out["id"].as_i64().unwrap();
    assert_eq!(out["event"]["durationInHours"], 0);
    assert_eq!(out["subjectBlobCids"], json!([]));
    assert_eq!(out["createdBy"], MODERATOR, "the caller, never the body");
    assert_eq!(active(&pool, AUTHOR).await, ["!takedown"]);
    let (stored, expires, suspend): (Option<i32>, bool, bool) = sqlx::query_as(
        "SELECT e.duration_in_hours, e.expires_at IS NOT NULL, s.suspend_until IS NOT NULL
         FROM moderation_event e JOIN moderation_subject_status s
           ON s.did = e.subject_did AND s.record_path = ''
         WHERE e.id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((stored, expires, suspend), (Some(0), false, false));
    let reference: String = sqlx::query_scalar(
        "SELECT ref FROM enforcement_outbox WHERE kind = 'account' AND did = $1",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reference, format!("CAIRN-TAKEDOWN-0-{id}"));

    // A timed one on another account, for contrast.
    let other = "did:plc:otherzaaaaaaaaaaaaaaaaaa";
    let out = ok(
        &r,
        &m,
        &body(
            event("modEventTakedown", json!({"durationInHours": 24})),
            account(other),
        ),
    )
    .await;
    let timed = out["id"].as_i64().unwrap();
    assert_eq!(active(&pool, other).await, ["!suspend"]);
    let reference: String = sqlx::query_scalar(
        "SELECT ref FROM enforcement_outbox WHERE kind = 'account' AND did = $1",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reference, format!("CAIRN-SUSPEND-0-{timed}"));

    // Expire every suspension: only the timed one is reversed.
    sqlx::query(
        "UPDATE moderation_subject_status SET suspend_until = clock_timestamp() - interval '1 second'
         WHERE suspend_until IS NOT NULL",
    )
    .execute(&pool)
    .await
    .unwrap();
    let reverser = Reverser {
        pool: pool.clone(),
        labelers: e.state.labelers.clone(),
        service_did: PUB.to_owned(),
        pusher: None,
    };
    let report = reverser.pass().await.unwrap();
    assert_eq!(
        report,
        ReverserReport {
            reversed: 1,
            ..ReverserReport::default()
        }
    );
    let still: bool = sqlx::query_scalar(
        "SELECT takendown FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(still, "the permanent takedown stands");
}

/// A record takedown captures the post, covers its media whatever the
/// caller sends, writes the record and blob rows at the matched
/// target, signs `!takedown` at the strongRef CID, notifies the
/// author and flags re-reads; its reversal lifts both rows, carries the
/// blobs it lifts and defers the negation until the PDS confirms.
#[crate::testing::cairn_test]
async fn a_record_takedown_and_its_reversal(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let v = post_with_image(&blob(1));
    let cid = cid_of(&v);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let out = ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), record(&uri, &cid)),
    )
    .await;
    assert_eq!(out["subjectBlobCids"], json!([blob(1)]));
    assert_eq!(out["subject"]["uri"], uri);
    assert_eq!(active(&pool, &uri).await, ["!takedown"]);
    let label_cid: String =
        sqlx::query_scalar("SELECT cid FROM label WHERE uri = $1 AND val = '!takedown'")
            .bind(&uri)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(label_cid, cid);
    let outbox: Vec<(String, bool, Vec<String>, Vec<i64>)> = sqlx::query_as(
        "SELECT kind, applied, parents, holders FROM enforcement_outbox ORDER BY kind DESC",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    // The primary holds the record row and its blob pair.
    assert_eq!(
        outbox,
        [
            ("record".to_owned(), true, Vec::new(), vec![1]),
            (
                "blob".to_owned(),
                true,
                vec![format!("1 {uri}")],
                Vec::new()
            ),
        ]
    );
    let (capture, flagged): (Option<String>, bool) = sqlx::query_as(
        "SELECT takedown_capture, takedown_reread_next_at <> '-infinity'
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(&uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((capture.as_deref(), flagged), (Some("captured"), true));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM subject_snapshot").await,
        1
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM inbox_notification").await,
        1
    );

    let out = ok(
        &r,
        &m,
        &body(
            event("modEventReverseTakedown", json!({})),
            record(&uri, &cid),
        ),
    )
    .await;
    assert_eq!(
        out["subjectBlobCids"],
        json!([blob(1)]),
        "the blobs it lifts"
    );
    let applied: Vec<bool> =
        sqlx::query_scalar("SELECT applied FROM enforcement_outbox ORDER BY kind DESC")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(applied, [false, false]);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM label_negation_pending WHERE kind = 'own'"
        )
        .await,
        1
    );
    assert_eq!(
        active(&pool, &uri).await,
        ["!takedown"],
        "the negation waits for the PDS"
    );
    let flagged: bool = sqlx::query_scalar(
        "SELECT takedown_reread_next_at <> '-infinity' FROM subject_record_state WHERE uri = $1",
    )
    .bind(&uri)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!flagged, "the reversal clears the re-read flag");
}

/// With no target configured a takedown is label-only: the label, no
/// outbox row, and an empty `subjectBlobCids` (the fold keeps
/// `blob_cids`).
#[crate::testing::cairn_test]
async fn a_takedown_with_no_target_is_label_only(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, false);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let v = post_with_image(&blob(2));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let out = ok(
        &r,
        &m,
        &body(
            event("modEventTakedown", json!({})),
            record(&uri, &cid_of(&v)),
        ),
    )
    .await;
    assert_eq!(out["subjectBlobCids"], json!([]));
    assert_eq!(active(&pool, &uri).await, ["!takedown"]);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM enforcement_outbox").await,
        0
    );
}

/// In `kryphocron_only`, with
/// E1 saying "not a member" and then failing, a non-member's public post
/// (one prism does not hold), list and account take a moderator's report, a
/// label and a takedown on the public labeler. Their PDS is no target, so
/// the takedowns are label-only (`!takedown`, no outbox row) and none
/// errors; every label is the public identity's, never the twin's; E1 is
/// never asked.
#[crate::testing::cairn_test]
async fn a_non_members_public_subjects_are_moderated_in_kryphocron_only(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::KryphocronOnly, false);
    *r.intake.membership.member.lock().unwrap() = false;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let uri = pub_uri();
    let v = post_with_image(&blob(5));
    // prism does not hold it: E5 answers not found, the author's PDS serves it.
    *r.intake.index.answer.lock().unwrap() =
        Some(crate::model::snapshot::chain::IndexAnswer::NotFound { degraded: false });
    *r.intake.pds.answer.lock().unwrap() = Some(crate::intake::tests::pds_version(&uri, &v));
    let post = record(&uri, &cid_of(&v));
    ok(
        &r,
        &t,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            post.clone(),
        ),
    )
    .await;
    ok(
        &r,
        &m,
        &body(
            event(
                "modEventLabel",
                json!({"createLabelVals": ["parody"], "negateLabelVals": []}),
            ),
            post.clone(),
        ),
    )
    .await;
    *r.intake.membership.fail.lock().unwrap() = true;
    ok(&r, &m, &body(event("modEventTakedown", json!({})), post)).await;
    let mut labels = active(&pool, &uri).await;
    labels.sort();
    assert_eq!(labels, ["!takedown", "parody"]);
    let list = format!("at://{AUTHOR}/app.bsky.graph.list/3kl");
    let list_v = json!({"$type": "app.bsky.graph.list", "n": 1});
    let list_cid = cid_of(&list_v);
    *r.intake.pds.answer.lock().unwrap() = Some(crate::intake::tests::pds_version(&list, &list_v));
    ok(
        &r,
        &m,
        &body(
            event("modEventTakedown", json!({})),
            record(&list, &list_cid),
        ),
    )
    .await;
    assert_eq!(active(&pool, &list).await, ["!takedown"]);
    *r.intake.pds.answer.lock().unwrap() = Some(crate::clients::pds::RecordAnswer::NotFound);
    let other = "did:plc:nonmemberzaaaaaaaaaaaaaa";
    ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), account(other)),
    )
    .await;
    assert_eq!(active(&pool, other).await, ["!takedown"]);
    // Label-only: no outbox row at all.
    assert_eq!(
        count(&pool, "SELECT count(*) FROM enforcement_outbox").await,
        0
    );
    // Every label is the public identity's: none went to the twin.
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM label WHERE src <> '{PUB}'")
        )
        .await,
        0
    );
    assert!(
        r.intake.membership.calls.lock().unwrap().is_empty(),
        "no E1 call"
    );
}

/// Every refusal before the event path writes no
/// row and reads no source. The role check runs first, so a triage label
/// naming `!takedown` is `401` and a moderator's is `UseTakedownEvent`.
#[crate::testing::cairn_test]
async fn refusals_before_the_event_path_write_nothing(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let feedgen = format!("at://{AUTHOR}/app.bsky.feed.generator/hot");
    let fg_cid = cid_of(&json!({"$type": "app.bsky.feed.generator", "n": 1}));
    let label = |create: &[&str], negate: &[&str]| {
        event(
            "modEventLabel",
            json!({"createLabelVals": create, "negateLabelVals": negate}),
        )
    };
    let cases: Vec<(&str, &Issuer, Value, (u16, &str))> = vec![
        (
            "triage label naming !takedown",
            &t,
            body(label(&["!takedown"], &[]), account(AUTHOR)),
            (401, "AuthenticationRequired"),
        ),
        (
            "triage takedown",
            &t,
            body(event("modEventTakedown", json!({})), account(AUTHOR)),
            (401, "AuthenticationRequired"),
        ),
        (
            "triage reverseTakedown",
            &t,
            body(event("modEventReverseTakedown", json!({})), account(AUTHOR)),
            (401, "AuthenticationRequired"),
        ),
        (
            "triage mute",
            &t,
            body(
                event("modEventMute", json!({"durationInHours": 1})),
                account(AUTHOR),
            ),
            (401, "AuthenticationRequired"),
        ),
        (
            "triage unmute",
            &t,
            body(event("modEventUnmute", json!({})), account(AUTHOR)),
            (401, "AuthenticationRequired"),
        ),
        (
            "moderator !takedown label",
            &m,
            body(label(&["!takedown"], &[]), account(AUTHOR)),
            (400, "UseTakedownEvent"),
        ),
        (
            "moderator !suspend negation",
            &m,
            body(label(&[], &["!suspend"]), account(AUTHOR)),
            (400, "UseTakedownEvent"),
        ),
        (
            "an unconfigured value",
            &m,
            body(label(&["nope"], &[]), account(AUTHOR)),
            (400, "InvalidRequest"),
        ),
        (
            "moderator takedown of a feed generator",
            &m,
            body(
                event("modEventTakedown", json!({})),
                record(&feedgen, &fg_cid),
            ),
            (401, "AuthenticationRequired"),
        ),
        (
            "moderator !hide on a feed generator",
            &m,
            body(label(&["!hide"], &[]), record(&feedgen, &fg_cid)),
            (401, "AuthenticationRequired"),
        ),
        (
            "moderator !hide negation on a feed generator",
            &m,
            body(label(&[], &["!hide"]), record(&feedgen, &fg_cid)),
            (401, "AuthenticationRequired"),
        ),
        (
            "blob CIDs on an account",
            &m,
            json!({"event": event("modEventTakedown", json!({})), "subject": account(AUTHOR),
                   "subjectBlobCids": [blob(1)]}),
            (400, "InvalidRequest"),
        ),
        (
            "blob CIDs on a reversal",
            &m,
            json!({"event": event("modEventReverseTakedown", json!({})),
                   "subject": record(&pub_uri(), &fg_cid), "subjectBlobCids": [blob(1)]}),
            (400, "InvalidRequest"),
        ),
        (
            "an unsupported type",
            &m,
            body(event("ageAssuranceEvent", json!({})), account(AUTHOR)),
            (400, "UnsupportedEvent"),
        ),
        (
            "a divert of an account",
            &m,
            body(event("modEventDivert", json!({})), account(AUTHOR)),
            (400, "InvalidRequest"),
        ),
        (
            "an unlisted report reason",
            &t,
            body(
                event("modEventReport", json!({"reportType": "x.y#nope"})),
                account(AUTHOR),
            ),
            (400, "InvalidReasonType"),
        ),
        (
            "a NUL in a comment",
            &t,
            body(
                event("modEventComment", json!({"comment": "a\u{0}b"})),
                account(AUTHOR),
            ),
            (400, "InvalidRequest"),
        ),
        (
            "a negative duration",
            &m,
            body(
                event("modEventTakedown", json!({"durationInHours": -1})),
                account(AUTHOR),
            ),
            (400, "InvalidRequest"),
        ),
        (
            "a mute without a duration",
            &m,
            body(event("modEventMute", json!({})), account(AUTHOR)),
            (400, "InvalidRequest"),
        ),
        (
            "a modTool whose meta is not an object",
            &m,
            json!({"event": event("modEventTakedown", json!({})),
                   "subject": record(&pub_uri(), &fg_cid),
                   "modTool": {"name": "t", "meta": [1e2]}}),
            (400, "InvalidRequest"),
        ),
        (
            "a modTool over 64 KiB",
            &t,
            json!({"event": event("modEventReport", json!({"reportType": SPAM})),
                   "subject": record(&pub_uri(), &fg_cid),
                   "modTool": {"name": "t", "meta": {"x": "y".repeat(65 * 1024)}}}),
            (400, "InvalidRequest"),
        ),
    ];
    for (name, who, b, want) in cases {
        let err = emit(&r, who, &b).await.unwrap_err();
        assert_eq!(status_of(&err), (want.0, want.1.to_owned()), "{name}");
    }
    let stranger = e.issuer("did:plc:strangerzaaaaaaaaaaaaaaa");
    let err = emit(
        &r,
        &stranger,
        &body(event("modEventComment", json!({})), account(AUTHOR)),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status().as_u16(), 401, "a non-member");
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0, "no source read");
    no_rows(&pool).await;
    assert_eq!(
        count(&pool, "SELECT count(*) FROM label").await
            + count(&pool, "SELECT count(*) FROM enforcement_outbox").await,
        0
    );
}

/// An admin's `!hide` on a feed generator is accepted; triage may
/// acknowledge, comment, tag and escalate.
#[crate::testing::cairn_test]
async fn the_roles_that_may_act_do(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let a = e.member(ADMIN, Role::Admin).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let feedgen = format!("at://{AUTHOR}/app.bsky.feed.generator/hot");
    let fg_cid = cid_of(&json!({"$type": "app.bsky.feed.generator", "n": 1}));
    ok(
        &r,
        &a,
        &body(
            event(
                "modEventLabel",
                json!({"createLabelVals": ["!hide"], "negateLabelVals": []}),
            ),
            record(&feedgen, &fg_cid),
        ),
    )
    .await;
    assert_eq!(active(&pool, &feedgen).await, ["!hide"]);
    for (name, fields) in [
        ("modEventAcknowledge", json!({})),
        (
            "modEventComment",
            json!({"comment": "noted", "sticky": true}),
        ),
        ("modEventTag", json!({"add": ["lang:en"], "remove": []})),
        ("modEventEscalate", json!({})),
    ] {
        ok(&r, &t, &body(event(name, fields), account(AUTHOR))).await;
    }
    let (state, comment, tags): (String, Option<String>, Vec<String>) = sqlx::query_as(
        "SELECT review_state, comment, tags FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (state.as_str(), comment.as_deref(), tags),
        ("escalated", Some("noted"), vec!["lang:en".to_owned()])
    );
}

/// An event's `modTool` is stored as canonical
/// DAG-CBOR in `mod_tool` (never in `meta`), chained, and shown by the
/// answer and by `getEvent`; a moderator's report keeps it too.
#[crate::testing::cairn_test]
async fn an_events_mod_tool_is_stored_and_shown(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    let tool = json!({"name": "automod", "meta": {"source": "rules", "queueId": 2}});
    for ev in [
        event("modEventComment", json!({"comment": "c"})),
        event("modEventReport", json!({"reportType": SPAM})),
    ] {
        let mut b = body(ev, account(AUTHOR));
        b["modTool"] = tool.clone();
        let out = ok(&r, &t, &b).await;
        assert_eq!(out["modTool"], tool, "the answer shows it");
        let id = out["id"].as_i64().unwrap();
        let (bytes, meta): (Option<Vec<u8>>, Value) =
            sqlx::query_as("SELECT mod_tool, meta FROM moderation_event WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            bytes.as_deref(),
            Some(mod_tool::parse(&tool).unwrap().bytes())
        );
        assert!(meta.get("modTool").is_none(), "never in meta: {meta}");
        let (_, v) = e
            .get(
                crate::xrpc::moderation::GET_EVENT,
                &format!("id={id}"),
                Some(&t),
            )
            .await;
        assert_eq!(v["modTool"], tool, "getEvent shows it");
    }
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// In the stock UI, acknowledging an appealed subject with "Resolve
/// this subject's appeal" checked sends `modEventAcknowledge` then
/// `modEventResolveAppeal`; both succeed, the subject is closed and its
/// appeal answered, and the appealed filter no longer lists it.
#[crate::testing::cairn_test]
async fn the_stock_ui_acknowledge_and_resolve_appeal_pair(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    // A moderator's report with an appeal reason, filed for the author.
    ok(
        &r,
        &t,
        &body(
            event("modEventReport", json!({"reportType": APPEAL})),
            account(AUTHOR),
        ),
    )
    .await;
    let appealed = || async {
        sqlx::query_as::<_, (String, Option<bool>)>(
            "SELECT review_state, appealed FROM moderation_subject_status
             WHERE did = $1 AND record_path = ''",
        )
        .bind(AUTHOR)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(appealed().await, ("escalated".to_owned(), Some(true)));
    let ack = ok(
        &r,
        &t,
        &body(event("modEventAcknowledge", json!({})), account(AUTHOR)),
    )
    .await;
    let resolve = ok(
        &r,
        &t,
        &body(event("modEventResolveAppeal", json!({})), account(AUTHOR)),
    )
    .await;
    assert_eq!(ack["event"]["$type"], ty("modEventAcknowledge"));
    assert_eq!(resolve["event"]["$type"], ty("modEventResolveAppeal"));
    assert_eq!(appealed().await, ("closed".to_owned(), Some(false)));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM label").await,
        0,
        "no labels"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM inbox_notification").await,
        0,
        "no notifications"
    );
}

/// `acknowledgeAccountSubjects`: an account
/// acknowledge with the flag closes the author's open and escalated
/// records, a resolveAppeal first for the appealed one, each as the same
/// moderator with the cascade comment; a closed record gets nothing.
#[crate::testing::cairn_test]
async fn the_account_cascade(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    let open = format!("at://{AUTHOR}/app.bsky.feed.post/open");
    let appealed = format!("at://{AUTHOR}/app.bsky.feed.post/appealed");
    let closed = format!("at://{AUTHOR}/app.bsky.feed.post/closed");
    let cid = cid_of(&json!({"$type": "app.bsky.feed.post", "n": 1}));
    for (uri, reason) in [(&open, SPAM), (&appealed, APPEAL), (&closed, SPAM)] {
        ok(
            &r,
            &t,
            &body(
                event("modEventReport", json!({"reportType": reason})),
                record(uri, &cid),
            ),
        )
        .await;
    }
    ok(
        &r,
        &t,
        &body(
            event("modEventAcknowledge", json!({})),
            record(&closed, &cid),
        ),
    )
    .await;
    let before = count(&pool, "SELECT coalesce(max(id), 0) FROM moderation_event").await;
    let out = ok(
        &r,
        &t,
        &body(
            event(
                "modEventAcknowledge",
                json!({"acknowledgeAccountSubjects": true}),
            ),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(out["event"]["acknowledgeAccountSubjects"], true);
    let cascade: Vec<(String, Option<String>, String, Option<String>)> = sqlx::query_as(
        "SELECT action, subject_uri, created_by, comment FROM moderation_event
         WHERE id > $1 AND subject_uri IS NOT NULL ORDER BY id",
    )
    .bind(before)
    .fetch_all(&pool)
    .await
    .unwrap();
    let comment = Some(crate::model::events::appeal::AUTO_RESOLVE_COMMENT.to_owned());
    assert_eq!(
        cascade,
        [
            (
                "modEventResolveAppeal".to_owned(),
                Some(appealed.clone()),
                TRIAGE.to_owned(),
                comment.clone()
            ),
            (
                "modEventAcknowledge".to_owned(),
                Some(appealed.clone()),
                TRIAGE.to_owned(),
                comment.clone()
            ),
            (
                "modEventAcknowledge".to_owned(),
                Some(open.clone()),
                TRIAGE.to_owned(),
                comment
            ),
        ]
    );
    let states: Vec<(String, Option<bool>)> = sqlx::query_as(
        "SELECT review_state, appealed FROM moderation_subject_status
         WHERE record_path <> '' ORDER BY record_path",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(states.iter().all(|(s, _)| s == "closed"), "{states:?}");
    assert!(states.contains(&("closed".to_owned(), Some(false))));
}

/// The label hold refuses before any read; a takedown of a taken-down
/// subject and a reversal of one that is not are refused before any read
/// (that refusal is distinguishable); `externalId` repeats are
/// refused per subject.
#[crate::testing::cairn_test]
async fn holds_prechecks_and_external_ids(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let takedown = body(event("modEventTakedown", json!({})), account(AUTHOR));
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES ($1, 'true', clock_timestamp())",
    )
    .bind(HOLD_KEY)
    .execute(&pool)
    .await
    .unwrap();
    let err = emit(&r, &m, &takedown).await.unwrap_err();
    assert_eq!(
        status_of(&err),
        (503, crate::outbox::restore::HELD_ERROR.to_owned())
    );
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0);
    no_rows(&pool).await;
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(HOLD_KEY)
        .execute(&pool)
        .await
        .unwrap();

    ok(&r, &m, &takedown).await;
    let reads = *r.intake.index.calls.lock().unwrap();
    let before = rows(&pool).await;
    let err = emit(&r, &m, &takedown).await.unwrap_err();
    assert!(is_already_taken_down(&err), "{err}");
    let err = emit(
        &r,
        &m,
        &body(
            event("modEventReverseTakedown", json!({})),
            account("did:plc:otherzaaaaaaaaaaaaaaaaaa"),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.body().message.as_deref(),
        Some(crate::model::events::NOT_TAKEN_DOWN)
    );
    assert_eq!(rows(&pool).await, before, "no rows");
    assert_eq!(*r.intake.index.calls.lock().unwrap(), reads, "no reads");

    let with_id = |did: &str| {
        json!({"event": event("modEventComment", json!({"comment": "c"})),
               "subject": account(did), "externalId": "ext-1"})
    };
    ok(&r, &m, &with_id(AUTHOR)).await;
    let err = emit(&r, &m, &with_id(AUTHOR)).await.unwrap_err();
    assert_eq!(status_of(&err), (400, "DuplicateExternalId".to_owned()));
    ok(&r, &m, &with_id("did:plc:otherzaaaaaaaaaaaaaaaaaa")).await;
}

/// A moderator's report on an untracked non-member's private post in
/// `community` is `400 SubjectOutOfScope` with no rows written.
#[crate::testing::cairn_test]
async fn a_moderator_report_on_a_non_member_is_out_of_scope(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    *r.intake.membership.member.lock().unwrap() = false;
    let t = e.member(TRIAGE, Role::Triage).await;
    let uri = format!("at://{AUTHOR}/{POST_PRIVATE}/3kp");
    let err = emit(
        &r,
        &t,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            record(&uri, &cid_of(&json!({"$type": POST_PRIVATE, "n": 1}))),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (400, "SubjectOutOfScope".to_owned()));
    assert_eq!(*r.intake.index.calls.lock().unwrap(), 0);
    no_rows(&pool).await;
}

/// A label naming a blob its record does not name is `400
/// BlobNotInRecord`; one it names is stored on the event and folded.
#[crate::testing::cairn_test]
async fn a_labels_blob_cids_are_checked_against_the_record(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let uri = pub_uri();
    let v = post_with_image(&blob(3));
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let label = |cids: Vec<String>| {
        json!({"event": event("modEventLabel",
                              json!({"createLabelVals": ["parody"], "negateLabelVals": []})),
               "subject": record(&uri, &cid_of(&v)), "subjectBlobCids": cids})
    };
    let err = emit(&r, &m, &label(vec![blob(4)])).await.unwrap_err();
    assert_eq!(status_of(&err), (400, "BlobNotInRecord".to_owned()));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        0
    );
    let out = ok(&r, &m, &label(vec![blob(3)])).await;
    assert_eq!(out["subjectBlobCids"], json!([blob(3)]));
    assert_eq!(active(&pool, &uri).await, ["parody"]);
    let snapshot: String = sqlx::query_scalar("SELECT status FROM report_snapshot")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(snapshot, "matched", "an untracked subject is snapshotted");
}

/// The types cairn does not write yet are gated by their own permissions
/// first (a role without it is `401`), and then refused `400
/// UnsupportedEvent` for every caller, the owner included.
#[test]
fn the_types_not_written_yet_are_gated_then_refused() {
    use crate::model::subject::Subject;
    let account = Subject::account(AUTHOR).unwrap();
    let feedgen = Subject::record(&format!("at://{AUTHOR}/app.bsky.feed.generator/hot")).unwrap();
    let cases: [(EventType, &Subject, &[Role]); 3] = [
        (
            EventType::AgeAssuranceOverride,
            &account,
            &[Role::Admin, Role::Moderator],
        ),
        (
            EventType::AgeAssurancePurge,
            &account,
            &[Role::Admin, Role::Moderator],
        ),
        (
            EventType::AgeAssurance,
            &account,
            &[Role::Admin, Role::Moderator, Role::Triage],
        ),
    ];
    // Written live: the credential revocation (`credentials.revoke`, an
    // admin's) and the hosting events (`cases.triage`), gated the same way
    // and then admitted.
    let live: [(EventType, &[Role]); 4] = [
        (EventType::RevokeAccountCredentials, &[Role::Admin]),
        (
            EventType::Account,
            &[Role::Admin, Role::Moderator, Role::Triage],
        ),
        (
            EventType::Identity,
            &[Role::Admin, Role::Moderator, Role::Triage],
        ),
        (
            EventType::Record,
            &[Role::Admin, Role::Moderator, Role::Triage],
        ),
    ];
    for (kind, pass) in live {
        let ev = Event::new(kind, account.clone(), MODERATOR);
        for r in Role::ALL {
            let got = authorize_live(Some(r.into()), &ev);
            assert_eq!(got.is_ok(), pass.contains(&r), "{kind:?} as {r}");
        }
    }
    for (kind, subject, pass) in cases {
        let ev = Event::new(kind, subject.clone(), MODERATOR);
        for r in Role::ALL {
            let want = if pass.contains(&r) {
                (400, "UnsupportedEvent".to_owned())
            } else {
                (401, "AuthenticationRequired".to_owned())
            };
            let err = authorize_live(Some(r.into()), &ev).unwrap_err();
            assert_eq!(status_of(&err), want, "{kind:?} as {r}");
        }
        let err = authorize_live(Some(Grants::owner()), &ev).unwrap_err();
        assert_eq!(
            status_of(&err),
            (400, "UnsupportedEvent".to_owned()),
            "{kind:?} as owner"
        );
    }
    // The divert is written: its gate is `divert` and the follow-up
    // takedown's, so a feed generator's needs `takedowns.feedgen` too.
    let divert: [(&Subject, &[Role]); 2] = [
        (&account, &[Role::Admin, Role::Moderator]),
        (&feedgen, &[Role::Admin]),
    ];
    for (subject, pass) in divert {
        let ev = Event::new(EventType::Divert, subject.clone(), MODERATOR);
        for r in Role::ALL {
            let got = authorize_live(Some(r.into()), &ev).map_err(|e| status_of(&e));
            if pass.contains(&r) {
                assert!(got.is_ok(), "divert as {r}: {got:?}");
            } else {
                assert_eq!(
                    got.unwrap_err(),
                    (401, "AuthenticationRequired".to_owned()),
                    "divert as {r}"
                );
            }
        }
    }
}
