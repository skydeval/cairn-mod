//! The policy and standing rules through `emitEvent`: protected tags,
//! expiring tags and their expiry, the tag filters, priority scores,
//! strikes and standing, and reporter mute.

use super::*;
use crate::model::settings::{self, ROLE_ADMIN, ROLE_MODERATOR, ROLE_TRIAGE, Scope, Upsert};

const SVC: &str = "did:web:mod.example";

async fn set(pool: &PgPool, key: &str, value: Value) {
    settings::upsert(
        pool,
        crate::model::labeler::PRIMARY,
        SVC,
        ADMIN,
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

async fn tags_of(pool: &PgPool, did: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT tags FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
    )
    .bind(did)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn tag(add: &[&str], remove: &[&str], hours: Option<i64>) -> Value {
    let mut e = json!({"add": add, "remove": remove});
    if let Some(h) = hours {
        e["durationInHours"] = h.into();
    }
    event("modEventTag", e)
}

/// Protected tags on tag events (roles, with Ozone's
/// cumulative evaluation) and on takedowns (moderators; admins not exempt),
/// each refusal writing no event, no status change and no expiring row.
#[crate::testing::cairn_test]
async fn protected_tags(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let a = e.member(ADMIN, Role::Admin).await;
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    // A tracked account first.
    ok(
        &r,
        &t,
        &body(
            event("modEventComment", json!({"comment": "c"})),
            account(AUTHOR),
        ),
    )
    .await;
    set(
        &pool,
        settings::PROTECTED_TAGS,
        json!({"vip": {"roles": [ROLE_ADMIN]}}),
    )
    .await;
    let before = count(&pool, "SELECT count(*) FROM moderation_event").await;
    for hours in [None, Some(1)] {
        let err = emit(&r, &m, &body(tag(&["vip"], &[], hours), account(AUTHOR)))
            .await
            .unwrap_err();
        assert_eq!(status_of(&err), (400, "InvalidRequest".into()));
        assert_eq!(
            err.body().message.as_deref(),
            Some("Can not manage tag vip with moderator role")
        );
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        before
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM expiring_tag").await, 0);
    assert!(tags_of(&pool, AUTHOR).await.is_empty());
    ok(&r, &a, &body(tag(&["vip"], &[], None), account(AUTHOR))).await;
    // A takedown of the vip subject: the moderator is refused.
    let err = emit(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), account(AUTHOR)),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.body().message.as_deref(),
        Some("Not allowed to action on protected tag: vip")
    );
    // With `moderators: [M]`, the admin is refused (not exempt) and M acts.
    set(
        &pool,
        settings::PROTECTED_TAGS,
        json!({"vip": {"moderators": [MODERATOR]}}),
    )
    .await;
    let err = emit(
        &r,
        &a,
        &body(event("modEventTakedown", json!({})), account(AUTHOR)),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));
    assert_eq!(
        active(&pool, AUTHOR).await,
        Vec::<String>::new(),
        "no label"
    );
    ok(
        &r,
        &m,
        &body(event("modEventTakedown", json!({})), account(AUTHOR)),
    )
    .await;
    // Role first: a triage takedown stays 401.
    let err = emit(
        &r,
        &t,
        &body(
            event("modEventTakedown", json!({})),
            account("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa"),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err).0, 401);
    // Roles lists on tag events.
    for (roles, who, want) in [
        (
            json!([ROLE_MODERATOR]),
            &m,
            Some("Can not manage tag w with triage role"),
        ),
        (json!([ROLE_MODERATOR, ROLE_TRIAGE]), &m, None),
        (
            json!([ROLE_TRIAGE]),
            &m,
            Some("Can not manage tag w with moderator role"),
        ),
        (json!([ROLE_TRIAGE]), &t, None),
    ] {
        set(
            &pool,
            settings::PROTECTED_TAGS,
            json!({"w": {"roles": roles}}),
        )
        .await;
        let got = emit(&r, who, &body(tag(&["w"], &[], None), account(AUTHOR))).await;
        assert_eq!(
            got.err()
                .and_then(|e| e.body().message.as_deref().map(str::to_owned))
                .as_deref(),
            want
        );
        // Leave it absent for the next round.
        ok(&r, &a, &body(tag(&[], &["w"], None), account(AUTHOR))).await;
    }
}

/// Expiring tags (reset, permanent re-add, removal), the
/// expiry by the original tagger on the database clock, and the `&&` and
/// exclusion filters.
#[crate::testing::cairn_test]
async fn expiring_tags_and_filters(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    let out = ok(&r, &t, &body(tag(&["t"], &[], Some(1)), account(AUTHOR))).await;
    assert_eq!(out["event"]["durationInHours"], 1);
    let (expires, created): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as(
            "SELECT x.expires_at, e.created_at FROM expiring_tag x
             JOIN moderation_event e ON e.id = x.event_id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(expires, created + chrono::TimeDelta::hours(1));
    // Re-add with a duration resets; without one makes it permanent.
    ok(&r, &t, &body(tag(&["t"], &[], Some(2)), account(AUTHOR))).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM expiring_tag").await, 1);
    ok(&r, &t, &body(tag(&["t"], &[], None), account(AUTHOR))).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM expiring_tag").await, 0);
    // Removal drops its row.
    ok(&r, &t, &body(tag(&["u"], &[], Some(1)), account(AUTHOR))).await;
    ok(&r, &t, &body(tag(&[], &["u"], None), account(AUTHOR))).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM expiring_tag").await, 0);
    // An expiring tag, back-dated: the reverser removes it as its tagger.
    ok(&r, &t, &body(tag(&["v"], &[], Some(1)), account(AUTHOR))).await;
    sqlx::query("UPDATE expiring_tag SET expires_at = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let reverser = Reverser {
        pool: pool.clone(),
        labelers: e.state.labelers.clone(),
        service_did: PUB.to_owned(),
        pusher: None,
    };
    assert_eq!(reverser.pass().await.unwrap().tags_expired, 1);
    let (by, comment, removed): (String, Option<String>, Vec<String>) = sqlx::query_as(
        "SELECT created_by, comment, removed_tags FROM moderation_event
         WHERE action = 'modEventTag' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(by, TRIAGE);
    assert_eq!(
        comment.as_deref(),
        Some(crate::model::expiring_tags::COMMENT)
    );
    assert_eq!(removed, ["v"]);
    assert!(!tags_of(&pool, AUTHOR).await.contains(&"v".to_owned()));
    assert_eq!(reverser.pass().await.unwrap().tags_expired, 0);

    // Filters: (a and b) or c; exclusions keep untagged rows.
    for (did, tags) in [
        ("did:plc:abzaaaaaaaaaaaaaaaaaaaaa", vec!["a", "b"]),
        ("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", vec!["a"]),
        ("did:plc:czaaaaaaaaaaaaaaaaaaaaaa", vec!["c"]),
    ] {
        ok(&r, &t, &body(tag(&tags, &[], None), account(did))).await;
    }
    ok(
        &r,
        &t,
        &body(
            event("modEventComment", json!({"comment": "x"})),
            account("did:plc:nonezaaaaaaaaaaaaaaaaaaa"),
        ),
    )
    .await;
    let dids = |q: &'static str| {
        let pool = pool.clone();
        async move {
            let p = crate::xrpc::moderation::Params::parse(Some(q));
            let now = crate::xrpc::compat::db_now(&pool).await.unwrap();
            let (rows, _) = crate::xrpc::moderation::query_status_rows(
                &pool,
                crate::model::labeler::PRIMARY,
                &p,
                now,
                &crate::xrpc::moderation::QueueFilter::default(),
            )
            .await
            .unwrap();
            let mut d: Vec<String> = rows.into_iter().map(|r| r.key.did().to_owned()).collect();
            d.sort();
            d
        }
    };
    assert_eq!(
        dids("tags=a%20%26%26%20b&tags=c").await,
        [
            "did:plc:abzaaaaaaaaaaaaaaaaaaaaa",
            "did:plc:czaaaaaaaaaaaaaaaaaaaaaa"
        ]
    );
    assert_eq!(
        dids("tags=a%20%26%26%20").await,
        [
            "did:plc:abzaaaaaaaaaaaaaaaaaaaaa",
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"
        ]
    );
    let excluded = dids("excludeTags=a").await;
    assert!(excluded.contains(&"did:plc:nonezaaaaaaaaaaaaaaaaaaa".to_owned()));
    assert!(!excluded.contains(&"did:plc:azaaaaaaaaaaaaaaaaaaaaaa".to_owned()));
}

/// Triage sets a priority score, `review_state` is kept, the
/// filter and the sort find it, and 101 is refused.
#[crate::testing::cairn_test]
async fn priority_scores(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    ok(
        &r,
        &t,
        &body(event("modEventEscalate", json!({})), account(AUTHOR)),
    )
    .await;
    let out = ok(
        &r,
        &t,
        &body(
            event("modEventPriorityScore", json!({"score": 80})),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(out["event"]["score"], 80);
    ok(
        &r,
        &t,
        &body(
            event("modEventPriorityScore", json!({"score": 10})),
            account("did:plc:lowzaaaaaaaaaaaaaaaaaaaa"),
        ),
    )
    .await;
    let (state, score): (String, i32) = sqlx::query_as(
        "SELECT review_state, priority_score FROM moderation_subject_status WHERE did = $1",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((state.as_str(), score), ("escalated", 80));
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_STATUSES,
            "minPriorityScore=80",
            Some(&t),
        )
        .await;
    assert_eq!(v["subjectStatuses"].as_array().unwrap().len(), 1);
    assert_eq!(v["subjectStatuses"][0]["priorityScore"], 80);
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_STATUSES,
            "sortField=priorityScore&sortDirection=desc&limit=1",
            Some(&t),
        )
        .await;
    assert_eq!(v["subjectStatuses"][0]["subject"]["did"], AUTHOR);
    let c = v["cursor"].as_str().unwrap().to_owned();
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_STATUSES,
            &format!("sortField=priorityScore&sortDirection=desc&limit=1&cursor={c}"),
            Some(&t),
        )
        .await;
    assert_eq!(
        v["subjectStatuses"][0]["subject"]["did"],
        "did:plc:lowzaaaaaaaaaaaaaaaaaaaa"
    );
    let err = emit(
        &r,
        &t,
        &body(
            event("modEventPriorityScore", json!({"score": 101})),
            account(AUTHOR),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err), (400, "InvalidRequest".into()));
}

/// Sent by XRPC: strike totals, `accountStrike` on both
/// records, `minStrikeCount`, `withStrike`, and one `standingChanged` with
/// the crossing takedown; no server threshold action.
#[crate::testing::cairn_test]
async fn strikes_and_standing(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    crate::model::strikes::store_thresholds(
        &pool,
        &crate::model::strikes::Thresholds::parse("1:24,4:72,5:Infinity").unwrap(),
    )
    .await
    .unwrap();
    for (rkey, strikes) in [("a", 3), ("b", 2)] {
        let uri = format!("at://{AUTHOR}/app.bsky.feed.post/{rkey}");
        let v = json!({"$type": "app.bsky.feed.post", "text": rkey, "createdAt": "2026-01-01T00:00:00Z"});
        *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
        ok(
            &r,
            &m,
            &body(
                event(
                    "modEventTakedown",
                    json!({"strikeCount": strikes, "policies": ["spam"]}),
                ),
                record(&uri, &cid_of(&v)),
            ),
        )
        .await;
    }
    let (active, total): (i64, i64) = sqlx::query_as(
        "SELECT active_strike_count, total_strike_count FROM account_strike WHERE did = $1",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((active, total), (5, 5));
    let changes: Vec<Value> = sqlx::query_scalar(
        "SELECT target FROM inbox_notification WHERE reason = 'standingChanged' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["standing"], "atRisk");
    assert_eq!(changes[0]["previousStanding"], "good");
    // No account takedown was written by the server.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM moderation_event WHERE subject_record_path = ''"
        )
        .await,
        0
    );
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_STATUSES,
            "minStrikeCount=5",
            Some(&m),
        )
        .await;
    let statuses = v["subjectStatuses"].as_array().unwrap();
    assert_eq!(statuses.len(), 2);
    for s in statuses {
        assert_eq!(s["accountStrike"]["activeStrikeCount"], 5);
    }
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_EVENTS,
            &format!("subject={AUTHOR}&includeAllUserRecords=true&withStrike=false"),
            Some(&m),
        )
        .await;
    assert_eq!(
        v["events"].as_array().unwrap().len(),
        2,
        "only strike events"
    );
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_EVENTS,
            "policies=SP",
            Some(&m),
        )
        .await;
    assert_eq!(v["events"].as_array().unwrap().len(), 2, "case-insensitive");
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_EVENTS,
            "policies=s_am",
            Some(&m),
        )
        .await;
    assert!(v["events"].as_array().unwrap().is_empty(), "a literal _");
    let (_, v) = e
        .get(
            crate::xrpc::inbox::GET_ACCOUNT_STATUS,
            &format!("did={AUTHOR}"),
            Some(&m),
        )
        .await;
    assert_eq!(v["standing"], "atRisk");
}

/// A moderator mutes a reporter (0 hours = 24);
/// the reporter's next report is written flagged, changes no status, and
/// its ticket is muted; the inbox gets `reportingRestricted` and standing
/// changes; triage is 401 and a record subject 400; a non-member reporter
/// is muted with E1 down, whether they filed a report or not.
#[crate::testing::cairn_test]
async fn reporter_mute(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let m = e.member(MODERATOR, Role::Moderator).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let reporter = "did:plc:reporterzaaaaaaaaaaaaaaa";
    // The reporter files a report first (a moderator's report as them is
    // not possible; write the log row as createReport would).
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    let mut rep = Event::new(
        EventType::Report,
        crate::model::subject::Subject::account(AUTHOR).unwrap(),
        reporter,
    );
    rep.report_type = Some(SPAM.into());
    crate::model::events::write_event(&mut tx, &rep)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // Not a member, and E1 down: the report-log basis needs no E1 call.
    *r.intake.membership.member.lock().unwrap() = false;
    *r.intake.membership.fail.lock().unwrap() = true;
    let err = emit(
        &r,
        &t,
        &body(
            event("modEventMuteReporter", json!({"durationInHours": 0})),
            account(reporter),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err).0, 401, "moderator+");
    let err = emit(
        &r,
        &m,
        &body(
            event("modEventMuteReporter", json!({})),
            record(
                &format!("at://{reporter}/app.bsky.feed.post/1"),
                &cid_of(&json!({"$type": "app.bsky.feed.post", "n": 1})),
            ),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.body().message.as_deref(),
        Some("Subject must be a repo when muting reporter")
    );
    let out = ok(
        &r,
        &m,
        &body(
            event("modEventMuteReporter", json!({"durationInHours": 0})),
            account(reporter),
        ),
    )
    .await;
    // 0 is permanent: stored as 0, with Ozone's end.
    let muted_until = |did: &'static str| {
        let pool = &pool;
        async move {
            sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
                "SELECT mute_reporting_until FROM moderation_subject_status WHERE did = $1 AND record_path = ''",
            )
            .bind(did)
            .fetch_one(pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(out["event"]["durationInHours"], 0);
    assert_eq!(
        crate::xrpc::compat::time(muted_until(reporter).await),
        "9999-12-31T23:59:59.999Z"
    );
    // A non-member who filed no report is an account, a
    // public subject: muted all the same, with E1 down.
    // With no duration it lasts 24 hours, and says so.
    let before = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let never = "did:plc:neverzaaaaaaaaaaaaaaaaaa";
    let out = ok(
        &r,
        &m,
        &body(event("modEventMuteReporter", json!({})), account(never)),
    )
    .await;
    assert_eq!(out["event"]["durationInHours"], 24);
    let created = chrono::DateTime::parse_from_rfc3339(out["createdAt"].as_str().unwrap()).unwrap();
    assert_eq!(
        muted_until(never).await.timestamp_millis(),
        (created + chrono::TimeDelta::hours(24)).timestamp_millis()
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        before + 1
    );
    // The inbox: reportingRestricted and good -> warning.
    let reasons: Vec<(String, Value)> = sqlx::query_as(
        "SELECT reason, target FROM inbox_notification WHERE recipient_did = $1 ORDER BY id",
    )
    .bind(reporter)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert_eq!(reasons[0].1["actionType"], "reportingRestricted");
    assert_eq!(reasons[1].1["standing"], "warning");
    // onlyMuted lists the reporter's account (and the non-member muted
    // above).
    let (_, v) = e
        .get(
            crate::xrpc::moderation::QUERY_STATUSES,
            "onlyMuted=true",
            Some(&m),
        )
        .await;
    let muted = v["subjectStatuses"].as_array().unwrap();
    let mine = muted
        .iter()
        .find(|s| s["subject"]["did"] == reporter)
        .unwrap_or_else(|| panic!("{v}"));
    assert_eq!(mine["muteReportingUntil"], "9999-12-31T23:59:59.999Z");
    assert!(
        muted
            .iter()
            .any(|s| s["subject"]["did"] == "did:plc:neverzaaaaaaaaaaaaaaaaaa")
    );
    // The muted reporter's report: flagged, no status change.
    let state_before: (String, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT review_state, last_reported_at FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut tx = crate::db::OrderedTx::begin(&pool).await.unwrap();
    let w = crate::model::events::write_event(&mut tx, &rep)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let flagged: Option<bool> =
        sqlx::query_scalar("SELECT reporter_muted FROM moderation_event WHERE id = $1")
            .bind(w.event_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(flagged, Some(true));
    let state_after: (String, Option<chrono::DateTime<chrono::Utc>>) = sqlx::query_as(
        "SELECT review_state, last_reported_at FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(AUTHOR)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state_after, state_before);
    crate::model::reports::router::run_batch(&pool, SVC)
        .await
        .unwrap();
    let muted: bool = sqlx::query_scalar("SELECT is_muted FROM report WHERE event_id = $1")
        .bind(w.event_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(muted);
    let (_, v) = e
        .get(
            crate::xrpc::moderation::GET_EVENT,
            &format!("id={}", w.event_id),
            Some(&m),
        )
        .await;
    assert_eq!(v["event"]["isReporterMuted"], true);
    // Unmute: warning -> good.
    ok(
        &r,
        &m,
        &body(
            event("modEventUnmuteReporter", json!({})),
            account(reporter),
        ),
    )
    .await;
    let last: Value = sqlx::query_scalar(
        "SELECT target FROM inbox_notification WHERE recipient_did = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(reporter)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(last["standing"], "good");
}

/// The automatic tags: a report on a post with `langs: [en-US]`
/// and an image writes one service-DID tag event `[report:…, lang:en,
/// embed:image]`; a second report adds only its `report:` tag; removing
/// `lang:en` re-adds it in the same transaction; a post without `langs`
/// gets a detected `lang:` tag.
#[crate::testing::cairn_test]
async fn auto_tags(pool: PgPool) {
    let e = env(&pool).await;
    let r = route(e.state.clone(), &pool, Mode::Community, true);
    let t = e.member(TRIAGE, Role::Triage).await;
    let uri = pub_uri();
    let mut v = post_with_image(&blob(7));
    v["langs"] = json!(["en-US"]);
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    let cid = cid_of(&v);
    ok(
        &r,
        &t,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            record(&uri, &cid),
        ),
    )
    .await;
    let tags = |pool: PgPool| async move {
        sqlx::query_as::<_, (String, Vec<String>, Vec<String>)>(
            "SELECT created_by, added_tags, removed_tags FROM moderation_event
             WHERE action = 'modEventTag' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let rows = tags(pool.clone()).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, PUB, "the service DID");
    assert_eq!(
        rows[0].1,
        [
            crate::model::autotag::report_tag(SPAM),
            "lang:en".to_owned(),
            "embed:image".to_owned()
        ]
    );
    ok(
        &r,
        &t,
        &body(
            event(
                "modEventReport",
                json!({"reportType": "tools.ozone.report.defs#reasonViolenceThreats"}),
            ),
            record(&uri, &cid),
        ),
    )
    .await;
    let rows = tags(pool.clone()).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].1, ["report:violence-threats"]);
    ok(
        &r,
        &t,
        &body(tag(&[], &["lang:en"], None), record(&uri, &cid)),
    )
    .await;
    let rows = tags(pool.clone()).await;
    assert_eq!(
        rows.last().unwrap().1,
        ["lang:en"],
        "re-added by the tagger"
    );
    // A post without `langs` gets a detected `lang:`.
    let uri = format!("at://{AUTHOR}/app.bsky.feed.post/3kdetect");
    let v = json!({"$type": "app.bsky.feed.post",
                   "text": "Ceci est un message écrit entièrement en français pour le détecteur.",
                   "createdAt": "2026-01-01T00:00:00Z"});
    *r.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    ok(
        &r,
        &t,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            record(&uri, &cid_of(&v)),
        ),
    )
    .await;
    let rows = tags(pool.clone()).await;
    assert_eq!(
        rows.last().unwrap().1,
        [
            crate::model::autotag::report_tag(SPAM),
            "lang:fr".to_owned()
        ]
    );
}

/// In `kryphocron_only`, an account report's
/// author feed is asked of prism, which does not answer it (its `501`), then
/// of the fallback appview, before the transaction; the feed's languages
/// (a repost's included, each before its `-`) are tagged. With every appview
/// down the report commits with no `lang:` tag. A tagged account is not
/// fetched again; a refused request makes no feed call.
#[crate::testing::cairn_test]
async fn account_lang_from_the_author_feed(pool: PgPool) {
    let e = env(&pool).await;
    let mut r = route(e.state.clone(), &pool, Mode::KryphocronOnly, true);
    let prism = "https://prism.example/";
    {
        let h = Arc::get_mut(&mut r.intake).unwrap();
        let mut c = (*h.config).clone();
        c.hydration.appview_url = Some(crate::config::normalize_url(prism).unwrap());
        h.config = Arc::new(c);
    }
    let fallback = url::Url::parse(r.intake.config.hydration.fallback_appview_url.as_str())
        .unwrap()
        .to_string();
    *r.intake.appview.feeds.lock().unwrap() = vec![(
        fallback.clone(),
        vec![
            vec!["en-US".into()],
            Vec::new(),
            vec!["ja".into(), "en".into()],
        ],
    )];
    let m = e.member(MODERATOR, Role::Moderator).await;
    let calls = |r: &Route| r.intake.appview.feed_calls.lock().unwrap().clone();
    ok(
        &r,
        &m,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            account(AUTHOR),
        ),
    )
    .await;
    assert_eq!(
        calls(&r),
        [
            (prism.to_owned(), AUTHOR.to_owned()),
            (fallback.clone(), AUTHOR.to_owned())
        ],
        "prism first, then the fallback"
    );
    let added: Vec<Vec<String>> = sqlx::query_scalar(
        "SELECT added_tags FROM moderation_event WHERE action = 'modEventTag' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        added,
        [[
            crate::model::autotag::report_tag(SPAM),
            "lang:en".to_owned(),
            "lang:ja".to_owned()
        ]]
    );
    // Tagged now: the next event on the account fetches nothing.
    ok(
        &r,
        &m,
        &body(event("modEventComment", json!({})), account(AUTHOR)),
    )
    .await;
    assert_eq!(calls(&r).len(), 2);
    // A tag event removing a `lang:` tag fetches again (the other `lang:`
    // tag stays, so nothing is re-added, as in Ozone).
    ok(&r, &m, &body(tag(&[], &["lang:en"], None), account(AUTHOR))).await;
    assert_eq!(calls(&r).len(), 4);
    // Every appview down: the report commits with no `lang:` tag.
    r.intake.appview.feeds.lock().unwrap().clear();
    let other = "did:plc:otherauthorzaaaaaaaaaaaa";
    ok(
        &r,
        &m,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            account(other),
        ),
    )
    .await;
    assert_eq!(calls(&r).len(), 6);
    assert_eq!(
        tags_of(&pool, other).await,
        [crate::model::autotag::report_tag(SPAM)]
    );
    // A non-member's account is a public subject: its
    // report is taken, and its feed asked for.
    *r.intake.membership.member.lock().unwrap() = false;
    ok(
        &r,
        &m,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            account("did:plc:nonmemberzaaaaaaaaaaaaaa"),
        ),
    )
    .await;
    assert_eq!(calls(&r).len(), 8);
    // A refused request (a non-member's kryphocron post) sends nothing.
    let kryphocron = format!(
        "at://did:plc:nonmemberzaaaaaaaaaaaaaa/{}/3kp",
        crate::model::subject::POST_PRIVATE
    );
    let cid = crate::intake::tests::cid_of(&json!({"$type": crate::model::subject::POST_PRIVATE}));
    let err = emit(
        &r,
        &m,
        &body(
            event("modEventReport", json!({"reportType": SPAM})),
            record(&kryphocron, &cid),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(status_of(&err).0, 400);
    assert_eq!(calls(&r).len(), 8, "no feed call for a refused request");
}

/// With `[tags] language_tag_record_types` set, a record of another type
/// gets no `lang:` tag and keeps its other automatic tags; a record of a
/// listed type and an account are tagged as before; an excluded profile
/// costs no author-feed read.
#[crate::testing::cairn_test]
async fn language_tags_only_on_the_configured_types(pool: PgPool) {
    let e = env(&pool).await;
    let t = e.member(TRIAGE, Role::Triage).await;
    let with_types = |types: &[&str]| {
        let mut r = route(e.state.clone(), &pool, Mode::Community, true);
        let i = Arc::get_mut(&mut r.intake).unwrap();
        let mut c = (*i.config).clone();
        c.tags.language_tag_record_types =
            Some(crate::model::autotag::RecordTypes::parse(types.iter().copied()).unwrap());
        i.config = Arc::new(c);
        r
    };
    let mut v = post_with_image(&blob(7));
    v["langs"] = json!(["en-US"]);
    let cid = cid_of(&v);
    let report = event("modEventReport", json!({"reportType": SPAM}));
    let last = || async {
        sqlx::query_scalar::<_, Vec<String>>(
            "SELECT added_tags FROM moderation_event WHERE action = 'modEventTag'
             ORDER BY id DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let reported = crate::model::autotag::report_tag(SPAM);
    let uri = |rkey: &str| format!("at://{AUTHOR}/app.bsky.feed.post/{rkey}");

    let excluded = with_types(&["site.standard.document", "app.bsky.graph.*"]);
    *excluded.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    ok(
        &excluded,
        &t,
        &body(report.clone(), record(&uri("3kexcluded"), &cid)),
    )
    .await;
    assert_eq!(last().await, [reported.clone(), "embed:image".to_owned()]);
    let profile = crate::model::subject::Subject::record(&format!(
        "at://{AUTHOR}/app.bsky.actor.profile/self"
    ))
    .unwrap();
    let feeds = || excluded.intake.appview.feed_calls.lock().unwrap().len();
    let before = feeds();
    let feed = excluded
        .intake
        .prefetch_feed(crate::model::labeler::PRIMARY, &profile, false)
        .await
        .unwrap();
    assert_eq!((feed, feeds()), (None, before));
    let fallback = url::Url::parse(
        excluded
            .intake
            .config
            .hydration
            .fallback_appview_url
            .as_str(),
    )
    .unwrap()
    .to_string();
    *excluded.intake.appview.feeds.lock().unwrap() = vec![(fallback, vec![vec!["fr".into()]])];
    ok(&excluded, &t, &body(report.clone(), account(AUTHOR))).await;
    assert_eq!(last().await, [reported.clone(), "lang:fr".to_owned()]);

    let listed = with_types(&["app.bsky.*"]);
    *listed.intake.index.answer.lock().unwrap() = Some(e5_version(&v));
    ok(&listed, &t, &body(report, record(&uri("3klisted"), &cid))).await;
    assert_eq!(
        last().await,
        [reported, "lang:en".to_owned(), "embed:image".to_owned()]
    );
}
