//! Redaction over every report-layer view, `profile` from stored data
//! only, labels as the service's own, and the view fields.

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::{TestSubject, VersionFixture};
use crate::xrpc::compat_tests::{AUTHOR, label_event, needles, seed};
use crate::xrpc::tests::{Env, env};

const MOD: &str = "did:plc:modzaaaaaaaaaaaaaaaaaaaa";
const REPORTER: &str = "did:plc:reporterzaaaaaaaaaaaaaaa";

async fn queue(pool: &PgPool, name: &str) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO report_queue (name, subject_types, report_types, recommended_policies,
                                   recommended_labels, created_by, created_at, updated_at,
                                   enabled, description)
         VALUES ($1, '{record}', '{com.atproto.moderation.defs#reasonSpam}', '{}', '{spam}',
                 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', clock_timestamp(), clock_timestamp(), true, 'about')
         RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn report(pool: &PgPool, event_id: i64, s: &TestSubject, queue_id: i32) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO report (event_id, queue_id, queued_at, is_muted, status, report_type, did,
                             record_path, reporter_did, created_at, updated_at)
         SELECT $1, $2, CASE WHEN $2 > 0 THEN clock_timestamp() END, false, 'open',
                coalesce(report_type, 'com.atproto.moderation.defs#reasonSpam'),
                $3, $4, $5, created_at, clock_timestamp()
         FROM moderation_event WHERE id = $1
         RETURNING id",
    )
    .bind(event_id)
    .bind(queue_id)
    .bind(&s.did)
    .bind(&s.record_path)
    .bind(REPORTER)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn exec(pool: &PgPool, sql: &str, id: i64) {
    sqlx::query(sql).bind(id).execute(pool).await.unwrap();
}

async fn activity(pool: &PgPool, report_id: i64, kind: &str, meta: Option<Value>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO report_activity (report_id, activity_type, previous_status, internal_note,
                                      public_note, meta, is_automated, created_by, created_at)
         VALUES ($1, $2, 'open', 'internal words', 'public words', $3, false, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa',
                 clock_timestamp())
         RETURNING id",
    )
    .bind(report_id)
    .bind(kind)
    .bind(meta)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn assignment(pool: &PgPool, report_id: Option<i64>, queue_id: Option<i32>) -> AssignmentRow {
    sqlx::query_as(&format!(
        "INSERT INTO moderator_assignment (did, report_id, queue_id, start_at)
         VALUES ('did:plc:modzaaaaaaaaaaaaaaaaaaaa', $1, $2, clock_timestamp()) RETURNING {ASSIGNMENT_COLUMNS}"
    ))
    .bind(report_id)
    .bind(queue_id)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn activity_row(pool: &PgPool, id: i64) -> ActivityRow {
    sqlx::query_as(&format!(
        "SELECT {ACTIVITY_COLUMNS} FROM report_activity WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every view the report layer serves, for both kryphocron posts' reports.
async fn every_view(e: &Env, reports: &[i64], activities: &[i64], q: i32) -> Vec<Value> {
    let pool = &e.state.pool;
    let mut out = Vec::new();
    for id in reports {
        let r = report_by_id(pool, 1, *id).await.unwrap().unwrap();
        out.push(
            report_view(&e.state, Reader::Worker, &r, Some(Privacy::Shown))
                .await
                .unwrap(),
        );
        out.push(
            report_view(&e.state, Reader::Worker, &r, None)
                .await
                .unwrap(),
        );
    }
    for id in activities {
        let a = activity_row(pool, *id).await;
        out.push(
            activity_view(&e.state, Reader::Worker, &a, true)
                .await
                .unwrap(),
        );
    }
    let claim = assignment(pool, Some(reports[0]), Some(q)).await;
    out.push(report_assignment_view(pool, &claim).await.unwrap());
    let member = assignment(pool, None, Some(q)).await;
    out.push(queue_assignment_view(pool, &member).await.unwrap().unwrap());
    let row = queue_by_id(pool, q).await.unwrap().unwrap();
    out.push(queue_view(&row, QueueStats::Placeholder));
    out
}

#[crate::testing::cairn_test]
async fn no_report_view_carries_kryphocron_content(pool: PgPool) {
    let e = env(&pool).await;
    let s = seed(&pool).await;
    e.member(MOD, Role::Moderator).await;
    let text_uri = s.text.uri().unwrap();
    let cid: String = sqlx::query_scalar("SELECT cid FROM subject_snapshot WHERE uri = $1")
        .bind(&text_uri)
        .fetch_one(&pool)
        .await
        .unwrap();
    // A label on the kryphocron post: stored on the kryphocron twin.
    label_event(&e, &text_uri, Some(&cid), &["!hide"], &[]).await;
    let plc_before = e.plc.requests().len();

    let q = queue(&pool, "kryphocron posts").await;
    let text_report = report(&pool, s.events[0], &s.text, q).await;
    let encoded_report = report(&pool, s.events[1], &s.encoded, q).await;
    // The encoded post's report was actioned by the takedown.
    sqlx::query(
        "UPDATE report SET action_event_ids = ARRAY[$2::bigint], status = 'closed',
                closed_at = clock_timestamp(), assigned_to = 'did:plc:modzaaaaaaaaaaaaaaaaaaaa',
                assigned_at = clock_timestamp()
         WHERE id = $1",
    )
    .bind(encoded_report)
    .bind(s.events[3])
    .execute(&pool)
    .await
    .unwrap();
    let activities = [
        activity(&pool, text_report, "noteActivity", Some(json!({"k": "v"}))).await,
        activity(
            &pool,
            encoded_report,
            "unassignmentActivity",
            Some(json!({"nextStatus": "open", "unassignedFrom": MOD})),
        )
        .await,
    ];

    let views = every_view(&e, &[text_report, encoded_report], &activities, q).await;
    let needles = needles();
    for v in &views {
        let body = v.to_string();
        for n in &needles {
            assert!(!body.contains(n.as_str()), "a view carries {n}: {body}");
        }
    }

    // The redaction marker stands in; no blobs.
    let text_view = &views[0];
    let record = &text_view["subject"]["record"];
    assert_eq!(
        record["value"]["cairnRedacted"]["fields"],
        json!(["text", "facets"])
    );
    assert_eq!(record["blobs"], json!([]));
    let encoded_view = &views[2];
    assert_eq!(
        encoded_view["subject"]["record"]["value"]["cairnRedacted"]["fields"],
        json!(["encodedContent"])
    );
    // The linked takedown as a modEventView, on request only.
    assert_eq!(encoded_view["actions"][0]["id"], s.events[3]);
    assert!(views[3].get("actions").is_none());
    // Kryphocron labels show as the service's own, unsigned.
    let labels = record["labels"].as_array().unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0]["val"], "!hide");
    assert_eq!(labels[0]["src"], "did:web:mod.example");
    assert!(labels[0].get("sig").is_none());
    // The status from the queryStatuses builder.
    assert_eq!(
        text_view["subject"]["status"]["reviewState"],
        "tools.ozone.moderation.defs#reviewOpen"
    );
    // Positive control: the grep sees what is allowed through.
    let all: String = views.iter().map(Value::to_string).collect();
    assert!(all.contains("internal words") && all.contains("encodedContentCodec"));

    // No source call: the author's DID document is stored, so not even a
    // resolution; the only PLC reads are for the reporter, whose document
    // cairn does not keep (as getRepo resolves it).
    let after = e.plc.requests();
    assert!(
        after[plc_before..]
            .iter()
            .all(|r| r.path.contains(REPORTER)),
        "{:?}",
        after[plc_before..]
            .iter()
            .map(|r| r.path.clone())
            .collect::<Vec<_>>()
    );
}

#[crate::testing::cairn_test]
async fn profile_exactly_for_dids_with_a_stored_account_snapshot(pool: PgPool) {
    let e = env(&pool).await;
    let s = seed(&pool).await;
    let q = queue(&pool, "q").await;
    let id = report(&pool, s.events[2], &s.public, q).await;
    let r = report_by_id(&pool, 1, id).await.unwrap().unwrap();

    // The author has a stored DID document, no profile record yet.
    let v = report_view(&e.state, Reader::Worker, &r, None)
        .await
        .unwrap();
    assert_eq!(
        v["subject"]["profile"],
        json!({"$type": "app.bsky.actor.defs#profileViewDetailed", "did": AUTHOR, "handle": "author.example"})
    );
    // The reporter has none: no profile.
    assert!(v["reporter"].get("profile").is_none(), "{}", v["reporter"]);
    assert_eq!(v["reporter"]["type"], "account");
    assert_eq!(v["reporter"]["subject"], REPORTER);

    // A stored profile record adds its display name and description only.
    let profile = TestSubject::record(AUTHOR, "app.bsky.actor.profile", "self");
    let block = crate::model::record::encode_block(
        &crate::model::record::value_from_json(&json!({
            "$type": "app.bsky.actor.profile",
            "displayName": "Author Name",
            "description": "about me",
        }))
        .unwrap(),
    )
    .unwrap();
    let cid = crate::model::cid::RecordCid::of_block(&block).canonical();
    VersionFixture::new(&profile, &cid)
        .value(block)
        .from_pds()
        .insert(&pool)
        .await;
    let v = report_view(&e.state, Reader::Worker, &r, None)
        .await
        .unwrap();
    assert_eq!(v["subject"]["profile"]["displayName"], "Author Name");
    assert_eq!(v["subject"]["profile"]["description"], "about me");
    assert!(v["subject"]["profile"].get("avatar").is_none());

    // The reporter's DID document stored: a profile with the handle.
    sqlx::query(
        "INSERT INTO stored_did_document (did, document, handle, resolved_at)
         VALUES ($1, '{}', NULL, clock_timestamp())",
    )
    .bind(REPORTER)
    .execute(&pool)
    .await
    .unwrap();
    let v = report_view(&e.state, Reader::Worker, &r, None)
        .await
        .unwrap();
    assert_eq!(v["reporter"]["profile"]["handle"], "handle.invalid");
    assert!(v["reporter"]["repo"].is_object());
}

#[crate::testing::cairn_test]
async fn report_view_fields(pool: PgPool) {
    let e = env(&pool).await;
    let s = seed(&pool).await;
    e.member(MOD, Role::Moderator).await;
    let q = queue(&pool, "q").await;
    let id = report(&pool, s.events[2], &s.public, q).await;
    let r = report_by_id(&pool, 1, id).await.unwrap().unwrap();
    let v = report_view(&e.state, Reader::Worker, &r, Some(Privacy::Shown))
        .await
        .unwrap();
    assert_eq!(v["id"], id);
    assert_eq!(v["eventId"], s.events[2]);
    assert_eq!(v["status"], "open");
    assert_eq!(v["reportType"], "com.atproto.moderation.defs#reasonSpam");
    assert_eq!(v["reportedBy"], REPORTER);
    assert_eq!(v["subject"]["type"], "record");
    assert_eq!(v["subject"]["subject"], s.public.uri().unwrap());
    assert_eq!(v["isMuted"], false);
    assert_eq!(v["isAutomated"], false);
    assert_eq!(v["queue"]["id"], q);
    assert_eq!(v["queue"]["stats"]["pendingCount"], 0);
    assert!(v["queuedAt"].is_string());
    for absent in [
        "priorityLevel",
        "priorityScore",
        "priorityTargetMinutes",
        "resolutionTimeSec",
        "priorityTargetMet",
        "assignment",
        "actions",
        "actionEventIds",
        "actionNote",
    ] {
        assert!(v.get(absent).is_none(), "{absent}: {v}");
    }

    // Closed 90 s after creation with a 1-minute target; assigned; the
    // queue deleted (still shown).
    exec(
        &pool,
        "UPDATE report SET status = 'closed', closed_at = created_at + interval '90.5 seconds',
                priority_target_minutes = 1, priority_level = 'high', priority_score = 7,
                assigned_to = 'did:plc:modzaaaaaaaaaaaaaaaaaaaa', assigned_at = created_at, action_note = 'thanks',
                action_event_ids = '{}'
         WHERE id = $1",
        id,
    )
    .await;
    exec(
        &pool,
        "UPDATE report_queue SET deleted_at = clock_timestamp() WHERE id = $1::int",
        i64::from(q),
    )
    .await;
    let r = report_by_id(&pool, 1, id).await.unwrap().unwrap();
    let v = report_view(&e.state, Reader::Worker, &r, Some(Privacy::Shown))
        .await
        .unwrap();
    assert_eq!(v["resolutionTimeSec"], 90);
    assert_eq!(v["priorityTargetMet"], false);
    assert_eq!(v["priorityLevel"], "high");
    assert_eq!(v["priorityScore"], 7);
    assert_eq!(v["actionNote"], "thanks");
    assert_eq!(v["actionEventIds"], json!([]));
    assert!(v.get("actions").is_none(), "no linked events: no actions");
    assert_eq!(v["assignment"]["did"], MOD);
    assert_eq!(v["assignment"]["moderator"]["did"], MOD);
    assert!(v["queue"]["deletedAt"].is_string());
}

#[test]
fn resolution_as_ozone_computes_it() {
    let c = DateTime::from_timestamp(1_000, 0).unwrap();
    let t = |s: i64| Some(c + chrono::TimeDelta::milliseconds(s));
    assert_eq!(resolution(c, None, Some(5)), (None, None));
    assert_eq!(resolution(c, t(-1), Some(5)), (None, None));
    assert_eq!(resolution(c, t(59_999), None), (Some(59), None));
    assert_eq!(resolution(c, t(60_000), Some(1)), (Some(60), Some(true)));
    assert_eq!(resolution(c, t(60_001), Some(1)), (Some(60), Some(false)));
}

#[test]
fn activity_objects() {
    assert_eq!(
        activity_object("noteActivity", None, Some(&json!({"nextStatus": "x"}))),
        json!({"$type": "tools.ozone.report.defs#noteActivity"})
    );
    assert_eq!(
        activity_object("closeActivity", Some("open"), None),
        json!({"$type": "tools.ozone.report.defs#closeActivity", "previousStatus": "open"})
    );
    assert_eq!(
        activity_object(
            "unassignmentActivity",
            Some("assigned"),
            Some(&json!({"nextStatus": "queued"}))
        ),
        json!({
            "$type": "tools.ozone.report.defs#unassignmentActivity",
            "previousStatus": "assigned",
            "nextStatus": "queued"
        })
    );
    assert_eq!(
        activity_object(
            "unassignmentActivity",
            None,
            Some(&json!({"nextStatus": 3}))
        ),
        json!({"$type": "tools.ozone.report.defs#unassignmentActivity"})
    );
}

#[test]
fn queue_view_stats_and_optional_fields() {
    let t = DateTime::from_timestamp(1_000, 0).unwrap();
    let mut q = QueueRow {
        id: 3,
        name: "n".into(),
        subject_types: vec!["record".into()],
        collection: None,
        report_types: vec!["r".into()],
        reporter_tags: vec![],
        account_tags: vec![],
        description: None,
        recommended_policies: vec![],
        recommended_labels: vec![],
        created_by: MOD.into(),
        created_at: t,
        updated_at: t,
        enabled: true,
        strict_access: false,
        deleted_at: None,
    };
    let v = queue_view(&q, QueueStats::Empty);
    assert_eq!(v["stats"], json!({}));
    for absent in ["collection", "description", "deletedAt"] {
        assert!(v.get(absent).is_none());
    }
    q.collection = Some("app.bsky.feed.post".into());
    q.deleted_at = Some(t);
    let v = queue_view(&q, QueueStats::Placeholder);
    assert_eq!(
        v["stats"],
        json!({"pendingCount": 0, "actionedCount": 0, "escalatedCount": 0, "inboundCount": 0, "actionRate": 0})
    );
    assert_eq!(v["collection"], "app.bsky.feed.post");
    assert_eq!(v["deletedAt"], "1970-01-01T00:16:40.000Z");
}
