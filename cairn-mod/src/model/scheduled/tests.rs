//! The scheduled-action model (and the scheduler's row steps).

use serde_json::{Value, json};
use sqlx::PgPool;

use super::*;
use crate::db::LockOrderError;

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const MOD: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";

fn raw(v: Value) -> RawAction {
    serde_json::from_value(v).unwrap()
}

fn takedown(fields: Value) -> Result<TakedownAction, XrpcError> {
    let mut v = fields;
    v["$type"] = TAKEDOWN_TYPE.into();
    TakedownAction::parse(&raw(v), None)
}

fn msg(e: &XrpcError) -> String {
    e.body().message.clone().unwrap_or_default().into_owned()
}

/// A 0 and an absent duration give no key; unknown keys are
/// dropped; an empty comment is kept; `$type` is always the takedown's.
#[test]
fn event_data_keys() {
    for d in [json!({"durationInHours": 0}), json!({})] {
        let a = takedown(d).unwrap();
        assert_eq!(a.duration_in_hours, None);
        assert!(a.event_data().get("durationInHours").is_none());
    }
    let a = takedown(json!({"durationInHours": 1, "comment": "", "foo": "bar", "x": [1]})).unwrap();
    let d = a.event_data();
    assert_eq!(d["durationInHours"], 1);
    assert_eq!(d["comment"], "");
    assert_eq!(d["$type"], TAKEDOWN_TYPE);
    assert!(d.get("foo").is_none() && d.get("x").is_none());
    let keys: Vec<&String> = d.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 3, "{keys:?}");
}

#[test]
fn the_type_must_be_exactly_the_takedown() {
    for t in [
        "#foo",
        "com.example#takedown",
        "tools.ozone.moderation.scheduleAction#suspend",
        "",
    ] {
        let e = TakedownAction::parse(&raw(json!({"$type": t})), None).unwrap_err();
        assert_eq!(msg(&e), "Invalid scheduled action type", "{t}");
    }
    assert!(TakedownAction::parse(&raw(json!({})), None).is_err());
}

/// The takedown's bounds, as an `emitEvent` takedown's (±1,000,000, 2000 bytes,
/// U+0000), the email strings' U+0000, the duration's sign, and the 64 KiB
/// bound on the built object.
#[test]
fn field_bounds() {
    for bad in [
        json!({"strikeCount": 1_000_001}),
        json!({"strikeCount": -1_000_001}),
        json!({"strikeCount": 5_000_000_000_i64}),
        json!({"policies": ["a", "b", "c", "d", "e", "f"]}),
        json!({"policies": ["x".repeat(2001)]}),
        json!({"policies": ["a\u{0}"]}),
        json!({"severityLevel": "s\u{0}"}),
        json!({"emailSubject": "s\u{0}"}),
        json!({"emailContent": "c\u{0}"}),
        json!({"comment": "c\u{0}"}),
        json!({"durationInHours": -1}),
        json!({"strikeExpiresAt": "tomorrow"}),
    ] {
        let e = takedown(bad.clone()).unwrap_err();
        assert_eq!(e.status().as_u16(), 400, "{bad}");
    }
    assert!(takedown(json!({"strikeCount": 1_000_000, "policies": ["x".repeat(2000)]})).is_ok());
    assert!(takedown(json!({"strikeCount": -1_000_000})).is_ok());
    // 64 KiB: just under passes, over is refused.
    assert!(takedown(json!({"comment": "c".repeat(60 * 1024)})).is_ok());
    let e = takedown(json!({"comment": "c".repeat(64 * 1024)})).unwrap_err();
    assert!(msg(&e).contains("64 KiB"), "{}", msg(&e));
}

/// Incoming times are truncated to whole milliseconds.
#[test]
fn times_are_truncated_to_milliseconds() {
    let a = takedown(json!({"strikeExpiresAt": "2030-01-01T00:00:00.123456Z"})).unwrap();
    assert_eq!(
        a.strike_expires_at.unwrap().to_rfc3339(),
        "2030-01-01T00:00:00.123+00:00"
    );
    let s = Scheduling::parse(&RawScheduling {
        execute_at: Some("2030-01-01T00:00:00.999999Z".into()),
        ..RawScheduling::default()
    })
    .unwrap();
    assert_eq!(
        s.given.execute_at.unwrap().timestamp_micros() % 1000,
        0,
        "microseconds dropped"
    );
    let e = Scheduling::parse(&RawScheduling::default()).unwrap_err();
    assert_eq!(msg(&e), "Must specify an execution schedule");
}

/// `executeAt` wins and leaves no window; a window is randomized; the
/// logged times are the ones given.
#[test]
fn the_rows_columns() {
    let at = "2030-01-01T00:00:00Z";
    let s = Scheduling::parse(&RawScheduling {
        execute_at: Some(at.into()),
        execute_after: Some(at.into()),
        execute_until: Some(at.into()),
    })
    .unwrap();
    let (t, random) = s.row();
    assert!(!random && t.execute_after.is_none() && t.execute_until.is_none());
    assert!(s.given.execute_after.is_some(), "logged as given");
    let w = Scheduling::parse(&RawScheduling {
        execute_after: Some(at.into()),
        ..RawScheduling::default()
    })
    .unwrap();
    let (t, random) = w.row();
    assert!(random && t.execute_at.is_none() && t.execute_after.is_some());
}

/// `modTool` is stored as canonical DAG-CBOR, `event_data.modTool` its JSON
/// decoding, and the fire's event carries the same bytes.
#[test]
fn mod_tool_bytes_and_json() {
    let tool = json!({"name": "ozone-ui/workspace", "meta": {"batchId": "1-x", "batchSize": 2}});
    let a = TakedownAction::parse(
        &raw(json!({"$type": TAKEDOWN_TYPE, "comment": "why"})),
        Some(&tool),
    )
    .unwrap();
    let (bytes, j) = a.mod_tool.clone().unwrap();
    assert_eq!(mod_tool::decode(&bytes).unwrap(), tool);
    assert_eq!(j, tool);
    assert_eq!(a.event_data()["modTool"], tool);
    let back = TakedownAction::from_event_data(&a.event_data(), Some(bytes.clone()));
    let ev = back.takedown_event(Subject::account(DID).unwrap(), MOD);
    assert_eq!(ev.mod_tool, Some(bytes));
    assert_eq!(ev.comment.as_deref(), Some("[SCHEDULED_ACTION] why"));
    assert!(ev.target_services.is_none());
}

/// The fire: the comment's default for an absent or empty one; the
/// stored fields pass through; a stored 0 duration is permanent.
#[test]
fn the_fired_event() {
    for c in [json!({}), json!({"comment": ""})] {
        let a = takedown(c).unwrap();
        let ev = a.takedown_event(Subject::account(DID).unwrap(), MOD);
        assert_eq!(
            ev.comment.as_deref(),
            Some("[SCHEDULED_ACTION] Scheduled takedown executed")
        );
        assert_eq!(ev.duration_in_hours, None);
    }
    let a = takedown(json!({
        "durationInHours": 3, "acknowledgeAccountSubjects": true, "policies": ["p"],
        "severityLevel": "sev-1", "strikeCount": 2, "strikeExpiresAt": "2030-01-01T00:00:00Z",
    }))
    .unwrap();
    let back = TakedownAction::from_event_data(&a.event_data(), None);
    assert_eq!(back, a);
    let ev = back.takedown_event(Subject::account(DID).unwrap(), MOD);
    assert_eq!(
        (ev.duration_in_hours, ev.acknowledge_account_subjects),
        (Some(3), true)
    );
    assert_eq!(ev.policies, ["p"]);
    assert_eq!(ev.strike_count, Some(2));
    assert_eq!(ev.created_by, MOD);
    let from_zero = TakedownAction::from_event_data(&json!({"durationInHours": 0}), None);
    assert_eq!(from_zero.duration_in_hours, None);
}

#[test]
fn email_needs_both_fields_non_empty() {
    let e = |s: Option<&str>, c: Option<&str>| {
        takedown(json!({"emailSubject": s, "emailContent": c}))
            .unwrap()
            .has_email()
    };
    assert!(e(Some("s"), Some("c")));
    assert!(!e(Some(""), Some("c")));
    assert!(!e(Some("s"), None));
}

/// The view omits unset optional fields; times at millisecond precision.
#[test]
fn the_view() {
    let t = chrono::DateTime::from_timestamp_micros(1_900_000_000_123_456).unwrap();
    let r = Row {
        id: 7,
        action: "takedown".into(),
        event_data: Some(json!({"$type": TAKEDOWN_TYPE})),
        mod_tool: None,
        did: DID.into(),
        execute_at: Some(t),
        execute_after: None,
        execute_until: None,
        randomize_execution: false,
        created_by: MOD.into(),
        created_at: t,
        updated_at: t,
        status: "pending".into(),
        last_executed_at: None,
        last_failure_reason: None,
        execution_event_id: None,
        labeler_id: 1,
        report_event_id: None,
    };
    let v = view(&r, crate::auth::privacy::Privacy::Shown);
    assert_eq!(v["executeAt"], "2030-03-17T17:46:40.123Z");
    for k in [
        "executeAfter",
        "executeUntil",
        "lastExecutedAt",
        "lastFailureReason",
        "executionEventId",
    ] {
        assert!(v.get(k).is_none(), "{k}");
    }
    assert_eq!(v["randomizeExecution"], false);
}

#[test]
fn list_query_checks() {
    let p = |v: Value| ListQuery::parse(&serde_json::from_value(v).unwrap());
    assert_eq!(
        msg(&p(json!({"statuses": ["pending", "nope"]})).unwrap_err()),
        "Invalid scheduled action status"
    );
    assert!(p(json!({"statuses": []})).is_err());
    for c in ["12abc", "-1", "", "1.5"] {
        assert!(
            p(json!({"statuses": ["pending"], "cursor": c})).is_err(),
            "{c}"
        );
    }
    assert_eq!(
        p(json!({"statuses": ["pending"], "cursor": "12"}))
            .unwrap()
            .cursor,
        Some(12)
    );
    assert!(p(json!({"statuses": ["pending"], "limit": 0})).is_err());
    assert!(p(json!({"statuses": ["pending"], "limit": 101})).is_err());
    assert_eq!(p(json!({"statuses": ["failed"]})).unwrap().limit, 50);
}

async fn insert(pool: &PgPool, did: &str, status: &str, at: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO scheduled_action (action, did, execute_at, created_by, created_at, updated_at,
                                       status)
         VALUES ('takedown', $1, $2::timestamptz, $3, clock_timestamp(), clock_timestamp(), $4)
         RETURNING id",
    )
    .bind(did)
    .bind(at)
    .bind(MOD)
    .bind(status)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// A new event's derived `modTool` columns are written by its insert
/// with Ozone's `->>` (a string, an integer's text, an object's jsonb text,
/// none for a JSON null); they are not chained.
#[crate::testing::cairn_test]
async fn derived_mod_tool_columns_at_insert(pool: PgPool) {
    let cases = [
        (
            json!({"name": "t", "meta": {"batchId": "abc"}}),
            Some("abc"),
        ),
        (json!({"name": "t", "meta": {"batchId": 5}}), Some("5")),
        (
            json!({"name": "t", "meta": {"batchId": true}}),
            Some("true"),
        ),
        (json!({"name": "t", "meta": {"batchId": null}}), None),
        (
            json!({"name": "t", "meta": {"batchId": {"a": 1}}}),
            Some("{\"a\": 1}"),
        ),
        (json!({"name": "t"}), None),
    ];
    for (v, want) in cases {
        let mut ev = Event::new(EventType::Comment, Subject::account(DID).unwrap(), MOD);
        ev.mod_tool = Some(mod_tool::parse(&v).unwrap().into_bytes());
        let mut tx = OrderedTx::begin(&pool).await.unwrap();
        let w = write_event(&mut tx, &ev).await.unwrap();
        tx.commit().await.unwrap();
        let (name, batch): (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT mod_tool_name, mod_tool_batch_id FROM moderation_event WHERE id = $1",
        )
        .bind(w.event_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(name.as_deref(), Some("t"));
        assert_eq!(batch.as_deref(), want, "{v}");
    }
    let plain = Event::new(EventType::Comment, Subject::account(DID).unwrap(), MOD);
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    write_event(&mut tx, &plain).await.unwrap();
    tx.commit().await.unwrap();
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    sqlx::query("UPDATE moderation_event SET mod_tool_batch_id = 'x', mod_tool_name = 'y'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        crate::db::audit::verify(&pool).await.unwrap().is_clean(),
        "the derived columns are not chained"
    );
}

/// The two event types fold as nothing (a new row gets
/// `none`, an existing row keeps its state and its pending appeal), write
/// their times for `scheduleTakedownEvent` only, notify no one, and are
/// served by `queryEvents types`.
#[crate::testing::cairn_test]
async fn the_two_event_types_fold_as_nothing(pool: PgPool) {
    use crate::model::events::{ReviewState, ScheduleTimes};
    let account = Subject::account(DID).unwrap();
    let at = chrono::DateTime::from_timestamp_millis(1_900_000_000_123).unwrap();
    let mut ev = Event::new(EventType::ScheduleTakedown, account.clone(), MOD);
    ev.schedule = ScheduleTimes {
        execute_at: Some(at),
        execute_after: None,
        execute_until: Some(at),
    };
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let w = write_event(&mut tx, &ev).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(w.status.review_state, ReviewState::None);
    assert!(!w.notified);
    // An appeal pending on the account stays pending through both.
    let mut appeal = Event::new(EventType::Report, account.clone(), DID);
    appeal.report_type = Some("tools.ozone.report.defs#reasonAppeal".into());
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    write_event(&mut tx, &appeal).await.unwrap();
    tx.commit().await.unwrap();
    let notified_before = count_notifications(&pool).await;
    for kind in [
        EventType::ScheduleTakedown,
        EventType::CancelScheduledTakedown,
    ] {
        let mut e = Event::new(kind, account.clone(), MOD);
        // A cancel's times are never stored.
        e.schedule.execute_at = Some(at);
        let mut tx = OrderedTx::begin(&pool).await.unwrap();
        let w = write_event(&mut tx, &e).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(w.status.review_state, ReviewState::Escalated, "{kind:?}");
        assert_eq!(w.status.appealed, Some(true), "{kind:?}");
        assert!(!w.status.takendown);
    }
    let stored: Vec<(String, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT action, execute_at FROM moderation_event ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(stored[0].1, Some(at));
    assert_eq!(stored[3].0, "cancelScheduledTakedownEvent");
    assert_eq!(stored[3].1, None);
    let p = crate::xrpc::moderation::Params::parse(Some(
        "types=tools.ozone.moderation.defs%23scheduleTakedownEvent",
    ));
    let (rows, _) = crate::xrpc::moderation::query_event_rows(&pool, 1, &p)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        count_notifications(&pool).await,
        notified_before,
        "neither type is public"
    );
}

async fn count_notifications(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM inbox_notification")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// One pending row per (did, takedown); another after it executed.
#[crate::testing::cairn_test]
async fn one_pending_row_per_subject(pool: PgPool) {
    let first = insert(&pool, DID, "pending", "2030-01-01T00:00:00Z").await;
    let dup = sqlx::query(
        "INSERT INTO scheduled_action (action, did, created_by, created_at, updated_at)
         VALUES ('takedown', $1, $2, clock_timestamp(), clock_timestamp())",
    )
    .bind(DID)
    .bind(MOD)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        dup.as_database_error().and_then(|d| d.constraint()),
        Some("scheduled_action_unique_pending_subject")
    );
    sqlx::query("UPDATE scheduled_action SET status = 'executed' WHERE id = $1")
        .bind(first)
        .execute(&pool)
        .await
        .unwrap();
    insert(&pool, DID, "pending", "2030-01-01T00:00:00Z").await;
    // The CHECKs.
    for (col, v) in [("status", "done"), ("action", "suspend")] {
        let e = sqlx::query(&format!("UPDATE scheduled_action SET {col} = $1"))
            .bind(v)
            .execute(&pool)
            .await;
        assert!(e.is_err(), "{col} = {v}");
    }
}

/// The lock step sits after the chain-tip lock and before any
/// outbox row, and before the clock.
#[crate::testing::cairn_test]
async fn the_lock_step(pool: PgPool) {
    // Before the chain tip: the chain tip is then out of order.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_pending_scheduled(1, DID).await.unwrap();
    assert!(matches!(
        tx.lock_chain_tip().await,
        Err(TxError::Order(LockOrderError::OutOfOrder { .. }))
    ));
    drop(tx);
    // After the chain tip, then an outbox row: allowed.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    tx.lock_pending_scheduled(1, DID).await.unwrap();
    tx.outbox_row(&crate::db::OutboxKey::Account).unwrap();
    // After an outbox row: refused.
    assert!(matches!(
        tx.lock_scheduled_action(1).await,
        Err(TxError::Order(LockOrderError::OutOfOrder { .. }))
    ));
    drop(tx);
    // After the clock: refused.
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    tx.db_now().await.unwrap();
    assert!(matches!(
        tx.lock_scheduled_action(1).await,
        Err(TxError::Order(LockOrderError::AfterClock(_)))
    ));
}

/// The list predicates on exact, window and open-window rows; paging ends
/// with one extra empty page.
#[crate::testing::cairn_test]
async fn list_predicates_and_paging(pool: PgPool) {
    let exact = insert(
        &pool,
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "pending",
        "2030-01-10T00:00:00Z",
    )
    .await;
    let window: i64 = sqlx::query_scalar(
        "INSERT INTO scheduled_action (action, did, execute_after, execute_until,
                                       randomize_execution, created_by, created_at, updated_at)
         VALUES ('takedown', 'did:plc:bzaaaaaaaaaaaaaaaaaaaaaa', '2030-01-05T00:00:00Z', '2030-01-20T00:00:00Z', true,
                 $1, clock_timestamp(), clock_timestamp()) RETURNING id",
    )
    .bind(MOD)
    .fetch_one(&pool)
    .await
    .unwrap();
    let open: i64 = sqlx::query_scalar(
        "INSERT INTO scheduled_action (action, did, execute_after, randomize_execution,
                                       created_by, created_at, updated_at)
         VALUES ('takedown', 'did:plc:czaaaaaaaaaaaaaaaaaaaaaa', '2030-01-15T00:00:00Z', true,
                 $1, clock_timestamp(), clock_timestamp()) RETURNING id",
    )
    .bind(MOD)
    .fetch_one(&pool)
    .await
    .unwrap();
    let ids = |q: ListQuery| {
        let pool = pool.clone();
        async move {
            list(&pool, 1, &q)
                .await
                .unwrap()
                .0
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>()
        }
    };
    let t = |s: &str| Some(chrono::DateTime::parse_from_rfc3339(s).unwrap().to_utc());
    let base = ListQuery {
        statuses: vec!["pending".into()],
        limit: 50,
        ..ListQuery::default()
    };
    assert_eq!(ids(base.clone()).await, [open, window, exact]);
    // startsAfter: execute_at >= t OR execute_after >= t.
    let q = ListQuery {
        starts_after: t("2030-01-08T00:00:00Z"),
        ..base.clone()
    };
    assert_eq!(ids(q).await, [open, exact]);
    // endsBefore: execute_at <= t OR execute_until <= t OR (open and
    // execute_after <= t).
    let q = ListQuery {
        ends_before: t("2030-01-16T00:00:00Z"),
        ..base.clone()
    };
    assert_eq!(ids(q).await, [open, exact]);
    let q = ListQuery {
        ends_before: t("2030-01-20T00:00:00Z"),
        ..base.clone()
    };
    assert_eq!(ids(q).await, [open, window, exact]);
    let q = ListQuery {
        subjects: vec!["did:plc:bzaaaaaaaaaaaaaaaaaaaaaa".into()],
        ..base.clone()
    };
    assert_eq!(ids(q).await, [window]);
    let q = ListQuery {
        statuses: vec!["failed".into()],
        ..base.clone()
    };
    assert!(ids(q).await.is_empty());
    // Paging: two pages of 2 and 1, then an empty one with no cursor.
    let mut q = ListQuery {
        limit: 2,
        ..base.clone()
    };
    let (p1, c1) = list(&pool, 1, &q).await.unwrap();
    assert_eq!(p1.len(), 2);
    q.cursor = c1.map(|c| c.parse().unwrap());
    let (p2, c2) = list(&pool, 1, &q).await.unwrap();
    assert_eq!(p2.len(), 1);
    assert_eq!(c2.as_deref(), Some(exact.to_string().as_str()), "Q7");
    q.cursor = c2.map(|c| c.parse().unwrap());
    let (p3, c3) = list(&pool, 1, &q).await.unwrap();
    assert!(p3.is_empty() && c3.is_none());
}

/// Each labeler lists, finds and locks only its own rows;
/// a pending row in one labeler does not block the same DID in another.
#[crate::testing::cairn_test]
async fn each_labeler_sees_only_its_own_scheduled_actions(pool: PgPool) {
    let l2 = crate::testing::labelers::second_moderation_labeler(&pool).await;
    let mine = insert(&pool, DID, "pending", "2030-01-10T00:00:00Z").await;
    let theirs: i64 = sqlx::query_scalar(
        "INSERT INTO scheduled_action (action, did, execute_at, created_by, created_at, updated_at,
                                       status, labeler_id)
         VALUES ('takedown', $1, '2030-01-11T00:00:00Z', $2, clock_timestamp(),
                 clock_timestamp(), 'pending', $3)
         RETURNING id",
    )
    .bind(DID)
    .bind(MOD)
    .bind(l2)
    .fetch_one(&pool)
    .await
    .unwrap();
    let q = ListQuery {
        statuses: vec!["pending".into()],
        limit: 50,
        ..ListQuery::default()
    };
    let ids = |l| {
        let (pool, q) = (pool.clone(), q.clone());
        async move {
            list(&pool, l, &q)
                .await
                .unwrap()
                .0
                .iter()
                .map(|r| (r.id, r.labeler_id))
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(ids(1).await, [(mine, 1)]);
    assert_eq!(ids(l2).await, [(theirs, l2)]);
    assert_eq!(pending_for(&pool, 1, DID).await.unwrap().unwrap().id, mine);
    assert_eq!(
        pending_for(&pool, l2, DID).await.unwrap().unwrap().id,
        theirs
    );
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    assert_eq!(tx.lock_pending_scheduled(l2, DID).await.unwrap(), [theirs]);
}

/// The failure mark never overwrites a settled row; its stamps are
/// the database clock.
#[crate::testing::cairn_test]
async fn the_failure_mark(pool: PgPool) {
    let id = insert(&pool, DID, "pending", "2020-01-01T00:00:00Z").await;
    assert!(mark_failed(&pool, id, "why").await.unwrap());
    let (status, reason, last, updated): (
        String,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as(
        "SELECT status, last_failure_reason, last_executed_at, updated_at
         FROM scheduled_action WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (status.as_str(), reason.as_deref()),
        ("failed", Some("why"))
    );
    assert_eq!(last, Some(updated));
    for settled in ["executed", "cancelled"] {
        let other = insert(
            &pool,
            "did:plc:otherzaaaaaaaaaaaaaaaaaa",
            settled,
            "2020-01-01T00:00:00Z",
        )
        .await;
        assert!(!mark_failed(&pool, other, "x").await.unwrap(), "{settled}");
        let s: String = sqlx::query_scalar("SELECT status FROM scheduled_action WHERE id = $1")
            .bind(other)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(s, settled);
    }
}

/// A cancel of a never-seen DID creates no `tracked_account` row;
/// a cancel writes the event and the tag removal and cancels every pending
/// row; nothing pending is `NoPendingActions` with nothing written.
#[crate::testing::cairn_test]
async fn cancel_rows_and_events(pool: PgPool) {
    let out = cancel(
        &pool,
        1,
        MOD,
        &["did:plc:neverzaaaaaaaaaaaaaaaaaa".to_owned()],
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        out.failed[0].error_code.as_deref(),
        Some("NoPendingActions")
    );
    assert_eq!(out.failed[0].error, NOTHING_PENDING);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM tracked_account")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);

    sqlx::query("INSERT INTO tracked_account (did) VALUES ($1)")
        .bind(DID)
        .execute(&pool)
        .await
        .unwrap();
    let id = insert(&pool, DID, "pending", "2030-01-01T00:00:00Z").await;
    let out = cancel(&pool, 1, MOD, &[DID.to_owned()], Some("restore"))
        .await
        .unwrap();
    assert_eq!(out.succeeded, [DID]);
    let status: String = sqlx::query_scalar("SELECT status FROM scheduled_action WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "cancelled");
    type Ev = (String, Option<String>, Vec<String>, Option<Vec<u8>>);
    let events: Vec<Ev> = sqlx::query_as(
        "SELECT action, comment, removed_tags, mod_tool FROM moderation_event ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            (
                "cancelScheduledTakedownEvent".to_owned(),
                Some("restore".to_owned()),
                Vec::new(),
                None
            ),
            (
                "modEventTag".to_owned(),
                None,
                vec![SCHEDULED_TAG.to_owned()],
                None
            ),
        ]
    );
    let out = cancel(&pool, 1, MOD, &[DID.to_owned()], None)
        .await
        .unwrap();
    assert_eq!(
        out.failed[0].error_code.as_deref(),
        Some("NoPendingActions")
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM moderation_event")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 2, "nothing written when nothing is pending");
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}
