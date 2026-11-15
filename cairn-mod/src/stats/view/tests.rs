use serde_json::json;

use super::*;
use crate::stats::groups::report_type_groups;

fn closures(closed: i64, actioned: i64) -> Counts {
    Counts {
        closed,
        actioned,
        acknowledged: closed - actioned,
        resolution_sample: closed,
        ..Counts::default()
    }
}

#[test]
fn rates_round_as_javascript_does() {
    // 0.145 * 100 = 14.499999999999998 in f64: 14, not 15.
    assert_eq!(resolve_rows(&[closures(200, 29)]).action_rate, Some(14));
    // Exact halves round up, as Math.round does.
    assert_eq!(resolve_rows(&[closures(8, 1)]).action_rate, Some(13));
    assert_eq!(resolve_rows(&[closures(200, 1)]).action_rate, Some(1));
    assert_eq!(resolve_rows(&[closures(0, 0)]).action_rate, None);
    assert_eq!(js_round(2.5), 3);
    assert_eq!(js_round(0.5), 1);
    // The largest double below 0.5: Math.round gives 0.
    assert_eq!(js_round(0.5 - f64::EPSILON / 4.0), 0);

    // Sums rounded first, then the averages over the rounded sums.
    let s = resolve_rows(&[
        Counts {
            aht_duration_sec: 2.4,
            aht_sample: 1,
            resolution_duration_sec: 1.5,
            resolution_sample: 1,
            ..Counts::default()
        },
        Counts {
            aht_duration_sec: 2.6,
            aht_sample: 1,
            resolution_duration_sec: 1.0,
            resolution_sample: 1,
            ..Counts::default()
        },
    ]);
    assert_eq!(s.aht_duration_sec, 5);
    assert_eq!(s.avg_handling_time_sec, Some(3), "5 / 2 = 2.5 rounds up");
    assert_eq!(s.resolution_duration_sec, 3, "2.5 rounds up");
    assert_eq!(s.avg_resolution_time_sec, Some(2), "3 / 2 = 1.5 rounds up");
    let empty = resolve_rows(&[]);
    assert_eq!(empty.avg_handling_time_sec, None);
    assert_eq!(empty.avg_resolution_time_sec, None);
    assert_eq!(empty.pending_count, Some(0));
}

#[test]
fn resolving_each_kind_of_group() {
    let mut batched = Batched::new();
    batched.insert(
        StatKey::Aggregate,
        Counts {
            inbound: 10,
            pending: 4,
            ..Counts::default()
        },
    );
    batched.insert(
        StatKey::Queue(-1),
        Counts {
            inbound: 3,
            ..Counts::default()
        },
    );
    batched.insert(
        StatKey::Moderator("did:plc:modzaaaaaaaaaaaaaaaaaaaa".into()),
        Counts {
            pending: 9,
            closure_target_overdue: 2,
            ..closures(4, 3)
        },
    );
    for (token, inbound) in [
        ("tools.ozone.report.defs#reasonAppeal", 2),
        ("com.atproto.moderation.defs#reasonSpam", 5),
        ("com.atproto.moderation.defs#reasonRude", 1),
    ] {
        batched.insert(
            StatKey::ReportType(token.into()),
            Counts {
                inbound,
                ..Counts::default()
            },
        );
    }
    assert_eq!(
        resolve_group(&Group::aggregate(), &batched).inbound_count,
        10
    );
    let unqueued = Group {
        queue_id: Some(-1),
        ..Group::aggregate()
    };
    assert_eq!(resolve_group(&unqueued, &batched).inbound_count, 3);
    let missing = Group {
        queue_id: Some(7),
        ..Group::aggregate()
    };
    assert_eq!(
        resolve_group(&missing, &batched),
        resolve_rows(&[]),
        "zeros"
    );
    // A moderator group: its row, with no pending fields.
    let m = Group {
        moderator_did: Some("did:plc:modzaaaaaaaaaaaaaaaaaaaa".into()),
        ..Group::aggregate()
    };
    let s = resolve_group(&m, &batched);
    assert_eq!(s.pending_count, None);
    assert_eq!(s.closure_target_overdue_count, None);
    assert_eq!(s.action_rate, Some(75));
    // Report-type groups sum their tokens.
    let groups = report_type_groups();
    assert_eq!(
        resolve_group(&groups[0], &batched).inbound_count,
        6,
        "Legacy"
    );
    assert_eq!(
        resolve_group(&groups[1], &batched).inbound_count,
        2,
        "Appeal"
    );
    assert_eq!(resolve_group(&groups[2], &batched).inbound_count, 0);
}

fn t() -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000, 0).unwrap()
}

fn day() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 9, 21).unwrap()
}

#[test]
fn views_omit_nulls_and_compute_the_met_rate() {
    assert_eq!(live_stats(None), json!({}));
    assert_eq!(queue_stats(None), json!({}));

    // A moderator group's row: no pending fields, no met rate (0 + 0).
    let m = Group {
        moderator_did: Some("did:plc:modzaaaaaaaaaaaaaaaaaaaa".into()),
        ..Group::aggregate()
    };
    let mut batched = Batched::new();
    batched.insert(
        StatKey::Moderator("did:plc:modzaaaaaaaaaaaaaaaaaaaa".into()),
        closures(3, 1),
    );
    let row = StatRow::new(day(), m.clone(), &resolve_group(&m, &batched), t());
    let v = live_stats(Some(&row));
    for absent in [
        "pendingCount",
        "closureTargetOverdueCount",
        "closureTargetMetRate",
        "avgHandlingTimeSec",
    ] {
        assert!(v.get(absent).is_none(), "{absent}: {v}");
    }
    assert_eq!(v["closedCount"], 3);
    assert_eq!(v["actionRate"], 33);
    assert_eq!(v["closureTargetMetCount"], 0);
    assert_eq!(v["lastUpdated"], "2026-09-21T14:13:20.000Z");

    // A met rate: 1 met, 2 missed = 33.33…, rounded.
    let mut row = row;
    row.closure_target_met_count = Some(1);
    row.closure_target_missed_count = Some(2);
    assert_eq!(live_stats(Some(&row))["closureTargetMetRate"], 33);
    // 1 / 8 = 12.5 exactly: Math.round goes up.
    row.closure_target_missed_count = Some(7);
    assert_eq!(live_stats(Some(&row))["closureTargetMetRate"], 13);
    row.closure_target_met_count = Some(0);
    row.closure_target_missed_count = Some(0);
    assert!(live_stats(Some(&row)).get("closureTargetMetRate").is_none());
    row.closure_target_met_count = Some(1);
    row.closure_target_missed_count = None;
    assert!(live_stats(Some(&row)).get("closureTargetMetRate").is_none());

    let h = historical_stats(&row);
    assert_eq!(h["date"], "2026-09-21");
    assert_eq!(h["computedAt"], "2026-09-21T14:13:20.000Z");
    assert!(h.get("lastUpdated").is_none());
}

#[test]
fn datetimes_always_end_in_milliseconds_and_z() {
    for nanos in [0, 1_000_000, 999_999_999] {
        let s = datetime(DateTime::from_timestamp(0, nanos).unwrap());
        assert_eq!(s.len(), 24, "{s}");
        assert!(s.ends_with('Z') && &s[19..20] == ".");
    }
    assert_eq!(
        date(NaiveDate::from_ymd_opt(2026, 1, 5).unwrap()),
        "2026-01-05"
    );
}
