//! Resolving a group and the stats views
//! (Ozone's).
//!
//! **Rounding.** Rates and averages are computed as Ozone computes them
//! in JavaScript: an `f64` division, then `× 100` for a rate, then
//! `Math.round`. For the non-negative values here `f64::round` (half away
//! from zero) is `Math.round` (half up), so 29 actioned of 200 closed is
//! `14.499999999999998`, rounded to 14, where decimal arithmetic would give
//! 15.
//!
//! **Views.** Every field is the stored column, omitted when null;
//! `closureTargetMetRate` is computed in the view; datetimes are RFC 3339 UTC
//! with milliseconds and `Z`, dates `YYYY-MM-DD`; with no row, `liveStats`
//! and `queueStats` are `{}`.

use std::collections::HashMap;

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde_json::{Map, Value};

use super::groups::Group;

#[cfg(test)]
mod tests;

/// One grouping set of the four queries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StatKey {
    /// `()`.
    Aggregate,
    /// `(queue_id)`, `-1` included.
    Queue(i32),
    /// `(report_type)`.
    ReportType(String),
    /// `(assigned_to)`.
    Moderator(String),
}

/// One grouped row of the four queries (Ozone's `StatsRow`); a metric a
/// query did not produce for the key is 0.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Counts {
    /// Inbound.
    pub inbound: i64,
    /// Pending.
    pub pending: i64,
    /// Pending past their target.
    pub closure_target_overdue: i64,
    /// Closures within their target.
    pub closure_target_met: i64,
    /// Closures past their target.
    pub closure_target_missed: i64,
    /// Closures.
    pub closed: i64,
    /// Actioned closures.
    pub actioned: i64,
    /// Acknowledged closures.
    pub acknowledged: i64,
    /// Escalation activities.
    pub escalated: i64,
    /// Label outcomes.
    pub label_action: i64,
    /// Tag outcomes.
    pub tag_action: i64,
    /// Takedown outcomes.
    pub takedown_action: i64,
    /// Sum of assignment-to-close seconds (not yet rounded).
    pub aht_duration_sec: f64,
    /// Its samples.
    pub aht_sample: i64,
    /// Sum of creation-to-close seconds (not yet rounded).
    pub resolution_duration_sec: f64,
    /// Its samples.
    pub resolution_sample: i64,
}

/// The grouped query results of one computation.
pub type Batched = HashMap<StatKey, Counts>;

/// One group's resolved numbers (Ozone's `ReportStatistics`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statistics {
    /// `inboundCount`.
    pub inbound_count: i64,
    /// `pendingCount`; none for a moderator group.
    pub pending_count: Option<i64>,
    /// `closureTargetOverdueCount`; none for a moderator group.
    pub closure_target_overdue_count: Option<i64>,
    /// `closureTargetMetCount`.
    pub closure_target_met_count: i64,
    /// `closureTargetMissedCount`.
    pub closure_target_missed_count: i64,
    /// `closedCount`.
    pub closed_count: i64,
    /// `actionedCount`.
    pub actioned_count: i64,
    /// `acknowledgedCount`.
    pub acknowledged_count: i64,
    /// `escalatedCount`.
    pub escalated_count: i64,
    /// `labelActionCount`.
    pub label_action_count: i64,
    /// `tagActionCount`.
    pub tag_action_count: i64,
    /// `takedownActionCount`.
    pub takedown_action_count: i64,
    /// `ahtDurationSec`, rounded.
    pub aht_duration_sec: i64,
    /// `ahtSampleCount`.
    pub aht_sample_count: i64,
    /// `resolutionDurationSec`, rounded.
    pub resolution_duration_sec: i64,
    /// `resolutionSampleCount`.
    pub resolution_sample_count: i64,
    /// `actionRate`, when there are closures.
    pub action_rate: Option<i64>,
    /// `avgHandlingTimeSec`, when there are samples.
    pub avg_handling_time_sec: Option<i64>,
    /// `avgResolutionTimeSec`, when there are samples.
    pub avg_resolution_time_sec: Option<i64>,
}

/// JavaScript's `Math.round` for the non-negative values here.
#[allow(clippy::cast_possible_truncation)]
pub fn js_round(x: f64) -> i64 {
    x.round() as i64
}

#[allow(clippy::cast_precision_loss)]
fn ratio(a: i64, b: i64) -> f64 {
    a as f64 / b as f64
}

/// Sum `rows` and derive the rounded values (`resolveRows`).
pub fn resolve_rows(rows: &[Counts]) -> Statistics {
    let sum = |f: fn(&Counts) -> i64| rows.iter().map(f).sum::<i64>();
    let sum_f = |f: fn(&Counts) -> f64| rows.iter().map(f).sum::<f64>();
    let closed = sum(|r| r.closed);
    let actioned = sum(|r| r.actioned);
    let aht = js_round(sum_f(|r| r.aht_duration_sec));
    let aht_samples = sum(|r| r.aht_sample);
    let resolution = js_round(sum_f(|r| r.resolution_duration_sec));
    let resolution_samples = sum(|r| r.resolution_sample);
    Statistics {
        inbound_count: sum(|r| r.inbound),
        pending_count: Some(sum(|r| r.pending)),
        closure_target_overdue_count: Some(sum(|r| r.closure_target_overdue)),
        closure_target_met_count: sum(|r| r.closure_target_met),
        closure_target_missed_count: sum(|r| r.closure_target_missed),
        closed_count: closed,
        actioned_count: actioned,
        acknowledged_count: sum(|r| r.acknowledged),
        escalated_count: sum(|r| r.escalated),
        label_action_count: sum(|r| r.label_action),
        tag_action_count: sum(|r| r.tag_action),
        takedown_action_count: sum(|r| r.takedown_action),
        aht_duration_sec: aht,
        aht_sample_count: aht_samples,
        resolution_duration_sec: resolution,
        resolution_sample_count: resolution_samples,
        action_rate: (closed > 0).then(|| js_round(ratio(actioned, closed) * 100.0)),
        avg_handling_time_sec: (aht_samples > 0).then(|| js_round(ratio(aht, aht_samples))),
        avg_resolution_time_sec: (resolution_samples > 0)
            .then(|| js_round(ratio(resolution, resolution_samples))),
    }
}

/// One group's numbers from `batched` (`resolveGroupStats`): a moderator
/// group its one row with no pending fields; a report-type group the sum of
/// its tokens' rows; a queue or the aggregate its one row; a missing row is
/// zeros.
pub fn resolve_group(group: &Group, batched: &Batched) -> Statistics {
    let one = |key: StatKey| -> Vec<Counts> { batched.get(&key).copied().into_iter().collect() };
    if let Some(did) = &group.moderator_did {
        let mut s = resolve_rows(&one(StatKey::Moderator(did.clone())));
        s.pending_count = None;
        s.closure_target_overdue_count = None;
        return s;
    }
    if let Some(types) = &group.report_types {
        let rows: Vec<Counts> = types
            .iter()
            .filter_map(|t| batched.get(&StatKey::ReportType(t.clone())).copied())
            .collect();
        return resolve_rows(&rows);
    }
    match group.queue_id {
        None => resolve_rows(&one(StatKey::Aggregate)),
        Some(q) => resolve_rows(&one(StatKey::Queue(q))),
    }
}

/// One stored `report_stat` row: every value column nullable, as Ozone's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatRow {
    /// The UTC day.
    pub date: NaiveDate,
    /// The group.
    pub group: Group,
    /// `inbound_count`.
    pub inbound_count: Option<i64>,
    /// `pending_count`.
    pub pending_count: Option<i64>,
    /// `closure_target_overdue_count`.
    pub closure_target_overdue_count: Option<i64>,
    /// `closure_target_met_count`.
    pub closure_target_met_count: Option<i64>,
    /// `closure_target_missed_count`.
    pub closure_target_missed_count: Option<i64>,
    /// `closed_count`.
    pub closed_count: Option<i64>,
    /// `actioned_count`.
    pub actioned_count: Option<i64>,
    /// `acknowledged_count`.
    pub acknowledged_count: Option<i64>,
    /// `escalated_count`.
    pub escalated_count: Option<i64>,
    /// `label_action_count`.
    pub label_action_count: Option<i64>,
    /// `tag_action_count`.
    pub tag_action_count: Option<i64>,
    /// `takedown_action_count`.
    pub takedown_action_count: Option<i64>,
    /// `aht_duration_sec`.
    pub aht_duration_sec: Option<i64>,
    /// `aht_sample_count`.
    pub aht_sample_count: Option<i64>,
    /// `resolution_duration_sec`.
    pub resolution_duration_sec: Option<i64>,
    /// `resolution_sample_count`.
    pub resolution_sample_count: Option<i64>,
    /// `action_rate`.
    pub action_rate: Option<i64>,
    /// `avg_handling_time_sec`.
    pub avg_handling_time_sec: Option<i64>,
    /// `avg_resolution_time_sec`.
    pub avg_resolution_time_sec: Option<i64>,
    /// `computed_at`.
    pub computed_at: DateTime<Utc>,
}

impl StatRow {
    /// The row a computation stores for `group` on `date` (`buildUpsertRow`).
    pub fn new(date: NaiveDate, group: Group, s: &Statistics, computed_at: DateTime<Utc>) -> Self {
        Self {
            date,
            group,
            inbound_count: Some(s.inbound_count),
            pending_count: s.pending_count,
            closure_target_overdue_count: s.closure_target_overdue_count,
            closure_target_met_count: Some(s.closure_target_met_count),
            closure_target_missed_count: Some(s.closure_target_missed_count),
            closed_count: Some(s.closed_count),
            actioned_count: Some(s.actioned_count),
            acknowledged_count: Some(s.acknowledged_count),
            escalated_count: Some(s.escalated_count),
            label_action_count: Some(s.label_action_count),
            tag_action_count: Some(s.tag_action_count),
            takedown_action_count: Some(s.takedown_action_count),
            aht_duration_sec: Some(s.aht_duration_sec),
            aht_sample_count: Some(s.aht_sample_count),
            resolution_duration_sec: Some(s.resolution_duration_sec),
            resolution_sample_count: Some(s.resolution_sample_count),
            action_rate: s.action_rate,
            avg_handling_time_sec: s.avg_handling_time_sec,
            avg_resolution_time_sec: s.avg_resolution_time_sec,
            computed_at,
        }
    }
}

/// A datetime as `toDatetimeString` writes it: RFC 3339 UTC, milliseconds,
/// `Z`.
pub fn datetime(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A date as `YYYY-MM-DD`.
pub fn date(d: NaiveDate) -> String {
    d.format("%Y-%m-%d").to_string()
}

/// The fields every stats view shares, nulls omitted.
fn fields(r: &StatRow) -> Map<String, Value> {
    let mut m = Map::new();
    let mut put = |k: &str, v: Option<i64>| {
        if let Some(v) = v {
            m.insert(k.to_owned(), v.into());
        }
    };
    put("closureTargetMetCount", r.closure_target_met_count);
    put("closureTargetMissedCount", r.closure_target_missed_count);
    put("closureTargetOverdueCount", r.closure_target_overdue_count);
    let rate = match (r.closure_target_met_count, r.closure_target_missed_count) {
        (Some(met), Some(missed)) if met + missed > 0 => {
            Some(js_round(ratio(met, met + missed) * 100.0))
        }
        _ => None,
    };
    put("closureTargetMetRate", rate);
    put("pendingCount", r.pending_count);
    put("closedCount", r.closed_count);
    put("actionedCount", r.actioned_count);
    put("acknowledgedCount", r.acknowledged_count);
    put("escalatedCount", r.escalated_count);
    put("inboundCount", r.inbound_count);
    put("labelActionCount", r.label_action_count);
    put("tagActionCount", r.tag_action_count);
    put("takedownActionCount", r.takedown_action_count);
    put("ahtDurationSec", r.aht_duration_sec);
    put("ahtSampleCount", r.aht_sample_count);
    put("resolutionDurationSec", r.resolution_duration_sec);
    put("resolutionSampleCount", r.resolution_sample_count);
    put("actionRate", r.action_rate);
    put("avgHandlingTimeSec", r.avg_handling_time_sec);
    put("avgResolutionTimeSec", r.avg_resolution_time_sec);
    m
}

/// `tools.ozone.report.defs#liveStats` (`viewLiveStats`): `{}` with no row.
pub fn live_stats(row: Option<&StatRow>) -> Value {
    let Some(r) = row else {
        return Value::Object(Map::new());
    };
    let mut m = fields(r);
    m.insert("lastUpdated".into(), datetime(r.computed_at).into());
    Value::Object(m)
}

/// `tools.ozone.queue.defs#queueStats` (`viewQueueStats`): `{}` with no
/// row.
pub fn queue_stats(row: Option<&StatRow>) -> Value {
    live_stats(row)
}

/// `tools.ozone.report.defs#historicalStats` (`viewHistoricalStats`).
pub fn historical_stats(r: &StatRow) -> Value {
    let mut m = fields(r);
    m.insert("date".into(), date(r.date).into());
    m.insert("computedAt".into(), datetime(r.computed_at).into());
    Value::Object(m)
}
