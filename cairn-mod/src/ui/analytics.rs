//! The analytics screens, over the same service layer
//! as `tools.ozone.report.getLiveStats` and `getHistoricalStats`.
//!
//! - `GET /ui/analytics` (triage+): a period (Today, 7d, 30d, QTD, as the
//!   stock UI's windows: UTC days ending today, QTD from the quarter's
//!   first day; today is the UTC date of `clock_timestamp()`) and four
//!   tabs. **Overview:** cards; Today uses the live row only, a longer
//!   window sums its daily rows as the stock UI's `summarizeStats` (flow
//!   counts summed, rates and averages recomputed from the sums, pending
//!   and overdue from the live row); a daily bar chart of inbound, closed
//!   and pending. A **custom range** (`period=custom` with `start` and
//!   `end`) is at most 100 days. **Queues:** each queue the member can see (strict access
//!   applied), plus Unqueued, and their aging (pending and past-target
//!   pending now). **Categories:** Ozone's nine groups and the derived
//!   **Other reasons** row: counts only, the aggregate's minus the nine
//!   groups', over the days whose ten rows share one `computed_at`, with
//!   coverage "N of M days"; its durations and averages are not available.
//!   **Moderators** (admin only; the tab is absent for others and its URL
//!   answers `403`): each active member's closed, actioned, escalated and
//!   average handling time.
//! - `GET /ui/analytics/detail` (triage+): one group (aggregate, a queue,
//!   `-1`, a category, or, for an admin, a member; a non-admin asking for a
//!   member gets the aggregate, as the stock UI falls back), a range of at
//!   most 100 days (one history page of 100), Trends or Closure targets, a
//!   daily table and chart, and the live backlog line for groups other than
//!   a member's. Its links step by day, week, month or quarter ([`Step`]). A
//!   queue's detail also counts its reports by reason, the queue's own
//!   reasons shown even at 0; a queue that is missing or hidden from the
//!   member is the same `404`.
//! - `GET /ui/analytics/history` (admin): one member's work, entry by
//!   entry.
//! - `POST /ui/analytics/refresh` (moderator+, CSRF): "Recompute stats",
//!   at most 31 days per request, a queue group's queue only; it calls
//!   [`crate::stats::refresh::refresh`] and redirects back to the detail
//!   with the count, or answers the refusal. The path is the proxy
//!   templates' long-read route ([`super::LONG_READ_ROUTES`]).
//!
//! Charts are inline SVG built here, styled by classes only. Nothing here
//! reads or shows record content.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{Datelike, NaiveDate, TimeDelta};
use serde::Deserialize;
use span::day;

mod history;
mod span;

pub use history::*;
pub use span::{Step, Steps};

use super::report::posted;
use super::reports::visible_queues;
use super::status::StatusView;
use super::{UiState, no_store, page, render, see_other, signed_in};
use crate::auth::roles::{Grants, Permission};
use crate::error::Error;
use crate::model::queues::QueueAccess;
use crate::stats::groups::{Group, REPORT_TYPE_GROUPS, report_type_groups};
use crate::stats::view::{StatRow, js_round};

/// The overview.
pub const ANALYTICS_PATH: &str = "/ui/analytics";
/// One group's detail.
pub const DETAIL_PATH: &str = "/ui/analytics/detail";
/// The recompute form's target (a long-read route).
pub const REFRESH_PATH: &str = "/ui/analytics/refresh";
/// The longest detail range (one history page of 100).
pub const MAX_DETAIL_DAYS: i64 = 100;
/// The longest range one UI recompute takes.
pub const MAX_REFRESH_DAYS: i64 = 31;
/// The derived row's name.
pub const OTHER_REASONS: &str = "Other reasons";

/// A period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Period {
    /// Today.
    Today,
    /// The last 7 days.
    Week,
    /// The last 30 days.
    Month,
    /// Quarter to date.
    Quarter,
}

impl Period {
    /// Every period, in the selector's order.
    pub const ALL: [Self; 4] = [Self::Today, Self::Week, Self::Month, Self::Quarter];

    /// The query value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Today => "today",
            Self::Week => "7d",
            Self::Month => "30d",
            Self::Quarter => "qtd",
        }
    }

    /// The selector's label.
    pub fn name(self) -> &'static str {
        match self {
            Self::Today => "Today",
            Self::Week => "7d",
            Self::Month => "30d",
            Self::Quarter => "QTD",
        }
    }

    /// Parse the query value; anything else is Today.
    pub fn parse(s: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == s)
            .unwrap_or(Self::Today)
    }
}

/// A period's UTC days (`getStatsWindow`), or a custom range's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// The period; `None` for a custom range.
    pub period: Option<Period>,
    /// The first day.
    pub start: NaiveDate,
    /// The last day (today, unless the range is custom).
    pub end: NaiveDate,
    /// Today, whose rows give the pending figures.
    pub today: NaiveDate,
    /// Every day, in order.
    pub days: Vec<NaiveDate>,
    /// "Today", "Last 7 days", "Quarter to date".
    pub label: String,
}

/// The window of `period` ending `today`.
pub fn window(period: Period, today: NaiveDate) -> Window {
    let start = match period {
        Period::Today => today,
        Period::Week => today - TimeDelta::days(6),
        Period::Month => today - TimeDelta::days(29),
        Period::Quarter => {
            let month = (today.month0() / 3) * 3 + 1;
            NaiveDate::from_ymd_opt(today.year(), month, 1).expect("quarter start")
        }
    };
    let days: Vec<NaiveDate> = start.iter_days().take_while(|d| *d <= today).collect();
    let label = match period {
        Period::Today => "Today".to_owned(),
        Period::Quarter => "Quarter to date".to_owned(),
        _ => format!("Last {} days", days.len()),
    };
    Window {
        period: Some(period),
        start,
        end: today,
        today,
        days,
        label,
    }
}

/// The custom window `start` to `end`.
pub fn custom_window(start: NaiveDate, end: NaiveDate, today: NaiveDate) -> Window {
    Window {
        period: None,
        start,
        end,
        today,
        days: start.iter_days().take_while(|d| *d <= end).collect(),
        label: "Custom range".to_owned(),
    }
}

/// A window's figures (`summarizeStats`, then the live pending fields).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// `inboundCount`.
    pub inbound: Option<i64>,
    /// `closedCount`.
    pub closed: Option<i64>,
    /// `actionedCount`.
    pub actioned: Option<i64>,
    /// `acknowledgedCount`.
    pub acknowledged: Option<i64>,
    /// `escalatedCount`.
    pub escalated: Option<i64>,
    /// `labelActionCount`.
    pub label: Option<i64>,
    /// `tagActionCount`.
    pub tag: Option<i64>,
    /// `takedownActionCount`.
    pub takedown: Option<i64>,
    /// `actionRate`.
    pub action_rate: Option<i64>,
    /// `closureTargetMetCount`.
    pub met: Option<i64>,
    /// `closureTargetMissedCount`.
    pub missed: Option<i64>,
    /// `closureTargetMetRate`.
    pub met_rate: Option<i64>,
    /// `avgHandlingTimeSec`.
    pub avg_handling: Option<i64>,
    /// `avgResolutionTimeSec`.
    pub avg_resolution: Option<i64>,
    /// `pendingCount`, from the live row.
    pub pending: Option<i64>,
    /// `closureTargetOverdueCount`, from the live row.
    pub overdue: Option<i64>,
    /// Days summed.
    pub days: usize,
}

#[allow(clippy::cast_precision_loss)]
fn rate(a: i64, b: i64) -> Option<i64> {
    (b != 0).then(|| js_round(a as f64 / b as f64 * 100.0))
}

#[allow(clippy::cast_precision_loss)]
fn avg(sum: i64, n: i64) -> Option<i64> {
    (n != 0).then(|| js_round(sum as f64 / n as f64))
}

/// Sum `rows` as the stock UI's `summarizeStats` does; `live` gives pending
/// and overdue.
pub fn summarize(rows: &[&StatRow], live: Option<&StatRow>) -> Summary {
    let flow = |f: fn(&StatRow) -> Option<i64>| -> Option<i64> {
        let v: Vec<i64> = rows.iter().filter_map(|r| f(r)).collect();
        (!v.is_empty()).then(|| v.iter().sum())
    };
    let sum_where = |ok: fn(&StatRow) -> bool, f: fn(&StatRow) -> Option<i64>| -> (usize, i64) {
        let e: Vec<&&StatRow> = rows.iter().filter(|r| ok(r)).collect();
        (e.len(), e.iter().map(|r| f(r).unwrap_or(0)).sum())
    };
    let (_, closed_a) = sum_where(
        |r| r.actioned_count.is_some() && r.closed_count.is_some(),
        |r| r.closed_count,
    );
    let (_, actioned_a) = sum_where(
        |r| r.actioned_count.is_some() && r.closed_count.is_some(),
        |r| r.actioned_count,
    );
    let target = |r: &StatRow| {
        r.closure_target_met_count.is_some() && r.closure_target_missed_count.is_some()
    };
    let (target_days, met) = sum_where(target, |r| r.closure_target_met_count);
    let (_, missed) = sum_where(target, |r| r.closure_target_missed_count);
    let aht_ok = |r: &StatRow| {
        r.aht_duration_sec.is_some() && r.aht_sample_count.is_some() && r.closed_count.is_some()
    };
    let (_, aht) = sum_where(aht_ok, |r| r.aht_duration_sec);
    let (_, aht_n) = sum_where(aht_ok, |r| r.aht_sample_count);
    let res_ok = |r: &StatRow| {
        r.resolution_duration_sec.is_some()
            && r.resolution_sample_count.is_some()
            && r.closed_count.is_some()
    };
    let (_, res) = sum_where(res_ok, |r| r.resolution_duration_sec);
    let (_, res_n) = sum_where(res_ok, |r| r.resolution_sample_count);
    Summary {
        inbound: flow(|r| r.inbound_count),
        closed: flow(|r| r.closed_count),
        actioned: flow(|r| r.actioned_count),
        acknowledged: flow(|r| r.acknowledged_count),
        escalated: flow(|r| r.escalated_count),
        label: flow(|r| r.label_action_count),
        tag: flow(|r| r.tag_action_count),
        takedown: flow(|r| r.takedown_action_count),
        action_rate: rate(actioned_a, closed_a),
        met: (target_days > 0).then_some(met),
        missed: (target_days > 0).then_some(missed),
        met_rate: rate(met, met + missed),
        avg_handling: avg(aht, aht_n),
        avg_resolution: avg(res, res_n),
        pending: live.and_then(|r| r.pending_count),
        overdue: live.and_then(|r| r.closure_target_overdue_count),
        days: rows.len(),
    }
}

/// A count for display: the number, or a dash.
pub fn count(v: Option<i64>) -> String {
    v.map_or_else(|| "—".to_owned(), |n| n.to_string())
}

/// A rate for display.
pub fn percent(v: Option<i64>) -> String {
    v.map_or_else(|| "—".to_owned(), |n| format!("{n}%"))
}

/// A duration in seconds for display: "45s", "3m 20s", "2h 05m", "3d 4h".
pub fn duration(v: Option<i64>) -> String {
    let Some(s) = v else {
        return "—".to_owned();
    };
    match s {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m {:02}s", s / 60, s % 60),
        s if s < 86_400 => format!("{}h {:02}m", s / 3600, (s % 3600) / 60),
        s => format!("{}d {}h", s / 86_400, (s % 86_400) / 3600),
    }
}

/// One card of the overview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// The label.
    pub label: &'static str,
    /// The figure.
    pub value: String,
}

/// The overview's cards for `s`.
pub fn cards(s: &Summary) -> Vec<Card> {
    let c = |label, value| Card { label, value };
    vec![
        c("Inbound", count(s.inbound)),
        c("Pending", count(s.pending)),
        c("Closed", count(s.closed)),
        c("Actioned", count(s.actioned)),
        c("Action rate", percent(s.action_rate)),
        c("Escalated", count(s.escalated)),
        c("Avg handling time", duration(s.avg_handling)),
        c("Avg resolution time", duration(s.avg_resolution)),
        c("Closure target met", percent(s.met_rate)),
        c("Past target (pending)", count(s.overdue)),
    ]
}

/// One bar of a chart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bar {
    /// Left edge.
    pub x: i64,
    /// Top edge.
    pub y: i64,
    /// Width.
    pub w: i64,
    /// Height.
    pub h: i64,
    /// The series class.
    pub class: &'static str,
    /// The tooltip text.
    pub title: String,
}

/// An inline-SVG bar chart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chart {
    /// The view box width.
    pub width: i64,
    /// The view box height.
    pub height: i64,
    /// The bars.
    pub bars: Vec<Bar>,
    /// The series, for the legend: class and name.
    pub series: Vec<(&'static str, &'static str)>,
    /// The tallest value.
    pub max: i64,
}

/// Plot height in view-box units.
const PLOT_H: i64 = 120;

/// A grouped bar chart: per day, one bar per series.
pub fn chart(
    days: &[NaiveDate],
    series: &[(&'static str, &'static str)],
    value: impl Fn(NaiveDate, usize) -> Option<i64>,
) -> Chart {
    let per = i64::try_from(series.len()).unwrap_or(1).max(1);
    let bar_w = 6;
    let group_w = per * bar_w + 4;
    let max = days
        .iter()
        .flat_map(|d| (0..series.len()).map(|i| value(*d, i).unwrap_or(0)))
        .max()
        .unwrap_or(0)
        .max(1);
    let mut bars = Vec::new();
    for (di, d) in days.iter().enumerate() {
        let gx = i64::try_from(di).unwrap_or(0) * group_w;
        for (si, (class, name)) in series.iter().enumerate() {
            let v = value(*d, si).unwrap_or(0);
            let h = v * PLOT_H / max;
            bars.push(Bar {
                x: gx + i64::try_from(si).unwrap_or(0) * bar_w,
                y: PLOT_H - h,
                w: bar_w - 1,
                h,
                class,
                title: format!("{d}: {name} {v}"),
            });
        }
    }
    Chart {
        width: (i64::try_from(days.len()).unwrap_or(1) * group_w).max(group_w),
        height: PLOT_H,
        bars,
        series: series.to_vec(),
        max,
    }
}

/// A row of the Queues, Categories and Moderators tabs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLine {
    /// The name.
    pub name: String,
    /// The detail link, or empty.
    pub href: String,
    /// The figures, formatted.
    pub inbound: String,
    /// Closed.
    pub closed: String,
    /// Actioned.
    pub actioned: String,
    /// Action rate.
    pub action_rate: String,
    /// Escalated.
    pub escalated: String,
    /// Pending now.
    pub pending: String,
    /// Past target now.
    pub overdue: String,
    /// Average handling time.
    pub avg_handling: String,
    /// Average resolution time.
    pub avg_resolution: String,
    /// Closure target met rate.
    pub met_rate: String,
    /// A note ("12 of 30 days", "not available for this day"), or empty.
    pub note: String,
}

fn line(name: String, href: String, s: &Summary) -> GroupLine {
    GroupLine {
        name,
        href,
        inbound: count(s.inbound),
        closed: count(s.closed),
        actioned: count(s.actioned),
        action_rate: percent(s.action_rate),
        escalated: count(s.escalated),
        pending: count(s.pending),
        overdue: count(s.overdue),
        avg_handling: duration(s.avg_handling),
        avg_resolution: duration(s.avg_resolution),
        met_rate: percent(s.met_rate),
        note: String::new(),
    }
}

/// The detail link of `g`.
pub fn detail_href(g: &Group) -> String {
    let q = if let Some(d) = &g.moderator_did {
        format!("group=moderator&member={}", enc(d))
    } else if let Some(types) = &g.report_types {
        let name = report_type_groups()
            .iter()
            .position(|x| x.report_types.as_ref() == Some(types))
            .map_or("", |i| REPORT_TYPE_GROUPS[i].0);
        format!("group=category&category={}", enc(name))
    } else if let Some(q) = g.queue_id {
        format!("group=queue&queue={q}")
    } else {
        "group=aggregate".to_owned()
    };
    format!("{DETAIL_PATH}?{q}")
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// The counts of the derived "Other reasons" row for one day: the
/// aggregate's minus the nine groups', when the ten rows share one
/// `computed_at`; `None` otherwise (or when a row is missing).
pub fn other_row(aggregate: &StatRow, nine: &[&StatRow]) -> Option<StatRow> {
    if nine.len() != REPORT_TYPE_GROUPS.len()
        || nine.iter().any(|r| r.computed_at != aggregate.computed_at)
    {
        return None;
    }
    let minus = |f: fn(&StatRow) -> Option<i64>| -> Option<i64> {
        let a = f(aggregate)?;
        let mut v = a;
        for r in nine {
            v -= f(r)?;
        }
        Some(v)
    };
    Some(StatRow {
        date: aggregate.date,
        group: Group::aggregate(),
        inbound_count: minus(|r| r.inbound_count),
        pending_count: minus(|r| r.pending_count),
        closure_target_overdue_count: minus(|r| r.closure_target_overdue_count),
        closure_target_met_count: minus(|r| r.closure_target_met_count),
        closure_target_missed_count: minus(|r| r.closure_target_missed_count),
        closed_count: minus(|r| r.closed_count),
        actioned_count: minus(|r| r.actioned_count),
        acknowledged_count: minus(|r| r.acknowledged_count),
        escalated_count: minus(|r| r.escalated_count),
        label_action_count: minus(|r| r.label_action_count),
        tag_action_count: minus(|r| r.tag_action_count),
        takedown_action_count: minus(|r| r.takedown_action_count),
        // Durations are rounded per group: a difference is not exact.
        aht_duration_sec: None,
        aht_sample_count: None,
        resolution_duration_sec: None,
        resolution_sample_count: None,
        action_rate: None,
        avg_handling_time_sec: None,
        avg_resolution_time_sec: None,
        computed_at: aggregate.computed_at,
    })
}

/// The tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// Overview.
    Overview,
    /// Queues.
    Queues,
    /// Categories.
    Categories,
    /// Moderators (admin only).
    Moderators,
}

impl Tab {
    fn parse(s: &str) -> Self {
        match s {
            "queues" => Self::Queues,
            "categories" => Self::Categories,
            "moderators" => Self::Moderators,
            _ => Self::Overview,
        }
    }

    /// The query value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Queues => "queues",
            Self::Categories => "categories",
            Self::Moderators => "moderators",
        }
    }
}

/// One link of the period selector or the tabs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The text.
    pub name: &'static str,
    /// The URL.
    pub href: String,
    /// The current one.
    pub current: bool,
}

/// The analytics screen.
#[derive(Template)]
#[template(path = "analytics.html")]
pub struct AnalyticsTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out).
    pub csrf: &'a str,
    /// What the screen shows.
    pub data: &'a Analytics,
}

/// What the analytics screen shows.
#[derive(Debug, Clone)]
pub struct Analytics {
    /// The period links.
    pub periods: Vec<Link>,
    /// The tab links.
    pub tabs: Vec<Link>,
    /// The tab.
    pub tab: &'static str,
    /// The range's first and last day, for its form.
    pub range: (String, String),
    /// The aggregate's detail.
    pub details: String,
    /// The window's label and dates.
    pub window_label: String,
    /// "Updated", then the time in UTC, or empty.
    pub updated: String,
    /// The window has no row.
    pub no_data: bool,
    /// Overview cards.
    pub cards: Vec<Card>,
    /// Overview chart.
    pub chart: Option<Chart>,
    /// Queue, category or member rows.
    pub lines: Vec<GroupLine>,
    /// The Categories tab's derived row.
    pub other: Option<GroupLine>,
}

/// The overview's query: `period` (`custom` with `start` and `end`) and
/// `tab`.
#[derive(Debug, Deserialize, Default)]
pub struct AnalyticsQuery {
    #[serde(default)]
    period: String,
    #[serde(default)]
    tab: String,
    #[serde(default)]
    start: String,
    #[serde(default)]
    end: String,
}

fn rows_of<'a>(rows: &'a [StatRow], g: &Group) -> Vec<&'a StatRow> {
    rows.iter().filter(|r| r.group == *g).collect()
}

fn live_of<'a>(rows: &'a [StatRow], g: &Group, today: NaiveDate) -> Option<&'a StatRow> {
    rows.iter().find(|r| r.group == *g && r.date == today)
}

/// A window's rows of `g`: Today only when the live row is today's.
fn window_rows<'a>(rows: &'a [StatRow], g: &Group, w: &Window) -> Vec<&'a StatRow> {
    rows_of(rows, g)
        .into_iter()
        .filter(|r| r.date >= w.start && r.date <= w.end)
        .collect()
}

/// The Categories tab: the nine groups and the derived row.
pub fn categories(rows: &[StatRow], w: &Window) -> (Vec<GroupLine>, GroupLine) {
    let nine = report_type_groups();
    let mut lines = Vec::new();
    for (i, g) in nine.iter().enumerate() {
        let s = summarize(&window_rows(rows, g, w), live_of(rows, g, w.today));
        lines.push(line(REPORT_TYPE_GROUPS[i].0.to_owned(), detail_href(g), &s));
    }
    let agg = Group::aggregate();
    let derive = |d: NaiveDate| {
        let a = rows.iter().find(|r| r.group == agg && r.date == d)?;
        let ns: Vec<&StatRow> = nine
            .iter()
            .filter_map(|g| rows.iter().find(|r| r.group == *g && r.date == d))
            .collect();
        other_row(a, &ns)
    };
    let derived: Vec<StatRow> = w.days.iter().filter_map(|d| derive(*d)).collect();
    let live = derive(w.today);
    let refs: Vec<&StatRow> = derived.iter().collect();
    let s = summarize(&refs, live.as_ref());
    let mut other = line(OTHER_REASONS.to_owned(), String::new(), &s);
    other.avg_handling = "not available".to_owned();
    other.avg_resolution = "not available".to_owned();
    other.note = if w.days.len() == 1 {
        if derived.is_empty() {
            "not available for this day".to_owned()
        } else {
            String::new()
        }
    } else {
        format!("{} of {} days", derived.len(), w.days.len())
    };
    (lines, other)
}

fn updated_line(t: chrono::DateTime<chrono::Utc>) -> String {
    format!("Updated {}", t.format("%Y-%m-%d %H:%M UTC"))
}

/// `GET /ui/analytics`.
pub async fn analytics(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<AnalyticsQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let admin = s.role.has(Permission::StatsModerators);
    let tab = Tab::parse(&q.tab);
    if tab == Tab::Moderators && !admin {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "analytics",
            "Moderator statistics are for admins.",
        ));
    }
    let today = match crate::stats::read::today(&st.pool).await {
        Ok(d) => d,
        Err(e) => return Error::from(e).into_response(),
    };
    let w = if q.period == "custom" {
        match span::asked(&q.start, &q.end, today) {
            Ok((start, end)) => custom_window(start, end, today),
            Err(why) => return no_store(page(StatusCode::BAD_REQUEST, "analytics", &why)),
        }
    } else {
        window(Period::parse(&q.period), today)
    };
    let data = match analytics_view(&st, s.labeler_id, &s.did, s.role, &w, tab, admin).await {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &AnalyticsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            data: &data,
        },
    ))
}

/// What the analytics screen shows of window `w` for a member with `role`, of
/// the selected labeler `labeler_id`.
///
/// # Errors
///
/// A database error.
pub async fn analytics_view(
    st: &UiState,
    labeler_id: i64,
    did: &str,
    role: impl Into<Grants>,
    w: &Window,
    tab: Tab,
    admin: bool,
) -> Result<Analytics, Error> {
    let role: Grants = role.into();
    let today = w.today;
    let agg = Group::aggregate();
    let mut lines = Vec::new();
    let mut other = None;
    let mut keys = vec![agg.key()];
    let queues = if tab == Tab::Queues {
        let access = QueueAccess::for_caller(&st.pool, did, role).await?;
        visible_queues(&st.pool, labeler_id, &access).await?
    } else {
        Vec::new()
    };
    let members: Vec<String> = if tab == Tab::Moderators {
        crate::xrpc::team::all_members(&st.pool, labeler_id)
            .await?
            .into_iter()
            .filter(|m| !m.disabled && m.did != st.service_did)
            .map(|m| m.did)
            .collect()
    } else {
        Vec::new()
    };
    let queue_groups: Vec<(String, Group)> = queues
        .iter()
        .map(|q| {
            (
                q.name.clone(),
                Group {
                    queue_id: Some(q.id),
                    ..Group::aggregate()
                },
            )
        })
        .chain(std::iter::once((
            "Unqueued".to_owned(),
            Group {
                queue_id: Some(-1),
                ..Group::aggregate()
            },
        )))
        .collect();
    let member_groups: Vec<Group> = members
        .iter()
        .map(|d| Group {
            moderator_did: Some(d.clone()),
            ..Group::aggregate()
        })
        .collect();
    match tab {
        Tab::Queues => keys.extend(queue_groups.iter().map(|(_, g)| g.key())),
        Tab::Categories => keys.extend(report_type_groups().iter().map(Group::key)),
        Tab::Moderators => keys.extend(member_groups.iter().map(Group::key)),
        Tab::Overview => {}
    }
    let mut rows = crate::stats::read::range(&st.pool, labeler_id, &keys, w.start, w.end).await?;
    if w.end < today {
        rows.extend(crate::stats::read::range(&st.pool, labeler_id, &keys, today, today).await?);
    }
    let live = live_of(&rows, &agg, today);
    let agg_rows = window_rows(&rows, &agg, w);
    let summary = summarize(&agg_rows, live);
    match tab {
        Tab::Overview => {}
        Tab::Queues => {
            for (name, g) in &queue_groups {
                let s = summarize(&window_rows(&rows, g, w), live_of(&rows, g, today));
                lines.push(line(name.clone(), detail_href(g), &s));
            }
        }
        Tab::Categories => {
            let (l, o) = categories(&rows, w);
            lines = l;
            other = Some(o);
        }
        Tab::Moderators => {
            for g in &member_groups {
                let s = summarize(&window_rows(&rows, g, w), None);
                lines.push(line(
                    g.moderator_did.clone().unwrap_or_default(),
                    detail_href(g),
                    &s,
                ));
            }
        }
    }
    let mut details = detail_href(&agg);
    // A custom range is kept in the tabs and in each group's detail.
    let own = format!("&start={}&end={}", w.start, w.end);
    if w.period.is_none() {
        details.push_str(&own);
        for l in &mut lines {
            l.href.push_str(&own);
        }
    }
    let link = |p: Option<Period>, t: Tab| {
        let own = if p.is_none() { own.as_str() } else { "" };
        let p = p.map_or("custom", Period::as_str);
        format!("{ANALYTICS_PATH}?period={p}{own}&tab={}", t.as_str())
    };
    let period = w.period;
    let mut tabs = vec![
        Link {
            name: "Overview",
            href: link(period, Tab::Overview),
            current: tab == Tab::Overview,
        },
        Link {
            name: "Queues",
            href: link(period, Tab::Queues),
            current: tab == Tab::Queues,
        },
        Link {
            name: "Categories",
            href: link(period, Tab::Categories),
            current: tab == Tab::Categories,
        },
    ];
    if admin {
        tabs.push(Link {
            name: "Moderators",
            href: link(period, Tab::Moderators),
            current: tab == Tab::Moderators,
        });
    }
    let series = [
        ("inbound", "Inbound"),
        ("closed", "Closed"),
        ("pending", "Pending"),
    ];
    let chart = (tab == Tab::Overview).then(|| {
        chart(&w.days, &series, |d, i| {
            let r = agg_rows.iter().find(|r| r.date == d)?;
            match i {
                0 => r.inbound_count,
                1 => r.closed_count,
                _ => r.pending_count,
            }
        })
    });
    Ok(Analytics {
        periods: Period::ALL
            .into_iter()
            .map(|p| Link {
                name: p.name(),
                href: link(Some(p), tab),
                current: Some(p) == period,
            })
            .collect(),
        tabs,
        tab: tab.as_str(),
        range: (w.start.to_string(), w.end.to_string()),
        details,
        window_label: if w.days.len() == 1 {
            format!("{} ({})", w.label, w.end)
        } else {
            format!("{} ({} to {})", w.label, w.start, w.end)
        },
        updated: live
            .map(|r| updated_line(r.computed_at))
            .unwrap_or_default(),
        no_data: agg_rows.is_empty(),
        cards: cards(&summary),
        chart,
        lines,
        other,
    })
}

/// The detail screen.
#[derive(Template)]
#[template(path = "analytics_detail.html")]
pub struct DetailTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The group's name.
    pub group_name: String,
    /// The group's query (`group=…`), for the view links and the form.
    pub group_query: String,
    /// The same as fields, for the range form.
    pub group_fields: Vec<(String, String)>,
    /// The view: `trends` or `targets`.
    pub view: &'static str,
    /// The view links.
    pub views: Vec<Link>,
    /// First and last day.
    pub start: String,
    /// The last day.
    pub end: String,
    /// The links that step through ranges.
    pub steps: Steps,
    /// A queue's reports by reason, the most first; `None` for another group.
    pub reasons: Option<Vec<ReasonLine>>,
    /// A member's history over this range, or empty.
    pub history: String,
    /// The live backlog line, or empty (a member's group).
    pub backlog: String,
    /// The daily rows, oldest first.
    pub days: Vec<DayLine>,
    /// The chart.
    pub chart: Chart,
    /// Moderator+: the recompute form.
    pub can_refresh: bool,
    /// The form's queue id for a queue group, or empty.
    pub refresh_queue: String,
    /// A result to show after a recompute, or empty.
    pub notice: String,
    /// "Updated", then the time in UTC, or empty.
    pub updated: String,
}

/// One reason of a queue's breakdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasonLine {
    /// The token.
    pub token: String,
    /// Its name.
    pub name: String,
    /// The reports received.
    pub inbound: i64,
    /// Their share of the queue's ("12.5%"), or a dash with none.
    pub share: String,
}

/// The breakdown of `counted`, with the reasons in `own` even at 0: the most
/// first, then by token.
#[allow(clippy::cast_precision_loss)]
pub fn reason_lines(
    counted: Vec<(String, i64)>,
    own: &[String],
    name: impl Fn(&str) -> String,
) -> Vec<ReasonLine> {
    let total: i64 = counted.iter().map(|(_, n)| n).sum();
    let mut all: std::collections::BTreeMap<String, i64> =
        own.iter().map(|t| (t.clone(), 0)).collect();
    all.extend(counted);
    let mut lines: Vec<ReasonLine> = all
        .into_iter()
        .map(|(token, n)| ReasonLine {
            name: name(&token),
            token,
            inbound: n,
            share: if total > 0 {
                format!("{:.1}%", n as f64 / total as f64 * 100.0)
            } else {
                "—".to_owned()
            },
        })
        .collect();
    lines.sort_by_key(|l| std::cmp::Reverse(l.inbound));
    lines
}

/// One day of the detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DayLine {
    /// The date.
    pub date: String,
    /// The figures.
    pub inbound: String,
    /// Closed.
    pub closed: String,
    /// Actioned.
    pub actioned: String,
    /// Action rate.
    pub action_rate: String,
    /// Escalated.
    pub escalated: String,
    /// Pending at the day's end (now for today).
    pub pending: String,
    /// Average handling time.
    pub avg_handling: String,
    /// Closures within target.
    pub met: String,
    /// Closures past target.
    pub missed: String,
    /// Met rate.
    pub met_rate: String,
    /// Pending past target.
    pub overdue: String,
}

fn day_line(r: &StatRow) -> DayLine {
    let s = summarize(&[r], Some(r));
    DayLine {
        date: r.date.to_string(),
        inbound: count(r.inbound_count),
        closed: count(r.closed_count),
        actioned: count(r.actioned_count),
        action_rate: percent(s.action_rate),
        escalated: count(r.escalated_count),
        pending: count(r.pending_count),
        avg_handling: duration(r.avg_handling_time_sec),
        met: count(r.closure_target_met_count),
        missed: count(r.closure_target_missed_count),
        met_rate: percent(s.met_rate),
        overdue: count(r.closure_target_overdue_count),
    }
}

/// The detail's query: the group (`group` with `queue`, `category` or
/// `member`), `start`, `end`, `step`, `view` and `refreshed`.
#[derive(Debug, Deserialize, Default)]
pub struct DetailQuery {
    #[serde(default)]
    group: String,
    #[serde(default)]
    queue: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    member: String,
    #[serde(default)]
    start: String,
    #[serde(default)]
    end: String,
    #[serde(default)]
    step: String,
    #[serde(default)]
    view: String,
    #[serde(default)]
    refreshed: String,
}

/// The group a detail request names, its name and query; a non-admin
/// asking for a member's group gets the aggregate.
pub fn detail_group(
    role: impl Into<Grants>,
    group: &str,
    queue: &str,
    category: &str,
    member: &str,
) -> (Group, String, String) {
    let role: Grants = role.into();
    let aggregate = || {
        (
            Group::aggregate(),
            "All reports".to_owned(),
            "group=aggregate".to_owned(),
        )
    };
    match group {
        "queue" => match queue.parse::<i32>() {
            Ok(id) => (
                Group {
                    queue_id: Some(id),
                    ..Group::aggregate()
                },
                if id == -1 {
                    "Unqueued".to_owned()
                } else {
                    format!("Queue #{id}")
                },
                format!("group=queue&queue={id}"),
            ),
            Err(_) => aggregate(),
        },
        "category" => REPORT_TYPE_GROUPS
            .iter()
            .position(|(n, _)| *n == category)
            .map_or_else(aggregate, |i| {
                (
                    report_type_groups()[i].clone(),
                    REPORT_TYPE_GROUPS[i].0.to_owned(),
                    format!("group=category&category={}", enc(category)),
                )
            }),
        "moderator"
            if role.has(Permission::StatsModerators)
                && crate::xrpc::report::stats::is_did(member) =>
        {
            (
                Group {
                    moderator_did: Some(member.to_owned()),
                    ..Group::aggregate()
                },
                member.to_owned(),
                format!("group=moderator&member={}", enc(member)),
            )
        }
        _ => aggregate(),
    }
}

/// A queue group's name (none for Unqueued) and its reports of the range by
/// reason; `None` for another group.
///
/// # Errors
///
/// `400 QueueNotFound` for a queue that is missing, deleted, another
/// labeler's or hidden from the member, or a database error.
async fn queue_reasons(
    st: &UiState,
    s: &super::session::Session,
    group: &Group,
    start: NaiveDate,
    end: NaiveDate,
) -> Result<Option<(Option<String>, Vec<ReasonLine>)>, Error> {
    let Some(id) = group.queue_id else {
        return Ok(None);
    };
    let access = QueueAccess::for_caller(&st.pool, &s.did, s.role).await?;
    let (name, own) = if id == -1 {
        (None, Vec::new())
    } else {
        access.assert_queue(id)?;
        let (name, own) = crate::stats::read::queue(&st.pool, s.labeler_id, id)
            .await?
            .ok_or_else(crate::model::queues::queue_not_found)?;
        (Some(name), own)
    };
    let counted = crate::stats::read::breakdown(
        &st.pool,
        s.labeler_id,
        &crate::stats::read::BreakdownQuery {
            group,
            hidden: access.hidden(),
            start,
            end,
        },
    )
    .await?;
    let names = super::screens::reason_options(st, "");
    let lines = reason_lines(counted, &own, |t| super::screens::reason_name(&names, t));
    Ok(Some((name, lines)))
}

/// `GET /ui/analytics/detail`.
pub async fn detail(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<DetailQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let today = match crate::stats::read::today(&st.pool).await {
        Ok(d) => d,
        Err(e) => return Error::from(e).into_response(),
    };
    let (start, end) = match span::asked(&q.start, &q.end, today) {
        Ok(x) => x,
        Err(why) => return no_store(page(StatusCode::BAD_REQUEST, "analytics", &why)),
    };
    let step = Step::of(&q.step, (start, end), today);
    let (group, mut group_name, group_query) =
        detail_group(s.role, &q.group, &q.queue, &q.category, &q.member);
    let reasons = match queue_reasons(&st, &s, &group, start, end).await {
        Ok(None) => None,
        Ok(Some((name, lines))) => {
            if let Some(n) = name {
                group_name = n;
            }
            Some(lines)
        }
        Err(Error::Xrpc(_)) => {
            return no_store(page(
                StatusCode::NOT_FOUND,
                "analytics",
                "There is no such queue, or it is not open to you.",
            ));
        }
        Err(e) => return e.into_response(),
    };
    let view = if q.view == "targets" {
        "targets"
    } else {
        "trends"
    };
    let r = async {
        let rows = crate::stats::read::history(
            &st.pool,
            s.labeler_id,
            &group,
            &crate::stats::read::HistoryQuery {
                start: Some(start),
                end: Some(end),
                after: None,
                limit: MAX_DETAIL_DAYS,
            },
        )
        .await?;
        let mut rows: Vec<StatRow> = rows.into_iter().map(|s| s.row).collect();
        rows.sort_by_key(|r| r.date);
        let live = crate::stats::read::on_date(&st.pool, s.labeler_id, &group, today).await?;
        Ok::<_, Error>((rows, live))
    }
    .await;
    let (rows, live) = match r {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    let days: Vec<NaiveDate> = start.iter_days().take_while(|d| *d <= end).collect();
    let series: Vec<(&'static str, &'static str)> = if view == "targets" {
        vec![
            ("met", "Met"),
            ("missed", "Missed"),
            ("overdue", "Past target"),
        ]
    } else {
        vec![
            ("inbound", "Inbound"),
            ("closed", "Closed"),
            ("pending", "Pending"),
        ]
    };
    let chart = chart(&days, &series, |d, i| {
        let r = rows.iter().find(|r| r.date == d)?;
        match (view, i) {
            ("targets", 0) => r.closure_target_met_count,
            ("targets", 1) => r.closure_target_missed_count,
            ("targets", _) => r.closure_target_overdue_count,
            (_, 0) => r.inbound_count,
            (_, 1) => r.closed_count,
            _ => r.pending_count,
        }
    });
    let backlog = if group.moderator_did.is_some() {
        String::new()
    } else {
        live.as_ref().map_or_else(
            || "No live figures yet today.".to_owned(),
            |l| {
                format!(
                    "Pending now: {}; past target: {}.",
                    count(l.pending_count),
                    count(l.closure_target_overdue_count)
                )
            },
        )
    };
    let notice = q
        .refreshed
        .parse::<u64>()
        .map(|n| format!("Recomputed: {n} rows written."))
        .unwrap_or_default();
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let base = format!(
        "{DETAIL_PATH}?{group_query}&start={start}&end={end}{}",
        step.map_or_else(String::new, |s| format!("&step={}", s.as_str()))
    );
    let steps = span::steps(
        &format!("{DETAIL_PATH}?{group_query}&view={view}"),
        step,
        (start, end),
        today,
    );
    let history = group.moderator_did.as_ref().map_or_else(String::new, |m| {
        super::screens::href(
            HISTORY_PATH,
            &[
                ("member", m),
                ("start", &format!("{start}T00:00")),
                ("end", &format!("{}T00:00", end + TimeDelta::days(1))),
            ],
        )
    });
    no_store(render(
        StatusCode::OK,
        &DetailTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            group_name,
            views: vec![
                Link {
                    name: "Trends",
                    href: format!("{base}&view=trends"),
                    current: view == "trends",
                },
                Link {
                    name: "Closure targets",
                    href: format!("{base}&view=targets"),
                    current: view == "targets",
                },
            ],
            group_fields: url::form_urlencoded::parse(group_query.as_bytes())
                .into_owned()
                .collect(),
            group_query,
            view,
            start: start.to_string(),
            end: end.to_string(),
            steps,
            reasons,
            history,
            backlog,
            days: rows.iter().map(day_line).collect(),
            chart,
            can_refresh: s.role.has(Permission::StatsRefresh),
            refresh_queue: group
                .queue_id
                .filter(|_| group.moderator_did.is_none() && group.report_types.is_none())
                .map(|q| q.to_string())
                .unwrap_or_default(),
            notice,
            updated: live
                .as_ref()
                .map(|r| updated_line(r.computed_at))
                .unwrap_or_default(),
        },
    ))
}

/// One timeline line of the account screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineLine {
    /// The day.
    pub day: String,
    /// The event type, without the defs prefix.
    pub event: String,
    /// `account`, `record`, or `PLC history`.
    pub on: &'static str,
    /// The count.
    pub count: i64,
}

/// The account screen's reporter stats and timeline panels.
#[derive(Template)]
#[template(path = "account_stats.html")]
pub struct AccountStatsTemplate<'a> {
    /// `[stats] reporter_window_days`.
    pub window: u32,
    /// The account's figures as a reporter, if it filed any in the window.
    pub reporter: Option<&'a crate::stats::reporter::ReporterStats>,
    /// The timeline, one line per day and type.
    pub timeline: Vec<TimelineLine>,
    /// The PLC read failed.
    pub plc_failed: bool,
}

/// The account screen's panels for `did` in labeler `labeler_id` (the
/// selected one), rendered: counts only, no subject, comment
/// or record link.
///
/// # Errors
///
/// A database error.
pub async fn account_panels(st: &UiState, labeler_id: i64, did: &str) -> Result<String, Error> {
    let window = st.panel.reporter_window_days;
    let reporter =
        crate::stats::reporter::reporter_stats(&st.pool, labeler_id, &[did.to_owned()], window)
            .await?;
    let tl =
        crate::stats::timeline::account_timeline(&st.pool, labeler_id, st.flows.resolver(), did)
            .await?;
    let timeline = tl
        .days
        .iter()
        .flat_map(|d| {
            d.summary.iter().map(|s| {
                let short = s
                    .event_type
                    .strip_prefix(crate::stats::timeline::DEFS)
                    .unwrap_or(&s.event_type);
                let plc = short.starts_with("timelineEventPlc");
                TimelineLine {
                    day: d.day.clone(),
                    event: short.to_owned(),
                    on: if plc {
                        "PLC history"
                    } else if s.subject_type == "record" {
                        "record"
                    } else {
                        "account"
                    },
                    count: s.count,
                }
            })
        })
        .collect();
    AccountStatsTemplate {
        window,
        reporter: reporter.first(),
        timeline,
        plc_failed: tl.plc_failed,
    }
    .render()
    .map_err(|_| Error::Xrpc(crate::error::XrpcError::internal()))
}

/// `POST /ui/analytics/refresh` (CSRF, moderator+): `start`, `end`
/// (`YYYY-MM-DD`, at most 31 days), `queue` (a queue group's id, else
/// empty) and `back` (the detail's group query).
pub async fn refresh(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !s.role.has(Permission::StatsRefresh) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "analytics",
            "Recomputing stats is for moderators and admins.",
        ));
    }
    let (Some(start), Some(end)) = (day(f.get("start").trim()), day(f.get("end").trim())) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "analytics",
            "The range is two dates.",
        ));
    };
    if start > end || (end - start).num_days() + 1 > MAX_REFRESH_DAYS {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "analytics",
            "One recompute covers at most 31 days, its start on or before its end.",
        ));
    }
    let queue: Vec<i32> = f.get("queue").parse::<i32>().into_iter().collect();
    match crate::stats::refresh::refresh(&st.pool, s.labeler_id, start, end, &queue).await {
        Ok(out) => {
            tracing::info!(event = "ui_stats_refreshed", start = %start, end = %end, written = out.written, by = %s.did);
            // The detail's own group query, as the form carries it; anything
            // else goes back to the aggregate.
            let back = f.get("back");
            let safe = back.starts_with("group=")
                && back
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"=&%:._-".contains(&b));
            let back = if safe { back } else { "group=aggregate" };
            no_store(see_other(&format!(
                "{DETAIL_PATH}?{back}&start={start}&end={end}&refreshed={}",
                out.written
            )))
        }
        Err(Error::Xrpc(e)) => super::report::refusal(&e),
        Err(e) => e.into_response(),
    }
}
