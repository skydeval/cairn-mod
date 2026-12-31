//! The stats calls:
//! `tools.ozone.report.getLiveStats`, `getHistoricalStats`,
//! `getStatGroupDetails`, `refreshStats`, and `tools.ozone.moderation.getReporterStats` and `getAccountTimeline`.
//!
//! Every call needs an active team member (triage+, `401` otherwise);
//! `moderatorDid` needs an admin (`403 Forbidden` "Unauthorized", as
//! Ozone's `ForbiddenError`); `refreshStats` needs moderator+ (`401
//! AuthenticationRequired`; Ozone throws a plain error, a `500`; a
//! deliberate divergence). Each is a read of `report_stat`, `report`, `report_activity`,
//! `moderation_event` and `hosting_event`: no E1, E5, prism, PDS or
//! appview call, no mode check, and the timeline's only network call
//! is the PLC audit log.
//!
//! `getStatGroupDetails` counts the reports themselves, when asked: unmuted
//! ones received in a range of UTC days, in any status, by reason, leaving
//! out those in a strict queue the caller isn't a member of.

#[cfg(test)]
mod tests;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::DateTime;
use serde::Deserialize;
use serde_json::{Value, json};

#[cfg(test)]
use crate::auth::roles::Role;
use crate::auth::roles::{Grants, Permission, require};
use crate::error::{Error, XrpcError};
use crate::model::queues::{QueueAccess, queue_not_found};
use crate::stats::compute::day_bounds;
use crate::stats::groups::Group;
use crate::stats::read::{self, BreakdownQuery, HistoryQuery};
use crate::stats::view::{historical_stats, live_stats};
use crate::xrpc::moderation::Params;
use crate::xrpc::{AppState, caller};

/// `tools.ozone.report.getLiveStats`.
pub const GET_LIVE_STATS: &str = "tools.ozone.report.getLiveStats";
/// `tools.ozone.report.getHistoricalStats`.
pub const GET_HISTORICAL_STATS: &str = "tools.ozone.report.getHistoricalStats";
/// `tools.ozone.report.getStatGroupDetails`.
pub const GET_STAT_GROUP_DETAILS: &str = "tools.ozone.report.getStatGroupDetails";
/// `tools.ozone.report.refreshStats`.
pub const REFRESH_STATS: &str = "tools.ozone.report.refreshStats";
/// `tools.ozone.moderation.getReporterStats`.
pub const GET_REPORTER_STATS: &str = "tools.ozone.moderation.getReporterStats";
/// `tools.ozone.moderation.getAccountTimeline`.
pub const GET_ACCOUNT_TIMELINE: &str = "tools.ozone.moderation.getAccountTimeline";

/// The most calendar days one `getStatGroupDetails` covers.
pub const MAX_DETAILS_DAYS: i64 = 120;
/// The most reasons one `getStatGroupDetails` takes.
pub const MAX_DETAILS_TYPES: usize = 100;

/// `403 Forbidden` "Unauthorized" (Ozone's).
pub fn forbidden() -> XrpcError {
    XrpcError::new(StatusCode::FORBIDDEN, "Forbidden", Some("Unauthorized"))
}

/// Whether `s` is a DID (lexicon `did` format).
pub fn is_did(s: &str) -> bool {
    crate::config::Did::parse(s).is_some()
}

/// The group a stats read selects for a caller with `role`.
///
/// # Errors
///
/// A bad `queueId` or `moderatorDid` (`400`); `moderatorDid` from a
/// non-admin (`403`).
pub fn requested_group(role: impl Into<Grants>, p: &Params) -> Result<Group, XrpcError> {
    let role: Grants = role.into();
    let queue_id = p
        .int("queueId")?
        .map(|q| {
            i32::try_from(q).map_err(|_| XrpcError::invalid_request("queueId is out of range"))
        })
        .transpose()?;
    let moderator = p.one("moderatorDid");
    if let Some(m) = moderator {
        if !is_did(m) {
            return Err(XrpcError::invalid_request("moderatorDid must be a DID"));
        }
        if !role.has(Permission::StatsModerators) {
            return Err(forbidden());
        }
    }
    Ok(Group::of_request(
        queue_id,
        moderator,
        &p.all("reportTypes"),
    ))
}

async fn stats_member(st: &AppState, headers: &HeaderMap, nsid: &str) -> Result<Grants, XrpcError> {
    let c = caller(st, headers, nsid).await?;
    require(c.role, Permission::Stats)
}

fn answer(r: Result<Value, Error>) -> Response {
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// The `getLiveStats` answer: `{stats: liveStats}`, `{stats: {}}` with no
/// row for today.
///
/// # Errors
///
/// As [`requested_group`], or a database error.
pub async fn live_stats_body(
    st: &AppState,
    role: impl Into<Grants>,
    p: &Params,
) -> Result<Value, Error> {
    let group = requested_group(role, p)?;
    let row = read::live(&st.pool, st.origin.labeler_id, &group).await?;
    Ok(json!({"stats": live_stats(row.as_ref())}))
}

/// `GET /xrpc/tools.ozone.report.getLiveStats`.
pub async fn get_live_stats(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let role = match stats_member(&st, &headers, GET_LIVE_STATS).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    answer(live_stats_body(&st, role, &Params::parse(q.as_deref())).await)
}

/// Parse a `<epoch ms>::<id>` cursor (`ComputedAtIdKeyset`): exactly two
/// parts, each a whole decimal integer in range.
///
/// # Errors
///
/// `400 InvalidRequest` "Malformed cursor".
pub fn parse_history_cursor(c: &str) -> Result<(DateTime<chrono::Utc>, i64), XrpcError> {
    let bad = || XrpcError::invalid_request("Malformed cursor");
    let parts: Vec<&str> = c.split("::").collect();
    let [t, id] = parts.as_slice() else {
        return Err(bad());
    };
    let whole = |s: &str| {
        let digits = s.strip_prefix('-').unwrap_or(s);
        !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
    };
    if !whole(t) || !whole(id) {
        return Err(bad());
    }
    let ms: i64 = t.parse().map_err(|_| bad())?;
    let id: i64 = id.parse().map_err(|_| bad())?;
    let t = DateTime::from_timestamp_millis(ms).ok_or_else(bad)?;
    Ok((t, id))
}

/// The `getHistoricalStats` answer.
///
/// # Errors
///
/// A bad parameter or cursor (`400`), `moderatorDid` from a non-admin
/// (`403`), or a database error.
pub async fn historical_stats_body(
    st: &AppState,
    role: impl Into<Grants>,
    p: &Params,
) -> Result<Value, Error> {
    let group = requested_group(role, p)?;
    let start = p.time("startDate")?.map(|t| t.date_naive());
    let end = p.time("endDate")?.map(|t| t.date_naive());
    let limit = p.limit(30, 100)?;
    let after = p.one("cursor").map(parse_history_cursor).transpose()?;
    let rows = read::history(
        &st.pool,
        st.origin.labeler_id,
        &group,
        &HistoryQuery {
            start,
            end,
            after,
            limit,
        },
    )
    .await?;
    let mut body = json!({
        "stats": rows.iter().map(|s| historical_stats(&s.row)).collect::<Vec<_>>(),
    });
    if let Some(last) = rows.last() {
        body["cursor"] = format!("{}::{}", last.row.computed_at.timestamp_millis(), last.id).into();
    }
    Ok(body)
}

/// `GET /xrpc/tools.ozone.report.getHistoricalStats`.
pub async fn get_historical_stats(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let role = match stats_member(&st, &headers, GET_HISTORICAL_STATS).await {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    answer(historical_stats_body(&st, role, &Params::parse(q.as_deref())).await)
}

/// The group a `getStatGroupDetails` call by a holder of `grants` selects:
/// at most one of `queueId`, `moderatorDid` and `reportTypes`.
fn details_group(grants: Grants, p: &Params) -> Result<Group, XrpcError> {
    for k in [
        "queueId",
        "moderatorDid",
        "reportTypes",
        "startDate",
        "endDate",
    ] {
        if p.has_empty(k) {
            return Err(XrpcError::invalid_request(format!("{k} must not be empty")));
        }
    }
    let types = p.all("reportTypes");
    if types.len() > MAX_DETAILS_TYPES {
        return Err(XrpcError::invalid_request(format!(
            "reportTypes takes at most {MAX_DETAILS_TYPES} values"
        )));
    }
    let queue = p.int("queueId")?;
    if queue.is_some_and(|q| q < -1) {
        return Err(XrpcError::invalid_request("queueId must be at least -1"));
    }
    let selected = [
        queue.is_some(),
        p.one("moderatorDid").is_some(),
        !types.is_empty(),
    ];
    if selected.iter().filter(|s| **s).count() > 1 || queue == Some(0) {
        return Err(XrpcError::invalid_request("Select at most one stat group"));
    }
    requested_group(grants, p)
}

/// The `getStatGroupDetails` answer for the member `did` with `grants`.
///
/// # Errors
///
/// A bad parameter, more than one group or a bad range (`400`), a queue
/// that is missing or hidden from the caller (`400 QueueNotFound`),
/// `moderatorDid` from a non-admin (`403`), or a database error.
pub async fn stat_group_details_body(
    st: &AppState,
    did: &str,
    grants: impl Into<Grants>,
    p: &Params,
) -> Result<Value, Error> {
    let grants: Grants = grants.into();
    let labeler_id = st.origin.labeler_id;
    let group = details_group(grants, p)?;
    let start = p.time("startDate")?.map(|t| t.date_naive());
    let end = p.time("endDate")?.map(|t| t.date_naive());
    let access = QueueAccess::for_caller(&st.pool, did, grants).await?;
    if let Some(q) = group.queue_id.filter(|q| *q > 0) {
        access.assert_queue(q)?;
        if !read::queue_exists(&st.pool, labeler_id, q).await? {
            return Err(queue_not_found().into());
        }
    }
    let computed_at = crate::xrpc::compat::db_now(&st.pool).await?;
    let today = computed_at.date_naive();
    let (start, end) = (start.unwrap_or(today), end.unwrap_or(today));
    let days = (end - start).num_days() + 1;
    if !(1..=MAX_DETAILS_DAYS).contains(&days) {
        return Err(XrpcError::invalid_request(format!(
            "Date range must be ordered and include at most {MAX_DETAILS_DAYS} calendar days"
        ))
        .into());
    }
    let rows = read::breakdown(
        &st.pool,
        labeler_id,
        &BreakdownQuery {
            group: &group,
            hidden: access.hidden(),
            start,
            end,
        },
    )
    .await?;
    let midnight = |d| crate::xrpc::compat::time(day_bounds(d).0);
    Ok(json!({
        "computedAt": crate::xrpc::compat::time(computed_at),
        "startDate": midnight(start),
        "endDate": midnight(end),
        "reportTypeBreakdown": {
            "totalCount": rows.iter().map(|(_, n)| n).sum::<i64>(),
            "stats": rows
                .iter()
                .map(|(t, n)| json!({"reportType": t, "inboundCount": n}))
                .collect::<Vec<_>>(),
        },
    }))
}

/// `GET /xrpc/tools.ozone.report.getStatGroupDetails`.
pub async fn get_stat_group_details(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let c = match caller(&st, &headers, GET_STAT_GROUP_DETAILS).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let grants = match require(c.role, Permission::Stats) {
        Ok(g) => g,
        Err(e) => return e.into_response(),
    };
    answer(stat_group_details_body(&st, &c.did, grants, &Params::parse(q.as_deref())).await)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshInput {
    start_date: String,
    end_date: String,
    #[serde(default)]
    queue_ids: Vec<i32>,
}

/// `POST /xrpc/tools.ozone.report.refreshStats`: `{}`.
pub async fn refresh_stats(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let c = match caller(&st, &headers, REFRESH_STATS).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require(c.role, Permission::StatsRefresh) {
        return e.into_response();
    }
    let input: RefreshInput =
        match crate::xrpc::input::read_json(&body, crate::xrpc::input::DEFAULT_JSON_LIMIT) {
            Ok(i) => i,
            Err(e) => return e.into_response(),
        };
    let r = async {
        let start = crate::stats::refresh::parse_date("startDate", &input.start_date)?;
        let end = crate::stats::refresh::parse_date("endDate", &input.end_date)?;
        crate::stats::refresh::refresh(
            &st.pool,
            st.origin.labeler_id,
            start,
            end,
            &input.queue_ids,
        )
        .await?;
        Ok::<_, Error>(json!({}))
    }
    .await;
    answer(r)
}

/// The `getReporterStats` answer for `dids` (1 to 100 DIDs; the service
/// function itself answers `{stats: []}` for none, the UI's case).
///
/// # Errors
///
/// A database error.
pub async fn reporter_stats_body(st: &AppState, dids: &[String]) -> Result<Value, Error> {
    let stats = crate::stats::reporter::reporter_stats(
        &st.pool,
        st.origin.labeler_id,
        dids,
        st.config.stats.reporter_window_days,
    )
    .await?;
    Ok(
        json!({"stats": stats.iter().map(crate::stats::reporter::ReporterStats::view).collect::<Vec<_>>()}),
    )
}

/// `GET /xrpc/tools.ozone.moderation.getReporterStats`.
pub async fn get_reporter_stats(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(e) = stats_member(&st, &headers, GET_REPORTER_STATS).await {
        return e.into_response();
    }
    let dids = Params::parse(q.as_deref()).all("dids");
    if dids.is_empty() {
        return XrpcError::invalid_request("Params must have the property \"dids\"")
            .into_response();
    }
    if dids.len() > crate::stats::reporter::MAX_DIDS {
        return XrpcError::invalid_request("dids takes at most 100 values").into_response();
    }
    if !dids.iter().all(|d| is_did(d)) {
        return XrpcError::invalid_request("dids must be DIDs").into_response();
    }
    answer(reporter_stats_body(&st, &dids).await)
}

/// `GET /xrpc/tools.ozone.moderation.getAccountTimeline`.
pub async fn get_account_timeline(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(e) = stats_member(&st, &headers, GET_ACCOUNT_TIMELINE).await {
        return e.into_response();
    }
    let p = Params::parse(q.as_deref());
    let Some(did) = p.one("did").filter(|d| is_did(d)) else {
        return XrpcError::invalid_request("did must be a DID").into_response();
    };
    let r = crate::stats::timeline::account_timeline(
        &st.pool,
        st.origin.labeler_id,
        st.auth.resolver(),
        did,
    )
    .await
    .map(|t| t.view())
    .map_err(Error::from);
    answer(r)
}
