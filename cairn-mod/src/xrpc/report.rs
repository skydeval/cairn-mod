//! The report layer's XRPC surface: `tools.ozone.report.*`
//! and `tools.ozone.queue.*`.
//!
//! - [`views`]: `reportView`, `reportActivityView`, `queueView` and the two
//!   `assignmentView`s, built from stored rows through the compat builders.
//! - [`reads`]: `queryReports`, `getReport`, `getLatestReport`.
//! - [`activities`]: `createActivity`, `listActivities`, `queryActivities`.
//! - [`moderator_activity`], `queryModeratorActivity`.
//! - [`close`]: `closeReports`, in batches; [`close_one`]: `closeReport`.
//! - [`claims`]: `report.assignModerator`, `unassignModerator`,
//!   `getAssignments`.
//! - [`membership`]: `queue.assignModerator`, `unassignModerator`,
//!   `getAssignments`.
//! - [`queues`]: `listQueues`, `createQueue`, `updateQueue`.
//! - [`moves`]: `deleteQueue`, `reassignQueue`, `routeReports`.
//! - [`stats`]: `getLiveStats`, `getHistoricalStats`, `getStatGroupDetails`,
//!   `refreshStats`, `moderation.getReporterStats` and `moderation.getAccountTimeline`.
//!
//! [`routes`] adds them to the public origin's router. Every handler is a
//! report-layer call: no E1 call, no mode check, no admission.

pub mod activities;
pub mod claims;
pub mod close;
pub mod close_one;
pub mod membership;
pub mod moderator_activity;
pub mod moves;
pub mod queues;
pub mod reads;
pub mod stats;
pub mod views;

#[cfg(test)]
mod surface_tests;

use axum::Router;
use axum::routing::{get, post};

use super::AppState;

/// The report layer's routes, before the `501` fallback.
pub fn routes(r: Router<AppState>) -> Router<AppState> {
    let x = |nsid: &str| format!("/xrpc/{nsid}");
    r.route(&x(reads::QUERY_REPORTS), get(reads::query_reports))
        .route(&x(reads::GET_REPORT), get(reads::get_report))
        .route(&x(reads::GET_LATEST_REPORT), get(reads::get_latest_report))
        .route(
            &x(activities::CREATE_ACTIVITY),
            post(activities::create_activity),
        )
        .route(
            &x(activities::LIST_ACTIVITIES),
            get(activities::list_activities),
        )
        .route(
            &x(activities::QUERY_ACTIVITIES),
            get(activities::query_activities),
        )
        .route(&x(close::CLOSE_REPORTS), post(close::close_reports))
        .route(&x(close_one::CLOSE_REPORT), post(close_one::close_report))
        .route(
            &x(moderator_activity::QUERY_MODERATOR_ACTIVITY),
            get(moderator_activity::query_moderator_activity),
        )
        .route(&x(claims::ASSIGN_MODERATOR), post(claims::assign_moderator))
        .route(
            &x(claims::UNASSIGN_MODERATOR),
            post(claims::unassign_moderator),
        )
        .route(&x(claims::GET_ASSIGNMENTS), get(claims::get_assignments))
        .route(
            &x(membership::QUEUE_ASSIGN_MODERATOR),
            post(membership::assign_moderator),
        )
        .route(
            &x(membership::QUEUE_UNASSIGN_MODERATOR),
            post(membership::unassign_moderator),
        )
        .route(
            &x(membership::QUEUE_GET_ASSIGNMENTS),
            get(membership::get_assignments),
        )
        .route(&x(queues::LIST_QUEUES), get(queues::list_queues))
        .route(&x(queues::CREATE_QUEUE), post(queues::create_queue))
        .route(&x(queues::UPDATE_QUEUE), post(queues::update_queue))
        .route(&x(moves::DELETE_QUEUE), post(moves::delete_queue))
        .route(&x(moves::REASSIGN_QUEUE), post(moves::reassign_queue))
        .route(&x(moves::ROUTE_REPORTS), post(moves::route_reports))
        .route(&x(stats::GET_LIVE_STATS), get(stats::get_live_stats))
        .route(
            &x(stats::GET_HISTORICAL_STATS),
            get(stats::get_historical_stats),
        )
        .route(
            &x(stats::GET_STAT_GROUP_DETAILS),
            get(stats::get_stat_group_details),
        )
        .route(&x(stats::REFRESH_STATS), post(stats::refresh_stats))
        .route(
            &x(stats::GET_REPORTER_STATS),
            get(stats::get_reporter_stats),
        )
        .route(
            &x(stats::GET_ACCOUNT_TIMELINE),
            get(stats::get_account_timeline),
        )
}
