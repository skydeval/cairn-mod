//! The report layer's XRPC surface: `tools.ozone.report.*`
//! and `tools.ozone.queue.*`.
//!
//! - [`views`]: `reportView`, `reportActivityView`, `queueView` and the two
//!   `assignmentView`s, built from stored rows through the compat builders
//!  .
//! - [`reads`]: `queryReports`, `getReport`, `getLatestReport` (,
//!  ).
//! - [`activities`]: `createActivity`, `listActivities`, `queryActivities`
//!  .
//! - [`close`]: `closeReports`, in batches.
//! - [`claims`]: `report.assignModerator`, `unassignModerator`,
//!   `getAssignments`.
//! - [`membership`]: `queue.assignModerator`, `unassignModerator`,
//!   `getAssignments`.
//! - [`queues`]: `listQueues`, `createQueue`, `updateQueue`.
//! - [`moves`]: `deleteQueue`, `reassignQueue`, `routeReports`
//!  .
//!
//! [`routes`] adds them to the public origin's router. Every handler is a
//! report-layer call: no E1 call, no mode check, no admission. The
//! stats calls (`getLiveStats`, `getHistoricalStats`, `refreshStats`) stay
//! `501` until .

pub mod activities;
pub mod claims;
pub mod close;
pub mod membership;
pub mod moves;
pub mod queues;
pub mod reads;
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
}
