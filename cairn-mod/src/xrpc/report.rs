//! The report layer's XRPC surface: `tools.ozone.report.*`
//! and `tools.ozone.queue.*`.
//!
//! - [`views`]: `reportView`, `reportActivityView`, `queueView` and the two
//!   `assignmentView`s, built from stored rows through the compat builders
//!  .
//! - [`reads`]: `queryReports`, `getReport`, `getLatestReport` (,
//!  ).
//!
//! - [`activities`]: `createActivity`, `listActivities`, `queryActivities`
//!  .
//! - [`close`]: `closeReports`, in batches.
//!
//! [`routes`] adds them to the public origin's router. Every handler is a
//! report-layer call: no E1 call, no mode check, no admission.

pub mod activities;
pub mod close;
pub mod reads;
pub mod views;

use axum::Router;
use axum::routing::{get, post};

use super::AppState;

/// The report layer's routes, before the `501` fallback.
pub fn routes(r: Router<AppState>) -> Router<AppState> {
    r.route(
        &format!("/xrpc/{}", reads::QUERY_REPORTS),
        get(reads::query_reports),
    )
    .route(
        &format!("/xrpc/{}", reads::GET_REPORT),
        get(reads::get_report),
    )
    .route(
        &format!("/xrpc/{}", reads::GET_LATEST_REPORT),
        get(reads::get_latest_report),
    )
    .route(
        &format!("/xrpc/{}", activities::CREATE_ACTIVITY),
        post(activities::create_activity),
    )
    .route(
        &format!("/xrpc/{}", activities::LIST_ACTIVITIES),
        get(activities::list_activities),
    )
    .route(
        &format!("/xrpc/{}", activities::QUERY_ACTIVITIES),
        get(activities::query_activities),
    )
    .route(
        &format!("/xrpc/{}", close::CLOSE_REPORTS),
        post(close::close_reports),
    )
}
