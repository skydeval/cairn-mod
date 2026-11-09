//! The moderation inbox, `tools.ozone.inbox.*` (,,
//!), and `tools.ozone.moderation.getSubjects`.
//!
//! It supersedes  partial author inbox. The parts:
//!
//! - [`access`]: the caller and the `did` preview;
//! - [`cursor`]: the opaque `<microseconds>::<id>` keyset cursors;
//! - [`time`]: millisecond serving and comparison;
//! - [`seen`]: the sections and their watermarks;
//! - one module per endpoint group.
//!
//! **Reads only read.** No read path checks the mode, calls E1, E5,
//! prism, a PDS or an appview, or writes a row. Read-time "now" is one
//! database clock read per request ([`crate::xrpc::compat::db_now`], S13).
//! Unknown query parameters are ignored, as 2b does.

pub mod access;
pub mod appeal;
pub mod cursor;
pub mod notifications;
pub mod record;
pub mod reports;
pub mod seen;
pub mod status;
pub mod subjects;
pub mod time;

#[cfg(test)]
mod tests;

use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use super::AppState;
use crate::error::Error;

pub use self::subjects::{GET_ACTIONED_SUBJECT, LIST_ACTIONED_SUBJECTS};

/// `tools.ozone.inbox.getUnreadCount`.
pub const GET_UNREAD_COUNT: &str = "tools.ozone.inbox.getUnreadCount";
/// `tools.ozone.inbox.listNotifications`.
pub const LIST_NOTIFICATIONS: &str = "tools.ozone.inbox.listNotifications";
/// `tools.ozone.inbox.updateSeen`.
pub const UPDATE_SEEN: &str = "tools.ozone.inbox.updateSeen";
/// `tools.ozone.inbox.getNotificationPreferences`.
pub const GET_NOTIFICATION_PREFERENCES: &str = "tools.ozone.inbox.getNotificationPreferences";
/// `tools.ozone.inbox.putNotificationPreferences`.
pub const PUT_NOTIFICATION_PREFERENCES: &str = "tools.ozone.inbox.putNotificationPreferences";
/// `tools.ozone.inbox.getAccountStatus`.
pub const GET_ACCOUNT_STATUS: &str = "tools.ozone.inbox.getAccountStatus";
/// `tools.ozone.inbox.listReports`.
pub const LIST_REPORTS: &str = "tools.ozone.inbox.listReports";
/// `tools.ozone.inbox.getReport`.
pub const GET_REPORT: &str = "tools.ozone.inbox.getReport";
/// `tools.ozone.inbox.appealActionedSubject`.
pub const APPEAL_ACTIONED_SUBJECT: &str = "tools.ozone.inbox.appealActionedSubject";

/// Both labelers' DIDs: the public one is also the service DID every view
/// names as `src`.
#[derive(Debug, Clone, Copy)]
pub struct Dids<'a> {
    /// The public labeler (the service DID).
    pub public: &'a str,
    /// The private labeler.
    pub private: &'a str,
}

impl<'a> Dids<'a> {
    /// The two DIDs of `st`'s configuration.
    pub fn of(st: &'a AppState) -> Self {
        Self {
            public: st.config.service.did.as_str(),
            private: st.config.private_labeler.did.as_str(),
        }
    }
}

pub(crate) fn internal(e: impl Into<Error>) -> Response {
    let e: Error = e.into();
    e.into_response()
}

/// The inbox read routes on the public origin.
pub fn routes(r: Router<AppState>) -> Router<AppState> {
    r.route(
        &format!("/xrpc/{LIST_ACTIONED_SUBJECTS}"),
        get(subjects::list_actioned_subjects),
    )
    .route(
        &format!("/xrpc/{GET_ACTIONED_SUBJECT}"),
        get(subjects::get_actioned_subject),
    )
    .route(
        &format!("/xrpc/{GET_UNREAD_COUNT}"),
        get(notifications::get_unread_count),
    )
    .route(
        &format!("/xrpc/{LIST_NOTIFICATIONS}"),
        get(notifications::list_notifications),
    )
    .route(
        &format!("/xrpc/{UPDATE_SEEN}"),
        post(notifications::update_seen),
    )
    .route(
        &format!("/xrpc/{GET_NOTIFICATION_PREFERENCES}"),
        get(notifications::get_notification_preferences),
    )
    .route(
        &format!("/xrpc/{PUT_NOTIFICATION_PREFERENCES}"),
        post(notifications::put_notification_preferences),
    )
    .route(&format!("/xrpc/{LIST_REPORTS}"), get(reports::list_reports))
    .route(&format!("/xrpc/{GET_REPORT}"), get(reports::get_report))
    .route(
        &format!("/xrpc/{GET_ACCOUNT_STATUS}"),
        get(status::get_account_status),
    )
}
