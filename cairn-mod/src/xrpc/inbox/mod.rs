//! The moderation inbox, `tools.ozone.inbox.*`, and
//! `tools.ozone.moderation.getSubjects`.
//!
//! It supersedes an earlier partial author inbox. The parts:
//!
//! - [`access`]: the caller and the `did` preview;
//! - [`cursor`]: the opaque `<microseconds>::<id>` keyset cursors;
//! - [`time`]: millisecond serving and comparison;
//! - [`seen`]: the sections and their watermarks;
//! - one module per endpoint group.
//!
//! **Reads only read.** No read path checks the mode, calls E1, E5,
//! prism, a PDS or an appview, or writes a row. Read-time "now" is one
//! database clock read per request ([`crate::xrpc::compat::db_now`]).
//! Unknown query parameters are ignored, as the report layer's reads do.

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
mod labelers_tests;
#[cfg(test)]
mod tests;

use axum::Router;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use super::AppState;
use crate::error::Error;
use crate::model::inbox::appeal::INBOX_APPEAL_REASON;
use crate::model::labeler::PRIMARY;
use crate::model::labeler::registry::{Kind, Side};
use crate::model::labels::identity::kind_for_uri;
use crate::model::labels::{LabelerKind, active_rows};

use self::subjects::ENFORCEMENT_VALUES;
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

/// One moderation labeler as the inbox reads it: its items
/// name its public DID as `src`, and a kryphocron post's labels are its
/// twin's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxLabeler {
    /// `labeler.id`.
    pub id: i64,
    /// Its public DID.
    pub public: String,
    /// Its twin's DID, when it has one.
    pub kryphocron: Option<String>,
    /// Whether `tools.ozone.report.defs#reasonAppeal` is one of its reasons
    /// (per labeler).
    pub reason_listed: bool,
}

impl InboxLabeler {
    /// The labeler of `st`'s origin.
    pub fn origin(st: &AppState) -> Self {
        Self {
            id: st.origin.labeler_id,
            public: st.origin.did.clone(),
            kryphocron: st.origin.twin.clone(),
            reason_listed: st.reasons.get().accepts(INBOX_APPEAL_REASON),
        }
    }

    /// The label values active at `now` that this labeler has on `uri` (an
    /// account's DID, or an at-URI), sorted, without `!takedown` and
    /// `!suspend`: a kryphocron post's are its twin's.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn active_labels(
        &self,
        conn: &mut PgConnection,
        uri: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, sqlx::Error> {
        let src = match kind_for_uri(uri) {
            Ok(LabelerKind::Public) => Some(self.public.as_str()),
            Ok(LabelerKind::Kryphocron) => self.kryphocron.as_deref(),
            Err(_) => None,
        };
        let Some(src) = src else {
            return Ok(Vec::new());
        };
        let mut labels: Vec<String> = active_rows(conn, src, uri, &[], Some(now))
            .await?
            .into_iter()
            .map(|(_, v)| v)
            .filter(|v| !ENFORCEMENT_VALUES.contains(&v.as_str()))
            .collect();
        labels.sort();
        labels.dedup();
        Ok(labels)
    }
}

/// Every moderation labeler of the instance, by id (the origin's from
/// `st` itself, the others from the registry).
pub fn moderation_labelers(st: &AppState) -> Vec<InboxLabeler> {
    let mut out = vec![InboxLabeler::origin(st)];
    for l in st.registry.labelers() {
        if l.id == st.origin.labeler_id || l.kind != Kind::Moderation {
            continue;
        }
        let Some(public) = l.identity(Side::Public) else {
            continue;
        };
        out.push(InboxLabeler {
            id: l.id,
            public: public.did.clone(),
            kryphocron: l.identity(Side::Kryphocron).map(|i| i.did.clone()),
            reason_listed: st
                .registry
                .entry(l.id)
                .is_some_and(|e| e.reasons.get().accepts(INBOX_APPEAL_REASON)),
        });
    }
    out.sort_by_key(|l| l.id);
    out
}

/// The labelers a list call reads: on the primary's
/// origin, a caller's own inbox aggregates every moderation labeler; on
/// another labeler's origin, that labeler's items only. A member's preview
/// of another account reads the origin's labeler only, so a preview never
/// reaches a case space beyond the origin's.
pub fn list_scope(st: &AppState, viewer: &access::Viewer) -> Vec<InboxLabeler> {
    if st.origin.labeler_id == PRIMARY && !viewer.is_preview() {
        moderation_labelers(st)
    } else {
        vec![InboxLabeler::origin(st)]
    }
}

/// The ids of `scope`.
pub fn ids(scope: &[InboxLabeler]) -> Vec<i64> {
    scope.iter().map(|l| l.id).collect()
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
