//! The account screen's Standing tab, beside the
//! inbox preview: standing with its terms, `accountStrike`, the
//! strike history (events with strikes on any of the DID's subjects), and
//! the reporter mute with its expiry and the Mute / Unmute reporter forms
//! (moderator+; they post to the action panel's path, so the server checks
//! the role again). Read only: no view writes a row or a notification.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::actions::ACTION_PATH;
use super::status::StatusView;
use super::{UiState, no_store, page, render, signed_in};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::events::is_permanent_end;
use crate::model::inbox::standing::{account_state, derive, strike_terms};
use crate::model::strikes::account_strike;
use crate::xrpc::compat::time;
use crate::xrpc::moderation::{Params, query_event_rows, split_policies};

/// The tab's path.
pub const STANDING_PATH: &str = "/ui/subject/standing";

/// One strike event.
#[derive(Debug, Clone)]
pub struct StrikeLine {
    /// When.
    pub at: String,
    /// The subject (a DID or an at-URI).
    pub subject: String,
    /// The event type's short name.
    pub action: String,
    /// Its policies.
    pub policies: String,
    /// Its severity level.
    pub severity: String,
    /// Its strike count.
    pub count: i32,
    /// When its strikes expire, or empty.
    pub expires: String,
}

/// The tab.
#[derive(Template)]
#[template(path = "standing.html")]
pub struct StandingTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The member.
    pub did: &'a str,
    /// The member's role.
    pub role: &'a str,
    /// The account.
    pub account: &'a str,
    /// The Subject tab's link.
    pub subject_link: String,
    /// The Inbox preview's link.
    pub inbox_link: String,
    /// The standing.
    pub standing: &'static str,
    /// The terms, each a line.
    pub terms: Vec<String>,
    /// `accountStrike`: active, total, first, last (empty: no row).
    pub strike: Vec<(&'static str, String)>,
    /// The strike history, newest first.
    pub history: Vec<StrikeLine>,
    /// How long the reporter mute runs ("permanently", or "until" and a time), or empty.
    pub reporter_muted_until: String,
    /// The member may mute and unmute reporters.
    pub enforce: bool,
    /// The panels' form target.
    pub action_path: &'static str,
}

/// The tab's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct StandingQuery {
    /// The account's DID.
    pub did: String,
}

/// A reporter mute's end in words: "permanently", or "until" and a time.
fn muted_for(t: DateTime<Utc>) -> String {
    if is_permanent_end(t) {
        "permanently".to_owned()
    } else {
        format!("until {}", time(t))
    }
}

fn when(t: Option<DateTime<Utc>>) -> String {
    t.map(time).unwrap_or_default()
}

/// `GET /ui/subject/standing?did=…`.
pub async fn standing(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<StandingQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !q.did.starts_with("did:") {
        return no_store(page(StatusCode::BAD_REQUEST, "standing", "Not a DID."));
    }
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let now = crate::xrpc::compat::db_now(&st.pool).await?;
        let mut conn = st.pool.acquire().await?;
        // The selected labeler's standing (one per labeler).
        let row = account_state(&mut conn, s.labeler_id, &q.did).await?;
        let terms = strike_terms(&mut conn, s.labeler_id, &q.did).await?;
        let standing = derive(row.as_ref(), terms, now).as_str();
        let mut lines = Vec::new();
        if let Some(r) = &row {
            if r.takendown {
                lines.push(match r.suspend_until {
                    Some(t) => format!("Suspended until {}", time(t)),
                    None => "Taken down".to_owned(),
                });
            }
            if let Some(t) = r.mute_until.filter(|t| *t > now) {
                lines.push(format!("Muted until {}", time(t)));
            }
            if let Some(t) = r.mute_reporting_until.filter(|t| *t > now) {
                lines.push(format!("Reporting muted {}", muted_for(t)));
            }
        }
        let th = |t: Option<u64>| t.map_or_else(|| "none".to_owned(), |t| t.to_string());
        lines.push(format!(
            "Active strikes {} (warning at {}, at risk at {})",
            terms.count,
            th(terms.warning),
            th(terms.at_risk)
        ));
        let strike = match account_strike(&mut conn, s.labeler_id, &q.did).await? {
            Some(a) => vec![
                ("Active", a.active_strike_count.to_string()),
                ("Total", a.total_strike_count.to_string()),
                ("First strike", when(a.first_strike_at)),
                ("Last strike", when(a.last_strike_at)),
            ],
            None => Vec::new(),
        };
        let p = Params::from_pairs(vec![
            ("subject".into(), q.did.clone()),
            ("includeAllUserRecords".into(), "true".into()),
            ("withStrike".into(), "true".into()),
            ("limit".into(), "100".into()),
        ]);
        let (rows, _) = query_event_rows(&st.pool, s.labeler_id, &p).await?;
        let history = rows
            .iter()
            .map(|r| StrikeLine {
                at: time(r.created_at),
                subject: r.key.view_subject(&r.meta).to_param(),
                action: r.action.clone(),
                policies: split_policies(r.policies.as_deref()).join(", "),
                severity: r.severity_level.clone().unwrap_or_default(),
                count: r.strike_count.unwrap_or(0),
                expires: when(r.strike_expires_at),
            })
            .collect();
        let link = |path: &str| {
            let mut s = url::form_urlencoded::Serializer::new(String::new());
            s.append_pair(
                if path == "/ui/subject" {
                    "subject"
                } else {
                    "did"
                },
                &q.did,
            );
            format!("{path}?{}", s.finish())
        };
        Ok::<_, Error>(no_store(render(
            StatusCode::OK,
            &StandingTemplate {
                status: &status,
                csrf: &s.csrf,
                role: s.role.as_str(),
                did: &s.did,
                account: &q.did,
                subject_link: link("/ui/subject"),
                inbox_link: link(super::inbox::INBOX_PATH),
                standing,
                terms: lines,
                strike,
                history,
                reporter_muted_until: row
                    .as_ref()
                    .and_then(|r| r.mute_reporting_until)
                    .filter(|t| *t > now)
                    .map(muted_for)
                    .unwrap_or_default(),
                enforce: s.role.has(Permission::Mutes),
                action_path: ACTION_PATH,
            },
        )))
    }
    .await;
    r.unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests;
