//! An account's Age assurance card on its subject screen: the state and
//! who set it, then its age-assurance events on the selected labeler,
//! newest first.
//!
//! - An attempt shows its time, status, access and attempt id; its IPs and
//!   user agents sit behind a "Show details" toggle, and only for a member
//!   holding `privacy.view` on the labeler ([`crate::auth::privacy`]). The
//!   screen is served `no-store`, as every subject screen is.
//! - An attempt whose details a purge removed shows "details purged by
//!   event N", with nothing else of it.
//! - The Override and Purge forms are the action panel's drawers (so every
//!   case layout offers them too, [`super::registry`]); the card says where
//!   they are when the member may use them.
//!
//! Nothing shows on an Umbrae or a labels-only labeler, which hold no age
//! assurance, nor for an account with no age-assurance event and the state
//! `unknown`.

use askama::Template;

use super::UiState;
use super::screens::when;
use super::session::Session;
use crate::auth::privacy::Privacy;
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::age_assurance::{self as age, Attempt, StoredEvent};
use crate::model::events::read_status;
use crate::model::subject::Subject;

/// One event as the card lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardLine {
    /// The event id.
    pub id: i64,
    /// When.
    pub at: String,
    /// `attempt`, `override` or `purge`.
    pub kind: &'static str,
    /// The writer's DID (shown by its handle).
    pub by: String,
    /// The status set, or empty.
    pub status: String,
    /// The access level, or empty.
    pub access: String,
    /// An attempt's id, or empty.
    pub attempt_id: String,
    /// An attempt's `createdAt`, or empty.
    pub created_at: String,
    /// The comment, or empty.
    pub comment: String,
    /// The purge that removed an attempt's details, or 0.
    pub purged_by: i64,
    /// An attempt's IPs and user agents, `(field, value)`, for a member
    /// holding `privacy.view`; else empty.
    pub private: Vec<(&'static str, String)>,
    /// An attempt held IPs or user agents the member may not read.
    pub private_hidden: bool,
}

/// The card.
#[derive(Template)]
#[template(path = "age_assurance_card.html")]
pub struct CardTemplate<'a> {
    /// The state.
    pub state: &'a str,
    /// The state's pill class.
    pub tone: &'static str,
    /// Who set it, in words.
    pub set_by: &'a str,
    /// The events.
    pub lines: &'a [CardLine],
    /// The member may override.
    pub can_override: bool,
    /// The member may purge.
    pub can_purge: bool,
}

/// The pill class of a state.
pub fn tone(state: &str) -> &'static str {
    match state {
        "assured" => "fine",
        "blocked" => "red",
        "pending" | "reset" => "amber",
        _ => "",
    }
}

/// Who set the state, in words.
pub fn set_by(updated_by: Option<&str>) -> String {
    match updated_by {
        Some(age::BY_ADMIN) => "a moderator".to_owned(),
        Some(age::BY_USER) => "the account's own age-assurance flow".to_owned(),
        Some(other) => other.to_owned(),
        None => "nobody yet".to_owned(),
    }
}

/// An event as the card lists it, for a member of `privacy`.
pub fn line_of(e: &StoredEvent, privacy: Privacy) -> CardLine {
    let mut l = CardLine {
        id: e.id,
        at: when(Some(e.created_at)),
        by: e.created_by.clone(),
        comment: e.comment.clone().unwrap_or_default(),
        purged_by: e.detail_purged_by.unwrap_or(0),
        ..CardLine::default()
    };
    let s = |k: &str| {
        e.meta
            .get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    match e.action.as_str() {
        "ageAssuranceEvent" => {
            l.kind = "attempt";
            if let Some(p) = &e.payload {
                let a = Attempt::from_payload(p);
                l.status = a.status;
                l.access = a.access.unwrap_or_default();
                l.attempt_id = a.attempt_id;
                l.created_at = a.created_at;
                let fields = [
                    ("initIp", a.init_ip),
                    ("initUa", a.init_ua),
                    ("completeIp", a.complete_ip),
                    ("completeUa", a.complete_ua),
                ];
                let held: Vec<(&'static str, String)> = fields
                    .into_iter()
                    .filter_map(|(k, v)| v.map(|v| (k, v)))
                    .collect();
                if privacy.shown() {
                    l.private = held;
                } else {
                    l.private_hidden = !held.is_empty();
                }
            }
        }
        "ageAssuranceOverrideEvent" => {
            l.kind = "override";
            l.status = s("status");
            l.access = s("access");
        }
        _ => l.kind = "purge",
    }
    l
}

/// The card for account `did` on the session's labeler, rendered; empty on
/// a labeler that holds no age assurance, or when there is nothing to show
/// and nothing the member may do.
///
/// # Errors
///
/// A database error.
pub async fn card_for(st: &UiState, s: &Session, did: &str) -> Result<String, Error> {
    let mut conn = st.pool.acquire().await?;
    let facts = super::actions::LabelerFacts::read(&mut *conn, s.labeler_id).await?;
    if !facts.moderation || facts.umbrae_id.is_some() {
        return Ok(String::new());
    }
    let Ok(account) = Subject::account(did) else {
        return Ok(String::new());
    };
    let status = read_status(&mut *conn, s.labeler_id, &account).await?;
    let events = age::events_of(&mut *conn, s.labeler_id, did).await?;
    let can_override = s.role.has(Permission::AgeAssuranceOverride);
    let can_purge = s.role.has(Permission::AgeAssurancePurge);
    let (state, updated_by) = status.map_or_else(
        || (age::UNKNOWN.to_owned(), None),
        |st| (st.age_assurance_state, st.age_assurance_updated_by),
    );
    if events.is_empty() && state == age::UNKNOWN && !can_override {
        return Ok(String::new());
    }
    let privacy = Privacy::of(Some(s.role));
    let lines: Vec<CardLine> = events.iter().map(|e| line_of(e, privacy)).collect();
    let set_by = set_by(updated_by.as_deref());
    CardTemplate {
        state: &state,
        tone: tone(&state),
        set_by: &set_by,
        lines: &lines,
        can_override,
        can_purge,
    }
    .render()
    .map_err(|_| Error::Xrpc(crate::error::XrpcError::internal()))
}

#[cfg(test)]
mod tests;
