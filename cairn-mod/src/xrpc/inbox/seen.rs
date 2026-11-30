//! Sections and their "seen" watermarks (`inbox_seen`).
//!
//! The read side only: [`watermarks`] reads a DID's three rows. Writing
//! them is `updateSeen`'s alone.

use chrono::{DateTime, Utc};
use sqlx::PgPool;

use crate::error::XrpcError;

/// An inbox section (Ozone's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Section {
    /// `reports`: `reportResolved`, `reportReopened`.
    Reports,
    /// `subjects`: `actionTaken`, `actionReversed`, `appealResolved`.
    Subjects,
    /// `accountStatus`: `standingChanged`.
    AccountStatus,
}

impl Section {
    /// Every section, in the fixed order writes take them.
    pub const ALL: [Self; 3] = [Self::Reports, Self::Subjects, Self::AccountStatus];

    /// The stored and wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reports => "reports",
            Self::Subjects => "subjects",
            Self::AccountStatus => "accountStatus",
        }
    }

    /// The section for a wire spelling.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }

    /// The section for a caller's value.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest` ("Invalid section").
    pub fn parse_input(s: &str) -> Result<Self, XrpcError> {
        Self::parse(s).ok_or_else(|| XrpcError::invalid_request("Invalid section"))
    }

    /// The section a notification reason belongs to.
    pub fn of_reason(reason: &str) -> Option<Self> {
        match reason {
            "reportResolved" | "reportReopened" => Some(Self::Reports),
            "actionTaken" | "actionReversed" | "appealResolved" => Some(Self::Subjects),
            "standingChanged" => Some(Self::AccountStatus),
            _ => None,
        }
    }
}

/// A DID's three watermarks (`None`: never set).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Watermarks {
    /// `reports`.
    pub reports: Option<DateTime<Utc>>,
    /// `subjects`.
    pub subjects: Option<DateTime<Utc>>,
    /// `accountStatus`.
    pub account_status: Option<DateTime<Utc>>,
}

impl Watermarks {
    /// The watermark of `s`.
    pub fn get(&self, s: Section) -> Option<DateTime<Utc>> {
        match s {
            Section::Reports => self.reports,
            Section::Subjects => self.subjects,
            Section::AccountStatus => self.account_status,
        }
    }
}

/// `did`'s watermarks.
///
/// # Errors
///
/// A database error.
pub async fn watermarks(pool: &PgPool, did: &str) -> Result<Watermarks, sqlx::Error> {
    let rows: Vec<(String, DateTime<Utc>)> =
        sqlx::query_as("SELECT section, seen_at FROM inbox_seen WHERE did = $1")
            .bind(did)
            .fetch_all(pool)
            .await?;
    let mut w = Watermarks::default();
    for (s, t) in rows {
        match Section::parse(&s) {
            Some(Section::Reports) => w.reports = Some(t),
            Some(Section::Subjects) => w.subjects = Some(t),
            Some(Section::AccountStatus) => w.account_status = Some(t),
            None => {}
        }
    }
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_and_reasons() {
        for s in Section::ALL {
            assert_eq!(Section::parse(s.as_str()), Some(s));
        }
        assert_eq!(
            Section::parse_input("account")
                .unwrap_err()
                .body()
                .message
                .as_deref(),
            Some("Invalid section")
        );
        assert_eq!(Section::of_reason("reportReopened"), Some(Section::Reports));
        assert_eq!(
            Section::of_reason("appealResolved"),
            Some(Section::Subjects)
        );
        assert_eq!(
            Section::of_reason("standingChanged"),
            Some(Section::AccountStatus)
        );
        assert_eq!(Section::of_reason("labelApplied"), None);
    }
}
