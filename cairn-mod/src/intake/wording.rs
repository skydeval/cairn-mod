//! The words for a report's snapshot status: the
//! subject screen states each non-`matched` status this way, and never
//! claims a version was missing at its source when cairn simply never held
//! it.

use chrono::{DateTime, SecondsFormat, Utc};

/// A `report_snapshot.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotStatus {
    /// A stored version has the reported CID.
    Matched,
    /// Versions are stored, none with the reported CID.
    NotFound,
    /// No version is stored and the live state says deleted.
    Gone,
    /// No version is stored and the record is not known to be deleted.
    Unavailable,
}

impl SnapshotStatus {
    /// The column value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::NotFound => "not_found",
            Self::Gone => "gone",
            Self::Unavailable => "unavailable",
        }
    }

    /// The status for a column value.
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Matched, Self::NotFound, Self::Gone, Self::Unavailable]
            .into_iter()
            .find(|v| v.as_str() == s)
    }
}

/// What the words need besides the status.
#[derive(Debug, Clone, Copy, Default)]
pub struct Facts<'a> {
    /// The report's `reported_cid`.
    pub reported_cid: Option<&'a str>,
    /// When the author's PDS was found to have deleted the record (the live
    /// state's `deleted_at`, cairn's fetch time; only a PDS reading sets it).
    pub deleted_at: Option<DateTime<Utc>>,
    /// The retry schedule has ended for the row.
    pub retry_ended: bool,
}

fn at(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// The sentence for `status`; `None` for `matched`, which needs none.
pub fn status_text(status: SnapshotStatus, facts: Facts<'_>) -> Option<String> {
    match status {
        SnapshotStatus::Matched => None,
        SnapshotStatus::NotFound => Some(format!(
            "The reported version (CID {}) was not captured. No source keeps earlier versions, \
             and the post had changed before cairn read it.",
            facts.reported_cid.unwrap_or("not given")
        )),
        SnapshotStatus::Gone => {
            let mut s = String::from(
                "The post was deleted before cairn captured any version of it. \
                 The reported version was not captured.",
            );
            if let Some(t) = facts.deleted_at {
                s.push_str(&format!(" Found deleted at the author's PDS at {}.", at(t)));
            }
            Some(s)
        }
        SnapshotStatus::Unavailable if facts.retry_ended => Some(
            "No version has been captured; cairn has stopped retrying. A manual re-read is \
             still possible."
                .to_owned(),
        ),
        SnapshotStatus::Unavailable => {
            Some("No version has been captured yet; cairn is still trying.".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_status_has_its_words() {
        assert_eq!(status_text(SnapshotStatus::Matched, Facts::default()), None);
        let nf = status_text(
            SnapshotStatus::NotFound,
            Facts {
                reported_cid: Some("bafyx"),
                ..Facts::default()
            },
        )
        .unwrap();
        assert!(nf.contains("(CID bafyx) was not captured"), "{nf}");
        assert!(!nf.contains("not found"), "never 'not found' at a source");
        let t = DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
            .unwrap()
            .with_timezone(&Utc);
        let gone = status_text(
            SnapshotStatus::Gone,
            Facts {
                deleted_at: Some(t),
                ..Facts::default()
            },
        )
        .unwrap();
        assert!(gone.contains("deleted before cairn captured any version"));
        assert!(gone.ends_with("Found deleted at the author's PDS at 2026-01-02T03:04:05Z."));
        let trying = status_text(SnapshotStatus::Unavailable, Facts::default()).unwrap();
        assert!(trying.contains("still trying"));
        let stopped = status_text(
            SnapshotStatus::Unavailable,
            Facts {
                retry_ended: true,
                ..Facts::default()
            },
        )
        .unwrap();
        assert!(stopped.contains("stopped retrying"));
        for s in ["matched", "not_found", "gone", "unavailable"] {
            assert_eq!(SnapshotStatus::parse(s).unwrap().as_str(), s);
        }
        assert_eq!(SnapshotStatus::parse("x"), None);
    }
}
