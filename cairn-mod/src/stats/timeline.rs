//! The account timeline (`ozone/api/moderation/getAccountTimeline.ts`,
//! ).
//!
//! Three sources, as Ozone's:
//!
//! 1. **Event history:** `moderation_event` rows with `subject_did = did`
//!    (hosting events included once written as events; the relay log
//!    itself is not counted), purged age-assurance attempts left out.
//!    Grouped by UTC day, record URI and type with `count(*)`, so every
//!    account, conversation and message event of a type on a day is one
//!    account summary; days descending, then (a gap) account entries
//!    before record ones, then URI and type. A failure is the call's error.
//! 2. **Account history:** none (cairn has no PDS client for it).
//! 3. **PLC history:** for a `did:plc`, the audit log (one bounded read);
//!    `create`, `plc_operation` and `plc_tombstone` each count on the UTC day
//!    of `createdAt`; other types are skipped. Any failure is logged as
//!    `timeline_plc_failed` and contributes nothing.
//!
//! Assembly: days in the order first met (the event days, then PLC days
//! not already present, in log order); a PLC summary joins its day's
//! summaries after the event ones. Only type, day, whether the subject is a
//! record, and count are read; nothing is written.

use serde_json::{Value, json};
use sqlx::PgPool;

use crate::clients::did::DidResolver;

#[cfg(test)]
mod tests;

/// The event-type prefix.
pub const DEFS: &str = "tools.ozone.moderation.defs#";

/// One summary entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// `account` or `record`.
    pub subject_type: &'static str,
    /// The full NSID.
    pub event_type: String,
    /// The count.
    pub count: i64,
}

/// One day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Day {
    /// `YYYY-MM-DD`.
    pub day: String,
    /// Its summaries.
    pub summary: Vec<Summary>,
}

/// A timeline.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Timeline {
    /// The days.
    pub days: Vec<Day>,
    /// The PLC read failed (the UI says so; the wire does not).
    pub plc_failed: bool,
}

impl Timeline {
    /// The wire body `{timeline}`.
    pub fn view(&self) -> Value {
        json!({
            "timeline": self.days.iter().map(|d| json!({
                "day": d.day,
                "summary": d.summary.iter().map(|s| json!({
                    "eventSubjectType": s.subject_type,
                    "eventType": s.event_type,
                    "count": s.count,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }

    fn push(&mut self, day: String, s: Summary) {
        if let Some(d) = self.days.iter_mut().find(|d| d.day == day) {
            d.summary.push(s);
        } else {
            self.days.push(Day {
                day,
                summary: vec![s],
            });
        }
    }
}

/// The event history, grouped as Ozone's `getAccountTimeline` groups it: by
/// day, record URI and type, so every account, conversation and message
/// event of one type on one day is one account summary, and each record's
/// its own. Only events are counted (hosting events are events once
/// written), and purged age-assurance attempts are left out, as Ozone's
/// purge deletes them.
const EVENTS: &str = "SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
                bool_or(subject_type = 'record') AS is_record,
                CASE WHEN position('#' IN action) > 0 THEN action
                     ELSE 'tools.ozone.moderation.defs#' || action END AS event_type,
                count(*) AS n
         FROM moderation_event
         WHERE subject_did = $1 AND labeler_id = $2 AND detail_purged_by IS NULL
         GROUP BY 1, subject_uri, 3
         ORDER BY day DESC, is_record, subject_uri, event_type";

/// The PLC operation types counted, and their timeline types.
pub fn plc_event_type(kind: &str) -> Option<&'static str> {
    match kind {
        "create" => Some("tools.ozone.moderation.defs#timelineEventPlcCreate"),
        "plc_operation" => Some("tools.ozone.moderation.defs#timelineEventPlcOperation"),
        "plc_tombstone" => Some("tools.ozone.moderation.defs#timelineEventPlcTombstone"),
        _ => None,
    }
}

/// `did`'s timeline, its event history labeler `labeler_id`'s (the
/// relay and PLC history is shared); `resolver` reads the PLC
/// audit log.
///
/// # Errors
///
/// The event-history query failed.
pub async fn account_timeline(
    pool: &PgPool,
    labeler_id: i64,
    resolver: &DidResolver,
    did: &str,
) -> Result<Timeline, sqlx::Error> {
    let (events, plc) = tokio::join!(
        sqlx::query_as::<_, (String, bool, String, i64)>(EVENTS)
            .bind(did)
            .bind(labeler_id)
            .fetch_all(pool),
        resolver.plc_audit_log(did)
    );
    let mut t = Timeline::default();
    for (day, is_record, event_type, count) in events? {
        t.push(
            day,
            Summary {
                subject_type: if is_record { "record" } else { "account" },
                event_type,
                count,
            },
        );
    }
    match plc {
        Ok(entries) => {
            // Per day, each type once, in the order first met.
            let mut plc_days: Vec<(String, Vec<(&'static str, i64)>)> = Vec::new();
            for e in &entries {
                let Some(kind) = plc_event_type(&e.kind) else {
                    continue;
                };
                let day = e.created_at.format("%Y-%m-%d").to_string();
                let slot = match plc_days.iter().position(|(d, _)| *d == day) {
                    Some(i) => &mut plc_days[i].1,
                    None => {
                        plc_days.push((day, Vec::new()));
                        &mut plc_days.last_mut().expect("pushed").1
                    }
                };
                match slot.iter_mut().find(|(k, _)| *k == kind) {
                    Some((_, n)) => *n += 1,
                    None => slot.push((kind, 1)),
                }
            }
            for (day, kinds) in plc_days {
                for (kind, count) in kinds {
                    t.push(
                        day.clone(),
                        Summary {
                            subject_type: "account",
                            event_type: kind.to_owned(),
                            count,
                        },
                    );
                }
            }
        }
        Err(e) => {
            tracing::warn!(event = "timeline_plc_failed", error = %e);
            t.plc_failed = true;
        }
    }
    Ok(t)
}
