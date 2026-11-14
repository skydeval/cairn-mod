//! The account timeline (`ozone/api/moderation/getAccountTimeline.ts`,
//! ).
//!
//! Three sources, as Ozone's:
//!
//! 1. **Event history:** `moderation_event` rows with `subject_did = did`,
//!    plus cairn's relay log for the DID (`hosting_event`, in place of the
//!    `accountEvent` / `identityEvent` / `recordEvent` rows an external
//!    service sends into an Ozone deployment's event log): `record` →
//!    `#recordEvent` on its `uri`, `account` → `#accountEvent`, `identity`
//!    → `#identityEvent`, `sync` not counted; account and identity rows
//!    counted once per distinct `(kind, status, active, handle,
//!    event_time)`, on the UTC day of the earliest copy's `received_at`.
//!    Grouped by UTC day, path and type with `count(*)`; days descending,
//!    then (a gap) account entries before record ones, then
//!    path and type. A failure is the call's error.
//! 2. **Account history:** none (cairn has no PDS client for it).
//! 3. **PLC history:** for a `did:plc`, the audit log (one bounded read);
//!    `create`, `plc_operation` and `plc_tombstone` each count on the UTC day
//!    of `createdAt`; other types are skipped. Any failure is logged as
//!    `timeline_plc_failed` and contributes nothing.
//!
//! Assembly: days in the order first met (the event days, then PLC days
//! not already present, in log order); a PLC summary joins its day's
//! summaries after the event ones. Only type, day, path presence and count
//! are read; nothing is written.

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

const EVENTS: &str = "WITH events AS (
         SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
                subject_record_path AS path,
                CASE WHEN position('#' IN action) > 0 THEN action
                     ELSE 'tools.ozone.moderation.defs#' || action END AS event_type,
                count(*) AS n
         FROM moderation_event
         WHERE subject_did = $1 AND labeler_id = $2
         GROUP BY 1, 2, 3
     ), relay_records AS (
         SELECT to_char(received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
                uri AS path,
                'tools.ozone.moderation.defs#recordEvent' AS event_type,
                count(*) AS n
         FROM hosting_event
         WHERE did = $1 AND kind = 'record'
         GROUP BY 1, 2
     ), relay_frames AS (
         SELECT kind, min(received_at) AS at
         FROM hosting_event
         WHERE did = $1 AND kind IN ('account', 'identity')
         GROUP BY kind, status, active, handle, event_time
     ), relay_accounts AS (
         SELECT to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
                '' AS path,
                'tools.ozone.moderation.defs#' || kind || 'Event' AS event_type,
                count(*) AS n
         FROM relay_frames
         GROUP BY 1, 3
     )
     SELECT day, path <> '' AS is_record, event_type, n FROM (
         SELECT * FROM events
         UNION ALL SELECT * FROM relay_records
         UNION ALL SELECT * FROM relay_accounts
     ) t
     ORDER BY day DESC, path <> '', path, event_type";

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
