//! Reporter stats.
//!
//! Over a reporter's reports with `created_at >= since`, where `since =
//! clock_timestamp() − reporter_window_days × 86400` seconds (a fixed number
//! of seconds, never a calendar interval; M4), excluding both appeal tokens
//! (a stated divergence: Ozone excludes only `tools.ozone.report.defs#`'s).
//! Muted reports count; a linked takedown later reversed still counts
//!. Linked events are looked up by primary key; the reports are
//! sought by 2b's `report (reporter_did, created_at)` index. One SQL
//! statement with CTEs, as Ozone's (gap recorded on ). A DID with no
//! report in the window is absent; an empty `dids` answers nothing (the
//! XRPC lexicon refuses an empty list, so only the UI reaches that case).

use serde_json::{Value, json};
use sqlx::PgPool;

/// The most DIDs one call takes (the lexicon's `maxLength`).
pub const MAX_DIDS: usize = 100;

/// One reporter's figures (`tools.ozone.moderation.defs#reporterStats`).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ReporterStats {
    /// The reporter.
    pub did: String,
    /// Reports on accounts.
    pub account_report_count: i64,
    /// Reports on records.
    pub record_report_count: i64,
    /// Distinct accounts reported.
    pub reported_account_count: i64,
    /// Distinct records reported.
    pub reported_record_count: i64,
    /// Distinct accounts with a linked takedown.
    pub takendown_account_count: i64,
    /// Distinct records with a linked takedown.
    pub takendown_record_count: i64,
    /// Distinct accounts with a linked label.
    pub labeled_account_count: i64,
    /// Distinct records with a linked label.
    pub labeled_record_count: i64,
}

impl ReporterStats {
    /// The wire view.
    pub fn view(&self) -> Value {
        json!({
            "did": self.did,
            "accountReportCount": self.account_report_count,
            "recordReportCount": self.record_report_count,
            "reportedAccountCount": self.reported_account_count,
            "reportedRecordCount": self.reported_record_count,
            "takendownAccountCount": self.takendown_account_count,
            "takendownRecordCount": self.takendown_record_count,
            "labeledAccountCount": self.labeled_account_count,
            "labeledRecordCount": self.labeled_record_count,
        })
    }
}

const SQL: &str = "WITH reports AS MATERIALIZED (
         SELECT r.reporter_did AS reporter, r.did, r.record_path, r.action_event_ids
         FROM report r
         WHERE r.reporter_did = ANY($1) AND r.labeler_id = $3
           AND r.created_at >= clock_timestamp() - $2::bigint * interval '1 second'
           AND r.report_type NOT IN ('tools.ozone.report.defs#reasonAppeal',
                                     'com.atproto.moderation.defs#reasonAppeal')
     ), subjects AS (
         SELECT reporter, did, record_path, count(*) AS report_count
         FROM reports
         GROUP BY reporter, did, record_path
     ), linked AS MATERIALIZED (
         SELECT DISTINCT reporter, did, record_path, unnest(action_event_ids) AS event_id
         FROM reports
     ), outcomes AS (
         SELECT l.reporter, l.did, l.record_path,
                bool_or(a.action = 'modEventTakedown') AS takendown,
                bool_or(a.action = 'modEventLabel') AS labeled
         FROM linked l
         JOIN LATERAL (
             SELECT action FROM moderation_event WHERE id = l.event_id LIMIT 1
         ) a ON true
         GROUP BY l.reporter, l.did, l.record_path
     )
     SELECT s.reporter AS did,
       coalesce(sum(s.report_count) FILTER (WHERE s.record_path = ''), 0)::bigint
           AS account_report_count,
       coalesce(sum(s.report_count) FILTER (WHERE s.record_path <> ''), 0)::bigint
           AS record_report_count,
       count(*) FILTER (WHERE s.record_path = '') AS reported_account_count,
       count(*) FILTER (WHERE s.record_path <> '') AS reported_record_count,
       count(*) FILTER (WHERE s.record_path = '' AND o.takendown) AS takendown_account_count,
       count(*) FILTER (WHERE s.record_path <> '' AND o.takendown) AS takendown_record_count,
       count(*) FILTER (WHERE s.record_path = '' AND o.labeled) AS labeled_account_count,
       count(*) FILTER (WHERE s.record_path <> '' AND o.labeled) AS labeled_record_count
     FROM subjects s
     LEFT JOIN outcomes o USING (reporter, did, record_path)
     GROUP BY s.reporter
     ORDER BY s.reporter";

/// The figures of each of `dids` with a report to labeler `labeler_id`
/// in the last `window_days`.
///
/// # Errors
///
/// A database error.
pub async fn reporter_stats(
    pool: &PgPool,
    labeler_id: i64,
    dids: &[String],
    window_days: u32,
) -> Result<Vec<ReporterStats>, sqlx::Error> {
    if dids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(SQL)
        .bind(dids)
        .bind(i64::from(window_days) * 86_400)
        .bind(labeler_id)
        .fetch_all(pool)
        .await
}

#[cfg(test)]
mod tests;
