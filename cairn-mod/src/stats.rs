//! Report stats: the
//! groups and their keys, resolving one group's numbers from the grouped
//! query results, and the three stats views.
//!
//! - [`groups`]: Ozone's nine report-type groups, the enumeration of the
//!   groups a computation writes, `group_key`, and a request's group.
//! - [`view`]: resolving a group (sums, Ozone's rounding in `f64`), the
//!   stored row, and `liveStats` / `historicalStats` / `queueStats`.
//!
//! - [`compute`]: one computation in one snapshot and its guarded write.
//! - [`read`]: a group's live row, its history, today's queue rows.
//! - [`worker`]: the stats computer and yesterday's gated finalization.
//! - [`refresh`]: `refreshStats` as a service function.
//! - [`reporter`]: the figures `getReporterStats` serves.
//! - [`timeline`]: the days `getAccountTimeline` serves.
//!
//! M1: nothing here reads a snapshot, a record value, a comment, a note,
//! `mod_tool`, an email's text or a `private_view` row, or decodes. M2: no
//! value served is free text.

pub mod compute;
pub mod groups;
pub mod read;
pub mod refresh;
pub mod reporter;
pub mod timeline;
pub mod view;
pub mod worker;

#[cfg(test)]
pub(crate) mod testkit;
