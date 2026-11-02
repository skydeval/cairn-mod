//! Report stats: the
//! groups and their keys, resolving one group's numbers from the grouped
//! query results, and the three stats views.
//!
//! - [`groups`]: Ozone's nine report-type groups, the enumeration of the
//!   groups a computation writes, `group_key`, and a request's group.
//! - [`view`]: resolving a group (sums, Ozone's rounding in `f64`), the
//!   stored row, and `liveStats` / `historicalStats` / `queueStats`.
//!
//! Model and logic only: the `report_stat` table, the computer and the
//! endpoints come later (M2: no value here is free text).

pub mod groups;
pub mod view;
