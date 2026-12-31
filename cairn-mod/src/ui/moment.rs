//! The moment of a video a reporter pointed at.
//!
//! A reporting app may say so in its report's `modTool`, as
//! `meta.videoTimestampSeconds`, the key the stock Ozone UI reads. The
//! report screen, the case's report list and the event cards show it as
//! minutes and seconds (`video_moment.html`), with a button that takes the
//! page's video there ([`SCRIPT_PATH`]). The button is shown only by the
//! script, and only on a page with a video: a member who may not see a post's
//! media gets the time alone.

use std::collections::HashMap;

use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sqlx::PgConnection;

use crate::model::events::mod_tool;

/// Where cairn serves the script.
pub const SCRIPT_PATH: &str = "/ui/static/moment-1.js";
/// Its subresource-integrity hash (`screen.html` carries the same string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-BzX9y1snL3OEmqnFRnSUCoVGR4EFblhq1AVZKKwCztFXCM4eRCHsObNXHXeF8o2D";
/// `cairn-mod/static/moment-1.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../static/moment-1.js");

/// The latest moment shown: a longer video than any app takes.
const MAX_SECONDS: f64 = 86_400.0;

/// `GET /ui/static/moment-1.js`: versioned, so cacheable.
pub async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, super::assets::IMMUTABLE),
        ],
        SCRIPT,
    )
        .into_response()
}

/// One moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moment {
    /// In seconds, as sent.
    pub at: String,
    /// In minutes and seconds (`1:07`).
    pub clock: String,
}

impl Moment {
    /// The one in a report's stored `modTool`, if it holds one.
    #[must_use]
    pub fn of(bytes: Option<&[u8]>, json: Option<&Value>) -> Option<Self> {
        let tool = mod_tool::view(bytes, json)?;
        let at = tool.get("meta")?.get("videoTimestampSeconds")?.as_f64()?;
        if !(0.0..=MAX_SECONDS).contains(&at) {
            return None;
        }
        // In range, so whole.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let whole = at as u32;
        Some(Self {
            at: at.to_string(),
            clock: format!("{}:{:02}", whole / 60, whole % 60),
        })
    }
}

/// The moments of the report events `ids`, by event, for those that have one.
///
/// # Errors
///
/// A database error.
pub async fn of_events(
    conn: &mut PgConnection,
    ids: &[i64],
) -> Result<HashMap<i64, Moment>, sqlx::Error> {
    let rows: Vec<(i64, Option<Vec<u8>>, Option<Value>)> = sqlx::query_as(
        "SELECT id, mod_tool, mod_tool_json FROM moderation_event WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, b, j)| Some((id, Moment::of(b.as_deref(), j.as_ref())?)))
        .collect())
}

#[cfg(test)]
mod tests;
