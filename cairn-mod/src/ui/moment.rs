//! The moment of a video a reporter pointed at.
//!
//! A reporting app may say so in its report's `modTool`, as
//! `meta.videoTimestampSeconds`, the key the stock Ozone UI reads. The
//! report screen, the report list of the Focus and Thumb-zone layouts and the
//! subject screen's event cards show it as minutes and seconds
//! (`video_moment.html`). The other layouts list no reports with it.
//!
//! **The button** takes one video there: that of the version the report
//! names. Both name it by [`video_key`], and the script ([`SCRIPT_PATH`]) uses
//! no other. It shows the button only while that video is on the page, so not
//! for a post without one, one whose media the member may not see, or a
//! version cairn doesn't hold: those get the time alone.

use std::collections::HashMap;

use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use sqlx::PgConnection;

use crate::model::events::mod_tool;
use crate::model::subject::umbrae_uri;

/// Where cairn serves the script.
pub const SCRIPT_PATH: &str = "/ui/static/moment-2.js";
/// Its subresource-integrity hash (`screen.html` carries the same string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-npZP1kStaOVU0byTOVqDJB2KdX/jBNUKpYiAn0OLaNQv2MyFS2jkYuEqJA8OWr3Z";
/// `cairn-mod/static/moment-2.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../static/moment-2.js");

/// The latest moment shown: a longer video than any app takes.
const MAX_SECONDS: f64 = 86_400.0;

/// `GET /ui/static/moment-2.js`: versioned, so cacheable.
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
    /// The video it is in ([`video_key`]), or empty: the report names no
    /// version of a record.
    pub video: String,
}

/// The name of the video in version `cid` of the record `uri`, on a page.
#[must_use]
pub fn video_key(uri: &str, cid: &str) -> String {
    format!("{uri} {cid}")
}

impl Moment {
    /// It, in the version `cid` of the record `uri` that the report names.
    #[must_use]
    pub fn of_version(mut self, uri: Option<&str>, cid: Option<&str>) -> Self {
        if let (Some(uri), Some(cid)) = (uri, cid.filter(|c| !c.is_empty())) {
            self.video = video_key(&umbrae_uri::normalize_stored(uri), cid);
        }
        self
    }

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
            video: String::new(),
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
    type Row = (
        i64,
        Option<Vec<u8>>,
        Option<Value>,
        Option<String>,
        Option<String>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, mod_tool, mod_tool_json, subject_uri, subject_cid
         FROM moderation_event WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, tool, json, uri, cid)| {
            let m = Moment::of(tool.as_deref(), json.as_ref())?;
            Some((id, m.of_version(uri.as_deref(), cid.as_deref())))
        })
        .collect())
}

#[cfg(test)]
mod tests;
