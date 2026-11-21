//! The case screens' keyboard shortcuts: one script, [`SCRIPT_PATH`],
//! loaded by every case layout's frame (`templates/work/frame.html`).
//!
//! - **What a key does** comes from the action registry: each action's
//!   button carries its key ([`crate::ui::registry::ActionDef::key`]), so
//!   the same key means the same action in every layout, and the help
//!   dialog (`?`) lists them ([`super::help`]).
//! - **One press posts only a one-press action.** An action that opens a
//!   short form (a takedown, a label pick) is opened by its key, never
//!   sent; the member submits it.
//! - **Off** with the member's choice (`<html data-keys="off">`), and
//!   while a field has focus or Ctrl, Meta or Alt is held.
//! - The script's header has the markup it reads in full.

use axum::http::header;
use axum::response::{IntoResponse, Response};

/// Where cairn serves the shortcuts script.
pub const SCRIPT_PATH: &str = "/ui/static/keys-1.js";
/// Its subresource-integrity hash (`work/frame.html` carries the same
/// string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-GBe+xL/7QqJAH5I/nVU1Z+T/XTf16nS/9UbwO3vSbjC50g0pD7XeAnRvcGKPz22w";
/// `cairn-mod/static/keys-1.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../../static/keys-1.js");

/// `GET /ui/static/keys-1.js`: versioned, so cacheable.
pub async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, crate::ui::assets::IMMUTABLE),
        ],
        SCRIPT,
    )
        .into_response()
}
