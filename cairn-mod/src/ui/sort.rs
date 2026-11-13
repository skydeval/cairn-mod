//! Drag-and-drop reordering: a list marked up for [`SCRIPT_PATH`] gets a
//! grip handle on each row, and its whole new order is saved in one
//! request through the list's own form, live (see [`super::live`]).
//!
//! - **Markup** (any list; the script's header has it in full): the list
//!   `data-sort` with `data-sort-form` naming its save form; optional groups
//!   `data-sort-group` (`data-sort-id`; `data-sort-closed` takes no item
//!   from another); `data-sort-items` where the items sit; each item
//!   `data-sort-item` (`data-sort-id`); a `<button data-sort-handle>` in each
//!   item or group head. `data-sort-across` lets items change group.
//! - **The save form** gets `group` per group with an id, in order, then
//!   `item` per item and, when the list has groups, `item_group` beside each.
//!   Its endpoint checks the same permission as the page's arrow buttons and
//!   refuses anything but exactly the list's entries (the Definitions and
//!   Reasons tabs: [`super::labelers::definitions_order`],
//!   [`super::labelers::reasons_order`]; the report screen's cards:
//!   [`super::layout`]). A save form whose `hx-target` is not the list
//!   leaves the list as moved; the script makes it ready again once saved.
//! - **Keyboard:** the handle is a real button: Space picks the row up, the
//!   arrow keys move it, Space drops it, Escape puts it back; Alt+arrow
//!   moves it at once. Each move is announced in an `aria-live` region.
//! - **Without script** the handles are hidden and the arrow buttons work as
//!   before; with it (`html.sort-js`) the arrows are hidden.

use axum::http::header;
use axum::response::{IntoResponse, Response};

/// Where cairn serves the reordering script.
pub const SCRIPT_PATH: &str = "/ui/static/sort-2.js";
/// Its subresource-integrity hash (`screen.html` carries the same string).
pub const SCRIPT_INTEGRITY: &str =
    "sha384-SEQfTjRfgTW9gFrZfmBNaupmqrQhqoHx3d9SjCDsVKKphivyz8D1HoHGAm4UBQnW";
/// `cairn-mod/static/sort-2.js`.
pub static SCRIPT: &[u8] = include_bytes!("../../static/sort-2.js");

/// `GET /ui/static/sort-2.js`: versioned, so cacheable.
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
