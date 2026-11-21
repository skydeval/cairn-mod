//! The Card stack layout, the narrow-screen default: one case as a card, swiped.
//!
//! Not built yet: it is not offered, and `/ui/work` does not send anyone
//! here.

use axum::Router;

use crate::ui::UiState;

/// Whether its screens exist. Only a built layout is offered, and one
/// chosen before it is built opens Classic.
pub const BUILT: bool = false;

/// Its routes, chained onto `r`: none until it is built.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r
}
