//! Per-member card layouts: a screen whose top-level cards can be dragged
//! into the order a member prefers ([`super::sort`]'s markup), saved
//! server-side per member (`ui_layout`, keyed by member DID and page), so
//! the order follows the member across devices.
//!
//! - **A page** ([`Page`]) names its layout key and its cards in their
//!   default order: the report screen ([`REPORT`]) and the one-case
//!   screens of the case layouts ([`FOCUS`], [`INBOX_PANE`], [`THUMB`]),
//!   each its own key, so a member's order on one never moves another's.
//! - **Reading** ([`order`]): the saved keys the page still has, in their
//!   saved order, each card the saved list does not name placed right after
//!   its predecessor in the default order ([`resolve`]). An unknown key is ignored, so removing or
//!   adding a card never breaks a saved layout.
//! - **Saving** (`post_order`, then [`save`]): the save form (`static/sort-2.js` fills
//!   it) sends `item` per card shown, in order. A page may show only some of
//!   its cards (the report screen's Resolve and Actions cards are there
//!   only while the report is actionable), so the cards sent take the places the shown
//!   cards held, in their new order, and the others keep theirs
//!   ([`reorder`]). Unknown and repeated keys are ignored; a save naming no
//!   card of the page is refused and changes nothing.
//! - **Reset** (`post_reset`, then [`reset`]) deletes the member's row: the default order.
//!
//! Both posts are any signed-in member's (a layout is the member's own) and
//! carry the CSRF token; the page's handler answers them as its other forms
//! are (a redirect back, which [`super::live`] turns into the section the
//! form names: on the report screen an empty marker for a save, so the
//! moved cards keep what was typed in them, and the cards for a reset).

use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use sqlx::PgPool;

use super::actions::Fields;
use super::{csrf_field, csrf_refusal, no_store, page, signed_in};

/// One card of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Card {
    /// Its key (saved, and the markup's `data-sort-id`).
    pub key: &'static str,
    /// What it is called (the handle's label, the move announcements).
    pub label: &'static str,
}

/// A page with a card layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// Its layout key (`ui_layout.page`).
    pub key: &'static str,
    /// Its cards, in the default order.
    pub cards: &'static [Card],
}

impl Page {
    /// The card with `key`.
    pub fn card(&self, key: &str) -> Option<Card> {
        self.cards.iter().copied().find(|c| c.key == key)
    }
}

/// The report screen's cards (`templates/report.html`), in the default
/// order.
pub const REPORT: Page = Page {
    key: "report",
    cards: &[
        Card {
            key: "post",
            label: "Post",
        },
        Card {
            key: "resolve",
            label: "Resolve",
        },
        Card {
            key: "summary",
            label: "Summary",
        },
        Card {
            key: "actions",
            label: "Actions",
        },
        Card {
            key: "claim",
            label: "Claim",
        },
        Card {
            key: "activity",
            label: "Activity",
        },
        Card {
            key: "reassign",
            label: "Reassign",
        },
        Card {
            key: "subject",
            label: "Subject details",
        },
    ],
};

/// The case's cards on a one-case screen, in the default order.
const CASE_CARDS: &[Card] = &[
    Card {
        key: "post",
        label: "Post",
    },
    Card {
        key: "reports",
        label: "Reports",
    },
    Card {
        key: "story",
        label: "History",
    },
];

/// The Focus layout's case cards.
pub const FOCUS: Page = Page {
    key: "focus",
    cards: CASE_CARDS,
};

/// The Inbox layout's open case (its pane beside the list).
pub const INBOX_PANE: Page = Page {
    key: "inbox_pane",
    cards: CASE_CARDS,
};

/// The Thumb-zone case's cards; the history and the thread fold away.
pub const THUMB: Page = Page {
    key: "thumb",
    cards: &[
        Card {
            key: "post",
            label: "Post",
        },
        Card {
            key: "reports",
            label: "Reports",
        },
        Card {
            key: "story",
            label: "History",
        },
        Card {
            key: "thread",
            label: "Thread",
        },
    ],
};

/// Every page with a card layout.
pub const PAGES: &[Page] = &[REPORT, FOCUS, INBOX_PANE, THUMB];

/// The page's cards in the order `saved` gives: the keys it has, in saved
/// order (unknown and repeated ones ignored); each card `saved` does not
/// name (one added since the save) goes right after the nearest card before
/// it in the default order, or first when there is none, so a new card
/// lands where the default puts it.
pub fn resolve(page: &Page, saved: &[String]) -> Vec<Card> {
    let mut out: Vec<Card> = Vec::with_capacity(page.cards.len());
    for k in saved {
        if let Some(c) = page.card(k)
            && !out.contains(&c)
        {
            out.push(c);
        }
    }
    for (i, c) in page.cards.iter().enumerate() {
        if out.contains(c) {
            continue;
        }
        let at = page.cards[..i]
            .iter()
            .rev()
            .find_map(|p| out.iter().position(|o| o == p))
            .map_or(0, |p| p + 1);
        out.insert(at, *c);
    }
    out
}

/// `current` (a full order) with the cards `shown` names moved into the
/// order `shown` gives, each taking one of the places those cards held; the
/// other cards keep their places. `None` when `shown` names no card of the
/// page.
pub fn reorder(page: &Page, current: &[Card], shown: &[String]) -> Option<Vec<Card>> {
    let mut moved: Vec<Card> = Vec::new();
    for k in shown {
        if let Some(c) = page.card(k)
            && !moved.contains(&c)
        {
            moved.push(c);
        }
    }
    if moved.is_empty() {
        return None;
    }
    let mut next = moved.iter();
    Some(
        current
            .iter()
            .map(|c| {
                if moved.contains(c) {
                    *next.next().unwrap_or(c)
                } else {
                    *c
                }
            })
            .collect(),
    )
}

/// The member's saved keys for `page`, as stored (empty when none).
async fn saved(pool: &PgPool, did: &str, page: &Page) -> Result<Vec<String>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, Vec<String>>(
        "SELECT cards FROM ui_layout WHERE member_did = $1 AND page = $2",
    )
    .bind(did)
    .bind(page.key)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// The member's order of `page`'s cards ([`resolve`] over the saved row).
///
/// # Errors
///
/// A database error.
pub async fn order(pool: &PgPool, did: &str, page: &Page) -> Result<Vec<Card>, sqlx::Error> {
    Ok(resolve(page, &saved(pool, did, page).await?))
}

/// Save `cards` as the member's order of `page`.
///
/// # Errors
///
/// A database error.
pub async fn save(
    pool: &PgPool,
    did: &str,
    page: &Page,
    cards: &[Card],
) -> Result<(), sqlx::Error> {
    let keys: Vec<&str> = cards.iter().map(|c| c.key).collect();
    sqlx::query(
        "INSERT INTO ui_layout (member_did, page, cards, updated_at)
         VALUES ($1, $2, $3, clock_timestamp())
         ON CONFLICT (member_did, page)
         DO UPDATE SET cards = EXCLUDED.cards, updated_at = EXCLUDED.updated_at",
    )
    .bind(did)
    .bind(page.key)
    .bind(&keys)
    .execute(pool)
    .await?;
    Ok(())
}

/// Delete the member's layout of `page` (the default order again).
///
/// # Errors
///
/// A database error.
pub async fn reset(pool: &PgPool, did: &str, page: &Page) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ui_layout WHERE member_did = $1 AND page = $2")
        .bind(did)
        .bind(page.key)
        .execute(pool)
        .await?;
    Ok(())
}

/// The refusal of a save that names no card of the page.
pub const NOTHING_TO_REORDER: &str = "Nothing to reorder.";

/// A layout save (CSRF): `item` per card shown, in order ([`reorder`]).
/// `Ok` with the form's fields once saved, for the page's handler to answer
/// (its redirect back); else the response to return (the sign-in redirect,
/// the CSRF refusal, [`NOTHING_TO_REORDER`] or a database error).
///
/// # Errors
///
/// The response to answer instead.
pub(crate) async fn post_order(
    pool: &PgPool,
    headers: &HeaderMap,
    body: &[u8],
    page: &Page,
) -> Result<Fields, Response> {
    let s = signed_in(pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    let f = Fields::parse(body);
    let shown: Vec<String> = f
        .pairs()
        .iter()
        .filter(|(k, _)| k == "item")
        .map(|(_, v)| v.clone())
        .collect();
    let failed = |e: sqlx::Error| {
        use axum::response::IntoResponse;
        crate::error::Error::from(e).into_response()
    };
    let current = order(pool, &s.did, page).await.map_err(failed)?;
    let Some(next) = reorder(page, &current, &shown) else {
        return Err(no_store(page_refused()));
    };
    save(pool, &s.did, page, &next).await.map_err(failed)?;
    tracing::info!(event = "ui_layout_saved", did = %s.did, page = page.key);
    Ok(f)
}

fn page_refused() -> Response {
    page(StatusCode::BAD_REQUEST, "refused", NOTHING_TO_REORDER)
}

/// A layout reset (CSRF): the member's row of `page` deleted. As
/// [`post_order`].
///
/// # Errors
///
/// The response to answer instead.
pub(crate) async fn post_reset(
    pool: &PgPool,
    headers: &HeaderMap,
    body: &[u8],
    page: &Page,
) -> Result<Fields, Response> {
    let s = signed_in(pool, headers).await?;
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return Err(r);
    }
    if let Err(e) = reset(pool, &s.did, page).await {
        use axum::response::IntoResponse;
        return Err(crate::error::Error::from(e).into_response());
    }
    tracing::info!(event = "ui_layout_reset", did = %s.did, page = page.key);
    Ok(Fields::parse(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(cards: &[Card]) -> Vec<&'static str> {
        cards.iter().map(|c| c.key).collect()
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn resolve_ignores_unknown_and_appends_missing() {
        assert_eq!(
            keys(&resolve(&REPORT, &[])),
            [
                "post", "resolve", "summary", "actions", "claim", "activity", "reassign", "subject"
            ]
        );
        // Missing cards go after their default predecessor.
        let saved = strings(&["activity", "gone", "post", "activity", "subject"]);
        assert_eq!(
            keys(&resolve(&REPORT, &saved)),
            [
                "activity", "reassign", "post", "resolve", "summary", "actions", "claim", "subject"
            ]
        );
        // A layout saved before Resolve existed: Resolve right after Post.
        let saved = strings(&[
            "subject", "post", "summary", "actions", "claim", "activity", "reassign",
        ]);
        assert_eq!(
            keys(&resolve(&REPORT, &saved)),
            [
                "subject", "post", "resolve", "summary", "actions", "claim", "activity", "reassign"
            ]
        );
    }

    #[test]
    fn each_page_has_its_own_key_and_distinct_cards() {
        let mut pages: Vec<&str> = PAGES.iter().map(|p| p.key).collect();
        pages.sort_unstable();
        pages.dedup();
        assert_eq!(pages.len(), PAGES.len());
        for p in PAGES {
            let mut cards = keys(p.cards);
            cards.sort_unstable();
            cards.dedup();
            assert_eq!(cards.len(), p.cards.len(), "{}", p.key);
        }
    }

    #[test]
    fn reorder_keeps_the_places_of_cards_not_shown() {
        let current = resolve(&REPORT, &[]);
        // Resolve and Actions not shown (a closed report): they keep their
        // places.
        let shown = strings(&[
            "subject", "post", "summary", "claim", "activity", "reassign", "nope",
        ]);
        assert_eq!(
            keys(&reorder(&REPORT, &current, &shown).unwrap()),
            [
                "subject", "resolve", "post", "actions", "summary", "claim", "activity", "reassign"
            ]
        );
        assert!(reorder(&REPORT, &current, &strings(&["nope"])).is_none());
        assert!(reorder(&REPORT, &current, &[]).is_none());
    }
}
