//! The Board: each move maps to claim, escalate or unclaim through the
//! Classic handlers; a drop on Done today, and a move the member's role may
//! not make, are refused as a notice the reordering script reads to put the
//! card back, and nothing changes.

use chrono::{Duration, SubsecRound, Utc};
use reqwest::header::HeaderMap as Headers;
use sqlx::PgPool;

use super::*;
use crate::auth::roles::Role;
use crate::testing::fixtures::{ReportFixture, TestSubject};
use crate::ui::reports_tests::{Env, MODERATOR, Who, env, signed_in_as, unescape};

const A: &str = "did:plc:boardazaaaaaaaaaaaaaaaaa";
const B: &str = "did:plc:boardbzaaaaaaaaaaaaaaaaa";
const C: &str = "did:plc:boardczaaaaaaaaaaaaaaaaa";
const D: &str = "did:plc:boarddzaaaaaaaaaaaaaaaaa";
const VERIFIER: &str = "did:plc:boardverifierzaaaaaaaaaa";

/// A report on account `did`, `hours` hours old.
async fn report(
    pool: &PgPool,
    did: &str,
    hours: i64,
    f: impl FnOnce(ReportFixture) -> ReportFixture,
) -> i64 {
    let at = Utc::now().trunc_subsecs(0) - Duration::hours(hours);
    f(ReportFixture {
        created_at: Some(at),
        ..ReportFixture::new(&TestSubject::account(did))
    })
    .insert(pool)
    .await
    .0
}

/// The card ids in column `id` of `html`, in order.
fn column(html: &str, id: &str) -> Vec<String> {
    let at = html
        .find(&format!("data-sort-group data-sort-id=\"{id}\""))
        .unwrap_or_else(|| panic!("no column {id}: {html}"));
    let end = at + html[at..].find("</section>").unwrap();
    html[at..end]
        .split("data-case=\"")
        .skip(1)
        .map(|s| s.split('"').next().unwrap().to_owned())
        .collect()
}

/// The board form as the reordering script posts it: each card's id with
/// the column it is in.
fn form<'a>(who: &'a Who, cards: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut f = vec![("csrf", who.csrf.as_str())];
    for c in Column::ALL {
        f.push(("group", c.id()));
    }
    for &(key, group) in cards {
        f.push(("item", key));
        f.push(("item_group", group));
    }
    f
}

/// A live request's headers from the board, aimed at its notice line.
fn live(e: &Env, who: &Who) -> Headers {
    let mut h = Headers::new();
    h.insert("cookie", who.cookie.parse().unwrap());
    h.insert("hx-request", "true".parse().unwrap());
    h.insert("x-cairn-live", "1".parse().unwrap());
    h.insert("hx-target", "board-state".parse().unwrap());
    h.insert("hx-current-url", e.url(PATH).parse().unwrap());
    h
}

async fn assigned(pool: &PgPool, id: i64) -> Option<String> {
    sqlx::query_scalar("SELECT assigned_to FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn status(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM report WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test]
fn each_move_maps_to_claim_escalate_or_unclaim() {
    use Column::{Done, Escalated, Mine, New};
    assert_eq!(move_action(New, Mine), Ok(ActionId::Assign));
    assert_eq!(move_action(New, Escalated), Ok(ActionId::Escalate));
    assert_eq!(move_action(Mine, Escalated), Ok(ActionId::Escalate));
    assert_eq!(move_action(Mine, New), Ok(ActionId::Unassign));
    for from in [New, Mine, Escalated] {
        assert_eq!(move_action(from, Done), Err(DONE_WORDS), "{from:?}");
    }
    assert!(move_action(Escalated, New).is_err());
    assert!(move_action(Escalated, Mine).is_err());
    assert!(move_action(Done, New).is_err());
    // An escalated case sits under Escalated even when it is the member's;
    // another member's is not on the board.
    assert_eq!(column_of(true, true, true), Some(Escalated));
    assert_eq!(column_of(false, true, true), Some(Mine));
    assert_eq!(column_of(false, false, false), Some(New));
    assert_eq!(column_of(false, false, true), None);
    // The one card that changed column; none, or two, is a stale board.
    let current: HashMap<String, Column> =
        [("r:a".to_owned(), New), ("r:b".to_owned(), Mine)].into();
    let cards = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, g)| ((*k).to_owned(), (*g).to_owned()))
            .collect()
    };
    assert_eq!(
        moved(&cards(&[("r:a", "mine"), ("r:b", "mine")]), &current),
        Ok(("r:a".to_owned(), New, Mine))
    );
    assert_eq!(
        moved(
            &cards(&[("r:a", "new"), ("r:b", "mine"), ("r:gone", "new")]),
            &current
        ),
        Err(STALE_WORDS)
    );
    assert_eq!(
        moved(&cards(&[("r:a", "mine"), ("r:b", "new")]), &current),
        Err(STALE_WORDS)
    );
    // The script's fields: each item with the group after it.
    let pairs: Vec<(String, String)> = [
        ("group", "new"),
        ("item", "r:a"),
        ("item_group", "mine"),
        ("item", "r:b"),
        ("item_group", "new"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    assert_eq!(
        posted_cards(&pairs),
        cards(&[("r:a", "mine"), ("r:b", "new")])
    );
}

/// The board's columns hold their cases; New to Mine claims, Mine to
/// Escalated escalates, Mine to New ends the claim, each through the
/// Classic handler, which goes on to the board.
#[crate::testing::cairn_test]
async fn moves_claim_escalate_and_unclaim(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report(&pool, A, 4, |f| f).await;
    let b = report(&pool, B, 3, |f| f).await;
    // B is the member's: claimed on its Classic screen.
    let (s, _, body) = e
        .post(&format!("/ui/reports/{b}/claim"), &m, &[("csrf", &m.csrf)])
        .await;
    assert_eq!(s, 303, "{body}");
    report(&pool, C, 2, |f| f.status("escalated")).await;
    let d = report(&pool, D, 5, |f| f.status("closed")).await;
    sqlx::query("UPDATE report SET closed_at = clock_timestamp() WHERE id = $1")
        .bind(d)
        .execute(&pool)
        .await
        .unwrap();
    let (ka, kb, kc) = (format!("r:{A}"), format!("r:{B}"), format!("r:{C}"));

    let (s, html) = e.get(PATH, &m).await;
    assert_eq!(s, 200, "{html}");
    assert_eq!(column(&html, "new"), [ka.as_str()]);
    assert_eq!(column(&html, "mine"), [kb.as_str()]);
    assert_eq!(column(&html, "escalated"), [kc.as_str()]);
    assert_eq!(column(&html, "done"), [format!("d:{d}")]);
    assert!(html.contains(
        "id=\"board\" data-oob data-sort data-sort-across data-sort-form=\"board-move\""
    ));
    // A done card has no handle: it is not a card the script moves.
    assert!(!html.contains(&format!("data-sort-id=\"d:{d}\"")), "{html}");

    // New to Mine: claimed, and on to the board.
    let f = form(
        &m,
        &[
            (ka.as_str(), "mine"),
            (kb.as_str(), "mine"),
            (kc.as_str(), "escalated"),
        ],
    );
    let (s, to, body) = e.post(MOVE_PATH, &m, &f).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(to, format!("{PATH}?outcome=done"));
    assert_eq!(assigned(&pool, a).await.as_deref(), Some(MODERATOR));
    let (_, html) = e.get(PATH, &m).await;
    assert_eq!(column(&html, "mine"), [ka.as_str(), kb.as_str()]);

    // Mine to New: the claim ends.
    let f = form(
        &m,
        &[
            (ka.as_str(), "mine"),
            (kb.as_str(), "new"),
            (kc.as_str(), "escalated"),
        ],
    );
    let (s, _, body) = e.post(MOVE_PATH, &m, &f).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(assigned(&pool, b).await, None);

    // Mine to Escalated: escalated, the claim kept.
    let f = form(
        &m,
        &[
            (ka.as_str(), "escalated"),
            (kb.as_str(), "new"),
            (kc.as_str(), "escalated"),
        ],
    );
    let (s, _, body) = e.post(MOVE_PATH, &m, &f).await;
    assert_eq!(s, 303, "{body}");
    assert_eq!(status(&pool, a).await, "escalated");
    let (_, html) = e.get(PATH, &m).await;
    assert_eq!(column(&html, "new"), [kb]);
    assert!(column(&html, "escalated").contains(&ka), "{html}");
}

/// A drop on Done today, and a move the member's role may not make, are
/// refused: live, as a notice above the board with the swap the reordering
/// script reads to put the card back; nothing changes. Classic refuses the
/// same claim.
#[crate::testing::cairn_test]
async fn refused_moves_leave_the_board_as_it_was(pool: PgPool) {
    let e = env(&pool, false).await;
    let m = signed_in_as(&pool, MODERATOR, Role::Moderator).await;
    let a = report(&pool, A, 2, |f| f).await;
    let ka = format!("r:{A}");

    // Done refuses a drop.
    let r = e
        .http
        .post(e.url(MOVE_PATH))
        .headers(live(&e, &m))
        .form(&form(&m, &[(ka.as_str(), "done")]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["hx-reswap"], "afterbegin");
    let body = unescape(&r.text().await.unwrap());
    assert!(body.contains(DONE_WORDS), "{body}");
    assert_eq!(status(&pool, a).await, "open");
    let (_, html) = e.get(PATH, &m).await;
    assert_eq!(column(&html, "new"), [ka.as_str()]);
    assert!(column(&html, "done").is_empty());

    // A verifier holds no cases.triage: the registry, which every layout's
    // buttons come from, offers them no claim or escalation on the case (the
    // moderator it does), so the board refuses those moves.
    let v = signed_in_as(&pool, VERIFIER, Role::Verifier).await;
    let one = CaseQuery {
        report: a.to_string(),
        ..CaseQuery::default()
    }
    .link();
    let (s, html) = e.get(&one, &m).await;
    assert_eq!(s, 200, "{html}");
    assert!(html.contains("data-action=\"assign\""), "{html}");
    let (s, html) = e.get(&one, &v).await;
    assert_eq!(s, 200, "{html}");
    assert!(!html.contains("data-action=\"assign\""), "{html}");
    assert!(!html.contains("data-action=\"escalate\""), "{html}");
    let (s, html) = e.get(PATH, &v).await;
    assert_eq!(s, 200, "{html}");
    assert_eq!(column(&html, "new"), [ka.as_str()]);
    for to in ["mine", "escalated"] {
        let (s, _, body) = e.post(MOVE_PATH, &v, &form(&v, &[(ka.as_str(), to)])).await;
        assert_eq!(s, 403, "{to}: {body}");
        assert!(body.contains("cases.triage"), "{body}");
    }
    let r = e
        .http
        .post(e.url(MOVE_PATH))
        .headers(live(&e, &v))
        .form(&form(&v, &[(ka.as_str(), "mine")]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["hx-reswap"], "afterbegin");
    assert_eq!(assigned(&pool, a).await, None);
    assert_eq!(status(&pool, a).await, "open");

    // No CSRF token: refused before anything is read.
    let mut f = form(&m, &[(ka.as_str(), "mine")]);
    f.remove(0);
    let (s, _, _) = e.post(MOVE_PATH, &m, &f).await;
    assert_eq!(s, 403);
    assert_eq!(assigned(&pool, a).await, None);
}
