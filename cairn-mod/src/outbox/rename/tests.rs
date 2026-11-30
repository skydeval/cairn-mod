//! The startup rewrite and merge (`did:web` rename, merge, URL-only
//! rename; the freeze and reconcile-failed
//! rules; idempotence).

use sqlx::PgPool;

use super::*;
use crate::config::{Did, PdsIdentity, normalize_url};
use crate::testing::log_capture::Capture;
use crate::testing::{OutboxFixture, TestSubject};

const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const A_URL: &str = "https://a.example";
const A_DID: &str = "did:web:a.example";
const B_URL: &str = "https://b.example";
const B_DID: &str = "did:web:b.example";

fn ident(url: &str, did: &str) -> PdsIdentity {
    PdsIdentity {
        url: normalize_url(url).unwrap(),
        did: Did::parse(did).unwrap(),
    }
}

/// `a` renamed to `b`, `previous = [a]`.
fn renamed() -> Vec<PdsTarget> {
    vec![PdsTarget {
        current: ident(B_URL, B_DID),
        previous: vec![ident(A_URL, A_DID)],
    }]
}

fn post(rkey: &str) -> TestSubject {
    TestSubject::public_post(AUTHOR, rkey)
}

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct St {
    id: i64,
    target_url: String,
    target_did: String,
    applied: bool,
    parent_uris: Vec<String>,
    reference: String,
    generation: i64,
    pushed_generation: i64,
    dead: bool,
    attempts: i32,
    reconcile_failed: bool,
    due: bool,
    restore_frozen: bool,
}

async fn all(pool: &PgPool) -> Vec<St> {
    sqlx::query_as(
        "SELECT id, target_url, target_did, applied,
                ARRAY(SELECT substr(p, strpos(p, ' ') + 1)
                      FROM unnest(parents) WITH ORDINALITY AS t (p, n) ORDER BY n)
                    AS parent_uris,
                ref AS reference, generation,
                pushed_generation, dead, attempts, reconcile_failed,
                uncertain_until <> '-infinity' AND uncertain_until <= clock_timestamp() AS due,
                restore_frozen
         FROM enforcement_outbox ORDER BY id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn set(pool: &PgPool, id: i64, sql: &str) {
    sqlx::query(&format!(
        "UPDATE enforcement_outbox SET {sql} WHERE id = $1"
    ))
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

/// Rows stored under `a` move to `b`; a takedown's row at `b` for
/// the same record merges with them; a second start rewrites nothing.
#[crate::testing::cairn_test]
async fn a_did_web_rename_moves_rows_and_merges_collisions(pool: PgPool) {
    let logs = Capture::default();
    let _g = logs.install();
    let lone = OutboxFixture::account(AUTHOR)
        .target(A_DID, A_URL)
        .insert(&pool)
        .await;
    let old = OutboxFixture::record(&post("r"), "bafyr")
        .target(A_DID, A_URL)
        .applied(false)
        .confirmed(2, false)
        .insert(&pool)
        .await;
    let new = OutboxFixture::record(&post("r"), "bafyr2")
        .target(B_DID, B_URL)
        .insert(&pool)
        .await;
    set(&pool, new, "ref = 'CAIRN-TAKEDOWN-0-9'").await;
    let r = rewrite(&pool, &renamed(), &[]).await.unwrap();
    assert_eq!((r.rewritten, r.merged, r.folded_away), (2, 1, 1));
    let rows = all(&pool).await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|r| (r.target_url.as_str(), r.target_did.as_str()) == (B_URL, B_DID))
    );
    let a = rows.iter().find(|r| r.id == lone).unwrap();
    assert_eq!(a.generation, 1, "a lone row keeps its state");
    let m = rows
        .iter()
        .find(|r| r.id == new)
        .expect("the current row is kept");
    assert!(m.applied, "applied if any was");
    assert_eq!(m.reference, "CAIRN-TAKEDOWN-0-9");
    assert_eq!(m.generation, 3, "above every folded row's, bumped");
    assert!(!rows.iter().any(|r| r.id == old));
    assert!(logs.text().contains("outbox_target_merged"));

    assert_eq!(
        rewrite(&pool, &renamed(), &[]).await.unwrap(),
        RewriteReport::default()
    );
    assert_eq!(all(&pool).await, rows, "idempotent");
}

/// A record R's reversal is pending its negation and R's row under `a`
/// is `dead`; a later row for R under `b`. One row remains, not `dead`,
/// claimable at `b`; the pending negation points at it with its new
/// generation, once. Blob rows union their parents.
#[crate::testing::cairn_test]
async fn a_merge_revives_dead_rows_and_repoints_pending_negations(pool: PgPool) {
    let r_old = OutboxFixture::record(&post("r"), "bafyr")
        .target(A_DID, A_URL)
        .applied(false)
        .insert(&pool)
        .await;
    set(&pool, r_old, "dead = true, attempts = 10, generation = 4").await;
    let r_new = OutboxFixture::record(&post("r"), "bafyr")
        .target(B_DID, B_URL)
        .applied(false)
        .confirmed(1, false)
        .insert(&pool)
        .await;
    for row in [r_old, r_new] {
        sqlx::query(
            "INSERT INTO label_negation_pending
                 (kind, subject_did, subject_uri, reversal_event_id, outbox_row_id,
                  generation_at_reversal, created_at)
             VALUES ('own', $1, $2, 77, $3, 1, clock_timestamp())",
        )
        .bind(AUTHOR)
        .bind(post("r").uri())
        .bind(row)
        .execute(&pool)
        .await
        .unwrap();
    }
    let b1 = OutboxFixture::blob(&post("r"), "bafkreib")
        .target(A_DID, A_URL)
        .insert(&pool)
        .await;
    let b2 = OutboxFixture::blob(&post("s"), "bafkreib")
        .target(B_DID, B_URL)
        .insert(&pool)
        .await;
    rewrite(&pool, &renamed(), &[]).await.unwrap();
    let rows = all(&pool).await;
    let m = rows.iter().find(|r| r.id == r_new).unwrap();
    assert!(!m.dead && m.attempts == 0, "not dead");
    assert_eq!(m.generation, 5);
    assert!(m.pushed_generation < m.generation, "claimable at b");
    let pending: Vec<(i64, Option<i64>)> =
        sqlx::query_as("SELECT outbox_row_id, generation_at_reversal FROM label_negation_pending")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(pending, vec![(r_new, Some(5))], "one per reversal");
    let blob = rows.iter().find(|r| r.id == b2).unwrap();
    assert!(!rows.iter().any(|r| r.id == b1));
    assert_eq!(
        blob.parent_uris,
        {
            let mut v = vec![post("r").uri().unwrap(), post("s").uri().unwrap()];
            v.sort();
            v
        },
        "the union"
    );
}

/// A merge unions `holders` and `parents` and derives `applied` from the
/// union, keeping the latest takedown's ref.
#[crate::testing::cairn_test]
async fn a_merge_unions_holders_and_parents(pool: PgPool) {
    let a = OutboxFixture::record(&post("r"), "bafyr")
        .target(A_DID, A_URL)
        .holders(&[1])
        .insert(&pool)
        .await;
    set(&pool, a, "ref = 'CAIRN-TAKEDOWN-0-3'").await;
    let b = OutboxFixture::record(&post("r"), "bafyr")
        .target(B_DID, B_URL)
        .holders(&[2])
        .insert(&pool)
        .await;
    set(&pool, b, "ref = 'CAIRN-TAKEDOWN-0-8'").await;
    let b1 = OutboxFixture::blob(&post("r"), "bafkreib")
        .target(A_DID, A_URL)
        .insert(&pool)
        .await;
    let b2 = OutboxFixture::blob(&post("r"), "bafkreib")
        .target(B_DID, B_URL)
        .insert(&pool)
        .await;
    set(
        &pool,
        b2,
        &format!("parents = ARRAY['2 {}']", post("r").uri().unwrap()),
    )
    .await;
    rewrite(&pool, &renamed(), &[]).await.unwrap();
    let (holders, applied, reference): (Vec<i64>, bool, String) =
        sqlx::query_as("SELECT holders, applied, ref FROM enforcement_outbox WHERE id = $1")
            .bind(b)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(holders, vec![1, 2], "the union");
    assert!(applied);
    assert_eq!(reference, "CAIRN-TAKEDOWN-0-8", "the latest takedown's ref");
    assert!(!all(&pool).await.iter().any(|r| r.id == a || r.id == b1));
    let parents: Vec<String> =
        sqlx::query_scalar("SELECT parents FROM enforcement_outbox WHERE id = $1")
            .bind(b2)
            .fetch_one(&pool)
            .await
            .unwrap();
    let r = post("r").uri().unwrap();
    assert_eq!(parents, vec![format!("1 {r}"), format!("2 {r}")]);
}

/// A merge whose folded rows are all confirmed at the merged state makes no
/// push.
#[crate::testing::cairn_test]
async fn an_all_confirmed_merge_pushes_nothing(pool: PgPool) {
    OutboxFixture::account(AUTHOR)
        .target(A_DID, A_URL)
        .confirmed(3, true)
        .insert(&pool)
        .await;
    let kept = OutboxFixture::account(AUTHOR)
        .target(B_DID, B_URL)
        .confirmed(2, true)
        .insert(&pool)
        .await;
    rewrite(&pool, &renamed(), &[]).await.unwrap();
    let rows = all(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, kept);
    assert_eq!((rows[0].generation, rows[0].pushed_generation), (2, 2));
}

/// A `did:plc` target whose URL changed: rows under the old URL with
/// the same DID are rewritten to the new URL.
#[crate::testing::cairn_test]
async fn a_url_only_rename_is_rewritten(pool: PgPool) {
    let plc = "did:plc:pdstargetzaaaaaaaaaaaaaa";
    let id = OutboxFixture::account(AUTHOR)
        .target(plc, A_URL)
        .insert(&pool)
        .await;
    let targets = vec![PdsTarget {
        current: ident(B_URL, plc),
        previous: Vec::new(),
    }];
    let r = rewrite(&pool, &targets, &[]).await.unwrap();
    assert_eq!(r.rewritten, 1);
    let rows = all(&pool).await;
    assert_eq!((rows[0].id, rows[0].target_url.as_str()), (id, B_URL));
}

/// Failure flags and freezing: a `reconcile_failed` row with `applied =
/// false` keeps the flag; with `applied = true` it is cleared and made
/// reconcile-due; a rewritten `dead` row is revived; a merged `applied =
/// false` stays frozen if a folded row was, a merged `applied = true` is
/// not. Rows of no configured target are counted.
#[crate::testing::cairn_test]
async fn failure_flags_and_freezing_follow_the_desired_state(pool: PgPool) {
    let logs = Capture::default();
    let _g = logs.install();
    let lifted = OutboxFixture::account("did:plc:lzaaaaaaaaaaaaaaaaaaaaaa")
        .target(A_DID, A_URL)
        .applied(false)
        .confirmed(1, false)
        .insert(&pool)
        .await;
    set(
        &pool,
        lifted,
        "reconcile_failed = true, reconcile_attempts = 10",
    )
    .await;
    let down = OutboxFixture::account("did:plc:dzaaaaaaaaaaaaaaaaaaaaaa")
        .target(A_DID, A_URL)
        .confirmed(1, true)
        .insert(&pool)
        .await;
    set(
        &pool,
        down,
        "reconcile_failed = true, reconcile_attempts = 10",
    )
    .await;
    let dead = OutboxFixture::account("did:plc:xzaaaaaaaaaaaaaaaaaaaaaa")
        .target(A_DID, A_URL)
        .insert(&pool)
        .await;
    set(&pool, dead, "dead = true, attempts = 10").await;
    let f1 = OutboxFixture::record(&post("f"), "c")
        .target(A_DID, A_URL)
        .applied(false)
        .insert(&pool)
        .await;
    set(&pool, f1, "restore_frozen = true").await;
    let f2 = OutboxFixture::record(&post("f"), "c")
        .target(B_DID, B_URL)
        .applied(false)
        .insert(&pool)
        .await;
    let g1 = OutboxFixture::record(&post("g"), "c")
        .target(A_DID, A_URL)
        .applied(false)
        .insert(&pool)
        .await;
    set(&pool, g1, "restore_frozen = true").await;
    let g2 = OutboxFixture::record(&post("g"), "c")
        .target(B_DID, B_URL)
        .insert(&pool)
        .await;
    OutboxFixture::account("did:plc:elsewherezaaaaaaaaaaaaaa")
        .target("did:web:gone.example", "https://gone.example")
        .insert(&pool)
        .await;
    sqlx::query(
        "INSERT INTO enforcement_target (target_did, rate_limited_until)
         VALUES ($1, clock_timestamp() + interval '1 hour')",
    )
    .bind(A_DID)
    .execute(&pool)
    .await
    .unwrap();
    let r = rewrite(&pool, &renamed(), &[]).await.unwrap();
    assert_eq!(r.unconfigured, 1);
    assert!(logs.text().contains("outbox_target_unconfigured"));
    let rows = all(&pool).await;
    let get = |id| rows.iter().find(|r| r.id == id).unwrap();
    assert!(
        get(lifted).reconcile_failed,
        "applied = false keeps the flag"
    );
    assert!(!get(lifted).due);
    assert!(
        !get(down).reconcile_failed && get(down).due,
        "reconcile-due"
    );
    assert!(!get(dead).dead && get(dead).attempts == 0);
    assert!(get(f2).restore_frozen, "a merged lift stays frozen");
    assert!(!get(g2).restore_frozen, "a merged takedown is not frozen");
    let limits: Vec<String> = sqlx::query_scalar("SELECT target_did FROM enforcement_target")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(limits, vec![B_DID.to_owned()], "the rate limit merged");
}

/// A target whose rows were written as a PDS target's, now listed as an
/// AppView, refuses the start before anything changes; listed back as a
/// PDS target its rows are rewritten as before, and an AppView target's
/// rows are not counted unconfigured.
#[crate::testing::cairn_test]
async fn a_target_moved_between_the_lists_refuses_the_start(pool: PgPool) {
    let row = OutboxFixture::account(AUTHOR)
        .target(A_DID, A_URL)
        .insert(&pool)
        .await;
    let err = rewrite(&pool, &[], &renamed()).await.unwrap_err();
    assert!(
        matches!(
            &err,
            RewriteError::KindMoved {
                stored: "pds",
                configured: "appview",
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(all(&pool).await[0].target_did, A_DID, "nothing changed");
    let r = rewrite(&pool, &renamed(), &[]).await.unwrap();
    assert_eq!((r.rewritten, r.unconfigured), (1, 0));
    // An AppView target's own rows: rewritten by its list, never
    // unconfigured.
    set(&pool, row, "target_kind = 'appview'").await;
    let appview = vec![PdsTarget {
        current: ident("https://appview.example", "did:web:appview.example"),
        previous: vec![ident(B_URL, B_DID)],
    }];
    let r = rewrite(&pool, &[], &appview).await.unwrap();
    assert_eq!((r.rewritten, r.unconfigured), (1, 0));
    assert_eq!(all(&pool).await[0].target_did, "did:web:appview.example");
}
