//! A test per clause of the own-takedown rule, its timing, its host match,
//! the restore window, the account-row rule, the rule at prism, and what
//! the source chain does with it.

use chrono::{DateTime, TimeDelta, Utc};
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::clients::pds::{AccountRead, AccountState, AccountStep, Read, RecordAnswer, Version};
use crate::config::{Did, NormalizedUrl, PdsIdentity, PdsTarget};
use crate::model::snapshot::chain::{Answer, ChainInput, IndexAnswer, ReadOutcome, apply_read};
use crate::telemetry::Redacted;
use crate::testing::{
    LabelFixture, OutboxFixture, TEST_KRYPHOCRON_LABELER, TEST_PUBLIC_LABELER, TestSubject,
    own_takedown_rule,
};

const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";
const PDS: &str = "https://pds.example";

fn post() -> TestSubject {
    TestSubject::public_post(DID, "3kpost")
}

fn uri() -> String {
    post().uri().unwrap()
}

fn host(s: &str) -> Url {
    Url::parse(s).unwrap()
}

fn ident(url: &str, did: &str) -> PdsIdentity {
    PdsIdentity {
        url: NormalizedUrl::https(url).unwrap(),
        did: Did::parse(did).unwrap(),
    }
}

fn rule_with(targets: Vec<PdsTarget>) -> OwnTakedownRule {
    OwnTakedownRule::new(
        targets,
        120,
        TEST_PUBLIC_LABELER,
        TEST_KRYPHOCRON_LABELER,
        25,
    )
}

async fn judge_record(
    pool: &PgPool,
    rule: &OwnTakedownRule,
    h: &str,
    sent: DateTime<Utc>,
) -> Judgment {
    let mut conn = pool.acquire().await.unwrap();
    let u = uri();
    rule.judge(
        &mut conn,
        &host(h),
        Covered::Record { uri: &u, did: DID },
        sent,
    )
    .await
    .unwrap()
}

/// A reversed record row the PDS confirmed long ago: nothing may be applied.
async fn settled_reversal(pool: &PgPool, confirmed_at: DateTime<Utc>) -> i64 {
    let id = OutboxFixture::record(&post(), "bafyv1")
        .applied(false)
        .confirmed(2, false)
        .insert(pool)
        .await;
    sqlx::query("UPDATE enforcement_outbox SET pushed_confirmed_at = $2 WHERE id = $1")
        .bind(id)
        .bind(confirmed_at)
        .execute(pool)
        .await
        .unwrap();
    id
}

#[crate::testing::cairn_test]
async fn every_may_still_be_applied_state_holds_the_rule(pool: PgPool) {
    let sent = Utc::now();
    let long_ago = sent - TimeDelta::hours(2);
    let rule = own_takedown_rule();
    // The settled reversal holds nothing.
    let id = settled_reversal(&pool, long_ago).await;
    assert_eq!(
        judge_record(&pool, &rule, PDS, sent).await,
        Judgment::default()
    );
    for (what, set) in [
        ("applied", "applied = true"),
        ("pushed_applied", "pushed_applied = true"),
        ("unconfirmed generation", "generation = 3"),
        ("uncertain_until", "uncertain_until = clock_timestamp()"),
        ("dead", "dead = true"),
        ("reconcile_failed", "reconcile_failed = true"),
    ] {
        sqlx::query(
            "UPDATE enforcement_outbox SET applied = false, pushed_applied = false,
                 generation = 2, pushed_generation = 2, uncertain_until = '-infinity',
                 dead = false, reconcile_failed = false WHERE id = $1",
        )
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            !judge_record(&pool, &rule, PDS, sent).await.holds(),
            "{what}: reset"
        );
        sqlx::query(&format!(
            "UPDATE enforcement_outbox SET {set} WHERE id = $1"
        ))
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        let j = judge_record(&pool, &rule, PDS, sent).await;
        assert!(
            j.subject_row && !j.account_row && !j.window,
            "{what}: {j:?}"
        );
        assert!(j.holds(), "{what}");
        assert!(
            j.version_first_party(true),
            "{what}: a record row keeps a version first-party"
        );
    }
}

#[crate::testing::cairn_test]
async fn a_row_for_another_host_or_another_record_does_not_hold(pool: PgPool) {
    let rule = own_takedown_rule();
    OutboxFixture::record(&post(), "bafyv1").insert(&pool).await;
    let sent = Utc::now();
    assert!(judge_record(&pool, &rule, PDS, sent).await.subject_row);
    assert!(
        !judge_record(&pool, &rule, "https://other.example", sent)
            .await
            .holds()
    );
    let mut conn = pool.acquire().await.unwrap();
    let other = TestSubject::public_post(DID, "3kother").uri().unwrap();
    let j = rule
        .judge(
            &mut conn,
            &host(PDS),
            Covered::Record {
                uri: &other,
                did: DID,
            },
            sent,
        )
        .await
        .unwrap();
    assert!(!j.holds(), "another record's row");
}

/// A reversal confirmed after the read was sent (the PDS answered
/// under the takedown, then the reversal landed) keeps the rule for that
/// answer, though nothing may be applied any more.
#[crate::testing::cairn_test]
async fn a_confirmation_during_the_read_holds_the_rule(pool: PgPool) {
    let sent = Utc::now() - TimeDelta::seconds(10);
    settled_reversal(&pool, sent + TimeDelta::seconds(5)).await;
    let j = judge_record(&pool, &own_takedown_rule(), PDS, sent).await;
    assert!(j.subject_row, "{j:?}");
}

/// The rule holds for `reversal_settle_secs` after a confirmation,
/// on cairn's process clock, and not after.
#[crate::testing::cairn_test]
async fn the_settle_margin_bounds_the_timing_test(pool: PgPool) {
    let sent = Utc::now();
    let id = settled_reversal(&pool, sent - TimeDelta::seconds(100)).await;
    let rule = own_takedown_rule();
    assert!(
        judge_record(&pool, &rule, PDS, sent).await.holds(),
        "inside 120 s"
    );
    sqlx::query("UPDATE enforcement_outbox SET pushed_confirmed_at = $2 WHERE id = $1")
        .bind(id)
        .bind(sent - TimeDelta::seconds(130))
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !judge_record(&pool, &rule, PDS, sent).await.holds(),
        "past 120 s"
    );
    // A wider margin covers it again.
    let wide = OwnTakedownRule::new(
        Vec::new(),
        600,
        TEST_PUBLIC_LABELER,
        TEST_KRYPHOCRON_LABELER,
        25,
    );
    assert!(
        judge_record(&pool, &wide, PDS, sent).await.holds(),
        "inside 600 s"
    );
}

/// A row is for the host the read was sent to by its
/// stored URL (configured or not), by its stored `target_did` when that is
/// an identity of the target configured at that URL, or by any earlier
/// identity of a renamed target; the host is compared normalized.
#[crate::testing::cairn_test]
async fn rows_match_by_stored_url_target_did_or_any_identity(pool: PgPool) {
    let sent = Utc::now();
    // An unconfigured target still matches by its stored URL.
    let a = TestSubject::public_post(DID, "a");
    OutboxFixture::record(&a, "bafya")
        .target("did:web:gone.example", "https://gone.example")
        .insert(&pool)
        .await;
    // A renamed target: rows stored under its old identity.
    let b = TestSubject::public_post(DID, "b");
    OutboxFixture::record(&b, "bafyb")
        .target("did:web:old.example", "https://old.example")
        .insert(&pool)
        .await;
    // A target that moved hostname but kept its DID (did:plc).
    let c = TestSubject::public_post(DID, "c");
    OutboxFixture::record(&c, "bafyc")
        .target("did:plc:targetzaaaaaaaaaaaaaaaaa", "https://before.example")
        .insert(&pool)
        .await;
    let rule = rule_with(vec![
        PdsTarget {
            current: ident("https://new.example", "did:web:new.example"),
            previous: vec![ident("https://old.example", "did:web:old.example")],
        },
        PdsTarget {
            current: ident("https://moved.example", "did:plc:targetzaaaaaaaaaaaaaaaaa"),
            previous: Vec::new(),
        },
    ]);
    async fn j(
        pool: &PgPool,
        rule: &OwnTakedownRule,
        h: &str,
        s: &TestSubject,
        sent: DateTime<Utc>,
    ) -> bool {
        let mut conn = pool.acquire().await.unwrap();
        let u = s.uri().unwrap();
        rule.judge(
            &mut conn,
            &host(h),
            Covered::Record { uri: &u, did: DID },
            sent,
        )
        .await
        .unwrap()
        .holds()
    }
    let p = &pool;
    let r = &rule;
    assert!(
        j(p, r, "https://gone.example", &a, sent).await,
        "stored URL, unconfigured"
    );
    assert!(
        j(p, r, "https://GONE.example:443/", &a, sent).await,
        "normalized host"
    );
    assert!(
        j(p, r, "https://new.example", &b, sent).await,
        "earlier identity of the target at the URL"
    );
    assert!(
        j(p, r, "https://old.example", &b, sent).await,
        "the stored URL itself"
    );
    assert!(
        j(p, r, "https://moved.example", &c, sent).await,
        "stored target_did of the target at the URL"
    );
    assert!(
        !j(p, r, "https://new.example", &a, sent).await,
        "another target's row"
    );
    assert!(
        !j(p, r, "https://unrelated.example", &b, sent).await,
        "an unrelated host"
    );
}

/// The account-row rule: an account row covers every record of the DID,
/// and a version under it is not first-party (it may be the PDS's appview
/// pass-through), even with the repo shown active.
#[crate::testing::cairn_test]
async fn an_account_row_holds_for_every_record_and_asserts_versions(pool: PgPool) {
    OutboxFixture::account(DID).insert(&pool).await;
    let j = judge_record(&pool, &own_takedown_rule(), PDS, Utc::now()).await;
    assert!(j.account_row && !j.subject_row, "{j:?}");
    assert!(j.holds());
    assert!(!j.version_first_party(true), "source_asserted");
    let mut conn = pool.acquire().await.unwrap();
    let a = own_takedown_rule()
        .judge(
            &mut conn,
            &host(PDS),
            Covered::Account { did: DID },
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(a.account_row, "a listing is covered by the account row");
}

/// The media predicate on the blob row of `(did, cid)` and the
/// account row; a record's read never sees a blob row.
#[crate::testing::cairn_test]
async fn the_blob_predicate_reads_the_blob_row(pool: PgPool) {
    OutboxFixture::blob(&post(), "bafkreiblob")
        .insert(&pool)
        .await;
    let rule = own_takedown_rule();
    let mut conn = pool.acquire().await.unwrap();
    let sent = Utc::now();
    let j = rule
        .judge(
            &mut conn,
            &host(PDS),
            Covered::Blob {
                did: DID,
                cid: "bafkreiblob",
            },
            sent,
        )
        .await
        .unwrap();
    assert!(j.subject_row, "{j:?}");
    let other = rule
        .judge(
            &mut conn,
            &host(PDS),
            Covered::Blob {
                did: DID,
                cid: "bafkreiother",
            },
            sent,
        )
        .await
        .unwrap();
    assert!(!other.holds());
    drop(conn);
    assert!(!judge_record(&pool, &rule, PDS, sent).await.holds());
}

async fn restored(pool: &PgPool, at: DateTime<Utc>, targets: serde_json::Value) {
    for (key, value) in [
        (RESTORE_AT_KEY, serde_json::json!(at.to_rfc3339())),
        (RESTORE_TARGETS_KEY, targets),
    ] {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at) VALUES ($1, $2, clock_timestamp())",
        )
        .bind(key)
        .bind(value)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// For 7 days after a restore every read
/// sent to a host in the restore target set is under the rule, row or not;
/// a version is then first-party only when the request showed the repo
/// active, and an account row still wins.
#[crate::testing::cairn_test]
async fn the_restore_window_covers_the_restore_target_set_for_seven_days(pool: PgPool) {
    let at = Utc::now() - TimeDelta::days(1);
    restored(
        &pool,
        at,
        serde_json::json!([{ "url": "https://old.example", "did": "did:web:old.example" }]),
    )
    .await;
    // A row's stored target joins the set.
    let other = TestSubject::public_post("did:plc:someonezaaaaaaaaaaaaaaaa", "x");
    OutboxFixture::record(&other, "bafyx")
        .target("did:web:row.example", "https://row.example")
        .applied(false)
        .confirmed(1, false)
        .insert(&pool)
        .await;
    let rule = rule_with(vec![PdsTarget {
        current: ident("https://new.example", "did:web:new.example"),
        previous: vec![ident("https://old.example", "did:web:old.example")],
    }]);
    let now = Utc::now();
    for h in [
        "https://old.example",
        "https://row.example",
        "https://new.example",
    ] {
        let j = judge_record(&pool, &rule, h, now).await;
        assert!(j.window && j.window_only(), "{h}: {j:?}");
        assert!(j.version_first_party(true), "{h}: active repo, author_pds");
        assert!(
            !j.version_first_party(false),
            "{h}: not shown active, asserted"
        );
    }
    assert!(
        !judge_record(&pool, &rule, "https://elsewhere.example", now)
            .await
            .holds(),
        "a host outside the set"
    );
    assert!(
        !judge_record(
            &pool,
            &rule,
            "https://old.example",
            at + TimeDelta::days(7) + TimeDelta::seconds(1)
        )
        .await
        .holds(),
        "the window has ended"
    );
    OutboxFixture::account(DID)
        .target("did:web:old.example", "https://old.example")
        .insert(&pool)
        .await;
    let j = judge_record(&pool, &rule, "https://old.example", now).await;
    assert!(j.window && j.account_row && !j.window_only());
    assert!(!j.version_first_party(true), "the account-row rule wins");
}

async fn label(pool: &PgPool, src: &str, subject: &str, val: &str, neg: bool, cts: DateTime<Utc>) {
    let l = LabelFixture::new(src, subject, val, cts);
    if neg { l.negation() } else { l }.insert(pool).await;
}

async fn at_prism(pool: &PgPool, u: &str) -> bool {
    let mut conn = pool.acquire().await.unwrap();
    own_takedown_rule()
        .under_prism_takedown(&mut conn, u, DID)
        .await
        .unwrap()
}

async fn served_now(pool: &PgPool, u: &str) {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, e5_served_at) VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (uri) DO UPDATE SET e5_served_at = clock_timestamp()",
    )
    .bind(u)
    .bind(DID)
    .execute(pool)
    .await
    .unwrap();
}

/// The same rule at prism: an active `!takedown` on the URI
/// (on its labeler) or on its DID; `!suspend` never.
#[crate::testing::cairn_test]
async fn an_active_takedown_on_the_uri_or_the_did_is_under_the_rule_at_prism(pool: PgPool) {
    let u = uri();
    let now = Utc::now();
    assert!(!at_prism(&pool, &u).await, "no label");
    label(&pool, TEST_PUBLIC_LABELER, DID, "!suspend", false, now).await;
    assert!(!at_prism(&pool, &u).await, "!suspend only hides");
    label(&pool, TEST_PUBLIC_LABELER, &u, TAKEDOWN, false, now).await;
    assert!(at_prism(&pool, &u).await, "on the URI");
    let other = TestSubject::public_post(DID, "y").uri().unwrap();
    assert!(!at_prism(&pool, &other).await, "another URI");
    label(&pool, TEST_PUBLIC_LABELER, DID, TAKEDOWN, false, now).await;
    assert!(at_prism(&pool, &other).await, "on the DID");
}

/// The rule asks what cairn as a whole may have caused
/// at prism, so a `!takedown` from any identity of the instance counts: the
/// primary's twin on a kryphocron post, and another labeler's twin.
#[crate::testing::cairn_test]
async fn a_takedown_from_any_identity_counts(pool: PgPool) {
    let p = TestSubject::kryphocron_post(DID, "3kpriv").uri().unwrap();
    assert!(!at_prism(&pool, &p).await);
    label(
        &pool,
        TEST_KRYPHOCRON_LABELER,
        &p,
        TAKEDOWN,
        false,
        Utc::now(),
    )
    .await;
    assert!(at_prism(&pool, &p).await);
    let q = TestSubject::kryphocron_post(DID, "3kother").uri().unwrap();
    label(
        &pool,
        "did:web:l2-kryphocron.example",
        &q,
        TAKEDOWN,
        false,
        Utc::now(),
    )
    .await;
    assert!(at_prism(&pool, &q).await, "another labeler's twin");
    let other = TestSubject::public_post(DID, "x").uri().unwrap();
    assert!(!at_prism(&pool, &other).await);
    label(
        &pool,
        "did:web:l2.example",
        DID,
        TAKEDOWN,
        false,
        Utc::now(),
    )
    .await;
    assert!(
        at_prism(&pool, &other).await,
        "another labeler's account takedown"
    );
}

/// After the negation: until E5 serves a version again, or the grace (25 h)
/// passes, whichever is first.
#[crate::testing::cairn_test]
async fn after_the_negation_until_e5_serves_or_the_grace_ends(pool: PgPool) {
    let u = uri();
    let now = Utc::now();
    label(
        &pool,
        TEST_PUBLIC_LABELER,
        &u,
        TAKEDOWN,
        false,
        now - TimeDelta::hours(3),
    )
    .await;
    label(
        &pool,
        TEST_PUBLIC_LABELER,
        &u,
        TAKEDOWN,
        true,
        now - TimeDelta::hours(1),
    )
    .await;
    assert!(at_prism(&pool, &u).await, "inside the grace, not served");
    served_now(&pool, &u).await;
    assert!(
        !at_prism(&pool, &u).await,
        "E5 served a version after the negation"
    );

    let v = TestSubject::public_post(DID, "z").uri().unwrap();
    label(
        &pool,
        TEST_PUBLIC_LABELER,
        &v,
        TAKEDOWN,
        false,
        now - TimeDelta::hours(30),
    )
    .await;
    label(
        &pool,
        TEST_PUBLIC_LABELER,
        &v,
        TAKEDOWN,
        true,
        now - TimeDelta::hours(26),
    )
    .await;
    assert!(!at_prism(&pool, &v).await, "the grace has passed");

    // A serve before the negation does not end it.
    let w = TestSubject::public_post(DID, "w").uri().unwrap();
    served_now(&pool, &w).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    label(&pool, TEST_PUBLIC_LABELER, &w, TAKEDOWN, false, Utc::now()).await;
    label(
        &pool,
        TEST_PUBLIC_LABELER,
        &w,
        TAKEDOWN,
        true,
        Utc::now() + TimeDelta::seconds(1),
    )
    .await;
    assert!(at_prism(&pool, &w).await, "served before the negation");
}

// ---------------------------------------------------------------------------
// The source chain under the rule
// ---------------------------------------------------------------------------

fn pds_read(sent: DateTime<Utc>, outcome: RecordAnswer) -> Read<RecordAnswer> {
    Read {
        sent_at: sent,
        host: host(PDS),
        outcome,
    }
}

fn active(sent: DateTime<Utc>) -> AccountRead {
    AccountRead {
        sent_at: sent,
        latest_commit_sent_at: Some(sent),
        host: host(PDS),
        outcome: AccountStep::State(AccountState::Active),
    }
}

async fn apply(
    pool: &PgPool,
    kryphocron: bool,
    u: &str,
    answers: Vec<Answer>,
) -> crate::model::snapshot::chain::Applied {
    let (collection, rkey) = {
        let rest = u.strip_prefix("at://").unwrap();
        let mut parts = rest.split('/');
        parts.next();
        (
            parts.next().unwrap().to_owned(),
            parts.next().unwrap().to_owned(),
        )
    };
    let mut input = ChainInput::new(u, DID, &collection, &rkey, &[]);
    input.tier = if kryphocron {
        crate::model::subject::ReadTier::Kryphocron
    } else {
        crate::model::subject::ReadTier::Public
    };
    let outcome = ReadOutcome {
        answers,
        completed: true,
        degraded: false,
        pds_host: Some(host(PDS)),
        account: Some(active(Utc::now())),
        e5_sent_at: None,
    };
    let mut tx = crate::db::OrderedTx::begin(pool).await.unwrap();
    tx.lock_uri(u).await.unwrap();
    let applied = apply_read(tx.conn(), &input, &outcome, false, &own_takedown_rule())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    applied
}

async fn live(pool: &PgPool, u: &str) -> (Option<String>, Option<DateTime<Utc>>, Option<String>) {
    sqlx::query_as(
        "SELECT current_cid, deleted_at, e5_last_state FROM subject_record_state WHERE uri = $1",
    )
    .bind(u)
    .fetch_optional(pool)
    .await
    .unwrap()
    .unwrap_or((None, None, None))
}

/// A `RecordNotFound` while cairn's record takedown may be applied is
/// a failed read: no `deleted_at`, nothing completed, nothing re-evaluated.
/// Outside the rule the same answer is a deletion.
#[crate::testing::cairn_test]
async fn a_not_found_under_the_rule_is_a_failed_read_not_a_deletion(pool: PgPool) {
    let u = uri();
    let row = OutboxFixture::record(&post(), "bafyv1").insert(&pool).await;
    let a = apply(
        &pool,
        false,
        &u,
        vec![Answer::Pds(
            pds_read(Utc::now(), RecordAnswer::NotFound),
            None,
        )],
    )
    .await;
    assert!(a.pds_own_takedown && !a.completed, "{a:?}");
    assert_eq!(live(&pool, &u).await.1, None, "no deleted_at");
    sqlx::query("DELETE FROM enforcement_outbox WHERE id = $1")
        .bind(row)
        .execute(&pool)
        .await
        .unwrap();
    let a = apply(
        &pool,
        false,
        &u,
        vec![Answer::Pds(
            pds_read(Utc::now(), RecordAnswer::NotFound),
            None,
        )],
    )
    .await;
    assert!(!a.pds_own_takedown && a.completed);
    assert!(
        live(&pool, &u).await.1.is_some(),
        "outside the rule: deleted"
    );
}

/// Under an account row a PDS version is stored `source_asserted`
/// with no live state; under a record row it is an ordinary `author_pds`
/// version with live state.
#[crate::testing::cairn_test]
async fn a_version_under_an_account_row_is_asserted_without_live_state(pool: PgPool) {
    let u = uri();
    let value = serde_json::json!({"$type": "app.bsky.feed.post", "text": "x", "createdAt": "2026-01-01T00:00:00Z"});
    let v = || {
        RecordAnswer::Version(Version {
            uri: u.clone(),
            cid: None,
            value: Redacted(value.clone()),
        })
    };
    let acct = OutboxFixture::account(DID).insert(&pool).await;
    let a = apply(
        &pool,
        false,
        &u,
        vec![Answer::Pds(pds_read(Utc::now(), v()), None)],
    )
    .await;
    assert!(a.pds_version_asserted && a.stored.len() == 1, "{a:?}");
    let prov: String = sqlx::query_scalar("SELECT provenance FROM subject_snapshot WHERE uri = $1")
        .bind(&u)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(prov, "source_asserted");
    assert_eq!(live(&pool, &u).await.0, None, "no live state");

    sqlx::query("DELETE FROM enforcement_outbox WHERE id = $1")
        .bind(acct)
        .execute(&pool)
        .await
        .unwrap();
    // A first-party read of the same version raises the stored provenance.
    OutboxFixture::record(&post(), "bafyv1").insert(&pool).await;
    let a = apply(
        &pool,
        false,
        &u,
        vec![Answer::Pds(pds_read(Utc::now(), v()), None)],
    )
    .await;
    assert!(a.pds_own_takedown && !a.pds_version_asserted, "{a:?}");
    let prov: String = sqlx::query_scalar("SELECT provenance FROM subject_snapshot WHERE uri = $1")
        .bind(&u)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(prov, "author_pds");
    assert!(live(&pool, &u).await.0.is_some(), "live state set");
}

/// An E5 `RecordNotFound` for a kryphocron post under cairn's takedown at
/// prism leaves `e5_last_state` unchanged; outside it, `not_held`. An E5
/// version stamps `e5_served_at`.
#[crate::testing::cairn_test]
async fn e5_not_found_under_the_prism_rule_keeps_the_last_state(pool: PgPool) {
    let p = TestSubject::kryphocron_post(DID, "3kpriv").uri().unwrap();
    label(
        &pool,
        TEST_KRYPHOCRON_LABELER,
        &p,
        TAKEDOWN,
        false,
        Utc::now(),
    )
    .await;
    apply(
        &pool,
        true,
        &p,
        vec![Answer::Index(IndexAnswer::NotFound { degraded: false })],
    )
    .await;
    assert_eq!(live(&pool, &p).await.2, None, "unchanged under the rule");

    let q = TestSubject::kryphocron_post(DID, "3kfree").uri().unwrap();
    apply(
        &pool,
        true,
        &q,
        vec![Answer::Index(IndexAnswer::NotFound { degraded: false })],
    )
    .await;
    assert_eq!(live(&pool, &q).await.2.as_deref(), Some("not_held"));

    let served: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT e5_served_at FROM subject_record_state WHERE uri = $1")
            .bind(&q)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(served, None, "a not-found serves nothing");
    apply(
        &pool,
        true,
        &q,
        vec![Answer::Index(IndexAnswer::Versions {
            versions: Vec::new(),
            live: Some(crate::model::snapshot::chain::IndexLive {
                cid: "bafyreilive".into(),
                at: Utc::now(),
                tracking: None,
            }),
            degraded: false,
        })],
    )
    .await;
    let served: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT e5_served_at FROM subject_record_state WHERE uri = $1")
            .bind(&q)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(served.is_some(), "a live field stamps e5_served_at");
}

// ---------------------------------------------------------------------------
// The E5 re-read's pause
// ---------------------------------------------------------------------------

#[test]
fn the_union_of_intervals_is_counted_once_and_cut_to_the_episode() {
    let t = Utc::now();
    let h = TimeDelta::hours;
    // Overlapping, nested and disjoint intervals, one before the episode.
    let spans = [
        (t - h(10), t - h(6)),
        (t - h(8), t - h(4)),
        (t - h(7), t - h(5)),
        (t - h(2), t - h(1)),
        (t - h(30), t - h(20)),
    ];
    assert_eq!(union_length(&spans, t - h(12), t), h(7));
    // Cut at the episode's start and at now.
    assert_eq!(union_length(&spans, t - h(9), t - h(5)), h(4));
    assert_eq!(union_length(&[], t - h(9), t), TimeDelta::zero());
}

#[test]
fn a_negation_closes_its_label_extended_by_the_grace_or_cut_at_a_serve() {
    let t = Utc::now();
    let d = TimeDelta::days;
    let g = TimeDelta::hours(25);
    let row = |uri: &str, neg: bool, at| ("src".to_owned(), uri.to_owned(), String::new(), neg, at);
    let rows = vec![
        row("at://a", false, t - d(20)),
        row("at://a", true, t - d(10)),
        // Re-labelled: a new interval, still open.
        row("at://a", false, t - d(2)),
        row("did:b", false, t - d(5)),
        row("did:b", true, t - d(4)),
    ];
    let i = intervals(&rows, g, None, t);
    assert_eq!(
        i.spans,
        vec![
            (t - d(20), t - d(10) + g),
            (t - d(2), t),
            (t - d(5), t - d(4) + g)
        ]
    );
    assert!(i.any_open);
    // A serve after a negation and before its grace ends cuts it there; one
    // before the negation does not.
    let served = t - d(4) + TimeDelta::hours(2);
    let i = intervals(&rows[3..], g, Some(served), t);
    assert_eq!(i.spans, vec![(t - d(5), served)]);
    assert!(!i.any_open);
    let i = intervals(&rows[3..], g, Some(t - d(6)), t);
    assert_eq!(i.spans, vec![(t - d(5), t - d(4) + g)]);
}

async fn paused(pool: &PgPool, u: &str, since: DateTime<Utc>) -> TimeDelta {
    let mut conn = pool.acquire().await.unwrap();
    own_takedown_rule()
        .paused_time(&mut conn, u, DID, since)
        .await
        .unwrap()
}

/// An account takedown counts like a record takedown, a grace that
/// expires counts up to the negation plus 25 h, and the label is active (no
/// re-read attempted) until its negation's row.
#[crate::testing::cairn_test]
async fn the_pause_is_computed_from_label_rows(pool: PgPool) {
    let u = uri();
    let now = Utc::now();
    let d = TimeDelta::days;
    let since = now - d(45);
    let rule = own_takedown_rule();
    let active = |pool: PgPool, u: String| async move {
        let mut c = pool.acquire().await.unwrap();
        own_takedown_rule()
            .takedown_label_active(&mut c, &u, DID)
            .await
            .unwrap()
    };
    assert_eq!(paused(&pool, &u, since).await, TimeDelta::zero());
    assert!(!active(pool.clone(), u.clone()).await);
    // The account taken down 41 days ago: active, paused all along.
    label(
        &pool,
        TEST_PUBLIC_LABELER,
        DID,
        TAKEDOWN,
        false,
        now - d(41),
    )
    .await;
    assert!(active(pool.clone(), u.clone()).await, "on the DID");
    let p = paused(&pool, &u, since).await;
    assert!((p - d(41)).num_seconds().abs() < 60, "{p}");
    // Reversed a day ago: no longer active; still paused, inside the grace.
    label(&pool, TEST_PUBLIC_LABELER, DID, TAKEDOWN, true, now - d(1)).await;
    assert!(!active(pool.clone(), u.clone()).await);
    let p = paused(&pool, &u, since).await;
    assert!((p - d(41)).num_seconds().abs() < 60, "{p}");
    // E5 serving the URI now ends the grace now.
    served_now(&pool, &u).await;
    let p = paused(&pool, &u, since).await;
    assert!((p - d(41)).num_seconds().abs() < 60, "{p}");
    // A record takedown overlapping the account's counts once.
    let v = TestSubject::public_post(DID, "v").uri().unwrap();
    label(&pool, TEST_PUBLIC_LABELER, &v, TAKEDOWN, false, now - d(30)).await;
    label(&pool, TEST_PUBLIC_LABELER, &v, TAKEDOWN, true, now - d(20)).await;
    let p = paused(&pool, &v, since).await;
    assert!((p - d(41)).num_seconds().abs() < 60, "{p}");
    // An expired grace: the account's interval ends at the negation + 25 h.
    let w = TestSubject::public_post("did:plc:otherzaaaaaaaaaaaaaaaaaa", "w")
        .uri()
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    for (subject, neg, at) in [
        (w.as_str(), false, now - d(20)),
        (w.as_str(), true, now - d(10)),
    ] {
        label(&pool, TEST_PUBLIC_LABELER, subject, TAKEDOWN, neg, at).await;
    }
    let p = rule
        .paused_time(&mut c, &w, "did:plc:otherzaaaaaaaaaaaaaaaaaa", since)
        .await
        .unwrap();
    assert!(
        (p - d(10) - TimeDelta::hours(25)).num_seconds().abs() < 1,
        "{p}"
    );
}
