//! A labels-only labeler's
//! manual apply, remove and restore with sources, its own key and stream,
//! and that none of it is moderation.

use std::sync::Arc;

use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::db::audit;
use crate::model::label_values::LabelValues;
use crate::model::labeler::PRIMARY;
use crate::model::labeler::registry::Kind;
use crate::model::labeler::store::insert_definitions;
use crate::model::labels::verify_label;
use crate::testing::fixtures::LabelFixture;
use crate::testing::labelers::{NewIdentity, insert_labeler};

const PRIMARY_DID: &str = "did:web:mod.example";
const L3: &str = "did:web:pronouns.example";
const MEMBER: &str = "did:plc:memberzaaaaaaaaaaaaaaaaa";

fn l3_key() -> SigningKey {
    SigningKey::from_bytes([0x57; 32])
}

fn primary_key() -> Arc<SigningKey> {
    Arc::new(SigningKey::from_bytes([0x42; 32]))
}

/// A labels-only labeler with the definitions `she-her` and `they-them`,
/// and the labelers holding its key.
async fn setup(pool: &PgPool) -> (i64, Labelers) {
    let id = insert_labeler(
        pool,
        "pronouns",
        Kind::LabelsOnly,
        NewIdentity {
            did: L3,
            origin: "https://pronouns.example",
            key: Some(&l3_key()),
        },
        None,
    )
    .await;
    let defs = LabelValues::from_toml(
        r#"
        [[values]]
        identifier = "she-her"
        severity = "inform"
        blurs = "none"
        [[values]]
        identifier = "they-them"
        severity = "inform"
        blurs = "none"
        "#,
    )
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    insert_definitions(&mut conn, id, &defs, "operator", chrono::Utc::now())
        .await
        .unwrap();
    let labelers = Labelers::new(
        PRIMARY_DID,
        primary_key(),
        "did:web:labels-kryphocron.mod.example",
        primary_key(),
    )
    .with_labeler(id, (L3, Arc::new(l3_key())), None);
    (id, labelers)
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

fn subject(s: &str) -> HoldSubject {
    HoldSubject::parse(s).unwrap()
}

/// Apply, remove and restore with another source: the label follows the
/// holding, each write is signed by the labeler's own key on its own
/// sequence, and every write has a `label_action` link that verifies.
#[crate::testing::cairn_test]
async fn manual_apply_remove_restore_with_sources(pool: PgPool) {
    let (id, labelers) = setup(&pool).await;
    // The primary's stream already has a label: the labels-only one starts
    // its own sequence.
    LabelFixture::new(
        PRIMARY_DID,
        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
        "rude",
        chrono::Utc::now(),
    )
    .insert(&pool)
    .await;
    let s = subject("did:plc:anyonezaaaaaaaaaaaaaaaaa");

    let w = apply(&pool, &labelers, id, &s, "she-her", None, MEMBER)
        .await
        .unwrap();
    let l = w.label.expect("written");
    assert_eq!(l.label.src, L3);
    assert_eq!(l.seq, 1, "its own stream");
    assert!(!l.label.neg);
    assert_eq!(l.label.exp, None, "never exp");
    assert_eq!(l.label.cid, None);
    verify_label(&l3_key().public_multibase(), &l.label).unwrap();
    assert!(verify_label(&primary_key().public_multibase(), &l.label).is_err());
    assert_eq!(w.holding.sources, [MANUAL]);
    assert!(w.holding.in_force);

    // Applying again writes nothing.
    let again = apply(&pool, &labelers, id, &s, "she-her", None, MEMBER)
        .await
        .unwrap();
    assert!(again.label.is_none());
    assert_eq!(count(&pool, "label_action").await, 1);

    // Another source wants it too (a rule, written straight into the row).
    sqlx::query("UPDATE label_holding SET sources = sources || '{rule:7}'")
        .execute(&pool)
        .await
        .unwrap();

    // Remove by hand: only manual leaves, the row is suppressed, the label
    // is negated though the rule still wants it.
    let w = remove(&pool, &labelers, id, &s, "she-her", MEMBER)
        .await
        .unwrap();
    let neg = w.label.expect("negated");
    assert!(neg.label.neg);
    assert_eq!(neg.seq, 2);
    verify_label(&l3_key().public_multibase(), &neg.label).unwrap();
    assert_eq!(w.holding.sources, ["rule:7"]);
    assert!(w.holding.suppressed);
    assert!(!w.holding.in_force);
    assert!(
        !crate::model::labels::is_active(
            &mut pool.acquire().await.unwrap(),
            L3,
            s.label_uri(),
            "she-her"
        )
        .await
        .unwrap(),
        "stays negated"
    );

    // Restore writes it again at once: the rule still holds it.
    let w = restore(&pool, &labelers, id, &s, "she-her", MEMBER)
        .await
        .unwrap();
    let back = w.label.expect("written again");
    assert!(!back.label.neg);
    assert_eq!(w.holding.sources, ["rule:7"]);
    assert!(w.holding.in_force);

    // A manual-only holding removed then restored stays out of force.
    let r = subject("at://did:plc:anyonezaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k");
    apply(&pool, &labelers, id, &r, "they-them", None, MEMBER)
        .await
        .unwrap();
    remove(&pool, &labelers, id, &r, "they-them", MEMBER)
        .await
        .unwrap();
    let w = restore(&pool, &labelers, id, &r, "they-them", MEMBER)
        .await
        .unwrap();
    assert!(w.label.is_none(), "no source left");
    assert!(!w.holding.in_force);
    // A manual apply on a suppressed holding brings it back.
    let w = remove(&pool, &labelers, id, &r, "they-them", MEMBER)
        .await
        .unwrap();
    assert!(w.label.is_none(), "already out of force");
    let w = apply(&pool, &labelers, id, &r, "they-them", None, MEMBER)
        .await
        .unwrap();
    assert!(w.label.is_some());
    assert!(!w.holding.suppressed);

    // Every label write has its link, by this member, and the chain verifies.
    let actions: Vec<(String, bool, String, String, i64)> = sqlx::query_as(
        "SELECT identifier, neg, source, actor, labeler_id FROM label_action ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(actions.len(), 6, "{actions:?}");
    assert!(
        actions
            .iter()
            .all(|a| a.2 == MANUAL && a.3 == MEMBER && a.4 == id)
    );
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM label_action a JOIN label l ON l.id = a.label_id
         WHERE l.src = $1 AND l.event_id IS NULL",
    )
    .bind(L3)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(linked, 6);
    assert!(audit::verify(&pool).await.unwrap().is_clean());

    let shown = holdings(&mut pool.acquire().await.unwrap(), id, &s)
        .await
        .unwrap();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].sources, ["rule:7"]);
    assert!(shown[0].in_force);
}

/// A labels-only label is not moderation. No event, status row,
/// tracking, reveal basis or notification is written.
#[crate::testing::cairn_test]
async fn a_labels_only_label_is_not_moderation(pool: PgPool) {
    let (id, labelers) = setup(&pool).await;
    for s in [
        "did:plc:anyonezaaaaaaaaaaaaaaaaa",
        "at://did:plc:anyonezaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k",
    ] {
        apply(
            &pool,
            &labelers,
            id,
            &subject(s),
            "she-her",
            Some(24),
            MEMBER,
        )
        .await
        .unwrap();
        remove(&pool, &labelers, id, &subject(s), "she-her", MEMBER)
            .await
            .unwrap();
    }
    for table in [
        "moderation_event",
        "moderation_subject_status",
        "tracked_account",
        "kryphocron_view",
        "inbox_notification",
        "enforcement_outbox",
        "report",
    ] {
        assert_eq!(count(&pool, table).await, 0, "{table}");
    }
    assert_eq!(count(&pool, "label").await, 4);
}

/// Subjects outside accounts and `app.bsky.*` records, `!`
/// values, values that are not its definitions, and a moderation labeler
/// are refused, writing nothing.
#[crate::testing::cairn_test]
async fn refusals_write_nothing(pool: PgPool) {
    let (id, labelers) = setup(&pool).await;
    for s in [
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.nearhorizon.feed.post/3k",
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k",
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPublic/3k",
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/com.example.thing/3k",
    ] {
        assert!(
            matches!(HoldSubject::parse(s), Err(HoldError::OutOfScope)),
            "{s}"
        );
    }
    for s in [
        "",
        "alice.example",
        "at://alice.example/app.bsky.feed.post/3k",
        "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(
            matches!(HoldSubject::parse(s), Err(HoldError::BadSubject)),
            "{s}"
        );
    }
    // Even a hand-built kryphocron subject is refused by routing, before any
    // read: the labeler has no twin.
    let kryphocron = HoldSubject {
        did: "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
        uri: Some(
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/tools.kryphocron.feed.postPrivate/3k".into(),
        ),
    };
    assert!(matches!(
        apply(&pool, &labelers, id, &kryphocron, "she-her", None, MEMBER).await,
        Err(HoldError::Route(RouteError::NoKryphocronTwin))
    ));
    let s = subject("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    for v in ["!takedown", "!hide", "spam", ""] {
        assert!(
            matches!(
                apply(&pool, &labelers, id, &s, v, None, MEMBER).await,
                Err(HoldError::UnknownValue)
            ),
            "{v}"
        );
    }
    for h in [0, MAX_EXP_HOURS + 1] {
        assert!(matches!(
            apply(&pool, &labelers, id, &s, "she-her", Some(h), MEMBER).await,
            Err(HoldError::BadExpiry)
        ));
    }
    // The primary (a moderation labeler) never writes through here.
    assert!(matches!(
        apply(&pool, &labelers, PRIMARY, &s, "she-her", None, MEMBER).await,
        Err(HoldError::NotLabelsOnly)
    ));
    assert!(matches!(
        remove(&pool, &labelers, id, &s, "she-her", MEMBER).await,
        Err(HoldError::NotHeld)
    ));
    // A removed definition gains no source.
    sqlx::query("UPDATE label_definition SET state = 'removed' WHERE identifier = 'they-them'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        apply(&pool, &labelers, id, &s, "they-them", None, MEMBER).await,
        Err(HoldError::UnknownValue)
    ));
    for table in ["label", "label_holding", "label_action"] {
        assert_eq!(count(&pool, table).await, 0, "{table}");
    }
}

/// A manual expiry leaves the holding at its time: the label is negated
/// when nothing else wants it, and stays when a rule does. The label never
/// carried `exp`.
#[crate::testing::cairn_test]
async fn a_manual_expiry_drops_only_manual(pool: PgPool) {
    let (id, labelers) = setup(&pool).await;
    let a = subject("did:plc:azaaaaaaaaaaaaaaaaaaaaaa");
    let b = subject("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa");
    for s in [&a, &b] {
        let w = apply(&pool, &labelers, id, s, "she-her", Some(2), MEMBER)
            .await
            .unwrap();
        assert!(w.holding.manual_exp.is_some());
        assert_eq!(w.label.unwrap().label.exp, None);
    }
    assert_eq!(expire_due(&pool, &labelers).await.unwrap(), 0, "not yet");
    sqlx::query(
        "UPDATE label_holding SET sources = sources || '{rule:7}' WHERE subject_did = 'did:plc:bzaaaaaaaaaaaaaaaaaaaaaa'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE label_holding SET manual_exp = clock_timestamp() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(expire_due(&pool, &labelers).await.unwrap(), 2);
    let mut conn = pool.acquire().await.unwrap();
    let ha = holdings(&mut conn, id, &a).await.unwrap();
    assert!(ha[0].sources.is_empty() && !ha[0].in_force && ha[0].manual_exp.is_none());
    let hb = holdings(&mut conn, id, &b).await.unwrap();
    assert_eq!(hb[0].sources, ["rule:7"]);
    assert!(hb[0].in_force);
    assert!(
        !crate::model::labels::is_active(
            &mut conn,
            L3,
            "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            "she-her"
        )
        .await
        .unwrap()
    );
    assert!(
        crate::model::labels::is_active(
            &mut conn,
            L3,
            "did:plc:bzaaaaaaaaaaaaaaaaaaaaaa",
            "she-her"
        )
        .await
        .unwrap()
    );
    let expiry: (bool, String) =
        sqlx::query_as("SELECT neg, actor FROM label_action ORDER BY id DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(expiry, (true, EXPIRY_ACTOR.to_owned()));
    assert!(audit::verify(&pool).await.unwrap().is_clean());
}
