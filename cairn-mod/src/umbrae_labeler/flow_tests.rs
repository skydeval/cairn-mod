//! An Umbrae labeler's labels through cairn's own paths: the event path,
//! the labels-only path, the refusals, the singleton rebuilds, the profile
//! and the audiences. The invariant throughout: no Umbrae label ever
//! becomes a `label` row (the public stream and `queryLabels` read only
//! that table), and no Umbrae action notifies anyone.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;
use sqlx::PgPool;
use tokio::time::Instant;

use super::records::Collection;
use super::{refuse, settings, store};
use crate::auth::key::SigningKey;
use crate::config::Mode;
use crate::intake::emit::EmitOptions;
use crate::intake::tests::{AUTHOR, Index, intake, scoped};
use crate::model::events::{Event, EventType};
use crate::model::label_values::LabelValues;
use crate::model::labeler::store::insert_definitions;
use crate::model::labels::Labelers;
use crate::model::labels::holding::{self, HoldError, HoldSubject};
use crate::model::subject::Subject;

const ID: &str = "did:web:cairn.example:labeler:abcdefghijklmnopqrstuvwxyz";
const MODERATOR: &str = "did:plc:moderatorzaaaaaaaaaaaaaa";
const POST: &str = "at://did:plc:authorzaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kabcdefghij2";

fn umbrae_post() -> String {
    umbrae_core::uri::SpaceRef::new(AUTHOR, umbrae_lexicons::SPACE_TYPE, "3kgroupaaaaa2")
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::POST, "3kpostaaaaaa2")
        .unwrap()
        .to_string()
}

fn labelers(id: i64) -> Labelers {
    Labelers::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([7; 32])),
        "did:web:labels-kryphocron.mod.example",
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
    .with_umbrae(id, ID)
}

/// An active Umbrae labeler of `kind` (`moderation` or `labels_only`) with
/// the definitions `spam` and `she-her`.
async fn umbrae_labeler(pool: &PgPool, kind: &str) -> i64 {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                              activated_at, umbrae_id)
         VALUES ('umbrae', 'Umbrae', $1, 'active', clock_timestamp(), 'operator',
                 clock_timestamp(), $2)
         RETURNING id",
    )
    .bind(kind)
    .bind(ID)
    .fetch_one(pool)
    .await
    .unwrap();
    let defs = LabelValues::from_toml(
        r#"
        [[values]]
        identifier = "spam"
        severity = "inform"
        blurs = "none"
        [[values]]
        identifier = "she-her"
        severity = "inform"
        blurs = "none"
        "#,
    )
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    insert_definitions(&mut conn, id, &defs, "operator", chrono::Utc::now())
        .await
        .unwrap();
    id
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// `(seq, rkey, value, event_id)` of the labeler's label records, in order.
async fn label_records(pool: &PgPool, id: i64) -> Vec<(i64, String, Value, Option<i64>)> {
    sqlx::query_as(
        "SELECT seq, rkey, value, event_id FROM umbrae_record
         WHERE labeler_id = $1 AND collection = 'tools.umbrae.label' ORDER BY seq",
    )
    .bind(id)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn opts<'a>(
    labelers: &'a Labelers,
    background: &'a Index,
    audience: Option<&'a str>,
) -> EmitOptions<'a, Index> {
    EmitOptions {
        outside: Default::default(),
        umbrae_evidence: None,
        labelers,
        deadline: Instant::now() + std::time::Duration::from_secs(10),
        interactive_first: 8,
        background,
        cascade: false,
        caller: None,
        scheduled: None,
        mailer: None,
        audience,
    }
}

/// A moderation Umbrae labeler's label events: each value is one
/// `tools.umbrae.label` record carrying the event's id, its Umbrae id as
/// `src`, no `cid`, the chosen audience, and a TID rkey; nothing is written
/// to `label`, nothing is sequenced or signed, and no one is notified. A
/// negation is a new record and the value leaves force; an unknown audience
/// and an audience on a public labeler are refused writing nothing.
#[crate::testing::cairn_test]
async fn an_umbrae_label_event_writes_its_records_only(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    let members: BTreeSet<String> = [MODERATOR.to_owned()].into();
    let audience = settings::save_audience(&pool, MODERATOR, id, None, "Trusted", &members)
        .await
        .unwrap();
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers(id);
    for subject in [
        Subject::account(AUTHOR).unwrap(),
        Subject::record(POST).unwrap(),
    ] {
        let mut ev = Event::new(EventType::Label, subject, MODERATOR);
        ev.labeler_id = id;
        ev.create_label_vals = vec!["spam".to_owned()];
        ev.subject_cid = None;
        h.emit(&ev, &opts(&labelers, &background, Some(audience.as_str())))
            .await
            .unwrap();
    }
    let records = label_records(&pool, id).await;
    assert_eq!(records.len(), 2);
    for (seq, rkey, v, event) in &records {
        assert!(event.is_some(), "carries its event");
        assert_eq!(v["src"], ID);
        assert_eq!(v["val"], "spam");
        assert_eq!(v["audience"], audience.as_str());
        assert!(v.get("cid").is_none() && v.get("sig").is_none());
        // The rkey is the TID of its `cts` (microseconds) with its `seq`.
        let cts = chrono::DateTime::parse_from_rfc3339(v["cts"].as_str().unwrap())
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(*rkey, super::records::tid(cts, *seq));
        assert!(umbrae_core::uri::is_valid_tid(rkey), "{rkey}");
    }
    assert!(records[0].0 < records[1].0, "seq in write order");
    assert_ne!(records[0].1, records[1].1);
    // Negated, with no audience: a new record, and nothing in force.
    let mut neg = Event::new(
        EventType::Label,
        Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    neg.labeler_id = id;
    neg.negate_label_vals = vec!["spam".to_owned()];
    h.emit(&neg, &opts(&labelers, &background, None))
        .await
        .unwrap();
    let records = label_records(&pool, id).await;
    assert_eq!(records.len(), 3);
    assert_eq!(records[2].2["neg"], true);
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        store::values_in_force(&mut conn, id, ID, AUTHOR)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store::values_in_force(&mut conn, id, ID, POST)
            .await
            .unwrap(),
        ["spam"]
    );
    // An unknown audience writes nothing.
    let events = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let mut ev = Event::new(
        EventType::Label,
        Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    ev.labeler_id = id;
    ev.create_label_vals = vec!["spam".to_owned()];
    let err = h
        .emit(&ev, &opts(&labelers, &background, Some("3kzzzzzzzzzz2")))
        .await
        .unwrap_err();
    assert_eq!(err.body().error, "UnknownAudience");
    // An audience on a public labeler's event is refused.
    ev.labeler_id = crate::model::labeler::PRIMARY;
    let err = h
        .emit(&ev, &opts(&labelers, &background, Some(audience.as_str())))
        .await
        .unwrap_err();
    assert_eq!(err.status().as_u16(), 400);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        events
    );
    // Never a public label, a notification or a stream entry.
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM inbox_notification").await,
        0
    );
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// Every refusal of an Umbrae labeler, at the event path's first step:
/// nothing is read or written.
#[crate::testing::cairn_test]
async fn an_umbrae_labeler_refuses_takedowns_email_chat_and_kryphocron_posts(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers(id);
    let account = Subject::account(AUTHOR).unwrap();
    let kryphocron = Subject::record(&format!(
        "at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3kp"
    ))
    .unwrap();
    let ev = |kind: EventType, subject: &Subject| {
        let mut e = Event::new(kind, subject.clone(), MODERATOR);
        e.labeler_id = id;
        e
    };
    let mut takedown_value = ev(EventType::Label, &account);
    takedown_value.create_label_vals = vec!["!takedown".to_owned()];
    let mut suspend_negation = ev(EventType::Label, &account);
    suspend_negation.negate_label_vals = vec!["!suspend".to_owned()];
    for (e, want) in [
        (
            ev(EventType::Takedown, &account),
            "UmbraeLabelerCannotTakeDown",
        ),
        (
            ev(EventType::ReverseTakedown, &account),
            "UmbraeLabelerCannotTakeDown",
        ),
        (
            ev(EventType::Divert, &account),
            "UmbraeLabelerCannotTakeDown",
        ),
        (
            ev(EventType::RevokeAccountCredentials, &account),
            "UmbraeLabelerCannotTakeDown",
        ),
        (takedown_value, "UmbraeLabelerCannotTakeDown"),
        (suspend_negation, "UmbraeLabelerCannotTakeDown"),
        (ev(EventType::Email, &account), "UmbraeLabelerNoEmail"),
        (
            ev(EventType::AgeAssurance, &account),
            "UmbraeLabelerUnsupported",
        ),
        (
            ev(EventType::Comment, &Subject::convo(AUTHOR, "c1").unwrap()),
            "UmbraeLabelerUnsupported",
        ),
        (
            ev(
                EventType::Comment,
                &Subject::message(AUTHOR, "c1", "m1").unwrap(),
            ),
            "UmbraeLabelerUnsupported",
        ),
        (ev(EventType::Comment, &kryphocron), "SubjectOutOfScope"),
    ] {
        assert_eq!(
            refuse::event(&e).unwrap_err().body().error,
            want,
            "{:?}",
            e.kind
        );
        let err = h
            .emit(&e, &opts(&labelers, &background, None))
            .await
            .unwrap_err();
        assert_eq!(err.body().error, want, "{:?}", e.kind);
    }
    crate::intake::tests::no_rows(&pool).await;
    assert_eq!(*h.index.calls.lock().unwrap(), 0, "no read");
    // What the labeler does take.
    for kind in [
        EventType::Comment,
        EventType::Acknowledge,
        EventType::Escalate,
    ] {
        refuse::event(&ev(kind, &account)).unwrap();
    }
    // Scheduling a takedown is refused before any read or write.
    let req = crate::model::scheduled::schedule::Request {
        subjects: vec![AUTHOR.to_owned()],
        action: crate::model::scheduled::TakedownAction::default(),
        scheduling: crate::model::scheduled::Scheduling::parse(
            &crate::model::scheduled::RawScheduling {
                execute_at: Some("2030-01-01T00:00:00Z".into()),
                ..crate::model::scheduled::RawScheduling::default()
            },
        )
        .unwrap(),
        report_action: None,
    };
    let err = crate::model::scheduled::schedule::schedule(
        &h,
        id,
        MODERATOR,
        &req,
        Instant::now() + std::time::Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert_eq!(err.body().error, "UmbraeLabelerCannotTakeDown");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM scheduled_action").await,
        0
    );
    // The verification helper refuses an Umbrae acting labeler.
    let reg = crate::model::labeler::Registry::load(&pool).await.unwrap();
    let l = reg.entry(id).unwrap().labeler.get();
    assert_eq!(
        crate::model::labeler::umbrae_gate::refuse_verification(&l)
            .unwrap_err()
            .body()
            .error,
        "UmbraeLabelerUnsupported"
    );
    let primary = reg.primary().unwrap().labeler.get();
    crate::model::labeler::umbrae_gate::refuse_verification(&primary).unwrap();
}

/// A labels-only Umbrae labeler's apply, re-apply with an audience, remove
/// and expiry: each is a label record (never a `label` row), audited in
/// `label_action` with the record's `seq`; restore is refused.
#[crate::testing::cairn_test]
async fn a_labels_only_umbrae_labeler_writes_records(pool: PgPool) {
    let id = umbrae_labeler(&pool, "labels_only").await;
    let members: BTreeSet<String> = [MODERATOR.to_owned()].into();
    let audience = settings::save_audience(&pool, MODERATOR, id, None, "", &members)
        .await
        .unwrap();
    let labelers = labelers(id);
    let s = HoldSubject::parse(AUTHOR).unwrap();
    let w = holding::apply(&pool, &labelers, id, &s, "she-her", Some(1), MODERATOR)
        .await
        .unwrap();
    assert!(w.label.is_none() && w.umbrae_seq.is_some());
    // A re-apply with an audience takes effect: a second record.
    let again = holding::apply_to(
        &pool,
        &labelers,
        id,
        &s,
        "she-her",
        None,
        Some(audience.as_str()),
        MODERATOR,
    )
    .await
    .unwrap();
    assert!(again.umbrae_seq > w.umbrae_seq);
    let err = holding::apply_to(
        &pool,
        &labelers,
        id,
        &s,
        "she-her",
        None,
        Some("3kzzzzzzzzzz2"),
        MODERATOR,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HoldError::UnknownAudience), "{err:?}");
    let removed = holding::remove(&pool, &labelers, id, &s, "she-her", MODERATOR)
        .await
        .unwrap();
    let err = holding::restore(&pool, &labelers, id, &s, "she-her", MODERATOR)
        .await
        .unwrap_err();
    assert!(matches!(err, HoldError::UmbraeRestore), "{err:?}");
    assert!(err.is_refusal());
    // Apply again with an expiry that is due: the tick writes the negation.
    holding::apply(&pool, &labelers, id, &s, "she-her", Some(1), MODERATOR)
        .await
        .unwrap();
    sqlx::query("UPDATE label_holding SET manual_exp = clock_timestamp() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(holding::expire_due(&pool, &labelers).await.unwrap(), 1);
    let records = label_records(&pool, id).await;
    let negs: Vec<bool> = records
        .iter()
        .map(|r| r.2.get("neg").is_some_and(|n| n == true))
        .collect();
    assert_eq!(negs, [false, false, true, false, true]);
    assert!(
        records
            .iter()
            .all(|r| r.3.is_none() && r.2.get("exp").is_none())
    );
    assert_eq!(records[1].2["audience"], audience.as_str());
    let actions: Vec<i64> =
        sqlx::query_scalar("SELECT label_id FROM label_action WHERE labeler_id = $1 ORDER BY id")
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap();
    let seqs: Vec<i64> = records.iter().map(|r| r.0).collect();
    assert_eq!(actions, seqs, "every record audited with its seq");
    assert_eq!(removed.umbrae_seq, Some(seqs[2]));
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A definition or reason save rebuilds the policies and reasons records in
/// the save's transaction, keeping the first save's `createdAt`; a save
/// that changes nothing writes nothing.
#[crate::testing::cairn_test]
async fn definition_saves_rebuild_the_singletons(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    let def = |name: &str| {
        let mut d = LabelValues::from_toml(
            r#"
            [[values]]
            identifier = "rude"
            severity = "alert"
            blurs = "none"
            "#,
        )
        .unwrap()
        .values
        .remove(0);
        d.locales = vec![crate::model::reasons::Locale {
            lang: "en".into(),
            name: name.into(),
            description: Some("Rude.".into()),
        }];
        d
    };
    let policies = move |pool: PgPool| async move {
        let mut c = pool.acquire().await.unwrap();
        store::live(&mut c, id, Collection::Policies, "self")
            .await
            .unwrap()
            .unwrap()
    };
    crate::model::labeler::setup::save_definition(&pool, MODERATOR, id, &def("Rude"))
        .await
        .unwrap();
    let first = policies(pool.clone()).await;
    assert!(
        first["policies"]["labelValues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "rude")
    );
    let reasons = {
        let mut c = pool.acquire().await.unwrap();
        store::live(&mut c, id, Collection::Reasons, "self")
            .await
            .unwrap()
    };
    assert!(reasons.is_some(), "the reasons record too");
    let seq = move |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT max(seq) FROM umbrae_record")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let before = seq(pool.clone()).await;
    crate::model::labeler::setup::save_definition(&pool, MODERATOR, id, &def("Rude"))
        .await
        .unwrap();
    assert_eq!(seq(pool.clone()).await, before, "nothing changed");
    crate::model::labeler::setup::save_definition(&pool, MODERATOR, id, &def("Very rude"))
        .await
        .unwrap();
    let second = policies(pool.clone()).await;
    assert_ne!(second, first);
    assert_eq!(second["createdAt"], first["createdAt"]);
}

/// The profile record and its images: an image is kept by its blob CID,
/// replacing it drops the old one, and removing it drops it.
#[crate::testing::cairn_test]
async fn the_profile_record_keeps_its_images(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    settings::save_profile_text(&pool, MODERATOR, id, "Umbrae", "Members only")
        .await
        .unwrap();
    let png = |n: u8| {
        let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
        b.push(n);
        b
    };
    use crate::model::labeler::profile::Which;
    settings::save_profile_image(&pool, MODERATOR, id, Which::Avatar, Some(&png(1)))
        .await
        .unwrap();
    settings::save_profile_image(&pool, MODERATOR, id, Which::Avatar, Some(&png(2)))
        .await
        .unwrap();
    let mut c = pool.acquire().await.unwrap();
    let p = store::profile(&mut c, id).await.unwrap();
    assert_eq!(p.display_name.as_deref(), Some("Umbrae"));
    let avatar = p.avatar.unwrap();
    assert_eq!(
        avatar.cid,
        crate::model::labeler::profile::blob_cid(&png(2))
    );
    let images: Vec<String> = sqlx::query_scalar("SELECT cid FROM umbrae_image")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(images.len(), 1);
    assert_eq!(images[0], avatar.cid);
    assert_eq!(
        store::image(&mut c, id, &avatar.cid).await.unwrap(),
        Some((png(2), "image/png".to_owned()))
    );
    settings::save_profile_image(&pool, MODERATOR, id, Which::Avatar, None)
        .await
        .unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM umbrae_image").await, 0);
    assert!(store::profile(&mut c, id).await.unwrap().avatar.is_none());
}

/// An audience saved again keeps its id and `createdAt`; deleted, it is a
/// tombstone with a new `seq`, and a label naming it is refused.
#[crate::testing::cairn_test]
async fn a_deleted_audience_is_a_tombstone(pool: PgPool) {
    let id = umbrae_labeler(&pool, "labels_only").await;
    let one: BTreeSet<String> = [MODERATOR.to_owned()].into();
    let rkey = settings::save_audience(&pool, MODERATOR, id, None, "A", &one)
        .await
        .unwrap();
    let two: BTreeSet<String> = [MODERATOR.to_owned(), AUTHOR.to_owned()].into();
    let again = settings::save_audience(&pool, MODERATOR, id, Some(rkey.as_str()), "B", &two)
        .await
        .unwrap();
    assert_eq!(again, rkey);
    let mut c = pool.acquire().await.unwrap();
    let list = store::audiences(&mut c, id).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name.as_deref(), Some("B"));
    assert_eq!(list[0].members.len(), 2);
    let before: i64 = sqlx::query_scalar("SELECT seq FROM umbrae_record WHERE rkey = $1")
        .bind(&rkey)
        .fetch_one(&pool)
        .await
        .unwrap();
    settings::delete_audience(&pool, MODERATOR, id, &rkey)
        .await
        .unwrap();
    let (seq, value): (i64, Option<Value>) =
        sqlx::query_as("SELECT seq, value FROM umbrae_record WHERE rkey = $1")
            .bind(&rkey)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(value.is_none() && seq > before);
    assert!(store::audiences(&mut c, id).await.unwrap().is_empty());
    let err = holding::apply_to(
        &pool,
        &labelers(id),
        id,
        &HoldSubject::parse(AUTHOR).unwrap(),
        "she-her",
        None,
        Some(rkey.as_str()),
        MODERATOR,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HoldError::UnknownAudience), "{err:?}");
    assert!(
        settings::delete_audience(&pool, MODERATOR, id, &rkey)
            .await
            .is_err()
    );
}

/// A community labeler, set up as the wizard sets one up: a community
/// Umbrae's rules refuse creates nothing; a good one stores the community
/// and a managedspace policy naming its app. Its labels are records in its
/// labeler Umbrae only, never a `label` row. Once its stored policy fails
/// Umbrae's check (unpublished, another app's, a memberspace policy), every
/// write is refused and nothing is written: no label record, no audience,
/// no tombstone, no `label` row.
#[crate::testing::cairn_test]
async fn a_community_labeler_writes_only_under_its_policy(pool: PgPool) {
    use crate::model::labeler::registry::Kind;
    use crate::model::labeler::setup::{self, SetupError};
    const APP: &str = "did:web:prism.example#umbrae_app";
    for (app, key) in [("did:web:prism.example", "art"), (APP, "Art"), (APP, "")] {
        let err = setup::create_umbrae(
            &pool,
            MODERATOR,
            Kind::LabelsOnly,
            "tags",
            "Tags",
            "cairn.example",
            Some((app, key)),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SetupError::Refused(_)), "{err:?}");
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM labeler WHERE slug = 'tags'").await,
        0
    );
    let id = setup::create_umbrae(
        &pool,
        MODERATOR,
        Kind::LabelsOnly,
        "tags",
        "Tags",
        "cairn.example",
        Some((APP, "art")),
    )
    .await
    .unwrap();
    let (umbrae_id, app, key, policy): (String, String, String, Value) = sqlx::query_as(
        "SELECT umbrae_id, umbrae_community_app, umbrae_community_key, umbrae_policy
         FROM labeler WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((app.as_str(), key.as_str()), (APP, "art"));
    assert_eq!(
        policy,
        serde_json::json!({"$type": "com.atproto.managedspace.policy",
                           "managingApp": APP, "publishPolicy": true})
    );
    sqlx::query(
        "UPDATE labeler SET state = 'active', activated_at = clock_timestamp() WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    let defs = LabelValues::from_toml(
        "[[values]]\nidentifier = \"she-her\"\nseverity = \"inform\"\nblurs = \"none\"\n",
    )
    .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    insert_definitions(&mut conn, id, &defs, "operator", chrono::Utc::now())
        .await
        .unwrap();
    let labelers = Labelers::new(
        "did:web:mod.example",
        Arc::new(SigningKey::from_bytes([7; 32])),
        "did:web:labels-kryphocron.mod.example",
        Arc::new(SigningKey::from_bytes([9; 32])),
    )
    .with_umbrae(id, &umbrae_id);
    let s = HoldSubject::parse(AUTHOR).unwrap();
    let w = holding::apply(&pool, &labelers, id, &s, "she-her", None, MODERATOR)
        .await
        .unwrap();
    assert!(w.label.is_none() && w.umbrae_seq.is_some());
    let members: BTreeSet<String> = [MODERATOR.to_owned()].into();
    let audience = settings::save_audience(&pool, MODERATOR, id, None, "A", &members)
        .await
        .unwrap();
    assert_eq!(label_records(&pool, id).await.len(), 1);
    assert_eq!(
        label_records(&pool, id).await[0].2["src"],
        umbrae_id.as_str()
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);

    let records = |pool: PgPool| async move {
        sqlx::query_as::<_, (String, String, Option<i64>, Option<Value>)>(
            "SELECT collection, rkey, seq, value FROM umbrae_record ORDER BY seq",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let before = records(pool.clone()).await;
    let member_policy = serde_json::json!({"$type": "com.atproto.memberspace.policy",
        "publicRead": false, "publicWrite": false,
        "allowedApps": ["https://prism.example/client.json"],
        "publishPolicy": true, "publishMembers": false});
    for broken in [
        serde_json::json!({"$type": "com.atproto.managedspace.policy",
                           "managingApp": APP, "publishPolicy": false}),
        serde_json::json!({"$type": "com.atproto.managedspace.policy",
                           "managingApp": "did:web:other.example#umbrae_app",
                           "publishPolicy": true}),
        member_policy,
    ] {
        sqlx::query("UPDATE labeler SET umbrae_policy = $2 WHERE id = $1")
            .bind(id)
            .bind(&broken)
            .execute(&pool)
            .await
            .unwrap();
        let err = holding::apply(&pool, &labelers, id, &s, "she-her", None, MODERATOR)
            .await
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("UmbraeLabelerPolicy"),
            "{err:?}"
        );
        assert!(
            settings::save_audience(&pool, MODERATOR, id, None, "B", &members)
                .await
                .is_err()
        );
        assert!(
            settings::delete_audience(&pool, MODERATOR, id, &audience)
                .await
                .is_err()
        );
        assert_eq!(records(pool.clone()).await, before, "{broken}");
        assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
    }
}

/// A public labeler's text that its moderators read through their PDS
/// never names an Umbrae post: an event's comment and tags, and a report
/// activity's note, are refused `400 UmbraePostUriInText`; an Umbrae
/// labeler's are its own.
#[crate::testing::cairn_test]
async fn a_public_labelers_text_names_no_umbrae_post(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    let h = intake(&pool, scoped(Mode::Community));
    let background = Index::default();
    let labelers = labelers(id);
    let text = format!("see {}", umbrae_post());
    let mut comment = Event::new(
        EventType::Comment,
        Subject::account(AUTHOR).unwrap(),
        MODERATOR,
    );
    comment.comment = Some(text.clone());
    let mut tag = Event::new(EventType::Tag, Subject::account(AUTHOR).unwrap(), MODERATOR);
    tag.add_tags = vec![umbrae_post()];
    for ev in [&comment, &tag] {
        let err = h
            .emit(ev, &opts(&labelers, &background, None))
            .await
            .unwrap_err();
        assert_eq!(err.body().error, "UmbraePostUriInText", "{:?}", ev.kind);
    }
    crate::intake::tests::no_rows(&pool).await;
    // On the Umbrae labeler the comment stands.
    let mut own = comment.clone();
    own.labeler_id = id;
    h.emit(&own, &opts(&labelers, &background, None))
        .await
        .unwrap();
    // A report activity's note on a public labeler, refused before the
    // report is even looked up.
    let req = crate::xrpc::report::activities::ActivityRequest {
        report: crate::model::reports::store::ReportRef::Id(1),
        activity: crate::model::reports::ActivityType::Note,
        internal_note: Some(text),
        public_note: None,
        is_automated: false,
        meta: None,
    };
    let err = crate::xrpc::report::activities::create_activity_as(
        &pool,
        crate::model::labeler::PRIMARY,
        &req,
        MODERATOR,
    )
    .await
    .unwrap_err();
    assert_eq!(err.body().error, "UmbraePostUriInText");
}

/// A moderation Umbrae labeler labels an open Umbrae post: its record's
/// `uri` is the Umbrae post, and nothing reaches `label`. A public labeler
/// is refused the same event, and a labels-only labeler, Umbrae or not,
/// never takes an Umbrae post as a subject.
#[crate::testing::cairn_test]
async fn a_moderation_umbrae_labeler_labels_an_open_umbrae_post(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    let mut h = intake(&pool, scoped(Mode::Community));
    let mut config = (*h.config).clone();
    config.prism.umbrae_posts = crate::config::UmbraePosts::Read;
    h.config = Arc::new(config);
    *h.index.umbrae.lock().unwrap() = true;
    let background = Index::default();
    let labelers = labelers(id);
    let uri = umbrae_post();
    let subject = Subject::umbrae(&uri).unwrap();
    let mut ev = Event::new(EventType::Label, subject, MODERATOR);
    ev.labeler_id = id;
    ev.create_label_vals = vec!["spam".to_owned()];
    h.emit(&ev, &opts(&labelers, &background, None))
        .await
        .unwrap();
    let records = label_records(&pool, id).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].2["uri"], uri.as_str());
    assert_eq!(records[0].2["val"], "spam");
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
    // The same label from a public labeler is refused, writing nothing.
    let events = count(&pool, "SELECT count(*) FROM moderation_event").await;
    ev.labeler_id = crate::model::labeler::PRIMARY;
    assert!(
        h.emit(&ev, &opts(&labelers, &background, None))
            .await
            .is_err()
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        events
    );
    // A labels-only labeler's subject rule refuses it.
    assert!(HoldSubject::parse(&uri).is_err());
}

/// An Umbrae repost of [`AUTHOR`]'s with record key `rkey`.
fn umbrae_repost(rkey: &str) -> String {
    umbrae_core::uri::SpaceRef::new(AUTHOR, umbrae_lexicons::SPACE_TYPE, "3kgroupaaaaa2")
        .unwrap()
        .record(AUTHOR, umbrae_lexicons::REPOST, rkey)
        .unwrap()
        .to_string()
}

/// A moderation Umbrae labeler labels an Umbrae repost once cairn holds a
/// version of it naming the reposted post: the record's `uri` is the
/// repost. While cairn holds none (E5 served nothing), the label is refused
/// `400 SubjectOutOfScope` writing nothing, since nobody could be shown it;
/// a negation still goes out.
#[crate::testing::cairn_test]
async fn a_label_on_an_umbrae_repost_needs_a_held_version(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    let mut h = intake(&pool, scoped(Mode::Community));
    let mut config = (*h.config).clone();
    config.prism.umbrae_posts = crate::config::UmbraePosts::Read;
    h.config = Arc::new(config);
    *h.index.umbrae.lock().unwrap() = true;
    let background = Index::default();
    let labelers = labelers(id);

    // No version held: refused, nothing written.
    let unheld = umbrae_repost("3krepostaaaa3");
    let mut ev = Event::new(
        EventType::Label,
        Subject::umbrae(&unheld).unwrap(),
        MODERATOR,
    );
    ev.labeler_id = id;
    ev.create_label_vals = vec!["spam".to_owned()];
    let events = count(&pool, "SELECT count(*) FROM moderation_event").await;
    let err = h
        .emit(&ev, &opts(&labelers, &background, None))
        .await
        .unwrap_err();
    assert_eq!(err.body().error, "SubjectOutOfScope");
    assert_eq!(err.body().message.as_deref(), Some(refuse::REPOST_NOT_HELD));
    assert!(label_records(&pool, id).await.is_empty());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM moderation_event").await,
        events
    );
    // A negation of it goes out.
    ev.create_label_vals.clear();
    ev.negate_label_vals = vec!["spam".to_owned()];
    h.emit(&ev, &opts(&labelers, &background, None))
        .await
        .unwrap();
    let records = label_records(&pool, id).await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].2["neg"], true);

    // E5 serves a version naming the reposted post: the label is written.
    let held = umbrae_repost("3krepostaaaa2");
    let version = serde_json::json!({
        "$type": "tools.umbrae.repost",
        "subject": {"uri": umbrae_post(), "cid": crate::intake::tests::cid_of(
            &serde_json::json!({"$type": "tools.umbrae.post", "text": "hi",
                                "createdAt": "2026-01-01T00:00:00.000Z"}))},
        "createdAt": "2026-01-01T00:00:00.000Z"
    });
    *h.index.answer.lock().unwrap() = Some(crate::intake::tests::e5_version(&version));
    let mut ev = Event::new(EventType::Label, Subject::umbrae(&held).unwrap(), MODERATOR);
    ev.labeler_id = id;
    ev.create_label_vals = vec!["spam".to_owned()];
    h.emit(&ev, &opts(&labelers, &background, None))
        .await
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        super::posts::reposted_post(&mut conn, &held).await.unwrap(),
        Some(umbrae_post())
    );
    assert_eq!(
        super::posts::reposted_post(&mut conn, &unheld)
            .await
            .unwrap(),
        None
    );
    let records = label_records(&pool, id).await;
    assert_eq!(records.len(), 2);
    assert_eq!(records[1].2["uri"], held.as_str());
    assert_eq!(records[1].2["val"], "spam");
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
}

/// Labels cairn wrote on the old spelling of an Umbrae post's URI: the ones
/// still in force are issued again, once, in the new form (same value,
/// expiry and event), so the post keeps its labels; the old records are
/// kept, never read, and none is negated. A negated or expired one is not
/// issued again.
#[crate::testing::cairn_test]
async fn old_form_labels_in_force_are_issued_again_in_the_new_form(pool: PgPool) {
    let id = umbrae_labeler(&pool, "moderation").await;
    let new = umbrae_post();
    let old = crate::model::subject::umbrae_uri::UmbraeRecordUri::parse(&new)
        .unwrap()
        .legacy_spelling();
    let gone = old.replace("3kpostaaaaaa2", "3kpostaaaaaa3");
    /// `(rkey, uri, val, neg, cts, exp)`.
    type Row<'a> = (&'a str, &'a str, &'a str, bool, &'a str, Option<&'a str>);
    let rows: [Row<'_>; 5] = [
        (
            "3kaaaaaaaaaa2",
            old.as_str(),
            "spam",
            false,
            "2026-11-01T00:00:00.000000Z",
            Some("2099-01-01T00:00:00.000000Z"),
        ),
        (
            "3kaaaaaaaaab2",
            old.as_str(),
            "she-her",
            false,
            "2026-11-01T00:00:00.000000Z",
            None,
        ),
        (
            "3kaaaaaaaaac2",
            old.as_str(),
            "she-her",
            true,
            "2026-11-02T00:00:00.000000Z",
            None,
        ),
        (
            "3kaaaaaaaaad2",
            gone.as_str(),
            "spam",
            false,
            "2026-11-01T00:00:00.000000Z",
            Some("2026-11-02T00:00:00.000000Z"),
        ),
        (
            "3kaaaaaaaaae2",
            gone.as_str(),
            "she-her",
            true,
            "2026-11-01T00:00:00.000000Z",
            None,
        ),
    ];
    for (rkey, uri, val, neg, cts, exp) in rows {
        let mut v = serde_json::json!({
            "$type": "tools.umbrae.label", "ver": 1, "src": ID, "uri": uri, "val": val,
            "cts": cts,
        });
        if neg {
            v["neg"] = true.into();
        }
        if let Some(e) = exp {
            v["exp"] = e.into();
        }
        sqlx::query(
            "INSERT INTO umbrae_record (labeler_id, collection, rkey, value, cid, seq, updated_at)
             VALUES ($1, 'tools.umbrae.label', $2, $3, 'bafyold', nextval('umbrae_record_seq'),
                     clock_timestamp())",
        )
        .bind(id)
        .bind(rkey)
        .bind(&v)
        .execute(&pool)
        .await
        .unwrap();
    }
    assert_eq!(store::reissue_legacy_labels(&pool).await.unwrap(), 1);
    assert_eq!(store::reissue_legacy_labels(&pool).await.unwrap(), 0);
    let records = label_records(&pool, id).await;
    assert_eq!(records.len(), 6, "the old records are kept");
    let issued = &records[5].2;
    assert_eq!(issued["uri"], new.as_str());
    assert_eq!(issued["val"], "spam");
    assert_eq!(issued["exp"], "2099-01-01T00:00:00.000000Z");
    assert!(issued.get("neg").is_none());
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        store::values_in_force(&mut conn, id, ID, &new)
            .await
            .unwrap(),
        vec!["spam".to_owned()]
    );
    // Every label of the labeler reads, the old ones left out.
    let all = super::labels::stored(&mut conn, id, ID, None)
        .await
        .unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(count(&pool, "SELECT count(*) FROM label").await, 0);
}
