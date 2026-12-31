//! The expand migration's tests: the schema change under the old
//! binary, the import and backfill, the registry and its live reload, and
//! the proof that nothing published changes.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use sqlx::migrate::Migrator;

use super::import::{self, Imported, Sources};
use super::registry::{DocMode, Kind, Side};
use super::*;
use crate::auth::key::SigningKey;
use crate::db::{MIGRATOR, OrderedTx, audit, indexes};
use crate::model::events::{Event, EventType, write_event};
use crate::model::label_values::LabelValues;
use crate::model::labels::sequencer::Sequencer;
use crate::model::labels::{Labelers, emit_for_event};
use crate::model::reasons::ReasonList;
use crate::model::subject::Subject;
use crate::testing::{LabelFixture, OutboxFixture, TestSubject};

const PUBLIC: &str = "did:web:mod.example";
const KRYPHOCRON: &str = "did:web:labels-kryphocron.mod.example";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

fn labelers() -> Labelers {
    Labelers::new(
        PUBLIC,
        Arc::new(SigningKey::from_bytes([0x42; 32])),
        KRYPHOCRON,
        Arc::new(SigningKey::from_bytes([0x43; 32])),
    )
}

fn loaded(extra: &str) -> crate::config::Loaded {
    crate::testing::config_with("postgres://u@h/d", "/k", extra)
}

/// The migrations before the labeler tables: the outgoing binary's schema.
fn pre_multi_labeler() -> Migrator {
    Migrator {
        migrations: Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|m| m.version < 21)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
}

/// The import with `definitions` and `reasons` as `load()` resolved them.
async fn import_lists(
    pool: &PgPool,
    loaded: &crate::config::Loaded,
    definitions: &LabelValues,
    reasons: &ReasonList,
) -> Imported {
    let l = labelers();
    let sources = Sources::from_config(
        &loaded.config,
        (Some(&*l.public.key), Some(&*l.kryphocron.key)),
        definitions,
        reasons,
    );
    import::import(pool, &sources).await.unwrap()
}

async fn import_defaults(pool: &PgPool) -> Imported {
    import_lists(
        pool,
        &loaded(""),
        &LabelValues::default_set(),
        &ReasonList::default_list(),
    )
    .await
}

/// Take `subject` down through the event path: one `!takedown` label,
/// signed and sequenced by the subject's labeler. Returns its `seq`.
async fn takedown(pool: &PgPool, subject: Subject) -> i64 {
    let mut ev = Event::new(
        EventType::Takedown,
        subject,
        "did:plc:moderatorzaaaaaaaaaaaaaa",
    );
    let mut tx = OrderedTx::begin(pool).await.unwrap();
    if let Some(uri) = ev.subject.uri() {
        ev.subject_cid = Some("bafyv1".into());
        tx.lock_uri(&uri).await.unwrap();
    }
    let w = write_event(&mut tx, &ev).await.unwrap();
    let labels = emit_for_event(&mut tx, &labelers(), &ev, &w).await.unwrap();
    tx.commit().await.unwrap();
    labels[0].seq
}

async fn head(pool: &PgPool, src: &str) -> i64 {
    crate::model::labels::sequencer::head(pool, src)
        .await
        .unwrap()
}

async fn reindex_check(pool: &PgPool, uri: Option<&str>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO prism_reindex_check (subject_did, subject_uri, negation_label_id, due_at,
                                          negated_at)
         VALUES ($1, $2, 1, clock_timestamp(), clock_timestamp())
         RETURNING id",
    )
    .bind(AUTHOR)
    .bind(uri)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The expand migration applied while
/// the outgoing binary serves, its writes after it belonging to labeler 1; then
/// the restart's import and backfill; and nothing published changes:
/// every label row (id, `seq`, signature) and every event hash is as it
/// was, each identity's sequence continues with no gap, the audit chain
/// verifies over the old rows and the new link table, and labeler 1 and its
/// twin hold the TOML values.
#[crate::testing::cairn_test(migrations = false)]
async fn the_upgrade_changes_nothing_published(pool: PgPool) {
    pre_multi_labeler().run(&pool).await.unwrap();
    // The outgoing binary's state.
    let post = TestSubject::public_post(AUTHOR, "1");
    let lifted = TestSubject::public_post(AUTHOR, "3");
    let account_row = OutboxFixture::account(AUTHOR).legacy().insert(&pool).await;
    let record_row = OutboxFixture::record(&post, "bafyv1")
        .legacy()
        .insert(&pool)
        .await;
    let lifted_row = OutboxFixture::record(&lifted, "bafyv3")
        .applied(false)
        .legacy()
        .insert(&pool)
        .await;
    let blob_row = OutboxFixture::blob(&post, "bafkblob")
        .legacy()
        .insert(&pool)
        .await;
    let t = chrono::Utc::now();
    for (src, uri) in [
        (PUBLIC, AUTHOR.to_owned()),
        (PUBLIC, post.uri().unwrap()),
        (
            KRYPHOCRON,
            TestSubject::kryphocron_post(AUTHOR, "2").uri().unwrap(),
        ),
    ] {
        LabelFixture::new(src, &uri, "!hide", t).insert(&pool).await;
    }
    let public_check = reindex_check(&pool, post.uri().as_deref()).await;
    let kryphocron_uri = TestSubject::kryphocron_post(AUTHOR, "9").uri().unwrap();
    let kryphocron_check = reindex_check(&pool, Some(&kryphocron_uri)).await;
    sqlx::query(
        "INSERT INTO service_state (key, value, updated_at) VALUES
           ('labeler_dids', $1, clock_timestamp()),
           ('published_mode', jsonb_build_object('mode', 'community', 'service_cid', 'bafysvc',
                'reason_set_cid', 'bafyrs', 'at', clock_timestamp()), clock_timestamp())",
    )
    .bind(serde_json::json!({"public": PUBLIC, "kryphocron": KRYPHOCRON}))
    .execute(&pool)
    .await
    .unwrap();

    // The expand step of the new binary's `cairn migrate`, the outgoing binary
    // still serving.
    MIGRATOR.run(&pool).await.unwrap();
    indexes::build(&pool).await.unwrap();
    // The outgoing binary keeps writing, in the old shapes.
    let after_expand = OutboxFixture::account("did:plc:otherzaaaaaaaaaaaaaaaaaa")
        .legacy()
        .insert(&pool)
        .await;
    let account_check = reindex_check(&pool, None).await;
    takedown(
        &pool,
        Subject::account("did:plc:takenzaaaaaaaaaaaaaaaaaa").unwrap(),
    )
    .await;
    takedown(
        &pool,
        Subject::record(&TestSubject::kryphocron_post(AUTHOR, "4").uri().unwrap()).unwrap(),
    )
    .await;
    let not_one: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM moderation_event WHERE labeler_id <> 1)
              + (SELECT count(*) FROM enforcement_outbox WHERE holders <> '{}')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        not_one, 0,
        "old-binary rows are labeler 1's, and nothing is backfilled yet"
    );
    let mut conn = pool.acquire().await.unwrap();
    assert!(!import::imported(&mut conn).await.unwrap());

    // What is published, before the restart.
    type LabelRow = (i64, String, i64, Vec<u8>);
    let labels_sql = "SELECT id, src, seq, sig FROM label ORDER BY id";
    let labels_before: Vec<LabelRow> = sqlx::query_as(labels_sql).fetch_all(&pool).await.unwrap();
    let events_sql = "SELECT id, chain_seq, hash FROM moderation_event ORDER BY id";
    let events_before: Vec<(i64, i64, Vec<u8>)> =
        sqlx::query_as(events_sql).fetch_all(&pool).await.unwrap();
    let (public_head, kryphocron_head) = (head(&pool, PUBLIC).await, head(&pool, KRYPHOCRON).await);
    assert_eq!((public_head, kryphocron_head), (3, 2));

    // The restart: the first start imports and backfills.
    assert_eq!(
        import_defaults(&pool).await,
        Imported::Now {
            definitions: 22,
            reasons: 61
        }
    );
    let b = import::backfill(&pool).await.unwrap();
    assert_eq!(
        (b.holders, b.parents, b.ask_as, b.already),
        (3, 1, 3, false)
    );

    // Labeler 1 and its twin hold the TOML values.
    let registry = Registry::load(&pool).await.unwrap();
    let primary = registry.primary().unwrap();
    let l = primary.labeler.get();
    assert_eq!((l.id, l.kind, l.is_primary), (1, Kind::Moderation, true));
    let keys = labelers();
    for (side, did, origin, host, key) in [
        (
            Side::Public,
            PUBLIC,
            "https://mod.example",
            "mod.example",
            &keys.public.key,
        ),
        (
            Side::Kryphocron,
            KRYPHOCRON,
            "https://labels-kryphocron.mod.example",
            "labels-kryphocron.mod.example",
            &keys.kryphocron.key,
        ),
    ] {
        let i = l.identity(side).unwrap();
        assert_eq!(
            (
                i.did.as_str(),
                i.origin.as_str(),
                i.host.as_str(),
                i.doc_mode
            ),
            (did, origin, host, DocMode::CairnWeb),
            "{side:?}"
        );
        assert_eq!((i.pds_url.as_deref(), i.repo_key.as_deref()), (None, None));
        assert_eq!(i.active_key.as_deref(), Some(key.did_key().as_str()));
    }
    let key_rows: Vec<(i32, String, String)> =
        sqlx::query_as("SELECT n, file, state FROM labeler_key ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        key_rows,
        [
            (0, "toml".into(), "active".into()),
            (0, "toml".into(), "active".into())
        ]
    );
    assert_eq!(*primary.definitions.get(), LabelValues::default_set());
    assert_eq!(*primary.reasons.get(), ReasonList::default_list());
    // The last publish, from `published_mode`.
    let published: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT record_kind, published_cid, mode, published_via FROM labeler_publish
         ORDER BY record_kind DESC",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        published,
        [
            (
                "service".into(),
                "bafysvc".into(),
                Some("community".into()),
                "cli".into()
            ),
            ("reason_set".into(), "bafyrs".into(), None, "cli".into()),
        ]
    );

    // The backfill.
    let holders = |id: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Vec<i64>, Vec<String>)>(
                "SELECT holders, parents FROM enforcement_outbox WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(holders(account_row).await, (vec![1], vec![]));
    assert_eq!(holders(record_row).await, (vec![1], vec![]));
    assert_eq!(holders(after_expand).await, (vec![1], vec![]));
    assert_eq!(holders(lifted_row).await, (vec![], vec![]), "not applied");
    assert_eq!(
        holders(blob_row).await,
        (vec![], vec![format!("1 {}", post.uri().unwrap())])
    );
    let public_id = l.identity(Side::Public).unwrap().id;
    let kryphocron_id = l.identity(Side::Kryphocron).unwrap().id;
    for (check, want) in [
        (public_check, public_id),
        (kryphocron_check, kryphocron_id),
        (account_check, public_id),
    ] {
        let ask: Vec<i64> =
            sqlx::query_scalar("SELECT ask_as FROM prism_reindex_check WHERE id = $1")
                .bind(check)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(ask, [want], "check {check}");
    }

    // Nothing published changed.
    let labels_after: Vec<LabelRow> = sqlx::query_as(labels_sql).fetch_all(&pool).await.unwrap();
    assert_eq!(labels_after, labels_before);
    let events_after: Vec<(i64, i64, Vec<u8>)> =
        sqlx::query_as(events_sql).fetch_all(&pool).await.unwrap();
    assert_eq!(events_after, events_before);
    let signed_by: i64 =
        sqlx::query_scalar("SELECT count(*) FROM label WHERE signed_by_key IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        signed_by, 0,
        "every old row reads as signed by its TOML key"
    );
    // The audit chain: the old rows and the import's `config_change` row.
    let report = audit::verify(&pool).await.unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.rows, events_before.len() as u64 + 1);
    let change: (Option<i64>, String, String, serde_json::Value) =
        sqlx::query_as("SELECT labeler_id, actor, kind, body FROM config_change")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (change.0, change.1.as_str(), change.2.as_str()),
        (Some(1), "operator", "imported")
    );
    assert_eq!(change.3["definitions"], 22);
    assert_eq!(change.3["published"], true);

    // Each sequence continues: the next label of each identity is head + 1.
    assert_eq!(
        takedown(
            &pool,
            Subject::account("did:plc:nextzaaaaaaaaaaaaaaaaaaa").unwrap()
        )
        .await,
        public_head + 1
    );
    assert_eq!(
        takedown(
            &pool,
            Subject::record(&TestSubject::kryphocron_post(AUTHOR, "5").uri().unwrap()).unwrap()
        )
        .await,
        kryphocron_head + 1
    );
    assert!(audit::verify(&pool).await.unwrap().is_clean());

    // A later start does neither step again.
    assert_eq!(import_defaults(&pool).await, Imported::Earlier);
    assert!(import::backfill(&pool).await.unwrap().already);
    let changes: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(changes, 1);
}

/// A fresh install: the first start records nothing to compare and
/// finds nothing to backfill; the marker is still set.
#[crate::testing::cairn_test]
async fn a_fresh_install_imports_and_backfills_nothing(pool: PgPool) {
    assert!(!import::backfilled(&pool).await.unwrap());
    import_defaults(&pool).await;
    let b = import::backfill(&pool).await.unwrap();
    assert_eq!(
        (b.holders, b.parents, b.ask_as, b.already),
        (0, 0, 0, false)
    );
    assert!(import::backfilled(&pool).await.unwrap());
    let published: i64 = sqlx::query_scalar("SELECT count(*) FROM labeler_publish")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(published, 0, "nothing was ever published");
}

/// An interrupted backfill resumes: the batches already committed are not
/// counted again, and the marker is set only at the end.
#[crate::testing::cairn_test]
async fn the_backfill_resumes_and_is_idempotent(pool: PgPool) {
    import_defaults(&pool).await;
    let a = OutboxFixture::account(AUTHOR).legacy().insert(&pool).await;
    let b = OutboxFixture::account("did:plc:bzaaaaaaaaaaaaaaaaaaaaaa")
        .legacy()
        .insert(&pool)
        .await;
    // As if a first run had filled `a` and stopped before the marker.
    sqlx::query("UPDATE enforcement_outbox SET holders = '{1}' WHERE id = $1")
        .bind(a)
        .execute(&pool)
        .await
        .unwrap();
    let out = import::backfill(&pool).await.unwrap();
    assert_eq!(out.holders, 1, "only the row not yet filled");
    let all: Vec<Vec<i64>> =
        sqlx::query_scalar("SELECT holders FROM enforcement_outbox WHERE id = ANY($1) ORDER BY id")
            .bind(vec![a, b])
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(all, [vec![1], vec![1]]);
}

/// The import reads the definitions and reasons exactly as `load()`
/// resolves them: from a file, the file's lists.
#[crate::testing::cairn_test]
async fn the_import_takes_the_files_lists(pool: PgPool) {
    let definitions = LabelValues::from_toml(
        r#"
[[values]]
identifier = "spam"
severity = "alert"
blurs = "none"
locales = [{ lang = "en", name = "Spam", description = "Unwanted posts" }]
"#,
    )
    .unwrap();
    let reasons = ReasonList::from_toml(
        r#"
[[groups]]
id = "misleading"
locales = [{ lang = "en", name = "Misleading" }]

[[reasons]]
token = "tools.ozone.report.defs#reasonMisleadingSpam"
group = "misleading"
locales = [{ lang = "en", name = "Spam", description = "Spam" }]
"#,
    )
    .unwrap();
    let cfg = loaded(
        "[labels]\ndefinitions_file = \"/etc/cairn/labels.toml\"\n\
         [reports]\nreasons_file = \"/etc/cairn/reasons.toml\"",
    );
    assert_eq!(
        import_lists(&pool, &cfg, &definitions, &reasons).await,
        Imported::Now {
            definitions: 1,
            reasons: 1
        }
    );
    let registry = Registry::load(&pool).await.unwrap();
    let primary = registry.primary().unwrap();
    assert_eq!(*primary.definitions.get(), definitions);
    assert_eq!(*primary.reasons.get(), reasons);
    // The records built from the rows are the records built from the files.
    use crate::cli::publish_service_record::{kryphocron_service_record, service_record};
    assert_eq!(
        service_record(&primary.reasons.get(), &primary.definitions.get(), "t"),
        service_record(&reasons, &definitions, "t")
    );
    assert_eq!(
        kryphocron_service_record(&primary.definitions.get(), "t"),
        kryphocron_service_record(&definitions, "t")
    );
    assert_eq!(
        primary.reasons.get().reason_set_record("t"),
        reasons.reason_set_record("t")
    );
    let body: serde_json::Value = sqlx::query_scalar("SELECT body FROM config_change")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (&body["definitionsFrom"], &body["reasonsFrom"]),
        (&serde_json::json!("file"), &serde_json::json!("file"))
    );
}

/// Once imported, `publish-service-record` reads the database and
/// does not read the files, which log `labeler_config_superseded`; before
/// the import, the files are read.
#[crate::testing::cairn_test]
async fn after_the_import_the_files_are_superseded(pool: PgPool) {
    use crate::cli::publish_service_record::current_lists;
    let missing = loaded("[labels]\ndefinitions_file = \"/nonexistent/labels.toml\"");
    assert!(
        current_lists(&missing, &pool).await.is_err(),
        "before the import the file is read, and refused"
    );
    import_defaults(&pool).await;
    let capture = crate::testing::log_capture::Capture::default();
    let lists = {
        let _g = capture.install();
        current_lists(&missing, &pool).await.unwrap()
    };
    assert_eq!(
        lists,
        (ReasonList::default_list(), LabelValues::default_set())
    );
    let text = capture.text();
    assert!(text.contains(SUPERSEDED_EVENT), "{text}");
    assert!(text.contains("[labels] definitions_file"), "{text}");
}

/// A committed change with its notification reaches every holder of
/// the labeler's slots, without a restart; a change that sends none, or
/// rolls back, does not.
#[crate::testing::cairn_test]
async fn the_cache_reloads_on_notify_without_a_restart(pool: PgPool) {
    import_defaults(&pool).await;
    let registry = Registry::load(&pool).await.unwrap();
    // What the emit route and the report intake hold.
    let definitions = registry.primary().unwrap().definitions.clone();
    let reasons = registry.primary().unwrap().reasons.clone();
    let _sequencer =
        Sequencer::start_with_registry(pool.clone(), &[PUBLIC, KRYPHOCRON], registry.clone())
            .await
            .unwrap();
    let add = |identifier: &'static str, notify_it: bool, commit: bool| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(
                "INSERT INTO label_definition (labeler_id, identifier, severity, blurs,
                     default_setting, locales, position, state, updated_at, updated_by)
                 VALUES (1, $1, 'inform', 'none', 'warn',
                         '[{\"lang\": \"en\", \"name\": \"x\", \"description\": \"x\"}]',
                         100, 'active', clock_timestamp(), 'did:plc:adminzaaaaaaaaaaaaaaaaaa')",
            )
            .bind(identifier)
            .execute(&mut *tx)
            .await
            .unwrap();
            if notify_it {
                notify(&mut tx, PRIMARY).await.unwrap();
            }
            if commit {
                tx.commit().await.unwrap();
            } else {
                tx.rollback().await.unwrap();
            }
        }
    };
    let configured = |v: &str| definitions.get().is_configured(v);
    let wait_for = |v: &'static str| {
        let definitions = definitions.clone();
        async move {
            for _ in 0..100 {
                if definitions.get().is_configured(v) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    assert!(!configured("she-her"));
    // A change without the notification is not seen (the label poll does
    // not reload the registry).
    add("they-them", false, true).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(!configured("they-them"));
    // A rolled-back change sends nothing.
    add("he-him", true, false).await;
    // The committed, notified change is seen, and with it the earlier one.
    add("she-her", true, true).await;
    assert!(wait_for("she-her").await, "reloaded on the notification");
    assert!(configured("they-them"));
    assert!(!configured("he-him"));

    // Reasons too: a removed reason is refused at the next request.
    let spam = "tools.ozone.report.defs#reasonMisleadingSpam";
    assert!(reasons.get().accepts(spam));
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE report_reason SET state = 'removed' WHERE token = $1")
        .bind(spam)
        .execute(&mut *tx)
        .await
        .unwrap();
    notify(&mut tx, PRIMARY).await.unwrap();
    tx.commit().await.unwrap();
    let mut refused = false;
    for _ in 0..100 {
        if !reasons.get().accepts(spam) {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(refused, "the removed reason is no longer accepted");
}

/// A change whose reload fails is not lost with its notification: the next
/// poll reads the labelers again.
#[crate::testing::cairn_test]
async fn a_reload_that_fails_is_made_again(pool: PgPool) {
    import_defaults(&pool).await;
    let registry = Registry::load(&pool).await.unwrap();
    let reasons = registry.primary().unwrap().reasons.clone();
    let _sequencer =
        Sequencer::start_with_registry(pool.clone(), &[PUBLIC, KRYPHOCRON], registry.clone())
            .await
            .unwrap();
    let spam = "tools.ozone.report.defs#reasonMisleadingSpam";
    assert!(reasons.get().accepts(spam));
    let rename = |sql: &'static str| sqlx::query(sql).execute(&pool);
    let mut tx = crate::db::begin(&pool).await.unwrap();
    sqlx::query("UPDATE report_reason SET state = 'removed' WHERE token = $1")
        .bind(spam)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE report_reason RENAME TO report_reason_away")
        .execute(&mut *tx)
        .await
        .unwrap();
    notify(&mut tx, PRIMARY).await.unwrap();
    tx.commit().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(reasons.get().accepts(spam), "the reload failed");
    rename("ALTER TABLE report_reason_away RENAME TO report_reason")
        .await
        .unwrap();
    for _ in 0..150 {
        if !reasons.get().accepts(spam) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the change was never read");
}

/// The roles and wire defaults the expand migration creates: fixed rows, the same on
/// every database.
#[crate::testing::cairn_test]
async fn the_built_in_roles_and_wire_defaults(pool: PgPool) {
    type RoleRow = (String, i32, String, Option<String>, Vec<String>);
    let roles: Vec<RoleRow> = sqlx::query_as(
        "SELECT name, rank, ozone_token, built_in, permissions FROM role ORDER BY rank",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let names: Vec<(&str, i32, &str)> = roles
        .iter()
        .map(|r| (r.0.as_str(), r.1, r.2.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            ("owner", 0, "tools.ozone.team.defs#roleAdmin"),
            ("admin", 1, "tools.ozone.team.defs#roleAdmin"),
            ("moderator", 2, "tools.ozone.team.defs#roleModerator"),
            ("triage", 3, "tools.ozone.team.defs#roleTriage"),
            ("verifier", 4, "tools.ozone.team.defs#roleVerifier"),
        ]
    );
    let owner = &roles[0].4;
    let admin = &roles[1].4;
    // The original 26, with 0023's two splits, 0028's
    // `horizon.reveal`, 0030's seven, 0031's `horizon.umbrae_posts` and
    // 0044's two and 0047's `inbox.push`.
    assert_eq!(owner.len(), 40, "every permission");
    for p in admin {
        assert!(owner.contains(p), "{p}");
    }
    let missing: Vec<&String> = owner.iter().filter(|p| !admin.contains(p)).collect();
    assert_eq!(
        missing,
        [
            "instance.labelers",
            "instance.roles",
            "horizon.reveal",
            "openings.view",
            "openings.manage"
        ]
    );
    for r in &roles {
        assert!(r.4.contains(&"cases.view".to_owned()), "{}", r.0);
        assert_eq!(r.3.as_deref(), Some(r.0.as_str()));
    }
    let defaults: Vec<(String, String)> = sqlx::query_as(
        "SELECT d.token, r.name FROM ozone_wire_default d JOIN role r ON r.id = d.role_id
         ORDER BY r.rank",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        defaults,
        [
            ("tools.ozone.team.defs#roleAdmin".into(), "admin".into()),
            (
                "tools.ozone.team.defs#roleModerator".into(),
                "moderator".into()
            ),
            ("tools.ozone.team.defs#roleTriage".into(), "triage".into()),
            (
                "tools.ozone.team.defs#roleVerifier".into(),
                "verifier".into()
            ),
        ]
    );
    // Labeler 1, not yet filled; the next labeler is 2.
    let labelers: Vec<(i64, String, String, bool)> =
        sqlx::query_as("SELECT id, kind, state, is_primary FROM labeler")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(labelers, [(1, "moderation".into(), "active".into(), true)]);
    let next: i64 = sqlx::query_scalar(
        "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by)
         VALUES ('eu', 'EU', 'labels_only', 'draft', clock_timestamp(), 'operator')
         RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(next, 2);
    // `member.role` may be null now; its CHECK still holds.
    sqlx::query(
        "INSERT INTO member (did, role, created_at, updated_at)
         VALUES ('did:plc:ownerzaaaaaaaaaaaaaaaaaa', NULL, clock_timestamp(), clock_timestamp())",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        sqlx::query(
            "INSERT INTO member (did, role, created_at, updated_at)
             VALUES ('did:plc:xzaaaaaaaaaaaaaaaaaaaaaa', 'owner', clock_timestamp(), clock_timestamp())",
        )
        .execute(&pool)
        .await
        .is_err()
    );
}

/// The registry entry carries `labeler.umbrae_id`: `None` for a public
/// labeler, the stored id for an Umbrae one. A build without Umbrae support
/// holds no entry for an Umbrae labeler at all (fails closed). The schema
/// refuses the id on the primary and an id of another shape, and two
/// labelers sharing one.
#[crate::testing::cairn_test]
async fn the_registry_entry_carries_the_umbrae_id(pool: PgPool) {
    const ID: &str = "did:web:mod.example:labeler:abcdefghijklmnopqrstuvwxyz";
    let insert = |slug: &'static str, umbrae_id: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO labeler (slug, display_name, kind, state, created_at, created_by,
                                      umbrae_id)
                 VALUES ($1, $1, 'moderation', 'draft', clock_timestamp(), 'operator', $2)
                 RETURNING id",
            )
            .bind(slug)
            .bind(umbrae_id)
            .fetch_one(&pool)
            .await
        }
    };
    let id = insert("hidden", ID).await.unwrap();
    let registry = Registry::load(&pool).await.unwrap();
    assert_eq!(registry.primary().unwrap().labeler.get().umbrae_id, None);
    if cfg!(feature = "umbrae") {
        let entry = registry.entry(id).unwrap();
        assert_eq!(entry.labeler.get().umbrae_id.as_deref(), Some(ID));
        assert!(entry.labeler.get().identities.is_empty());
    } else {
        // Fail closed: the row is read as no row, on load and on reload.
        assert!(registry.entry(id).is_none());
        assert!(registry.labelers().iter().all(|l| l.id != id));
        registry.reload(id).await.unwrap();
        assert!(registry.entry(id).is_none());
    }
    assert!(insert("again", ID).await.is_err(), "the id is unique");
    assert!(
        insert("shape", "did:web:mod.example").await.is_err(),
        "an id of another shape"
    );
    let primary = sqlx::query("UPDATE labeler SET umbrae_id = $1 WHERE is_primary")
        .bind("did:web:mod.example:labeler:zyxwvutsrqponmlkjihgfedcba")
        .execute(&pool)
        .await;
    assert!(primary.is_err(), "the primary is never an Umbrae labeler");
}

/// The import's own writer: a handle, a stored document, older keys held
/// only as public keys and a read-back publish, with no audit row (the
/// caller appends it); then `cairn admin labeler account` on the active
/// labeler, through the setup's writers.
#[crate::testing::cairn_test]
async fn import_in_writes_the_imports_values_and_the_account_command_edits_them(pool: PgPool) {
    use std::process::ExitCode;
    let loaded = loaded("");
    let l = labelers();
    let defs = LabelValues::default_set();
    let reasons = ReasonList::default_list();
    let base = serde_json::json!({"id": PUBLIC, "extra": {"kept": true}});
    let older = vec![
        SigningKey::from_bytes([0x44; 32]).did_key(),
        SigningKey::from_bytes([0x45; 32]).did_key(),
    ];
    let record = serde_json::json!({"$type": "app.bsky.labeler.service"});
    let mut sources = Sources::from_config(
        &loaded.config,
        (Some(&*l.public.key), Some(&*l.kryphocron.key)),
        &defs,
        &reasons,
    );
    sources.public.handle = Some("mod.example");
    sources.public.did_document_base = Some(&base);
    sources.public.older_keys = &older;
    sources.publish = import::Publish::ReadBack {
        cid: Some("bafyreadback"),
        value: Some(&record),
        read_at: chrono::Utc::now(),
        read_state: "ok",
    };
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    tx.lock_chain_tip().await.unwrap();
    let now = tx.db_now().await.unwrap();
    let done = import::import_in(tx.after_chain_tip().unwrap(), &sources, now)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(done.body["members"].is_null());
    assert_eq!(done.body["published"], true);
    let (handle, stored, uuid): (Option<String>, Option<serde_json::Value>, String) =
        sqlx::query_as(
            "SELECT handle, did_document_base, uuid::text FROM labeler_identity WHERE did = $1",
        )
        .bind(PUBLIC)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(handle.as_deref(), Some("mod.example"));
    assert_eq!(stored, Some(base));
    let keys: Vec<(i32, String, String, Option<String>)> = sqlx::query_as(
        "SELECT k.n, k.file, k.state, k.public_key FROM labeler_key k
         JOIN labeler_identity i ON i.id = k.identity_id WHERE i.did = $1 ORDER BY k.n",
    )
    .bind(PUBLIC)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        keys,
        [
            (
                0,
                "toml".into(),
                "active".into(),
                Some(l.public.key.did_key())
            ),
            (
                1,
                format!("{uuid}-1.key"),
                "deleted".into(),
                Some(older[0].clone())
            ),
            (
                2,
                format!("{uuid}-2.key"),
                "deleted".into(),
                Some(older[1].clone())
            ),
        ]
    );
    let read: Option<String> = sqlx::query_scalar(
        "SELECT p.read_cid FROM labeler_publish p JOIN labeler_identity i ON i.id = p.identity_id
         WHERE i.did = $1 AND p.record_kind = 'service' AND p.read_state = 'ok'",
    )
    .bind(PUBLIC)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(read.as_deref(), Some("bafyreadback"));
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "the caller appends the imported row");

    let repo = SigningKey::from_bytes([0x46; 32]).did_key();
    assert_eq!(
        crate::cli::admin::labeler_account_on(
            &pool,
            PUBLIC,
            "https://pds.example",
            &repo,
            Some("Mod.Example.com")
        )
        .await,
        ExitCode::SUCCESS
    );
    let (pds, key, handle): (Option<String>, Option<String>, Option<String>) =
        sqlx::query_as("SELECT pds_url, repo_key, handle FROM labeler_identity WHERE did = $1")
            .bind(PUBLIC)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (pds.as_deref(), key.as_deref(), handle.as_deref()),
        (
            Some("https://pds.example"),
            Some(repo.as_str()),
            Some("mod.example.com")
        )
    );
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM config_change ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(kinds, ["labeler_account_set", "labeler_handle_set"]);
    assert_eq!(
        crate::cli::admin::labeler_account_on(
            &pool,
            "did:web:nobody.example",
            "https://p.example",
            &repo,
            None
        )
        .await,
        ExitCode::from(64)
    );
    assert_eq!(
        crate::cli::admin::labeler_account_on(&pool, PUBLIC, "http://p.example", &repo, None).await,
        ExitCode::from(65)
    );
    assert!(audit::verify(&pool).await.unwrap().is_clean());
}
