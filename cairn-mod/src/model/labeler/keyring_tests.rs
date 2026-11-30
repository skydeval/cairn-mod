//! The key ring and the unable-to-sign state, as tests.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;

use super::*;
use crate::auth::outbound::ServiceSigner;
use crate::clock::SystemClock;
use crate::db::OrderedTx;
use crate::model::events::{Event, EventType, write_event};
use crate::model::labeler::keys::{NewState, Sidecar, generate, identity_by_did};
use crate::model::labeler::registry::Kind;
use crate::model::labeler::{Registry, keys};
use crate::model::labels::sequencer::Sequencer;
use crate::model::labels::{LabelError, StoredLabel, emit_for_event, sign_label};
use crate::model::subject::Subject;
use crate::testing::labelers::{
    NewIdentity, import_primary, insert_labeler, kryphocron_twin_key, primary_key,
};
use crate::xrpc::hosts::{Target, target};

const PUB: &str = "did:web:mod.example";
const PRIV: &str = "did:web:labels-kryphocron.mod.example";
const L2: &str = "did:web:eu.mod.example";
const AUTHOR: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

fn toml() -> TomlKeys {
    TomlKeys {
        public: Ok(Arc::new(primary_key())),
        kryphocron: Ok(Arc::new(kryphocron_twin_key())),
    }
}

async fn start(pool: &PgPool, dir: Option<&Path>) -> (KeyRing, Vec<PrimaryRefusal>) {
    KeyRing::start(pool, dir.map(Path::to_owned), toml(), [true, true])
        .await
        .unwrap()
}

async fn primary(pool: &PgPool) -> Registry {
    import_primary(
        pool,
        &crate::testing::config_with("postgres://u@h/d", "/k", "").config,
    )
    .await
}

async fn identity(pool: &PgPool, did: &str) -> IdentityRow {
    let mut c = pool.acquire().await.unwrap();
    identity_by_did(&mut c, did).await.unwrap().unwrap()
}

async fn can_sign(pool: &PgPool, did: &str) -> bool {
    sqlx::query_scalar("SELECT can_sign FROM labeler_identity WHERE did = $1")
        .bind(did)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// A takedown of `subject` through the event path, signed by its
/// labeler; rolled back when a label write is refused.
async fn takedown(
    pool: &PgPool,
    labelers: &Labelers,
    subject: Subject,
) -> Result<Vec<StoredLabel>, LabelError> {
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
    let out = emit_for_event(&mut tx, labelers, &ev, &w).await;
    if out.is_ok() {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    out
}

async fn insert_l2(pool: &PgPool, key: Option<&SigningKey>) -> IdentityRow {
    insert_labeler(
        pool,
        "eu",
        Kind::Moderation,
        NewIdentity {
            did: L2,
            origin: "https://eu.mod.example",
            key,
        },
        None,
    )
    .await;
    identity(pool, L2).await
}

/// The primary pair signs labels and outbound
/// service JWTs byte-for-byte as before multiple labelers, with its TOML keys.
#[crate::testing::cairn_test]
async fn the_primary_pair_signs_byte_for_byte_as_before(pool: PgPool) {
    primary(&pool).await;
    let (ring, refusals) = start(&pool, None).await;
    assert!(refusals.is_empty());
    assert_eq!(ring.header(), KeyHeader::default());
    let labelers = ring.primary_labelers(PUB, PRIV);
    assert!(labelers.public.key.same_key(&primary_key()));
    assert!(labelers.kryphocron.key.same_key(&kryphocron_twin_key()));
    for (subject, key) in [
        (Subject::account(AUTHOR).unwrap(), primary_key()),
        (
            Subject::record(&format!(
                "at://{AUTHOR}/tools.kryphocron.feed.postPrivate/3k"
            ))
            .unwrap(),
            kryphocron_twin_key(),
        ),
    ] {
        let stored = takedown(&pool, &labelers, subject).await.unwrap();
        let mut unsigned = stored[0].label.clone();
        unsigned.sig = None;
        let want = sign_label(&key, &unsigned).unwrap();
        assert_eq!(stored[0].label.sig, Some(want));
        let sig: Vec<u8> = sqlx::query_scalar("SELECT sig FROM label WHERE id = $1")
            .bind(stored[0].id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(sig, want.to_vec(), "the stored signature, byte for byte");
    }
    // Outbound: the slot the ring fills signs as the TOML key does (RFC 6979,
    // so the same input gives the same bytes), with the same `iss`.
    let slot = Live::from_arc(labelers.public.key.clone());
    let signer = ServiceSigner::with_slot(PUB, slot, Arc::new(SystemClock));
    let before = ServiceSigner::new(PUB, Arc::new(primary_key()), Arc::new(SystemClock));
    assert_eq!(signer.iss(), before.iss());
    let parsed = crate::auth::jwt::parse(&signer.token("did:web:prism.example", "x.y.z")).unwrap();
    assert_eq!(
        labelers.public.key.sign(&parsed.signing_input),
        primary_key().sign(&parsed.signing_input)
    );
    assert_eq!(
        &parsed.signature[..],
        &primary_key().sign(&parsed.signing_input)[..]
    );
}

/// A swapped key file, one with the wrong mode,
/// or a missing one marks only its identity unable to sign
/// (`LabelerKeyUnavailable`), never refusing the start; the primary keeps
/// signing.
#[crate::testing::cairn_test]
async fn a_bad_key_file_makes_only_its_identity_unable_to_sign(pool: PgPool) {
    primary(&pool).await;
    let dir = crate::testing::key_dir();
    let k2 = SigningKey::generate();
    let l2 = insert_l2(&pool, Some(&k2)).await;
    let path = dir.join(format!("{}-1.key", l2.uuid));
    k2.write_new(&path).unwrap();
    let (ring, refusals) = start(&pool, Some(&dir)).await;
    assert!(refusals.is_empty());
    assert!(ring.signer(L2).unwrap().unwrap().same_key(&k2));
    assert!(can_sign(&pool, L2).await);

    let unable = |why: &'static str| {
        let ring = ring.clone();
        let pool = pool.clone();
        async move {
            ring.reload().await;
            let b = ring.signer(L2).unwrap_err();
            assert_eq!(b.error_name(), "LabelerKeyUnavailable", "{why}");
            assert!(b.why().contains(why), "{}", b.why());
            assert!(!can_sign(&pool, L2).await);
            assert_eq!(ring.header().unable.len(), 1);
            assert_eq!(ring.header().unable[0].0, L2);
            assert!(ring.signer(PUB).unwrap().is_some(), "the primary signs");
        }
    };
    // Swapped: another key in its file.
    std::fs::remove_file(&path).unwrap();
    SigningKey::generate().write_new(&path).unwrap();
    unable("does not hold the stored key").await;
    // The right key, mode 0644.
    std::fs::remove_file(&path).unwrap();
    k2.write_new(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    unable("mode 644").await;
    // Missing.
    std::fs::remove_file(&path).unwrap();
    unable("cannot read").await;
    // A restart over it still starts.
    let (_ring, refusals) = start(&pool, Some(&dir)).await;
    assert!(refusals.is_empty());
    // The right file back: it signs again without a restart.
    k2.write_new(&path).unwrap();
    ring.reload().await;
    assert!(ring.signer(L2).unwrap().is_some());
    assert!(can_sign(&pool, L2).await);
}

/// Every further labeler the ring read is a routing
/// labeler, signing with its key-ring key; one whose key is not loaded is
/// refused by the ring, writing nothing.
#[crate::testing::cairn_test]
async fn further_labelers_route_and_sign_through_the_ring(pool: PgPool) {
    primary(&pool).await;
    let dir = crate::testing::key_dir();
    let k2 = SigningKey::generate();
    let l2 = insert_l2(&pool, Some(&k2)).await;
    k2.write_new(&dir.join(format!("{}-1.key", l2.uuid)))
        .unwrap();
    let (ring, _) = start(&pool, Some(&dir)).await;
    let labelers = ring.primary_labelers(PUB, PRIV);
    let identity = labelers
        .route(l2.labeler_id, &Subject::account(AUTHOR).unwrap())
        .unwrap();
    assert_eq!(identity.did, L2);
    assert!(identity.can_sign().is_ok());
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::account(AUTHOR).unwrap(),
        "did:plc:moderatorzaaaaaaaaaaaaaa",
    );
    ev.labeler_id = l2.labeler_id;
    let mut tx = OrderedTx::begin(&pool).await.unwrap();
    let w = write_event(&mut tx, &ev).await.unwrap();
    let stored = emit_for_event(&mut tx, &labelers, &ev, &w).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(stored[0].label.src, L2);
    let mut unsigned = stored[0].label.clone();
    unsigned.sig = None;
    assert_eq!(
        stored[0].label.sig,
        Some(sign_label(&k2, &unsigned).unwrap())
    );
    // Its file gone: the ring refuses it.
    std::fs::remove_file(dir.join(format!("{}-1.key", l2.uuid))).unwrap();
    ring.reload().await;
    let identity = labelers
        .route(l2.labeler_id, &Subject::account(AUTHOR).unwrap())
        .unwrap();
    assert_eq!(
        identity.can_sign().unwrap_err().error_name(),
        "LabelerKeyUnavailable"
    );
}

/// A file the database does
/// not know blocks its identity (`LabelerKeyMismatch`), refusing its label
/// writes with nothing written; Dismiss lifts it, and it stays lifted after
/// a restart.
#[crate::testing::cairn_test]
async fn a_newer_key_blocks_until_dismissed_and_stays_dismissed(pool: PgPool) {
    primary(&pool).await;
    let public = identity(&pool, PUB).await;
    let dir = crate::testing::key_dir();
    let file = format!("{}-1.key", public.uuid);
    SigningKey::generate().write_new(&dir.join(&file)).unwrap();
    let (ring, refusals) = start(&pool, Some(&dir)).await;
    assert!(refusals.is_empty(), "a block, not a refused start");
    let b = ring.signer(PUB).unwrap_err();
    assert_eq!(b.error_name(), "LabelerKeyMismatch");
    assert!(b.why().contains(&file));
    assert!(
        ring.signer(PRIV).unwrap().is_some(),
        "the twin is not blocked"
    );
    let labelers = ring.primary_labelers(PUB, PRIV);
    let err = takedown(&pool, &labelers, Subject::account(AUTHOR).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, LabelError::Unable { did, blocked } if did == PUB && blocked.error_name() == "LabelerKeyMismatch"),
        "{err:?}"
    );
    assert_eq!(count(&pool, "label").await, 0, "no label written");
    assert_eq!(count(&pool, "moderation_event").await, 0, "nothing written");
    let x = err_xrpc(&err);
    assert_eq!(x.status().as_u16(), 503);
    assert_eq!(x.body().error, "LabelerKeyMismatch");
    assert!(
        !x.body().message.as_deref().unwrap_or("").contains(&file),
        "no file name to the caller"
    );

    keys::dismiss(&pool, &KeyDir::open(Some(&dir)), PUB, &file, "operator")
        .await
        .unwrap();
    ring.reload().await;
    assert!(ring.signer(PUB).unwrap().unwrap().same_key(&primary_key()));
    takedown(&pool, &labelers, Subject::account(AUTHOR).unwrap())
        .await
        .unwrap();
    let (again, _) = start(&pool, Some(&dir)).await;
    assert!(again.signer(PUB).is_ok(), "still dismissed after a restart");
    assert!(dir.join(&file).exists());
}

fn err_xrpc(e: &LabelError) -> crate::error::XrpcError {
    match e {
        LabelError::Unable { did, blocked } => blocked.to_xrpc(did),
        other => panic!("{other:?}"),
    }
}

/// A `generating` orphan (with its file)
/// blocks nothing.
#[crate::testing::cairn_test]
async fn a_generating_orphan_blocks_nothing(pool: PgPool) {
    primary(&pool).await;
    let l2 = insert_l2(&pool, None).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let g = generate(&pool, &d, l2.id, NewState::Active, "operator")
        .await
        .unwrap();
    let orphan = format!("{}-2.key", l2.uuid);
    sqlx::query(
        "INSERT INTO labeler_key (identity_id, n, file, state, created_at)
         VALUES ($1, 2, $2, 'generating', clock_timestamp())",
    )
    .bind(l2.id)
    .bind(&orphan)
    .execute(&pool)
    .await
    .unwrap();
    SigningKey::generate()
        .write_new(&dir.join(&orphan))
        .unwrap();
    let (ring, _) = start(&pool, Some(&dir)).await;
    assert_eq!(ring.signer(L2).unwrap().unwrap().did_key(), g.public_key);
    assert!(ring.header().unable.is_empty());
}

/// A key generated while serving joins the ring on the
/// registry's notification, without a restart.
#[crate::testing::cairn_test]
async fn a_new_key_joins_on_the_registrys_notification(pool: PgPool) {
    let registry = primary(&pool).await;
    let l2 = insert_l2(&pool, None).await;
    let dir = crate::testing::key_dir();
    let (ring, _) = start(&pool, Some(&dir)).await;
    registry.on_reload(ring.hook());
    let _seq = Sequencer::start_with_registry(pool.clone(), &[], registry.clone())
        .await
        .unwrap();
    assert_eq!(
        ring.signer(L2).unwrap_err().error_name(),
        "LabelerKeyUnavailable",
        "no key yet"
    );
    let g = generate(
        &pool,
        &KeyDir::open(Some(&dir)),
        l2.id,
        NewState::Active,
        "operator",
    )
    .await
    .unwrap();
    let mut joined = false;
    for _ in 0..200 {
        if let Ok(Some(k)) = ring.signer(L2)
            && k.did_key() == g.public_key
        {
            joined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(joined, "the new key joined without a restart");
}

/// A primary identity whose active key does not load
/// refuses the start (exit 78 in `cairn serve`) unless a newer key exists,
/// when it starts unable to sign; its outbound key is then held in memory
/// only.
#[crate::testing::cairn_test]
async fn a_primary_without_its_key_refuses_unless_a_newer_key_exists(pool: PgPool) {
    primary(&pool).await;
    let missing = TomlKeys {
        public: Err(KeyFileError::NotConfigured {
            setting: "[service] signing_key_path",
        }),
        kryphocron: Ok(Arc::new(kryphocron_twin_key())),
    };
    let (_, refusals) = KeyRing::start(&pool, None, missing.clone(), [false, true])
        .await
        .unwrap();
    assert_eq!(refusals.len(), 1);
    assert_eq!(
        (refusals[0].did.as_str(), refusals[0].side.as_str()),
        (PUB, "public")
    );
    assert!(refusals[0].why.contains("signing_key_path is not set"));

    let dir = crate::testing::key_dir();
    let uuid = identity(&pool, PUB).await.uuid;
    SigningKey::generate()
        .write_new(&dir.join(format!("{uuid}-1.key")))
        .unwrap();
    let (ring, refusals) = KeyRing::start(&pool, Some(dir), missing, [false, true])
        .await
        .unwrap();
    assert!(refusals.is_empty());
    assert_eq!(
        ring.signer(PUB).unwrap_err().error_name(),
        "LabelerKeyMismatch"
    );
    let labelers = ring.primary_labelers(PUB, PRIV);
    assert!(!labelers.public.key.same_key(&primary_key()));
    assert!(labelers.kryphocron.key.same_key(&kryphocron_twin_key()));
}

/// The `plc` case: a parsed document naming one of the
/// identity's retired or discarded keys blocks its label writes until a
/// document names the active key; a key cairn never had only leaves the
/// banner; a cairn-hosted `did:web` is never blocked by a network fetch.
#[crate::testing::cairn_test]
async fn a_document_naming_a_retired_key_blocks_and_an_unknown_one_does_not(pool: PgPool) {
    primary(&pool).await;
    let plc = "did:plc:eulabelerxxxxxxxxxxxxxxz";
    let active = SigningKey::generate();
    insert_labeler(
        &pool,
        "eu",
        Kind::Moderation,
        NewIdentity {
            did: plc,
            origin: "https://eu.mod.example",
            key: Some(&active),
        },
        None,
    )
    .await;
    let l2 = identity(&pool, plc).await;
    assert_eq!(l2.doc_mode, "plc");
    let dir = crate::testing::key_dir();
    active
        .write_new(&dir.join(format!("{}-1.key", l2.uuid)))
        .unwrap();
    // `n = 1` is active (the test helper's row); a retired and a discarded
    // key as rows only (their files play no part).
    let (retired, discarded, unknown) = (
        SigningKey::generate(),
        SigningKey::generate(),
        SigningKey::generate(),
    );
    for (n, k, state) in [(2, &retired, "retired"), (3, &discarded, "discarded")] {
        sqlx::query(
            "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at)
             VALUES ($1, $2, $3, $4, $5, clock_timestamp())",
        )
        .bind(l2.id)
        .bind(n)
        .bind(format!("{}-{n}.key", l2.uuid))
        .bind(k.did_key())
        .bind(state)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (ring, _) = start(&pool, Some(&dir)).await;
    assert!(ring.signer(plc).unwrap().is_some());

    ring.observe_document(plc, Some(&unknown.public_multibase()))
        .await;
    assert!(ring.signer(plc).is_ok(), "an unknown key is a banner only");
    assert!(!ring.any_rotated_away());

    ring.observe_document(plc, Some(&retired.public_multibase()))
        .await;
    let b = ring.signer(plc).unwrap_err();
    assert_eq!(b.error_name(), "LabelerKeyMismatch");
    assert!(b.why().contains(&retired.did_key()));
    assert!(ring.any_rotated_away(), "re-checked every minute");
    ring.observe_document(plc, None).await;
    ring.observe_document(plc, Some(&unknown.public_multibase()))
        .await;
    assert!(ring.signer(plc).is_err(), "only the active key lifts it");
    ring.observe_document(plc, Some(&active.public_multibase()))
        .await;
    assert!(ring.signer(plc).is_ok());
    assert!(!ring.any_rotated_away());

    ring.observe_document(plc, Some(&discarded.public_multibase()))
        .await;
    assert_eq!(
        ring.signer(plc).unwrap_err().error_name(),
        "LabelerKeyMismatch"
    );

    // The primary is cairn-hosted: a fetched document naming its retired
    // key blocks nothing.
    let public = identity(&pool, PUB).await;
    let old = SigningKey::generate();
    sqlx::query(
        "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at)
         VALUES ($1, 7, $2, $3, 'retired', clock_timestamp())",
    )
    .bind(public.id)
    .bind(format!("{}-7.key", public.uuid))
    .bind(old.did_key())
    .execute(&pool)
    .await
    .unwrap();
    ring.observe_document(PUB, Some(&old.public_multibase()))
        .await;
    assert!(ring.signer(PUB).is_ok());
}

/// A sidecar whose DID and uuid the
/// database does not know makes its host lost (`404`) and the header names
/// it; a forgotten one stays lost without the header line; a known host
/// always wins.
#[crate::testing::cairn_test]
async fn a_sidecar_the_database_does_not_know_makes_its_host_lost(pool: PgPool) {
    let registry = primary(&pool).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let side = |uuid: &str, did: &str, host: &str, forgotten: bool| Sidecar {
        uuid: uuid.to_owned(),
        did: did.to_owned(),
        host: host.to_owned(),
        keys: Vec::new(),
        forgotten,
    };
    d.write_sidecar(&side(
        "11111111-1111-4111-8111-111111111111",
        "did:web:gone.example",
        "gone.example",
        false,
    ))
    .unwrap();
    d.write_sidecar(&side(
        "22222222-2222-4222-8222-222222222222",
        "did:web:forgotten.example",
        "forgotten.example",
        true,
    ))
    .unwrap();
    // An unknown DID claiming the primary's host.
    d.write_sidecar(&side(
        "33333333-3333-4333-8333-333333333333",
        "did:web:squatter.example",
        "mod.example",
        false,
    ))
    .unwrap();
    // The primary's own sidecar is not lost.
    keys::write_missing_sidecars(&pool, &d).await.unwrap();
    let (ring, _) = start(&pool, Some(&dir)).await;
    let lost = ring.lost_hosts().get();
    assert!(!lost.key_dir_unreadable);
    let hosts: Vec<&str> = lost.hosts.keys().map(String::as_str).collect();
    assert_eq!(hosts, ["forgotten.example", "gone.example", "mod.example"]);
    let header = ring.header();
    let named: Vec<&str> = header.lost.iter().map(|(d, _)| d.as_str()).collect();
    assert_eq!(named, ["did:web:gone.example", "did:web:squatter.example"]);
    let labelers = registry.labelers();
    assert_eq!(target(&labelers, &lost, Some("gone.example")), Target::Lost);
    assert_eq!(
        target(&labelers, &lost, Some("forgotten.example")),
        Target::Lost
    );
    assert!(
        matches!(
            target(&labelers, &lost, Some("mod.example")),
            Target::Identity { .. }
        ),
        "the primary's origin is never lost"
    );
    assert_eq!(
        target(&labelers, &lost, Some("other.example")),
        Target::Primary
    );
}

/// A `key_dir` that cannot be read at all, or an
/// unset one once the database lists a generated key, closes unknown hosts
/// and leaves the identities whose keys live there unable to sign; a
/// read-only one is read and named in the header.
#[crate::testing::cairn_test]
async fn a_key_dir_that_cannot_be_read_closes_unknown_hosts(pool: PgPool) {
    primary(&pool).await;
    let missing = crate::testing::temp_path("absent-key-dir");
    let (ring, refusals) = start(&pool, Some(&missing)).await;
    assert!(
        refusals.is_empty(),
        "the primary's TOML keys need no key_dir"
    );
    assert!(ring.lost_hosts().get().key_dir_unreadable);
    assert!(ring.header().dir_unreadable.is_some());
    assert!(ring.signer(PUB).unwrap().is_some());

    let (ring, _) = start(&pool, None).await;
    assert!(
        !ring.lost_hosts().get().key_dir_unreadable,
        "no keys to lose"
    );

    let k2 = SigningKey::generate();
    insert_l2(&pool, Some(&k2)).await;
    let (ring, _) = start(&pool, None).await;
    assert!(ring.lost_hosts().get().key_dir_unreadable);
    assert_eq!(
        ring.signer(L2).unwrap_err().error_name(),
        "LabelerKeyUnavailable"
    );
    assert!(ring.signer(PUB).is_ok());

    let dir = crate::testing::key_dir();
    k2.write_new(&dir.join(format!("{}-1.key", identity(&pool, L2).await.uuid)))
        .unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let (ring, _) = start(&pool, Some(&dir)).await;
    assert!(
        ring.signer(L2).unwrap().is_some(),
        "keys it can read keep working"
    );
    assert!(ring.header().dir_unusable.is_some());
    assert!(!ring.lost_hosts().get().key_dir_unreadable);
}

/// Once the primary's active key is a `key_dir` file, its TOML path is
/// not read: a missing TOML key does not matter.
#[crate::testing::cairn_test]
async fn after_a_rotation_the_toml_key_is_not_read(pool: PgPool) {
    primary(&pool).await;
    let public = identity(&pool, PUB).await;
    let dir = crate::testing::key_dir();
    let rotated = SigningKey::generate();
    let file = format!("{}-1.key", public.uuid);
    rotated.write_new(&dir.join(&file)).unwrap();
    // The rotation's end state, as the switch to the new key leaves it.
    sqlx::query("UPDATE labeler_key SET state = 'retired' WHERE identity_id = $1")
        .bind(public.id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO labeler_key (identity_id, n, file, public_key, state, created_at, activated_at)
         VALUES ($1, 1, $2, $3, 'active', clock_timestamp(), clock_timestamp())",
    )
    .bind(public.id)
    .bind(&file)
    .bind(rotated.did_key())
    .execute(&pool)
    .await
    .unwrap();
    let missing = TomlKeys {
        public: Err(KeyFileError::NotConfigured {
            setting: "[service] signing_key_path",
        }),
        kryphocron: Ok(Arc::new(kryphocron_twin_key())),
    };
    let (ring, refusals) = KeyRing::start(&pool, Some(dir), missing, [false, true])
        .await
        .unwrap();
    assert!(refusals.is_empty());
    assert!(ring.signer(PUB).unwrap().unwrap().same_key(&rotated));
    assert!(
        ring.primary_labelers(PUB, PRIV)
            .public
            .key
            .same_key(&rotated),
        "outbound tokens are signed with the active key"
    );
}
