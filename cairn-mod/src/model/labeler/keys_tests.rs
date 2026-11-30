//! The key directory, sidecars, generation and the operator's remedies.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use sqlx::PgPool;

use super::*;
use crate::model::labeler::registry::Kind;
use crate::testing::labelers::{NewIdentity, import_primary, insert_labeler};

const UUID: &str = "0f8e5c2a-1b3d-4e6f-8a9b-0c1d2e3f4a5b";
const PUB: &str = "did:web:mod.example";
const L2: &str = "did:web:eu.mod.example";

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn name(n: i32) -> KeyFileName {
    KeyFileName {
        uuid: UUID.to_owned(),
        n,
    }
}

fn row(n: i32, file: &str, state: &str) -> KeyRow {
    KeyRow {
        id: i64::from(n) + 100,
        identity_id: 1,
        n,
        file: file.to_owned(),
        public_key: (state != "generating").then(|| format!("did:key:z{n}")),
        state: state.to_owned(),
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn key_file_names_are_exactly_the_pattern() {
    let ok = KeyFileName::parse(&format!("{UUID}-3.key")).unwrap();
    assert_eq!(ok, name(3));
    assert_eq!(ok.file(), format!("{UUID}-3.key"));
    assert_eq!(KeyFileName::parse(&format!("{UUID}-12.key")).unwrap().n, 12);
    for bad in [
        format!("{UUID}-0.key"),
        format!("{UUID}-03.key"),
        format!("{UUID}-.key"),
        format!("{UUID}-3.KEY"),
        format!("{UUID}-3.key.tmp"),
        format!("{UUID}-3"),
        format!("../{UUID}-3.key"),
        format!("x/{UUID}-3.key"),
        format!("{}-3.key", UUID.to_uppercase()),
        format!("x{UUID}-3.key"),
        format!("{UUID}-99999999999.key"),
        "toml".to_owned(),
        String::new(),
    ] {
        assert!(KeyFileName::parse(&bad).is_none(), "{bad}");
    }
    // `key_path` never names anything else, even a readable directory's.
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    assert_eq!(d.key_path(&name(1).file()), Some(dir.join(name(1).file())));
    assert_eq!(d.key_path("../label.key"), None);
    assert_eq!(d.key_path("toml"), None);
}

/// A directory owned by the effective UID with mode 0700 is used;
/// any other mode is read but never written; a missing path or a file is
/// unreadable.
#[test]
fn the_key_directory_must_be_ours_and_0700() {
    assert_eq!(KeyDir::open(None).access(), &Access::Unset);
    let missing = crate::testing::temp_path("absent-dir");
    assert!(matches!(
        KeyDir::open(Some(&missing)).access(),
        Access::Unreadable(_)
    ));
    let file = crate::testing::key_file();
    assert!(matches!(
        KeyDir::open(Some(&file)).access(),
        Access::Unreadable(why) if why.contains("not a directory")
    ));
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    assert_eq!(d.access(), &Access::Usable);
    assert!(d.readable() && d.writable());
    for loose in [0o755, 0o750, 0o711] {
        chmod(&dir, loose);
        let d = KeyDir::open(Some(&dir));
        assert!(
            matches!(d.access(), Access::ReadOnly(why) if why.contains(&format!("{loose:o}"))),
            "{loose:o}: {:?}",
            d.access()
        );
        assert!(d.readable() && !d.writable());
        assert!(
            d.write_sidecar(&sidecar(UUID, L2, "eu.mod.example"))
                .is_err()
        );
        assert!(d.remove_identity(UUID).is_err());
    }
    assert!(names(&dir).is_empty(), "nothing written while read only");
}

fn sidecar(uuid: &str, did: &str, host: &str) -> Sidecar {
    Sidecar {
        uuid: uuid.to_owned(),
        did: did.to_owned(),
        host: host.to_owned(),
        keys: vec![SidecarKey {
            n: 1,
            file: format!("{uuid}-1.key"),
            public_key: Some("did:key:zOne".into()),
            state: "retired".into(),
        }],
        forgotten: false,
    }
}

/// A file no row of the identity names, above
/// every row's `n`; a `generating` orphan's or a `dismissed` file's name
/// never counts, nor another identity's file.
#[test]
fn a_newer_key_is_a_file_no_row_names_above_every_row() {
    let other = KeyFileName {
        uuid: "11111111-2222-4333-8444-555555555555".into(),
        n: 9,
    };
    let files = vec![name(1), name(2), name(3), other];
    let all: Vec<String> = [1, 2, 3].map(|n| name(n).file()).to_vec();
    assert_eq!(newer_files(UUID, &[], &files), all, "no row: every file");
    let toml = row(0, TOML_MARKER, "active");
    assert_eq!(newer_files(UUID, std::slice::from_ref(&toml), &files), all);
    let named = [
        toml,
        row(1, &name(1).file(), "retired"),
        row(2, &name(2).file(), "generating"),
        row(3, &name(3).file(), "dismissed"),
    ];
    assert!(newer_files(UUID, &named, &files).is_empty());
    let top = [row(3, &name(3).file(), "active")];
    assert!(
        newer_files(UUID, &top, &[name(1), name(3)]).is_empty(),
        "below the top row"
    );
    assert_eq!(newer_files(UUID, &top, &[name(4)]), [name(4).file()]);
}

/// A sidecar is written whole (a temporary file renamed), mode 0600,
/// and an update keeps the entries of keys the database does not know.
#[test]
fn a_sidecar_is_written_whole_and_keeps_unknown_keys() {
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let s = sidecar(UUID, L2, "eu.mod.example");
    d.write_sidecar(&s).unwrap();
    let path = dir.join(format!("{UUID}{SIDECAR_SUFFIX}"));
    assert_eq!(mode(&path), 0o600);
    assert_eq!(d.read_sidecar(UUID).unwrap(), Some(s.clone()));
    assert_eq!(d.sidecars().unwrap(), std::slice::from_ref(&s));
    let mut forgotten = s.clone();
    forgotten.forgotten = true;
    d.write_sidecar(&forgotten).unwrap();
    assert_eq!(
        names(&dir),
        [format!("{UUID}{SIDECAR_SUFFIX}")],
        "no temporary file left"
    );
    assert!(d.read_sidecar(UUID).unwrap().unwrap().forgotten);

    let identity = IdentityRow {
        id: 1,
        uuid: UUID.into(),
        labeler_id: 2,
        side: crate::model::labeler::registry::Side::Public,
        did: L2.into(),
        host: "eu.mod.example".into(),
        doc_mode: "cairn_web".into(),
    };
    let m = merged_sidecar(
        Some(s),
        &identity,
        &[
            row(0, TOML_MARKER, "retired"),
            row(2, &name(2).file(), "active"),
        ],
    );
    let files: Vec<(&str, &str)> = m
        .keys
        .iter()
        .map(|k| (k.file.as_str(), k.state.as_str()))
        .collect();
    let (one, two) = (name(1).file(), name(2).file());
    assert_eq!(
        files,
        [(one.as_str(), "retired"), (two.as_str(), "active")],
        "the unknown key kept, the row's key added, never the TOML key"
    );
    assert!(!m.forgotten);
    // A deleted draft: its key files, then its sidecar.
    SigningKey::generate().write_new(&dir.join(&one)).unwrap();
    d.write_sidecar(&m).unwrap();
    d.remove_identity(UUID).unwrap();
    assert!(names(&dir).is_empty());
}

async fn setup(pool: &PgPool) -> IdentityRow {
    import_primary(
        pool,
        &crate::testing::config_with("postgres://u@h/d", "/k", "").config,
    )
    .await;
    insert_labeler(
        pool,
        "eu",
        Kind::Moderation,
        NewIdentity {
            did: L2,
            origin: "https://eu.mod.example",
            key: None,
        },
        None,
    )
    .await;
    let mut c = pool.acquire().await.unwrap();
    identity_by_did(&mut c, L2).await.unwrap().unwrap()
}

async fn rows_of(pool: &PgPool, identity: i64) -> Vec<KeyRow> {
    let mut c = pool.acquire().await.unwrap();
    key_rows(&mut c, identity).await.unwrap()
}

async fn changes(pool: &PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM config_change WHERE kind = $1")
        .bind(kind)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Generation: the row is reserved, the
/// file written 0600 and read back, the sidecar updated, then the public
/// key committed; the sidecar holds no secret.
#[crate::testing::cairn_test]
async fn generation_reserves_writes_reads_back_then_commits(pool: PgPool) {
    let id = setup(&pool).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let g = generate(&pool, &d, id.id, NewState::Active, "operator")
        .await
        .unwrap();
    assert_eq!((g.n, g.file.clone()), (1, format!("{}-1.key", id.uuid)));
    let path = dir.join(&g.file);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(SigningKey::load(&path).unwrap().did_key(), g.public_key);
    let rows = rows_of(&pool, id.id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, "active");
    assert_eq!(rows[0].public_key.as_deref(), Some(g.public_key.as_str()));
    let s = d.read_sidecar(&id.uuid).unwrap().unwrap();
    assert_eq!((s.did.as_str(), s.host.as_str()), (L2, "eu.mod.example"));
    assert_eq!(s.state_of(&g.file), Some("active"));
    let secret = std::fs::read_to_string(&path).unwrap();
    let sidecar_text =
        std::fs::read_to_string(dir.join(format!("{}{SIDECAR_SUFFIX}", id.uuid))).unwrap();
    assert!(
        !sidecar_text.contains(secret.trim()),
        "no secret in a sidecar"
    );
    assert_eq!(changes(&pool, "key_generated").await, 1);

    // A second active key is refused and reserves nothing.
    assert!(matches!(
        generate(&pool, &d, id.id, NewState::Active, "operator").await,
        Err(KeyError::Refused(_))
    ));
    assert_eq!(rows_of(&pool, id.id).await.len(), 1);
    // A pending one takes the next number, and is a different key.
    let p = generate(&pool, &d, id.id, NewState::Pending, "operator")
        .await
        .unwrap();
    assert_eq!(p.n, 2);
    assert_ne!(p.public_key, g.public_key);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
}

/// A file above every row (a newer key from before a restore) is never
/// overwritten: generation numbers past it.
#[crate::testing::cairn_test]
async fn generation_numbers_past_a_newer_file(pool: PgPool) {
    let id = setup(&pool).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let newer = SigningKey::generate();
    newer
        .write_new(&dir.join(format!("{}-4.key", id.uuid)))
        .unwrap();
    let g = generate(&pool, &d, id.id, NewState::Pending, "operator")
        .await
        .unwrap();
    assert_eq!(g.n, 5);
    let still = SigningKey::load(&dir.join(format!("{}-4.key", id.uuid))).unwrap();
    assert!(still.same_key(&newer));
}

/// No generation while `key_dir` is unset or not usable; nothing is
/// written anywhere.
#[crate::testing::cairn_test]
async fn an_unusable_key_dir_generates_nothing(pool: PgPool) {
    let id = setup(&pool).await;
    let dir = crate::testing::key_dir();
    chmod(&dir, 0o755);
    for d in [KeyDir::open(Some(&dir)), KeyDir::open(None)] {
        assert!(matches!(
            generate(&pool, &d, id.id, NewState::Active, "operator").await,
            Err(KeyError::DirUnusable(_))
        ));
    }
    assert!(rows_of(&pool, id.id).await.is_empty());
    assert!(names(&dir).is_empty());
}

/// A generation killed between its row and its commit
/// leaves a `generating` orphan that is never "a newer key"; the next
/// generation takes a fresh number; the orphan's file goes before its row.
#[crate::testing::cairn_test]
async fn an_orphan_blocks_nothing_and_its_file_goes_first(pool: PgPool) {
    let id = setup(&pool).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let orphan = reserve(&pool, &d, &id, NewState::Active).await.unwrap();
    SigningKey::generate()
        .write_new(&dir.join(&orphan.file))
        .unwrap();
    let rows = rows_of(&pool, id.id).await;
    assert_eq!(rows[0].state, "generating");
    assert!(newer_files(&id.uuid, &rows, &d.key_files().unwrap()).is_empty());
    let g = generate(&pool, &d, id.id, NewState::Active, "operator")
        .await
        .unwrap();
    assert_eq!(g.n, 2);
    assert!(matches!(
        delete_orphan(&pool, &d, g.key_id).await,
        Err(KeyError::Refused(_))
    ));
    delete_orphan(&pool, &d, orphan.id).await.unwrap();
    assert!(!dir.join(&orphan.file).exists());
    let rows = rows_of(&pool, id.id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, g.key_id);
}

async fn uuid_of(pool: &PgPool, did: &str) -> String {
    let mut c = pool.acquire().await.unwrap();
    identity_by_did(&mut c, did).await.unwrap().unwrap().uuid
}

/// Adopt makes a newer file the active key, retiring
/// the old one and discarding a pending one, in one audited transaction;
/// again is a no-op.
#[crate::testing::cairn_test]
async fn adopt_makes_a_newer_file_active(pool: PgPool) {
    setup(&pool).await;
    let uuid = uuid_of(&pool, PUB).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let file = format!("{uuid}-1.key");
    let rotated = SigningKey::generate();
    rotated.write_new(&dir.join(&file)).unwrap();
    let mut s = sidecar(&uuid, PUB, "mod.example");
    s.keys[0].public_key = Some(rotated.did_key());
    s.keys[0].state = "active".into();
    d.write_sidecar(&s).unwrap();
    sqlx::query(
        "UPDATE labeler_identity SET rotation_held_since = clock_timestamp() WHERE did = $1",
    )
    .bind(PUB)
    .execute(&pool)
    .await
    .unwrap();

    let plan = plan_adopt(&pool, &d, PUB, &file).await.unwrap();
    assert_eq!(plan.warning, None, "the sidecar records it as active");
    assert!(plan.reuse.is_none() && !plan.already_active);
    let done = adopt(&pool, &d, &plan, "operator").await.unwrap();
    assert_eq!(done.retired, [TOML_MARKER]);
    let mut c = pool.acquire().await.unwrap();
    let public = identity_by_did(&mut c, PUB).await.unwrap().unwrap();
    let rows = rows_of(&pool, public.id).await;
    let states: Vec<(i32, &str)> = rows.iter().map(|r| (r.n, r.state.as_str())).collect();
    assert_eq!(states, [(0, "retired"), (1, "active")]);
    assert_eq!(
        rows[1].public_key.as_deref(),
        Some(rotated.did_key().as_str())
    );
    let held: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT rotation_held_since FROM labeler_identity WHERE did = $1")
            .bind(PUB)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(held, None, "a stale hold is cleared");
    assert_eq!(changes(&pool, "key_adopted").await, 1);
    assert!(crate::db::audit::verify(&pool).await.unwrap().is_clean());
    assert!(
        plan_adopt(&pool, &d, PUB, &file)
            .await
            .unwrap()
            .already_active
    );
    assert_eq!(
        d.read_sidecar(&uuid).unwrap().unwrap().state_of(&file),
        Some("active")
    );
}

/// Adopt asks to confirm when the sidecar does not record the file as
/// last active, and refuses a file that is not the identity's, or does not
/// load under the file rules; nothing is written by a refusal.
#[crate::testing::cairn_test]
async fn adopt_warns_and_refuses_as_it_should(pool: PgPool) {
    let id = setup(&pool).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let file = format!("{}-1.key", id.uuid);
    SigningKey::generate().write_new(&dir.join(&file)).unwrap();
    let plan = plan_adopt(&pool, &d, L2, &file).await.unwrap();
    assert!(plan.warning.unwrap().contains("unknown"), "no sidecar");
    let mut s = sidecar(&id.uuid, L2, "eu.mod.example");
    s.keys[0].state = "pending".into();
    d.write_sidecar(&s).unwrap();
    let plan = plan_adopt(&pool, &d, L2, &file).await.unwrap();
    assert!(plan.warning.unwrap().contains("pending"));
    // Another identity's file, a name not of the pattern, an unknown DID.
    assert!(matches!(
        plan_adopt(&pool, &d, PUB, &file).await,
        Err(KeyError::Refused(_))
    ));
    assert!(matches!(
        plan_adopt(&pool, &d, L2, "label.key").await,
        Err(KeyError::Refused(_))
    ));
    assert!(matches!(
        plan_adopt(&pool, &d, "did:web:nobody.example", &file).await,
        Err(KeyError::NoIdentity(_))
    ));
    // The file rules: mode 0644 is refused.
    chmod(&dir.join(&file), 0o644);
    assert!(matches!(
        plan_adopt(&pool, &d, L2, &file).await,
        Err(KeyError::KeyFile(KeyFileError::Mode { .. }))
    ));
    assert!(rows_of(&pool, id.id).await.is_empty());
}

/// Dismiss writes a `dismissed` row (and an audit row),
/// keeps the file, and the file is then no newer key; Adopt can reuse the
/// dismissed row.
#[crate::testing::cairn_test]
async fn dismiss_records_the_file_and_adopt_reuses_the_row(pool: PgPool) {
    let id = setup(&pool).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let file = format!("{}-1.key", id.uuid);
    let key = SigningKey::generate();
    key.write_new(&dir.join(&file)).unwrap();
    dismiss(&pool, &d, L2, &file, "operator").await.unwrap();
    let rows = rows_of(&pool, id.id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, "dismissed");
    assert_eq!(rows[0].public_key.as_deref(), Some(key.did_key().as_str()));
    assert!(dir.join(&file).exists(), "the file is kept");
    assert!(newer_files(&id.uuid, &rows, &d.key_files().unwrap()).is_empty());
    assert!(matches!(
        dismiss(&pool, &d, L2, &file, "operator").await,
        Err(KeyError::Refused(_))
    ));
    assert_eq!(changes(&pool, "key_dismissed").await, 1);
    let plan = plan_adopt(&pool, &d, L2, &file).await.unwrap();
    assert_eq!(plan.reuse.as_ref().map(|r| r.id), Some(rows[0].id));
    adopt(&pool, &d, &plan, "operator").await.unwrap();
    let after = rows_of(&pool, id.id).await;
    assert_eq!(after.len(), 1, "the row is reused, not a second one");
    assert_eq!(
        (after[0].id, after[0].state.as_str()),
        (rows[0].id, "active")
    );
}

/// Forget marks a lost identity's sidecar; a DID the
/// database knows, or one no sidecar names, is refused.
#[crate::testing::cairn_test]
async fn forget_marks_only_a_lost_sidecar(pool: PgPool) {
    setup(&pool).await;
    let dir = crate::testing::key_dir();
    let d = KeyDir::open(Some(&dir));
    let gone = sidecar(UUID, "did:web:gone.example", "gone.example");
    d.write_sidecar(&gone).unwrap();
    let s = forget(&pool, &d, "did:web:gone.example").await.unwrap();
    assert!(s.forgotten);
    assert!(d.read_sidecar(UUID).unwrap().unwrap().forgotten);
    assert!(matches!(
        forget(&pool, &d, L2).await,
        Err(KeyError::Refused(_))
    ));
    assert!(matches!(
        forget(&pool, &d, "did:web:never.example").await,
        Err(KeyError::Refused(_))
    ));
}

/// The import reuses a sidecar's uuid by DID, writes
/// the TOML key when it loaded, and falls back to no key row only when the
/// sidecar's uuid has a key file; otherwise the start refuses (`None`).
#[test]
fn the_import_plans_each_key_from_the_sidecars() {
    use crate::model::labeler::import::{KeyPlan, plan_keys};
    let s = sidecar(UUID, PUB, "mod.example");
    let plan =
        |loaded, files: &[KeyFileName]| plan_keys(PUB, loaded, std::slice::from_ref(&s), files);
    assert_eq!(
        plan(true, &[]),
        Some(KeyPlan {
            uuid: Some(UUID.into()),
            write_key: true
        })
    );
    assert_eq!(plan(false, &[]), None, "no newer key file: exit 78");
    assert_eq!(
        plan(false, &[name(1)]),
        Some(KeyPlan {
            uuid: Some(UUID.into()),
            write_key: false
        })
    );
    assert_eq!(
        plan_keys(L2, true, std::slice::from_ref(&s), &[name(1)]),
        Some(KeyPlan {
            uuid: None,
            write_key: true
        }),
        "another DID's sidecar is not reused"
    );
    assert_eq!(
        plan_keys(L2, false, std::slice::from_ref(&s), &[name(1)]),
        None
    );
}

/// Every identity without a sidecar gets one; one that exists is not
/// rewritten; nothing is written to a read-only directory.
#[crate::testing::cairn_test]
async fn missing_sidecars_are_written_for_every_identity(pool: PgPool) {
    let id = setup(&pool).await;
    let dir = crate::testing::key_dir();
    chmod(&dir, 0o750);
    assert_eq!(
        write_missing_sidecars(&pool, &KeyDir::open(Some(&dir)))
            .await
            .unwrap(),
        0
    );
    chmod(&dir, 0o700);
    let d = KeyDir::open(Some(&dir));
    assert_eq!(write_missing_sidecars(&pool, &d).await.unwrap(), 3);
    let s = d.read_sidecar(&id.uuid).unwrap().unwrap();
    assert_eq!(s.did, L2);
    assert!(s.keys.is_empty());
    let public = d.read_sidecar(&uuid_of(&pool, PUB).await).unwrap().unwrap();
    assert!(public.keys.is_empty(), "the TOML key is never listed");
    assert_eq!(write_missing_sidecars(&pool, &d).await.unwrap(), 0);
}

/// An identity's side is `public` or `kryphocron`; any other stored value
/// fails to decode instead of reading as the public identity.
#[test]
fn an_unknown_side_fails_to_decode() {
    assert_eq!(Side::parse("public"), Some(Side::Public));
    assert_eq!(Side::parse("kryphocron"), Some(Side::Kryphocron));
    for s in ["", "Public", "KRYPHOCRON", "twin", "hidden", "public "] {
        assert_eq!(Side::parse(s), None, "{s:?}");
    }
    let row = |side: &str| {
        identity_of((
            1,
            UUID.into(),
            2,
            side.into(),
            L2.into(),
            "eu.mod.example".into(),
            "cairn_web".into(),
        ))
    };
    assert_eq!(row("kryphocron").unwrap().side, Side::Kryphocron);
    assert!(matches!(row("other"), Err(sqlx::Error::Decode(_))));
}
