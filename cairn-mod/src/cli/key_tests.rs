//! `cairn admin key …` against a real database and key directory
//!.

use sqlx::PgPool;

use super::*;
use crate::auth::key::SigningKey;
use crate::model::labeler::keys::{Sidecar, SidecarKey, identity_by_did};
use crate::testing::labelers::import_primary;

const PUB: &str = "did:web:mod.example";

async fn setup(pool: &PgPool) -> (Loaded, std::path::PathBuf, String) {
    let dir = crate::testing::key_dir();
    let url = crate::testing::db_url(pool).await;
    let loaded = crate::testing::config_with(
        &url,
        "/k",
        &format!("[labelers]\nkey_dir = \"{}\"", dir.display()),
    );
    import_primary(pool, &loaded.config).await;
    let mut c = pool.acquire().await.unwrap();
    let uuid = identity_by_did(&mut c, PUB).await.unwrap().unwrap().uuid;
    (loaded, dir, uuid)
}

async fn states(pool: &PgPool) -> Vec<(i32, String)> {
    sqlx::query_as(
        "SELECT k.n, k.state FROM labeler_key k JOIN labeler_identity i ON i.id = k.identity_id
         WHERE i.did = $1 ORDER BY k.n",
    )
    .bind(PUB)
    .fetch_all(pool)
    .await
    .unwrap()
}

fn sidecar(uuid: &str, file: &str, key: &SigningKey, state: &str) -> Sidecar {
    Sidecar {
        uuid: uuid.to_owned(),
        did: PUB.to_owned(),
        host: "mod.example".to_owned(),
        keys: vec![SidecarKey {
            n: 1,
            file: file.to_owned(),
            public_key: Some(key.did_key()),
            state: state.to_owned(),
        }],
        forgotten: false,
    }
}

/// Adopt asks for `--yes` when the sidecar does not record the file as
/// last active, and writes nothing until it is given; a path outside
/// `key_dir` is refused; `list` runs.
#[crate::testing::cairn_test]
async fn adopt_asks_to_confirm_then_adopts(pool: PgPool) {
    let (loaded, dir, uuid) = setup(&pool).await;
    let file = format!("{uuid}-1.key");
    let key = SigningKey::generate();
    key.write_new(&dir.join(&file)).unwrap();
    KeyDir::open(Some(&dir))
        .write_sidecar(&sidecar(&uuid, &file, &key, "pending"))
        .unwrap();
    let adopt = |file: String, yes: bool| KeyCommand::Adopt {
        did: PUB.to_owned(),
        file,
        yes,
    };
    assert_eq!(
        run_loaded(&loaded, KeyCommand::List { identity: None }).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_loaded(&loaded, adopt(file.clone(), false)).await,
        ExitCode::from(KEY_REFUSED)
    );
    assert_eq!(
        states(&pool).await,
        [(0, "active".to_owned())],
        "nothing written"
    );
    let elsewhere = crate::testing::temp_path(&file);
    assert_eq!(
        run_loaded(&loaded, adopt(elsewhere.display().to_string(), true)).await,
        ExitCode::from(KEY_REFUSED)
    );
    let path = dir.join(&file).display().to_string();
    assert_eq!(
        run_loaded(&loaded, adopt(path, true)).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        states(&pool).await,
        [(0, "retired".to_owned()), (1, "active".to_owned())]
    );
    assert_eq!(
        run_loaded(&loaded, adopt(file, false)).await,
        ExitCode::SUCCESS,
        "already active: nothing to do"
    );
    assert_eq!(
        run_loaded(
            &loaded,
            KeyCommand::List {
                identity: Some("did:web:nobody.example".into())
            }
        )
        .await,
        ExitCode::from(crate::cli::admin::BAD_ARGUMENT)
    );
}

/// Dismiss once (then refused), and forget a lost identity but never a
/// known one.
#[crate::testing::cairn_test]
async fn dismiss_and_forget(pool: PgPool) {
    let (loaded, dir, uuid) = setup(&pool).await;
    let file = format!("{uuid}-1.key");
    SigningKey::generate().write_new(&dir.join(&file)).unwrap();
    let dismiss = || KeyCommand::Dismiss {
        did: PUB.to_owned(),
        file: file.clone(),
    };
    assert_eq!(run_loaded(&loaded, dismiss()).await, ExitCode::SUCCESS);
    assert_eq!(
        states(&pool).await,
        [(0, "active".to_owned()), (1, "dismissed".to_owned())]
    );
    assert_eq!(
        run_loaded(&loaded, dismiss()).await,
        ExitCode::from(KEY_REFUSED)
    );
    let gone = Sidecar {
        uuid: "44444444-4444-4444-8444-444444444444".into(),
        did: "did:web:gone.example".into(),
        host: "gone.example".into(),
        keys: Vec::new(),
        forgotten: false,
    };
    let d = KeyDir::open(Some(&dir));
    d.write_sidecar(&gone).unwrap();
    let forget = |did: &str| KeyCommand::Forget {
        did: did.to_owned(),
    };
    assert_eq!(
        run_loaded(&loaded, forget(PUB)).await,
        ExitCode::from(KEY_REFUSED)
    );
    assert_eq!(
        run_loaded(&loaded, forget("did:web:gone.example")).await,
        ExitCode::SUCCESS
    );
    assert!(d.read_sidecar(&gone.uuid).unwrap().unwrap().forgotten);
}
