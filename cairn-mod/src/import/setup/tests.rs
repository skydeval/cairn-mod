use std::os::unix::fs::MetadataExt as _;

use serde_json::json;
use url::Url;

use super::*;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::import::generate::tests::base;
use crate::import::marker::{MARKER_NAME, Marker};
use crate::testing::{Reply, StubServer};

const TARGET: &str = "postgres://cairn@db/cairn";
const OWNER: &str = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";

/// A stub answering the owner's document; the service DID's document is
/// left unscripted, so it is built.
pub(crate) async fn net() -> (StubServer, Net) {
    let stub = StubServer::start().await;
    let b = Url::parse(&stub.url()).unwrap();
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    stub.script(
        "GET",
        &format!("/{OWNER}"),
        [Reply::json(200, &json!({"id": OWNER}))],
    );
    let net = Net {
        dids: DidResolver::with(
            http.clone(),
            b.clone(),
            Arc::new(ManualClock::at(chrono::Utc::now())),
        )
        .with_did_web_host(b.clone()),
        handles: HandleResolver::new(http)
            .with_txt_records(std::collections::HashMap::new())
            .with_https_host(b),
    };
    (stub, net)
}

pub(crate) fn inputs(dir: &Path, more: &[(&'static str, &str)]) -> Inputs {
    let mut vars = base();
    for (k, v) in more {
        vars.retain(|(n, _)| n != k);
        vars.push((k, (*v).to_owned()));
    }
    Inputs {
        env: EnvFile::from_pairs(vars.iter().map(|(k, v)| (*k, v.as_str()))),
        config: dir.join("cairn.toml"),
        config_dir: dir.to_owned(),
        key_dir: dir.join("labeler-keys"),
        owner: Owner::Did(OWNER.into()),
        prism_did: Did::parse("did:web:prism.example").unwrap(),
        public_url: None,
        kryphocron_host: None,
        pds_url: None,
        repo_key: None,
        handle: None,
    }
}

fn dir(name: &str) -> PathBuf {
    let d = std::path::absolute(crate::testing::temp_path(name)).unwrap();
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn plan_for(
    i: Inputs,
    recovered: Option<&Recovered>,
    dry_run: bool,
) -> Result<Plan, Refusal> {
    let (_stub, net) = net().await;
    let p = prepare(i, TARGET, recovered, dry_run)?;
    complete(p, Some(net), "_20250101T000000000Z", chrono::Utc::now()).await
}

/// No `--config`: the keys, the secrets and the config, in that order,
/// each `O_EXCL` under the marker; the config written is the text loaded,
/// and its key files load as `cairn serve` loads them.
#[tokio::test]
async fn a_generated_config_and_its_files() {
    let d = dir("setup-generated");
    let i = inputs(
        &d,
        &[
            ("OZONE_BLOB_DIVERT_URL", "https://divert.example.com"),
            ("OZONE_BLOB_DIVERT_ADMIN_PASSWORD", "pw"),
        ],
    );
    let plan = plan_for(i.clone(), None, false).await.unwrap();
    assert!(!plan.document.fetched);
    assert_eq!(plan.twin.did, "did:web:mod-kryphocron.example.com");
    assert_eq!(plan.owner.did, OWNER);
    let names: Vec<String> = plan
        .files
        .iter()
        .map(|f| f.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        [
            generate::LABEL_KEY,
            generate::TWIN_KEY,
            generate::OAUTH_KEY,
            generate::DIVERT_PASSWORD,
            "cairn.toml"
        ]
    );
    let created = plan.write().unwrap();
    let text = std::fs::read_to_string(d.join("cairn.toml")).unwrap();
    assert_eq!(Some(&text), plan.config_text.as_ref());
    assert_eq!(
        std::fs::metadata(d.join("cairn.toml")).unwrap().mode() & 0o777,
        0o640
    );
    let label = SigningKey::load(&d.join(generate::LABEL_KEY)).unwrap();
    assert!(label.same_key(&plan.key));
    let twin = SigningKey::load(&d.join(generate::TWIN_KEY)).unwrap();
    assert!(twin.same_key(plan.twin.signing_key()) && !twin.same_key(&plan.key));
    assert!(crate::ui::oauth::EcKey::load(&d.join(generate::OAUTH_KEY)).is_ok());
    assert!(d.join("labeler-keys").is_dir());
    let marker = Marker::read(&d).unwrap().unwrap();
    assert_eq!(marker.entries.len(), 5);
    assert!(marker.entries.iter().all(|e| e.removable()));
    // The text loads with the database variable the file names.
    let loaded = generate::verify(&text, "CAIRN_DATABASE_URL", TARGET, None).unwrap();
    assert!(loaded.set_aside.is_empty());

    // A failure removes them all, marker included.
    assert!(created.remove().is_empty());
    assert!(!d.join("cairn.toml").exists() && !d.join(MARKER_NAME).exists());

    // A file at a path the run would create refuses before any network
    // read, and nothing is written.
    std::fs::write(d.join(generate::OAUTH_KEY), "mine").unwrap();
    let r = prepare(i, TARGET, None, false).unwrap_err();
    assert!(
        matches!(r, Refusal::PathExists(ref m) if m.contains("oauth.key")),
        "{r}"
    );
    assert!(!d.join(MARKER_NAME).exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// A crash after the file step leaves the marker; the next run's first step removes
/// exactly the listed files, and its config step never reads the crashed
/// run's config as the operator's. A dry run plans as if they were gone.
#[tokio::test]
async fn a_crashed_runs_files_never_become_an_existing_config() {
    let d = dir("setup-crashed");
    let i = inputs(&d, &[]);
    let plan = plan_for(i.clone(), None, false).await.unwrap();
    std::mem::forget(plan.write().unwrap());
    assert!(d.join("cairn.toml").exists());

    let dry = files::act_on_crashed(&d, true).unwrap().unwrap();
    let p = plan_for(i.clone(), Some(&dry), true).await.unwrap();
    assert!(p.config_text.is_some(), "planned as a generated config");
    assert!(d.join("cairn.toml").exists(), "a dry run removes nothing");

    let done = files::act_on_crashed(&d, false).unwrap().unwrap();
    assert_eq!(done.removed.len(), 4);
    assert!(!d.join("cairn.toml").exists() && !d.join(MARKER_NAME).exists());
    let p = plan_for(i, Some(&done), false).await.unwrap();
    assert!(p.config_text.is_some());
    let _ = std::fs::remove_dir_all(&d);
}

/// An existing config is loaded and never written; only a key its path
/// has no file for is written, under the marker; one the loader refuses
/// is `ImportConfigInvalid`.
#[tokio::test]
async fn an_existing_config_is_read_and_only_missing_keys_written() {
    let d = dir("setup-existing");
    let shown = d.display();
    let text = format!(
        "[service]\ndid = \"did:web:mod.example.com\"\npublic_url = \"https://mod.example.com\"\n\
         signing_key_path = \"{shown}/label.key\"\n\
         [kryphocron_labeler]\ndid = \"did:web:labels.example.net\"\npublic_url = \"https://labels.example.net\"\n\
         signing_key_path = \"{shown}/twin.key\"\n[prism]\ndid = \"did:web:prism.example\"\n\
         [ui]\noauth_key_path = \"{shown}/oauth.key\"\n"
    );
    std::fs::write(d.join("cairn.toml"), &text).unwrap();
    let key = SigningKey::from_hex(crate::import::generate::tests::KEY_HEX).unwrap();
    key.write_new(&d.join("label.key")).unwrap();
    let plan = plan_for(inputs(&d, &[]), None, false).await.unwrap();
    assert!(plan.config_text.is_none());
    assert_eq!(plan.twin.did, "did:web:labels.example.net");
    assert_eq!(
        plan.files
            .iter()
            .map(|f| f.path.clone())
            .collect::<Vec<_>>(),
        [d.join("twin.key")]
    );
    let created = plan.write().unwrap();
    assert_eq!(std::fs::read_to_string(d.join("cairn.toml")).unwrap(), text);
    assert_eq!(Marker::read(&d).unwrap().unwrap().entries.len(), 1);
    assert!(created.finish().is_none());
    assert!(SigningKey::load(&d.join("twin.key")).is_ok());

    // --kryphocron-host naming another host than the config's twin.
    let mut i = inputs(&d, &[]);
    i.kryphocron_host = Some("elsewhere.example.net".into());
    let r = prepare(i, TARGET, None, false).unwrap_err();
    assert!(matches!(r, Refusal::KryphocronTwinInvalid(_)), "{r}");
    // A config the loader refuses.
    std::fs::write(d.join("cairn.toml"), "[service]\n").unwrap();
    let r = prepare(inputs(&d, &[]), TARGET, None, false).unwrap_err();
    assert!(matches!(r, Refusal::ConfigInvalid(_)), "{r}");
    let _ = std::fs::remove_dir_all(&d);
}

/// A team DID that is the generated twin's refuses before any network read.
#[test]
fn an_env_team_did_naming_the_twin_refuses() {
    let d = dir("setup-team");
    let i = inputs(
        &d,
        &[("OZONE_MODERATOR_DIDS", "did:web:mod-kryphocron.example.com")],
    );
    let r = prepare(i, TARGET, None, false).unwrap_err();
    assert!(matches!(r, Refusal::KryphocronTwinInvalid(_)), "{r}");
    let _ = std::fs::remove_dir_all(&d);
}
