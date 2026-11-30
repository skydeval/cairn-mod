use std::sync::Arc;

use url::Url;

use super::*;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clock::ManualClock;
use crate::import::generate::tests::KEY_HEX;
use crate::testing::{Reply, StubServer};

const DID: &str = "did:web:mod.example.com";
const PATH: &str = "/mod.example.com/.well-known/did.json";

fn key() -> SigningKey {
    SigningKey::from_hex(KEY_HEX).unwrap()
}

fn public() -> NormalizedUrl {
    NormalizedUrl::https("https://mod.example.com").unwrap()
}

async fn stub() -> (StubServer, DidResolver, HandleResolver) {
    let stub = StubServer::start().await;
    let base = Url::parse(&stub.url()).unwrap();
    let http = HttpClient::with_policy(FetchPolicy {
        allow_http: true,
        allow_private: true,
    });
    let dids = DidResolver::with(
        http.clone(),
        base.clone(),
        Arc::new(ManualClock::at(chrono::Utc::now())),
    )
    .with_did_web_host(base.clone());
    let handles = HandleResolver::new(http)
        .with_txt_records(std::collections::HashMap::new())
        .with_https_host(base);
    (stub, dids, handles)
}

/// A key's raw compressed bytes as a 2019 method's multibase.
fn raw_multibase(k: &SigningKey) -> String {
    let (_, bytes) = multibase::decode(k.public_multibase()).unwrap();
    multibase::encode(multibase::Base::Base58Btc, &bytes[2..])
}

/// The document a proxy serves for a did:web install, with a legacy key
/// type, a second service and a member cairn does not read.
fn served(label: &SigningKey, repo: &SigningKey, labeler: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": DID,
        "alsoKnownAs": ["at://mod.example.com"],
        "verificationMethod": [
            {"id": format!("{DID}#atproto"), "type": "EcdsaSecp256k1VerificationKey2019",
             "controller": DID, "publicKeyMultibase": raw_multibase(repo)},
            {"id": "#atproto_label", "type": "Multikey", "controller": DID,
             "publicKeyMultibase": label.public_multibase()},
        ],
        "service": [
            {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer",
             "serviceEndpoint": "https://pds.example.com/"},
            {"id": "#atproto_labeler", "type": "AtprotoLabeler", "serviceEndpoint": labeler},
            {"id": "#bsky_fg", "type": "BskyFeedGenerator", "serviceEndpoint": "https://fg.example.com"},
        ],
        "extra": {"kept": true},
    })
}

/// Nothing serves the document: it is built as Ozone's route built it, and
/// the given values complete it; a PDS without a repo key refuses.
#[tokio::test]
async fn an_unreachable_cairn_web_document_is_built_and_completed() {
    let (stub, dids, _) = stub().await;
    stub.script("GET", PATH, [Reply::status(404)]);
    let k = key();
    let d = document(&dids, DID, &public(), &k, &Given::default())
        .await
        .unwrap();
    assert!(!d.fetched);
    assert_eq!(d.base, built_document(DID, &public(), &k));
    assert_eq!(owned_values(&d.base).label_key, Some(k.did_key()));
    assert_eq!(
        owned_values(&d.base).labeler.as_deref(),
        Some("https://mod.example.com")
    );
    assert!(d.items.iter().any(|i| i.reason == "did_document_built"));
    assert_eq!((d.pds_url, d.repo_key, d.handle), (None, None, None));

    let repo = SigningKey::generate();
    let given = Given {
        pds_url: Some((
            NormalizedUrl::https("https://pds.example.com").unwrap(),
            GivenBy::Flag,
        )),
        repo_key: Some((repo.did_key(), GivenBy::Flag)),
        handle: Some(("mod.example.com".into(), GivenBy::Flag)),
    };
    let d = document(&dids, DID, &public(), &k, &given).await.unwrap();
    assert_eq!(d.completed, ["pds_url", "repo_key", "handle"]);
    assert_eq!(d.repo_key, Some(repo.did_key()));

    // A config's PDS with no repo key anywhere: refused as the config's.
    let given = Given {
        pds_url: Some((
            NormalizedUrl::https("https://pds.example.com").unwrap(),
            GivenBy::Config,
        )),
        ..Given::default()
    };
    let r = document(&dids, DID, &public(), &k, &given)
        .await
        .unwrap_err();
    assert!(
        matches!(r, Refusal::ConfigInvalid(ref m) if m.contains("repo_key")),
        "{r}"
    );
}

/// A static document behind the proxy is kept whole, its legacy key
/// decoded by type; given values equal to it are ignored with an item,
/// different ones refuse, and a config's bare multibase compares as its
/// did:key.
#[tokio::test]
async fn a_fetched_document_is_kept_whole_and_compared_as_stored() {
    let (stub, dids, _) = stub().await;
    let k = key();
    let repo = SigningKey::generate();
    let doc = served(&k, &repo, "https://mod.example.com");
    stub.script("GET", PATH, [Reply::json(200, &doc)]);
    let d = document(&dids, DID, &public(), &k, &Given::default())
        .await
        .unwrap();
    assert!(d.fetched);
    assert_eq!(d.base, doc, "every member kept");
    assert_eq!(
        d.repo_key,
        Some(repo.did_key()),
        "the 2019 key decoded by type"
    );
    assert_eq!(
        d.pds_url.as_ref().map(NormalizedUrl::as_str),
        Some("https://pds.example.com")
    );
    assert_eq!(d.handle.as_deref(), Some("mod.example.com"));

    let same = Given {
        pds_url: Some((
            NormalizedUrl::https("https://pds.example.com:443").unwrap(),
            GivenBy::Config,
        )),
        repo_key: Some((repo.public_multibase(), GivenBy::Config)),
        handle: Some(("MOD.example.com".into(), GivenBy::Flag)),
    };
    let d = document(&dids, DID, &public(), &k, &same).await.unwrap();
    assert!(d.completed.is_empty());
    assert_eq!(
        d.items
            .iter()
            .filter(|i| i.reason == "did_document_value_given")
            .count(),
        3
    );
    for differ in [
        Given {
            pds_url: Some((
                NormalizedUrl::https("https://other.example").unwrap(),
                GivenBy::Flag,
            )),
            ..Given::default()
        },
        Given {
            repo_key: Some((SigningKey::generate().did_key(), GivenBy::Flag)),
            ..Given::default()
        },
        Given {
            handle: Some(("someone.example".into(), GivenBy::Flag)),
            ..Given::default()
        },
    ] {
        let r = document(&dids, DID, &public(), &k, &differ)
            .await
            .unwrap_err();
        assert!(matches!(r, Refusal::DocumentMismatch(_)), "{r}");
    }

    // Another origin as the labeler, another label key, an unknown type.
    stub.script(
        "GET",
        PATH,
        [Reply::json(
            200,
            &served(&k, &repo, "https://elsewhere.example"),
        )],
    );
    let r = document(&dids, DID, &public(), &k, &Given::default())
        .await
        .unwrap_err();
    assert!(matches!(r, Refusal::DocumentMismatch(_)), "{r}");
    stub.script(
        "GET",
        PATH,
        [Reply::json(
            200,
            &served(&repo, &repo, "https://mod.example.com"),
        )],
    );
    let r = document(&dids, DID, &public(), &k, &Given::default())
        .await
        .unwrap_err();
    assert!(matches!(r, Refusal::KeyMismatch(_)), "{r}");
    let mut odd = served(&k, &repo, "https://mod.example.com");
    odd["verificationMethod"][0]["type"] = json!("JsonWebKey2020");
    stub.script("GET", PATH, [Reply::json(200, &odd)]);
    let d = document(&dids, DID, &public(), &k, &Given::default())
        .await
        .unwrap();
    assert_eq!(d.repo_key, None);
    assert!(
        d.items
            .iter()
            .any(|i| i.reason == "did_document_key_type_unknown")
    );
    assert_eq!(d.base, odd, "served as it is");
}

/// A document cairn does not serve is fetched, and a failure refuses; the
/// account flags are not for it.
#[tokio::test]
async fn a_document_served_elsewhere_must_resolve() {
    let (stub, dids, _) = stub().await;
    let k = key();
    let plc = "did:plc:servicezaaaaaaaaaaaaaaaa";
    stub.script("GET", &format!("/{plc}"), [Reply::status(500)]);
    let r = document(&dids, plc, &public(), &k, &Given::default())
        .await
        .unwrap_err();
    assert!(matches!(r, Refusal::ResolveFailed(_)), "{r}");
    let port = NormalizedUrl::https("https://mod.example.com:8443").unwrap();
    stub.script("GET", PATH, [Reply::status(404)]);
    let r = document(&dids, DID, &port, &k, &Given::default())
        .await
        .unwrap_err();
    assert!(
        matches!(r, Refusal::ResolveFailed(ref m) if m.contains("port")),
        "{r}"
    );
    let doc = json!({"id": plc, "verificationMethod": [
        {"id": "#atproto_label", "type": "Multikey", "publicKeyMultibase": k.public_multibase()}]});
    stub.script("GET", &format!("/{plc}"), [Reply::json(200, &doc)]);
    let flag = Given {
        handle: Some(("mod.example.com".into(), GivenBy::Flag)),
        ..Given::default()
    };
    let r = document(&dids, plc, &public(), &k, &flag)
        .await
        .unwrap_err();
    assert_eq!(r.exit_code(), 64, "{r}");
    assert!(
        document(&dids, plc, &public(), &k, &Given::default())
            .await
            .unwrap()
            .fetched
    );
}

fn existing(dir: &std::path::Path, service_key: Option<&str>, twin: &str) -> Loaded {
    let key_line = |p: Option<&str>| {
        p.map(|p| format!("signing_key_path = \"{p}\"\n"))
            .unwrap_or_default()
    };
    let text = format!(
        "[service]\ndid = \"{DID}\"\npublic_url = \"https://mod.example.com\"\n{}\
         [kryphocron_labeler]\n{twin}\n[prism]\ndid = \"did:web:prism.example\"\n\
         [ui]\noauth_key_path = \"{}/oauth.key\"\n",
        key_line(service_key),
        dir.display()
    );
    crate::config::load(&text, &|n| {
        (n == "CAIRN_DATABASE_URL").then(|| "postgres://x/y".into())
    })
    .unwrap()
}

/// An existing config: its identities and key files, loaded where they
/// exist, a twin key generated only for a twin cairn serves, and each
/// refusal.
#[test]
fn an_existing_configs_identities_and_keys() {
    let dir = crate::testing::key_dir();
    let d = dir.display().to_string();
    let k = key();
    let label = dir.join("label.key");
    let web_twin = format!(
        "did = \"did:web:mod-kryphocron.example.com\"\npublic_url = \"https://mod-kryphocron.example.com\"\nsigning_key_path = \"{d}/twin.key\"\n"
    );
    let plc_twin = format!(
        "did = \"did:plc:twinzaaaaaaaaaaaaaaaaaaa\"\npublic_url = \"https://mod-kryphocron.example.com\"\nsigning_key_path = \"{d}/twin.key\"\n"
    );
    let loaded = existing(&dir, Some(&format!("{d}/label.key")), &web_twin);
    // No public file: the env's key is written there.
    assert_eq!(
        existing_public(&loaded, DID, &public(), &k, &[]).unwrap(),
        PublicKeyFile::Write(label.clone())
    );
    k.write_new(&label).unwrap();
    assert_eq!(
        existing_public(&loaded, DID, &public(), &k, &[]).unwrap(),
        PublicKeyFile::Present(label.clone())
    );
    // Planned as absent (a dry run's crashed file): written again.
    assert_eq!(
        existing_public(&loaded, DID, &public(), &k, std::slice::from_ref(&label)).unwrap(),
        PublicKeyFile::Write(label.clone())
    );
    let other = SigningKey::generate();
    assert!(matches!(
        existing_public(&loaded, DID, &public(), &other, &[]),
        Err(Refusal::LabelerMismatch(_))
    ));
    assert!(matches!(
        existing_public(&loaded, "did:web:other.example", &public(), &k, &[]),
        Err(Refusal::LabelerMismatch(_))
    ));

    // A cairn_web twin with no file gets a key; a plc twin refuses.
    let t = existing_kryphocron_twin(&loaded, &k, None, &[]).unwrap();
    assert!(matches!(t.key, KryphocronTwinKey::Generated(_)));
    assert_eq!(t.doc_mode, DocMode::CairnWeb);
    let plc = existing(&dir, Some(&format!("{d}/label.key")), &plc_twin);
    let r = existing_kryphocron_twin(&plc, &k, None, &[]).unwrap_err();
    assert!(
        matches!(r, Refusal::KryphocronTwinInvalid(ref m) if m.contains("twin.key")),
        "{r}"
    );
    // With the key its document publishes there, it imports with it.
    let kryphocron_twin_key = SigningKey::generate();
    kryphocron_twin_key
        .write_new(&dir.join("twin.key"))
        .unwrap();
    let t = existing_kryphocron_twin(&plc, &k, None, &[]).unwrap();
    assert!(matches!(&t.key, KryphocronTwinKey::Loaded(l) if l.same_key(&kryphocron_twin_key)));
    assert!(kryphocron_twin_key_refusal(&t, &[kryphocron_twin_key.did_key()]).is_some());
    assert!(kryphocron_twin_key_refusal(&t, &[k.did_key()]).is_none());
    // --kryphocron-host naming another host.
    let r = existing_kryphocron_twin(&loaded, &k, Some("other.example.com"), &[]).unwrap_err();
    assert!(matches!(r, Refusal::KryphocronTwinInvalid(_)), "{r}");
    // The twin's file holding the public key.
    std::fs::remove_file(dir.join("twin.key")).unwrap();
    k.write_new(&dir.join("twin.key")).unwrap();
    let r = existing_kryphocron_twin(&loaded, &k, None, &[]).unwrap_err();
    assert!(matches!(r, Refusal::KryphocronTwinInvalid(_)), "{r}");
    // A file that does not load.
    std::fs::remove_file(dir.join("twin.key")).unwrap();
    std::fs::write(dir.join("twin.key"), "not hex").unwrap();
    let r = existing_kryphocron_twin(&loaded, &k, None, &[]).unwrap_err();
    assert!(matches!(r, Refusal::PathExists(_)), "{r}");

    // No signing_key_path; a relative one.
    let none = existing(&dir, None, &web_twin);
    assert!(matches!(
        existing_public(&none, DID, &public(), &k, &[]),
        Err(Refusal::LabelerMismatch(_))
    ));
    let relative = existing(&dir, Some("keys/label.key"), &web_twin);
    let r = existing_public(&relative, DID, &public(), &k, &[]).unwrap_err();
    assert!(
        matches!(r, Refusal::ConfigInvalid(ref m) if m.contains("signing_key_path")),
        "{r}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_generated_twin() {
    assert_eq!(
        default_kryphocron_twin_host("mod.example.com"),
        "mod-kryphocron.example.com"
    );
    let t = generated_kryphocron_twin(&public(), None, "/etc/cairn/kryphocron-label.key".into())
        .unwrap();
    assert_eq!(t.did, "did:web:mod-kryphocron.example.com");
    assert_eq!(t.doc_mode, DocMode::CairnWeb);
    let t = generated_kryphocron_twin(&public(), Some("labels.example.net"), "/k".into()).unwrap();
    assert_eq!(t.origin.as_str(), "https://labels.example.net");
    let r = generated_kryphocron_twin(&public(), Some("mod.example.com"), "/k".into()).unwrap_err();
    assert!(matches!(r, Refusal::KryphocronTwinInvalid(_)), "{r}");
    let r = kryphocron_twin_member_refusal(
        &t.did,
        [("OZONE_ADMIN_DIDS", " did:web:labels.example.net")],
    )
    .unwrap();
    assert!(matches!(r, Refusal::KryphocronTwinInvalid(_)), "{r}");
    assert!(
        kryphocron_twin_member_refusal(&t.did, [("OZONE_ADMIN_DIDS", "did:web:x.example")])
            .is_none()
    );
}

/// The owner: a DID that resolves, a handle claimed both ways; never the
/// twin; a definite not-found is 64 and a failed resolution 69.
#[tokio::test]
async fn the_owner_resolves_both_ways() {
    let (stub, dids, handles) = stub().await;
    let owner_did = "did:plc:ownerzaaaaaaaaaaaaaaaaaa";
    let doc = json!({"id": owner_did, "alsoKnownAs": ["at://owner.example.com"]});
    stub.script("GET", &format!("/{owner_did}"), [Reply::json(200, &doc)]);
    stub.script(
        "GET",
        "/owner.example.com/.well-known/atproto-did",
        [Reply::status(200).body(owner_did)],
    );
    let twin = "did:web:mod-kryphocron.example.com";
    let a = owner(&Owner::Did(owner_did.into()), twin, &handles, &dids)
        .await
        .unwrap();
    assert_eq!((a.did.as_str(), a.handle), (owner_did, None));
    let a = owner(
        &Owner::Handle("owner.example.com".into()),
        twin,
        &handles,
        &dids,
    )
    .await
    .unwrap();
    assert_eq!(a.handle.as_deref(), Some("owner.example.com"));

    let r = owner(&Owner::Did(twin.into()), twin, &handles, &dids)
        .await
        .unwrap_err();
    assert_eq!((r.name(), r.exit_code()), ("ImportOwnerInvalid", 64));
    let gone = "did:plc:gonezaaaaaaaaaaaaaaaaaaa";
    stub.script("GET", &format!("/{gone}"), [Reply::status(404)]);
    let r = owner(&Owner::Did(gone.into()), twin, &handles, &dids)
        .await
        .unwrap_err();
    assert_eq!(r.exit_code(), 64, "{r}");
    let down = "did:plc:downzaaaaaaaaaaaaaaaaaaa";
    stub.script("GET", &format!("/{down}"), [Reply::status(503)]);
    let r = owner(&Owner::Did(down.into()), twin, &handles, &dids)
        .await
        .unwrap_err();
    assert_eq!((r.name(), r.exit_code()), ("ImportResolveFailed", 69));
    // A handle whose DID's document names another handle.
    stub.script(
        "GET",
        "/liar.example.com/.well-known/atproto-did",
        [Reply::status(200).body(owner_did)],
    );
    let r = owner(
        &Owner::Handle("liar.example.com".into()),
        twin,
        &handles,
        &dids,
    )
    .await
    .unwrap_err();
    assert_eq!(r.exit_code(), 64, "{r}");
}
