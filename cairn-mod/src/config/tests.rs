use super::load::{DEFAULT_FALLBACK_APPVIEW, default_public_sources, default_relays};
use super::*;

const MINIMAL: &str = r#"
[service]
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/etc/cairn/label.key"

[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/etc/cairn/kryphocron-label.key"

[prism]
did = "did:web:prism.example"

[ui]
oauth_key_path = "/etc/cairn/oauth.key"
"#;

/// The `[kryphocron_labeler]` section of `MINIMAL`.
const KRYPHOCRON: &str = r#"[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/etc/cairn/kryphocron-label.key"
"#;

fn env_with_db(name: &str) -> Option<String> {
    (name == DEFAULT_DATABASE_URL_ENV).then(|| "postgres://u:secretpw@db/cairn".to_owned())
}

fn ok(text: &str) -> Loaded {
    load(text, &env_with_db).unwrap_or_else(|e| panic!("load failed: {e}\n{text}"))
}

fn err(text: &str) -> ConfigError {
    match load(text, &env_with_db) {
        Ok(_) => panic!("load succeeded but should fail:\n{text}"),
        Err(e) => e,
    }
}

fn with(extra: &str) -> String {
    format!("{MINIMAL}\n{extra}")
}

/// `MINIMAL` with `key = value` inserted at the top of `[section]`.
fn set(section: &str, line: &str) -> String {
    let header = format!("[{section}]");
    if MINIMAL.contains(&header) {
        MINIMAL.replacen(&header, &format!("{header}\n{line}"), 1)
    } else {
        format!("{MINIMAL}\n{header}\n{line}\n")
    }
}

fn set_aside_keys(l: &Loaded) -> Vec<&str> {
    l.set_aside.iter().map(|s| s.key.as_str()).collect()
}

#[test]
fn defaults_round_trip() {
    let l = ok(MINIMAL);
    assert!(l.set_aside.is_empty(), "{:?}", l.set_aside);
    let c = l.config;
    assert_eq!(c.service.mode, None);
    assert_eq!(c.service.did.as_str(), "did:web:mod.example");
    assert_eq!(c.service.public_url.as_str(), "https://mod.example");
    assert_eq!(
        c.kryphocron_labeler.did.as_str(),
        "did:web:labels-kryphocron.mod.example"
    );
    assert_eq!(
        c.kryphocron_labeler.public_url.as_str(),
        "https://labels-kryphocron.mod.example"
    );
    assert_eq!(
        c.kryphocron_labeler.signing_key_path,
        Some(std::path::PathBuf::from("/etc/cairn/kryphocron-label.key"))
    );
    assert_eq!(c.labelers.key_dir, None);
    assert_eq!(
        ok(&set(
            "labelers",
            "key_dir = \"/var/lib/cairn/labeler-keys\""
        ))
        .config
        .labelers
        .key_dir,
        Some(std::path::PathBuf::from("/var/lib/cairn/labeler-keys"))
    );
    assert_eq!(c.kryphocron_labeler.pds_url, None);
    assert_eq!(c.kryphocron_labeler.repo_key, None);
    assert_eq!(c.database.url_env, "CAIRN_DATABASE_URL");
    assert_eq!(c.database.url.0, "postgres://u:secretpw@db/cairn");
    assert_eq!(c.prism.url, None);
    assert_eq!(c.prism.restore_grace_hours, 25);
    assert_eq!(c.assignments.report_claim_minutes, 5);
    assert_eq!(
        ok(&set("assignments", "report_claim_minutes = 1440"))
            .config
            .assignments
            .report_claim_minutes,
        1440
    );
    assert_eq!(c.relays.urls, default_relays());
    assert_eq!(
        c.relays
            .urls
            .iter()
            .map(NormalizedUrl::as_str)
            .collect::<Vec<_>>(),
        ["wss://bsky.network", "wss://relay.fire.hose.cam"]
    );
    assert_eq!(c.relays.verify_fetches_per_minute, 60);
    assert_eq!(c.retention.deleted_account_days, 90);
    assert_eq!(c.hydration.appview_url, None);
    assert_eq!(c.hydration.search_appview_url, None, "no post search");
    assert_eq!(
        c.hydration.fallback_appview_url.as_str(),
        DEFAULT_FALLBACK_APPVIEW
    );
    assert!(!c.snapshot.e5_absent);
    assert_eq!(c.snapshot.public_sources, default_public_sources());
    assert_eq!(
        c.snapshot.public_sources,
        [
            PublicSource::Prism,
            PublicSource::Pds,
            PublicSource::Appview(NormalizedUrl::https("https://api.bsky.app").unwrap()),
        ]
    );
    assert_eq!(c.media.max_image_bytes, 10 * 1024 * 1024);
    assert_eq!(c.media.max_video_bytes, 300_000_000);
    assert_eq!(c.media.max_concurrent_streams, 32);
    assert_eq!(c.media.max_concurrent_image_checks, 8);
    assert!(c.media.sources.is_empty());
    assert_eq!(c.enforcement.reversal_settle_secs, 120);
    assert!(c.enforcement.pds.is_empty());
    assert_eq!(c.reports.reasons_file, None);
    assert_eq!(c.labels.definitions_file, None);
    assert_eq!(c.ui.oauth_client_name, "cairn");
}

#[test]
fn the_design_example_loads_with_nothing_set_aside() {
    let text = r#"
[service]
mode = "community"
did = "did:web:mod.example"
public_url = "https://mod.example"
signing_key_path = "/etc/cairn/label.key"
pds_url = "https://pds.example"
repo_key = "did:key:zQ3shwPCvpBTKrDwtwYtJfrBD1nCBHbwwp4PRtyhDGA98s3oN"

[kryphocron_labeler]
did = "did:web:labels-kryphocron.mod.example"
public_url = "https://labels-kryphocron.mod.example"
signing_key_path = "/etc/cairn/kryphocron-label.key"
pds_url = "https://pds.example"
repo_key = "did:key:zQ3shwPCvpBTKrDwtwYtJfrBD1nCBHbwwp4PRtyhDGA98s3oN"

[database]
url_env = "CAIRN_DATABASE_URL"

[prism]
did = "did:web:prism.example"
url = "https://prism.example"
restore_grace_hours = 25

[relays]
urls = ["wss://bsky.network", "wss://relay.fire.hose.cam"]
verify_fetches_per_minute = 60

[retention]
deleted_account_days = 90

[hydration]
appview_url = "https://prism.example"
fallback_appview_url = "https://api.bsky.app"

[snapshot]
e5 = "absent"
public_sources = ["prism", "pds", "record_cache:https://cache.example", "appview:https://api.bsky.app"]

[media]
max_image_bytes = 10485760
max_video_bytes = 300000000
max_concurrent_streams = 32
max_concurrent_image_checks = 8
sources = ["https://blobs.example/{did}/{cid}"]

[enforcement]
reversal_settle_secs = 120

[[enforcement.pds]]
url = "https://pds.example"
did = "did:web:pds.example"
previous = [{ url = "https://old.example", did = "did:web:old.example" }]

[reports]
reasons_file = "/etc/cairn/reasons.toml"

[labels]
definitions_file = "/etc/cairn/labels.toml"

[ui]
oauth_client_name = "cairn"
oauth_key_path = "/etc/cairn/oauth.key"
"#;
    let l = ok(text);
    assert!(l.set_aside.is_empty(), "{:?}", l.set_aside);
    let c = l.config;
    assert_eq!(c.service.mode, Some(Mode::Community));
    assert!(c.snapshot.e5_absent);
    assert_eq!(c.snapshot.public_sources.len(), 4);
    assert_eq!(c.enforcement.pds.len(), 1);
    assert_eq!(c.enforcement.pds[0].previous.len(), 1);
    assert_eq!(
        c.enforcement.pds[0].previous[0].url.as_str(),
        "https://old.example"
    );
    assert_eq!(c.media.sources, ["https://blobs.example/{did}/{cid}"]);
}

type Check = fn(&ConfigError) -> bool;

#[test]
fn exit_78_cases() {
    let pds = |body: &str| with(&format!("[[enforcement.pds]]\n{body}\n"));
    let cases: Vec<(&str, String, Check)> = vec![
        ("unparseable file", "[service\n".to_owned(), |e| {
            matches!(e, ConfigError::Parse(_))
        }),
        (
            "missing service.did",
            MINIMAL.replace("did = \"did:web:mod.example\"\n", ""),
            |e| *e == ConfigError::Missing("service.did".into()),
        ),
        (
            "missing service.public_url",
            MINIMAL.replace("public_url = \"https://mod.example\"\n", ""),
            |e| *e == ConfigError::Missing("service.public_url".into()),
        ),
        (
            "service.signing_key_path not a string",
            MINIMAL.replace(
                "signing_key_path = \"/etc/cairn/label.key\"",
                "signing_key_path = 3",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "service.signing_key_path"),
        ),
        (
            "missing ui.oauth_key_path",
            MINIMAL.replace("oauth_key_path = \"/etc/cairn/oauth.key\"\n", ""),
            |e| *e == ConfigError::Missing("ui.oauth_key_path".into()),
        ),
        (
            "bad service.mode",
            set("service", "mode = \"wide\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "service.mode"),
        ),
        (
            "service.mode not a string",
            set("service", "mode = 3"),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "service.mode"),
        ),
        (
            "service.did not a DID",
            MINIMAL.replace("did:web:mod.example", "mod.example"),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "service.did"),
        ),
        (
            "service.public_url not https",
            MINIMAL.replace("https://mod.example", "http://mod.example"),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "service.public_url"),
        ),
        (
            "prism.did not a DID",
            MINIMAL.replace("did:web:prism.example", "prism.example"),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "prism.did"),
        ),
        (
            "prism.url not https",
            set("prism", "url = \"http://prism.example\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "prism.url"),
        ),
        (
            "prism.url not a URL",
            set("prism", "url = \"prism.example\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "prism.url"),
        ),
        (
            "pds url not https",
            pds("url = \"http://pds.example\"\ndid = \"did:web:pds.example\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.pds[0].url"),
        ),
        (
            "pds did not a DID",
            pds("url = \"https://pds.example\"\ndid = \"pds.example\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.pds[0].did"),
        ),
        (
            "pds did outside the subject-DID bound",
            pds("url = \"https://pds.example\"\ndid = \"did:web:pds.example%2Fpath\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.pds[0].did"),
        ),
        (
            "previous did of another method",
            pds(
                "url = \"https://pds.example\"\ndid = \"did:web:pds.example\"\nprevious = [{ url = \"https://old.example\", did = \"did:key:zQ3sh\" }]",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.pds[0].previous[0].did"),
        ),
        (
            "pds missing did",
            pds("url = \"https://pds.example\""),
            |e| *e == ConfigError::Missing("enforcement.pds[0].did".into()),
        ),
        (
            "previous url not https",
            pds(
                "url = \"https://pds.example\"\ndid = \"did:web:pds.example\"\nprevious = [{ url = \"http://old.example\", did = \"did:web:old.example\" }]",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.pds[0].previous[0].url"),
        ),
        (
            "previous did not a DID",
            pds(
                "url = \"https://pds.example\"\ndid = \"did:web:pds.example\"\nprevious = [{ url = \"https://old.example\", did = \"old\" }]",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.pds[0].previous[0].did"),
        ),
        (
            "two targets share a url (after normalization)",
            with(
                "[[enforcement.pds]]\nurl = \"https://pds.example\"\ndid = \"did:web:a.example\"\n[[enforcement.pds]]\nurl = \"HTTPS://PDS.example:443/\"\ndid = \"did:web:b.example\"\n",
            ),
            |e| {
                matches!(e, ConfigError::SharedIdentity { first, second, identity }
                if first == "enforcement.pds[0]" && second == "enforcement.pds[1]" && identity == "https://pds.example")
            },
        ),
        (
            "a PDS and an AppView target share a did",
            with(
                "[[enforcement.pds]]\nurl = \"https://a.example\"\ndid = \"did:web:x.example\"\n[[enforcement.appview]]\nurl = \"https://b.example\"\ndid = \"did:web:x.example\"\n",
            ),
            |e| matches!(e, ConfigError::SharedIdentity { second, .. } if second == "enforcement.appview[0]"),
        ),
        (
            "an AppView's previous url is a PDS target's",
            with(
                "[[enforcement.pds]]\nurl = \"https://a.example\"\ndid = \"did:web:a.example\"\n[[enforcement.appview]]\nurl = \"https://b.example\"\ndid = \"did:web:b.example\"\nprevious = [{ url = \"https://a.example\", did = \"did:web:old.example\" }]\n",
            ),
            |e| matches!(e, ConfigError::SharedIdentity { identity, .. } if identity == "https://a.example"),
        ),
        (
            "a relative headers_file",
            pds(
                "url = \"https://pds.example\"\ndid = \"did:web:pds.example\"\nheaders_file = \"h.txt\"",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.pds[0].headers_file"),
        ),
        (
            "an admin_pds naming no PDS target",
            with(
                "[enforcement]\nadmin_pds = \"did:web:other.example\"\n[[enforcement.pds]]\nurl = \"https://a.example\"\ndid = \"did:web:a.example\"\n",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "enforcement.admin_pds"),
        ),
        (
            "a zero online window",
            set("team", "online_window_secs = 0"),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "team.online_window_secs"),
        ),
        (
            "an excluded online member that is not a DID",
            set("team", "online_excluded_dids = [\"alice\"]"),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "team.online_excluded_dids[0]"),
        ),
        (
            "an inbox start that is not a time",
            set("inbox", "start_at = \"soon\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "inbox.start_at"),
        ),
        (
            "two targets share a did",
            with(
                "[[enforcement.pds]]\nurl = \"https://a.example\"\ndid = \"did:web:pds.example\"\n[[enforcement.pds]]\nurl = \"https://b.example\"\ndid = \"did:web:pds.example\"\n",
            ),
            |e| matches!(e, ConfigError::SharedIdentity { .. }),
        ),
        (
            "a previous entry shares another target's url",
            with(
                "[[enforcement.pds]]\nurl = \"https://a.example\"\ndid = \"did:web:a.example\"\n[[enforcement.pds]]\nurl = \"https://b.example\"\ndid = \"did:web:b.example\"\nprevious = [{ url = \"https://a.example\", did = \"did:web:old.example\" }]\n",
            ),
            |e| matches!(e, ConfigError::SharedIdentity { identity, .. } if identity == "https://a.example"),
        ),
        (
            "bad database.url_env",
            set("database", "url_env = \"lower-case\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "database.url_env"),
        ),
        // The two labelers.
        (
            "missing kryphocron_labeler.did",
            MINIMAL.replace("did = \"did:web:labels-kryphocron.mod.example\"\n", ""),
            |e| *e == ConfigError::Missing("kryphocron_labeler.did".into()),
        ),
        (
            "missing kryphocron_labeler.public_url",
            MINIMAL.replace(
                "public_url = \"https://labels-kryphocron.mod.example\"\n",
                "",
            ),
            |e| *e == ConfigError::Missing("kryphocron_labeler.public_url".into()),
        ),
        (
            "kryphocron_labeler.did not a DID",
            MINIMAL.replace(
                "did = \"did:web:labels-kryphocron.mod.example\"",
                "did = \"labels-kryphocron.mod.example\"",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.did"),
        ),
        (
            "kryphocron_labeler.public_url not https",
            MINIMAL.replace(
                "https://labels-kryphocron.mod.example",
                "http://labels-kryphocron.mod.example",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.public_url"),
        ),
        (
            "kryphocron_labeler.public_url with a path",
            MINIMAL.replace(
                "https://labels-kryphocron.mod.example\"",
                "https://labels-kryphocron.mod.example/labels\"",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.public_url"),
        ),
        (
            "kryphocron_labeler.public_url with a query",
            MINIMAL.replace(
                "https://labels-kryphocron.mod.example\"",
                "https://labels-kryphocron.mod.example?x=1\"",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.public_url"),
        ),
        (
            "service.public_url with a path",
            MINIMAL.replace("\"https://mod.example\"", "\"https://mod.example/cairn\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "service.public_url"),
        ),
        (
            "bad kryphocron_labeler.pds_url",
            set("kryphocron_labeler", "pds_url = \"http://pds.example\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.pds_url"),
        ),
        (
            "bad kryphocron_labeler.repo_key",
            set("kryphocron_labeler", "repo_key = \"not-a-key\""),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.repo_key"),
        ),
        (
            "the labelers share a DID",
            MINIMAL.replace(
                "did = \"did:web:labels-kryphocron.mod.example\"",
                "did = \"did:web:mod.example\"",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.did"),
        ),
        (
            "the labelers share a host (case and default port aside)",
            MINIMAL.replace(
                "https://labels-kryphocron.mod.example\"",
                "HTTPS://MOD.example:443\"",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.public_url"),
        ),
        (
            "the labelers share a host on another port",
            MINIMAL.replace(
                "https://labels-kryphocron.mod.example\"",
                "https://mod.example:8443\"",
            ),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.public_url"),
        ),
        (
            "the labelers share a key path",
            MINIMAL.replace("/etc/cairn/kryphocron-label.key", "/etc/cairn/label.key"),
            |e| matches!(e, ConfigError::Invalid { key, .. } if key == "kryphocron_labeler.signing_key_path"),
        ),
    ];
    for (name, text, check) in cases {
        let e = err(&text);
        assert!(check(&e), "{name}: wrong error {e:?}");
        assert_eq!(e.exit_code(), 78, "{name}");
    }
}

/// A missing `signing_key_path` loads (`cairn serve`
/// checks it once the database has been read); two missing paths are not
/// "the same file".
#[test]
fn a_missing_signing_key_path_is_checked_at_the_start_not_here() {
    let none = MINIMAL
        .replace("signing_key_path = \"/etc/cairn/label.key\"\n", "")
        .replace(
            "signing_key_path = \"/etc/cairn/kryphocron-label.key\"\n",
            "",
        );
    let c = ok(&none).config;
    assert_eq!(c.service.signing_key_path, None);
    assert_eq!(c.kryphocron_labeler.signing_key_path, None);
}

/// No `[kryphocron_labeler]`: the twin is derived from `[service]`. No
/// `[prism]`: no prism is named.
#[test]
fn the_twin_and_prism_sections_are_optional() {
    let c = ok(&MINIMAL
        .replace(KRYPHOCRON, "")
        .replace("[prism]\ndid = \"did:web:prism.example\"\n", ""))
    .config;
    assert_eq!(
        c.kryphocron_labeler.did.as_str(),
        "did:web:kryphocron.mod.example"
    );
    assert_eq!(
        c.kryphocron_labeler.public_url.as_str(),
        "https://kryphocron.mod.example"
    );
    assert_eq!(
        c.kryphocron_labeler.signing_key_path.as_deref(),
        Some(std::path::Path::new("/etc/cairn/kryphocron-label.key"))
    );
    assert!(!c.prism.is_set());
    assert_eq!(c.prism.did.as_str(), NO_PRISM_DID);
    assert!(ok(MINIMAL).config.prism.is_set());
}

#[test]
fn missing_database_url_env_is_exit_78() {
    let e = load(MINIMAL, &|_| None).expect_err("no database URL");
    assert_eq!(
        e,
        ConfigError::Missing("environment variable CAIRN_DATABASE_URL".into())
    );
    let custom = set("database", "url_env = \"CAIRN_DB\"");
    let l = load(&custom, &|n| {
        (n == "CAIRN_DB").then(|| "postgres://x".to_owned())
    })
    .expect("custom url_env");
    assert_eq!(l.config.database.url_env, "CAIRN_DB");
}

#[test]
fn inbox_appeal_window_is_1_to_120_months_else_exit_78() {
    assert_eq!(ok(MINIMAL).config.inbox.appeal_window_months, 6);
    for n in [1, 6, 120] {
        let l = ok(&set("inbox", &format!("appeal_window_months = {n}")));
        assert!(l.set_aside.is_empty(), "{:?}", l.set_aside);
        assert_eq!(l.config.inbox.appeal_window_months, n);
    }
    for bad in ["0", "121", "-1", "6.5", "\"6\""] {
        let e = err(&set("inbox", &format!("appeal_window_months = {bad}")));
        assert!(
            matches!(&e, ConfigError::Invalid { key, .. } if key == "inbox.appeal_window_months"),
            "{bad}: {e:?}"
        );
        assert_eq!(e.exit_code(), 78, "{bad}");
    }
    let l = ok(&set("inbox", "other = 1"));
    assert_eq!(set_aside_keys(&l), ["inbox.other"]);
}

/// `[strikes] suspension`, `[tags] report_tags_disabled` and
/// `[inbox] policy_default_url`, each exit 78 when malformed.
#[test]
fn strikes_tags_and_inbox_policy_keys() {
    let c = ok(MINIMAL).config;
    assert_eq!(c.strikes.suspension.warning(), None);
    assert!(!c.tags.report_tags_disabled);
    assert_eq!(c.inbox.policy_default_url.as_str(), DEFAULT_POLICY_URL);
    let c = ok(&set("strikes", r#"suspension = "1:24,4:72,5:Infinity""#)).config;
    assert_eq!(
        (
            c.strikes.suspension.warning(),
            c.strikes.suspension.at_risk()
        ),
        (Some(4), Some(5))
    );
    assert!(
        ok(&set("tags", "report_tags_disabled = true"))
            .config
            .tags
            .report_tags_disabled
    );
    assert_eq!(ok(MINIMAL).config.tags.language_tag_record_types, None);
    for (list, taken, not) in [
        (
            r#"[" app.bsky.* ", "site.standard.document"]"#,
            &["app.bsky.feed.post", "site.standard.document"][..],
            &["app.bskyextra.feed.post", "site.standard.documents"][..],
        ),
        (r#"["*"]"#, &["app.bsky.feed.post"], &[]),
        ("[]", &[], &["app.bsky.feed.post"]),
    ] {
        let c = ok(&set("tags", &format!("language_tag_record_types = {list}"))).config;
        let types = c.tags.language_tag_record_types.unwrap();
        assert!(taken.iter().all(|t| types.takes(t)), "{list}");
        assert!(!not.iter().any(|t| types.takes(t)), "{list}");
    }
    let c = ok(&set(
        "inbox",
        r#"policy_default_url = "https://guide.example/rules""#,
    ))
    .config;
    assert_eq!(
        c.inbox.policy_default_url.as_str(),
        "https://guide.example/rules"
    );
    for (section, line, key) in [
        ("strikes", r#"suspension = "1:1.5""#, "strikes.suspension"),
        ("strikes", r#"suspension = "junk""#, "strikes.suspension"),
        ("strikes", "suspension = 3", "strikes.suspension"),
        (
            "inbox",
            r#"policy_default_url = "http://guide.example""#,
            "inbox.policy_default_url",
        ),
        (
            "tags",
            r#"report_tags_disabled = "yes""#,
            "tags.report_tags_disabled",
        ),
        (
            "tags",
            r#"language_tag_record_types = "app.bsky.*""#,
            "tags.language_tag_record_types",
        ),
        (
            "tags",
            r#"language_tag_record_types = ["*", "app.*"]"#,
            "tags.language_tag_record_types[1]",
        ),
        (
            "tags",
            r#"language_tag_record_types = ["app.bsky.feed.post,x"]"#,
            "tags.language_tag_record_types[0]",
        ),
        (
            "tags",
            r#"language_tag_record_types = ["app.*.post"]"#,
            "tags.language_tag_record_types[0]",
        ),
        (
            "tags",
            r#"language_tag_record_types = [""]"#,
            "tags.language_tag_record_types[0]",
        ),
        (
            "tags",
            "language_tag_record_types = [1]",
            "tags.language_tag_record_types[0]",
        ),
    ] {
        let e = err(&set(section, line));
        assert!(
            matches!(&e, ConfigError::Invalid { key: k, .. } if k == key),
            "{line}: {e:?}"
        );
        assert_eq!(e.exit_code(), crate::error::exit::CONFIG);
    }
}

/// `[umbrae] enabled` and `[prism] umbrae_posts`: both off by default, on
/// as written, and a bad value set aside for off.
#[test]
fn umbrae_and_umbrae_post_keys() {
    let c = ok(MINIMAL).config;
    assert!(!c.umbrae.enabled);
    assert_eq!(c.prism.umbrae_posts, UmbraePosts::Off);
    #[cfg(feature = "umbrae")]
    {
        let l = ok(&set("umbrae", "enabled = true"));
        assert!(l.set_aside.is_empty(), "{:?}", l.set_aside);
        assert!(l.config.umbrae.enabled);
    }
    #[cfg(not(feature = "umbrae"))]
    {
        // A build without Umbrae support refuses to be told it is on.
        let e = err(&set("umbrae", "enabled = true"));
        assert_eq!(e.exit_code(), 78);
        assert!(
            e.to_string()
                .starts_with("umbrae.enabled: this build has no Umbrae support"),
            "{e}"
        );
    }
    assert!(!ok(&set("umbrae", "enabled = false")).config.umbrae.enabled);
    for (v, want) in [("off", UmbraePosts::Off), ("read", UmbraePosts::Read)] {
        let l = ok(&set("prism", &format!("umbrae_posts = \"{v}\"")));
        assert!(l.set_aside.is_empty(), "{:?}", l.set_aside);
        assert_eq!(l.config.prism.umbrae_posts, want);
        assert_eq!(want.as_str(), v);
    }
    for (section, line, key) in [
        ("umbrae", r#"enabled = "true""#, "umbrae.enabled"),
        ("umbrae", "enabled = 1", "umbrae.enabled"),
        ("umbrae", "other = true", "umbrae.other"),
        ("prism", r#"umbrae_posts = "on""#, "prism.umbrae_posts"),
        ("prism", "umbrae_posts = true", "prism.umbrae_posts"),
    ] {
        let l = ok(&set(section, line));
        assert_eq!(set_aside_keys(&l), [key], "{line}");
        assert!(!l.config.umbrae.enabled, "{line}");
        assert_eq!(l.config.prism.umbrae_posts, UmbraePosts::Off, "{line}");
    }
}

/// `[chat]`: both keys or neither; an http URL or a bad DID is exit 78.
#[test]
fn chat_url_and_did_come_together() {
    assert_eq!(ok(MINIMAL).config.chat, None);
    let l = ok(&with(
        "[chat]\nurl = \"https://api.bsky.chat\"\ndid = \"did:web:api.bsky.chat\"",
    ));
    assert!(l.set_aside.is_empty(), "{:?}", l.set_aside);
    let c = l.config.chat.unwrap();
    assert_eq!(c.url.as_str(), "https://api.bsky.chat");
    assert_eq!(c.did.as_str(), "did:web:api.bsky.chat");
    for (extra, key) in [
        ("[chat]\nurl = \"https://api.bsky.chat\"", "chat.did"),
        ("[chat]\ndid = \"did:web:api.bsky.chat\"", "chat.url"),
        (
            "[chat]\nurl = \"http://api.bsky.chat\"\ndid = \"did:web:api.bsky.chat\"",
            "chat.url",
        ),
        (
            "[chat]\nurl = \"https://api.bsky.chat\"\ndid = \"api.bsky.chat\"",
            "chat.did",
        ),
    ] {
        let e = err(&with(extra));
        assert_eq!(e.exit_code(), 78, "{extra}");
        assert!(e.to_string().contains(key), "{e}");
    }
}

/// `[service] profile_link`: default the Bluesky profile; an https template
/// with `{actor}` once loads as written; anything else is exit 78.
#[test]
fn service_profile_link() {
    assert_eq!(
        ok(MINIMAL).config.service.profile_link,
        DEFAULT_PROFILE_LINK
    );
    let c = ok(&set(
        "service",
        r#"profile_link = "https://horizon.example.com/profile/{actor}""#,
    ))
    .config;
    assert_eq!(
        c.service.profile_link,
        "https://horizon.example.com/profile/{actor}"
    );
    for line in [
        r#"profile_link = "http://horizon.example.com/profile/{actor}""#,
        r#"profile_link = "https://horizon.example.com/profile/""#,
        r#"profile_link = "https://horizon.example.com/{actor}/{actor}""#,
        r#"profile_link = "not a url {actor}""#,
        "profile_link = 3",
    ] {
        let e = err(&set("service", line));
        assert!(
            matches!(&e, ConfigError::Invalid { key, .. } if key == "service.profile_link"),
            "{line}: {e:?}"
        );
        assert_eq!(e.exit_code(), crate::error::exit::CONFIG);
    }
}

/// `[service] horizon_url`: absent by default; an https origin loads without
/// its trailing slash; anything else is exit 78.
#[test]
fn service_horizon_url() {
    assert_eq!(ok(MINIMAL).config.service.horizon_url, None);
    let c = ok(&set(
        "service",
        r#"horizon_url = "https://horizon.example.com/""#,
    ))
    .config;
    assert_eq!(
        c.service.horizon_url.as_deref(),
        Some("https://horizon.example.com")
    );
    for line in [
        r#"horizon_url = "http://horizon.example.com""#,
        r#"horizon_url = "https://horizon.example.com/profile""#,
        r#"horizon_url = "not a url""#,
        "horizon_url = 3",
    ] {
        let e = err(&set("service", line));
        assert!(
            matches!(&e, ConfigError::Invalid { key, .. } if key == "service.horizon_url"),
            "{line}: {e:?}"
        );
        assert_eq!(e.exit_code(), crate::error::exit::CONFIG);
    }
}

/// `[service] horizon_origins`: empty by default; a list of https origins
/// loads, each without its trailing slash; a malformed entry, or a value
/// that is not a list, is exit 78.
#[test]
fn service_horizon_origins() {
    assert!(ok(MINIMAL).config.service.horizon_origins.is_empty());
    let c = ok(&set(
        "service",
        r#"horizon_origins = ["https://preview.horizon.example/", "https://test.horizon.example"]"#,
    ))
    .config;
    assert_eq!(
        c.service.horizon_origins,
        [
            "https://preview.horizon.example",
            "https://test.horizon.example"
        ]
    );
    for (line, want) in [
        (
            r#"horizon_origins = ["https://ok.example", "http://preview.horizon.example"]"#,
            "service.horizon_origins[1]",
        ),
        (
            r#"horizon_origins = ["https://preview.horizon.example/app"]"#,
            "service.horizon_origins[0]",
        ),
        (
            r#"horizon_origins = ["https://preview.horizon.example/?q=1"]"#,
            "service.horizon_origins[0]",
        ),
        (
            r#"horizon_origins = ["not a url"]"#,
            "service.horizon_origins[0]",
        ),
        ("horizon_origins = [3]", "service.horizon_origins[0]"),
        (
            r#"horizon_origins = "https://preview.horizon.example""#,
            "service.horizon_origins",
        ),
    ] {
        let e = err(&set("service", line));
        assert!(
            matches!(&e, ConfigError::Invalid { key, .. } if key == want),
            "{line}: {e:?}"
        );
        assert_eq!(e.exit_code(), crate::error::exit::CONFIG);
    }
}

/// `[stats]` defaults 15 / 180 / 5; a bad value is exit 78,
/// never set aside; an interval of 0 or below loads (it disables the
/// computer).
#[test]
fn stats_keys_fail_the_load_when_bad() {
    let l = ok(MINIMAL);
    assert_eq!(l.config.stats, StatsConfig::default());
    assert_eq!(
        (
            l.config.stats.computer_interval_minutes,
            l.config.stats.reporter_window_days,
            l.config.stats.finalize_after_minutes
        ),
        (15, 180, 5)
    );
    let good = [
        ("computer_interval_minutes = 0", 0, 180, 5),
        ("computer_interval_minutes = -3", -3, 180, 5),
        ("computer_interval_minutes = 60", 60, 180, 5),
        ("reporter_window_days = 1", 15, 1, 5),
        ("finalize_after_minutes = 0", 15, 180, 0),
        ("finalize_after_minutes = 1439", 15, 180, 1439),
    ];
    for (line, i, w, f) in good {
        let l = ok(&set("stats", line));
        assert!(l.set_aside.is_empty(), "{line}: {:?}", l.set_aside);
        let s = &l.config.stats;
        assert_eq!(
            (
                s.computer_interval_minutes,
                s.reporter_window_days,
                s.finalize_after_minutes
            ),
            (i, w, f),
            "{line}"
        );
    }
    for (line, key) in [
        ("reporter_window_days = 0", "stats.reporter_window_days"),
        ("reporter_window_days = -1", "stats.reporter_window_days"),
        ("reporter_window_days = 1.5", "stats.reporter_window_days"),
        (
            r#"reporter_window_days = "180""#,
            "stats.reporter_window_days",
        ),
        (
            "computer_interval_minutes = 1.5",
            "stats.computer_interval_minutes",
        ),
        (
            r#"computer_interval_minutes = "15""#,
            "stats.computer_interval_minutes",
        ),
        (
            "computer_interval_minutes = 2147483648",
            "stats.computer_interval_minutes",
        ),
        (
            "finalize_after_minutes = 1440",
            "stats.finalize_after_minutes",
        ),
        (
            "finalize_after_minutes = -1",
            "stats.finalize_after_minutes",
        ),
        (
            "finalize_after_minutes = 2.0",
            "stats.finalize_after_minutes",
        ),
    ] {
        let e = err(&set("stats", line));
        assert!(
            matches!(&e, ConfigError::Invalid { key: k, .. } if k == key),
            "{line}: {e:?}"
        );
        assert_eq!(e.exit_code(), crate::error::exit::CONFIG);
    }
    let l = ok(&set("stats", "other = 1"));
    assert_eq!(set_aside_keys(&l), ["stats.other"]);
}

/// `[ui] email_pds_domains` defaults to `[]`; a list
/// of domains loads lower-cased; `strike_email_template_id` is a decimal
/// string; a bad value of either is set aside, never exit 78.
#[test]
fn ui_email_keys_are_set_aside_when_bad() {
    let c = ok(MINIMAL).config;
    assert!(c.ui.email_pds_domains.is_empty());
    assert_eq!(c.ui.strike_email_template_id, None);
    let l = ok(&set(
        "ui",
        "email_pds_domains = [\"pds-host.example\", \"PDS.Example\", 3, \"\"]\nstrike_email_template_id = \"3\"",
    ));
    assert_eq!(
        l.config.ui.email_pds_domains,
        vec!["pds-host.example".to_owned(), "pds.example".to_owned()]
    );
    assert_eq!(l.config.ui.strike_email_template_id, Some(3));
    let keys = set_aside_keys(&l);
    assert!(keys.contains(&"ui.email_pds_domains[2]"), "{keys:?}");
    assert!(keys.contains(&"ui.email_pds_domains[3]"), "{keys:?}");
    for bad in ["\"abc\"", "\"-1\"", "\"0\"", "\"1.5\"", "\"\"", "3"] {
        let l = ok(&set("ui", &format!("strike_email_template_id = {bad}")));
        assert_eq!(l.config.ui.strike_email_template_id, None, "{bad}");
        assert!(
            set_aside_keys(&l).contains(&"ui.strike_email_template_id"),
            "{bad}"
        );
    }
}

#[test]
fn signing_key_in_environment_is_a_startup_error() {
    let e = load(MINIMAL, &|n| match n {
        SIGNING_KEY_ENV => Some("key material".to_owned()),
        _ => env_with_db(n),
    })
    .expect_err("CAIRN_SIGNING_KEY set");
    assert_eq!(e, ConfigError::SigningKeyInEnvironment);
    assert_eq!(e.exit_code(), 78);
    assert!(!e.to_string().contains("key material"));
}

#[test]
fn set_aside_cases() {
    struct Case {
        name: &'static str,
        text: String,
        key: &'static str,
        check: fn(&Config) -> bool,
    }
    let cases = vec![
        Case {
            name: "report_claim_minutes zero",
            text: set("assignments", "report_claim_minutes = 0"),
            key: "assignments.report_claim_minutes",
            check: |c| c.assignments.report_claim_minutes == 5,
        },
        Case {
            name: "report_claim_minutes above a day",
            text: set("assignments", "report_claim_minutes = 1441"),
            key: "assignments.report_claim_minutes",
            check: |c| c.assignments.report_claim_minutes == 5,
        },
        Case {
            name: "reversal_settle_secs below 30",
            text: set("enforcement", "reversal_settle_secs = 29"),
            key: "enforcement.reversal_settle_secs",
            check: |c| c.enforcement.reversal_settle_secs == 120,
        },
        Case {
            name: "reversal_settle_secs above 3600",
            text: set("enforcement", "reversal_settle_secs = 3601"),
            key: "enforcement.reversal_settle_secs",
            check: |c| c.enforcement.reversal_settle_secs == 120,
        },
        Case {
            name: "reversal_settle_secs wrong type",
            text: set("enforcement", "reversal_settle_secs = \"2m\""),
            key: "enforcement.reversal_settle_secs",
            check: |c| c.enforcement.reversal_settle_secs == 120,
        },
        Case {
            name: "restore_grace_hours zero",
            text: set("prism", "restore_grace_hours = 0"),
            key: "prism.restore_grace_hours",
            check: |c| c.prism.restore_grace_hours == 25,
        },
        Case {
            name: "deleted_account_days negative",
            text: set("retention", "deleted_account_days = -1"),
            key: "retention.deleted_account_days",
            check: |c| c.retention.deleted_account_days == 90,
        },
        Case {
            name: "max_concurrent_image_checks zero",
            text: set("media", "max_concurrent_image_checks = 0"),
            key: "media.max_concurrent_image_checks",
            check: |c| c.media.max_concurrent_image_checks == 8,
        },
        Case {
            name: "max_concurrent_image_checks above max_concurrent_streams",
            text: set(
                "media",
                "max_concurrent_streams = 4\nmax_concurrent_image_checks = 5",
            ),
            key: "media.max_concurrent_image_checks",
            check: |c| c.media.max_concurrent_image_checks == 4,
        },
        Case {
            name: "max_concurrent_streams zero",
            text: set("media", "max_concurrent_streams = 0"),
            key: "media.max_concurrent_streams",
            check: |c| c.media.max_concurrent_streams == 32,
        },
        Case {
            name: "max_image_bytes zero",
            text: set("media", "max_image_bytes = 0"),
            key: "media.max_image_bytes",
            check: |c| c.media.max_image_bytes == 10_485_760,
        },
        Case {
            name: "media source not https",
            text: set(
                "media",
                "sources = [\"http://blobs.example/{cid}\", \"https://ok.example/{cid}\"]",
            ),
            key: "media.sources[0]",
            check: |c| c.media.sources == ["https://ok.example/{cid}"],
        },
        Case {
            name: "relay not wss",
            text: set(
                "relays",
                "urls = [\"https://bsky.network\", \"wss://relay.example\"]",
            ),
            key: "relays.urls[0]",
            check: |c| {
                c.relays
                    .urls
                    .iter()
                    .map(NormalizedUrl::as_str)
                    .collect::<Vec<_>>()
                    == ["wss://relay.example"]
            },
        },
        Case {
            name: "verify_fetches_per_minute zero",
            text: set("relays", "verify_fetches_per_minute = 0"),
            key: "relays.verify_fetches_per_minute",
            check: |c| c.relays.verify_fetches_per_minute == 60,
        },
        Case {
            name: "relays not a list",
            text: set("relays", "urls = \"wss://relay.example\""),
            key: "relays.urls",
            check: |c| c.relays.urls == default_relays(),
        },
        Case {
            name: "unknown public source kind",
            text: set("snapshot", "public_sources = [\"pds\", \"relay\"]"),
            key: "snapshot.public_sources[1]",
            check: |c| c.snapshot.public_sources == [PublicSource::Pds],
        },
        Case {
            name: "record_cache not https",
            text: set(
                "snapshot",
                "public_sources = [\"record_cache:http://cache.example\"]",
            ),
            key: "snapshot.public_sources[0]",
            check: |c| c.snapshot.public_sources.is_empty(),
        },
        Case {
            name: "e5 other than absent",
            text: set("snapshot", "e5 = \"present\""),
            key: "snapshot.e5",
            check: |c| !c.snapshot.e5_absent,
        },
        Case {
            name: "hydration url not https",
            text: set("hydration", "appview_url = \"http://appview.example\""),
            key: "hydration.appview_url",
            check: |c| c.hydration.appview_url.is_none(),
        },
        Case {
            name: "unknown key",
            text: set("service", "colour = \"blue\""),
            key: "service.colour",
            check: |_| true,
        },
        Case {
            name: "unknown section",
            text: with("[extras]\nx = 1\n"),
            key: "extras",
            check: |_| true,
        },
        Case {
            name: "section not a table",
            text: format!("media = 3\n{MINIMAL}"),
            key: "media",
            check: |c| c.media.max_concurrent_streams == 32,
        },
        Case {
            name: "unknown key in a pds target",
            text: with(
                "[[enforcement.pds]]\nurl = \"https://pds.example\"\ndid = \"did:web:pds.example\"\nweight = 2\n",
            ),
            key: "enforcement.pds[0].weight",
            check: |c| c.enforcement.pds.len() == 1,
        },
        Case {
            name: "empty oauth_client_name",
            text: set("ui", "oauth_client_name = \"\""),
            key: "ui.oauth_client_name",
            check: |c| c.ui.oauth_client_name == "cairn",
        },
    ];
    for case in cases {
        let l = ok(&case.text);
        assert_eq!(
            set_aside_keys(&l),
            [case.key],
            "{}: {:?}",
            case.name,
            l.set_aside
        );
        assert!((case.check)(&l.config), "{}: {:?}", case.name, l.config);
    }
}

#[test]
fn image_checks_default_follows_a_small_stream_limit() {
    let l = ok(&set("media", "max_concurrent_streams = 3"));
    assert!(l.set_aside.is_empty());
    assert_eq!(l.config.media.max_concurrent_image_checks, 3);
    let l = ok(&set(
        "media",
        "max_concurrent_streams = 3\nmax_concurrent_image_checks = 3",
    ));
    assert!(l.set_aside.is_empty());
    assert_eq!(l.config.media.max_concurrent_image_checks, 3);
}

#[test]
fn empty_relay_list_disables_the_log() {
    let l = ok(&set("relays", "urls = []"));
    assert!(l.set_aside.is_empty());
    assert!(l.config.relays.urls.is_empty());
}

/// `[relays] hosting_events` is on by default, takes `false`, and fails the
/// load on anything but a boolean.
#[test]
fn the_hosting_events_switch() {
    assert!(ok(MINIMAL).config.relays.hosting_events);
    let off = ok(&set("relays", "hosting_events = false"));
    assert!(off.set_aside.is_empty());
    assert!(!off.config.relays.hosting_events);
    assert!(matches!(
        err(&set("relays", "hosting_events = \"no\"")),
        ConfigError::Invalid { key, .. } if key == "relays.hosting_events"
    ));
}

#[test]
fn the_database_url_never_prints() {
    let l = ok(MINIMAL);
    let dump = format!("{:?}", l.config);
    assert!(!dump.contains("secretpw"), "{dump}");
}

#[test]
fn modes_are_ordered_narrow_to_wide() {
    assert!(Mode::KryphocronOnly < Mode::Community);
    assert!(Mode::Community < Mode::Full);
    for m in [Mode::KryphocronOnly, Mode::Community, Mode::Full] {
        assert_eq!(Mode::parse(m.as_str()), Some(m));
    }
}

#[test]
fn normalization() {
    for (input, want) in [
        ("https://PDS.Example.com", "https://pds.example.com"),
        ("HTTPS://pds.example.com/", "https://pds.example.com"),
        ("https://pds.example.com:443", "https://pds.example.com"),
        ("https://pds.example.com:443/", "https://pds.example.com"),
        (
            "https://pds.example.com:8443/",
            "https://pds.example.com:8443",
        ),
        ("http://pds.example.com:80", "http://pds.example.com"),
        ("wss://relay.example:443/", "wss://relay.example"),
        (
            "https://pds.example.com/base//",
            "https://pds.example.com/base",
        ),
        (
            "https://pds.example.com/Base",
            "https://pds.example.com/Base",
        ),
        ("  https://pds.example.com  ", "https://pds.example.com"),
    ] {
        assert_eq!(normalize_url(input).unwrap().as_str(), want, "{input}");
    }
    assert_eq!(
        normalize_url("https://a.example/").unwrap(),
        normalize_url("HTTPS://A.EXAMPLE:443").unwrap()
    );
    for bad in [
        "pds.example.com",
        "https://",
        "https://user:pw@pds.example.com",
        "https://pds.example.com/#frag",
    ] {
        assert!(normalize_url(bad).is_err(), "{bad}");
    }
    assert!(NormalizedUrl::https("http://a.example").is_err());
    assert!(NormalizedUrl::with_scheme("https://a.example", "wss").is_err());
}

#[test]
fn origins_hosts_and_authorities() {
    for (input, authority, host, origin) in [
        ("https://A.example", "a.example", "a.example", true),
        ("https://a.example:443/", "a.example", "a.example", true),
        (
            "https://a.example:8443",
            "a.example:8443",
            "a.example",
            true,
        ),
        ("https://a.example/x", "a.example", "a.example", false),
        ("https://a.example?q=1", "a.example", "a.example", false),
        ("https://[::1]:8443", "[::1]:8443", "[::1]", true),
    ] {
        let u = NormalizedUrl::https(input).unwrap();
        assert_eq!(
            (u.authority(), u.host(), u.is_origin()),
            (authority, host, origin),
            "{input}"
        );
    }
}

#[test]
fn an_unknown_kryphocron_labeler_key_is_set_aside() {
    let l = ok(&set("kryphocron_labeler", "colour = \"blue\""));
    assert_eq!(set_aside_keys(&l), ["kryphocron_labeler.colour"]);
}

/// `[blob_divert]`: absent is no divert; `url` and `password_file` come
/// together, one without the other naming the missing key; `url` is https;
/// `max_bytes` defaults to 300 MiB and must be positive.
#[test]
fn the_divert_section_needs_its_url_and_password_together() {
    assert_eq!(ok(MINIMAL).config.blob_divert, None);
    let both = ok(&with(
        "[blob_divert]\nurl = \"https://divert.example\"\npassword_file = \"/etc/cairn/divert.password\"",
    ));
    let d = both.config.blob_divert.unwrap();
    assert_eq!(d.url.as_str(), "https://divert.example");
    assert_eq!(d.max_bytes, DEFAULT_DIVERT_MAX_BYTES);
    assert_eq!(
        err(&with("[blob_divert]\nurl = \"https://divert.example\"")),
        ConfigError::Missing("blob_divert.password_file".into())
    );
    assert_eq!(
        err(&with("[blob_divert]\npassword_file = \"/p\"")),
        ConfigError::Missing("blob_divert.url".into())
    );
    assert!(matches!(
        err(&with(
            "[blob_divert]\nurl = \"http://divert.example\"\npassword_file = \"/p\""
        )),
        ConfigError::Invalid { .. }
    ));
    assert!(matches!(
        err(&with(
            "[blob_divert]\nurl = \"https://divert.example\"\npassword_file = \"/p\"\nmax_bytes = 0"
        )),
        ConfigError::Invalid { .. }
    ));
}

/// `[cdn]`: absent is no sender; the templates and endpoint are kept
/// verbatim; each sender needs its keys, Bunny and CloudFront the
/// templates and Bunny the endpoint, each refusal naming the key.
#[test]
fn the_cdn_senders_need_their_keys_and_templates() {
    assert_eq!(ok(MINIMAL).config.cdn, CdnConfig::default());
    let all = ok(&with(
        "[cdn]\npaths = [\"/img/a/plain/%s/%s@jpeg\", \" /b/%s\"]\n\
         image_uri_endpoint = \"https://cdn.example.com/img/\"\n\
         [cdn.bunny]\naccess_key_file = \"/etc/cairn/bunny.key\"\n\
         [cdn.cloudfront]\ndistribution_id = \"E2EXAMPLE\"\ncredentials_file = \"/etc/cairn/aws\"\n\
         [cdn.video]\nurl = \"https://video.example/invalidate\"\nkey_file = \"/etc/cairn/video.key\"",
    ))
    .config
    .cdn;
    assert_eq!(all.paths, ["/img/a/plain/%s/%s@jpeg", " /b/%s"], "verbatim");
    assert_eq!(
        all.image_uri_endpoint.as_deref(),
        Some("https://cdn.example.com/img/")
    );
    assert_eq!(all.cloudfront.as_ref().unwrap().profile, "default");
    assert_eq!(
        all.video.as_ref().unwrap().url,
        "https://video.example/invalidate"
    );
    assert!(all.any_sender());
    let key = |e: ConfigError| match e {
        ConfigError::Invalid { key, .. } | ConfigError::Missing(key) => key,
        other => panic!("{other:?}"),
    };
    for (text, named) in [
        (
            "[cdn]\nimage_uri_endpoint = \"https://c.example\"\n[cdn.bunny]\naccess_key_file = \"/k\"",
            "cdn.paths",
        ),
        (
            "[cdn]\npaths = [\"/%s\"]\n[cdn.bunny]\naccess_key_file = \"/k\"",
            "cdn.image_uri_endpoint",
        ),
        (
            "[cdn]\npaths = [\"/%s\"]\nimage_uri_endpoint = \"https://c.example\"\n[cdn.bunny]",
            "cdn.bunny.access_key_file",
        ),
        (
            "[cdn.cloudfront]\ndistribution_id = \"E2\"\ncredentials_file = \"/c\"",
            "cdn.paths",
        ),
        (
            "[cdn]\npaths = [\"/%s\"]\n[cdn.cloudfront]\ndistribution_id = \"E/2\"\ncredentials_file = \"/c\"",
            "cdn.cloudfront.distribution_id",
        ),
        (
            "[cdn.video]\nurl = \"http://video.example\"\nkey_file = \"/k\"",
            "cdn.video.url",
        ),
        (
            "[cdn.video]\nurl = \"https://video.example\"",
            "cdn.video.key_file",
        ),
        ("[cdn]\npaths = \"/%s\"", "cdn.paths"),
        ("[cdn]\npaths = [1]", "cdn.paths[0]"),
        (
            "[cdn]\nimage_uri_endpoint = \"ftp://c.example\"",
            "cdn.image_uri_endpoint",
        ),
    ] {
        assert_eq!(key(err(&with(text))), named, "{text}");
    }
    // Video needs neither the templates nor the endpoint.
    let video = ok(&with(
        "[cdn.video]\nurl = \"https://video.example\"\nkey_file = \"/k\"",
    ));
    assert!(video.config.cdn.paths.is_empty());
}

/// The enforcement keys: a PDS target's `headers_file`, the AppView
/// targets (which take no headers file), `admin_pds`, `[team]` and
/// `[inbox] start_at`.
#[test]
fn the_appview_headers_team_and_inbox_keys_load() {
    let l = ok(&with(
        "[enforcement]\nadmin_pds = \"did:web:b.example\"\n\
         [[enforcement.pds]]\nurl = \"https://a.example\"\ndid = \"did:web:a.example\"\n\
         headers_file = \"/etc/cairn/a.headers\"\n\
         [[enforcement.pds]]\nurl = \"https://b.example\"\ndid = \"did:web:b.example\"\n\
         [[enforcement.appview]]\nurl = \"https://appview.example\"\ndid = \"did:web:appview.example\"\n\
         headers_file = \"/etc/cairn/x.headers\"\n\
         [team]\nonline_window_secs = 60\nonline_excluded_dids = [\"did:plc:azaaaaaaaaaaaaaaaaaaaaaa\", \"did:plc:azaaaaaaaaaaaaaaaaaaaaaa\"]\n",
    ));
    let e = &l.config.enforcement;
    assert_eq!(
        e.pds_headers,
        [Some(std::path::PathBuf::from("/etc/cairn/a.headers")), None]
    );
    assert_eq!(e.appview.len(), 1);
    assert_eq!(
        e.admin_target().unwrap().current.did.as_str(),
        "did:web:b.example"
    );
    assert!(set_aside_keys(&l).contains(&"enforcement.appview[0].headers_file"));
    assert_eq!(l.config.team.online_window_secs, 60);
    assert_eq!(l.config.team.online_excluded_dids.len(), 1);
    let c = ok(&set(
        "inbox",
        r#"appealable_tags = [" limited ", "", "limited", "b"]"#,
    ))
    .config;
    assert_eq!(c.inbox.appealable_tags, ["limited", "b"]);
    assert!(!c.inbox.push_enabled, "off by default");
    assert!(
        ok(&set("inbox", "push_enabled = true"))
            .config
            .inbox
            .push_enabled
    );
    err(&set("inbox", r#"push_enabled = "true""#));
    for bad in [r#"appealable_tags = "limited""#, "appealable_tags = [1]"] {
        let e = err(&set("inbox", bad));
        assert!(
            matches!(&e, ConfigError::Invalid { key, .. } if key == "inbox.appealable_tags"),
            "{bad}: {e:?}"
        );
    }
    let c = ok(&set("inbox", "start_at = \"2026-01-01T00:00:00Z\"")).config;
    assert_eq!(
        c.inbox.start_at.unwrap().to_rfc3339(),
        "2026-01-01T00:00:00+00:00"
    );
    let d = ok(MINIMAL).config;
    assert_eq!(d.team, TeamConfig::default());
    assert!(d.enforcement.admin_target().is_none() && d.inbox.start_at.is_none());
}
