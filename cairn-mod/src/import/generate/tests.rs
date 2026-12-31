use std::path::PathBuf;

use super::*;

// A throwaway test key (the signature corpus's, published in
// tests/fixtures/signature-corpus/KEY.json): it guards nothing.
pub(crate) const KEY_HEX: &str = "b7e3f1c9a2d84ef50712436589bc1d8f023147b68cafed94a8b603c7159d4e2a";
const TARGET: &str = "postgres://cairn@db/cairn";

/// The env every case starts from: what Ozone needs to start.
pub(crate) fn base() -> Vec<(&'static str, String)> {
    vec![
        ("OZONE_SERVER_DID", "did:web:mod.example.com".into()),
        ("OZONE_PUBLIC_URL", "https://mod.example.com".into()),
        ("OZONE_SIGNING_KEY_HEX", KEY_HEX.into()),
        ("OZONE_DID_PLC_URL", "https://plc.directory".into()),
        ("OZONE_APPVIEW_URL", "https://api.bsky.app".into()),
        ("OZONE_APPVIEW_DID", "did:web:api.bsky.app".into()),
        ("OZONE_ADMIN_PASSWORD", "hunter2".into()),
        ("OZONE_DB_POSTGRES_URL", "postgresql://o:p@pg/ozone".into()),
    ]
}

fn env_of(vars: &[(&'static str, String)]) -> EnvFile {
    EnvFile::from_pairs(vars.iter().map(|(k, v)| (*k, v.as_str())))
}

fn with(mut vars: Vec<(&'static str, String)>, more: &[(&'static str, &str)]) -> EnvFile {
    for (k, v) in more {
        vars.retain(|(n, _)| n != k);
        vars.push((k, (*v).to_owned()));
    }
    env_of(&vars)
}

fn plan(env: &EnvFile) -> Result<EnvPlan, Refusal> {
    check(env, Context::default())
}

fn dir() -> PathBuf {
    PathBuf::from("/etc/cairn")
}

/// The text a plan renders to, and that text loaded.
fn rendered(p: &EnvPlan) -> (String, Result<Loaded, Refusal>) {
    let d = dir();
    let text = render(
        p,
        &Render {
            source_version: "_20250101T000000000Z",
            snapshot_at: "2026-11-23T00:00:00+00:00",
            pds_url: Some("https://pds.example.com"),
            repo_key: Some("did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"),
            kryphocron_twin_did: "did:web:mod-kryphocron.example.com",
            kryphocron_twin_origin: "https://mod-kryphocron.example.com",
            prism_did: "did:web:prism.example",
            config_dir: &d,
            key_dir: Path::new("/var/lib/cairn/labeler-keys"),
        },
    );
    let loaded = verify(&text, DEFAULT_DATABASE_URL_ENV, TARGET, None);
    (text, loaded)
}

fn reasons(p: &EnvPlan) -> Vec<&'static str> {
    p.items.iter().map(|i| i.reason).collect()
}

/// A full env: every variable mapped or listed, every feature on, and the
/// generated text loads with cairn's loader exactly as written, nothing set
/// aside.
#[test]
fn a_full_env_generates_a_config_that_loads_with_nothing_set_aside() {
    let env = with(
        base(),
        &[
            ("OZONE_APPVIEW_PUSH_EVENTS", "true"),
            ("OZONE_PDS_URL", "https://pds.example.com"),
            ("OZONE_PDS_DID", "did:web:pds.example.com"),
            ("OZONE_PDS_HEADERS", "x-a:1,x-b: c:d "),
            ("OZONE_CHAT_URL", "https://chat.example.com"),
            ("OZONE_CHAT_DID", "did:web:chat.example.com"),
            ("OZONE_BLOB_DIVERT_URL", "https://divert.example.com"),
            ("OZONE_BLOB_DIVERT_ADMIN_PASSWORD", "divert-secret"),
            ("OZONE_BLOB_DIVERT_MAX_BYTES", "1000"),
            ("OZONE_VERIFIER_URL", "https://bsky.social"),
            ("OZONE_VERIFIER_DID", "did:plc:verifierzaaaaaaaaaaaaaaa"),
            ("OZONE_VERIFIER_PASSWORD", "verifier-secret"),
            (
                "OZONE_JETSTREAM_URL",
                "wss://jetstream.example.com/subscribe",
            ),
            ("OZONE_CDN_PATHS", "/img/%s/%s,/img2/%s/%s"),
            ("OZONE_IMG_URI_ENDPOINT", "https://cdn.example.com/img"),
            ("OZONE_BUNNY_ACCESS_KEY", "bunny-secret"),
            ("OZONE_CF_DISTRIBUTION_ID", "E123ABC"),
            ("AWS_ACCESS_KEY_ID", "AKID"),
            ("AWS_SECRET_ACCESS_KEY", "aws-secret"),
            ("AWS_SESSION_TOKEN", "token"),
            (
                "OZONE_VIDEO_INVALIDATION_URL",
                "https://video.example.com/x",
            ),
            ("OZONE_VIDEO_INVALIDATION_KEY", "video-secret"),
            (
                "OZONE_ONLINE_MEMBERS_EXCLUDED_DIDS",
                " did:plc:azaaaaaaaaaaaaaaaaaaaaaa ,did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
            ),
            ("OZONE_ONLINE_MEMBERS_ACTIVE_WINDOW_MS", "1500"),
            ("OZONE_REPORT_TAGS_DISABLED", "1"),
            ("OZONE_LANGUAGE_TAG_RECORD_TYPES", "app.bsky.*, a.b.c"),
            ("OZONE_ASSIGNMENT_REPORT_DURATION_MS", "90000"),
            ("OZONE_INBOX_APPEAL_WINDOW_MONTHS", "12"),
            ("OZONE_INBOX_START_AT", "2025-01-01T00:00:00Z"),
            (
                "OZONE_INBOX_POLICY_DEFAULT_URL",
                "https://example.com/policy",
            ),
            ("OZONE_INBOX_APPEALABLE_TAGS", "limited, watched"),
            ("OZONE_INBOX_PUSH_ENABLED", "true"),
            ("NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG", "3:24,5:Infinity"),
            ("OZONE_STATS_COMPUTER_INTERVAL_MINUTES", "-1"),
            ("OZONE_REPORTER_STATS_WINDOW_DAYS", "90"),
            ("OZONE_DEV_MODE", "true"),
            ("OZONE_PORT", "3000"),
            ("OZONE_SOMETHING_NEW", "x"),
            ("OZONE_ADMIN_DIDS", "did:plc:adminzaaaaaaaaaaaaaaaaaa"),
        ],
    );
    let p = plan(&env).unwrap();
    let (text, loaded) = rendered(&p);
    let loaded = loaded.unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert!(
        loaded.set_aside.is_empty(),
        "{:?}\n{text}",
        loaded.set_aside
    );
    let c = &loaded.config;
    assert_eq!(c.service.did.as_str(), "did:web:mod.example.com");
    assert_eq!(
        c.service.signing_key_path.as_deref(),
        Some(Path::new("/etc/cairn/label.key"))
    );
    assert_eq!(
        c.kryphocron_labeler.did.as_str(),
        "did:web:mod-kryphocron.example.com"
    );
    assert_eq!(c.enforcement.pds.len(), 1);
    assert_eq!(
        c.enforcement.pds_headers,
        [Some(PathBuf::from("/etc/cairn/pds-headers"))]
    );
    assert_eq!(c.enforcement.appview.len(), 1);
    assert_eq!(
        c.enforcement
            .admin_pds
            .as_ref()
            .map(crate::config::Did::as_str),
        Some("did:web:pds.example.com")
    );
    assert!(c.chat.is_some());
    assert_eq!(c.blob_divert.as_ref().unwrap().max_bytes, 1000);
    let v = c.verification.as_ref().unwrap();
    assert!(v.publish_to_prism && v.every_issuer() && v.jetstream_url.is_some());
    assert_eq!(c.cdn.paths, ["/img/%s/%s", "/img2/%s/%s"]);
    assert!(c.cdn.bunny.is_some() && c.cdn.cloudfront.is_some() && c.cdn.video.is_some());
    assert_eq!(c.team.online_window_secs, 2, "ms rounded up to seconds");
    assert_eq!(
        c.team.online_excluded_dids.len(),
        1,
        "trimmed and deduplicated"
    );
    assert!(c.tags.report_tags_disabled);
    let types = c.tags.language_tag_record_types.as_ref().unwrap();
    assert!(types.takes("app.bsky.feed.post") && types.takes("a.b.c") && !types.takes("a.b.d"));
    assert_eq!(c.assignments.report_claim_minutes, 2);
    assert_eq!(c.inbox.appeal_window_months, 12);
    assert!(c.inbox.start_at.is_some());
    assert_eq!(c.inbox.appealable_tags, ["limited", "watched"]);
    assert!(c.inbox.push_enabled);
    assert_eq!(c.stats.computer_interval_minutes, 0, "-1 is cairn's off");
    assert_eq!(c.stats.reporter_window_days, 90);
    assert!(c.relays.hosting_events);
    assert_eq!(
        c.labelers.key_dir.as_deref(),
        Some(Path::new("/var/lib/cairn/labeler-keys"))
    );

    let r = reasons(&p);
    for want in [
        "env_report_claim_adjusted",
        "env_admin_password_dropped",
        "env_dev_mode_ignored",
        "env_unknown",
        "cdn_session_token_expires",
    ] {
        assert!(r.contains(&want), "{want} in {r:?}");
    }
    // Every not-carried variable is listed in the file, with no secret
    // anywhere in it.
    for var in [
        "OZONE_ADMIN_PASSWORD",
        "OZONE_PORT",
        "OZONE_SOMETHING_NEW",
        "OZONE_ADMIN_DIDS",
    ] {
        assert!(text.contains(var), "{var}\n{text}");
    }
    for secret in [
        "hunter2",
        "divert-secret",
        "verifier-secret",
        "bunny-secret",
        "aws-secret",
        "video-secret",
        KEY_HEX,
        "c:d",
    ] {
        assert!(!text.contains(secret), "{secret} in the config\n{text}");
        assert!(!format!("{p:?}").contains(secret), "{secret} in Debug");
    }
    // The secret files, in order, at 0600.
    let files = secret_files(&p, &dir());
    let names: Vec<_> = files
        .iter()
        .map(|f| f.path.file_name().unwrap().to_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        names,
        [
            PDS_HEADERS,
            DIVERT_PASSWORD,
            VERIFIER_PASSWORD,
            BUNNY_KEY,
            AWS_CREDENTIALS,
            VIDEO_KEY
        ]
    );
    assert!(files.iter().all(|f| f.mode == SECRET_MODE));
    assert_eq!(&*files[0].contents, b"x-a:1\nx-b: c:d \n");
    let aws = std::str::from_utf8(&files[4].contents).unwrap();
    let creds = crate::cdn::secrets::parse_credentials(aws, "default").unwrap();
    assert_eq!(creds.access_key_id, "AKID");
    assert!(creds.session_token.is_some());
}

/// Each feature only under Ozone's own condition: an incomplete group is
/// commented out with its item, and its secret is not written.
#[test]
fn an_incomplete_feature_is_commented_out_with_its_item() {
    let env = with(
        base(),
        &[
            ("OZONE_VERIFIER_URL", "https://bsky.social"),
            ("OZONE_VERIFIER_DID", "did:plc:verifierzaaaaaaaaaaaaaaa"),
            ("OZONE_JETSTREAM_URL", "wss://jetstream.example.com"),
            ("OZONE_BLOB_DIVERT_URL", "https://divert.example.com"),
            ("OZONE_BUNNY_ACCESS_KEY", "k"),
            ("OZONE_CDN_PATHS", "/img/%s/%s"),
            ("OZONE_CF_DISTRIBUTION_ID", "E1"),
            ("OZONE_VIDEO_INVALIDATION_KEY", "k"),
        ],
    );
    let p = plan(&env).unwrap();
    let r = reasons(&p);
    for want in [
        "env_verifier_incomplete",
        "env_blob_divert_incomplete",
        "cdn_config_incomplete",
        "cdn_cloudfront_credentials_missing",
        "env_video_invalidation_incomplete",
    ] {
        assert!(r.contains(&want), "{want} in {r:?}");
    }
    let (text, loaded) = rendered(&p);
    let loaded = loaded.unwrap();
    assert!(loaded.set_aside.is_empty(), "{:?}", loaded.set_aside);
    let c = &loaded.config;
    assert!(c.verification.is_none() && c.blob_divert.is_none());
    assert!(c.cdn.bunny.is_none() && c.cdn.cloudfront.is_none() && c.cdn.video.is_none());
    assert!(text.contains("# [verification]"), "{text}");
    assert!(text.contains("OZONE_VERIFIER_PASSWORD not set"), "{text}");
    assert!(secret_files(&p, &dir()).is_empty());
    // No verifier: its jetstream is not carried either.
    assert!(
        p.not_carried
            .iter()
            .any(|(v, _)| v == "OZONE_JETSTREAM_URL"),
        "{:?}",
        p.not_carried
    );
    // None of a group set: no item.
    let quiet = plan(&env_of(&base())).unwrap();
    assert!(
        !reasons(&quiet).iter().any(|r| r.ends_with("_incomplete")),
        "{:?}",
        quiet.items
    );
}

/// What Ozone refuses to start with, and what cairn's loader refuses, each
/// named by its variable, never its value; one DID or URL as both targets.
#[test]
fn the_config_step_refuses_by_variable() {
    let refused = |more: &[(&'static str, &str)]| -> Refusal {
        let env = with(base(), more);
        match plan(&env) {
            Err(r) => r,
            Ok(p) => rendered(&p).1.unwrap_err(),
        }
    };
    for (more, name, var) in [
        (
            &[("OZONE_INBOX_APPEAL_WINDOW_MONTHS", "0")][..],
            "ImportConfigInvalid",
            "OZONE_INBOX_APPEAL_WINDOW_MONTHS",
        ),
        (
            &[("OZONE_INBOX_POLICY_DEFAULT_URL", "http://example.com/p")][..],
            "ImportConfigInvalid",
            "OZONE_INBOX_POLICY_DEFAULT_URL",
        ),
        (
            &[("NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG", "3:soon")][..],
            "ImportConfigInvalid",
            "NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG",
        ),
        (
            &[("OZONE_PDS_URL", "https://pds.example.com")][..],
            "ImportConfigInvalid",
            "OZONE_PDS_DID",
        ),
        (
            &[("OZONE_CHAT_DID", "did:web:chat.example.com")][..],
            "ImportConfigInvalid",
            "OZONE_CHAT_URL",
        ),
        (
            &[("OZONE_BLOB_DIVERT_MAX_BYTES", "12kb")][..],
            "ImportConfigInvalid",
            "OZONE_BLOB_DIVERT_MAX_BYTES",
        ),
        (
            &[("OZONE_ONLINE_MEMBERS_ACTIVE_WINDOW_MS", "0")][..],
            "ImportConfigInvalid",
            "OZONE_ONLINE_MEMBERS_ACTIVE_WINDOW_MS",
        ),
        (
            &[
                ("OZONE_PDS_URL", "http://pds:3000"),
                ("OZONE_PDS_DID", "did:web:pds.example.com"),
            ][..],
            "ImportConfigInvalid",
            "OZONE_PDS_URL",
        ),
        (
            &[("OZONE_PDS_HEADERS", "x-a:1,,x-b:2")][..],
            "ImportConfigInvalid",
            "entry 2",
        ),
        (
            &[("OZONE_PDS_HEADERS", "x-a:1,X-A:2")][..],
            "ImportConfigInvalid",
            "entry 2",
        ),
        (
            &[("OZONE_PDS_HEADERS", "authorization: Bearer x")][..],
            "ImportConfigInvalid",
            "entry 1",
        ),
        (
            &[("OZONE_DID_PLC_URL", "https://plc.example.com")][..],
            "ImportPlcUnsupported",
            "OZONE_DID_PLC_URL",
        ),
        (
            &[("OZONE_SIGNING_KEY_HEX", "abcd")][..],
            "ImportKeyInvalid",
            "OZONE_SIGNING_KEY_HEX",
        ),
        (
            &[(
                "OZONE_SERVER_DID",
                "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme",
            )][..],
            "ImportServiceDidUnsupported",
            "OZONE_SERVER_DID",
        ),
        (
            &[
                ("OZONE_APPVIEW_PUSH_EVENTS", "true"),
                (
                    "OZONE_APPVIEW_DID",
                    "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme",
                ),
            ][..],
            "ImportTargetDidUnsupported",
            "OZONE_APPVIEW_DID",
        ),
        (
            &[
                ("OZONE_APPVIEW_PUSH_EVENTS", "true"),
                ("OZONE_PDS_URL", "https://pds.example.com"),
                ("OZONE_PDS_DID", "did:web:api.bsky.app"),
            ][..],
            "ImportTargetDidShared",
            "OZONE_APPVIEW_DID",
        ),
        (
            &[
                ("OZONE_APPVIEW_PUSH_EVENTS", "true"),
                ("OZONE_PDS_URL", "https://api.bsky.app"),
                ("OZONE_PDS_DID", "did:web:pds.example.com"),
            ][..],
            "ImportTargetDidShared",
            "OZONE_APPVIEW_URL",
        ),
    ] {
        let r = refused(more);
        let shown = r.to_string();
        assert_eq!(r.name(), name, "{more:?}: {shown}");
        assert!(shown.contains(var), "{more:?}: {shown}");
        for (_, v) in more {
            if v.len() > 3 && !v.starts_with("did:") && !v.starts_with("http") {
                assert!(!shown.contains(v), "{v} in {shown}");
            }
        }
    }
    // The same DIDs with push events off: the AppView is no target, so
    // nothing is shared.
    let env = with(
        base(),
        &[
            ("OZONE_PDS_URL", "https://pds.example.com"),
            ("OZONE_PDS_DID", "did:web:api.bsky.app"),
        ],
    );
    let p = plan(&env).unwrap();
    assert!(p.appview.is_none() && p.pds.is_some());
    assert!(rendered(&p).1.unwrap().set_aside.is_empty());
}

#[test]
fn ozones_number_parsers() {
    assert_eq!(js_parse_int(" 42abc"), Some(42));
    assert_eq!(js_parse_int("-7"), Some(-7));
    assert_eq!(js_parse_int("x1"), None);
    assert_eq!(js_number(" 1e3 "), Some(1000.0));
    assert_eq!(js_number("0x10"), Some(16.0));
    assert_eq!(js_number("12ms"), None);
    assert_eq!(js_bool(Some("1")), Some(true));
    assert_eq!(js_bool(Some("yes")), None);
    assert_eq!(js_list(Some("a,,b")), ["a", "", "b"]);
}

/// A claim length that is not whole minutes in range is adjusted, with its
/// item naming how.
#[test]
fn the_claim_length_is_rounded_up_and_clamped() {
    for (ms, minutes, item) in [
        ("60000", 1, false),
        ("90000", 2, true),
        ("1", 1, true),
        ("999999999", 1440, true),
    ] {
        let p = plan(&with(
            base(),
            &[("OZONE_ASSIGNMENT_REPORT_DURATION_MS", ms)],
        ))
        .unwrap();
        assert_eq!(p.claim_minutes, Some(minutes), "{ms}");
        assert_eq!(
            reasons(&p).contains(&"env_report_claim_adjusted"),
            item,
            "{ms}"
        );
    }
}

/// `OZONE_LANGUAGE_TAG_RECORD_TYPES` as a JSON array; blank is unset; a
/// malformed value does not load, as Ozone would not start with it.
#[test]
fn the_language_tag_record_types_are_ozones() {
    let of = |v: &str| {
        let env = with(base(), &[("OZONE_LANGUAGE_TAG_RECORD_TYPES", v)]);
        rendered(&plan(&env).unwrap()).1
    };
    let types = of(r#"["app.bsky.*","a.b.c"]"#)
        .unwrap()
        .config
        .tags
        .language_tag_record_types
        .unwrap();
    assert!(types.takes("app.bsky.feed.post") && types.takes("a.b.c"));
    let blank = of("  ").unwrap().config;
    assert_eq!(blank.tags.language_tag_record_types, None);
    for bad in [r#"["app.bsky.*""#, "[1]", "app.bsky.*,,a.b.c", "nope"] {
        assert!(of(bad).is_err(), "{bad}");
    }
}
