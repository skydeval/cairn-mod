//! Loading: file → [`Loaded`], section by section.

use std::collections::HashMap;
use std::path::Path;

use super::reader::{Section, aside};
use super::*;

/// Read and load the config file at `path`, with secrets from the process
/// environment.
///
/// # Errors
///
/// Any [`ConfigError`]; each is an exit-78 condition.
pub fn load_file(path: &Path) -> Result<Loaded, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read {
        path: path.display().to_string(),
        problem: e.kind().to_string(),
    })?;
    load(&text, &|name| std::env::var(name).ok())
}

/// Load a configuration from TOML text and an environment lookup. Each key
/// set aside is logged once and returned.
///
/// # Errors
///
/// Any [`ConfigError`]; each is an exit-78 condition.
pub fn load(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<Loaded, ConfigError> {
    if env(SIGNING_KEY_ENV).is_some() {
        return Err(ConfigError::SigningKeyInEnvironment);
    }
    let mut root: toml::Table = text
        .parse()
        .map_err(|e: toml::de::Error| ConfigError::Parse(e.message().to_owned()))?;
    let out = &mut Vec::new();

    // `[dev]` first: in a `stubs` build its origins widen the URL checks
    // below. Any other build sets it aside.
    #[cfg(feature = "stubs")]
    let dev = load_dev(Section::take(&mut root, "dev", out), out)?;
    #[cfg(feature = "stubs")]
    let rules = UrlRules::with_stub_origins(&dev.stub_origins);
    #[cfg(not(feature = "stubs"))]
    let rules = {
        if root.remove("dev").is_some() {
            aside(
                out,
                "dev",
                "read only by a build with the stubs feature; the strict fetch rules apply",
            );
        }
        UrlRules::default()
    };

    let service = load_service(Section::take(&mut root, "service", out), out, rules)?;
    // No `[kryphocron_labeler]` section: the twin's identity is derived from
    // `[service]`.
    let kryphocron_labeler = if root.contains_key("kryphocron_labeler") {
        load_kryphocron_labeler(
            Section::take(&mut root, "kryphocron_labeler", out),
            out,
            rules,
        )?
    } else {
        derived_twin(&service)?
    };
    check_labelers(&service, &kryphocron_labeler)?;
    let database = load_database(Section::take(&mut root, "database", out), env, out)?;
    let prism = load_prism(Section::take(&mut root, "prism", out), out, rules)?;
    let umbrae = load_umbrae(Section::take(&mut root, "umbrae", out), out)?;
    let relays = load_relays(Section::take(&mut root, "relays", out), out, rules)?;
    let retention = load_retention(Section::take(&mut root, "retention", out), out);
    let hydration = load_hydration(Section::take(&mut root, "hydration", out), out, rules);
    let snapshot = load_snapshot(Section::take(&mut root, "snapshot", out), out, rules);
    let media = load_media(Section::take(&mut root, "media", out), out, rules);
    let enforcement = load_enforcement(Section::take(&mut root, "enforcement", out), out, rules)?;
    let blob_divert = load_blob_divert(&mut root, out, rules)?;
    let cdn = load_cdn(&mut root, out, rules)?;
    let reports = load_reports(Section::take(&mut root, "reports", out), out);
    let labels = load_labels(Section::take(&mut root, "labels", out), out);
    let labelers = load_labelers(Section::take(&mut root, "labelers", out), out);
    let assignments = load_assignments(Section::take(&mut root, "assignments", out), out);
    let inbox = load_inbox(Section::take(&mut root, "inbox", out), out)?;
    let team = load_team(Section::take(&mut root, "team", out), out)?;
    let strikes = load_strikes(Section::take(&mut root, "strikes", out), out)?;
    let tags = load_tags(Section::take(&mut root, "tags", out), out)?;
    let stats = load_stats(Section::take(&mut root, "stats", out), out)?;
    let ui = load_ui(Section::take(&mut root, "ui", out), out)?;
    let chat = load_chat(Section::take(&mut root, "chat", out), out, rules)?;
    let verification =
        load_verification(Section::take(&mut root, "verification", out), out, rules)?;
    for key in root.keys() {
        aside(out, key.clone(), "unknown section");
    }

    for item in out.iter() {
        tracing::warn!(
            event = "config_set_aside",
            key = %item.key,
            problem = %item.problem,
            "a configuration key could not be used and was set aside; its default applies"
        );
    }
    Ok(Loaded {
        config: Config {
            service,
            kryphocron_labeler,
            database,
            prism,
            umbrae,
            relays,
            retention,
            hydration,
            snapshot,
            media,
            enforcement,
            blob_divert,
            cdn,
            reports,
            labels,
            labelers,
            assignments,
            inbox,
            team,
            strikes,
            tags,
            stats,
            ui,
            chat,
            verification,
            #[cfg(feature = "stubs")]
            dev,
        },
        set_aside: std::mem::take(out),
    })
}

/// `[dev]` (a `stubs` build only). Never set aside: a bad entry fails the
/// load, so a stub run never silently falls back to other rules.
#[cfg(feature = "stubs")]
fn load_dev(mut s: Section, out: &mut Vec<SetAside>) -> Result<DevConfig, ConfigError> {
    use crate::clients::stub_origins::{StubOrigin, StubOrigins};
    let mut origins = Vec::new();
    match s.raw("stub_origins") {
        None => {}
        Some(toml::Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let key = format!("{}[{i}]", s.path("stub_origins"));
                let text = item
                    .as_str()
                    .ok_or_else(|| ConfigError::invalid(&key, "expected a string"))?;
                origins.push(StubOrigin::parse(text).map_err(|e| ConfigError::invalid(&key, e))?);
            }
        }
        Some(_) => {
            return Err(ConfigError::invalid(
                s.path("stub_origins"),
                "expected a list",
            ));
        }
    }
    let stub_origins = StubOrigins::new(origins);
    let plc_url = s.strict_opt("plc_url", |v| {
        UrlRules::with_stub_origins(&stub_origins).https(v)
    })?;
    let media_root_ca = s
        .strict_opt("media_root_ca", read_root_ca)?
        .unwrap_or_default();
    let root_ca = s.strict_opt("root_ca", read_root_ca)?.unwrap_or_default();
    let media_allow_http10 = match s.raw("media_allow_http10") {
        None => false,
        Some(toml::Value::Boolean(b)) => b,
        Some(_) => {
            return Err(ConfigError::invalid(
                s.path("media_allow_http10"),
                "expected a boolean",
            ));
        }
    };
    s.finish(out);
    Ok(DevConfig {
        stub_origins,
        plc_url,
        media_root_ca,
        media_allow_http10,
        root_ca,
    })
}

/// `[dev] media_root_ca` and `root_ca`: the PEM file at `path`, every certificate
/// in it usable as a root, at least one.
#[cfg(feature = "stubs")]
fn read_root_ca(path: &str) -> Result<Vec<Vec<u8>>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let pem = std::fs::read(path).map_err(|e| format!("the file cannot be read: {}", e.kind()))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut ders = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|_| "not a PEM certificate file".to_owned())?;
        roots
            .add(cert.clone())
            .map_err(|e| format!("not a usable root certificate: {e}"))?;
        ders.push(cert.as_ref().to_vec());
    }
    if ders.is_empty() {
        return Err("the file holds no certificate".to_owned());
    }
    Ok(ders)
}

fn load_service(
    mut s: Section,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<ServiceConfig, ConfigError> {
    let mode = s.strict_opt("mode", |v| {
        Mode::parse(v).ok_or_else(|| "must be one of kryphocron_only, community, full".to_owned())
    })?;
    let id = load_labeler_identity(&mut s, rules)?;
    let profile_link = s
        .strict_opt("profile_link", profile_link)?
        .unwrap_or_else(|| super::DEFAULT_PROFILE_LINK.to_owned());
    let horizon_url = s.strict_opt("horizon_url", horizon_url)?;
    let horizon_origins = horizon_origins(&mut s)?;
    s.finish(out);
    Ok(ServiceConfig {
        mode,
        did: id.did,
        public_url: id.public_url,
        signing_key_path: id.signing_key_path,
        pds_url: id.pds_url,
        repo_key: id.repo_key,
        profile_link,
        horizon_url,
        horizon_origins,
    })
}

/// `[service] horizon_origins`: a list of origins, each held to
/// [`horizon_url`]'s rule. Never set aside: absent is empty, and a value
/// that is not a list, or any bad entry, fails the load.
fn horizon_origins(s: &mut Section) -> Result<Vec<String>, ConfigError> {
    let items = match s.raw("horizon_origins") {
        None => return Ok(Vec::new()),
        Some(toml::Value::Array(items)) => items,
        Some(_) => {
            return Err(ConfigError::invalid(
                s.path("horizon_origins"),
                "expected a list",
            ));
        }
    };
    let mut origins = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let key = format!("{}[{i}]", s.path("horizon_origins"));
        let text = item
            .as_str()
            .ok_or_else(|| ConfigError::invalid(&key, "expected a string"))?;
        origins.push(horizon_url(text).map_err(|e| ConfigError::invalid(&key, e))?);
    }
    Ok(origins)
}

/// `[service] horizon_url`: an https origin (no path, query or fragment),
/// kept without a trailing slash.
fn horizon_url(v: &str) -> Result<String, String> {
    let u = ::url::Url::parse(v).map_err(|_| "must be an https URL".to_owned())?;
    if u.scheme() != "https" || u.host_str().is_none() {
        return Err("must be an https URL".to_owned());
    }
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
        return Err("must be an origin, with no path, query or fragment".to_owned());
    }
    Ok(v.trim_end_matches('/').to_owned())
}

/// `[service] profile_link`: an https URL template holding `{actor}` exactly
/// once, kept as written.
fn profile_link(v: &str) -> Result<String, String> {
    if v.matches("{actor}").count() != 1 {
        return Err("must contain {actor} exactly once".to_owned());
    }
    // Sent as the `Location` header as written.
    if !v.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("must be printable ASCII, with no spaces".to_owned());
    }
    NormalizedUrl::https(&v.replace("{actor}", "actor"))?;
    Ok(v.to_owned())
}

/// The kryphocron twin of a configuration with no `[kryphocron_labeler]`
/// section: the host `kryphocron.<the [service] public_url's host>`, its
/// `did:web`, and the key file `kryphocron-label.key` beside `[service]
/// signing_key_path`. Nothing reaches the twin until that host is routed to
/// cairn; its DID is recorded at the first start like a configured one.
///
/// # Errors
///
/// The derived host is not a usable https origin.
fn derived_twin(service: &ServiceConfig) -> Result<KryphocronLabelerConfig, ConfigError> {
    let origin = format!(
        "https://{TWIN_HOST_PREFIX}{}",
        service.public_url.authority()
    );
    let public_url = NormalizedUrl::https(&origin)
        .map_err(|e| ConfigError::invalid("kryphocron_labeler.public_url", e))?;
    let did = Did::parse(&crate::xrpc::discovery::did_web_of(&public_url))
        .ok_or_else(|| ConfigError::invalid("kryphocron_labeler.did", "not a DID"))?;
    Ok(KryphocronLabelerConfig {
        did,
        public_url,
        signing_key_path: service
            .signing_key_path
            .as_ref()
            .map(|p| p.with_file_name("kryphocron-label.key")),
        pds_url: None,
        repo_key: None,
    })
}

/// `[kryphocron_labeler]`: when present, `did` and `public_url` are required;
/// never set aside.
fn load_kryphocron_labeler(
    mut s: Section,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<KryphocronLabelerConfig, ConfigError> {
    let id = load_labeler_identity(&mut s, rules)?;
    s.finish(out);
    Ok(id)
}

/// The identity keys every labeler has: `did`, `public_url` (an https
/// origin), `signing_key_path`, and the optional `pds_url` and `repo_key`.
/// A bad value in any of them fails the load.
fn load_labeler_identity(
    s: &mut Section,
    rules: UrlRules<'_>,
) -> Result<KryphocronLabelerConfig, ConfigError> {
    let did = s.req_did("did")?;
    let public_url = s.req_https("public_url")?;
    if !public_url.is_origin() {
        return Err(ConfigError::invalid(
            s.path("public_url"),
            "must be an https origin (scheme, host, optional port), with no path",
        ));
    }
    // Optional here: `cairn serve` checks it once the database has been read.
    // A value that is not a string still fails.
    let signing_key_path = s.strict_opt("signing_key_path", |v| {
        if v.is_empty() {
            Err("empty".to_owned())
        } else {
            Ok(std::path::PathBuf::from(v))
        }
    })?;
    let pds_url = s.strict_opt("pds_url", |v| rules.https(v))?;
    let repo_key = s.strict_opt("repo_key", |v| {
        let mb = v.strip_prefix("did:key:").unwrap_or(v);
        let ok = mb.len() > 1
            && mb.starts_with('z')
            && mb[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'));
        if ok {
            Ok(mb.to_owned())
        } else {
            Err("must be a base58btc multikey (z…) or its did:key".to_owned())
        }
    })?;
    Ok(KryphocronLabelerConfig {
        did,
        public_url,
        signing_key_path,
        pds_url,
        repo_key,
    })
}

/// The two labelers may not share a DID, a host or a key file path.
/// Hosts are compared without the port, since the labelers are told
/// apart by `Host`. The key bytes are compared when the keys are loaded
/// (`cairn serve`).
fn check_labelers(
    public: &ServiceConfig,
    kryphocron: &KryphocronLabelerConfig,
) -> Result<(), ConfigError> {
    if public.did == kryphocron.did {
        return Err(ConfigError::invalid(
            "kryphocron_labeler.did",
            "the same DID as [service] did; the two labelers need their own",
        ));
    }
    if public.public_url.host() == kryphocron.public_url.host() {
        return Err(ConfigError::invalid(
            "kryphocron_labeler.public_url",
            "the same host as [service] public_url; the kryphocron twin needs its own host",
        ));
    }
    if public.signing_key_path.is_some() && public.signing_key_path == kryphocron.signing_key_path {
        return Err(ConfigError::invalid(
            "kryphocron_labeler.signing_key_path",
            "the same file as [service] signing_key_path; the kryphocron twin needs its own key",
        ));
    }
    Ok(())
}

fn is_env_name(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The variable a config file's `[database] url_env` names, under the
/// loader's rule (the default when absent), reading nothing else of it: for
/// a command that needs the database before the rest of the config is
/// read.
///
/// # Errors
///
/// The text does not parse as TOML, or `url_env` is not a variable name.
pub fn database_url_env(text: &str) -> Result<String, ConfigError> {
    let mut root: toml::Table = text
        .parse()
        .map_err(|e: toml::de::Error| ConfigError::Parse(e.message().to_owned()))?;
    let mut out = Vec::new();
    url_env(&mut Section::take(&mut root, "database", &mut out))
}

fn url_env(s: &mut Section) -> Result<String, ConfigError> {
    // A bad `url_env` is not set aside: the default would silently read
    // another variable.
    Ok(s.strict_opt("url_env", |v| {
        if is_env_name(v) {
            Ok(v.to_owned())
        } else {
            Err("not an environment variable name".to_owned())
        }
    })?
    .unwrap_or_else(|| DEFAULT_DATABASE_URL_ENV.to_owned()))
}

fn load_database(
    mut s: Section,
    env: &dyn Fn(&str) -> Option<String>,
    out: &mut Vec<SetAside>,
) -> Result<DatabaseConfig, ConfigError> {
    let url_env = url_env(&mut s)?;
    s.finish(out);
    let url = env(&url_env)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ConfigError::Missing(format!("environment variable {url_env}")))?;
    Ok(DatabaseConfig {
        url_env,
        url: Redacted(url),
    })
}

fn load_prism(
    mut s: Section,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<PrismConfig, ConfigError> {
    // No `did`: no prism. [`NO_PRISM_DID`] never resolves, so every prism
    // call fails as it does while prism is unreachable, and no caller is
    // taken for prism.
    let did = match s.strict_opt("did", |v| {
        Did::parse(v).ok_or_else(|| "not a DID".to_owned())
    })? {
        Some(did) => did,
        None => Did::parse(NO_PRISM_DID).expect("a DID"),
    };
    let url = s.strict_opt("url", |v| rules.https(v))?;
    let restore_grace_hours = s.opt_int("restore_grace_hours", 1..=87_600, 25, out);
    // A bad value is set aside: `off` makes no Umbrae-post request.
    let umbrae_posts = s
        .opt_string_with("umbrae_posts", out, |v| {
            UmbraePosts::parse(v).ok_or_else(|| "expected \"off\" or \"read\"".to_owned())
        })
        .unwrap_or_default();
    s.finish(out);
    Ok(PrismConfig {
        did,
        url,
        restore_grace_hours: u32::try_from(restore_grace_hours).unwrap_or(25),
        umbrae_posts,
    })
}

/// `[chat]`: `url` (https) and `did`, both or neither; neither (or no
/// section) is `None`.
///
/// # Errors
///
/// One without the other, or a bad value.
fn load_chat(
    mut s: Section,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<Option<ChatConfig>, ConfigError> {
    let url = s.strict_opt("url", |v| rules.https(v))?;
    let did = s.strict_opt("did", |v| {
        Did::parse(v).ok_or_else(|| "not a DID".to_owned())
    })?;
    s.finish(out);
    match (url, did) {
        (Some(url), Some(did)) => Ok(Some(ChatConfig { url, did })),
        (None, None) => Ok(None),
        (Some(_), None) => Err(ConfigError::Missing("chat.did".to_owned())),
        (None, Some(_)) => Err(ConfigError::Missing("chat.url".to_owned())),
    }
}

/// `[umbrae]`: `enabled`, a boolean, default `false`. A bad value is set
/// aside, so Umbrae labelers stay off.
///
/// # Errors
///
/// `enabled = true` in a build without the `umbrae` feature: such a build has
/// no Umbrae support, and refuses rather than run with it silently off.
fn load_umbrae(mut s: Section, out: &mut Vec<SetAside>) -> Result<UmbraeConfig, ConfigError> {
    let enabled = match s.raw("enabled") {
        None => false,
        Some(toml::Value::Boolean(b)) => b,
        Some(_) => {
            aside(out, s.path("enabled"), "expected a boolean");
            false
        }
    };
    if enabled && !crate::model::labeler::umbrae_gate::SUPPORTED {
        return Err(ConfigError::invalid(
            "umbrae.enabled",
            "this build has no Umbrae support; set it to false or remove it, \
             or run a build with the umbrae feature",
        ));
    }
    s.finish(out);
    Ok(UmbraeConfig { enabled })
}

/// The default `[relays] urls`.
pub(super) fn default_relays() -> Vec<NormalizedUrl> {
    ["wss://bsky.network", "wss://relay.fire.hose.cam"]
        .into_iter()
        .map(|u| NormalizedUrl::with_scheme(u, "wss").expect("default relay URL"))
        .collect()
}

fn load_relays(
    mut s: Section,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<RelaysConfig, ConfigError> {
    let urls = s
        .opt_list("urls", out, |v| {
            rules.wss(v.as_str().ok_or("expected a string")?)
        })
        .unwrap_or_else(default_relays);
    let per_minute = s.opt_int(
        "verify_fetches_per_minute",
        1..=i64::from(u32::MAX),
        i64::from(crate::relay::deferral::DEFAULT_FETCHES_PER_MINUTE),
        out,
    );
    // The switch changes what the event log records, so a bad value fails
    // the load rather than being set aside.
    let hosting_events = s.strict_bool("hosting_events")?.unwrap_or(true);
    s.finish(out);
    Ok(RelaysConfig {
        urls,
        verify_fetches_per_minute: u32::try_from(per_minute)
            .unwrap_or(crate::relay::deferral::DEFAULT_FETCHES_PER_MINUTE),
        hosting_events,
    })
}

fn load_retention(mut s: Section, out: &mut Vec<SetAside>) -> RetentionConfig {
    let days = s.opt_int("deleted_account_days", 1..=i64::from(u32::MAX), 90, out);
    s.finish(out);
    RetentionConfig {
        deleted_account_days: u32::try_from(days).unwrap_or(90),
    }
}

/// `[assignments]`: `report_claim_minutes` in `1..=1440`,
/// default 5; out of range is set aside.
fn load_assignments(mut s: Section, out: &mut Vec<SetAside>) -> AssignmentsConfig {
    let minutes = s.opt_int("report_claim_minutes", 1..=1440, 5, out);
    s.finish(out);
    AssignmentsConfig {
        report_claim_minutes: u32::try_from(minutes).unwrap_or(5),
    }
}

/// `[inbox]`: `appeal_window_months` an integer in `1..=120`,
/// default 6. Never set aside: anything else fails the load (exit 78).
fn load_inbox(mut s: Section, out: &mut Vec<SetAside>) -> Result<InboxConfig, ConfigError> {
    let months = s.strict_int("appeal_window_months", 1..=120)?.unwrap_or(6);
    let policy_default_url = s
        .strict_opt("policy_default_url", NormalizedUrl::https)?
        .unwrap_or_else(|| InboxConfig::default().policy_default_url);
    let start_at = s.strict_opt("start_at", |v| {
        chrono::DateTime::parse_from_rfc3339(v)
            .map(|t| t.with_timezone(&chrono::Utc))
            .map_err(|_| "expected an RFC 3339 time".to_owned())
    })?;
    let appealable_tags = load_appealable_tags(&mut s)?;
    let push_enabled = s.strict_bool("push_enabled")?.unwrap_or(false);
    s.finish(out);
    Ok(InboxConfig {
        appeal_window_months: u32::try_from(months).unwrap_or(6),
        policy_default_url,
        start_at,
        appealable_tags,
        push_enabled,
    })
}

/// `[inbox] appealable_tags`: trimmed, blanks and duplicates dropped, as
/// Ozone reads its variable.
fn load_appealable_tags(s: &mut Section) -> Result<Vec<String>, ConfigError> {
    let key = s.path("appealable_tags");
    let bad = || ConfigError::invalid(&key, "expected a list of tags");
    let items = match s.raw("appealable_tags") {
        None => return Ok(Vec::new()),
        Some(toml::Value::Array(items)) => items,
        Some(_) => return Err(bad()),
    };
    let mut tags: Vec<String> = Vec::with_capacity(items.len());
    for item in &items {
        let tag = item.as_str().ok_or_else(bad)?.trim();
        if !tag.is_empty() && !tags.iter().any(|t| t == tag) {
            tags.push(tag.to_owned());
        }
    }
    Ok(tags)
}

/// `[team]`: never set aside, as Ozone asserts both. `online_window_secs` a
/// positive integer, default 300; `online_excluded_dids` a list of DIDs,
/// duplicates dropped.
fn load_team(mut s: Section, out: &mut Vec<SetAside>) -> Result<TeamConfig, ConfigError> {
    let online_window_secs = s
        .strict_int("online_window_secs", 1..=i64::from(u32::MAX))?
        .map_or(300, to_u32);
    let online_excluded_dids = match s.raw("online_excluded_dids") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => {
            let mut dids = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let key = format!("{}[{i}]", s.path("online_excluded_dids"));
                let d = item
                    .as_str()
                    .and_then(Did::parse)
                    .ok_or_else(|| ConfigError::invalid(&key, "expected a DID"))?;
                if !dids.contains(&d) {
                    dids.push(d);
                }
            }
            dids
        }
        Some(_) => {
            return Err(ConfigError::invalid(
                s.path("online_excluded_dids"),
                "expected a list of DIDs",
            ));
        }
    };
    s.finish(out);
    Ok(TeamConfig {
        online_window_secs,
        online_excluded_dids,
    })
}

/// `[strikes]`: `suspension`, never set aside.
fn load_strikes(mut s: Section, out: &mut Vec<SetAside>) -> Result<StrikesConfig, ConfigError> {
    let suspension = s
        .strict_opt("suspension", crate::model::strikes::Thresholds::parse)?
        .unwrap_or_default();
    s.finish(out);
    Ok(StrikesConfig { suspension })
}

/// `[tags]`: `report_tags_disabled`, a boolean, and
/// `language_tag_record_types`, a list of NSIDs, `ns.*` or `*`; never set
/// aside.
fn load_tags(mut s: Section, out: &mut Vec<SetAside>) -> Result<TagsConfig, ConfigError> {
    let report_tags_disabled = match s.raw("report_tags_disabled") {
        None => false,
        Some(toml::Value::Boolean(b)) => b,
        Some(_) => {
            return Err(ConfigError::invalid(
                s.path("report_tags_disabled"),
                "expected a boolean",
            ));
        }
    };
    let language_tag_record_types = match s.raw("language_tag_record_types") {
        None => None,
        Some(toml::Value::Array(items)) => {
            let key = s.path("language_tag_record_types");
            let bad = |i: usize| {
                ConfigError::invalid(
                    format!("{key}[{i}]"),
                    "expected a record type: an NSID, a namespace like \"app.bsky.*\", or \"*\"",
                )
            };
            let entries: Vec<&str> = items
                .iter()
                .enumerate()
                .map(|(i, v)| v.as_str().ok_or_else(|| bad(i)))
                .collect::<Result<_, _>>()?;
            Some(crate::model::autotag::RecordTypes::parse(entries).map_err(bad)?)
        }
        Some(_) => {
            return Err(ConfigError::invalid(
                s.path("language_tag_record_types"),
                "expected a list of record types",
            ));
        }
    };
    s.finish(out);
    Ok(TagsConfig {
        report_tags_disabled,
        language_tag_record_types,
    })
}

/// `[stats]`: never set aside. `computer_interval_minutes`
/// any integer up to 2147483647 (below 1 disables the computer),
/// `reporter_window_days` a positive integer, `finalize_after_minutes` an integer in `0..=1439` (a
/// value of 1440 or more would never finalize); anything else fails the
/// load (exit 78).
fn load_stats(mut s: Section, out: &mut Vec<SetAside>) -> Result<StatsConfig, ConfigError> {
    let d = StatsConfig::default();
    let computer_interval_minutes = s
        .strict_int("computer_interval_minutes", i64::MIN..=i64::from(i32::MAX))?
        .unwrap_or(d.computer_interval_minutes);
    let reporter_window_days = s
        .strict_int("reporter_window_days", 1..=i64::from(u32::MAX))?
        .map_or(d.reporter_window_days, |n| {
            u32::try_from(n).unwrap_or(d.reporter_window_days)
        });
    let finalize_after_minutes = s
        .strict_int("finalize_after_minutes", 0..=1439)?
        .map_or(d.finalize_after_minutes, |n| {
            u32::try_from(n).unwrap_or(d.finalize_after_minutes)
        });
    s.finish(out);
    Ok(StatsConfig {
        computer_interval_minutes,
        reporter_window_days,
        finalize_after_minutes,
    })
}

/// The default `[hydration] fallback_appview_url`.
pub(super) const DEFAULT_FALLBACK_APPVIEW: &str = "https://api.bsky.app";

fn load_hydration(mut s: Section, out: &mut Vec<SetAside>, rules: UrlRules<'_>) -> HydrationConfig {
    let appview_url = s.opt_string_with("appview_url", out, |v| rules.https(v));
    let fallback_appview_url = s
        .opt_string_with("fallback_appview_url", out, |v| rules.https(v))
        .unwrap_or_else(|| NormalizedUrl::https(DEFAULT_FALLBACK_APPVIEW).expect("default"));
    let search_appview_url = s.opt_string_with("search_appview_url", out, |v| rules.https(v));
    s.finish(out);
    HydrationConfig {
        appview_url,
        fallback_appview_url,
        search_appview_url,
    }
}

/// The default `[snapshot] public_sources`.
pub(super) fn default_public_sources() -> Vec<PublicSource> {
    ["prism", "pds", "appview:https://api.bsky.app"]
        .into_iter()
        .map(|s| PublicSource::parse(s).expect("default public source"))
        .collect()
}

fn load_snapshot(mut s: Section, out: &mut Vec<SetAside>, rules: UrlRules<'_>) -> SnapshotConfig {
    let e5_absent = s
        .opt_string_with("e5", out, |v| {
            if v == "absent" {
                Ok(())
            } else {
                Err("the only value is \"absent\"".to_owned())
            }
        })
        .is_some();
    let public_sources = s
        .opt_list("public_sources", out, |v| {
            PublicSource::parse_with(v.as_str().ok_or("expected a string")?, rules)
        })
        .unwrap_or_else(default_public_sources);
    s.finish(out);
    SnapshotConfig {
        e5_absent,
        public_sources,
    }
}

fn to_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

fn to_u32(n: i64) -> u32 {
    u32::try_from(n).unwrap_or(0)
}

fn load_media(mut s: Section, out: &mut Vec<SetAside>, rules: UrlRules<'_>) -> MediaConfig {
    let max_image_bytes = to_u64(s.opt_int("max_image_bytes", 1..=i64::MAX, 10_485_760, out));
    let max_video_bytes = to_u64(s.opt_int("max_video_bytes", 1..=i64::MAX, 300_000_000, out));
    let max_concurrent_streams =
        to_u32(s.opt_int("max_concurrent_streams", 1..=i64::from(u32::MAX), 32, out));
    let max_concurrent_image_checks = to_u32(s.opt_int(
        "max_concurrent_image_checks",
        1..=i64::from(max_concurrent_streams),
        i64::from(max_concurrent_streams.min(8)),
        out,
    ));
    let sources = s
        .opt_list("sources", out, |v| {
            let text = v.as_str().ok_or("expected a string")?;
            // Check the template with its placeholders filled in.
            let probe = text.replace("{did}", "did").replace("{cid}", "cid");
            rules.https(&probe)?;
            Ok(text.to_owned())
        })
        .unwrap_or_default();
    s.finish(out);
    MediaConfig {
        max_image_bytes,
        max_video_bytes,
        max_concurrent_streams,
        max_concurrent_image_checks,
        sources,
    }
}

fn identity_field(key: &str, t: &toml::Table, field: &str) -> Result<String, ConfigError> {
    match t.get(field) {
        None => Err(ConfigError::Missing(format!("{key}.{field}"))),
        Some(toml::Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(ConfigError::invalid(
            format!("{key}.{field}"),
            "expected a string",
        )),
    }
}

fn pds_identity(
    key: &str,
    t: &toml::Table,
    rules: UrlRules<'_>,
) -> Result<PdsIdentity, ConfigError> {
    let url = rules
        .https(&identity_field(key, t, "url")?)
        .map_err(|e| ConfigError::invalid(format!("{key}.url"), e))?;
    let did = Did::parse(&identity_field(key, t, "did")?)
        .ok_or_else(|| ConfigError::invalid(format!("{key}.did"), "not a DID"))?;
    // A target's DID is keyed beside subjects' (the outbox rows), so it
    // takes the subject-DID bound.
    if !crate::model::subject::did_in_subject_bound(did.as_str()) {
        return Err(ConfigError::invalid(
            format!("{key}.did"),
            "must be a did:plc, or a did:web of a host name with an optional %3A port",
        ));
    }
    Ok(PdsIdentity { url, did })
}

/// One `[[enforcement.pds]]` target (`headers` true: its `headers_file`
/// too, an absolute path, never set aside) or `[[enforcement.appview]]`
/// target (which takes no headers file).
fn load_pds_target(
    key: &str,
    entry: &toml::Value,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
    headers: bool,
) -> Result<(PdsTarget, Option<PathBuf>), ConfigError> {
    let t = entry
        .as_table()
        .ok_or_else(|| ConfigError::invalid(key, "expected a table"))?;
    let current = pds_identity(key, t, rules)?;
    let headers_file = match t.get("headers_file").filter(|_| headers) {
        None => None,
        Some(toml::Value::String(p)) if Path::new(p).is_absolute() => Some(PathBuf::from(p)),
        Some(_) => {
            return Err(ConfigError::invalid(
                format!("{key}.headers_file"),
                "expected an absolute path",
            ));
        }
    };
    let known: &[&str] = if headers {
        &["url", "did", "previous", "headers_file"]
    } else {
        &["url", "did", "previous"]
    };
    let mut previous = Vec::new();
    if let Some(prev) = t.get("previous") {
        let list = prev
            .as_array()
            .ok_or_else(|| ConfigError::invalid(format!("{key}.previous"), "expected a list"))?;
        for (j, p) in list.iter().enumerate() {
            let pkey = format!("{key}.previous[{j}]");
            let pt = p
                .as_table()
                .ok_or_else(|| ConfigError::invalid(&pkey, "expected { url, did }"))?;
            previous.push(pds_identity(&pkey, pt, rules)?);
            for k in pt.keys().filter(|k| !matches!(k.as_str(), "url" | "did")) {
                aside(out, format!("{pkey}.{k}"), "unknown key");
            }
        }
    }
    for k in t.keys().filter(|k| !known.contains(&k.as_str())) {
        aside(out, format!("{key}.{k}"), "unknown key");
    }
    Ok((PdsTarget { current, previous }, headers_file))
}

/// The tables of `[[enforcement.<list>]]`.
fn target_list(
    list: &str,
    value: Option<toml::Value>,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<Vec<(PdsTarget, Option<PathBuf>)>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let key = format!("enforcement.{list}");
    let entries = value
        .as_array()
        .ok_or_else(|| ConfigError::invalid(&key, format!("expected [[{key}]] tables")))?;
    entries
        .iter()
        .enumerate()
        .map(|(i, entry)| load_pds_target(&format!("{key}[{i}]"), entry, out, rules, list == "pds"))
        .collect()
}

fn load_enforcement(
    mut s: Section,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<EnforcementConfig, ConfigError> {
    let pds_value = s.raw("pds");
    let appview_value = s.raw("appview");
    let reversal_settle_secs = to_u32(s.opt_int("reversal_settle_secs", 30..=3600, 120, out));
    let admin_pds = s.strict_opt("admin_pds", |v| {
        Did::parse(v).ok_or_else(|| "not a DID".to_owned())
    })?;
    s.finish(out);

    let (pds, pds_headers): (Vec<PdsTarget>, Vec<Option<PathBuf>>) =
        target_list("pds", pds_value, out, rules)?
            .into_iter()
            .unzip();
    let appview: Vec<PdsTarget> = target_list("appview", appview_value, out, rules)?
        .into_iter()
        .map(|(t, _)| t)
        .collect();
    check_shared_identities(&pds, &appview)?;
    if let Some(d) = &admin_pds
        && !pds.iter().any(|t| t.current.did == *d)
    {
        return Err(ConfigError::invalid(
            "enforcement.admin_pds",
            "must be the did of an [[enforcement.pds]] target",
        ));
    }
    Ok(EnforcementConfig {
        reversal_settle_secs,
        pds,
        pds_headers,
        appview,
        admin_pds,
    })
}

/// `[blob_divert]`: absent is no divert. Never set aside: `url` (https)
/// and `password_file` are required together, one without the other
/// naming the missing key; `max_bytes` a positive integer, default 300 MiB.
fn load_blob_divert(
    root: &mut toml::Table,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<Option<BlobDivertConfig>, ConfigError> {
    if !root.contains_key("blob_divert") {
        return Ok(None);
    }
    let mut s = Section::take(root, "blob_divert", out);
    let url = s
        .strict_opt("url", |v| rules.https(v))?
        .ok_or_else(|| ConfigError::Missing(s.path("url")))?;
    let password_file = s
        .strict_opt("password_file", |v| {
            if v.is_empty() {
                Err("empty".to_owned())
            } else {
                Ok(PathBuf::from(v))
            }
        })?
        .ok_or_else(|| ConfigError::Missing(s.path("password_file")))?;
    let max_bytes = s
        .strict_int("max_bytes", 1..=i64::MAX)?
        .map_or(DEFAULT_DIVERT_MAX_BYTES, to_u64);
    s.finish(out);
    Ok(Some(BlobDivertConfig {
        url,
        password_file,
        max_bytes,
    }))
}

/// A key file's path: a non-empty string.
fn key_path(v: &str) -> Result<PathBuf, String> {
    if v.is_empty() {
        Err("empty".to_owned())
    } else {
        Ok(PathBuf::from(v))
    }
}

/// `[cdn]`: absent is no sender. Never set aside: `paths` a list of
/// strings kept verbatim, `image_uri_endpoint` an http or https URL kept
/// verbatim; `[cdn.bunny]` needs `access_key_file`, a non-empty `paths` and
/// the endpoint; `[cdn.cloudfront]` needs `distribution_id` (letters and
/// digits), `credentials_file` and a non-empty `paths` (`profile` default
/// `default`); `[cdn.video]` needs an https `url` and `key_file`. The key
/// files' rules are checked by `cairn serve`, which reads them.
fn load_cdn(
    root: &mut toml::Table,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<CdnConfig, ConfigError> {
    if !root.contains_key("cdn") {
        return Ok(CdnConfig::default());
    }
    let mut s = Section::take(root, "cdn", out);
    let paths = match s.raw("paths") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => {
            let mut paths = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let p = item.as_str().ok_or_else(|| {
                    ConfigError::invalid(format!("cdn.paths[{i}]"), "expected a string")
                })?;
                paths.push(p.to_owned());
            }
            paths
        }
        Some(_) => {
            return Err(ConfigError::invalid(
                "cdn.paths",
                "expected a list of path templates",
            ));
        }
    };
    let image_uri_endpoint = s.strict_opt("image_uri_endpoint", |v| {
        let u = ::url::Url::parse(v).map_err(|e| format!("not a URL: {e}"))?;
        if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
            return Err("expected an http or https URL".to_owned());
        }
        Ok(v.to_owned())
    })?;
    let bunny = match s.sub("bunny", "cdn.bunny")? {
        None => None,
        Some(mut b) => {
            let access_key_file = b
                .strict_opt("access_key_file", key_path)?
                .ok_or_else(|| ConfigError::Missing(b.path("access_key_file")))?;
            b.finish(out);
            if paths.is_empty() {
                return Err(ConfigError::invalid(
                    "cdn.paths",
                    "[cdn.bunny] needs at least one path template",
                ));
            }
            if image_uri_endpoint.is_none() {
                return Err(ConfigError::invalid(
                    "cdn.image_uri_endpoint",
                    "[cdn.bunny] needs the image CDN's base URL",
                ));
            }
            Some(CdnBunnyConfig { access_key_file })
        }
    };
    let cloudfront = match s.sub("cloudfront", "cdn.cloudfront")? {
        None => None,
        Some(mut c) => {
            let distribution_id = c
                .strict_opt("distribution_id", |v| {
                    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric()) {
                        Ok(v.to_owned())
                    } else {
                        Err("expected a distribution id (letters and digits)".to_owned())
                    }
                })?
                .ok_or_else(|| ConfigError::Missing(c.path("distribution_id")))?;
            let credentials_file = c
                .strict_opt("credentials_file", key_path)?
                .ok_or_else(|| ConfigError::Missing(c.path("credentials_file")))?;
            let profile = c
                .strict_opt("profile", |v| {
                    if v.trim().is_empty() {
                        Err("empty".to_owned())
                    } else {
                        Ok(v.trim().to_owned())
                    }
                })?
                .unwrap_or_else(|| "default".to_owned());
            c.finish(out);
            if paths.is_empty() {
                return Err(ConfigError::invalid(
                    "cdn.paths",
                    "[cdn.cloudfront] needs at least one path template",
                ));
            }
            Some(CdnCloudFrontConfig {
                distribution_id,
                credentials_file,
                profile,
            })
        }
    };
    let video = match s.sub("video", "cdn.video")? {
        None => None,
        Some(mut v) => {
            let url = v
                .strict_opt("url", |u| rules.https(u).map(|_| u.trim().to_owned()))?
                .ok_or_else(|| ConfigError::Missing(v.path("url")))?;
            let key_file = v
                .strict_opt("key_file", key_path)?
                .ok_or_else(|| ConfigError::Missing(v.path("key_file")))?;
            v.finish(out);
            Some(CdnVideoConfig { url, key_file })
        }
    };
    s.finish(out);
    Ok(CdnConfig {
        paths,
        image_uri_endpoint,
        bunny,
        cloudfront,
        video,
    })
}

/// Two targets, of either list or of both, may not share a URL or DID,
/// current or `previous`: the outbox's keys do not hold the target's kind.
fn check_shared_identities(pds: &[PdsTarget], appview: &[PdsTarget]) -> Result<(), ConfigError> {
    let mut seen: HashMap<String, String> = HashMap::new();
    let all = pds
        .iter()
        .enumerate()
        .map(|(i, t)| (format!("enforcement.pds[{i}]"), t))
        .chain(
            appview
                .iter()
                .enumerate()
                .map(|(i, t)| (format!("enforcement.appview[{i}]"), t)),
        );
    for (i, target) in all {
        let mut own: Vec<String> = target
            .identities()
            .flat_map(|id| [id.url.as_str().to_owned(), id.did.as_str().to_owned()])
            .collect();
        own.sort();
        own.dedup();
        for identity in own {
            if let Some(first) = seen.get(&identity) {
                return Err(ConfigError::SharedIdentity {
                    first: first.clone(),
                    second: i,
                    identity,
                });
            }
            seen.insert(identity, i.clone());
        }
    }
    Ok(())
}

fn load_reports(mut s: Section, out: &mut Vec<SetAside>) -> ReportsConfig {
    let reasons_file = s.opt_path("reasons_file", out);
    s.finish(out);
    ReportsConfig { reasons_file }
}

fn load_labels(mut s: Section, out: &mut Vec<SetAside>) -> LabelsConfig {
    let definitions_file = s.opt_path("definitions_file", out);
    s.finish(out);
    LabelsConfig { definitions_file }
}

/// `[labelers]`: `key_dir`, a path. Whether it is usable is
/// checked at startup, not here.
fn load_labelers(mut s: Section, out: &mut Vec<SetAside>) -> LabelersConfig {
    let key_dir = s.opt_path("key_dir", out);
    s.finish(out);
    LabelersConfig { key_dir }
}

fn load_ui(mut s: Section, out: &mut Vec<SetAside>) -> Result<UiConfig, ConfigError> {
    let oauth_key_path = s.req_str("oauth_key_path")?.into();
    let oauth_client_name = s
        .opt_string_with("oauth_client_name", out, |v| {
            if v.is_empty() {
                Err("empty".to_owned())
            } else {
                Ok(v.to_owned())
            }
        })
        .unwrap_or_else(|| "cairn".to_owned());
    // `[ui]` email keys: lenient, each bad value set aside.
    let email_pds_domains = s
        .opt_list("email_pds_domains", out, |v| match v.as_str() {
            Some(d) if !d.trim().is_empty() => Ok(d.trim().to_ascii_lowercase()),
            Some(_) => Err("empty".to_owned()),
            None => Err("expected a string".to_owned()),
        })
        .unwrap_or_default();
    let strike_email_template_id = s.opt_string_with("strike_email_template_id", out, |v| {
        parse_template_id(v).ok_or_else(|| "expected a decimal template id".to_owned())
    });
    s.finish(out);
    Ok(UiConfig {
        oauth_client_name,
        oauth_key_path,
        email_pds_domains,
        strike_email_template_id,
    })
}

/// `[verification]`: never set aside, since each key decides who is vouched
/// for, where the records go, or whom prism is told to trust
/// (`publish_to_prism`, a boolean, default `true`). Without `did` and
/// `login_url` the feature is off (`None`, any other key set aside); one
/// without the other fails the load. `password_file` is a path here; its key-file rules are checked
/// by `cairn serve`, which reads it.
fn load_verification(
    mut s: Section,
    out: &mut Vec<SetAside>,
    rules: UrlRules<'_>,
) -> Result<Option<VerificationConfig>, ConfigError> {
    let did = s.strict_opt("did", |v| {
        Did::parse(v).ok_or_else(|| "not a DID".to_owned())
    })?;
    let login_url = s.strict_opt("login_url", |v| rules.https(v))?;
    let (did, login_url) = match (did, login_url) {
        (None, None) => {
            s.finish(out);
            return Ok(None);
        }
        (Some(_), None) => return Err(ConfigError::Missing("verification.login_url".into())),
        (None, Some(_)) => return Err(ConfigError::Missing("verification.did".into())),
        (Some(d), Some(u)) => (d, u),
    };
    let password_file = s.strict_opt("password_file", |v| {
        if v.is_empty() {
            Err("empty".to_owned())
        } else {
            Ok(std::path::PathBuf::from(v))
        }
    })?;
    let issuers_to_index = match s.raw("issuers_to_index") {
        None => Vec::new(),
        Some(toml::Value::Array(items)) => {
            let mut dids = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let key = format!("{}[{i}]", s.path("issuers_to_index"));
                let d = item
                    .as_str()
                    .and_then(Did::parse)
                    .ok_or_else(|| ConfigError::invalid(&key, "expected a DID"))?;
                if !dids.contains(&d) {
                    dids.push(d);
                }
            }
            dids
        }
        Some(_) => {
            return Err(ConfigError::invalid(
                s.path("issuers_to_index"),
                "expected a list of DIDs",
            ));
        }
    };
    let jetstream_url = s.strict_opt("jetstream_url", |v| rules.wss(v))?;
    let publish_to_prism = s.strict_bool("publish_to_prism")?.unwrap_or(true);
    s.finish(out);
    Ok(Some(VerificationConfig {
        did,
        login_url,
        password_file,
        issuers_to_index,
        jetstream_url,
        publish_to_prism,
    }))
}

/// A decimal template id (`communication_template.id`, a positive
/// integer), as `[ui] strike_email_template_id` and the template endpoints'
/// `id` carry it.
pub fn parse_template_id(v: &str) -> Option<i64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<i64>().ok().filter(|n| *n > 0)
}
