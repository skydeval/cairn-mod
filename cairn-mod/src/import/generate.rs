//! The config step: Ozone's env checked and mapped to cairn's
//! configuration, and the generated `cairn.toml`.
//!
//! **Two parts.** `check` runs before any network read: every env check
//! that needs no fetched value (Ozone's own start checks, the target DIDs'
//! bound, one DID or URL as both targets, the https rule after `--rebase`,
//! the PDS headers) and every feature under Ozone's own enabling condition.
//! [`render`] then builds the file's full text, with the values the DID
//! document gave, and [`verify`] loads that text with cairn's loader
//! ([`crate::config::load`]) before anything is written; the text written
//! is the text loaded.
//!
//! **Features as Ozone has them.** Each group of variables that enables
//! something is carried only under the condition Ozone applies, "set"
//! meaning set and non-empty: the PDS target (URL and DID, one alone is
//! Ozone's start failing), the AppView push (`OZONE_APPVIEW_PUSH_EVENTS`
//! `true` or `1`), chat (both, else the start fails), the blob divert (URL
//! and password), the verifier (URL, DID and password; its jetstream only
//! with it), Bunny (the key, with paths and the image endpoint), CloudFront
//! (the distribution, with paths and the AWS key pair) and video
//! invalidation (URL and key). A group that is not complete is written
//! commented out, with its reason and an item, and its secrets are not
//! written. Values are never named in a refusal or an item.

use std::path::Path;
use std::sync::Arc;

use zeroize::Zeroizing;

use super::env::EnvFile;
use super::files::{CONFIG_MODE, Planned, SECRET_MODE};
use super::item::Item;
use super::refusal::Refusal;
use crate::auth::key::SigningKey;
use crate::config::{
    ConfigError, DEFAULT_DATABASE_URL_ENV, Loaded, NormalizedUrl, UrlRules, default_relay_urls,
};

/// The public label key's file, in the config directory.
pub const LABEL_KEY: &str = "label.key";
/// The generated twin's key file.
pub const TWIN_KEY: &str = "kryphocron-label.key";
/// The UI's OAuth client key file.
pub const OAUTH_KEY: &str = "oauth.key";
/// The PDS target's headers file.
pub const PDS_HEADERS: &str = "pds-headers";
/// The blob divert's password file.
pub const DIVERT_PASSWORD: &str = "divert.password";
/// The verifier's password file.
pub const VERIFIER_PASSWORD: &str = "verifier.password";
/// Bunny's access key file.
pub const BUNNY_KEY: &str = "bunny-access.key";
/// The CloudFront credentials file.
pub const AWS_CREDENTIALS: &str = "aws-credentials";
/// The video invalidation service's key file.
pub const VIDEO_KEY: &str = "video-invalidation.key";

/// The PLC directory cairn resolves `did:plc` against.
pub const PLC: &str = "https://plc.directory";

/// Variables the import reads and maps.
const MAPPED: &[&str] = &[
    "OZONE_SERVER_DID",
    "OZONE_PUBLIC_URL",
    "OZONE_SIGNING_KEY_HEX",
    "OZONE_DID_PLC_URL",
    "OZONE_APPVIEW_URL",
    "OZONE_APPVIEW_DID",
    "OZONE_APPVIEW_PUSH_EVENTS",
    "OZONE_PDS_URL",
    "OZONE_PDS_DID",
    "OZONE_PDS_HEADERS",
    "OZONE_CHAT_URL",
    "OZONE_CHAT_DID",
    "OZONE_BLOB_DIVERT_URL",
    "OZONE_BLOB_DIVERT_ADMIN_PASSWORD",
    "OZONE_BLOB_DIVERT_MAX_BYTES",
    "OZONE_VERIFIER_URL",
    "OZONE_VERIFIER_DID",
    "OZONE_VERIFIER_PASSWORD",
    "OZONE_VERIFIER_ISSUERS_TO_INDEX",
    "OZONE_JETSTREAM_URL",
    "OZONE_CDN_PATHS",
    "OZONE_IMG_URI_ENDPOINT",
    "OZONE_BUNNY_ACCESS_KEY",
    "OZONE_CF_DISTRIBUTION_ID",
    "OZONE_VIDEO_INVALIDATION_URL",
    "OZONE_VIDEO_INVALIDATION_KEY",
    "OZONE_ONLINE_MEMBERS_EXCLUDED_DIDS",
    "OZONE_ONLINE_MEMBERS_ACTIVE_WINDOW_MS",
    "OZONE_REPORT_TAGS_DISABLED",
    "OZONE_LANGUAGE_TAG_RECORD_TYPES",
    "OZONE_ASSIGNMENT_REPORT_DURATION_MS",
    "OZONE_INBOX_APPEAL_WINDOW_MONTHS",
    "OZONE_INBOX_START_AT",
    "OZONE_INBOX_POLICY_DEFAULT_URL",
    "OZONE_INBOX_PUSH_ENABLED",
    "OZONE_INBOX_APPEALABLE_TAGS",
    "OZONE_STATS_COMPUTER_INTERVAL_MINUTES",
    "OZONE_REPORTER_STATS_WINDOW_DAYS",
];

const CACHE: &str = "cairn's resolver cache has its own fixed bounds";
const POOL: &str = "cairn sizes its own pool";
const PORTS: &str = "cairn serve takes --listen, and serves /metrics on its main listener";
const LOGS: &str = "cairn's logging is RUST_LOG and its telemetry configuration";
const TEAM: &str =
    "imported once as team members; cairn does not seed roles from its configuration";

/// Variables never carried, with the reason the file records.
const NOT_CARRIED: &[(&str, &str)] = &[
    ("OZONE_DID_CACHE_STALE_TTL", CACHE),
    ("OZONE_DID_CACHE_MAX_TTL", CACHE),
    ("OZONE_DID_CACHE_MAX_ENTRIES", CACHE),
    ("OZONE_DID_CACHE_MAX_BYTES", CACHE),
    ("OZONE_DID_CACHE_MAX_DOC_BYTES", CACHE),
    (
        "OZONE_SERVICE_RECORD_CACHE_TTL",
        "cairn validates reasons from its database",
    ),
    (
        "OZONE_ADMIN_PASSWORD",
        "cairn has no admin password: members sign in, and the operator uses the cairn command; tools that used it stop working",
    ),
    (
        "OZONE_DB_POSTGRES_URL",
        "the import's source only; cairn's database is the one [database] url_env names",
    ),
    (
        "OZONE_DB_POSTGRES_SCHEMA",
        "the import's source schema only",
    ),
    ("OZONE_DB_POOL_SIZE", POOL),
    ("OZONE_DB_POOL_MAX_USES", POOL),
    ("OZONE_DB_POOL_IDLE_TIMEOUT_MS", POOL),
    (
        "OZONE_DB_TEAM_PROFILE_REFRESH_INTERVAL_MS",
        "cairn refreshes member profiles on its own schedule",
    ),
    (
        "OZONE_DB_MIGRATE",
        "cairn migrates with cairn migrate, which the image's entrypoint runs before cairn serve",
    ),
    ("OZONE_PORT", PORTS),
    ("OZONE_METRICS_PORT", PORTS),
    ("OZONE_DAEMON_METRICS_PORT", PORTS),
    ("OZONE_VERSION", "not used"),
    ("NODE_ENV", "not used"),
    (
        "OZONE_DEV_MODE",
        "cairn has no dev mode; every URL it calls is https",
    ),
    (
        "OZONE_LABEL_STREAM_BACKFILL_RATE",
        "cairn's label stream pages by 500 with its own pacing",
    ),
    (
        "OZONE_LABEL_QUERY_WILDCARDS_ENABLED",
        "cairn's queryLabels always takes trailing * patterns",
    ),
    ("OZONE_ASSIGNMENT_QUEUE_DURATION_MS", "Ozone never uses it"),
    ("OZONE_ADMIN_DIDS", TEAM),
    ("OZONE_MODERATOR_DIDS", TEAM),
    ("OZONE_TRIAGE_DIDS", TEAM),
    ("AWS_REGION", "the CloudFront API is global"),
    ("AWS_DEFAULT_REGION", "the CloudFront API is global"),
    ("AWS_PROFILE", "cairn writes one profile, default"),
    ("LOG_LEVEL", LOGS),
    ("LOG_SYSTEMS", LOGS),
    ("LOG_ENABLED", LOGS),
    ("LOG_DESTINATION", LOGS),
];

/// A secret value from the env: zeroed on drop, never printed by `Debug`.
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// A secret holding `s`.
    pub fn new(s: impl Into<String>) -> Self {
        Self(Zeroizing::new(s.into()))
    }
}

impl std::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// The blob divert, as Ozone has it.
#[derive(Debug)]
pub struct Divert {
    /// `[blob_divert] url`.
    pub url: NormalizedUrl,
    /// The password, for its file.
    pub password: Secret,
}

/// The verifier, as Ozone has it.
#[derive(Debug)]
pub struct Verifier {
    /// `[verification] login_url`.
    pub login_url: NormalizedUrl,
    /// `did`.
    pub did: String,
    /// The password, for its file.
    pub password: Secret,
    /// `issuers_to_index`, as Ozone's list gives it.
    pub issuers: Vec<String>,
    /// `jetstream_url`.
    pub jetstream: Option<NormalizedUrl>,
}

/// The CDN senders, as Ozone has them.
#[derive(Debug, Default)]
pub struct Cdn {
    /// `[cdn] paths`, split on `,` and nothing trimmed.
    pub paths: Vec<String>,
    /// `[cdn] image_uri_endpoint`, verbatim.
    pub endpoint: Option<String>,
    /// Bunny's access key, when Bunny is written.
    pub bunny: Option<Secret>,
    /// The distribution and the credentials file's text, when CloudFront is
    /// written.
    pub cloudfront: Option<(String, Secret)>,
    /// The video service's URL and key, when written.
    pub video: Option<(NormalizedUrl, Secret)>,
}

/// Ozone's env, checked and mapped (the config step's first part).
#[derive(Debug)]
pub struct EnvPlan {
    /// `[service] did`.
    pub service_did: String,
    /// `[service] public_url`.
    pub public_url: NormalizedUrl,
    /// `OZONE_SIGNING_KEY_HEX`.
    pub key: Arc<SigningKey>,
    /// `[hydration] appview_url`.
    pub appview_url: NormalizedUrl,
    /// The `[[enforcement.appview]]` target, when push events are on.
    pub appview: Option<(NormalizedUrl, String)>,
    /// The `[[enforcement.pds]]` target.
    pub pds: Option<(NormalizedUrl, String)>,
    /// The PDS target's headers file text, when there is a target and
    /// `OZONE_PDS_HEADERS` is set.
    pub pds_headers: Option<Secret>,
    /// `[chat]`.
    pub chat: Option<(NormalizedUrl, String)>,
    /// `[blob_divert]`.
    pub divert: Option<Divert>,
    /// `[blob_divert] max_bytes`.
    pub divert_max_bytes: Option<u64>,
    /// `[verification]`.
    pub verifier: Option<Verifier>,
    /// `[cdn]`.
    pub cdn: Cdn,
    /// `[team] online_excluded_dids`.
    pub online_excluded: Vec<String>,
    /// `[team] online_window_secs`.
    pub online_window_secs: Option<u64>,
    /// `[inbox] appeal_window_months`.
    pub appeal_window_months: Option<i64>,
    /// `[inbox] start_at`, as given.
    pub inbox_start_at: Option<String>,
    /// `[inbox] appealable_tags`.
    pub appealable_tags: Vec<String>,
    /// `[inbox] push_enabled`.
    pub inbox_push: bool,
    /// `[inbox] policy_default_url`, as given.
    pub policy_default_url: Option<String>,
    /// `[strikes] suspension`, as given.
    pub strike_suspension: Option<String>,
    /// `[tags] report_tags_disabled`.
    pub report_tags_disabled: Option<bool>,
    /// `[tags] language_tag_record_types`.
    pub language_tag_record_types: Option<Vec<String>>,
    /// `[stats] computer_interval_minutes`.
    pub stats_interval: Option<i64>,
    /// `[stats] reporter_window_days`.
    pub stats_window: Option<i64>,
    /// `[assignments] report_claim_minutes`.
    pub claim_minutes: Option<i64>,
    /// The env's team DIDs, by variable.
    pub team_dids: Vec<(&'static str, String)>,
    /// Variables set and not carried, with the reason.
    pub not_carried: Vec<(String, String)>,
    /// Groups written commented out, each a block of comment lines.
    pub commented: Vec<String>,
    /// The items the env gives.
    pub items: Vec<Item>,
}

/// What [`check`] is given besides the env.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Context<'a> {
    /// `--public-url`.
    pub(crate) public_url: Option<&'a str>,
    /// The scheme rules for the URLs cairn calls (an existing config's stub
    /// origins in a `stubs` build).
    pub(crate) rules: UrlRules<'a>,
    /// An existing config's `[dev] plc_url` (a `stubs` build), also accepted
    /// as `OZONE_DID_PLC_URL`.
    pub(crate) stub_plc: Option<&'a str>,
}

fn invalid(msg: impl Into<String>) -> Refusal {
    Refusal::ConfigInvalid(msg.into())
}

/// Ozone would not have started: the message says so.
fn ozone_refuses(what: &str) -> Refusal {
    invalid(format!(
        "{what}; Ozone would not have started with the env as given"
    ))
}

/// JavaScript's `parseInt(s, 10)` (Ozone's `envInt`): leading white space,
/// a sign, then the longest run of digits; `None` when there is none.
pub fn js_parse_int(s: &str) -> Option<i64> {
    let t = s.trim_start();
    let (neg, rest) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    let n: i64 = digits.parse().ok()?;
    Some(if neg { -n } else { n })
}

/// JavaScript's `Number(s)` for the values Ozone reads with it: decimal,
/// exponent or `0x` forms, surrounding white space allowed; `None` for
/// `NaN`.
pub fn js_number(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return Some(0.0);
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok().map(|n| n as f64);
    }
    if t == "Infinity" || t == "+Infinity" {
        return Some(f64::INFINITY);
    }
    if t == "-Infinity" {
        return Some(f64::NEG_INFINITY);
    }
    if t.bytes()
        .any(|b| b.is_ascii_alphabetic() && b != b'e' && b != b'E')
    {
        return None;
    }
    t.parse().ok()
}

const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

fn safe_positive(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0 && n > 0.0 && n <= MAX_SAFE
}

/// Ozone's `envBool`: `true` or `1`, `false` or `0`, anything else unset.
pub fn js_bool(s: Option<&str>) -> Option<bool> {
    match s {
        Some("true" | "1") => Some(true),
        Some("false" | "0") => Some(false),
        _ => None,
    }
}

/// Ozone's `envList`: unset or empty is no entry; otherwise split on `,`.
pub fn js_list(s: Option<&str>) -> Vec<String> {
    s.map(|v| v.split(',').map(str::to_owned).collect())
        .unwrap_or_default()
}

/// Ozone's `OZONE_LANGUAGE_TAG_RECORD_TYPES`: blank is unset; a JSON array
/// of strings, or a comma-separated list. A malformed array is kept whole as
/// one entry, which cairn's loader refuses as Ozone does.
fn record_types(s: Option<&str>) -> Option<Vec<String>> {
    let v = s?.trim();
    if v.is_empty() {
        return None;
    }
    let list = if v.starts_with('[') {
        serde_json::from_str(v).unwrap_or_else(|_| vec![v.to_owned()])
    } else {
        js_list(Some(v))
    };
    Some(list)
}

fn https(rules: UrlRules<'_>, var: &str, value: &str) -> Result<NormalizedUrl, Refusal> {
    rules.https(value).map_err(|_| {
        invalid(format!(
            "{var} is not an https URL after --rebase: cairn calls every upstream over TLS only, so put TLS in front of that service and rebase its URL to the https one"
        ))
    })
}

fn did_of(var: &str, value: &str) -> Result<String, Refusal> {
    crate::config::Did::parse(value)
        .map(|d| d.as_str().to_owned())
        .ok_or_else(|| invalid(format!("{var} is not a DID")))
}

fn target_did(var: &str, value: &str) -> Result<String, Refusal> {
    let did = did_of(var, value)?;
    if !crate::model::subject::did_in_subject_bound(&did) {
        return Err(Refusal::TargetDidUnsupported(format!(
            "{var} must be a did:plc, or a did:web of a host name of at most 253 bytes with an optional port: cairn keys its enforcement targets by DID within that bound"
        )));
    }
    Ok(did)
}

/// JavaScript's `trim`: Unicode white space but U+0085, and U+FEFF.
fn js_space(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}

/// `OZONE_PDS_HEADERS`, checked as Ozone parses it and as cairn's start
/// reads the file it becomes: the file's text (each entry a line, an
/// exact name given twice written once at its first place with its last
/// value, as Ozone's object keeps it, and a final line feed).
///
/// # Errors
///
/// `ImportConfigInvalid` naming the entry's position and its header name,
/// never a value.
pub fn pds_headers(value: &str) -> Result<Zeroizing<String>, Refusal> {
    let mut entries: Vec<(String, usize, String)> = Vec::new();
    for (i, entry) in value.split(',').enumerate() {
        let n = i + 1;
        let Some(at) = entry.find(':').filter(|at| *at > 0) else {
            return Err(ozone_refuses(&format!(
                "OZONE_PDS_HEADERS entry {n} is not name:value"
            )));
        };
        let name = entry[..at].trim_matches(js_space);
        if name.is_empty() {
            return Err(ozone_refuses(&format!(
                "OZONE_PDS_HEADERS entry {n} is missing a header name"
            )));
        }
        if entry[at + 1..].trim_matches(js_space).is_empty() {
            return Err(ozone_refuses(&format!(
                "OZONE_PDS_HEADERS entry {n} ({name}) is missing a value"
            )));
        }
        match entries.iter_mut().find(|(k, _, _)| k == name) {
            Some(e) => {
                e.1 = n;
                e.2 = entry.to_owned();
            }
            None => entries.push((name.to_owned(), n, entry.to_owned())),
        }
    }
    let mut text = Zeroizing::new(String::new());
    for (_, _, raw) in &entries {
        text.push_str(raw);
        text.push('\n');
    }
    if let Err((line, reason)) = crate::clients::pds::headers::parse(&text) {
        let (name, n) = line
            .and_then(|l| entries.get(l - 1))
            .map_or(("?", 0), |(k, n, _)| (k.as_str(), *n));
        return Err(invalid(format!(
            "OZONE_PDS_HEADERS entry {n} ({name}): {reason}; Ozone accepts it and cairn's start does not"
        )));
    }
    Ok(text)
}

/// The config step's first part over `env` (already rebased).
///
/// # Errors
///
/// The refusals of the module docs: `ImportConfigInvalid`,
/// `ImportKeyInvalid`, `ImportServiceDidUnsupported`, `ImportPlcUnsupported`,
/// `ImportTargetDidUnsupported`, `ImportTargetDidShared`, and
/// `ImportBadArgument` for `--public-url`.
#[allow(clippy::too_many_lines)]
pub(crate) fn check(env: &EnvFile, ctx: Context<'_>) -> Result<EnvPlan, Refusal> {
    let rules = ctx.rules;
    let mut items = Vec::new();
    let mut commented = Vec::new();
    let mut not_carried = Vec::new();

    // The identity.
    let service_did = env
        .get("OZONE_SERVER_DID")
        .ok_or_else(|| ozone_refuses("OZONE_SERVER_DID is not set"))?;
    let service_did = crate::config::Did::parse(service_did)
        .filter(|d| crate::model::subject::did_in_subject_bound(d.as_str()))
        .ok_or_else(|| {
            Refusal::ServiceDidUnsupported(
                "OZONE_SERVER_DID must be a did:plc, or a did:web of a host name of at most 253 bytes with an optional port: cairn resolves and serves its own identity only under those"
                    .to_owned(),
            )
        })?
        .as_str()
        .to_owned();
    let env_public = env
        .get("OZONE_PUBLIC_URL")
        .ok_or_else(|| ozone_refuses("OZONE_PUBLIC_URL is not set"))?;
    let env_public = NormalizedUrl::https(env_public)
        .ok()
        .filter(NormalizedUrl::is_origin)
        .ok_or_else(|| {
            invalid(
                "OZONE_PUBLIC_URL is not an https origin (scheme, host, optional port, no path)",
            )
        })?;
    let public_url = match ctx.public_url {
        None => env_public,
        Some(flag) => {
            let url = NormalizedUrl::https(flag)
                .ok()
                .filter(NormalizedUrl::is_origin)
                .ok_or_else(|| {
                    Refusal::BadArgument("--public-url is not an https origin".into())
                })?;
            if service_did.starts_with("did:web:") && url.host() != env_public.host() {
                return Err(Refusal::BadArgument(
                    "--public-url names another host, and the service DID is a did:web: its host cannot change without a new DID"
                        .into(),
                ));
            }
            url
        }
    };
    let key = env
        .get("OZONE_SIGNING_KEY_HEX")
        .ok_or_else(|| Refusal::KeyInvalid("OZONE_SIGNING_KEY_HEX is not set".into()))?;
    let key = SigningKey::from_hex(key).ok_or_else(|| {
        Refusal::KeyInvalid("OZONE_SIGNING_KEY_HEX is not a 32-byte secp256k1 key in hex".into())
    })?;
    let plc = env
        .get("OZONE_DID_PLC_URL")
        .ok_or_else(|| ozone_refuses("OZONE_DID_PLC_URL is not set"))?;
    let plc_ok = |want: &str| {
        matches!(
            (NormalizedUrl::parse(plc), NormalizedUrl::parse(want)),
            (Ok(a), Ok(b)) if a == b
        )
    };
    if !(plc_ok(PLC) || ctx.stub_plc.is_some_and(plc_ok)) {
        return Err(Refusal::PlcUnsupported(format!(
            "OZONE_DID_PLC_URL is not {PLC}: cairn resolves did:plc there only"
        )));
    }

    // The AppView: Ozone requires both, and reads it unauthenticated.
    let appview_url = env
        .get("OZONE_APPVIEW_URL")
        .ok_or_else(|| ozone_refuses("OZONE_APPVIEW_URL is not set"))?;
    let appview_url = https(rules, "OZONE_APPVIEW_URL", appview_url)?;
    let appview_did = env
        .get("OZONE_APPVIEW_DID")
        .ok_or_else(|| ozone_refuses("OZONE_APPVIEW_DID is not set"))?;
    let push = js_bool(env.get("OZONE_APPVIEW_PUSH_EVENTS")) == Some(true);
    let appview = if push {
        Some((
            appview_url.clone(),
            target_did("OZONE_APPVIEW_DID", appview_did)?,
        ))
    } else {
        not_carried.push((
            "OZONE_APPVIEW_DID".to_owned(),
            "cairn reads the AppView unauthenticated; it is a takedown target only with OZONE_APPVIEW_PUSH_EVENTS true".to_owned(),
        ));
        None
    };

    // The PDS target.
    let pds = match (env.get("OZONE_PDS_URL"), env.get("OZONE_PDS_DID")) {
        (Some(u), Some(d)) => Some((
            https(rules, "OZONE_PDS_URL", u)?,
            target_did("OZONE_PDS_DID", d)?,
        )),
        (None, None) => None,
        (Some(_), None) => return Err(ozone_refuses("OZONE_PDS_URL is set without OZONE_PDS_DID")),
        (None, Some(_)) => return Err(ozone_refuses("OZONE_PDS_DID is set without OZONE_PDS_URL")),
    };
    if let (Some((pu, pd)), Some((au, ad))) = (&pds, &appview) {
        let which = if pd == ad {
            Some("OZONE_PDS_DID and OZONE_APPVIEW_DID are one DID")
        } else if pu == au {
            Some("OZONE_PDS_URL and OZONE_APPVIEW_URL are one URL")
        } else {
            None
        };
        if let Some(which) = which {
            return Err(Refusal::TargetDidShared(format!(
                "{which}, so the PDS and the AppView would be one enforcement target, and cairn keys a target by its DID: give the AppView its own DID and URL in the env, or set OZONE_APPVIEW_PUSH_EVENTS false (its takedown rows are then held as not configured)"
            )));
        }
    }
    // Ozone parses the headers at boot whether or not a PDS is set.
    let headers = env.get("OZONE_PDS_HEADERS").map(pds_headers).transpose()?;
    let pds_headers = match (&pds, headers) {
        (Some((pu, _)), Some(h)) => {
            if let Some((au, _)) = &appview
                && au.scheme() == pu.scheme()
                && au.authority() == pu.authority()
            {
                return Err(invalid(
                    "OZONE_APPVIEW_URL has the PDS target's origin while OZONE_PDS_HEADERS is set: cairn sends the headers by origin, and its start refuses two targets on one origin with headers",
                ));
            }
            Some(Secret(h))
        }
        (None, Some(_)) => {
            not_carried.push((
                "OZONE_PDS_HEADERS".to_owned(),
                "there is no PDS target, so Ozone sent them nowhere".to_owned(),
            ));
            None
        }
        (_, None) => None,
    };

    // Chat.
    let chat = match (env.get("OZONE_CHAT_URL"), env.get("OZONE_CHAT_DID")) {
        (Some(u), Some(d)) => Some((
            https(rules, "OZONE_CHAT_URL", u)?,
            did_of("OZONE_CHAT_DID", d)?,
        )),
        (None, None) => None,
        (Some(_), None) => {
            return Err(ozone_refuses(
                "OZONE_CHAT_URL is set without OZONE_CHAT_DID",
            ));
        }
        (None, Some(_)) => {
            return Err(ozone_refuses(
                "OZONE_CHAT_DID is set without OZONE_CHAT_URL",
            ));
        }
    };

    // The blob divert: Ozone checks the size whether or not it has one.
    let divert_max_bytes = match env.get("OZONE_BLOB_DIVERT_MAX_BYTES") {
        None => None,
        Some(v) => {
            let ok = v.bytes().all(|b| b.is_ascii_digit());
            let n = v.parse::<f64>().ok().filter(|n| ok && safe_positive(*n));
            Some(n.ok_or_else(|| {
                ozone_refuses("OZONE_BLOB_DIVERT_MAX_BYTES is not a positive integer")
            })? as u64)
        }
    };
    let divert = match (
        env.get("OZONE_BLOB_DIVERT_URL"),
        env.get("OZONE_BLOB_DIVERT_ADMIN_PASSWORD"),
    ) {
        (Some(u), Some(p)) => Some(Divert {
            url: https(rules, "OZONE_BLOB_DIVERT_URL", u)?,
            password: Secret::new(p),
        }),
        (u, p) => {
            let missing = missing(&[
                ("OZONE_BLOB_DIVERT_URL", u.is_some()),
                ("OZONE_BLOB_DIVERT_ADMIN_PASSWORD", p.is_some()),
            ]);
            if u.is_some() || p.is_some() {
                items.push(Item::new(
                    "env_blob_divert_incomplete",
                    serde_json::json!({ "missing": missing }),
                ));
                commented.push(block(
                    &format!("Ozone had no diverter: {} not set", missing.join(", ")),
                    "blob_divert",
                    &[("url", u.map(str::to_owned))],
                ));
            }
            None
        }
    };

    // The verifier: all three, or none of it.
    let verifier = match (
        env.get("OZONE_VERIFIER_URL"),
        env.get("OZONE_VERIFIER_DID"),
        env.get("OZONE_VERIFIER_PASSWORD"),
    ) {
        (Some(u), Some(d), Some(p)) => Some(Verifier {
            login_url: https(rules, "OZONE_VERIFIER_URL", u)?,
            did: d.to_owned(),
            password: Secret::new(p),
            issuers: js_list(env.get("OZONE_VERIFIER_ISSUERS_TO_INDEX")),
            jetstream: env
                .get("OZONE_JETSTREAM_URL")
                .map(|j| {
                    rules
                        .wss(j)
                        .map_err(|_| invalid("OZONE_JETSTREAM_URL is not a wss URL after --rebase"))
                })
                .transpose()?,
        }),
        (u, d, p) => {
            let missing = missing(&[
                ("OZONE_VERIFIER_URL", u.is_some()),
                ("OZONE_VERIFIER_DID", d.is_some()),
                ("OZONE_VERIFIER_PASSWORD", p.is_some()),
            ]);
            if u.is_some() || d.is_some() || p.is_some() {
                items.push(Item::new(
                    "env_verifier_incomplete",
                    serde_json::json!({ "missing": missing }),
                ));
                commented.push(block(
                    &format!("Ozone had no verifier: {} not set", missing.join(", ")),
                    "verification",
                    &[
                        ("did", d.map(str::to_owned)),
                        ("login_url", u.map(str::to_owned)),
                    ],
                ));
            }
            for var in ["OZONE_JETSTREAM_URL", "OZONE_VERIFIER_ISSUERS_TO_INDEX"] {
                if env.get(var).is_some() {
                    not_carried.push((
                        var.to_owned(),
                        "Ozone had no verifier, so it read none".to_owned(),
                    ));
                }
            }
            None
        }
    };

    let cdn = cdn(env, rules, &mut items, &mut commented)?;

    // Online members: Ozone asserts both.
    let online_excluded = {
        let mut dids: Vec<String> = Vec::new();
        for d in js_list(env.get("OZONE_ONLINE_MEMBERS_EXCLUDED_DIDS")) {
            let d = d.trim_matches(js_space).to_owned();
            if crate::config::Did::parse(&d).is_none() {
                return Err(ozone_refuses(
                    "OZONE_ONLINE_MEMBERS_EXCLUDED_DIDS is not a comma-separated list of DIDs",
                ));
            }
            if !dids.contains(&d) {
                dids.push(d);
            }
        }
        dids
    };
    let online_window_secs = match env.get("OZONE_ONLINE_MEMBERS_ACTIVE_WINDOW_MS") {
        None => None,
        Some(v) => {
            let ms = js_number(v).filter(|n| safe_positive(*n)).ok_or_else(|| {
                ozone_refuses("OZONE_ONLINE_MEMBERS_ACTIVE_WINDOW_MS is not a positive integer")
            })?;
            Some(((ms / 1000.0).ceil() as u64).max(1))
        }
    };

    // The claim length: whole minutes in 1..=1440.
    let claim_minutes = match env
        .get("OZONE_ASSIGNMENT_REPORT_DURATION_MS")
        .and_then(js_parse_int)
    {
        None => None,
        Some(ms) => {
            let up = (ms.max(0).saturating_add(59_999)) / 60_000;
            let minutes = up.clamp(1, 1440);
            let rounded = ms.rem_euclid(60_000) != 0;
            let clamped = minutes != up;
            if rounded || clamped {
                items.push(Item::new(
                    "env_report_claim_adjusted",
                    serde_json::json!({
                        "variable": "OZONE_ASSIGNMENT_REPORT_DURATION_MS",
                        "minutes": minutes,
                        "rounded": rounded,
                        "clamped": clamped,
                    }),
                ));
            }
            Some(minutes)
        }
    };

    let mut team_dids = Vec::new();
    for var in [
        "OZONE_ADMIN_DIDS",
        "OZONE_MODERATOR_DIDS",
        "OZONE_TRIAGE_DIDS",
    ] {
        for d in js_list(env.get(var)) {
            team_dids.push((var, d));
        }
    }

    // What is not carried, and what is unknown.
    for name in env.names() {
        if env.get(name).is_none() {
            continue;
        }
        if let Some((_, why)) = NOT_CARRIED.iter().find(|(n, _)| *n == name) {
            not_carried.push((name.to_owned(), (*why).to_owned()));
        } else if name.starts_with("OZONE_") && !MAPPED.contains(&name) {
            not_carried.push((
                name.to_owned(),
                "not an Ozone variable cairn knows".to_owned(),
            ));
            items.push(Item::new(
                "env_unknown",
                serde_json::json!({ "variable": name }),
            ));
        }
    }
    if env.get("OZONE_ADMIN_PASSWORD").is_some() {
        items.push(Item::new(
            "env_admin_password_dropped",
            serde_json::json!({
                "variable": "OZONE_ADMIN_PASSWORD",
                "next": "tools that signed in with HTTP Basic admin: stop working; re-point them at a member's sign-in or the cairn command",
            }),
        ));
    }
    if js_bool(env.get("OZONE_DEV_MODE")) == Some(true) {
        tracing::warn!(
            event = "import_dev_mode_ignored",
            "OZONE_DEV_MODE is set; cairn has no dev mode, and every URL it calls is https"
        );
        items.push(Item::new(
            "env_dev_mode_ignored",
            serde_json::json!({ "variable": "OZONE_DEV_MODE" }),
        ));
    }
    not_carried.sort();
    not_carried.dedup();

    let stats_interval = env
        .get("OZONE_STATS_COMPUTER_INTERVAL_MINUTES")
        .and_then(js_parse_int)
        .map(|n| if n == -1 { 0 } else { n });
    Ok(EnvPlan {
        service_did,
        public_url,
        key: Arc::new(key),
        appview_url,
        appview,
        pds,
        pds_headers,
        chat,
        divert,
        divert_max_bytes,
        verifier,
        cdn,
        online_excluded,
        online_window_secs,
        appeal_window_months: env
            .get("OZONE_INBOX_APPEAL_WINDOW_MONTHS")
            .and_then(js_parse_int),
        inbox_start_at: env.get("OZONE_INBOX_START_AT").map(str::to_owned),
        appealable_tags: js_list(env.get("OZONE_INBOX_APPEALABLE_TAGS")),
        inbox_push: js_bool(env.get("OZONE_INBOX_PUSH_ENABLED")) == Some(true),
        policy_default_url: env.get("OZONE_INBOX_POLICY_DEFAULT_URL").map(str::to_owned),
        strike_suspension: env
            .get("NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG")
            .map(str::to_owned),
        report_tags_disabled: js_bool(env.get("OZONE_REPORT_TAGS_DISABLED")),
        language_tag_record_types: record_types(env.get("OZONE_LANGUAGE_TAG_RECORD_TYPES")),
        stats_interval,
        stats_window: env
            .get("OZONE_REPORTER_STATS_WINDOW_DAYS")
            .and_then(js_parse_int),
        claim_minutes,
        team_dids,
        not_carried,
        commented,
        items,
    })
}

fn missing(vars: &[(&'static str, bool)]) -> Vec<&'static str> {
    vars.iter()
        .filter(|(_, set)| !set)
        .map(|(v, _)| *v)
        .collect()
}

/// A section written commented out: its reason, then each known key.
fn block(reason: &str, section: &str, keys: &[(&str, Option<String>)]) -> String {
    let mut s = format!("# {reason}\n# [{section}]\n");
    for (k, v) in keys {
        if let Some(v) = v {
            s.push_str(&format!("# {k} = {}\n", quote(v)));
        }
    }
    s
}

fn cdn(
    env: &EnvFile,
    rules: UrlRules<'_>,
    items: &mut Vec<Item>,
    commented: &mut Vec<String>,
) -> Result<Cdn, Refusal> {
    let paths = js_list(env.get("OZONE_CDN_PATHS"));
    let endpoint = env.get("OZONE_IMG_URI_ENDPOINT").map(str::to_owned);
    let mut out = Cdn {
        paths,
        endpoint,
        ..Cdn::default()
    };
    if let Some(key) = env.get("OZONE_BUNNY_ACCESS_KEY") {
        if !out.paths.is_empty() && out.endpoint.is_some() {
            out.bunny = Some(Secret::new(key));
        } else {
            let missing = missing(&[
                ("OZONE_CDN_PATHS", !out.paths.is_empty()),
                ("OZONE_IMG_URI_ENDPOINT", out.endpoint.is_some()),
            ]);
            items.push(Item::new(
                "cdn_config_incomplete",
                serde_json::json!({ "sender": "bunny", "missing": missing }),
            ));
            commented.push(block(
                &format!(
                    "Bunny is not written: {} not set, and Ozone's sender purged nothing without them",
                    missing.join(", ")
                ),
                "cdn.bunny",
                &[],
            ));
        }
    }
    if let Some(dist) = env.get("OZONE_CF_DISTRIBUTION_ID") {
        let id = env.get("AWS_ACCESS_KEY_ID");
        let secret = env.get("AWS_SECRET_ACCESS_KEY");
        match (id, secret, out.paths.is_empty()) {
            (Some(id), Some(secret), false) => {
                let mut text = Zeroizing::new(format!(
                    "[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n"
                ));
                if let Some(token) = env.get("AWS_SESSION_TOKEN") {
                    text.push_str(&format!("aws_session_token = {token}\n"));
                    items.push(Item::new(
                        "cdn_session_token_expires",
                        serde_json::json!({
                            "variable": "AWS_SESSION_TOKEN",
                            "next": "a session token expires; replace the credentials file before it does (cairn re-reads it when it changes)",
                        }),
                    ));
                }
                out.cloudfront = Some((dist.to_owned(), Secret(text)));
            }
            (id, secret, no_paths) => {
                let (reason, missing) = if id.is_none() || secret.is_none() {
                    (
                        "cdn_cloudfront_credentials_missing",
                        missing(&[
                            ("AWS_ACCESS_KEY_ID", id.is_some()),
                            ("AWS_SECRET_ACCESS_KEY", secret.is_some()),
                        ]),
                    )
                } else {
                    debug_assert!(no_paths);
                    ("cdn_config_incomplete", vec!["OZONE_CDN_PATHS"])
                };
                items.push(Item::new(
                    reason,
                    serde_json::json!({ "sender": "cloudfront", "missing": missing }),
                ));
                commented.push(block(
                    &format!("CloudFront is not written: {} not set", missing.join(", ")),
                    "cdn.cloudfront",
                    &[("distribution_id", Some(dist.to_owned()))],
                ));
            }
        }
    }
    match (
        env.get("OZONE_VIDEO_INVALIDATION_URL"),
        env.get("OZONE_VIDEO_INVALIDATION_KEY"),
    ) {
        (Some(u), Some(k)) => {
            out.video = Some((
                https(rules, "OZONE_VIDEO_INVALIDATION_URL", u)?,
                Secret::new(k),
            ));
        }
        (None, None) => {}
        (u, k) => {
            let missing = missing(&[
                ("OZONE_VIDEO_INVALIDATION_URL", u.is_some()),
                ("OZONE_VIDEO_INVALIDATION_KEY", k.is_some()),
            ]);
            items.push(Item::new(
                "env_video_invalidation_incomplete",
                serde_json::json!({ "missing": missing }),
            ));
            commented.push(block(
                &format!(
                    "Ozone had no video invalidator: {} not set",
                    missing.join(", ")
                ),
                "cdn.video",
                &[("url", u.map(str::to_owned))],
            ));
        }
    }
    Ok(out)
}

/// A TOML basic string.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn path_text(p: &Path) -> String {
    quote(&p.to_string_lossy())
}

/// What [`render`] writes besides the env's values.
#[derive(Debug, Clone, Copy)]
pub struct Render<'a> {
    /// The source's Ozone version, for the header.
    pub source_version: &'a str,
    /// The snapshot time `S`, for the header.
    pub snapshot_at: &'a str,
    /// `[service] pds_url`, when known.
    pub pds_url: Option<&'a str>,
    /// `[service] repo_key` (a `did:key`), when known.
    pub repo_key: Option<&'a str>,
    /// The twin's DID.
    pub kryphocron_twin_did: &'a str,
    /// The twin's origin.
    pub kryphocron_twin_origin: &'a str,
    /// `[prism] did`.
    pub prism_did: &'a str,
    /// The config directory (absolute).
    pub config_dir: &'a Path,
    /// `[labelers] key_dir` (absolute).
    pub key_dir: &'a Path,
}

/// The generated `cairn.toml`'s text.
#[allow(clippy::too_many_lines)]
pub fn render(plan: &EnvPlan, r: &Render<'_>) -> String {
    use std::fmt::Write as _;
    let dir = r.config_dir;
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# Generated by cairn import ozone from an Ozone database (migration {}),\n# read in one snapshot at {}.\n#\n# Ozone variables not carried, and why:",
        r.source_version, r.snapshot_at
    );
    if plan.not_carried.is_empty() {
        s.push_str("#   none\n");
    }
    for (var, why) in &plan.not_carried {
        let _ = writeln!(s, "#   {var}: {why}");
    }
    s.push('\n');

    s.push_str("[service]\n");
    let _ = writeln!(s, "did = {}", quote(&plan.service_did));
    let _ = writeln!(s, "public_url = {}", quote(plan.public_url.as_str()));
    let _ = writeln!(s, "signing_key_path = {}", path_text(&dir.join(LABEL_KEY)));
    if let Some(p) = r.pds_url {
        let _ = writeln!(s, "pds_url = {}", quote(p));
    }
    if let Some(k) = r.repo_key {
        let _ = writeln!(s, "repo_key = {}", quote(k));
    }
    s.push_str("\n[kryphocron_labeler]\n");
    let _ = writeln!(s, "did = {}", quote(r.kryphocron_twin_did));
    let _ = writeln!(s, "public_url = {}", quote(r.kryphocron_twin_origin));
    let _ = writeln!(s, "signing_key_path = {}", path_text(&dir.join(TWIN_KEY)));

    s.push_str("\n[database]\n");
    let _ = writeln!(s, "url_env = {}", quote(DEFAULT_DATABASE_URL_ENV));
    s.push_str("\n[prism]\n");
    let _ = writeln!(s, "did = {}", quote(r.prism_did));
    s.push_str("\n[labelers]\n");
    let _ = writeln!(s, "key_dir = {}", path_text(r.key_dir));
    s.push_str("\n[ui]\n");
    let _ = writeln!(s, "oauth_key_path = {}", path_text(&dir.join(OAUTH_KEY)));
    s.push_str("\n[relays]\n");
    let urls: Vec<String> = default_relay_urls()
        .iter()
        .map(|u| quote(u.as_str()))
        .collect();
    let _ = writeln!(s, "urls = [{}]", urls.join(", "));
    s.push_str("hosting_events = true\n");
    s.push_str("\n[hydration]\n");
    let _ = writeln!(s, "appview_url = {}", quote(plan.appview_url.as_str()));

    if plan.pds.is_some() || plan.appview.is_some() {
        if let Some((_, did)) = &plan.pds {
            s.push_str("\n[enforcement]\n");
            let _ = writeln!(s, "admin_pds = {}", quote(did));
        }
        if let Some((url, did)) = &plan.pds {
            s.push_str("\n[[enforcement.pds]]\n");
            let _ = writeln!(s, "url = {}", quote(url.as_str()));
            let _ = writeln!(s, "did = {}", quote(did));
            if plan.pds_headers.is_some() {
                let _ = writeln!(s, "headers_file = {}", path_text(&dir.join(PDS_HEADERS)));
            }
        }
        if let Some((url, did)) = &plan.appview {
            s.push_str("\n[[enforcement.appview]]\n");
            let _ = writeln!(s, "url = {}", quote(url.as_str()));
            let _ = writeln!(s, "did = {}", quote(did));
        }
    }
    if let Some((url, did)) = &plan.chat {
        s.push_str("\n[chat]\n");
        let _ = writeln!(s, "url = {}", quote(url.as_str()));
        let _ = writeln!(s, "did = {}", quote(did));
    }
    if let Some(d) = &plan.divert {
        s.push_str("\n[blob_divert]\n");
        let _ = writeln!(s, "url = {}", quote(d.url.as_str()));
        let _ = writeln!(
            s,
            "password_file = {}",
            path_text(&dir.join(DIVERT_PASSWORD))
        );
        if let Some(n) = plan.divert_max_bytes {
            let _ = writeln!(s, "max_bytes = {n}");
        }
    }
    if let Some(v) = &plan.verifier {
        s.push_str("\n[verification]\n");
        let _ = writeln!(s, "did = {}", quote(&v.did));
        let _ = writeln!(s, "login_url = {}", quote(v.login_url.as_str()));
        let _ = writeln!(
            s,
            "password_file = {}",
            path_text(&dir.join(VERIFIER_PASSWORD))
        );
        if !v.issuers.is_empty() {
            let list: Vec<String> = v.issuers.iter().map(|i| quote(i)).collect();
            let _ = writeln!(s, "issuers_to_index = [{}]", list.join(", "));
        }
        if let Some(j) = &v.jetstream {
            let _ = writeln!(s, "jetstream_url = {}", quote(j.as_str()));
        }
        s.push_str("publish_to_prism = true\n");
    }
    let c = &plan.cdn;
    if !c.paths.is_empty() || c.endpoint.is_some() || c.video.is_some() {
        s.push_str("\n[cdn]\n");
        if !c.paths.is_empty() {
            let list: Vec<String> = c.paths.iter().map(|p| quote(p)).collect();
            let _ = writeln!(s, "paths = [{}]", list.join(", "));
        }
        if let Some(e) = &c.endpoint {
            let _ = writeln!(s, "image_uri_endpoint = {}", quote(e));
        }
        if c.bunny.is_some() {
            s.push_str("\n[cdn.bunny]\n");
            let _ = writeln!(s, "access_key_file = {}", path_text(&dir.join(BUNNY_KEY)));
        }
        if let Some((dist, _)) = &c.cloudfront {
            s.push_str("\n[cdn.cloudfront]\n");
            let _ = writeln!(s, "distribution_id = {}", quote(dist));
            let _ = writeln!(
                s,
                "credentials_file = {}",
                path_text(&dir.join(AWS_CREDENTIALS))
            );
        }
        if let Some((url, _)) = &c.video {
            s.push_str("\n[cdn.video]\n");
            let _ = writeln!(s, "url = {}", quote(url.as_str()));
            let _ = writeln!(s, "key_file = {}", path_text(&dir.join(VIDEO_KEY)));
        }
    }
    if !plan.online_excluded.is_empty() || plan.online_window_secs.is_some() {
        s.push_str("\n[team]\n");
        if !plan.online_excluded.is_empty() {
            let list: Vec<String> = plan.online_excluded.iter().map(|d| quote(d)).collect();
            let _ = writeln!(s, "online_excluded_dids = [{}]", list.join(", "));
        }
        if let Some(n) = plan.online_window_secs {
            let _ = writeln!(s, "online_window_secs = {n}");
        }
    }
    if plan.appeal_window_months.is_some()
        || plan.inbox_start_at.is_some()
        || plan.policy_default_url.is_some()
        || !plan.appealable_tags.is_empty()
        || plan.inbox_push
    {
        s.push_str("\n[inbox]\n");
        if let Some(n) = plan.appeal_window_months {
            let _ = writeln!(s, "appeal_window_months = {n}");
        }
        if let Some(t) = &plan.inbox_start_at {
            let _ = writeln!(s, "start_at = {}", quote(t));
        }
        if let Some(u) = &plan.policy_default_url {
            let _ = writeln!(s, "policy_default_url = {}", quote(u));
        }
        if !plan.appealable_tags.is_empty() {
            let list: Vec<String> = plan.appealable_tags.iter().map(|t| quote(t)).collect();
            let _ = writeln!(s, "appealable_tags = [{}]", list.join(", "));
        }
        if plan.inbox_push {
            s.push_str("push_enabled = true\n");
        }
    }
    if let Some(v) = &plan.strike_suspension {
        s.push_str("\n[strikes]\n");
        let _ = writeln!(s, "suspension = {}", quote(v));
    }
    if plan.report_tags_disabled.is_some() || plan.language_tag_record_types.is_some() {
        s.push_str("\n[tags]\n");
        if let Some(b) = plan.report_tags_disabled {
            let _ = writeln!(s, "report_tags_disabled = {b}");
        }
        if let Some(types) = &plan.language_tag_record_types {
            let list: Vec<String> = types.iter().map(|t| quote(t)).collect();
            let _ = writeln!(s, "language_tag_record_types = [{}]", list.join(", "));
        }
    }
    if plan.stats_interval.is_some() || plan.stats_window.is_some() {
        s.push_str("\n[stats]\n");
        if let Some(n) = plan.stats_interval {
            let _ = writeln!(s, "computer_interval_minutes = {n}");
        }
        if let Some(n) = plan.stats_window {
            let _ = writeln!(s, "reporter_window_days = {n}");
        }
    }
    if let Some(n) = plan.claim_minutes {
        s.push_str("\n[assignments]\n");
        let _ = writeln!(s, "report_claim_minutes = {n}");
    }
    for b in &plan.commented {
        s.push('\n');
        s.push_str(b);
    }
    s
}

/// The secret files a generated config names, in order.
pub fn secret_files(plan: &EnvPlan, config_dir: &Path) -> Vec<Planned> {
    let line = |v: &str| {
        let mut t = Zeroizing::new(v.to_owned());
        t.push('\n');
        t
    };
    let mut out = Vec::new();
    if let Some(h) = &plan.pds_headers {
        out.push(Planned::new(
            config_dir.join(PDS_HEADERS),
            SECRET_MODE,
            h.as_bytes(),
        ));
    }
    if let Some(d) = &plan.divert {
        out.push(Planned::new(
            config_dir.join(DIVERT_PASSWORD),
            SECRET_MODE,
            line(&d.password).as_bytes(),
        ));
    }
    if let Some(v) = &plan.verifier {
        out.push(Planned::new(
            config_dir.join(VERIFIER_PASSWORD),
            SECRET_MODE,
            line(&v.password).as_bytes(),
        ));
    }
    if let Some(k) = &plan.cdn.bunny {
        out.push(Planned::new(
            config_dir.join(BUNNY_KEY),
            SECRET_MODE,
            line(k).as_bytes(),
        ));
    }
    if let Some((_, text)) = &plan.cdn.cloudfront {
        out.push(Planned::new(
            config_dir.join(AWS_CREDENTIALS),
            SECRET_MODE,
            text.as_bytes(),
        ));
    }
    if let Some((_, k)) = &plan.cdn.video {
        out.push(Planned::new(
            config_dir.join(VIDEO_KEY),
            SECRET_MODE,
            line(k).as_bytes(),
        ));
    }
    out
}

/// The config file itself.
pub fn config_file(path: &Path, text: &str) -> Planned {
    Planned::new(path.to_owned(), CONFIG_MODE, text.as_bytes())
}

/// The Ozone variable a cairn key came from, for a refusal's message.
pub fn variable_of(key: &str) -> &'static str {
    const BY_PREFIX: &[(&str, &str)] = &[
        ("service.did", "OZONE_SERVER_DID"),
        ("service.public_url", "OZONE_PUBLIC_URL (or --public-url)"),
        (
            "service.pds_url",
            "the DID document's #atproto_pds (or --pds-url)",
        ),
        (
            "service.repo_key",
            "the DID document's #atproto (or --repo-key)",
        ),
        ("kryphocron_labeler", "--kryphocron-host"),
        ("prism", "--prism-did"),
        ("hydration.appview_url", "OZONE_APPVIEW_URL"),
        (
            "enforcement.appview",
            "OZONE_APPVIEW_URL and OZONE_APPVIEW_DID",
        ),
        ("enforcement.pds", "OZONE_PDS_URL and OZONE_PDS_DID"),
        ("enforcement.admin_pds", "OZONE_PDS_DID"),
        ("chat", "OZONE_CHAT_URL and OZONE_CHAT_DID"),
        ("blob_divert.max_bytes", "OZONE_BLOB_DIVERT_MAX_BYTES"),
        ("blob_divert", "OZONE_BLOB_DIVERT_URL"),
        ("verification.did", "OZONE_VERIFIER_DID"),
        ("verification.login_url", "OZONE_VERIFIER_URL"),
        (
            "verification.issuers_to_index",
            "OZONE_VERIFIER_ISSUERS_TO_INDEX",
        ),
        ("verification.jetstream_url", "OZONE_JETSTREAM_URL"),
        ("cdn.paths", "OZONE_CDN_PATHS"),
        ("cdn.image_uri_endpoint", "OZONE_IMG_URI_ENDPOINT"),
        ("cdn.bunny", "OZONE_BUNNY_ACCESS_KEY"),
        ("cdn.cloudfront", "OZONE_CF_DISTRIBUTION_ID"),
        ("cdn.video", "OZONE_VIDEO_INVALIDATION_URL"),
        (
            "team.online_excluded_dids",
            "OZONE_ONLINE_MEMBERS_EXCLUDED_DIDS",
        ),
        (
            "team.online_window_secs",
            "OZONE_ONLINE_MEMBERS_ACTIVE_WINDOW_MS",
        ),
        (
            "inbox.appeal_window_months",
            "OZONE_INBOX_APPEAL_WINDOW_MONTHS",
        ),
        ("inbox.start_at", "OZONE_INBOX_START_AT"),
        ("inbox.policy_default_url", "OZONE_INBOX_POLICY_DEFAULT_URL"),
        ("inbox.appealable_tags", "OZONE_INBOX_APPEALABLE_TAGS"),
        ("inbox.push_enabled", "OZONE_INBOX_PUSH_ENABLED"),
        ("strikes.suspension", "NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG"),
        ("tags.report_tags_disabled", "OZONE_REPORT_TAGS_DISABLED"),
        (
            "tags.language_tag_record_types",
            "OZONE_LANGUAGE_TAG_RECORD_TYPES",
        ),
        (
            "stats.computer_interval_minutes",
            "OZONE_STATS_COMPUTER_INTERVAL_MINUTES",
        ),
        (
            "stats.reporter_window_days",
            "OZONE_REPORTER_STATS_WINDOW_DAYS",
        ),
        ("assignments", "OZONE_ASSIGNMENT_REPORT_DURATION_MS"),
    ];
    BY_PREFIX
        .iter()
        .find(|(p, _)| key.starts_with(p))
        .map_or("the import's own value", |(_, v)| v)
}

/// A loader's reason with any quoted text (a value it echoes) taken out.
fn scrub(reason: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    for c in reason.chars() {
        if c == '"' {
            if !quoted {
                out.push('…');
            }
            quoted = !quoted;
        } else if !quoted {
            out.push(c);
        }
    }
    out
}

/// A loader error as `ImportConfigInvalid` (`existing`: the operator's own
/// file, named by its key only).
pub fn load_refusal(e: &ConfigError, existing: Option<&Path>) -> Refusal {
    let (key, reason) = match e {
        ConfigError::Invalid { key, problem } => (Some(key.as_str()), scrub(problem)),
        ConfigError::Missing(key) => (Some(key.as_str()), "missing".to_owned()),
        ConfigError::SharedIdentity { first, second, .. } => (
            Some(second.as_str()),
            format!("shares an identity with {first}"),
        ),
        other => (None, scrub(&other.to_string())),
    };
    match (existing, key) {
        (Some(path), Some(key)) => invalid(format!(
            "the config {} is refused by cairn's loader at {key}: {reason}",
            path.display()
        )),
        (Some(path), None) => invalid(format!("the config {}: {reason}", path.display())),
        (None, Some(key)) => invalid(format!(
            "the generated config is refused by cairn's loader at {key} (from {}): {reason}. Edit the env and run again; --dry-run shows this before anything is written",
            variable_of(key)
        )),
        (None, None) => invalid(format!(
            "the generated config is refused by cairn's loader: {reason}"
        )),
    }
}

/// Load `text` as `cairn serve` will, with the database URL variable
/// `url_env` answered by `target_url` and nothing else.
///
/// # Errors
///
/// `ImportConfigInvalid` ([`load_refusal`]).
pub fn verify(
    text: &str,
    url_env: &str,
    target_url: &str,
    existing: Option<&Path>,
) -> Result<Loaded, Refusal> {
    crate::config::load(text, &|n| (n == url_env).then(|| target_url.to_owned()))
        .map_err(|e| load_refusal(&e, existing))
}

/// The items for every key the loader set aside.
pub fn set_aside_items(loaded: &Loaded) -> Vec<Item> {
    loaded
        .set_aside
        .iter()
        .map(|a| {
            Item::new(
                "config_key_set_aside",
                serde_json::json!({ "key": a.key, "reason": scrub(&a.problem) }),
            )
        })
        .collect()
}

/// For an existing config: an item for each feature the env enables and
/// the operator's file does not carry.
pub fn not_in_config(plan: &EnvPlan, config: &crate::config::Config) -> Vec<Item> {
    let mut out = Vec::new();
    let mut gap = |what: &str, vars: &str| {
        out.push(Item::new(
            "env_not_in_config",
            serde_json::json!({ "feature": what, "variables": vars }),
        ));
    };
    if plan.pds.is_some() && config.enforcement.pds.is_empty() {
        gap("the PDS target", "OZONE_PDS_URL, OZONE_PDS_DID");
    }
    if plan.appview.is_some() && config.enforcement.appview.is_empty() {
        gap("the AppView push", "OZONE_APPVIEW_PUSH_EVENTS");
    }
    if plan.chat.is_some() && config.chat.is_none() {
        gap("chat", "OZONE_CHAT_URL, OZONE_CHAT_DID");
    }
    if plan.divert.is_some() && config.blob_divert.is_none() {
        gap(
            "the blob divert",
            "OZONE_BLOB_DIVERT_URL, OZONE_BLOB_DIVERT_ADMIN_PASSWORD",
        );
    }
    if plan.verifier.is_some() && config.verification.is_none() {
        gap(
            "the verifier",
            "OZONE_VERIFIER_URL, OZONE_VERIFIER_DID, OZONE_VERIFIER_PASSWORD",
        );
    }
    if plan.cdn.bunny.is_some() && config.cdn.bunny.is_none() {
        gap("Bunny", "OZONE_BUNNY_ACCESS_KEY");
    }
    if plan.cdn.cloudfront.is_some() && config.cdn.cloudfront.is_none() {
        gap("CloudFront", "OZONE_CF_DISTRIBUTION_ID");
    }
    if plan.cdn.video.is_some() && config.cdn.video.is_none() {
        gap("video invalidation", "OZONE_VIDEO_INVALIDATION_URL");
    }
    out
}

#[cfg(test)]
pub(crate) mod tests;
