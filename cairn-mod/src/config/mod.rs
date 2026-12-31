//! Configuration: a TOML file, plus secrets from `CAIRN_*`
//! environment variables.
//!
//! Loading is lenient, in prism's style: a bad or unknown optional key is
//! **set aside** (logged as `event = "config_set_aside"`, returned in
//! [`Loaded::set_aside`]) and its default applies. A load **fails**, which
//! the commands turn into exit 78 ([`crate::error::exit::CONFIG`]), only for
//! these errors, none of which depend on prism's live state:
//!
//! - a file that cannot be read or parsed;
//! - a missing or unusable required key (`[service] did`, `public_url`;
//!   the same two of `[kryphocron_labeler]`; `[prism] did`; `[ui]
//!   oauth_key_path`; the database URL in the environment). A missing
//!   `signing_key_path` is checked by `cairn serve` once the database has
//!   been read: it is exit 78 there unless the identity's key no
//!   longer comes from it;
//! - a labeler identity key (`did`, `public_url`, `signing_key_path`,
//!   `pds_url`, `repo_key` of `[service]` or `[kryphocron_labeler]`) with a bad
//!   value, a `public_url` that is not an https origin (no path), or the two
//!   labelers sharing a DID, a host or a key path;
//! - a `[service] mode` that is not one of the three modes;
//! - a `[prism] did` that is not a DID, or a `[prism] url` that is not https;
//! - an `[[enforcement.pds]]` target or `previous` entry whose `url` is not
//!   https or whose `did` is not a DID (never set aside: dropping an
//!   identity would make cairn read its own takedowns as deletions);
//! - the same for an `[[enforcement.appview]]` target; two targets of either
//!   list sharing an identity (a URL or DID, current or `previous`); a PDS
//!   target's `headers_file` that is not an absolute path; an `[enforcement]
//!   admin_pds` that is not one PDS target's DID;
//! - an `[inbox] appeal_window_months` that is not an integer from 1 to 120,
//!   or a `start_at` that is not an RFC 3339 time;
//! - a `[team] online_window_secs` that is not a positive integer, or an
//!   `online_excluded_dids` entry that is not a DID;
//! - a malformed `[strikes] suspension`, an `[inbox] policy_default_url` that
//!   is not https, a `[tags] report_tags_disabled` that is not a boolean, or
//!   a `language_tag_record_types` that is not a list of record types;
//! - a `[stats]` key that is not an integer, a `computer_interval_minutes`
//!   above 2147483647, a `reporter_window_days` below 1, or a `finalize_after_minutes` outside 0 to 1439 (an
//!   exception to setting bad optional keys aside, following Ozone's
//!   assertion);
//! - any bad `[verification]` key, or one of its `did` and `login_url`
//!   without the other;
//! - any bad `[cdn]` key, a `[cdn.bunny]` or `[cdn.cloudfront]` without
//!   `[cdn] paths`, or a `[cdn.bunny]` without `[cdn] image_uri_endpoint`;
//! - `CAIRN_SIGNING_KEY` set in the environment (the key is a file).
//!
//! **`[dev]`** is read only by a build with the `stubs` feature: its
//! `stub_origins` widen the https/wss checks of the upstream URLs to those
//! loopback origins (or a sandboxed test run's container names), and a bad
//! entry fails the load. `root_ca` names test roots every client trusts.
//! Its two test switches, `media_root_ca` and `media_allow_http10`,
//! are described in `clients::stub_origins` (a `stubs` build). Any other
//! build sets the section aside, so it relaxes nothing.
//!
//! **Environment.** The only secret read from the environment is the
//! database URL, from the variable `[database] url_env` names (default
//! `CAIRN_DATABASE_URL`). No other `CAIRN_*` variable is read.

mod load;
mod reader;
mod url;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

pub use self::load::{database_url_env, load, load_file, parse_template_id};
pub(crate) use self::url::UrlRules;
pub use self::url::{NormalizedUrl, normalize_url};

use crate::telemetry::Redacted;

/// The environment variable that must never be set.
pub const SIGNING_KEY_ENV: &str = "CAIRN_SIGNING_KEY";

/// The default `[database] url_env`.
pub const DEFAULT_DATABASE_URL_ENV: &str = "CAIRN_DATABASE_URL";

/// The default `[relays] urls`.
pub fn default_relay_urls() -> Vec<NormalizedUrl> {
    load::default_relays()
}

/// `[prism] did` of a configuration that names no prism: a `did:web` on the
/// reserved `.invalid` domain, which never resolves.
pub const NO_PRISM_DID: &str = "did:web:prism.invalid";

/// What a derived kryphocron twin's host adds before the `[service]` host.
pub const TWIN_HOST_PREFIX: &str = "kryphocron.";

/// The default config file path, used when `--config` is not given.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/cairn/cairn.toml";

/// A deployment mode, named after prism's indexing scopes. Ordered
/// from narrowest to widest. It says only what prism
/// indexes, so what prism can serve: it never refuses a public subject. It
/// still decides whether a kryphocron post's author must be a member, and
/// which prism-side steps (the E5 re-read, the re-index check's E1 step)
/// are skipped for a subject prism does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// Members' `tools.kryphocron.feed.postPrivate` posts and accounts.
    KryphocronOnly,
    /// That, plus members' public `app.bsky.*` posts.
    Community,
    /// All subjects.
    Full,
}

impl Mode {
    /// The wire and config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KryphocronOnly => "kryphocron_only",
            Self::Community => "community",
            Self::Full => "full",
        }
    }

    /// Parse the wire and config spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "kryphocron_only" => Some(Self::KryphocronOnly),
            "community" => Some(Self::Community),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A syntactically valid DID, as configured.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Did(String);

impl Did {
    /// Parse a DID.
    pub fn parse(s: &str) -> Option<Self> {
        proto_blue::syntax::Did::new(s)
            .ok()
            .map(|d| Self(d.as_str().to_owned()))
    }

    /// The DID text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Did {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The whole configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// `[service]`: the public labeler and cairn's service identity.
    pub service: ServiceConfig,
    /// `[kryphocron_labeler]`: the labeler of `tools.kryphocron.*` records.
    pub kryphocron_labeler: KryphocronLabelerConfig,
    /// `[database]`.
    pub database: DatabaseConfig,
    /// `[prism]`.
    pub prism: PrismConfig,
    /// `[umbrae]`.
    pub umbrae: UmbraeConfig,
    /// `[relays]`.
    pub relays: RelaysConfig,
    /// `[retention]`.
    pub retention: RetentionConfig,
    /// `[hydration]`.
    pub hydration: HydrationConfig,
    /// `[snapshot]`.
    pub snapshot: SnapshotConfig,
    /// `[media]`.
    pub media: MediaConfig,
    /// `[enforcement]` and `[[enforcement.pds]]`.
    pub enforcement: EnforcementConfig,
    /// `[blob_divert]`; `None` without the section (no divert).
    pub blob_divert: Option<BlobDivertConfig>,
    /// `[cdn]`: the CDN and video invalidation senders (none by default).
    pub cdn: CdnConfig,
    /// `[reports]`.
    pub reports: ReportsConfig,
    /// `[labels]`.
    pub labels: LabelsConfig,
    /// `[labelers]`.
    pub labelers: LabelersConfig,
    /// `[assignments]`.
    pub assignments: AssignmentsConfig,
    /// `[inbox]`.
    pub inbox: InboxConfig,
    /// `[team]`.
    pub team: TeamConfig,
    /// `[strikes]`.
    pub strikes: StrikesConfig,
    /// `[tags]`.
    pub tags: TagsConfig,
    /// `[stats]`.
    pub stats: StatsConfig,
    /// `[ui]`.
    pub ui: UiConfig,
    /// `[chat]`: the chat service; `None` without the section.
    pub chat: Option<ChatConfig>,
    /// `[verification]`: the instance's one verifier, `None` when the
    /// section has no `did` (the feature is off).
    pub verification: Option<VerificationConfig>,
    /// `[dev]`: read only by a build with the `stubs` feature; any other
    /// build sets the section aside.
    #[cfg(feature = "stubs")]
    pub dev: DevConfig,
}

/// `[verification]`: the account whose repo holds the verification records
/// cairn writes, and how cairn reads everyone else's. `did` and `login_url`
/// are required together; a bad value in any key fails the load (exit 78),
/// since each changes who is vouched for.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationConfig {
    /// `did`: the verifier account, the issuer of every record cairn
    /// writes.
    pub did: Did,
    /// `login_url`: the service the password login goes to (a PDS, or an
    /// entryway such as `https://bsky.social`). The records themselves are
    /// written at the PDS the verifier's DID document names.
    pub login_url: NormalizedUrl,
    /// `password_file`: a 0600 file holding an app password of the
    /// account; absent when the account is written through the Locus trust
    /// link only.
    pub password_file: Option<PathBuf>,
    /// `issuers_to_index`: empty (absent or `[]`) indexes every issuer's
    /// verifications; a list indexes those issuers and the verifier.
    pub issuers_to_index: Vec<Did>,
    /// `jetstream_url`: the jetstream the listener reads (`wss`); absent,
    /// only the daily reconcile runs.
    pub jetstream_url: Option<NormalizedUrl>,
    /// `publish_to_prism` (default `true`): whether
    /// `tools.cairn.verification.getTrustedVerifier` names this verifier, so
    /// the prism that reads this cairn trusts its verifications.
    pub publish_to_prism: bool,
}

impl VerificationConfig {
    /// Whether every issuer's verifications are indexed (no list).
    pub fn every_issuer(&self) -> bool {
        self.issuers_to_index.is_empty()
    }

    /// The DID `getTrustedVerifier` names: the verifier's, unless
    /// `publish_to_prism` is off.
    pub fn trusted_verifier(&self) -> Option<&str> {
        self.publish_to_prism.then(|| self.did.as_str())
    }
}

/// `[dev]` (a `stubs` build only): what lets `cairn serve` reach the
/// loopback stubs.
#[cfg(feature = "stubs")]
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DevConfig {
    /// `stub_origins`: `http://` or `ws://` loopback origins with a port.
    /// Empty (the default) relaxes nothing.
    pub stub_origins: crate::clients::stub_origins::StubOrigins,
    /// `plc_url`: the PLC directory to resolve `did:plc` against, an https
    /// URL or a configured stub origin. Default the public directory.
    pub plc_url: Option<NormalizedUrl>,
    /// `media_root_ca`: a PEM file of test root certificates the media
    /// client trusts besides the web PKI roots, read at load, held
    /// as DER. Empty (the default) adds none.
    pub media_root_ca: Vec<Vec<u8>>,
    /// `media_allow_http10`: answer HTTP/1.0 on `/ui/media/` instead of
    /// `505` (a positive control). Default `false`.
    pub media_allow_http10: bool,
    /// `root_ca`: a PEM file of test root certificates every client of
    /// serve trusts besides the web PKI roots (a test run's CA), read at
    /// load, held as DER. Empty (the default) adds none.
    pub root_ca: Vec<Vec<u8>>,
}

/// `[service]`.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceConfig {
    /// Optional mode ceiling: it narrows only what cairn assumes
    /// prism holds ([`Mode`]), never which public subjects are taken.
    pub mode: Option<Mode>,
    /// cairn's service DID. Required.
    pub did: Did,
    /// cairn's public https URL. Required.
    pub public_url: NormalizedUrl,
    /// The label signing key file. Checked once the database has
    /// been read: required until the identity's first
    /// rotation, neither read nor required after it.
    pub signing_key_path: Option<PathBuf>,
    /// Optional: the PDS hosting the service account's repo, where
    /// `publish-service-record` writes (else the service DID document's
    /// `#atproto_pds`). For a `did:web` service DID it is also published
    /// in cairn's `did.json` as `#atproto_pds`.
    pub pds_url: Option<NormalizedUrl>,
    /// Optional: the service account's repo signing key (multibase), as
    /// its PDS reports it; published in a `did:web` `did.json` as
    /// `#atproto`.
    pub repo_key: Option<String>,
    /// `profile_link`: where `GET /` on a public labeler origin redirects,
    /// an https URL template holding `{actor}` once (the labeler's handle,
    /// else its DID). Default [`DEFAULT_PROFILE_LINK`].
    pub profile_link: String,
    /// `horizon_url`: Horizon's https origin, the default client of the Post
    /// card's "Open in" link while none is set in the UI (Configure →
    /// Client, whose value wins). Optional.
    pub horizon_url: Option<String>,
    /// `horizon_origins`: a list of https origins (no path, query or
    /// fragment). It is checked at load (a bad entry fails the load) and
    /// limits nothing: the direct methods answer a browser call from any
    /// origin. Empty by default.
    pub horizon_origins: Vec<String>,
}

/// `[service] profile_link`'s default.
pub const DEFAULT_PROFILE_LINK: &str = "https://bsky.app/profile/{actor}";

/// `[kryphocron_labeler]`: it signs and serves the labels on
/// `tools.kryphocron.*` records, to prism only. Every key but the optional
/// two is required, and a bad value in any of them exits 78.
#[derive(Debug, Clone, PartialEq)]
pub struct KryphocronLabelerConfig {
    /// Its DID, different from `[service] did`.
    pub did: Did,
    /// Its https origin, on a different host from `[service] public_url`.
    pub public_url: NormalizedUrl,
    /// Its label signing key file: a different file and key. Checked
    /// as `[service] signing_key_path` is.
    pub signing_key_path: Option<PathBuf>,
    /// Optional: the PDS hosting its repo (its service record).
    pub pds_url: Option<NormalizedUrl>,
    /// Optional: its repo's `#atproto` key (multibase), for a `did:web`
    /// document.
    pub repo_key: Option<String>,
}

/// `[database]`.
#[derive(Debug, Clone, PartialEq)]
pub struct DatabaseConfig {
    /// The environment variable the URL was read from.
    pub url_env: String,
    /// The database URL (a secret: never printed).
    pub url: Redacted<String>,
}

/// `[prism]`.
#[derive(Debug, Clone, PartialEq)]
pub struct PrismConfig {
    /// prism's DID; [`NO_PRISM_DID`] when the configuration names none.
    pub did: Did,
    /// Optional; must equal the DID document's `#bsky_appview` endpoint.
    pub url: Option<NormalizedUrl>,
    /// Default 25; at most 87600 (10 years).
    pub restore_grace_hours: u32,
    /// `umbrae_posts`: whether cairn reads Umbrae posts from prism.
    /// Default [`UmbraePosts::Off`].
    pub umbrae_posts: UmbraePosts,
}

impl PrismConfig {
    /// Whether the configuration names a prism.
    pub fn is_set(&self) -> bool {
        self.did.as_str() != NO_PRISM_DID
    }
}

/// `[chat]`: the chat service the `chat.bsky.moderation.*` methods are
/// passed to, `url` and `did` both or neither.
#[derive(Debug, Clone, PartialEq)]
pub struct ChatConfig {
    /// The chat service's https URL.
    pub url: NormalizedUrl,
    /// Its DID, each call's `aud`.
    pub did: Did,
}

/// `[prism] umbrae_posts`: Umbrae-post reads from prism. `"read"` is for a
/// prism that serves Umbrae posts to cairn; under `"off"` cairn makes no
/// request about an Umbrae post, and refuses a write that names one
/// (`UmbraePostsUnavailable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UmbraePosts {
    /// `"off"`, the default: no Umbrae-post reads.
    #[default]
    Off,
    /// `"read"`: Umbrae posts are read from prism.
    Read,
}

impl UmbraePosts {
    /// The config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Read => "read",
        }
    }

    /// Parse the config spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "read" => Some(Self::Read),
            _ => None,
        }
    }
}

/// `[umbrae]`: Umbrae labelers, which exist only between cairn, prism and
/// Horizon.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UmbraeConfig {
    /// `enabled`, default `false`. Off, no Umbrae labeler can be created,
    /// and the direct methods answer as if none exists.
    pub enabled: bool,
}

/// `[relays]`.
#[derive(Debug, Clone, PartialEq)]
pub struct RelaysConfig {
    /// `wss` relay URLs; empty disables the relay log.
    pub urls: Vec<NormalizedUrl>,
    /// DID-document fetches each relay may cause per minute for commit
    /// verification. Default 60.
    pub verify_fetches_per_minute: u32,
    /// Whether the relay log's account, identity and tracked-record rows
    /// are turned into hosting events (`accountEvent`, `identityEvent`,
    /// `recordEvent`) for the subjects a moderation labeler holds a status
    /// for. Default true; a value that is not a boolean fails the load.
    pub hosting_events: bool,
}

/// `[retention]`.
#[derive(Debug, Clone, PartialEq)]
pub struct RetentionConfig {
    /// Default 90.
    pub deleted_account_days: u32,
}

/// `[hydration]`.
#[derive(Debug, Clone, PartialEq)]
pub struct HydrationConfig {
    /// The primary appview, if configured.
    pub appview_url: Option<NormalizedUrl>,
    /// The fallback appview. Default `https://api.bsky.app`.
    pub fallback_appview_url: NormalizedUrl,
    /// The appview post search asks. None: no post search.
    pub search_appview_url: Option<NormalizedUrl>,
}

/// One entry of `[snapshot] public_sources`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicSource {
    /// `"prism"`: E5.
    Prism,
    /// `"pds"`: the author's PDS.
    Pds,
    /// `"record_cache:<https URL>"`.
    RecordCache(NormalizedUrl),
    /// `"appview:<https URL>"`.
    Appview(NormalizedUrl),
}

impl PublicSource {
    /// Parse a `public_sources` entry.
    ///
    /// # Errors
    ///
    /// An unknown kind, or a URL that is not https.
    pub fn parse(s: &str) -> Result<Self, String> {
        Self::parse_with(s, UrlRules::default())
    }

    pub(crate) fn parse_with(s: &str, rules: UrlRules<'_>) -> Result<Self, String> {
        match s {
            "prism" => return Ok(Self::Prism),
            "pds" => return Ok(Self::Pds),
            _ => {}
        }
        let (kind, rest) = s
            .split_once(':')
            .ok_or_else(|| format!("unknown source kind {s:?}"))?;
        let url = || rules.https(rest).map_err(|e| format!("{kind}: {e}"));
        match kind {
            "record_cache" => Ok(Self::RecordCache(url()?)),
            "appview" => Ok(Self::Appview(url()?)),
            _ => Err(format!("unknown source kind {kind:?}")),
        }
    }
}

/// `[snapshot]`.
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotConfig {
    /// `e5 = "absent"`: E5 is not deployed.
    pub e5_absent: bool,
    /// Public record sources, in order.
    pub public_sources: Vec<PublicSource>,
}

/// `[media]`.
#[derive(Debug, Clone, PartialEq)]
pub struct MediaConfig {
    /// Default 10 MiB.
    pub max_image_bytes: u64,
    /// Default 300,000,000.
    pub max_video_bytes: u64,
    /// Default 32.
    pub max_concurrent_streams: u32,
    /// `1..=max_concurrent_streams`, default `min(8, max_concurrent_streams)`.
    pub max_concurrent_image_checks: u32,
    /// Blob source URL templates (https).
    pub sources: Vec<String>,
}

/// One identity of a PDS target: a URL and a DID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdsIdentity {
    /// The https URL, normalized.
    pub url: NormalizedUrl,
    /// The DID.
    pub did: Did,
}

/// One `[[enforcement.pds]]` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdsTarget {
    /// The current identity.
    pub current: PdsIdentity,
    /// Earlier identities after a rename.
    pub previous: Vec<PdsIdentity>,
}

impl PdsTarget {
    /// Every identity of this target, the current one first.
    pub fn identities(&self) -> impl Iterator<Item = &PdsIdentity> {
        std::iter::once(&self.current).chain(&self.previous)
    }
}

/// `[enforcement]`.
#[derive(Debug, Clone, PartialEq)]
pub struct EnforcementConfig {
    /// `30..=3600`, default 120.
    pub reversal_settle_secs: u32,
    /// The PDS targets.
    pub pds: Vec<PdsTarget>,
    /// Each PDS target's `headers_file` (an absolute path), in the order of
    /// [`Self::pds`]: the extra headers sent on every call to that target,
    /// read at start ([`crate::clients::pds::headers`]).
    pub pds_headers: Vec<Option<PathBuf>>,
    /// The `[[enforcement.appview]]` targets: AppViews that take cairn's
    /// account and blob takedowns.
    pub appview: Vec<PdsTarget>,
    /// `admin_pds`: the PDS target (by DID) the proxied hosting and
    /// signature reads go to; absent, the first PDS target.
    pub admin_pds: Option<Did>,
}

impl EnforcementConfig {
    /// The PDS target the proxied reads go to: `admin_pds`, else the first.
    pub fn admin_target(&self) -> Option<&PdsTarget> {
        match &self.admin_pds {
            Some(d) => self.pds.iter().find(|t| t.current.did == *d),
            None => self.pds.first(),
        }
    }
}

/// `[blob_divert]`: where a divert sends a record's blobs. `url` and
/// `password_file` come together or not at all.
#[derive(Debug, Clone, PartialEq)]
pub struct BlobDivertConfig {
    /// The divert service, https.
    pub url: NormalizedUrl,
    /// The 0600 file holding the service's admin password, read at start.
    pub password_file: PathBuf,
    /// The largest blob sent, in bytes (default 300 MiB).
    pub max_bytes: u64,
}

/// `[blob_divert] max_bytes`' default: 300 MiB.
pub const DEFAULT_DIVERT_MAX_BYTES: u64 = 314_572_800;

/// `[cdn]` and its sender tables: the image CDN and video invalidation run
/// after a record takedown. Each sender is on when its table is present.
/// Every key is strict (a bad value fails the load, naming the key).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CdnConfig {
    /// `paths`: the path templates, kept verbatim; the first `%s` is the
    /// author's DID, the second the blob CID.
    pub paths: Vec<String>,
    /// `image_uri_endpoint`: the image CDN's base URL, verbatim (Bunny's
    /// URL prefix; its URL path is CloudFront's path prefix).
    pub image_uri_endpoint: Option<String>,
    /// `[cdn.bunny]`.
    pub bunny: Option<CdnBunnyConfig>,
    /// `[cdn.cloudfront]`.
    pub cloudfront: Option<CdnCloudFrontConfig>,
    /// `[cdn.video]`.
    pub video: Option<CdnVideoConfig>,
}

impl CdnConfig {
    /// Whether any sender is on.
    pub fn any_sender(&self) -> bool {
        self.bunny.is_some() || self.cloudfront.is_some() || self.video.is_some()
    }
}

/// `[cdn.bunny]`: Bunny's purge API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdnBunnyConfig {
    /// The 0600 file holding the access key, read at start.
    pub access_key_file: PathBuf,
}

/// `[cdn.cloudfront]`: one CloudFront distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdnCloudFrontConfig {
    /// The distribution id.
    pub distribution_id: String,
    /// The 0600 AWS shared-credentials file.
    pub credentials_file: PathBuf,
    /// The profile in that file (default `default`).
    pub profile: String,
}

/// `[cdn.video]`: a video invalidation service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdnVideoConfig {
    /// The service's URL, verbatim (https).
    pub url: String,
    /// The 0600 file holding its `helper-key`, read at start.
    pub key_file: PathBuf,
}

/// `[reports]`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportsConfig {
    /// Optional reason list file.
    pub reasons_file: Option<PathBuf>,
}

/// `[labels]`.
#[derive(Debug, Clone, PartialEq)]
pub struct LabelsConfig {
    /// Optional label definitions file.
    pub definitions_file: Option<PathBuf>,
}

/// `[labelers]`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LabelersConfig {
    /// The key directory: generated keys and every identity's
    /// sidecar. Unset: no new labelers or rotations; the primary pair keeps
    /// working.
    pub key_dir: Option<PathBuf>,
}

/// `[assignments]`.
#[derive(Debug, Clone, PartialEq)]
pub struct AssignmentsConfig {
    /// The length of a temporary report claim, `1..=1440`, default 5
    /// (Ozone's `OZONE_ASSIGNMENT_REPORT_DURATION_MS`).
    pub report_claim_minutes: u32,
}

/// `[inbox]`.
#[derive(Debug, Clone, PartialEq)]
pub struct InboxConfig {
    /// Calendar months an appealable action stays appealable, `1..=120`,
    /// default 6 (Ozone's `OZONE_INBOX_APPEAL_WINDOW_MONTHS`). Anything else
    /// fails the load (exit 78).
    pub appeal_window_months: u32,
    /// `policy_default_url` (Ozone's
    /// `OZONE_INBOX_POLICY_DEFAULT_URL`): an inbox policy's link when its
    /// entry has no usable `url`. Must be https, else exit 78.
    pub policy_default_url: NormalizedUrl,
    /// `start_at` (Ozone's `OZONE_INBOX_START_AT`): an RFC 3339 time before
    /// which the inbox has not started; absent, no bound. A bad value
    /// fails the load (exit 78).
    pub start_at: Option<chrono::DateTime<chrono::Utc>>,
    /// `appealable_tags` (Ozone's `OZONE_INBOX_APPEALABLE_TAGS`): tags whose
    /// holder may appeal with nothing else to appeal; none by default. Not a
    /// list of strings is exit 78.
    pub appealable_tags: Vec<String>,
    /// `push_enabled` (Ozone's `OZONE_INBOX_PUSH_ENABLED`): queue each new
    /// notification for an outside push worker to collect. Off by default.
    /// Not a boolean is exit 78.
    pub push_enabled: bool,
}

/// `[team]`: the online-members window. Never set aside (Ozone asserts
/// both).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamConfig {
    /// `online_window_secs`: a member is online with activity this recent,
    /// a positive integer, default 300 (Ozone's 5 minutes).
    pub online_window_secs: u32,
    /// `online_excluded_dids`: members never listed online, besides the
    /// service DID; duplicates dropped.
    pub online_excluded_dids: Vec<Did>,
}

impl Default for TeamConfig {
    fn default() -> Self {
        Self {
            online_window_secs: 300,
            online_excluded_dids: Vec::new(),
        }
    }
}

/// The default `[inbox] policy_default_url` (Ozone's).
pub const DEFAULT_POLICY_URL: &str = "https://bsky.social/about/support/community-guidelines";

impl Default for InboxConfig {
    fn default() -> Self {
        Self {
            appeal_window_months: 6,
            policy_default_url: NormalizedUrl::https(DEFAULT_POLICY_URL).expect("default"),
            start_at: None,
            appealable_tags: Vec::new(),
            push_enabled: false,
        }
    }
}

/// `[strikes]`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct StrikesConfig {
    /// `suspension`: Ozone's `NEXT_PUBLIC_STRIKE_SUSPENSION_CONFIG`; empty
    /// is no thresholds. Malformed is exit 78.
    pub suspension: crate::model::strikes::Thresholds,
}

/// `[tags]`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TagsConfig {
    /// `report_tags_disabled` (Ozone's `OZONE_REPORT_TAGS_DISABLED`):
    /// disables the `report:*` auto-tags only.
    pub report_tags_disabled: bool,
    /// `language_tag_record_types` (Ozone's
    /// `OZONE_LANGUAGE_TAG_RECORD_TYPES`): the record types that get an
    /// automatic `lang:` tag, each an NSID, `ns.*` or `*`; absent, all. A
    /// malformed entry fails the load (exit 78).
    pub language_tag_record_types: Option<crate::model::autotag::RecordTypes>,
}

/// `[stats]`. Unlike most optional keys, a bad value in any
/// of these is never set aside: it fails the load (exit 78), as Ozone's
/// assertion on `OZONE_REPORTER_STATS_WINDOW_DAYS` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsConfig {
    /// `computer_interval_minutes` (Ozone's
    /// `OZONE_STATS_COMPUTER_INTERVAL_MINUTES`), default 15; any integer
    /// up to 2147483647, and below 1 disables the stats computer.
    pub computer_interval_minutes: i64,
    /// `reporter_window_days` (Ozone's `OZONE_REPORTER_STATS_WINDOW_DAYS`),
    /// a positive integer, default 180.
    pub reporter_window_days: u32,
    /// `finalize_after_minutes`: yesterday is finalized no earlier than this
    /// after midnight UTC, `0..=1439`, default 5.
    pub finalize_after_minutes: u32,
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self {
            computer_interval_minutes: 15,
            reporter_window_days: 180,
            finalize_after_minutes: 5,
        }
    }
}

/// `[ui]`.
#[derive(Debug, Clone, PartialEq)]
pub struct UiConfig {
    /// Default `cairn`.
    pub oauth_client_name: String,
    /// The OAuth confidential-client key file. Required.
    pub oauth_key_path: PathBuf,
    /// PDS endpoint host suffixes the UI treats as
    /// able to receive email (the stock UI's
    /// `NEXT_PUBLIC_DOMAINS_ALLOWING_EMAIL_COMMUNICATION`). Default `[]`: no
    /// account passes. Read by the UI's receive check only, never by the
    /// send path.
    pub email_pds_domains: Vec<String>,
    /// The template that turns on the automated strike
    /// email (the stock UI's `NEXT_PUBLIC_STRIKE_EMAIL_TEMPLATE_ID`), a
    /// decimal template id given as a TOML string; anything else is set
    /// aside.
    pub strike_email_template_id: Option<i64>,
}

/// A key set aside at load, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAside {
    /// `section.key`, or `section.key[i]` for a list entry.
    pub key: String,
    /// What was wrong.
    pub problem: String,
}

/// A loaded configuration and what was set aside.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// The configuration.
    pub config: Config,
    /// Keys set aside, each already logged.
    pub set_aside: Vec<SetAside>,
}

/// A configuration error: the process exits 78.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read config file {path}: {problem}")]
    Read {
        /// The path.
        path: String,
        /// The I/O error kind.
        problem: String,
    },
    /// The file is not TOML.
    #[error("config file is not valid TOML: {0}")]
    Parse(String),
    /// A required key is missing.
    #[error("missing required key {0}")]
    Missing(String),
    /// A key that may not be set aside has a bad value.
    #[error("{key}: {problem}")]
    Invalid {
        /// The key.
        key: String,
        /// What is wrong.
        problem: String,
    },
    /// Two enforcement targets (of either list) share an identity.
    #[error("the enforcement targets {first} and {second} share the identity {identity}")]
    SharedIdentity {
        /// The first target's key (`enforcement.pds[0]`).
        first: String,
        /// The second target's key.
        second: String,
        /// The shared URL or DID.
        identity: String,
    },
    /// `CAIRN_SIGNING_KEY` is set.
    #[error("{SIGNING_KEY_ENV} is set; the signing key must be a file (signing_key_path)")]
    SigningKeyInEnvironment,
}

impl ConfigError {
    pub(crate) fn invalid(key: impl Into<String>, problem: impl Into<String>) -> Self {
        Self::Invalid {
            key: key.into(),
            problem: problem.into(),
        }
    }

    /// The exit code for every configuration error.
    pub fn exit_code(&self) -> u8 {
        crate::error::exit::CONFIG
    }
}
