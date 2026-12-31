//! `cairn serve`: harden the process, take the instance lock,
//! then bind and serve until a shutdown signal or a lost lock.
//!
//! Order at startup:
//!
//! 1. [`crate::process::harden`]: no core dumps, crash handlers on alternate
//!    stacks;
//! 2. the config (exit 78 on a config error) and the two labelers' TOML
//!    signing key files, read under the key-file rules (exit 78 if both hold
//!    the same key; a file that does not load is judged once the
//!    database has been read);
//! 3. the instance lock, waited for without exiting;
//! 4. the database pool, then the labeler DIDs recorded at the first start
//!    (exit 78 if they changed), then the multi-labeler indexes, the import
//!    of labeler 1 and its backfill ([`labeler_start`]),
//!    then the key ring ([`KeyRing::start`]): a primary identity whose
//!    active key does not load is exit 78, unless a newer key exists in
//!    `key_dir`, when it starts unable to sign;
//! 5. the scope watcher's startup read (E1 within 10 s, else the persisted
//!    scope, else unscoped) and the E5 instance clock from
//!    `service_state`;
//! 6. the listener: nothing is bound before the lock is held and the mode
//!    is known.
//!
//! While serving, the scope watcher reads E1 every 60 s (10 s after a
//! failure), the E5 probe runs every 60 s while the instance clock is set,
//! the relay log reads each `[relays] urls` relay, the snapshot
//! worker runs its passes every 15 s ([`crate::workers`]), and the lock
//! connection is checked every 5 s; a failed check exits 70.
//! SIGTERM or SIGINT shuts down gracefully (exit 0).

use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use crate::auth::key::{KeyFileError, SigningKey};
use crate::auth::outbound::ServiceSigner;
use crate::auth::service::ServiceAuth;
use crate::clients::appview::AppviewClient;
use crate::clients::did::DidResolver;
use crate::clients::http::{FetchPolicy, HttpClient};
use crate::clients::pds::PdsClient;
use crate::clients::prism::e1::E1Client;
use crate::clients::prism::e5::E5Client;
use crate::clients::prism::e6::E6Client;
use crate::clients::prism::{CallClass, PrismClient};
use crate::clock::SystemClock;
use crate::config::Loaded;
use crate::db::instance::{self, InstanceLock};
use crate::error::exit;
use crate::intake::Intake;
use crate::model::label_values::LabelValues;
use crate::model::labeler::keyring::{KeyRing, TomlKeys};
use crate::model::labeler::keys::{self, KeyDir};
use crate::model::labeler::{Live, Registry};
use crate::model::labels::Labelers;
use crate::model::labels::identity::{RecordedDids, check_recorded_dids};
use crate::model::labels::sequencer::Sequencer;
use crate::model::reasons::ReasonList;
use crate::model::scope::{MembershipSource, ScopeWatcher};
use crate::model::snapshot::chain::IndexSource;
use crate::model::snapshot::e5::{InstanceClock, run_probe};
use crate::outbox::own_takedown::OwnTakedownRule;
use crate::reindex::worker::Restore;
use crate::relay::TrackedSet;
use crate::telemetry::Metrics;
use crate::ui::UiState;
use crate::ui::oauth::{Client, EcKey, Flows};
use crate::ui::status::StatusSources;
use crate::workers::{POLL_INTERVAL, Worker};
use crate::xrpc::AppState;
use crate::xrpc::create_report::ReportRoute;
use crate::xrpc::discovery::{self, DocCheck};
use crate::xrpc::emit_event::EmitRoute;
use crate::{db, process, relay, ui, xrpc};

/// The upstreams `cairn serve` starts its background readers with.
#[derive(Debug)]
pub struct Upstreams<M, I> {
    /// E1, for the scope watcher.
    pub e1: Arc<M>,
    /// E5 versions with the probe's (exempt) call class.
    pub e5_probe: Arc<I>,
    /// E5 versions as interactive calls (report intake).
    pub e5: Arc<I>,
    /// E5 versions on the background reserve (the snapshot worker).
    pub e5_background: Arc<I>,
    /// E5 versions on the background reserve, never waiting (the
    /// scheduler).
    pub e5_scheduler: Arc<I>,
    /// The prism base client, for the UI header's endpoint-mismatch flag.
    pub prism: Option<Arc<PrismClient>>,
}

/// The hardened client every upstream call of `serve` goes through:
/// [`FetchPolicy::STRICT`]. In a build with the `stubs` feature and
/// `[dev] stub_origins` set, it also admits plain http to those loopback
/// origins, and only to them; with `[dev]
/// media_root_ca`, its media client also trusts those test roots, and with
/// `[dev] root_ca` every request does. A
/// build without the feature has no other client.
#[cfg_attr(not(feature = "stubs"), allow(unused_variables))]
pub fn upstream_http(loaded: &Loaded) -> HttpClient {
    #[cfg(feature = "stubs")]
    {
        let dev = &loaded.config.dev;
        if !dev.stub_origins.is_empty() || !dev.media_root_ca.is_empty() || !dev.root_ca.is_empty()
        {
            let mut http = if dev.stub_origins.is_empty() {
                HttpClient::new()
            } else {
                HttpClient::with_stub_origins(Arc::new(dev.stub_origins.clone()))
            };
            if !dev.root_ca.is_empty() {
                http = http.with_root_ca(Arc::new(dev.root_ca.clone()));
            }
            return http.with_media_roots(Arc::new(dev.media_root_ca.clone()));
        }
    }
    HttpClient::new()
}

/// The DID resolver over `http`: the public PLC directory, or `[dev]
/// plc_url` in a `stubs` build.
#[cfg_attr(not(feature = "stubs"), allow(unused_variables))]
pub fn upstream_resolver(loaded: &Loaded, http: HttpClient) -> DidResolver {
    #[cfg(feature = "stubs")]
    if let Some(plc) = &loaded.config.dev.plc_url
        && let Ok(plc) = url::Url::parse(plc.as_str())
    {
        return DidResolver::with(http, plc, Arc::new(SystemClock));
    }
    DidResolver::new(http)
}

/// Each relay's connect policy: [`FetchPolicy::STRICT`], or, in a `stubs`
/// build, loopback ws for a relay at a configured `ws://` stub origin.
#[cfg(feature = "stubs")]
fn relay_policy(loaded: &Loaded) -> impl Fn(&crate::config::NormalizedUrl) -> FetchPolicy + '_ {
    |relay| loaded.config.dev.stub_origins.relay_policy(relay)
}

/// Each relay's connect policy: always [`FetchPolicy::STRICT`].
#[cfg(not(feature = "stubs"))]
fn relay_policy(_: &Loaded) -> impl Fn(&crate::config::NormalizedUrl) -> FetchPolicy {
    |_| FetchPolicy::STRICT
}

/// The verification jetstream's connect policy, as [`relay_policy`]'s, kept
/// for the listener of whichever verifier is in force.
#[cfg(feature = "stubs")]
fn jetstream_policy(loaded: &Loaded) -> crate::verification::live::JetstreamPolicy {
    let origins = loaded.config.dev.stub_origins.clone();
    Arc::new(move |j: &crate::config::NormalizedUrl| origins.relay_policy(j))
}

/// The verification jetstream's connect policy: always
/// [`FetchPolicy::STRICT`].
#[cfg(not(feature = "stubs"))]
fn jetstream_policy(_: &Loaded) -> crate::verification::live::JetstreamPolicy {
    Arc::new(|_: &crate::config::NormalizedUrl| FetchPolicy::STRICT)
}

/// Say loudly at startup that a stub run's relaxation is on.
#[cfg_attr(not(feature = "stubs"), allow(unused_variables))]
fn warn_if_relaxed(loaded: &Loaded) {
    #[cfg(feature = "stubs")]
    if !loaded.config.dev.stub_origins.is_empty() {
        let origins: Vec<String> = loaded
            .config
            .dev
            .stub_origins
            .iter()
            .map(ToString::to_string)
            .collect();
        tracing::warn!(
            event = "stub_origins_admitted",
            origins = %origins.join(" "),
            plc = loaded.config.dev.plc_url.as_ref().map(|u| u.as_str()),
            "a stubs build with [dev] stub_origins: plain http and ws to these loopback origins are allowed; never run this against real data"
        );
    }
    #[cfg(feature = "stubs")]
    if !loaded.config.dev.media_root_ca.is_empty() {
        tracing::warn!(
            event = "media_test_switch",
            switch = "media_root_ca",
            roots = loaded.config.dev.media_root_ca.len(),
            "a stubs build with [dev] media_root_ca: the media client trusts these test root certificates besides the web PKI roots; never run this against real data"
        );
    }
    #[cfg(feature = "stubs")]
    if loaded.config.dev.media_allow_http10 {
        tracing::warn!(
            event = "media_test_switch",
            switch = "media_allow_http10",
            "a stubs build with [dev] media_allow_http10: /ui/media/ answers HTTP/1.0 (close-delimited bodies) instead of 505; never run this against real data"
        );
    }
}

/// The UI's media state over `serve`, with `[dev] media_allow_http10`
/// applied.
#[cfg(feature = "stubs")]
fn ui_media(loaded: &Loaded, serve: Arc<dyn crate::media::Serve>) -> crate::media::Media {
    let mut media = crate::media::Media::new(serve);
    media.allow_http10 = loaded.config.dev.media_allow_http10;
    media
}

/// The UI's media state over `serve`: HTTP/1.0 is always `505`.
#[cfg(not(feature = "stubs"))]
fn ui_media(_: &Loaded, serve: Arc<dyn crate::media::Serve>) -> crate::media::Media {
    crate::media::Media::new(serve)
}

/// The outbound service-JWT signer: always the public labeler, cairn's
/// service identity, with `public_key`, the `[service]` key.
/// The kryphocron twin makes no outbound call, so its DID and key are never
/// used here.
pub fn outbound_signer(
    loaded: &Loaded,
    public_key: Arc<SigningKey>,
    clock: Arc<dyn crate::clock::Clock>,
) -> ServiceSigner {
    ServiceSigner::new(loaded.config.service.did.as_str(), public_key, clock)
}

/// The production upstreams: the prism clients over the hardened client,
/// signing as the service with the public labeler's key.
pub fn prism_upstreams(loaded: &Loaded, key: Arc<SigningKey>) -> Upstreams<E1Client, E5Client> {
    prism_upstreams_with(loaded, Live::from_arc(key))
}

/// [`prism_upstreams`], signing with the key in `slot` (the
/// primary's active key, filled once the key ring has read the database).
pub fn prism_upstreams_with(
    loaded: &Loaded,
    slot: Live<SigningKey>,
) -> Upstreams<E1Client, E5Client> {
    let http = upstream_http(loaded);
    let resolver = upstream_resolver(loaded, http.clone());
    let signer = ServiceSigner::with_slot(
        loaded.config.service.did.as_str(),
        slot,
        Arc::new(SystemClock),
    );
    let prism = Arc::new(PrismClient::new(
        http,
        resolver,
        signer,
        loaded.config.prism.did.as_str(),
        loaded.config.prism.url.clone(),
    ));
    // Umbrae posts are read only under `[prism] umbrae_posts = "read"`.
    let umbrae = loaded.config.prism.umbrae_posts == crate::config::UmbraePosts::Read;
    let e5 = |class| Arc::new(E5Client::new(prism.clone(), class).with_umbrae_reads(umbrae));
    Upstreams {
        e1: Arc::new(E1Client::new(prism.clone())),
        e5_probe: e5(CallClass::Exempt),
        e5: e5(CallClass::Interactive),
        e5_background: e5(CallClass::Background),
        e5_scheduler: e5(CallClass::BackgroundNow),
        prism: Some(prism),
    }
}

/// The default listen address of `cairn serve`.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:8080";

/// Exit code for a startup failure that is neither a config nor a database
/// condition (hardening failed, the address cannot be bound).
pub const STARTUP_FAILED: u8 = 1;

/// Run `cairn serve`.
pub fn run(config_path: &Path, listen: SocketAddr) -> ExitCode {
    if let Err(e) = process::harden() {
        tracing::error!(event = "hardening_failed", error = %e);
        eprintln!("cairn serve: {e}");
        return ExitCode::from(STARTUP_FAILED);
    }
    // No configuration yet: first-run setup, then on as a normal start.
    let config_path = match super::setup::before_serve(config_path, listen) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let loaded = match super::load_config(&config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    let keys = match load_toml_keys(&loaded) {
        Ok(k) => k,
        Err(code) => return code,
    };
    process::runtime().block_on(async move {
        let metrics = match Metrics::install() {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(event = "metrics_install_failed", error = %e);
                return ExitCode::from(STARTUP_FAILED);
            }
        };
        serve_until(&loaded, keys, listen, metrics, shutdown_signal()).await
    })
}

/// Load `[service] signing_key_path`, the public labeler's key, or
/// the exit-78 answer: a key file with the wrong mode or owner, or unusable
/// contents, or no path set, refuses the command.
pub fn load_signing_key(loaded: &Loaded) -> Result<SigningKey, ExitCode> {
    load_key_file(loaded.config.service.signing_key_path.as_deref(), "service")
}

fn key_setting(labeler: &'static str) -> &'static str {
    if labeler == "kryphocron_labeler" {
        "[kryphocron_labeler] signing_key_path"
    } else {
        "[service] signing_key_path"
    }
}

/// The word the CLI prints for a stored side name: the name itself.
pub(crate) fn side_word(stored: &str) -> &str {
    stored
}

/// Load a TOML key file (`labeler`: `service` or `kryphocron_labeler`), or
/// why not; no path set is [`KeyFileError::NotConfigured`].
pub(crate) fn try_key_file(
    path: Option<&Path>,
    labeler: &'static str,
) -> Result<SigningKey, KeyFileError> {
    match path {
        None => Err(KeyFileError::NotConfigured {
            setting: key_setting(labeler),
        }),
        Some(p) => SigningKey::load(p),
    }
}

fn load_key_file(path: Option<&Path>, labeler: &'static str) -> Result<SigningKey, ExitCode> {
    try_key_file(path, labeler).map_err(|e| key_refused(labeler, &e))
}

fn key_refused(labeler: &str, e: &dyn std::fmt::Display) -> ExitCode {
    tracing::error!(event = "signing_key_refused", labeler, error = %e);
    eprintln!("cairn serve: {e}");
    ExitCode::from(exit::CONFIG)
}

/// Load both labelers' keys, or the exit-78 answer:
/// either file refused, or the two files holding the same key.
pub fn load_labelers(loaded: &Loaded) -> Result<Labelers, ExitCode> {
    let public = load_signing_key(loaded)?;
    let kryphocron = load_key_file(
        loaded.config.kryphocron_labeler.signing_key_path.as_deref(),
        "kryphocron_labeler",
    )?;
    labelers_from(loaded, public, kryphocron)
}

/// The keys `cairn serve` starts with: the TOML
/// `signing_key_path`s as loaded (or why not; checked once the database has
/// been read), and the slot every outbound service JWT is signed from,
/// which the key ring fills with the primary's active key.
#[derive(Debug, Clone)]
pub struct StartKeys {
    /// The TOML keys.
    pub toml: TomlKeys,
    /// The outbound signer's key slot.
    pub outbound: Live<SigningKey>,
}

impl StartKeys {
    /// The start's keys from the TOML keys; the slot holds the `[service]`
    /// key until the ring has read the database (nothing calls out before).
    pub fn new(toml: TomlKeys) -> Self {
        let first = toml
            .public
            .clone()
            .unwrap_or_else(|_| Arc::new(SigningKey::generate()));
        Self {
            toml,
            outbound: Live::from_arc(first),
        }
    }
}

impl From<Labelers> for StartKeys {
    fn from(l: Labelers) -> Self {
        Self::new(l.into())
    }
}

/// Read every PDS target's `headers_file` at start, or the exit-78 answer:
/// logged `pds_headers_refused` and printed with the key, the path and the
/// line, never a value ([`crate::clients::pds::headers`]).
pub fn load_pds_headers(
    loaded: &Loaded,
    command: &str,
) -> Result<crate::clients::pds::PdsHeaders, ExitCode> {
    crate::clients::pds::headers::load(&loaded.config.enforcement).map_err(|e| {
        tracing::error!(event = "pds_headers_refused", key = %e.key, path = %e.path,
                        line = e.line.unwrap_or(0), error = %e.reason);
        eprintln!("{command}: {e}");
        ExitCode::from(exit::CONFIG)
    })
}

/// Load the TOML keys leniently: a key that does
/// not load is kept as its error, since the database decides whether it is
/// needed. Two files holding the same key are still exit 78.
pub fn load_toml_keys(loaded: &Loaded) -> Result<StartKeys, ExitCode> {
    let public = try_key_file(loaded.config.service.signing_key_path.as_deref(), "service");
    let kryphocron = try_key_file(
        loaded.config.kryphocron_labeler.signing_key_path.as_deref(),
        "kryphocron_labeler",
    );
    if let (Ok(p), Ok(q)) = (&public, &kryphocron)
        && p.same_key(q)
    {
        tracing::error!(
            event = "signing_key_refused",
            labeler = "kryphocron_labeler",
            error = "the same key as [service] signing_key_path"
        );
        eprintln!(
            "cairn serve: [kryphocron_labeler] signing_key_path holds the same key as [service] signing_key_path; each labeler needs its own key"
        );
        return Err(ExitCode::from(exit::CONFIG));
    }
    Ok(StartKeys::new(TomlKeys {
        public: public.map(Arc::new),
        kryphocron: kryphocron.map(Arc::new),
    }))
}

/// The two labelers from their loaded keys, refusing one key for both
/// (exit 78).
pub fn labelers_from(
    loaded: &Loaded,
    public: SigningKey,
    kryphocron: SigningKey,
) -> Result<Labelers, ExitCode> {
    if public.same_key(&kryphocron) {
        tracing::error!(
            event = "signing_key_refused",
            labeler = "kryphocron_labeler",
            error = "the same key as [service] signing_key_path"
        );
        eprintln!(
            "cairn serve: [kryphocron_labeler] signing_key_path holds the same key as [service] signing_key_path; each labeler needs its own key"
        );
        return Err(ExitCode::from(exit::CONFIG));
    }
    Ok(Labelers::new(
        loaded.config.service.did.as_str(),
        Arc::new(public),
        loaded.config.kryphocron_labeler.did.as_str(),
        Arc::new(kryphocron),
    ))
}

/// The multi-labeler part of the start, under the
/// instance lock and after the labeler-DID check, before anything is served:
///
/// 1. every multi-labeler index valid and ready, else exit 78 naming them (re-run
///    `cairn migrate`);
/// 2. on the first start, the import of labeler 1, reading `[reports]
///    reasons_file` and `[labels] definitions_file`
///    (a file that does not load is exit 78), with each identity's uuid
///    from a `key_dir` sidecar naming its DID, and its TOML key, or no key
///    row when that key did not load and the sidecar's uuid has a key file
///    (a TOML key that did not load with no such fallback is exit 78);
/// 3. the database's primary pair against the TOML (exit 78 on a
///    difference), and `labeler_config_superseded` for a list file still
///    set after the import;
/// 4. a missing sidecar for every identity;
/// 5. the backfill, resumed until its marker is set;
/// 6. the registry.
///
/// # Errors
///
/// The exit code: 78 for a configuration or index refusal, 70 for a
/// database failure.
pub async fn labeler_start(
    pool: &sqlx::PgPool,
    loaded: &Loaded,
    toml: &TomlKeys,
) -> Result<Registry, ExitCode> {
    use crate::model::labeler::import;
    let key_dir = KeyDir::open(loaded.config.labelers.key_dir.as_deref());
    let db_failed = |e: crate::error::Error| {
        tracing::error!(event = "database_unreachable", error = %e);
        ExitCode::from(exit::DATABASE)
    };
    let not_ready = db::indexes::not_ready(pool)
        .await
        .map_err(|e| db_failed(e.into()))?;
    if !not_ready.is_empty() {
        tracing::error!(event = "labelers_index_not_ready", indexes = %not_ready.join(" "));
        eprintln!(
            "cairn serve: these indexes are missing or not valid: {}; run cairn migrate",
            not_ready.join(", ")
        );
        return Err(ExitCode::from(exit::CONFIG));
    }
    let mut conn = pool.acquire().await.map_err(|e| db_failed(e.into()))?;
    let was_imported = import::imported(&mut conn)
        .await
        .map_err(|e| db_failed(e.into()))?;
    drop(conn);
    let config = &loaded.config;
    if !was_imported {
        // The import source: a file that does not load refuses the start.
        let reasons = ReasonList::load(config.reports.reasons_file.as_deref()).map_err(|e| {
            tracing::error!(event = "reasons_file_refused", error = %e);
            eprintln!("cairn serve: [reports] reasons_file: {e}");
            ExitCode::from(exit::CONFIG)
        })?;
        let definitions =
            LabelValues::load(config.labels.definitions_file.as_deref()).map_err(|e| {
                tracing::error!(event = "label_definitions_refused", error = %e);
                eprintln!("cairn serve: [labels] definitions_file: {e}");
                ExitCode::from(exit::CONFIG)
            })?;
        // The key directory's sidecars: their uuids, and the
        // no-key-row fallback.
        let (sidecars, files) = if key_dir.readable() {
            (
                key_dir.sidecars().unwrap_or_default(),
                key_dir.key_files().unwrap_or_default(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let plan = |did: &str, key: &Result<Arc<SigningKey>, KeyFileError>, side: &'static str| {
            import::plan_keys(did, key.is_ok(), &sidecars, &files).ok_or_else(|| match key {
                Err(e) => key_refused(side, e),
                Ok(_) => ExitCode::from(exit::CONFIG),
            })
        };
        let public_plan = plan(config.service.did.as_str(), &toml.public, "service")?;
        let kryphocron_plan = plan(
            config.kryphocron_labeler.did.as_str(),
            &toml.kryphocron,
            "kryphocron_labeler",
        )?;
        fn key_of<'k>(
            k: &'k Result<Arc<SigningKey>, KeyFileError>,
            p: &import::KeyPlan,
        ) -> Option<&'k SigningKey> {
            k.as_ref().ok().filter(|_| p.write_key).map(|k| &**k)
        }
        let mut sources = import::Sources::from_config(
            config,
            (
                key_of(&toml.public, &public_plan),
                key_of(&toml.kryphocron, &kryphocron_plan),
            ),
            &definitions,
            &reasons,
        );
        sources.public.uuid = public_plan.uuid.as_deref();
        sources.kryphocron.uuid = kryphocron_plan.uuid.as_deref();
        for (side, p) in [("public", &public_plan), ("kryphocron", &kryphocron_plan)] {
            if !p.write_key {
                tracing::warn!(
                    event = "labeler_imported_without_key",
                    side,
                    uuid = p.uuid.as_deref(),
                    "its TOML key did not load and key_dir holds a newer key: it starts unable to sign until cairn admin key adopt"
                );
            }
        }
        match import::import(pool, &sources).await {
            Ok(import::Imported::Now {
                definitions,
                reasons,
            }) => tracing::info!(
                event = "labeler_imported",
                labeler = crate::model::labeler::PRIMARY,
                definitions,
                reasons
            ),
            Ok(import::Imported::Earlier) => {}
            Err(db::TxError::Db(e)) => return Err(db_failed(e.into())),
            Err(db::TxError::Order(e)) => {
                tracing::error!(event = "labeler_import_failed", error = %e);
                return Err(ExitCode::from(exit::DATABASE));
            }
        }
    }
    // The members' roles: in the import's transaction above, or here
    // for a labeler 1 imported without them.
    let members_now = match import::import_members(pool).await {
        Ok(Some(m)) => {
            tracing::info!(
                event = "members_imported",
                roles = m.roles,
                instance_admins = m.instance_admins,
                disabled_moved = m.disabled_moved
            );
            true
        }
        Ok(None) => false,
        Err(db::TxError::Db(e)) => return Err(db_failed(e.into())),
        Err(db::TxError::Order(e)) => {
            tracing::error!(event = "labeler_import_failed", error = %e);
            return Err(ExitCode::from(exit::DATABASE));
        }
    };
    if (!was_imported || members_now)
        && !import::owner_on_primary(pool)
            .await
            .map_err(|e| db_failed(e.into()))?
    {
        tracing::warn!(
            event = import::NO_OWNER_EVENT,
            "no owner is named; name one with cairn admin member add <did> owner --instance"
        );
    }
    if let Some(m) = import::check_primary(pool, config)
        .await
        .map_err(|e| db_failed(e.into()))?
    {
        tracing::error!(
            event = "labeler_identity_changed",
            side = m.side,
            recorded = %m.recorded,
            configured = %m.configured
        );
        eprintln!(
            "cairn serve: the {} labeler's DID and origin are {} in the database but {} in the configuration; they cannot change once cairn has run",
            side_word(m.side),
            m.recorded,
            m.configured
        );
        return Err(ExitCode::from(exit::CONFIG));
    }
    if was_imported {
        import::log_superseded(config);
    }
    match keys::write_missing_sidecars(pool, &key_dir).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(event = "labeler_sidecars_written", count = n),
        Err(e) => tracing::warn!(event = "labeler_sidecar_write_failed", error = %e),
    }
    match import::backfill(pool).await {
        Ok(b) if !b.already => tracing::info!(
            event = "labelers_backfill_done",
            holders = b.holders,
            parents = b.parents,
            ask_as = b.ask_as
        ),
        Ok(_) => {}
        Err(e) => return Err(db_failed(e.into())),
    }
    Registry::load(pool).await.map_err(|e| db_failed(e.into()))
}

/// SIGTERM or SIGINT.
pub(crate) async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    tracing::info!(event = "shutdown_requested");
}

/// The serving part of `cairn serve`, after hardening and config, with the
/// production upstreams ([`prism_upstreams`]).
pub async fn serve_until(
    loaded: &Loaded,
    keys: StartKeys,
    listen: SocketAddr,
    metrics: Metrics,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> ExitCode {
    let upstreams = prism_upstreams_with(loaded, keys.outbound.clone());
    serve_with(loaded, keys, listen, None, metrics, upstreams, shutdown).await
}

/// Wait for the instance lock, connect, start the scope watcher and the E5
/// probe, bind `listen`, and serve until `shutdown` completes (exit 0) or
/// the lock connection fails its check (exit 70).
///
/// `bound`, when given, receives the address actually bound, the moment
/// the listener exists (so `listen` may name port 0). It is dropped
/// unsent when the start fails before binding.
pub async fn serve_with<M, I>(
    loaded: &Loaded,
    keys: impl Into<StartKeys>,
    listen: SocketAddr,
    bound: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
    metrics: Metrics,
    upstreams: Upstreams<M, I>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> ExitCode
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
{
    let keys: StartKeys = keys.into();
    // The UI's OAuth client key: the same file rules as the signing key;
    // a refused file is a configuration error.
    let oauth_key = match EcKey::load(&loaded.config.ui.oauth_key_path) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(event = "oauth_key_refused", error = %e);
            eprintln!("cairn serve: [ui] oauth_key_path: {e}");
            return ExitCode::from(exit::CONFIG);
        }
    };
    // The PDS targets' headers, under the key-file rules.
    let pds_headers = match load_pds_headers(loaded, "cairn serve") {
        Ok(h) => h,
        Err(code) => return code,
    };

    warn_if_relaxed(loaded);
    let url = &loaded.config.database.url.0;
    let lock = InstanceLock::acquire(url, instance::RETRY).await;
    // From here to the release one task checks the lock's session every
    // few seconds, whatever the start or the server is doing, so the
    // session never idles out. A failed check ends the start or the serving
    // at once: the future below is dropped, which rolls back a transaction
    // it has open and, once serving, aborts the background tasks; the
    // process then exits 70.
    let mut holder = lock.hold();
    // The stop the outside calls answer to, named once the serve draws its
    // id. The holder is watched through the start, the serving and the
    // whole stop (the connection wait and the drain); a lost lock ends it
    // at once, without settling anything: another serve may already hold
    // the database.
    let stop = crate::outside::Stop::default();
    let held = serve_held(
        loaded,
        keys,
        oauth_key,
        listen,
        bound,
        metrics,
        upstreams,
        shutdown,
        stop.clone(),
        pds_headers,
    );
    let code = tokio::select! {
        code = held => code,
        lost = holder.lost() => {
            stop.begin();
            tracing::error!(event = "instance_lock_lost", error = %lost);
            return ExitCode::from(exit::DATABASE);
        }
    };
    if code == ExitCode::SUCCESS {
        holder.release().await;
    }
    code
}

/// Background tasks aborted together when dropped: on a lost lock the
/// future that spawned them is dropped mid-await, and its tasks go with it.
#[derive(Default)]
struct AbortAll(Vec<tokio::task::AbortHandle>);

impl AbortAll {
    fn add<T>(&mut self, task: &tokio::task::JoinHandle<T>) {
        self.0.push(task.abort_handle());
    }
}

impl Drop for AbortAll {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

/// [`serve_with`] once the lock is held: connect, start, bind and serve
/// until `shutdown` completes (exit 0), with every background task aborted
/// when it returns or is dropped.
#[allow(clippy::too_many_arguments)]
async fn serve_held<M, I>(
    loaded: &Loaded,
    keys: StartKeys,
    oauth_key: EcKey,
    listen: SocketAddr,
    bound: Option<tokio::sync::oneshot::Sender<SocketAddr>>,
    metrics: Metrics,
    upstreams: Upstreams<M, I>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    stop: crate::outside::Stop,
    pds_headers: crate::clients::pds::PdsHeaders,
) -> ExitCode
where
    M: MembershipSource + 'static,
    I: IndexSource + 'static,
{
    let url = &loaded.config.database.url.0;
    let mut tasks = AbortAll::default();

    // Connecting after the lock keeps a waiting process from opening a pool
    // it cannot use.
    let pool = match db::connect(url).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %db::describe_connect_error(&e));
            return ExitCode::from(exit::DATABASE);
        }
    };

    // The labeler DIDs are fixed once used: recorded on the first
    // start, compared on every later one.
    let (public_did, kryphocron_did) = (
        loaded.config.service.did.as_str(),
        loaded.config.kryphocron_labeler.did.as_str(),
    );
    match check_recorded_dids(&pool, public_did, kryphocron_did).await {
        Ok(RecordedDids::Recorded | RecordedDids::Match) => {}
        Ok(RecordedDids::Changed { public, kryphocron }) => {
            tracing::error!(
                event = "labeler_dids_changed",
                recorded_public = %public,
                recorded_kryphocron = %kryphocron,
                configured_public = %public_did,
                configured_kryphocron = %kryphocron_did,
            );
            eprintln!(
                "cairn serve: the labeler DIDs differ from those recorded at the first start (public {public}, kryphocron twin {kryphocron}); a labeler's DID cannot change once cairn has run"
            );
            return ExitCode::from(exit::CONFIG);
        }
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            return ExitCode::from(exit::DATABASE);
        }
    }

    // This serve's id, drawn by the database, then every open intent row of
    // another serve marked `unknown` (its owner no longer holds the lock):
    // an outside call that may or may not have been made, and no event
    // records it.
    match crate::outside::intent::draw_serve_id(&pool).await {
        Ok(id) => stop.set_serve_id(id),
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            return ExitCode::from(exit::DATABASE);
        }
    }
    if let Err(e) = crate::outside::intent::recover(&pool, stop.serve_id()).await {
        tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
        return ExitCode::from(exit::DATABASE);
    }
    // `[inbox] start_at`, where the inbox's readers, producers and appeal
    // path read it.
    if let Err(e) = crate::model::inbox::start::publish(&pool, loaded.config.inbox.start_at).await {
        tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
        return ExitCode::from(exit::DATABASE);
    }
    // `[inbox] push_enabled`, where the notification writer reads it; off, the
    // queue is emptied.
    if let Err(e) =
        crate::model::inbox::push::publish(&pool, loaded.config.inbox.push_enabled).await
    {
        tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
        return ExitCode::from(exit::DATABASE);
    }
    // `[relays] hosting_events`: the switch's start step, which marks the
    // hosting-event cursor off, or starts it at the relay log's head on the
    // first start with it on.
    let hosting_on = match crate::workers::hosting_events::prepare(
        &pool,
        loaded.config.relays.hosting_events,
    )
    .await
    {
        Ok(on) => on,
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            return ExitCode::from(exit::DATABASE);
        }
    };
    // The divert service's password, read once: a refused file is a
    // configuration error.
    let divert: Option<Arc<dyn crate::outside::divert::Diverter>> = match &loaded.config.blob_divert
    {
        None => None,
        Some(d) => {
            let password = match super::publish_service_record::read_password(&d.password_file) {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(event = "divert_password_refused", error = %e);
                    eprintln!("cairn serve: [blob_divert] password_file: {e}");
                    return ExitCode::from(exit::CONFIG);
                }
            };
            let http = upstream_http(loaded);
            match crate::outside::divert::HttpDiverter::new(
                d,
                password,
                &http,
                upstream_resolver(loaded, http.clone()),
            ) {
                Ok(h) => Some(Arc::new(h)),
                Err(_) => {
                    eprintln!("cairn serve: [blob_divert] url: not a URL");
                    return ExitCode::from(exit::CONFIG);
                }
            }
        }
    };
    // The verifier's app password, under the key-file rules (exit 78 on a
    // bad file, before anything is served).
    let verifier_password = match loaded
        .config
        .verification
        .as_ref()
        .and_then(|v| v.password_file.as_deref())
    {
        None => None,
        Some(path) => match crate::verification::read_password_file(path) {
            Ok(p) => Some(p),
            Err(e) => {
                tracing::error!(event = "verifier_password_refused", error = %e);
                eprintln!("cairn serve: {e}");
                return ExitCode::from(exit::CONFIG);
            }
        },
    };

    // The CDN senders' key files, under the key-file rules (exit 78 on a
    // bad file, naming its key).
    let cdn_secrets = match crate::cdn::worker::Secrets::load(&loaded.config.cdn) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::error!(event = "cdn_secret_refused", error = %e);
            eprintln!("cairn serve: {e}");
            return ExitCode::from(exit::CONFIG);
        }
    };
    for template in crate::cdn::templates_without_placeholder(&loaded.config.cdn) {
        tracing::warn!(event = "cdn_path_without_placeholder", template = %template);
    }

    // Renamed targets: every outbox row moves to its target's current
    // identity, under the instance lock, before anything is served or pushed.
    match crate::outbox::rename::rewrite(
        &pool,
        &loaded.config.enforcement.pds,
        &loaded.config.enforcement.appview,
    )
    .await
    {
        Ok(_) => {}
        Err(e @ crate::outbox::rename::RewriteError::KindMoved { .. }) => {
            eprintln!("cairn serve: {e}");
            return ExitCode::from(exit::CONFIG);
        }
        Err(crate::outbox::rename::RewriteError::Db(e)) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            return ExitCode::from(exit::DATABASE);
        }
    }
    // No row is appended before the audit chain is one
    // chain per labeler (a single read once done).
    if let Err(code) = super::relink_chains(&pool, "cairn serve").await {
        return code;
    }
    // The derived `modTool` columns of rows written before
    // the column existed, before any request is accepted (a single read once done).
    if let Err(e) = crate::db::audit::backfill_mod_tool(&pool).await {
        tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
        return ExitCode::from(exit::DATABASE);
    }
    // The Umbrae labels in force on the old spelling of an Umbrae URI, issued
    // again in the new form, once (a single read once done).
    #[cfg(feature = "umbrae")]
    match crate::umbrae_labeler::store::reissue_legacy_labels(&pool).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(event = "umbrae_labels_reissued", count = n),
        Err(e) => {
            tracing::error!(event = "umbrae_label_reissue_failed", error = %e);
            return ExitCode::from(exit::DATABASE);
        }
    }

    // The multi-labeler indexes, the import of labeler 1
    // and the backfill, then the registry the definitions and reasons are
    // read from.
    let registry = match labeler_start(&pool, loaded, &keys.toml).await {
        Ok(r) => r,
        Err(code) => return code,
    };
    // The key ring: every identity's active key, loaded and
    // checked; the primary pair's failure is exit 78 unless a newer key
    // exists, when it starts unable to sign.
    let ring = match KeyRing::start(
        &pool,
        loaded.config.labelers.key_dir.clone(),
        keys.toml.clone(),
        [
            loaded.config.service.signing_key_path.is_some(),
            loaded.config.kryphocron_labeler.signing_key_path.is_some(),
        ],
    )
    .await
    {
        Ok((ring, refusals)) => {
            if let Some(r) = refusals.first() {
                tracing::error!(
                    event = "signing_key_refused",
                    labeler = %r.side,
                    did = %r.did,
                    error = %r.why
                );
                eprintln!(
                    "cairn serve: the {} labeler {} cannot load its active key: {}",
                    side_word(&r.side),
                    r.did,
                    r.why
                );
                return ExitCode::from(exit::CONFIG);
            }
            ring
        }
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            return ExitCode::from(exit::DATABASE);
        }
    };
    registry.on_reload(ring.hook());
    let labelers = ring.primary_labelers(public_did, kryphocron_did);
    // Every outbound service JWT is signed with the primary's active key
    // (a fresh in-memory key while it has none: its calls then fail at
    // their receivers).
    keys.outbound.set(labelers.public.key.clone());
    let key = labelers.public.key.clone();
    let outbound = keys.outbound.clone();
    let signer = move |clock: Arc<dyn crate::clock::Clock>| {
        ServiceSigner::with_slot(public_did, outbound.clone(), clock)
    };
    let Some(primary) = registry.primary() else {
        tracing::error!(
            event = "database_unreachable",
            error = "labeler 1 is missing"
        );
        return ExitCode::from(exit::DATABASE);
    };
    // The accepted report reasons and the label values a label event may
    // create: the primary's, live.
    let reasons = primary.reasons.clone();
    let label_values = primary.definitions.clone();

    // The mode before anything is served; only the watcher changes it.
    // Each tick also re-computes every labeler's records against their
    // read-back.
    let (watcher, scope) = ScopeWatcher::new(
        pool.clone(),
        upstreams.e1.clone(),
        loaded.config.service.mode,
    );
    let mut watcher = watcher.with_registry(registry.clone());
    if !loaded.config.prism.is_set() {
        watcher = watcher.without_prism();
    }
    watcher.startup().await;
    let watcher_task = tokio::spawn(watcher.run());
    let intake_scope = scope.clone();

    // The E5 instance clock survives restarts; the probe clears it.
    let e5_clock = match InstanceClock::load(&pool).await {
        Ok(c) => Arc::new(c),
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            watcher_task.abort();
            return ExitCode::from(exit::DATABASE);
        }
    };
    let probe_task = tokio::spawn(run_probe(
        pool.clone(),
        e5_clock.clone(),
        upstreams.e5_probe,
        loaded.config.service.did.as_str().to_owned(),
        loaded.config.snapshot.e5_absent,
    ));
    // The relay log: one consumer per `[relays] urls` entry.
    let tracked = TrackedSet::new();
    // One resolver (one DID-document cache) for the relay log and the
    // intake: the consumers read its cache only (never fetching), the
    // worker fetches through it, and the intake's fetches (a takedown's
    // `Freshness::Fresh` target resolution) refresh the same
    // entries, newest-fetch-start-wins. A takedown's
    // fetch settles nothing: only the worker's fetches set `last_fresh_at`
    // and carry a database-clock start.
    let relay_resolver = upstream_resolver(loaded, upstream_http(loaded));
    let intake_resolver = Arc::new(relay_resolver.clone());
    let (relay_status, relay_tasks) = relay::start(
        &pool,
        &loaded.config.relays.urls,
        relay_policy(loaded),
        &tracked,
        &relay_resolver,
    )
    .await;
    let mut background = vec![watcher_task, probe_task];
    background.extend(relay_tasks);
    if !loaded.config.relays.urls.is_empty() {
        // Missing-rev deadlines, gap serving and follow-up reads at the
        // author's PDS, under the shared own-takedown rule.
        let http = upstream_http(loaded);
        let clock = Arc::new(SystemClock);
        let signer = signer(clock.clone());
        // The deferral worker in its own
        // task: a slow document fetch never delays the relay passes below.
        background.push(relay::start_verifier(
            pool.clone(),
            relay_resolver.clone(),
            loaded.config.relays.verify_fetches_per_minute,
        ));
        background.push(relay::start_worker(
            pool.clone(),
            relay_resolver,
            PdsClient::new(http, signer, clock, pds_headers.clone()),
            OwnTakedownRule::from_config(&loaded.config),
        ));
    }
    let stop_background = || background.iter().for_each(tokio::task::JoinHandle::abort);

    // The XRPC surface: label fan-out and inbound service auth.
    // The registry's change notifications arrive on the sequencer's LISTEN
    // connection.
    // Every identity's stream; one created later gets its own
    // on the registry's notification.
    let srcs: Vec<String> = registry
        .labelers()
        .iter()
        .flat_map(|l| l.identities.iter().map(|i| i.did.clone()))
        .collect();
    let srcs: Vec<&str> = srcs.iter().map(String::as_str).collect();
    let sequencer = match Sequencer::start_with_registry(pool.clone(), &srcs, registry.clone())
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(event = "database_unreachable", error = %crate::error::Error::from(e));
            stop_background();
            return ExitCode::from(exit::DATABASE);
        }
    };
    let doc_check = Arc::new(DocCheck::default());
    // The chat gate: read at start and, while closed, once a minute, so it
    // opens after the contract step with no restart.
    let chat_gate = xrpc::ChatGate::closed();
    if !chat_gate.read(&pool).await.unwrap_or(false) {
        tracing::info!(event = "chat_gate_closed");
        let (gate, pool) = (chat_gate.clone(), pool.clone());
        // It ends itself once the gate opens.
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                match gate.read(&pool).await {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(event = "chat_gate_read_failed", error = %crate::error::Error::from(e));
                    }
                }
            }
        });
    }
    let state = AppState {
        pool: pool.clone(),
        config: Arc::new(loaded.config.clone()),
        labelers: labelers.clone(),
        origin: Arc::new(xrpc::Origin::primary(&loaded.config)),
        registry: registry.clone(),
        auth: Arc::new(ServiceAuth::new(
            loaded.config.service.did.as_str(),
            upstream_resolver(loaded, upstream_http(loaded)),
            Arc::new(SystemClock),
        )),
        // The kryphocron label endpoints answer prism alone.
        kryphocron_auth: Arc::new(ServiceAuth::kryphocron_labels(
            loaded.config.kryphocron_labeler.did.as_str(),
            loaded.config.prism.did.as_str(),
            upstream_resolver(loaded, upstream_http(loaded)),
            Arc::new(SystemClock),
        )),
        sequencer,
        doc_check: doc_check.clone(),
        reasons: reasons.clone(),
        chat_gate,
        stop: stop.clone(),
        divert,
        // The PDS targets' moderation-service calls, signed as the public
        // labeler, with the targets' headers.
        pds_calls: Some({
            let http = upstream_http(loaded);
            Arc::new(crate::outside::pds::HttpPdsCalls::new(
                PdsClient::new(
                    http.clone(),
                    signer(Arc::new(SystemClock)),
                    Arc::new(SystemClock),
                    pds_headers.clone(),
                ),
                upstream_resolver(loaded, http),
            )) as Arc<dyn crate::outside::pds::PdsCalls>
        }),
        // `searchRepos`' actor search at the `[hydration]` AppView, and the
        // reads passed on to it, signed as the public labeler.
        appview: Some(
            AppviewClient::new(upstream_http(loaded)).signing_as(signer(Arc::new(SystemClock))),
        ),
        // The chat service's reads, signed as the public labeler.
        chat: loaded.config.chat.as_ref().and_then(|c| {
            let url = url::Url::parse(c.url.as_str()).ok()?;
            Some(crate::clients::chat::ChatClient::new(
                upstream_http(loaded),
                signer(Arc::new(SystemClock)),
                url,
                c.did.as_str(),
            ))
        }),
    };

    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(event = "bind_failed", addr = %listen, error = %e.kind());
            stop_background();
            return ExitCode::from(STARTUP_FAILED);
        }
    };
    let addr = listener.local_addr().unwrap_or(listen);
    if let Some(bound) = bound {
        let _ = bound.send(addr);
    }
    tracing::info!(
        event = "serving",
        addr = %addr,
        label_key = %key.did_key(),
        kryphocron_label_key = %labelers.kryphocron.key.did_key()
    );

    // E6 for the re-index check: the public labeler shares the
    // prism client (and bucket) with E1 and E5; the kryphocron twin asks
    // with its own identity, key and bucket, `getRestoreStates` only. With
    // no `[prism]`, nothing asks.
    let restore = upstreams
        .prism
        .clone()
        .filter(|_| loaded.config.prism.is_set())
        .map(|public| {
            let http = upstream_http(loaded);
            let resolver = upstream_resolver(loaded, http.clone());
            let signer = ServiceSigner::new(
                loaded.config.kryphocron_labeler.did.as_str(),
                labelers.kryphocron.key.clone(),
                Arc::new(SystemClock),
            );
            let kryphocron = PrismClient::kryphocron_labeler(
                http,
                resolver,
                signer,
                loaded.config.prism.did.as_str(),
                loaded.config.prism.url.clone(),
            );
            // Every further identity whose key loaded asks as itself;
            // one with no loaded key is not asked as.
            let others: Vec<(String, E6Client)> = labelers
                .identities()
                .into_iter()
                .filter(|i| i.labeler_id != crate::model::labeler::PRIMARY)
                .filter_map(|i| {
                    let key = ring.active_key(&i.did)?;
                    let http = upstream_http(loaded);
                    let resolver = upstream_resolver(loaded, http.clone());
                    let client = PrismClient::kryphocron_labeler(
                        http,
                        resolver,
                        ServiceSigner::new(&i.did, key, Arc::new(SystemClock)),
                        loaded.config.prism.did.as_str(),
                        loaded.config.prism.url.clone(),
                    );
                    Some((i.did.clone(), E6Client::new(Arc::new(client))))
                })
                .collect();
            let restore = others.iter().fold(
                Restore::new(E6Client::new(public), E6Client::new(Arc::new(kryphocron))),
                |r, (did, client)| r.with_identity(did, client.clone()),
            );
            (Arc::new(restore), others)
        });
    let (restore, other_e6) = match restore {
        Some((r, o)) => (Some(r), o),
        None => (None, Vec::new()),
    };
    // Media: the author's PDS and `[media] sources`, through the SSRF
    // client rebuilt HTTP/1.1-only; one fetcher (its limits and failure
    // memory) for views and the worker's blob check.
    let media_fetcher = {
        let http = upstream_http(loaded);
        crate::media::limits::log_memory_bound(&loaded.config.media);
        crate::media::fetch::Fetcher::new(
            pool.clone(),
            &http,
            Arc::new(upstream_resolver(loaded, http.clone())),
            loaded.config.media.clone(),
            crate::media::limits::exempt_hosts(&loaded.config.enforcement),
        )
        .with_own_takedown(OwnTakedownRule::from_config(&loaded.config))
    };
    let ui_http = upstream_http(loaded);
    // The Locus trust link: the pinned Locus key in
    // `key_dir` first (generated there on the first start), the label key
    // while a Locus has not pinned it.
    let trust = {
        let t = crate::model::labeler::locus::TrustLink::from(signer(Arc::new(SystemClock)));
        let dir =
            crate::model::labeler::keys::KeyDir::open(loaded.config.labelers.key_dir.as_deref());
        match crate::model::labeler::locus::load_or_create(&dir) {
            Ok(Some(k)) => {
                tracing::info!(event = "locus_key_loaded", did_key = %k.did_key());
                t.with_pinned(public_did, Arc::new(k), Arc::new(SystemClock))
            }
            Ok(None) => {
                tracing::warn!(
                    event = "locus_key_unavailable",
                    why = "no key_dir, or it is read-only and holds no locus.key",
                    "trust-link calls are signed with the label key only"
                );
                t
            }
            Err(e) => {
                tracing::error!(event = "locus_key_refused", error = %e,
                                "trust-link calls are signed with the label key only");
                t
            }
        }
    };
    // The instance's verifier (with `[verification]`), writing through the
    // trust link or its app password, and the current profiles every
    // verification surface reads.
    let profiles: Arc<dyn crate::verification::Profiles> = Arc::new(
        crate::verification::AppviewProfiles::new(upstream_http(loaded), &loaded.config.hydration),
    );
    // The publish sessions, in memory only, and their
    // sweeper (it revokes what a timed-out session holds).
    let mut publisher = ui::publish::Publisher::new(pool.clone(), registry.clone(), scope.clone())
        .with_key_dir(loaded.config.labelers.key_dir.clone())
        .with_labelers(labelers.clone())
        .with_signer(trust.clone());
    if loaded.config.umbrae.enabled {
        publisher = publisher.with_umbrae(loaded.config.service.public_url.authority());
    }
    let publisher = Arc::new(publisher);
    let flows = Flows::new(
        Arc::new(Client::new(&loaded.config, oauth_key)),
        ui_http.clone(),
        upstream_resolver(loaded, ui_http),
    )
    .with_publisher(publisher.clone());
    let sweeper_task = tokio::spawn(publisher.run_sweeper(flows.clone()));
    // The sidebar's member line verifies handles through these flows.
    ui::who::install(flows.clone());
    // The verifier's kept OAuth session (Configure → Verification), read
    // back from the key directory.
    let signin = Arc::new(ui::verifier::VerifierSignIn::new(
        pool.clone(),
        flows.clone(),
        loaded.config.labelers.key_dir.clone(),
    ));
    signin.load().await;
    // The instance's verifier, writing through the trust link, the kept
    // OAuth session or the file's app password, and the current profiles
    // every verification surface reads: the file's `[verification]`, else
    // the one set up in the UI, followed without a restart.
    type Build = dyn Fn(
            crate::config::VerificationConfig,
            Option<zeroize::Zeroizing<String>>,
        ) -> crate::verification::Verifier
        + Send
        + Sync;
    let build: Arc<Build> = {
        let http = upstream_http(loaded);
        let resolver = upstream_resolver(loaded, http.clone());
        // prism's badge list, read without a token from its appview endpoint.
        let badges = crate::verification::badges::Badges::new(Arc::new(
            crate::verification::badges::PrismBadges::new(
                http.clone(),
                upstream_resolver(loaded, http.clone()),
                loaded.config.prism.did.as_str(),
                loaded.config.prism.url.clone(),
            ),
        ));
        let (pool, trust, profiles, signin) = (
            pool.clone(),
            trust.clone(),
            profiles.clone(),
            signin.clone(),
        );
        Arc::new(
            move |c: crate::config::VerificationConfig,
                  password: Option<zeroize::Zeroizing<String>>| {
                crate::verification::Verifier::new(
                    pool.clone(),
                    c,
                    http.clone(),
                    resolver.clone(),
                    Some(trust.clone()),
                    password,
                    profiles.clone(),
                )
                .with_badges(badges.clone())
                .with_oauth(signin.clone())
            },
        )
    };
    let verifier = match &loaded.config.verification {
        Some(c) => {
            crate::verification::live::Live::file(Arc::new(build(c.clone(), verifier_password)))
        }
        None => {
            let b = build.clone();
            let live = crate::verification::live::Live::database(
                pool.clone(),
                Arc::new(move |c: crate::config::VerificationConfig| b(c, None)),
            );
            if let Err(e) = live.reload().await {
                tracing::warn!(event = "verifier_settings_unreadable", error = %crate::error::Error::from(e));
            }
            live
        }
    };
    // Its DID document check, listener and reconcile, restarted on a change.
    #[allow(unused_mut)]
    let mut verifier_tasks = vec![tokio::spawn(crate::verification::live::supervise(
        verifier.clone(),
        jetstream_policy(loaded),
    ))];
    // A community labeler's kept sessions (its account, for in-space
    // labels), read back from the key directory, and their outbox writer.
    #[cfg(feature = "umbrae")]
    let label_writers = {
        let w = Arc::new(ui::label_writer::LabelWriters::new(
            pool.clone(),
            flows.clone(),
            loaded.config.labelers.key_dir.clone(),
        ));
        w.load().await;
        if loaded.config.umbrae.enabled {
            let session: Arc<dyn crate::umbrae_labeler::in_space::Session> = w.clone();
            verifier_tasks.push(tokio::spawn(w.worker().run(
                session,
                std::time::Duration::from_secs(15),
                stop.clone(),
            )));
        }
        w
    };
    // An Umbrae post's media: prism's `getUmbraeBlob` alone, only while
    // Umbrae-post reads are on.
    let umbrae_blobs = Arc::new(crate::media::umbrae_blobs::PrismUmbraeBlobs::new(
        upstreams.prism.clone(),
        loaded.config.prism.umbrae_posts == crate::config::UmbraePosts::Read,
    ));
    let mut ui_state = UiState {
        pool: pool.clone(),
        flows,
        status: StatusSources {
            scope,
            prism: upstreams.prism,
            relays: relay_status,
            started: tokio::time::Instant::now(),
            doc_check: Some(doc_check.clone()),
            keys: Some(ring.clone()),
        },
        reasons: reasons.clone(),
        service_did: loaded.config.service.did.as_str().to_owned(),
        kryphocron_labeler_did: loaded.config.kryphocron_labeler.did.as_str().to_owned(),
        public_sources: Arc::new(loaded.config.snapshot.public_sources.clone()),
        service: None,
        refresh_gate: Arc::default(),
        panel: Arc::new(ui::actions::PanelConfig::from_config(&loaded.config)),
        // Media: the author's PDS and `[media] sources`, through
        // the SSRF client rebuilt HTTP/1.1-only.
        media: ui_media(loaded, Arc::new(media_fetcher.clone())).with_umbrae(umbrae_blobs),
    };
    // Report intake: its own E5 class, the author's PDS, the public
    // record sources and DID resolution, under the shared own-takedown rule.
    let intake_http = upstream_http(loaded);
    let intake = Arc::new(Intake {
        pool: pool.clone(),
        config: state.config.clone(),
        scope: intake_scope,
        membership: upstreams.e1,
        index: upstreams.e5,
        pds: Arc::new(PdsClient::new(
            intake_http.clone(),
            signer(Arc::new(SystemClock)),
            Arc::new(SystemClock),
            pds_headers.clone(),
        )),
        appview: Arc::new(AppviewClient::new(intake_http)),
        // The relay log's resolver (its cache), above.
        resolver: intake_resolver,
        own: Arc::new(OwnTakedownRule::from_config(&loaded.config)),
        e5_clock,
        tracked: tracked.clone(),
    });
    let report_route = ReportRoute {
        app: state.clone(),
        intake: intake.clone(),
        reasons: reasons.clone(),
    };
    let reports = xrpc::create_report::routes(report_route.clone());
    // Inbox appeals run the same intake.
    let appeal_route = xrpc::inbox::appeal::AppealRoute {
        app: state.clone(),
        intake: intake.clone(),
    };
    let appeals = xrpc::inbox::appeal::routes(appeal_route.clone());
    let background_e5 = upstreams.e5_background;
    // Every event path kicks the pusher after a commit that changed rows.
    let pusher_handle = crate::outbox::pusher::PusherHandle::new();
    // A strike-email template id naming no template is
    // logged at startup (and after every template write).
    crate::communication::templates::check_strike_template(
        &pool,
        loaded.config.ui.strike_email_template_id,
    )
    .await;
    // One send path and one set of send slots for every
    // email, the token signed as the public labeler.
    let mailer: Arc<dyn crate::communication::send::Mailer> = {
        let http = upstream_http(loaded);
        Arc::new(
            crate::communication::send::SendPath::new(
                PdsClient::new(
                    http.clone(),
                    signer(Arc::new(SystemClock)),
                    Arc::new(SystemClock),
                    pds_headers.clone(),
                ),
                upstream_resolver(loaded, http),
                pool.clone(),
                Arc::new(crate::communication::send::Slots::default()),
                loaded.config.service.did.as_str(),
            )
            .with_stop(stop.clone()),
        )
    };
    let emit_route = EmitRoute {
        app: state.clone(),
        intake: intake.clone(),
        background: background_e5.clone(),
        reasons,
        label_values,
        pusher: Some(pusher_handle.clone()),
        mailer: Some(mailer),
    };
    // The UI's reads and action panels go through the same intake and
    // emitEvent path.
    ui_state.service = Some(Arc::new(emit_route.clone()) as Arc<dyn ui::service::UiService>);
    // `scheduleAction` (it reads untracked accounts through the
    // intake) and the scheduler, its own worker over the same event path.
    let schedule = xrpc::scheduled::routes(emit_route.clone());
    let bulk_permits = xrpc::emit_events::Permits::default();
    let scheduler = crate::workers::scheduler::Scheduler::new(emit_route.clone())
        .with_background(upstreams.e5_scheduler);
    // The same intake routes on every other moderation labeler's origin, in
    // its context: its state (its `aud`) and its own
    // reasons and definitions.
    let moderation_routes: xrpc::ModerationRoutes = {
        let (emit_route, permits) = (emit_route.clone(), bulk_permits.clone());
        let (verifier, profiles) = (verifier.clone(), profiles.clone());
        Arc::new(
            move |st: &AppState, entry: &crate::model::labeler::registry::Entry| {
                let emit = EmitRoute {
                    app: st.clone(),
                    reasons: entry.reasons.clone(),
                    label_values: entry.definitions.clone(),
                    ..emit_route.clone()
                };
                xrpc::create_report::routes(ReportRoute {
                    app: st.clone(),
                    reasons: entry.reasons.clone(),
                    ..report_route.clone()
                })
                .merge(xrpc::inbox::appeal::routes(
                    xrpc::inbox::appeal::AppealRoute {
                        app: st.clone(),
                        ..appeal_route.clone()
                    },
                ))
                .merge(xrpc::scheduled::routes(emit.clone()))
                .merge(xrpc::emit_events::routes(xrpc::emit_events::BulkRoute {
                    emit: emit.clone(),
                    permits: permits.clone(),
                }))
                .merge(xrpc::emit_event::routes(emit))
                // The one verifier, acting on this origin's labeler.
                .merge(xrpc::verification::routes(
                    xrpc::verification::VerificationRoute {
                        app: st.clone(),
                        verifier: verifier.clone(),
                        profiles: profiles.clone(),
                    },
                ))
            },
        )
    };
    // Horizon's member methods on the direct surface, over the same intake.
    let direct_reports = xrpc::direct_report::routes(xrpc::direct_report::DirectReportRoute {
        app: state.clone(),
        intake: emit_route.intake.clone(),
        background: emit_route.background.clone(),
    });
    // Horizon's moderation methods write through the same emitEvent path as
    // the UI's action panels.
    let direct_moderation =
        xrpc::direct_moderation::routes(xrpc::direct_moderation::DirectModerationRoute {
            emit: emit_route.clone(),
        });
    let emit = xrpc::emit_events::routes(xrpc::emit_events::BulkRoute {
        emit: emit_route.clone(),
        permits: bulk_permits,
    })
    .merge(xrpc::emit_event::routes(emit_route));
    // The snapshot worker: its passes every 15 s, the retry
    // pass reading on the background E5 class.
    let mut worker = Worker::new();
    {
        let intake = intake.clone();
        let background_e5 = background_e5.clone();
        worker.register("snapshot_retry", move || {
            let intake = intake.clone();
            let index = background_e5.clone();
            Box::pin(async move {
                if let Err(e) = intake.retry_pass(&index).await {
                    tracing::warn!(
                        event = "snapshot_retry_pass_failed",
                        error = %crate::error::Error::from(e)
                    );
                }
            })
        });
    }
    // The takedown re-reads: no E5 call (prism holds nothing of a
    // taken-down subject).
    {
        let intake = intake.clone();
        worker.register("takedown_reread", move || {
            let intake = intake.clone();
            Box::pin(async move {
                if let Err(e) = intake.takedown_reread_pass().await {
                    tracing::warn!(
                        event = "takedown_reread_pass_failed",
                        error = %crate::error::Error::from(e)
                    );
                }
            })
        });
    }
    // Each identity's confirmation at prism, its own E6
    // probe at start and then hourly: the primary pair, and every further
    // identity whose key loaded at the start.
    let prism_probe_task = restore.as_ref().map(|r| {
        let mut probed = vec![
            (labelers.public.did.clone(), r.public.clone()),
            (labelers.kryphocron.did.clone(), r.kryphocron.clone()),
        ];
        probed.extend(other_e6.iter().cloned());
        tokio::spawn(crate::reindex::probe::run(pool.clone(), probed))
    });
    // The re-index check: E6 at most once a minute per subject, the
    // fallback steps on the background E5 class.
    {
        let intake = intake.clone();
        let background_e5 = background_e5.clone();
        // Where the next pass starts stepping open rows (they rotate).
        let after = Arc::new(std::sync::atomic::AtomicI64::new(0));
        worker.register("reindex_check", move || {
            let intake = intake.clone();
            let index = background_e5.clone();
            let restore = restore.clone();
            let after = after.clone();
            Box::pin(async move {
                if let Err(e) = intake
                    .reindex_pass(&index, restore.as_deref(), &after)
                    .await
                {
                    tracing::warn!(
                        event = "reindex_check_pass_failed",
                        error = %crate::error::Error::from(e)
                    );
                }
            })
        });
    }
    // The deleted-account purge: the owed confirmation checks,
    // in a task of their own so that a check owed while a purge runs (a
    // reactivation) runs beside it and can stop it; and the purge of
    // every DID whose period passed (a held or unconfirmed one again a day
    // later).
    let mut purge_checks = Worker::new();
    {
        let purge_http = upstream_http(loaded);
        let check = Arc::new(crate::purge::FreshCheck {
            resolver: upstream_resolver(loaded, purge_http.clone()),
            pds: Arc::new(PdsClient::new(
                purge_http,
                signer(Arc::new(SystemClock)),
                Arc::new(SystemClock),
                pds_headers.clone(),
            )),
        });
        {
            let (pool, check) = (pool.clone(), check.clone());
            purge_checks.register("purge_check", move || {
                let (pool, check) = (pool.clone(), check.clone());
                Box::pin(async move {
                    if let Err(e) = crate::purge::run_checks(&pool, &*check).await {
                        tracing::warn!(
                            event = "purge_check_pass_failed",
                            error = %crate::error::Error::from(e)
                        );
                    }
                })
            });
        }
        let pool = pool.clone();
        let days = loaded.config.retention.deleted_account_days;
        worker.register("purge", move || {
            let (pool, check) = (pool.clone(), check.clone());
            Box::pin(async move {
                if let Err(e) = crate::purge::purge_pass(&pool, &*check, days).await {
                    tracing::warn!(event = "purge_pass_failed", error = %e);
                }
            })
        });
    }
    // The blob check: a hash pass of each new clear-field blob, and
    // of an own-takedown row once the rule lifts; one stream at a time. Its
    // own task: a slow source can hold a pass for long.
    let mut blob_checks = Worker::new();
    blob_checks.register("blob_check", move || {
        let f = media_fetcher.clone();
        Box::pin(async move {
            if let Err(e) = f.blob_check_pass().await {
                tracing::warn!(
                    event = "blob_check_pass_failed",
                    error = %crate::error::Error::from(e)
                );
            }
        })
    });
    let (opened_intake, opened_e5) = (intake.clone(), background_e5.clone());
    // The E5 re-read, on the same background class.
    worker.register("e5_reread", move || {
        let intake = intake.clone();
        let index = background_e5.clone();
        Box::pin(async move {
            if let Err(e) = intake.e5_reread_pass(&index).await {
                tracing::warn!(
                    event = "e5_reread_pass_failed",
                    error = %crate::error::Error::from(e)
                );
            }
        })
    });
    let worker_task = tokio::spawn(worker.run(POLL_INTERVAL));
    // The posts above each reported kryphocron or Umbrae post, on the
    // background E5 class, in a task of its own: a slow source in another
    // pass does not hold up a report's thread.
    let mut opened = Worker::new();
    opened.register("opened_posts", move || {
        let intake = opened_intake.clone();
        let index = opened_e5.clone();
        Box::pin(async move {
            if let Err(e) = intake.opened_pass(&index).await {
                tracing::warn!(
                    event = "opened_pass_failed",
                    error = %crate::error::Error::from(e)
                );
            }
        })
    });
    let opened_task = tokio::spawn(opened.run(crate::workers::opened::EVERY));
    let purge_check_task = tokio::spawn(purge_checks.run(POLL_INTERVAL));
    let blob_check_task = tokio::spawn(blob_checks.run(POLL_INTERVAL));
    // Hosting events from the relay log: the worker, each of whose passes
    // is a tracked unit the stop waits for.
    let hosting_task = hosting_on.then(|| {
        tokio::spawn(
            Arc::new(crate::workers::hosting_events::HostingWorker::new(
                pool.clone(),
                loaded.config.service.did.as_str(),
            ))
            .run(stop.clone()),
        )
    });
    // The pusher, in every mode: a pass when kicked and every 30 s.
    let pusher_http = upstream_http(loaded);
    let pusher = crate::outbox::pusher::Pusher {
        pool: pool.clone(),
        pds: Arc::new(PdsClient::new(
            pusher_http,
            signer(Arc::new(SystemClock)),
            Arc::new(SystemClock),
            pds_headers.clone(),
        )),
        clock: Arc::new(SystemClock),
        handle: pusher_handle,
    };
    // The negation release: every 30 s and after each pusher pass
    // that confirmed something.
    let release_task = tokio::spawn(crate::outbox::release::run(
        pool.clone(),
        labelers.clone(),
        pusher.handle.completed(),
    ));
    // The timed reverser: every minute unless the restore's timed
    // hold is set, publishing each finished minute for the scheduler.
    let (reverser_marks, reverser_seen) = tokio::sync::watch::channel(None);
    let reverser_task = tokio::spawn(
        crate::workers::reverser::Reverser {
            pool: pool.clone(),
            labelers: labelers.clone(),
            service_did: loaded.config.service.did.as_str().to_owned(),
            pusher: Some(pusher.handle.clone()),
        }
        .run_marked(reverser_marks),
    );
    // The scheduler, every minute in every mode, held with
    // the timed reverser; it waits at most 30 s for the reverser's minute.
    let scheduler_task = tokio::spawn(scheduler.run(Some(reverser_seen)));
    // The queue router, in every mode and while unscoped:
    // one batch of report events every 60 s.
    let router_task = tokio::spawn(
        crate::workers::report_router::ReportRouter {
            pool: pool.clone(),
            service_did: loaded.config.service.did.as_str().to_owned(),
        }
        .run(),
    );
    // The configured strike thresholds, kept where
    // every event writer reads standing, then the hourly strike-expiry
    // worker (held with the timed reverser during a restore).
    if let Err(e) =
        crate::model::strikes::store_thresholds(&pool, &loaded.config.strikes.suspension).await
    {
        tracing::warn!(event = "strike_thresholds_store_failed", error = %crate::error::Error::from(e));
    }
    let strike_task =
        tokio::spawn(crate::workers::strike_expiry::StrikeExpiry { pool: pool.clone() }.run());
    // A deleted labeler's accounts, deleted at their PDS
    // through the Locus trust link, signed as the primary public labeler.
    let account_delete_task = tokio::spawn(
        crate::model::labeler::account_delete::Outbox {
            pool: pool.clone(),
            http: upstream_http(loaded),
            signer: trust.clone(),
        }
        .run(),
    );
    // The stats computer, in every mode and while unscoped;
    // not held by the restore holds.
    let stats_task = tokio::spawn(
        crate::stats::worker::StatsComputer::new(pool.clone(), &loaded.config.stats).run(),
    );
    let pusher_task = tokio::spawn(pusher.run());
    // The CDN invalidator, when a sender is configured: every 5 s, its
    // rows taken up from the database at each start.
    let cdn_task = loaded.config.cdn.any_sender().then(|| {
        tokio::spawn(
            crate::cdn::worker::Worker::new(
                pool.clone(),
                upstream_http(loaded),
                cdn_secrets.clone(),
                crate::cdn::worker::Endpoints::default(),
                Arc::new(SystemClock),
            )
            .run(stop.clone()),
        )
    });
    // One origin per identity, told apart by `Host`:
    // the host map picks the identity; every unknown host is the primary's
    // public origin, which alone carries the UI, `/metrics` and the direct
    // surface (`/direct/xrpc/`: prism's Umbrae methods and Horizon's member
    // methods).
    let verification_routes = xrpc::verification::routes(xrpc::verification::VerificationRoute {
        app: state.clone(),
        verifier: verifier.clone(),
        profiles: profiles.clone(),
    });
    let ui_routes = ui::router(ui_state).layer(axum::Extension(Arc::new(
        ui::verification::VerificationUi {
            verifier: verifier.clone(),
            profiles: profiles.clone(),
            signin: Some(signin.clone()),
        },
    )));
    #[cfg(feature = "umbrae")]
    let ui_routes = ui_routes.layer(axum::Extension(label_writers.clone()));
    let public = metrics
        .router()
        .merge(xrpc::router(state.clone()))
        .merge(reports)
        .merge(appeals)
        .merge(emit)
        .merge(schedule)
        .merge(verification_routes)
        .merge(xrpc::direct::router(state.clone()))
        .merge(direct_reports)
        .merge(direct_moderation)
        .merge(ui_routes);
    let verifier: xrpc::Verifier = {
        let resolver = upstream_resolver(loaded, upstream_http(loaded));
        Arc::new(move |aud: &str, iss: Option<&str>| match iss {
            None => ServiceAuth::new(aud, resolver.clone(), Arc::new(SystemClock)),
            Some(prism) => {
                ServiceAuth::kryphocron_labels(aud, prism, resolver.clone(), Arc::new(SystemClock))
            }
        })
    };
    // The key directory's lost hosts and its verdict, kept by the
    // key ring at each of its loads.
    let lost = ring.lost_hosts();
    let app = xrpc::hosts::dispatch(
        registry.clone(),
        lost,
        Arc::new(xrpc::Surfaces {
            primary: state,
            primary_router: public,
            verifier,
            moderation_routes: Some(moderation_routes),
        }),
    );
    let app = crate::outside::detach::layer(app, stop.clone());
    // The labeler DID-document check, once the listener is bound.
    let doc_task = tokio::spawn(discovery::run_document_check(
        upstream_resolver(loaded, upstream_http(loaded)),
        discovery::expected(
            &labelers,
            &loaded.config.service.public_url,
            &loaded.config.kryphocron_labeler.public_url,
        ),
        doc_check,
        Some(ring),
        (discovery::FIRST_CHECK, discovery::CHECK_EVERY),
        // Every further identity, and the hourly read-back.
        Some(discovery::Others {
            registry: registry.clone(),
            pool: pool.clone(),
            http: upstream_http(loaded),
        }),
    ));
    // The moment the signal fires, before axum sees it: the stopping flag
    // is set and the tracker closed.
    let signalled = {
        let stop = stop.clone();
        async move {
            shutdown.await;
            stop.begin();
        }
    };
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(signalled)
        .into_future();
    for t in &background {
        tasks.add(t);
    }
    tasks.add(&doc_task);
    tasks.add(&sweeper_task);
    tasks.add(&worker_task);
    tasks.add(&opened_task);
    tasks.add(&purge_check_task);
    tasks.add(&blob_check_task);
    tasks.add(&pusher_task);
    tasks.add(&release_task);
    tasks.add(&reverser_task);
    tasks.add(&scheduler_task);
    tasks.add(&router_task);
    tasks.add(&strike_task);
    tasks.add(&account_delete_task);
    tasks.add(&stats_task);
    if let Some(t) = &prism_probe_task {
        tasks.add(t);
    }
    if let Some(t) = &cdn_task {
        tasks.add(t);
    }
    if let Some(t) = &hosting_task {
        tasks.add(t);
    }
    for t in &verifier_tasks {
        tasks.add(t);
    }

    // The lock is checked by the caller's holder meanwhile, through the
    // whole stop.
    tokio::pin!(server);
    let ended = tokio::select! {
        r = &mut server => Some(r),
        () = stop.stopped() => None,
    };
    // The stop, in order: the flag and the closed tracker (above), the
    // untracked workers aborted (their work is taken up from the database
    // at the next start), the open connections given at most
    // `SERVER_DRAIN`, then the tracked tasks at most `SHUTDOWN_DRAIN`.
    stop.begin();
    stop_background();
    doc_task.abort();
    sweeper_task.abort();
    worker_task.abort();
    opened_task.abort();
    purge_check_task.abort();
    blob_check_task.abort();
    pusher_task.abort();
    release_task.abort();
    reverser_task.abort();
    scheduler_task.abort();
    router_task.abort();
    strike_task.abort();
    account_delete_task.abort();
    stats_task.abort();
    if let Some(t) = &prism_probe_task {
        t.abort();
    }
    if let Some(t) = &cdn_task {
        t.abort();
    }
    // Its pass in hand, if any, is a tracked unit and finishes.
    if let Some(t) = &hosting_task {
        t.abort();
    }
    for t in &verifier_tasks {
        t.abort();
    }
    drop(tasks);
    let outcome = match ended {
        Some(r) => r,
        None => match tokio::time::timeout(crate::outside::SERVER_DRAIN, &mut server).await {
            Ok(r) => r,
            Err(_) => {
                // Dropping the server cancels no connection's task (axum
                // spawns each one) and no tracked task.
                tracing::warn!(event = "shutdown_connections_cut");
                Ok(())
            }
        },
    };
    if stop.drain(crate::outside::SHUTDOWN_DRAIN).await {
        tracing::info!(event = "shutdown_drained");
    } else {
        tracing::warn!(event = "shutdown_drain_timeout", running = stop.running());
    }
    match outcome {
        Ok(()) => {
            tracing::info!(event = "stopped");
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!(event = "server_failed", error = %e.kind());
            ExitCode::from(STARTUP_FAILED)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::db::locks::INSTANCE_CLASS;
    use crate::testing::{config_with, db_url};

    use std::collections::HashMap;

    use crate::config::Mode;
    use crate::model::scope::{E1Caller, E1Failed, Memberships};
    use crate::model::snapshot::chain::IndexAnswer;

    /// Tests never connect to the public relays.
    const NO_RELAYS: &str = "[relays]\nurls = []";

    fn test_key() -> Arc<SigningKey> {
        Arc::new(SigningKey::from_bytes([0x42; 32]))
    }

    fn test_labelers() -> Labelers {
        Labelers::new(
            "did:web:mod.example",
            test_key(),
            "did:web:labels-kryphocron.mod.example",
            Arc::new(SigningKey::from_bytes([0x43; 32])),
        )
    }

    /// E1 answering one scope, after a delay.
    #[derive(Debug)]
    struct FakeE1(Mode, Duration);

    impl MembershipSource for FakeE1 {
        async fn memberships(
            &self,
            _dids: &[String],
            _caller: E1Caller,
        ) -> Result<Memberships, E1Failed> {
            tokio::time::sleep(self.1).await;
            Ok(Memberships {
                scope: self.0,
                statuses: HashMap::new(),
            })
        }
    }

    #[derive(Debug)]
    struct NoIndex;

    impl IndexSource for NoIndex {
        async fn get_record_versions(&self, _uri: &str) -> IndexAnswer {
            IndexAnswer::NotFound { degraded: false }
        }
    }

    fn fakes() -> Upstreams<FakeE1, NoIndex> {
        Upstreams {
            e1: Arc::new(FakeE1(Mode::Community, Duration::ZERO)),
            e5_probe: Arc::new(NoIndex),
            e5: Arc::new(NoIndex),
            e5_background: Arc::new(NoIndex),
            e5_scheduler: Arc::new(NoIndex),
            prism: None,
        }
    }

    #[crate::testing::cairn_test]
    async fn the_scope_is_read_and_persisted_before_the_listener_binds(pool: sqlx::PgPool) {
        db::indexes::build(&pool).await.unwrap();
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        let loaded =
            crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
        let (_rec, metrics) = Metrics::unregistered();
        let upstreams = Upstreams {
            e1: Arc::new(FakeE1(Mode::Community, Duration::from_millis(800))),
            e5_probe: Arc::new(NoIndex),
            e5: Arc::new(NoIndex),
            e5_background: Arc::new(NoIndex),
            e5_scheduler: Arc::new(NoIndex),
            prism: None,
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            serve_with(
                &loaded,
                test_labelers(),
                any_port(),
                Some(bound_tx),
                metrics,
                upstreams,
                async {
                    let _ = stop_rx.await;
                },
            )
            .await
        });
        let addr = tokio::time::timeout(Duration::from_secs(5), bound_rx)
            .await
            .expect("binds")
            .expect("binds");
        assert!(listening(addr).await, "serves");
        // The moment the listener exists, the startup read has completed.
        let scope: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = 'observed_scope'")
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert_eq!(scope.unwrap()["scope"], "community");
        stop_tx.send(()).unwrap();
        let code = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[crate::testing::cairn_test]
    async fn a_refused_oauth_key_file_exits_78_before_the_lock(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let loaded = config_with(&url, "/k", NO_RELAYS); // no such OAuth key file
        let (_rec, metrics) = Metrics::unregistered();
        let code = serve_with(
            &loaded,
            test_labelers(),
            any_port(),
            None,
            metrics,
            fakes(),
            std::future::pending(),
        )
        .await;
        assert_eq!(code, ExitCode::from(78));
    }

    /// A PDS target's headers file that is not mode 0600, or holds a line
    /// Ozone's parser refuses, or names a header cairn sets, exits 78
    /// before the lock, logged `pds_headers_refused` with the key and never
    /// a value.
    #[crate::testing::cairn_test]
    async fn a_refused_pds_headers_file_exits_78(pool: sqlx::PgPool) {
        use std::os::unix::fs::PermissionsExt;
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        for (text, mode) in [
            ("x-gate: secretvalue\n", 0o640),
            ("x-gate: secretvalue\nx-gate\n", 0o600),
            ("authorization: secretvalue\n", 0o600),
        ] {
            let path = crate::testing::temp_path("pds.headers");
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let mut loaded =
                crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
            loaded.config.enforcement.pds = vec![crate::config::PdsTarget {
                current: crate::config::PdsIdentity {
                    url: crate::config::normalize_url("https://pds.example").unwrap(),
                    did: crate::config::Did::parse("did:web:pds.example").unwrap(),
                },
                previous: Vec::new(),
            }];
            loaded.config.enforcement.pds_headers = vec![Some(path)];
            let logs = crate::testing::log_capture::Capture::default();
            let _g = logs.install();
            let (_rec, metrics) = Metrics::unregistered();
            let code = serve_with(
                &loaded,
                test_labelers(),
                any_port(),
                None,
                metrics,
                fakes(),
                std::future::pending(),
            )
            .await;
            assert_eq!(code, ExitCode::from(78), "{text:?} at {mode:o}");
            let text_logged = logs.text();
            assert!(text_logged.contains("pds_headers_refused"), "{text_logged}");
            assert!(text_logged.contains("enforcement.pds[0].headers_file"));
            assert!(!text_logged.contains("secretvalue"), "{text_logged}");
        }
    }

    #[test]
    fn the_production_upstreams_sign_for_the_configured_prism() {
        let loaded = config_with("postgres://u@h/d", "/k", "");
        let up = prism_upstreams(&loaded, test_key());
        assert_eq!(up.e5_probe.class(), CallClass::Exempt);
    }

    /// The outbound signer is the public labeler only: its `iss`
    /// is the public DID and its tokens verify with the public key, never
    /// the kryphocron one.
    #[test]
    fn the_outbound_signer_is_the_public_labeler() {
        use proto_blue::crypto::{K256Keypair, Verifier as _};
        let loaded = config_with("postgres://u@h/d", "/k", "");
        let labelers = test_labelers();
        let signer = outbound_signer(&loaded, labelers.public.key.clone(), Arc::new(SystemClock));
        assert_eq!(signer.iss(), "did:web:mod.example#atproto_labeler");
        let token = signer.token("did:web:prism.example", "x.y.z");
        let parsed = crate::auth::jwt::parse(&token).unwrap();
        let verifies = |key: &SigningKey| {
            K256Keypair::verifier_from_compressed(&key.public_key_compressed())
                .unwrap()
                .verify(&parsed.signing_input, &parsed.signature)
                .unwrap_or(false)
        };
        assert!(verifies(&labelers.public.key));
        assert!(!verifies(&labelers.kryphocron.key));
        assert!(!signer.iss().contains(&labelers.kryphocron.did));
    }

    fn two_key_config(url: &str, public: &str, kryphocron: &str, oauth: &str) -> Loaded {
        let text = format!(
            "[service]\ndid = \"did:web:mod.example\"\npublic_url = \"https://mod.example\"\n\
             signing_key_path = \"{public}\"\n[kryphocron_labeler]\n\
             did = \"did:web:labels-kryphocron.mod.example\"\n\
             public_url = \"https://labels-kryphocron.mod.example\"\n\
             signing_key_path = \"{kryphocron}\"\n[prism]\ndid = \"did:web:prism.example\"\n\
             [ui]\noauth_key_path = \"{oauth}\"\n{NO_RELAYS}\n"
        );
        let url = url.to_owned();
        crate::config::load(&text, &|n| (n == "CAIRN_DATABASE_URL").then(|| url.clone())).unwrap()
    }

    #[test]
    fn both_keys_load_and_one_key_for_both_labelers_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let public = crate::testing::key_file();
        let kryphocron = crate::testing::kryphocron_key_file();
        let loaded = two_key_config(
            "postgres://u@h/d",
            public.to_str().unwrap(),
            kryphocron.to_str().unwrap(),
            "/o",
        );
        let l = load_labelers(&loaded).expect("two different 0600 key files load");
        assert_eq!(l.public.did, "did:web:mod.example");
        assert_eq!(l.kryphocron.did, "did:web:labels-kryphocron.mod.example");
        assert_ne!(l.public.key.did_key(), l.kryphocron.key.did_key());

        // A second file holding the same key bytes.
        let copy = crate::testing::key_file();
        let same = two_key_config(
            "postgres://u@h/d",
            public.to_str().unwrap(),
            copy.to_str().unwrap(),
            "/o",
        );
        assert_eq!(load_labelers(&same).unwrap_err(), ExitCode::from(78));

        // The kryphocron twin's key file under the same rules as the public one.
        std::fs::set_permissions(&kryphocron, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(load_labelers(&loaded).unwrap_err(), ExitCode::from(78));
    }

    #[crate::testing::cairn_test]
    async fn changed_labeler_dids_exit_78_and_change_nothing(pool: sqlx::PgPool) {
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        let loaded =
            crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
        // Recorded by an earlier start under other DIDs.
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ('labeler_dids', $1, clock_timestamp())",
        )
        .bind(serde_json::json!({
            "public": "did:web:labels-kryphocron.mod.example",
            "kryphocron": "did:web:mod.example"
        }))
        .execute(&pool)
        .await
        .unwrap();
        let (_rec, metrics) = Metrics::unregistered();
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let code = tokio::time::timeout(
            Duration::from_secs(10),
            serve_with(
                &loaded,
                test_labelers(),
                any_port(),
                Some(bound_tx),
                metrics,
                fakes(),
                std::future::pending(),
            ),
        )
        .await
        .expect("exits, does not serve");
        assert_eq!(code, ExitCode::from(78));
        assert!(bound_rx.await.is_err(), "nothing was bound");
        let scope: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT value FROM service_state WHERE key = 'observed_scope'")
                .fetch_optional(&pool)
                .await
                .unwrap();
        assert_eq!(scope, None, "the scope watcher never started");
    }

    /// Start `serve_with` on `pool` and wait for its address, or for its
    /// exit code when it stops before binding.
    async fn start(
        pool: &sqlx::PgPool,
        extra: &str,
    ) -> Result<
        (
            SocketAddr,
            tokio::sync::oneshot::Sender<()>,
            tokio::task::JoinHandle<ExitCode>,
        ),
        ExitCode,
    > {
        start_with(pool, extra, test_labelers().into()).await
    }

    /// [`start`] with `keys` as the TOML keys.
    async fn start_with(
        pool: &sqlx::PgPool,
        extra: &str,
        keys: StartKeys,
    ) -> Result<
        (
            SocketAddr,
            tokio::sync::oneshot::Sender<()>,
            tokio::task::JoinHandle<ExitCode>,
        ),
        ExitCode,
    > {
        let url = db_url(pool).await;
        let oauth = crate::testing::key_file();
        let loaded = crate::testing::config_with_oauth(
            &url,
            "/k",
            oauth.to_str().unwrap(),
            &format!("{NO_RELAYS}\n{extra}"),
        );
        let (_rec, metrics) = Metrics::unregistered();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            serve_with(
                &loaded,
                keys,
                any_port(),
                Some(bound_tx),
                metrics,
                fakes(),
                async {
                    let _ = stop_rx.await;
                },
            )
            .await
        });
        // A start that stops before binding drops the sender unsent.
        match tokio::time::timeout(Duration::from_secs(30), bound_rx)
            .await
            .expect("binds or exits within 30 s")
        {
            Ok(addr) => Ok((addr, stop_tx, task)),
            Err(_) => Err(task.await.unwrap()),
        }
    }

    async fn stop(
        stop_tx: tokio::sync::oneshot::Sender<()>,
        task: tokio::task::JoinHandle<ExitCode>,
    ) {
        stop_tx.send(()).unwrap();
        let code = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
    }

    async fn did_json(addr: SocketAddr, host: &str) -> Vec<u8> {
        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/.well-known/did.json"))
            .header("host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{host}");
        resp.bytes().await.unwrap().to_vec()
    }

    /// The first start refuses (exit 78,
    /// nothing bound, nothing imported) while a multi-labeler index is missing or
    /// invalid.
    #[crate::testing::cairn_test]
    async fn the_first_start_refuses_while_an_index_is_not_valid(pool: sqlx::PgPool) {
        let code = start(&pool, "").await.unwrap_err();
        assert_eq!(code, ExitCode::from(78), "no index built yet");
        db::indexes::build(&pool).await.unwrap();
        // An invalid one, as a failed concurrent build leaves it.
        sqlx::raw_sql("DROP INDEX CONCURRENTLY set_detail_labeler_name_idx")
            .execute(&pool)
            .await
            .unwrap();
        for _ in 0..2 {
            sqlx::query(
                "INSERT INTO set_detail (name, created_at, updated_at)
                 VALUES (gen_random_uuid()::text, clock_timestamp(), clock_timestamp())",
            )
            .execute(&pool)
            .await
            .unwrap();
        }
        assert!(
            sqlx::raw_sql(
                "CREATE UNIQUE INDEX CONCURRENTLY set_detail_labeler_name_idx ON set_detail (labeler_id)"
            )
            .execute(&pool)
            .await
            .is_err()
        );
        let code = start(&pool, "").await.unwrap_err();
        assert_eq!(
            code,
            ExitCode::from(78),
            "an invalid index refuses the start"
        );
        let mut conn = pool.acquire().await.unwrap();
        assert!(
            !crate::model::labeler::import::imported(&mut conn)
                .await
                .unwrap(),
            "nothing was imported"
        );
        // A re-run of the step fixes it, and the start goes ahead.
        db::indexes::build(&pool).await.unwrap();
        let (_addr, stop_tx, task) = start(&pool, "").await.unwrap();
        assert!(
            crate::model::labeler::import::imported(&mut conn)
                .await
                .unwrap()
        );
        stop(stop_tx, task).await;
    }

    /// The served DID documents are
    /// byte-identical before and after the import, and the documents built
    /// from the imported rows are the same documents; a second start imports
    /// nothing more.
    #[crate::testing::cairn_test]
    async fn the_import_changes_no_served_document(pool: sqlx::PgPool) {
        use crate::config::NormalizedUrl;
        use crate::model::labeler::registry::Side;
        db::indexes::build(&pool).await.unwrap();
        let labelers = test_labelers();
        let public_url = NormalizedUrl::parse("https://mod.example").unwrap();
        let kryphocron_url = NormalizedUrl::parse("https://labels-kryphocron.mod.example").unwrap();
        // What a start before the import serves: built from the configuration.
        let before = |did: &str, origin: &NormalizedUrl, key: &SigningKey| {
            serde_json::to_vec(
                &discovery::served_document(discovery::Published {
                    did,
                    origin,
                    label_key: Some(&key.public_multibase()),
                    repo_key: None,
                    pds_url: None,
                    handle: None,
                })
                .unwrap(),
            )
            .unwrap()
        };
        let public_before = before(&labelers.public.did, &public_url, &labelers.public.key);
        let kryphocron_before = before(
            &labelers.kryphocron.did,
            &kryphocron_url,
            &labelers.kryphocron.key,
        );

        let (addr, stop_tx, task) = start(&pool, "").await.unwrap();
        assert_eq!(did_json(addr, "mod.example").await, public_before);
        assert_eq!(
            did_json(addr, "labels-kryphocron.mod.example").await,
            kryphocron_before
        );
        stop(stop_tx, task).await;

        // The imported rows build the same documents.
        let registry = Registry::load(&pool).await.unwrap();
        let primary = registry.primary().unwrap().labeler.get();
        for (side, key, want) in [
            (Side::Public, &labelers.public.key, &public_before),
            (
                Side::Kryphocron,
                &labelers.kryphocron.key,
                &kryphocron_before,
            ),
        ] {
            let i = primary.identity(side).unwrap();
            assert_eq!(i.active_key.as_deref(), Some(key.did_key().as_str()));
            let origin = NormalizedUrl::parse(&i.origin).unwrap();
            assert_eq!(&before(&i.did, &origin, key), want, "{side:?}");
        }

        let changes = || async {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM config_change")
                .fetch_one(&pool)
                .await
                .unwrap();
            n
        };
        assert_eq!(changes().await, 1);
        let (addr, stop_tx, task) = start(&pool, "").await.unwrap();
        assert_eq!(did_json(addr, "mod.example").await, public_before);
        stop(stop_tx, task).await;
        assert_eq!(changes().await, 1, "the second start imported nothing");
        assert!(db::audit::verify(&pool).await.unwrap().is_clean());
    }

    /// A labeler written while `cairn serve` runs is
    /// served on its hosts without a restart (the registry's notification),
    /// a moderation labeler with its own intake routes, a labels-only one
    /// with `createReport` refused; `/metrics` and the UI stay the
    /// primary's.
    #[crate::testing::cairn_test]
    async fn an_open_intent_of_another_serve_is_marked_unknown_at_start(pool: sqlx::PgPool) {
        use crate::outside::intent::{Kind, NewIntent, insert};
        db::indexes::build(&pool).await.unwrap();
        let earlier = "33333333-3333-3333-3333-333333333333";
        let id = insert(
            &pool,
            earlier,
            &NewIntent {
                kind: Kind::Email,
                labeler_id: crate::model::labeler::PRIMARY,
                subject_did: "did:plc:alice",
                subject_uri: None,
                host: None,
                created_by: "did:plc:mod",
            },
        )
        .await
        .unwrap();
        let logs = crate::testing::log_capture::Capture::default();
        let _g = logs.install();
        let (_addr, stop_tx, task) = start(&pool, "").await.unwrap();
        let (outcome, serve): (Option<String>, String) =
            sqlx::query_as("SELECT outcome, serve_id::text FROM outside_call_intent WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            (outcome.as_deref(), serve.as_str()),
            (Some("unknown"), earlier)
        );
        stop(stop_tx, task).await;
        let text = logs.text();
        assert!(text.contains("outside_call_unsettled"), "{text}");
        assert!(text.contains("shutdown_drained"), "{text}");
    }

    #[crate::testing::cairn_test]
    async fn a_labeler_added_while_serving_is_served_on_its_hosts(pool: sqlx::PgPool) {
        use crate::model::labeler::registry::Kind;
        use crate::testing::labelers::{NewIdentity, insert_labeler};
        db::indexes::build(&pool).await.unwrap();
        let (addr, stop_tx, task) = start(&pool, "").await.unwrap();
        let (k2, k3) = (
            SigningKey::from_bytes([0x52; 32]),
            SigningKey::from_bytes([0x54; 32]),
        );
        insert_labeler(
            &pool,
            "eu",
            Kind::Moderation,
            NewIdentity {
                did: "did:web:eu.mod.example",
                origin: "https://eu.mod.example",
                key: Some(&k2),
            },
            None,
        )
        .await;
        insert_labeler(
            &pool,
            "pronouns",
            Kind::LabelsOnly,
            NewIdentity {
                did: "did:web:pronouns.example",
                origin: "https://pronouns.example",
                key: Some(&k3),
            },
            None,
        )
        .await;
        let send = |method: reqwest::Method, host: &'static str, path: &'static str| async move {
            let resp = reqwest::Client::new()
                .request(method, format!("http://{addr}{path}"))
                .header("host", host)
                .header("content-type", "application/json")
                .body("{}")
                .send()
                .await
                .unwrap();
            (resp.status().as_u16(), resp.text().await.unwrap())
        };
        let get = reqwest::Method::GET;
        let post = reqwest::Method::POST;
        let mut served = false;
        // Until then an unknown host is the primary's origin, so wait for
        // each host's own document.
        for _ in 0..200 {
            let (_, a) = send(get.clone(), "pronouns.example", "/.well-known/did.json").await;
            let (_, b) = send(get.clone(), "eu.mod.example", "/.well-known/did.json").await;
            if a.contains("\"did:web:pronouns.example\"")
                && b.contains("\"did:web:eu.mod.example\"")
            {
                served = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(served, "both hosts served without a restart");
        let (_, body) = send(
            get.clone(),
            "eu.mod.example",
            "/.well-known/ozone-metadata.json",
        )
        .await;
        let m: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(m["did"], "did:web:eu.mod.example");
        assert_eq!(m["publicKey"], k2.did_key());
        // The `eu` labeler's intake routes exist on its origin (a missing
        // token is the 401 of service auth, not a 404 or 501).
        for path in [
            "/xrpc/com.atproto.moderation.createReport",
            "/xrpc/tools.ozone.moderation.emitEvent",
            "/xrpc/tools.ozone.moderation.emitEvents",
            "/xrpc/tools.ozone.moderation.scheduleAction",
        ] {
            let (status, body) = send(post.clone(), "eu.mod.example", path).await;
            assert_eq!(status, 401, "{path}: {body}");
        }
        let (status, body) = send(
            post.clone(),
            "pronouns.example",
            "/xrpc/com.atproto.moderation.createReport",
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(
            body.contains("this labeler does not take reports"),
            "{body}"
        );
        for host in ["eu.mod.example", "pronouns.example"] {
            for path in ["/metrics", "/ui", "/ui/oauth/login"] {
                assert_eq!(send(get.clone(), host, path).await.0, 404, "{host}{path}");
            }
        }
        assert_eq!(send(get.clone(), "mod.example", "/metrics").await.0, 200);
        stop(stop_tx, task).await;
    }

    /// Once imported, the primary pair's origin is checked
    /// against the TOML at every start (exit 78 on a difference).
    #[crate::testing::cairn_test]
    async fn a_changed_origin_after_the_import_exits_78(pool: sqlx::PgPool) {
        db::indexes::build(&pool).await.unwrap();
        let (_addr, stop_tx, task) = start(&pool, "").await.unwrap();
        stop(stop_tx, task).await;
        sqlx::query(
            "UPDATE labeler_identity SET origin = 'https://old.mod.example', host = 'old.mod.example'
             WHERE side = 'public'",
        )
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(start(&pool, "").await.unwrap_err(), ExitCode::from(78));
    }

    fn key_dir_toml(dir: &Path) -> String {
        format!("[labelers]\nkey_dir = \"{}\"", dir.display())
    }

    /// The public identity's uuid, `can_sign`, and its key rows' states.
    async fn public_identity(pool: &sqlx::PgPool) -> (String, bool, Vec<String>) {
        let (uuid, can): (String, bool) = sqlx::query_as(
            "SELECT uuid::text, can_sign FROM labeler_identity WHERE did = 'did:web:mod.example'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        let states: Vec<String> = sqlx::query_scalar(
            "SELECT k.state FROM labeler_key k JOIN labeler_identity i ON i.id = k.identity_id
             WHERE i.did = 'did:web:mod.example' ORDER BY k.n",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        (uuid, can, states)
    }

    /// Primary imported with `key_dir` unset: it gets its sidecars at the
    /// first start after `key_dir` is set.
    #[crate::testing::cairn_test]
    async fn a_primary_imported_without_key_dir_gets_its_sidecars_once_it_is_set(
        pool: sqlx::PgPool,
    ) {
        use crate::model::labeler::keys::KeyDir;
        db::indexes::build(&pool).await.unwrap();
        let (_addr, stop_tx, task) = start(&pool, "").await.unwrap();
        stop(stop_tx, task).await;
        let dir = crate::testing::key_dir();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let (_addr, stop_tx, task) = start(&pool, &key_dir_toml(&dir)).await.unwrap();
        stop(stop_tx, task).await;
        let d = KeyDir::open(Some(&dir));
        let rows: Vec<(String, String, String)> =
            sqlx::query_as("SELECT uuid::text, did, host FROM labeler_identity ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows.len(), 2);
        for (uuid, did, host) in rows {
            let s = d.read_sidecar(&uuid).unwrap().expect("its sidecar");
            assert_eq!((s.did, s.host), (did, host));
            assert!(s.keys.is_empty(), "the TOML key is never listed");
        }
    }

    /// A pre-migration database restored
    /// after the primary's rotation, with the TOML key removed: the import
    /// reuses the sidecar's uuid and writes no key row, serve starts (twice)
    /// with the primary unable to sign, never exiting, and `cairn admin key
    /// adopt` fixes it; the served document then names the adopted key.
    #[crate::testing::cairn_test]
    async fn a_pre_migration_restore_without_the_toml_key_starts_unable_to_sign(
        pool: sqlx::PgPool,
    ) {
        use crate::model::labeler::keys::{KeyDir, Sidecar, SidecarKey};
        db::indexes::build(&pool).await.unwrap();
        let dir = crate::testing::key_dir();
        let uuid = "6f1c2d3e-4a5b-4c6d-8e7f-9a0b1c2d3e4f";
        let file = format!("{uuid}-1.key");
        let rotated = SigningKey::generate();
        rotated.write_new(&dir.join(&file)).unwrap();
        KeyDir::open(Some(&dir))
            .write_sidecar(&Sidecar {
                uuid: uuid.into(),
                did: "did:web:mod.example".into(),
                host: "mod.example".into(),
                keys: vec![SidecarKey {
                    n: 1,
                    file: file.clone(),
                    public_key: Some(rotated.did_key()),
                    state: "active".into(),
                }],
                forgotten: false,
            })
            .unwrap();
        let keys = StartKeys::new(TomlKeys {
            public: Err(KeyFileError::NotConfigured {
                setting: "[service] signing_key_path",
            }),
            kryphocron: Ok(Arc::new(SigningKey::from_bytes([0x43; 32]))),
        });
        let extra = key_dir_toml(&dir);
        for start_n in 0..2 {
            let (addr, stop_tx, task) = start_with(&pool, &extra, keys.clone())
                .await
                .unwrap_or_else(|code| panic!("start {start_n} exited {code:?}"));
            let (got, can, states) = public_identity(&pool).await;
            assert_eq!(got, uuid, "the sidecar's uuid");
            assert!(!can, "unable to sign");
            assert!(states.is_empty(), "no key row");
            // Everything else is served.
            let resp = reqwest::Client::new()
                .get(format!("http://{addr}/metrics"))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            stop(stop_tx, task).await;
        }
        let url = db_url(&pool).await;
        let loaded = config_with(&url, "/k", &extra);
        let code = crate::cli::key::run_loaded(
            &loaded,
            crate::cli::key::KeyCommand::Adopt {
                did: "did:web:mod.example".into(),
                file: file.clone(),
                yes: false,
            },
        )
        .await;
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "the sidecar says active: no prompt"
        );
        let (addr, stop_tx, task) = start_with(&pool, &extra, keys).await.unwrap();
        let (_, can, states) = public_identity(&pool).await;
        assert!(can, "it signs once adopted");
        assert_eq!(states, ["active"]);
        let doc: serde_json::Value =
            serde_json::from_slice(&did_json(addr, "mod.example").await).unwrap();
        let label = doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == "did:web:mod.example#atproto_label")
            .unwrap();
        assert_eq!(label["publicKeyMultibase"], rotated.public_multibase());
        stop(stop_tx, task).await;
    }

    /// A further identity whose key file is
    /// swapped while serving is unable to sign, and serve keeps serving.
    #[crate::testing::cairn_test]
    async fn a_swapped_key_file_never_stops_serve(pool: sqlx::PgPool) {
        use crate::model::labeler::registry::Kind;
        use crate::testing::labelers::{NewIdentity, insert_labeler};
        db::indexes::build(&pool).await.unwrap();
        let dir = crate::testing::key_dir();
        let (addr, stop_tx, task) = start(&pool, &key_dir_toml(&dir)).await.unwrap();
        let k2 = SigningKey::generate();
        let id = insert_labeler(
            &pool,
            "eu",
            Kind::Moderation,
            NewIdentity {
                did: "did:web:eu.mod.example",
                origin: "https://eu.mod.example",
                key: Some(&k2),
            },
            None,
        )
        .await;
        let uuid: String = sqlx::query_scalar(
            "SELECT uuid::text FROM labeler_identity WHERE did = 'did:web:eu.mod.example'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let path = dir.join(format!("{uuid}-1.key"));
        let wait_for = |want: bool| {
            let pool = pool.clone();
            async move {
                sqlx::query("SELECT pg_notify('cairn_labeler_config', $1)")
                    .bind(id.to_string())
                    .execute(&pool)
                    .await
                    .unwrap();
                for _ in 0..200 {
                    let can: bool = sqlx::query_scalar(
                        "SELECT can_sign FROM labeler_identity
                         WHERE did = 'did:web:eu.mod.example'",
                    )
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                    if can == want {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                false
            }
        };
        // Its file, then a swapped one (another key).
        k2.write_new(&path).unwrap();
        assert!(wait_for(true).await, "its own key signs");
        std::fs::remove_file(&path).unwrap();
        SigningKey::generate().write_new(&path).unwrap();
        assert!(wait_for(false).await, "the swapped file: unable to sign");
        assert!(listening(addr).await, "serve keeps serving");
        assert!(!did_json(addr, "eu.mod.example").await.is_empty());
        let (_, can, _) = public_identity(&pool).await;
        assert!(can, "the primary still signs");
        stop(stop_tx, task).await;
    }

    #[test]
    fn the_start_is_refused_unless_the_key_file_is_0600_and_ours() {
        use std::os::unix::fs::PermissionsExt;
        let good = crate::testing::key_file();
        let loaded = config_with("postgres://u@h/d", good.to_str().unwrap(), "");
        let key = load_signing_key(&loaded).expect("a 0600 key file loads");
        assert_eq!(
            key.did_key(),
            "did:key:zQ3shwPCvpBTKrDwtwYtJfrBD1nCBHbwwp4PRtyhDGA98s3oN"
        );

        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load_signing_key(&loaded).unwrap_err(), ExitCode::from(78));

        let missing = config_with("postgres://u@h/d", "/nonexistent/label.key", "");
        assert_eq!(load_signing_key(&missing).unwrap_err(), ExitCode::from(78));
    }

    /// Port 0: the kernel picks a free port at bind time, and `serve_with`
    /// reports it, so no other test can take the port in between.
    fn any_port() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    async fn listening(addr: SocketAddr) -> bool {
        tokio::net::TcpStream::connect(addr).await.is_ok()
    }

    async fn holder_pid(pool: &sqlx::PgPool) -> Option<i32> {
        sqlx::query_scalar(
            // pg_locks is cluster-wide; other tests' databases hold their own
            // instance locks.
            "SELECT pid FROM pg_locks
             WHERE locktype = 'advisory' AND granted AND classid = $1::oid
               AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
        )
        .bind(i64::from(INSTANCE_CLASS))
        .fetch_optional(pool)
        .await
        .unwrap()
    }

    #[crate::testing::cairn_test]
    async fn waits_for_the_lock_before_binding_then_serves_and_stops(pool: sqlx::PgPool) {
        db::indexes::build(&pool).await.unwrap();
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        let loaded =
            crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
        let other = InstanceLock::acquire(&url, Duration::from_millis(100)).await;

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (bound_tx, mut bound_rx) = tokio::sync::oneshot::channel();
        let (_rec, metrics) = Metrics::unregistered();
        let task = tokio::spawn(async move {
            serve_with(
                &loaded,
                test_labelers(),
                any_port(),
                Some(bound_tx),
                metrics,
                fakes(),
                async {
                    let _ = stop_rx.await;
                },
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(1500)).await;
        // The address is reported the moment the listener exists, so no
        // report means no listener; nothing else can answer for it.
        assert_eq!(
            bound_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty),
            "nothing is bound while another holds the lock"
        );
        assert!(!task.is_finished(), "it waits, it does not exit");

        other.release().await;
        // The wait loop retries every `instance::RETRY` (5 s), so the lock
        // alone can take that long after the release, before the pool, the
        // labeler-DID check and the scope startup read run. The bound is
        // generous: the test asserts the order (nothing bound while the
        // lock is held, bound after), not the speed under a loaded suite.
        let addr = tokio::time::timeout(instance::RETRY * 12, bound_rx)
            .await
            .expect("bound within 60 s of the lock's release")
            .expect("serves once the lock is free");
        assert!(listening(addr).await, "serves once the lock is free");
        let resp = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);

        stop_tx.send(()).unwrap();
        let code = tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("stopped within 30 s of the stop signal")
            .unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let mut released = false;
        for _ in 0..300 {
            if holder_pid(&pool).await.is_none() {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(released, "the lock is released on stop");
    }

    #[crate::testing::cairn_test]
    async fn a_killed_lock_backend_exits_70_within_10_s(pool: sqlx::PgPool) {
        db::indexes::build(&pool).await.unwrap();
        let url = db_url(&pool).await;
        let oauth = crate::testing::key_file();
        let loaded =
            crate::testing::config_with_oauth(&url, "/k", oauth.to_str().unwrap(), NO_RELAYS);
        let (_rec, metrics) = Metrics::unregistered();
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            serve_with(
                &loaded,
                test_labelers(),
                any_port(),
                Some(bound_tx),
                metrics,
                fakes(),
                std::future::pending(),
            )
            .await
        });
        let addr = tokio::time::timeout(Duration::from_secs(5), bound_rx)
            .await
            .expect("binds")
            .expect("binds");
        assert!(listening(addr).await, "serves");
        let pid = holder_pid(&pool).await;
        let pid = pid.expect("serve took the lock");
        let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(pid)
            .fetch_one(&pool)
            .await
            .unwrap();
        let code = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("exits within 10 s")
            .unwrap();
        assert_eq!(code, ExitCode::from(70));
    }
}
