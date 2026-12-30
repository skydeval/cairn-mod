//! First-run setup: `cairn serve` with no configuration, on an empty
//! database, serves a setup wizard instead of exiting.
//!
//! - **When.** Only when `CAIRN_SETUP_DIR` names a folder (the image sets
//!   it), no configuration file exists at `--config` or in that folder, and
//!   the database has no member. A configuration file bypasses all of it. A
//!   database that already has members and no configuration is refused
//!   (exit 78): the wizard never runs over an existing owner.
//! - **The domain.** `CAIRN_DOMAIN` is the instance's public host. The
//!   wizard is served only for that host and only over HTTPS (the proxy's
//!   `X-Forwarded-Proto`). An unset or placeholder domain is exit 78.
//! - **The setup key.** 32 random bytes as hex, printed to standard output
//!   at each start in setup mode; only its SHA-256 is kept, in memory. It is
//!   compared in constant time, [`MAX_FAILURES`] wrong keys in
//!   [`FAILURE_WINDOW`] lock the form, and a right key gives a
//!   [`SESSION_TTL`] cookie (`HttpOnly`, `Secure`, `SameSite=Strict`). Every
//!   later step needs that cookie; a form post from another origin is
//!   refused. Finishing ends the key and the session.
//! - **What is served.** The wizard under `/setup`, the stylesheet and
//!   fonts, and a redirect from `/` and `/ui/login`. Every other route
//!   answers 503.
//! - **Finishing** writes the three key files and the configuration into the
//!   setup folder (the configuration under a temporary name), runs the
//!   migrations with the owner, then renames the configuration into place.
//!   `cairn serve` carries on from there in the same process as a normal
//!   start. A start that finds the temporary configuration and a database
//!   with members completes the rename.
//! - **Moving from Ozone** (the `ozone` module): the first step asks whether an
//!   existing Ozone install is imported. Ticked, the wizard asks where it
//!   is, shows what it found, skips the steps the import's configuration
//!   answers (name, client, relays), runs the importer's dry run from the
//!   review page and, on the operator's confirm, the import itself as the
//!   finish: the importer writes the keys and the configuration (under the
//!   temporary name, renamed once it committed), migrates and names the
//!   owner.
//!
//! Nothing secret is rendered or logged except the setup key itself.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use askama::Template;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use sha2::{Digest, Sha256};

use crate::config;
use crate::error::exit;
use crate::import::generate::{LABEL_KEY, OAUTH_KEY, TWIN_KEY, quote};

/// The environment variable naming the folder setup writes into.
pub const SETUP_DIR_ENV: &str = "CAIRN_SETUP_DIR";
/// The environment variable holding the instance's public host.
pub const DOMAIN_ENV: &str = "CAIRN_DOMAIN";
/// The environment variable naming the key directory (`[labelers] key_dir`).
pub const KEY_DIR_ENV: &str = "CAIRN_KEY_DIR";
/// The domain the shipped compose file carries until it is edited.
pub const PLACEHOLDER_DOMAIN: &str = "cairn.example.com";
/// The configuration file's name in the setup folder.
pub const CONFIG_FILE: &str = "cairn.toml";
/// Its name until the owner is on the roster.
pub const PENDING_FILE: &str = "cairn.toml.new";
/// Wrong keys allowed within [`FAILURE_WINDOW`].
pub const MAX_FAILURES: usize = 5;
/// The window wrong keys are counted over.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// How long a setup session lasts.
pub const SESSION_TTL: Duration = Duration::from_secs(30 * 60);

mod ozone;
use ozone::{Job, OzoneSource};

const COOKIE: &str = "cairn_setup";
/// How long a finished import's setup waits for its page to be read
/// before cairn starts anyway.
const SHOW_REPORT_FOR: Duration = Duration::from_secs(120);
const STEPS: [&str; 11] = [
    "ozone",
    "source",
    "found",
    "owner",
    "name",
    "cloudflare",
    "twin",
    "prism",
    "client",
    "relays",
    "review",
];

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The configuration file a command reads: `given` when it exists, else the
/// one setup wrote into `setup_dir`, else `given`.
fn resolve(given: &Path, setup_dir: Option<&Path>) -> PathBuf {
    if given.exists() {
        return given.to_owned();
    }
    match setup_dir.map(|d| d.join(CONFIG_FILE)) {
        Some(written) if written.exists() => written,
        _ => given.to_owned(),
    }
}

/// [`resolve`] with `CAIRN_SETUP_DIR`: every command reads the
/// configuration setup wrote when `--config` names no file.
pub(crate) fn config_path(given: &Path) -> PathBuf {
    resolve(given, env_path(SETUP_DIR_ENV).as_deref())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Whether two digests are equal, in constant time.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_hex() -> String {
    hex::encode(proto_blue::crypto::random_bytes(32))
}

/// A usable domain: a DNS name, not the placeholder.
fn domain_ok(domain: &str) -> bool {
    domain != PLACEHOLDER_DOMAIN
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// What the wizard has been told.
#[derive(Debug, Clone, Default)]
struct Answers {
    /// The owner as typed (a handle or a DID).
    owner_input: String,
    /// The owner's DID.
    owner_did: String,
    /// The owner's handle, when one was typed.
    owner_handle: Option<String>,
    /// The service name; empty is the default.
    name: String,
    /// The site is behind Cloudflare's proxy.
    cloudflare: bool,
    /// The twin's host; empty is the default.
    twin: String,
    /// prism's DID; empty is none.
    prism_did: String,
    /// prism's address; empty is none.
    prism_url: String,
    /// The client; empty is none.
    client: String,
    /// The relays: `None` the defaults, empty none.
    relays: Option<Vec<String>>,
    /// An existing Ozone install is imported.
    importing: bool,
    /// Where it is, once found.
    ozone: Option<OzoneSource>,
}

/// The steps the import's configuration answers.
const IMPORT_SKIPS: [(&str, &str); 3] = [
    ("name", "Service name"),
    ("client", "Client"),
    ("relays", "Relays"),
];

impl Answers {
    /// Whether `step` is asked.
    fn asks(&self, step: &str) -> bool {
        match step {
            "source" | "found" => self.importing,
            s if IMPORT_SKIPS.iter().any(|(k, _)| *k == s) => !self.importing,
            _ => true,
        }
    }

    /// The first step asked at or after `idx`.
    fn from(&self, idx: usize) -> usize {
        (idx..STEPS.len())
            .find(|i| self.asks(STEPS[*i]))
            .unwrap_or(STEPS.len() - 1)
    }

    /// The step asked before `idx`.
    fn before(&self, idx: usize) -> Option<usize> {
        (0..idx).rev().find(|i| self.asks(STEPS[*i]))
    }

    /// `idx`'s number among the steps asked, and how many are.
    fn numbering(&self, idx: usize) -> (usize, usize) {
        let asked = |r: std::ops::Range<usize>| r.filter(|i| self.asks(STEPS[*i])).count();
        (asked(0..idx) + 1, asked(0..STEPS.len()))
    }
}

#[derive(Default)]
struct Inner {
    session: Option<([u8; 32], Instant)>,
    failures: VecDeque<Instant>,
    answers: Answers,
    /// The first step not yet answered.
    at: usize,
    busy: bool,
    finished: bool,
    /// A request arrived through Cloudflare's proxy.
    seen_cloudflare: bool,
    /// The import's dry run or run.
    job: Job,
}

/// One start's setup mode.
pub(crate) struct Setup {
    domain: String,
    dir: PathBuf,
    key_dir: Option<PathBuf>,
    proxy_dir: Option<PathBuf>,
    db_url: String,
    key_hash: [u8; 32],
    inner: Mutex<Inner>,
    done: tokio::sync::Notify,
    /// A test's importer: what each run answers, in place of a run.
    #[cfg(test)]
    fake_import: Mutex<Option<Result<Vec<String>, Vec<String>>>>,
}

impl Setup {
    /// Setup mode for `domain`, writing into `dir`, with a new setup key
    /// (returned; only its hash is kept).
    fn new(
        domain: &str,
        dir: &Path,
        key_dir: Option<PathBuf>,
        proxy_dir: Option<PathBuf>,
        db_url: &str,
    ) -> (Arc<Self>, String) {
        let key = random_hex();
        let setup = Self {
            domain: domain.to_owned(),
            dir: dir.to_owned(),
            key_dir,
            proxy_dir,
            db_url: db_url.to_owned(),
            key_hash: sha256(key.as_bytes()),
            inner: Mutex::new(Inner::default()),
            done: tokio::sync::Notify::new(),
            #[cfg(test)]
            fake_import: Mutex::new(None),
        };
        (Arc::new(setup), key)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn finished(&self) -> bool {
        self.lock().finished
    }

    fn default_twin(&self) -> String {
        format!("{}{}", config::TWIN_HOST_PREFIX, self.domain)
    }

    fn env(&self) -> impl Fn(&str) -> Option<String> + '_ {
        move |name| (name == config::DEFAULT_DATABASE_URL_ENV).then(|| self.db_url.clone())
    }

    /// The configuration file for `a`.
    fn config_text(&self, a: &Answers) -> String {
        let file = |name: &str| quote(&self.dir.join(name).to_string_lossy());
        let twin = if a.twin.is_empty() {
            self.default_twin()
        } else {
            a.twin.clone()
        };
        let mut s = String::from(
            "# Written by cairn's first-run setup. docs/running.md (Configuration)\n# describes every key.\n\n[service]\n",
        );
        s += &format!("did = {}\n", quote(&format!("did:web:{}", self.domain)));
        s += &format!(
            "public_url = {}\n",
            quote(&format!("https://{}", self.domain))
        );
        s += &format!("signing_key_path = {}\n", file(LABEL_KEY));
        if !a.client.is_empty() {
            s += &format!("horizon_url = {}\n", quote(&a.client));
        }
        s += "\n# The kryphocron twin. Its DID and host cannot change once cairn has run.\n[kryphocron_labeler]\n";
        s += &format!("did = {}\n", quote(&format!("did:web:{twin}")));
        s += &format!("public_url = {}\n", quote(&format!("https://{twin}")));
        s += &format!("signing_key_path = {}\n", file(TWIN_KEY));
        if let Some(dir) = &self.key_dir {
            s += &format!(
                "\n[labelers]\nkey_dir = {}\n",
                quote(&dir.to_string_lossy())
            );
        }
        if !a.prism_did.is_empty() {
            s += &format!("\n[prism]\ndid = {}\n", quote(&a.prism_did));
            if !a.prism_url.is_empty() {
                s += &format!("url = {}\n", quote(&a.prism_url));
            }
        }
        s += &format!("\n[ui]\noauth_key_path = {}\n", file(OAUTH_KEY));
        if !a.name.is_empty() {
            s += &format!("oauth_client_name = {}\n", quote(&a.name));
        }
        if let Some(relays) = &a.relays {
            let urls: Vec<String> = relays.iter().map(|r| quote(r)).collect();
            s += &format!("\n[relays]\nurls = [{}]\n", urls.join(", "));
        }
        s
    }

    /// Whether `a` makes a configuration cairn loads with nothing set
    /// aside.
    fn check(&self, a: &Answers) -> Result<(), String> {
        let loaded = config::load(&self.config_text(a), &self.env()).map_err(|e| e.to_string())?;
        match loaded.set_aside.first() {
            Some(item) => Err(format!("{}: {}", item.key, item.problem)),
            None => Ok(()),
        }
    }
}

/// Why setup mode did not hand over to a normal start.
enum Admit {
    /// Serve the wizard.
    Wizard,
    /// An interrupted finish was completed: start normally.
    Configured,
}

/// What `dir` and the database say: serve the wizard, start normally, or
/// refuse (the database has members and there is no configuration).
async fn admit(db_url: &str, dir: &Path) -> Result<Admit, ExitCode> {
    let pool = crate::db::connect(db_url).await.map_err(|e| {
        let what = crate::db::describe_connect_error(&e);
        tracing::error!(event = "database_unreachable", error = %what);
        eprintln!("cairn serve: cannot connect to the database: {what}");
        ExitCode::from(exit::DATABASE)
    })?;
    let empty = super::database_empty(&pool).await;
    pool.close().await;
    let empty = empty.map_err(|e| {
        eprintln!("cairn serve: {}", crate::db::describe_connect_error(&e));
        ExitCode::from(exit::DATABASE)
    })?;
    let pending = dir.join(PENDING_FILE);
    if empty {
        // A finish that never reached the roster: start over.
        let _ = std::fs::remove_file(&pending);
        return Ok(Admit::Wizard);
    }
    if pending.exists() && std::fs::rename(&pending, dir.join(CONFIG_FILE)).is_ok() {
        tracing::info!(event = "setup_resumed");
        return Ok(Admit::Configured);
    }
    tracing::error!(event = "setup_refused_database_in_use");
    eprintln!(
        "cairn serve: there is no configuration file, and the database already has members; setup runs only on an empty database. Put this instance's cairn.toml back"
    );
    Err(ExitCode::from(exit::CONFIG))
}

/// Before `cairn serve` loads its configuration: the file to load, after
/// running setup mode when there is none. `Err` is the exit code of a start
/// that ends here (a refusal, or a stop while the wizard was served).
pub(crate) fn before_serve(given: &Path, listen: SocketAddr) -> Result<PathBuf, ExitCode> {
    let setup_dir = env_path(SETUP_DIR_ENV);
    let resolved = resolve(given, setup_dir.as_deref());
    let Some(dir) = setup_dir.filter(|_| !resolved.exists()) else {
        return Ok(resolved);
    };
    let domain = std::env::var(DOMAIN_ENV)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !domain_ok(&domain) {
        tracing::error!(event = "setup_needs_domain");
        eprintln!(
            "cairn serve: there is no configuration yet, and setup needs this instance's domain. Set it in docker-compose.yml (the value marked at the top, in place of {PLACEHOLDER_DOMAIN}), then run docker compose up -d again"
        );
        return Err(ExitCode::from(exit::CONFIG));
    }
    let Some(db_url) = std::env::var(config::DEFAULT_DATABASE_URL_ENV)
        .ok()
        .filter(|v| !v.is_empty())
    else {
        eprintln!(
            "cairn serve: setup needs the database URL in {}",
            config::DEFAULT_DATABASE_URL_ENV
        );
        return Err(ExitCode::from(exit::CONFIG));
    };
    let written = dir.join(CONFIG_FILE);
    super::runtime().block_on(async {
        match admit(&db_url, &dir).await? {
            Admit::Configured => return Ok(()),
            Admit::Wizard => {}
        }
        let (setup, key) = Setup::new(
            &domain,
            &dir,
            env_path(KEY_DIR_ENV),
            crate::proxy::dir(),
            &db_url,
        );
        let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| {
            eprintln!("cairn serve: cannot listen on {listen}: {e}");
            ExitCode::from(super::serve::STARTUP_FAILED)
        })?;
        tracing::info!(event = "setup_mode", domain = %domain);
        println!(
            "cairn setup: this cairn is not set up yet. Open https://{domain}/setup and enter this setup key:\n\n    {key}\n"
        );
        let stop = {
            let setup = setup.clone();
            async move {
                tokio::select! {
                    () = super::serve::shutdown_signal() => {}
                    () = setup.done.notified() => {}
                }
            }
        };
        if let Err(e) = axum::serve(listener, router(setup.clone()))
            .with_graceful_shutdown(stop)
            .await
        {
            eprintln!("cairn serve: {e}");
            return Err(ExitCode::from(super::serve::STARTUP_FAILED));
        }
        if setup.finished() {
            tracing::info!(event = "setup_finished");
            Ok(())
        } else {
            Err(ExitCode::SUCCESS)
        }
    })?;
    Ok(written)
}

/// Setup mode's routes.
fn router(setup: Arc<Setup>) -> Router {
    Router::new()
        .route("/setup", get(page))
        .route("/setup/key", post(post_key))
        .route("/setup/step", post(post_step))
        .route("/setup/finish", post(post_finish))
        .route("/setup/check", post(post_check))
        .route("/", get(|| async { Redirect::to("/setup") }))
        .route("/ui/login", get(|| async { Redirect::to("/setup") }))
        .route(crate::ui::assets::css_href(), get(crate::ui::assets::css))
        .route("/ui/static/fonts/{name}", get(crate::ui::assets::font))
        .fallback(|| async { (StatusCode::SERVICE_UNAVAILABLE, "cairn is not set up yet\n") })
        .with_state(setup)
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTemplate<'a> {
    stage: &'a str,
    error: &'a str,
    domain: &'a str,
    n: usize,
    total: usize,
    v1: String,
    v2: String,
    checked: bool,
    v3: String,
    hint: String,
    summary: Vec<(&'static str, String)>,
    back: Option<usize>,
    /// Moving from Ozone.
    importing: bool,
    /// The import run's state ([`Job::stage`]).
    job: &'static str,
    /// Its report or refusal.
    lines: Vec<String>,
    /// The page reloads itself (a run is going).
    refresh: bool,
}

fn html(status: StatusCode, t: &SetupTemplate<'_>) -> Response {
    let Ok(body) = t.render() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut r = (status, Html(body)).into_response();
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

fn text_of<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// The wizard is served for the domain over HTTPS only.
#[allow(clippy::result_large_err)]
fn guard(setup: &Setup, headers: &HeaderMap) -> Result<(), Response> {
    let host = text_of(headers, "host").unwrap_or_default();
    let host = host.rsplit_once(':').map_or(host, |(h, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    if host.eq_ignore_ascii_case(&setup.domain)
        && text_of(headers, "x-forwarded-proto") == Some("https")
    {
        Ok(())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            format!(
                "cairn's setup is served only at https://{}/setup\n",
                setup.domain
            ),
        )
            .into_response())
    }
}

/// A form post from this site: `Origin`, when sent, is the domain's; else
/// `Sec-Fetch-Site`, when sent, is `same-origin`.
fn same_origin(setup: &Setup, headers: &HeaderMap) -> bool {
    match text_of(headers, "origin") {
        Some(origin) => origin.eq_ignore_ascii_case(&format!("https://{}", setup.domain)),
        None => matches!(
            text_of(headers, "sec-fetch-site"),
            None | Some("same-origin")
        ),
    }
}

fn cross_origin() -> Response {
    (
        StatusCode::FORBIDDEN,
        "this form is posted from the setup page only\n",
    )
        .into_response()
}

/// Whether the request came through Cloudflare's proxy: it carries `CF-Ray`
/// and the proxy in front of cairn saw it arrive from a Cloudflare address.
fn through_cloudflare(headers: &HeaderMap) -> bool {
    headers.contains_key("cf-ray")
        && text_of(headers, "x-forwarded-for")
            .and_then(|v| v.rsplit(',').next())
            .and_then(|ip| ip.trim().parse().ok())
            .is_some_and(crate::proxy::is_cloudflare)
}

fn session_ok(inner: &Inner, headers: &HeaderMap) -> bool {
    let Some((hash, since)) = &inner.session else {
        return false;
    };
    if since.elapsed() > SESSION_TTL {
        return false;
    }
    text_of(headers, "cookie")
        .into_iter()
        .flat_map(|c| c.split(';'))
        .filter_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
        .any(|token| same(&sha256(token.as_bytes()), hash))
}

impl Setup {
    fn blank<'a>(&'a self, stage: &'a str, error: &'a str) -> SetupTemplate<'a> {
        SetupTemplate {
            stage,
            error,
            domain: &self.domain,
            n: 0,
            total: STEPS.len(),
            v1: String::new(),
            v2: String::new(),
            checked: false,
            v3: String::new(),
            hint: String::new(),
            summary: Vec::new(),
            back: None,
            importing: false,
            job: "idle",
            lines: Vec::new(),
            refresh: false,
        }
    }

    /// Step `idx` (or the first asked after it) with `a`'s values.
    fn step(
        &self,
        idx: usize,
        a: &Answers,
        seen_cloudflare: bool,
        job: &Job,
        error: &str,
    ) -> Response {
        let idx = a.from(idx.min(STEPS.len() - 1));
        let mut t = self.blank(STEPS[idx], error);
        (t.n, t.total) = a.numbering(idx);
        t.back = a.before(idx);
        t.importing = a.importing;
        match STEPS[idx] {
            "ozone" => t.checked = a.importing,
            "source" => {
                let src = a.ozone.clone().unwrap_or_default();
                t.v1 = if src.path_input.is_empty() {
                    ozone::MOUNT.to_owned()
                } else {
                    src.path_input
                };
                t.v2 = src.db_input;
                t.v3 = src.rebase_input;
            }
            "found" => {
                t.summary = a
                    .ozone
                    .as_ref()
                    .map(|s| s.found.clone())
                    .unwrap_or_default();
            }
            "owner" => t.v1 = a.owner_input.clone(),
            "name" => {
                t.v1 = if a.name.is_empty() {
                    "cairn".to_owned()
                } else {
                    a.name.clone()
                };
            }
            "cloudflare" => {
                t.checked = a.cloudflare || seen_cloudflare;
                if seen_cloudflare {
                    t.hint = "This page reached cairn through Cloudflare's proxy, so the box is ticked for you.".to_owned();
                }
            }
            "twin" => {
                t.v2 = self.default_twin();
                t.v1 = if a.twin.is_empty() {
                    self.default_twin()
                } else {
                    a.twin.clone()
                };
            }
            "prism" => {
                t.v1 = a.prism_did.clone();
                t.v2 = a.prism_url.clone();
            }
            "client" => t.v1 = a.client.clone(),
            "relays" => match &a.relays {
                Some(r) if r.is_empty() => t.checked = true,
                Some(r) => t.v1 = r.join("\n"),
                None => {
                    t.v1 = config::default_relay_urls()
                        .iter()
                        .map(|u| u.as_str().to_owned())
                        .collect::<Vec<_>>()
                        .join("\n");
                }
            },
            _ => {
                t.summary = self.summary(a);
                t.job = job.stage();
                t.lines = job.lines();
                t.refresh = job.running();
            }
        }
        let status = if error.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        html(status, &t)
    }

    fn summary(&self, a: &Answers) -> Vec<(&'static str, String)> {
        let or = |v: &str, none: &str| {
            if v.is_empty() {
                none.to_owned()
            } else {
                v.to_owned()
            }
        };
        if let Some(src) = a.ozone.as_ref().filter(|_| a.importing) {
            let mut out = vec![
                ("Address", format!("https://{}", self.domain)),
                (
                    "Moving from Ozone",
                    format!("the install at {}", src.env_path.display()),
                ),
                (
                    "Owner",
                    match &a.owner_handle {
                        Some(h) => format!("{h} ({})", a.owner_did),
                        None => a.owner_did.clone(),
                    },
                ),
                (
                    "Behind Cloudflare's proxy",
                    if a.cloudflare { "yes" } else { "no" }.to_owned(),
                ),
                ("Kryphocron twin host", or(&a.twin, &self.default_twin())),
                ("Prism", or(&a.prism_did, "none")),
            ];
            out.push((
                "From Ozone",
                "the service DID, the labeler's key, the team, the label definitions, and the services Ozone's env names".to_owned(),
            ));
            for (_, label) in IMPORT_SKIPS {
                out.push((
                    label,
                    "not asked: the imported configuration takes cairn's default; change it later under Configure or in cairn.toml".to_owned(),
                ));
            }
            return out;
        }
        vec![
            ("Address", format!("https://{}", self.domain)),
            (
                "Owner",
                match &a.owner_handle {
                    Some(h) => format!("{h} ({})", a.owner_did),
                    None => a.owner_did.clone(),
                },
            ),
            ("Service name", or(&a.name, "cairn")),
            (
                "Behind Cloudflare's proxy",
                if a.cloudflare { "yes" } else { "no" }.to_owned(),
            ),
            ("Kryphocron twin host", or(&a.twin, &self.default_twin())),
            ("Prism", or(&a.prism_did, "none")),
            ("Client", or(&a.client, "none")),
            (
                "Relays",
                match &a.relays {
                    None => "the defaults".to_owned(),
                    Some(r) if r.is_empty() => "none".to_owned(),
                    Some(r) => r.join(", "),
                },
            ),
        ]
    }
}

#[derive(serde::Deserialize)]
struct PageQuery {
    step: Option<usize>,
}

/// `GET /setup`: the key form, or the current step.
async fn page(
    State(setup): State<Arc<Setup>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> Response {
    if let Err(r) = guard(&setup, &headers) {
        return r;
    }
    let mut inner = setup.lock();
    if inner.finished {
        // A finished import's report, once, to the session that ran it;
        // then cairn starts.
        if matches!(
            inner.job,
            Job::Done {
                dry: false,
                ok: true,
                ..
            }
        ) && session_ok(&inner, &headers)
        {
            inner.session = None;
            let lines = inner.job.lines();
            let cloudflare = inner.answers.cloudflare;
            drop(inner);
            return done_page(&setup, cloudflare, lines);
        }
        return html(StatusCode::GONE, &setup.blank("closed", ""));
    }
    if through_cloudflare(&headers) {
        inner.seen_cloudflare = true;
    }
    if !session_ok(&inner, &headers) {
        return html(StatusCode::OK, &setup.blank("key", ""));
    }
    let idx = q.step.filter(|n| *n <= inner.at).unwrap_or(inner.at);
    setup.step(idx, &inner.answers, inner.seen_cloudflare, &inner.job, "")
}

/// The finish page: cairn is set up, and the listener closes once it is
/// sent.
fn done_page(setup: &Arc<Setup>, cloudflare: bool, lines: Vec<String>) -> Response {
    let closing = setup.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        closing.done.notify_one();
    });
    let mut t = setup.blank("done", "");
    t.lines = lines;
    if cloudflare {
        t.hint = "Cloudflare: set the SSL mode to Full (strict) with an origin certificate in config/proxy, or to Full without one.".to_owned();
    }
    let mut r = html(StatusCode::OK, &t);
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{COOKIE}=; Path=/setup; Max-Age=0; HttpOnly; Secure; SameSite=Strict"
    )) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

/// `POST /setup/key`: the setup key for a session cookie.
async fn post_key(
    State(setup): State<Arc<Setup>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if let Err(r) = guard(&setup, &headers) {
        return r;
    }
    if !same_origin(&setup, &headers) {
        return cross_origin();
    }
    let mut inner = setup.lock();
    if inner.finished {
        return html(StatusCode::GONE, &setup.blank("closed", ""));
    }
    while inner
        .failures
        .front()
        .is_some_and(|t| t.elapsed() > FAILURE_WINDOW)
    {
        inner.failures.pop_front();
    }
    if inner.failures.len() >= MAX_FAILURES {
        tracing::warn!(event = "setup_key_locked");
        let mut r = html(
            StatusCode::TOO_MANY_REQUESTS,
            &setup.blank("key", "Too many wrong keys. Wait a minute and try again."),
        );
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return r;
    }
    let typed = form.get("key").map_or("", |k| k.trim());
    if !same(&sha256(typed.as_bytes()), &setup.key_hash) {
        inner.failures.push_back(Instant::now());
        tracing::warn!(event = "setup_key_refused");
        return html(
            StatusCode::FORBIDDEN,
            &setup.blank("key", "That is not the setup key."),
        );
    }
    let token = random_hex();
    inner.session = Some((sha256(token.as_bytes()), Instant::now()));
    drop(inner);
    tracing::info!(event = "setup_key_accepted");
    let mut r = Redirect::to("/setup").into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/setup; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
        SESSION_TTL.as_secs()
    )) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

/// The session's checks for a wizard post, and the answers so far.
#[allow(clippy::result_large_err)]
fn begin(setup: &Setup, headers: &HeaderMap) -> Result<(Answers, bool), Response> {
    guard(setup, headers)?;
    if !same_origin(setup, headers) {
        return Err(cross_origin());
    }
    let inner = setup.lock();
    if inner.finished {
        return Err(html(StatusCode::GONE, &setup.blank("closed", "")));
    }
    if !session_ok(&inner, headers) {
        return Err(Redirect::to("/setup").into_response());
    }
    Ok((inner.answers.clone(), inner.seen_cloudflare))
}

/// The owner typed as `input`: a DID as it is, a handle resolved both ways.
async fn owner_of(input: &str) -> Result<(String, Option<String>), String> {
    let (did, handle) = if input.starts_with("did:") {
        (input.to_owned(), None)
    } else {
        let account = super::account_of(input)
            .await
            .map_err(|e| format!("{input} is not a DID or a handle that resolves: {e}"))?;
        (account.did, account.handle)
    };
    if (did.starts_with("did:plc:") || did.starts_with("did:web:"))
        && config::Did::parse(&did).is_some()
    {
        Ok((did, handle))
    } else {
        Err(format!("{did} is not a did:plc: or did:web: DID"))
    }
}

/// `POST /setup/step`: one step's answer, or its skip.
async fn post_step(
    State(setup): State<Arc<Setup>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let (mut a, seen) = match begin(&setup, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let field = |k: &str| form.get(k).map_or("", |v| v.trim()).to_owned();
    let step = field("step");
    let Some(idx) = STEPS.iter().position(|s| *s == step && step != "review") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let skip = form.contains_key("skip");
    let (v1, v2, on) = (field("v1"), field("v2"), form.contains_key("on"));
    let was_importing = a.importing;
    let mut problem = None;
    match step.as_str() {
        "ozone" => a.importing = on,
        "source" => {
            // On a thread of its own: the reads' futures need not be `Send`.
            let (s, v3) = (setup.clone(), form.get("v3").cloned().unwrap_or_default());
            let (p, d) = (v1.clone(), v2.clone());
            let found = tokio::task::spawn_blocking(move || {
                tokio::runtime::Handle::current().block_on(s.probe(&p, &d, v3.trim()))
            })
            .await
            .unwrap_or_else(|_| {
                Err("cairn could not read the Ozone install; its log says why.".to_owned())
            });
            match found {
                Ok(src) => a.ozone = Some(src),
                Err(e) => {
                    let mut src = a.ozone.clone().unwrap_or_default();
                    src.path_input = v1.clone();
                    src.db_input = v2.clone();
                    src.rebase_input = field("v3");
                    a.ozone = Some(src);
                    problem = Some(e);
                }
            }
        }
        "found" => {
            if a.ozone.as_ref().is_none_or(|s| s.found.is_empty()) {
                problem = Some("Name the Ozone install first.".to_owned());
            }
        }
        "owner" => match owner_of(&v1).await {
            Ok((did, handle)) => {
                a.owner_did = did;
                a.owner_handle = handle;
            }
            Err(e) => problem = Some(e),
        },
        "name" => {
            if v1.is_empty() || v1.chars().count() > 80 || v1.chars().any(char::is_control) {
                problem = Some("A name of 1 to 80 characters.".to_owned());
            }
            a.name = if v1 == "cairn" {
                String::new()
            } else {
                v1.clone()
            };
        }
        "cloudflare" => a.cloudflare = on,
        "twin" => {
            let host = v1.to_ascii_lowercase();
            a.twin = if skip || host == setup.default_twin() {
                String::new()
            } else {
                host
            };
        }
        "prism" => {
            a.prism_did = if skip { String::new() } else { v1.clone() };
            a.prism_url = if skip { String::new() } else { v2.clone() };
            if !skip && v1.is_empty() && !v2.is_empty() {
                problem = Some("Prism's DID is needed with its address.".to_owned());
            }
            if a.importing && a.prism_did.is_empty() {
                problem = Some(
                    "The import needs prism's DID: the configuration it writes names the prism cairn runs beside."
                        .to_owned(),
                );
            }
        }
        "client" => {
            a.client = if skip {
                String::new()
            } else if v1.is_empty() || v1.contains("://") {
                v1.clone()
            } else {
                format!("https://{v1}")
            };
        }
        _ => {
            a.relays = if skip {
                None
            } else if on {
                Some(Vec::new())
            } else {
                Some(
                    v1.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect(),
                )
            };
            if a.relays.as_ref().is_some_and(Vec::is_empty) && !on {
                problem = Some("List a relay, tick the box, or skip.".to_owned());
            }
        }
    }
    if step == "owner" {
        a.owner_input = v1.clone();
    }
    let problem = problem.or_else(|| setup.check(&a).err());
    if let Some(problem) = problem {
        // The typed values are shown again; nothing is kept.
        let job = setup.lock().job.clone();
        return setup.step(idx, &a, seen, &job, &problem);
    }
    let mut inner = setup.lock();
    if inner.job.running() {
        return (
            StatusCode::CONFLICT,
            "the import is running; its page shows when it ends\n",
        )
            .into_response();
    }
    let next = a.from(idx + 1);
    // A changed answer makes an earlier check's report stale; a changed
    // choice of importing asks the steps between again.
    inner.job = Job::Idle;
    inner.at = if a.importing == was_importing {
        inner.at.max(next)
    } else {
        next
    };
    inner.answers = a;
    Redirect::to(&format!("/setup?step={next}")).into_response()
}

/// `POST /setup/check`: the import's dry run, in the background; the
/// review page shows it running, then its report.
async fn post_check(State(setup): State<Arc<Setup>>, headers: HeaderMap) -> Response {
    let (a, seen) = match begin(&setup, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    {
        let mut inner = setup.lock();
        if inner.job.running() || inner.busy {
            return (StatusCode::CONFLICT, "the import is already running\n").into_response();
        }
        if !a.importing || a.ozone.is_none() || a.owner_did.is_empty() {
            let job = inner.job.clone();
            drop(inner);
            return setup.step(
                STEPS.len() - 1,
                &a,
                seen,
                &job,
                "Name the Ozone install and the owner first.",
            );
        }
        inner.job = Job::Running { dry: true };
    }
    spawn_import(setup, a, true);
    Redirect::to(&format!("/setup?step={}", STEPS.len() - 1)).into_response()
}

/// Run the importer for `a` on a thread of its own, and keep its ending in
/// the job. A committed import finishes setup.
fn spawn_import(setup: Arc<Setup>, a: Answers, dry: bool) {
    tokio::task::spawn_blocking(move || {
        let result =
            tokio::runtime::Handle::current().block_on(async { setup.import(&a, dry).await });
        let result = match result {
            Ok(lines) if !dry => match finish_import(&setup, &a) {
                Ok(()) => Ok(lines),
                Err(e) => Err(lines.into_iter().chain([e]).collect()),
            },
            other => other,
        };
        let ok = result.is_ok();
        let lines = result.unwrap_or_else(|l| l);
        let mut inner = setup.lock();
        inner.job = Job::Done { dry, ok, lines };
        if ok && !dry {
            inner.finished = true;
            drop(inner);
            tracing::info!(event = "setup_import_committed");
            // Start anyway if the page is never read.
            let closing = setup.clone();
            tokio::runtime::Handle::current().spawn(async move {
                tokio::time::sleep(SHOW_REPORT_FOR).await;
                closing.done.notify_one();
            });
        }
    });
}

/// After a committed import: the proxy told about Cloudflare, and the
/// configuration the importer wrote put in place.
fn finish_import(setup: &Setup, a: &Answers) -> Result<(), String> {
    if let Some(dir) = &setup.proxy_dir
        && let Err(e) = crate::proxy::set_cloudflare(dir, a.cloudflare)
    {
        tracing::warn!(event = "setup_proxy_write_failed", error = %e.kind());
    }
    std::fs::rename(setup.dir.join(PENDING_FILE), setup.dir.join(CONFIG_FILE)).map_err(|e| {
        format!(
            "the import committed, and cairn could not put its configuration in place ({}); restart cairn, which completes it",
            e.kind()
        )
    })
}

/// Create `path` with mode 0600 holding `text`; an existing file is kept,
/// unless it is empty. The text is written beside it first and renamed, so a
/// write cut short (a full disk) leaves no file a retry would keep.
fn write_secret(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    match std::fs::metadata(path) {
        Ok(m) if m.len() > 0 => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    match std::fs::remove_file(&part) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&part)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&part, path)
}

/// Write the keys and the configuration, migrate with the owner, and put
/// the configuration in place.
async fn finish(setup: &Setup, a: &Answers) -> Result<(), String> {
    if a.owner_did.is_empty() {
        return Err("Name the owner first.".to_owned());
    }
    setup.check(a)?;
    let io = |what: &str, e: std::io::Error| {
        tracing::error!(event = "setup_write_failed", what, error = %e.kind());
        format!("cairn could not write {what}: {}", e.kind())
    };
    std::fs::create_dir_all(&setup.dir).map_err(|e| io("the setup folder", e))?;
    for name in [LABEL_KEY, TWIN_KEY] {
        let key = crate::auth::key::SigningKey::generate();
        write_secret(&setup.dir.join(name), &key.file_text()).map_err(|e| io(name, e))?;
    }
    let mut oauth = crate::ui::oauth::EcKey::generate().secret_hex();
    oauth.push('\n');
    write_secret(&setup.dir.join(OAUTH_KEY), &oauth).map_err(|e| io(OAUTH_KEY, e))?;
    let pending = setup.dir.join(PENDING_FILE);
    let _ = std::fs::remove_file(&pending);
    let text = setup.config_text(a);
    write_secret(&pending, &text).map_err(|e| io("the configuration", e))?;
    let loaded = config::load(&text, &setup.env()).map_err(|e| e.to_string())?;
    let owner = if a.owner_input.is_empty() {
        &a.owner_did
    } else {
        &a.owner_input
    };
    if super::migrate_loaded(&loaded, Some(owner)).await != ExitCode::SUCCESS {
        return Err(
            "cairn could not prepare the database; its log says why. Nothing was set up."
                .to_owned(),
        );
    }
    if let Some(dir) = &setup.proxy_dir
        && let Err(e) = crate::proxy::set_cloudflare(dir, a.cloudflare)
    {
        // Not fatal: Configure sets it again.
        tracing::warn!(event = "setup_proxy_write_failed", error = %e.kind());
    }
    std::fs::rename(&pending, setup.dir.join(CONFIG_FILE)).map_err(|e| io("the configuration", e))
}

/// `POST /setup/finish`.
async fn post_finish(State(setup): State<Arc<Setup>>, headers: HeaderMap) -> Response {
    let (a, seen) = match begin(&setup, &headers) {
        Ok(v) => v,
        Err(r) => return r,
    };
    {
        let mut inner = setup.lock();
        if inner.busy || inner.job.running() {
            return (StatusCode::CONFLICT, "setup is already finishing\n").into_response();
        }
        if a.importing {
            // The import is the finish, after a dry run that passed.
            if !inner.job.checked() {
                let job = inner.job.clone();
                drop(inner);
                return setup.step(
                    STEPS.len() - 1,
                    &a,
                    seen,
                    &job,
                    "Check the import first: its dry run must pass before the import runs.",
                );
            }
            inner.job = Job::Running { dry: false };
            drop(inner);
            spawn_import(setup, a, false);
            return Redirect::to(&format!("/setup?step={}", STEPS.len() - 1)).into_response();
        }
        inner.busy = true;
    }
    // The migration's future is not `Send`: it runs on a blocking thread.
    let result = {
        let (setup, a) = (setup.clone(), a.clone());
        tokio::task::spawn_blocking(move || {
            tokio::runtime::Handle::current().block_on(finish(&setup, &a))
        })
        .await
        .unwrap_or_else(|_| Err("cairn could not finish setup; its log says why.".to_owned()))
    };
    let mut inner = setup.lock();
    inner.busy = false;
    if let Err(problem) = result {
        let job = inner.job.clone();
        drop(inner);
        return setup.step(STEPS.len() - 1, &a, seen, &job, &problem);
    }
    inner.finished = true;
    inner.session = None;
    drop(inner);
    // The page is sent before the listener closes.
    done_page(&setup, a.cloudflare, Vec::new())
}

#[cfg(test)]
mod tests;
