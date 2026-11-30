//! The run's identity, key and configuration steps, end to end.
//!
//! 1. **[`prepare`]**, at the end of the run's first step, before any network read: a
//!    crashed run's marker has been acted on; an existing `--config` is
//!    loaded with cairn's loader (a refusal is `ImportConfigInvalid`) and
//!    its identities checked against the env; the env is checked and
//!    mapped (`generate::check`); the twin is taken or made; and every
//!    path the run would create is checked to be free.
//! 2. **[`complete`]**, the run's network reads: the DID document and the
//!    owner, then the generated config's full text, loaded with cairn's
//!    loader before anything is written.
//! 3. **[`Plan::write`]**, the file step: the key directory, then the files in
//!    order (key files, secret files, the config), under the files marker.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::env::EnvFile;
use super::files::{self, Created, Planned, Recovered, SECRET_MODE};
use super::generate::{self, EnvPlan};
use super::identity::{
    self, Document, Given, GivenBy, KryphocronTwin, KryphocronTwinKey, PublicKeyFile,
};
use super::item::Item;
use super::refusal::Refusal;
use super::run::Owner;
use crate::auth::key::SigningKey;
use crate::clients::did::DidResolver;
use crate::clients::handle::{Account, HandleResolver};
use crate::clients::pds::PdsHeaders;
use crate::config::{DEFAULT_DATABASE_URL_ENV, Did, Loaded, NormalizedUrl, UrlRules};
use crate::model::labeler::registry::DocMode;

/// What the command gives these steps.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// Ozone's env, with `--rebase` applied.
    pub env: EnvFile,
    /// `--config` (absolute): the file to write, or to read if it exists.
    pub config: PathBuf,
    /// `--config-dir` (absolute).
    pub config_dir: PathBuf,
    /// `--key-dir` (absolute).
    pub key_dir: PathBuf,
    /// `--owner`.
    pub owner: Owner,
    /// `--prism-did`.
    pub prism_did: Did,
    /// `--public-url`.
    pub public_url: Option<String>,
    /// `--kryphocron-host`.
    pub kryphocron_host: Option<String>,
    /// `--pds-url`.
    pub pds_url: Option<NormalizedUrl>,
    /// `--repo-key` (a `did:key`).
    pub repo_key: Option<String>,
    /// `--handle`, normalized.
    pub handle: Option<String>,
}

/// The resolvers the network reads use. `None` in [`complete`]: the
/// command's own (an existing config's `[dev]` honoured in a `stubs`
/// build).
#[derive(Debug, Clone)]
pub struct Net {
    /// DID documents.
    pub dids: DidResolver,
    /// Handles.
    pub handles: HandleResolver,
}

/// The config step's first part, done.
#[derive(Debug)]
pub struct Prepared {
    inputs: Inputs,
    plan: EnvPlan,
    existing: Option<Loaded>,
    public_key: Option<PublicKeyFile>,
    twin: KryphocronTwin,
    target_url: String,
    items: Vec<Item>,
}

impl Prepared {
    /// The kryphocron twin.
    pub fn twin(&self) -> &KryphocronTwin {
        &self.twin
    }

    /// The mapped env.
    pub fn env_plan(&self) -> &EnvPlan {
        &self.plan
    }
}

#[cfg(feature = "stubs")]
fn rules_of(loaded: Option<&Loaded>) -> (UrlRules<'_>, Option<&str>) {
    match loaded {
        Some(l) => (
            UrlRules::with_stub_origins(&l.config.dev.stub_origins),
            l.config.dev.plc_url.as_ref().map(NormalizedUrl::as_str),
        ),
        None => (UrlRules::default(), None),
    }
}

#[cfg(not(feature = "stubs"))]
fn rules_of(_: Option<&Loaded>) -> (UrlRules<'_>, Option<&str>) {
    (UrlRules::default(), None)
}

/// Every path a generated config's run creates, in order.
fn generated_paths(dir: &Path, config: &Path, plan: &EnvPlan) -> Vec<PathBuf> {
    let mut out = vec![
        dir.join(generate::LABEL_KEY),
        dir.join(generate::TWIN_KEY),
        dir.join(generate::OAUTH_KEY),
    ];
    out.extend(
        generate::secret_files(plan, dir)
            .into_iter()
            .map(|p| p.path),
    );
    out.push(config.to_owned());
    out
}

/// Step 1 (module docs). `recovered` is what the run did with a crashed
/// run's marker; in a dry run, its removable paths are planned as absent.
///
/// # Errors
///
/// Every refusal of the config step's first part and of the identities.
pub fn prepare(
    inputs: Inputs,
    target_url: &str,
    recovered: Option<&Recovered>,
    dry_run: bool,
) -> Result<Prepared, Refusal> {
    let absent: Vec<PathBuf> = match recovered {
        // The crashed run's marker goes with its files.
        Some(r) if dry_run => r
            .removed
            .iter()
            .cloned()
            .chain([inputs.config_dir.join(super::marker::MARKER_NAME)])
            .collect(),
        _ => Vec::new(),
    };
    let existing = if files::exists(&inputs.config, &absent) {
        let text = std::fs::read_to_string(&inputs.config).map_err(|e| {
            Refusal::ConfigInvalid(format!(
                "the config {} cannot be read: {}",
                inputs.config.display(),
                e.kind()
            ))
        })?;
        let url_env = crate::config::database_url_env(&text).map_err(|e| {
            Refusal::ConfigInvalid(format!("the config {}: {e}", inputs.config.display()))
        })?;
        Some(generate::verify(
            &text,
            &url_env,
            target_url,
            Some(&inputs.config),
        )?)
    } else {
        None
    };
    let (rules, stub_plc) = rules_of(existing.as_ref());
    let plan = generate::check(
        &inputs.env,
        generate::Context {
            public_url: inputs.public_url.as_deref(),
            rules,
            stub_plc,
        },
    )?;
    let mut items = Vec::new();
    let (public_key, twin) = match &existing {
        Some(loaded) => {
            items.extend(generate::not_in_config(&plan, &loaded.config));
            items.extend(generate::set_aside_items(loaded));
            crate::clients::pds::headers::load(&loaded.config.enforcement).map_err(|e| {
                Refusal::ConfigInvalid(format!(
                    "the config {}: {e}; cairn serve's start would refuse it",
                    inputs.config.display()
                ))
            })?;
            let public = identity::existing_public(
                loaded,
                &plan.service_did,
                &plan.public_url,
                &plan.key,
                &absent,
            )?;
            let twin = identity::existing_kryphocron_twin(
                loaded,
                &plan.key,
                inputs.kryphocron_host.as_deref(),
                &absent,
            )?;
            (Some(public), twin)
        }
        None => {
            let twin = identity::generated_kryphocron_twin(
                &plan.public_url,
                inputs.kryphocron_host.as_deref(),
                inputs.config_dir.join(generate::TWIN_KEY),
            )?;
            (None, twin)
        }
    };
    if let Some(r) = identity::kryphocron_twin_member_refusal(
        &twin.did,
        plan.team_dids.iter().map(|(v, d)| (*v, d.as_str())),
    ) {
        return Err(r);
    }
    // The paths the run creates must be free (a crashed run's own were
    // removed, or are planned as absent).
    let paths = match &public_key {
        None => {
            if !inputs.config_dir.is_dir() {
                return Err(Refusal::PathExists(format!(
                    "the config directory {} is not a directory",
                    inputs.config_dir.display()
                )));
            }
            generated_paths(&inputs.config_dir, &inputs.config, &plan)
        }
        Some(public) => {
            let mut p = Vec::new();
            if let PublicKeyFile::Write(path) = public {
                p.push(path.clone());
            }
            if matches!(twin.key, KryphocronTwinKey::Generated(_)) {
                p.push(twin.key_path.clone());
            }
            p
        }
    };
    let marker = inputs.config_dir.join(super::marker::MARKER_NAME);
    for path in paths.iter().chain(
        // The marker only when the run writes a file.
        (!paths.is_empty()).then_some(&marker),
    ) {
        if files::exists(path, &absent) {
            return Err(Refusal::PathExists(format!(
                "{} already exists, and the import never overwrites a file{}",
                path.display(),
                if recovered.is_some_and(|r| r.left.contains(path)) {
                    "; a crashed import listed it, and another file is there now"
                } else {
                    ""
                }
            )));
        }
    }
    if public_key.is_none() && files::exists(&inputs.key_dir, &[]) && !inputs.key_dir.is_dir() {
        return Err(Refusal::PathExists(format!(
            "--key-dir {} is not a directory",
            inputs.key_dir.display()
        )));
    }
    Ok(Prepared {
        inputs,
        plan,
        existing,
        public_key,
        twin,
        target_url: target_url.to_owned(),
        items,
    })
}

/// Everything the identity, key and config steps decided: what the data
/// transaction writes for labeler 1's identities and the owner, and the
/// files step 3 writes.
#[derive(Debug)]
pub struct Plan {
    /// The service DID.
    pub service_did: String,
    /// The public origin.
    pub public_url: NormalizedUrl,
    /// The public key (`OZONE_SIGNING_KEY_HEX`).
    pub key: Arc<SigningKey>,
    /// How the public identity's document is published.
    pub doc_mode: DocMode,
    /// The public identity's document and its values.
    pub document: Document,
    /// The twin.
    pub twin: KryphocronTwin,
    /// The owner.
    pub owner: Account,
    /// The configuration the first serve will load.
    pub config: Loaded,
    /// The generated config's text (none with an existing `--config`).
    pub config_text: Option<String>,
    /// The PDS target's headers, as the first serve will send them.
    pub pds_headers: PdsHeaders,
    /// The env's team DIDs, by variable.
    pub team_dids: Vec<(&'static str, String)>,
    /// The files step 3 writes, in order.
    pub files: Vec<Planned>,
    /// The key directory, created (mode `0700`) when absent.
    pub key_dir: Option<PathBuf>,
    /// The config directory.
    pub config_dir: PathBuf,
    /// The items.
    pub items: Vec<Item>,
}

fn oauth_key_text() -> zeroize::Zeroizing<String> {
    loop {
        let b = zeroize::Zeroizing::new(proto_blue::crypto::random_bytes(32));
        let Ok(bytes) = <[u8; 32]>::try_from(b.as_slice()) else {
            continue;
        };
        let bytes = zeroize::Zeroizing::new(bytes);
        if crate::ui::oauth::EcKey::from_bytes(&bytes).is_some() {
            let mut t = zeroize::Zeroizing::new(hex::encode(*bytes));
            t.push('\n');
            return t;
        }
    }
}

/// The headers of a generated config's PDS target, from the file text the
/// run writes.
fn generated_headers(plan: &EnvPlan) -> PdsHeaders {
    let (Some((url, _)), Some(text)) = (&plan.pds, &plan.pds_headers) else {
        return PdsHeaders::default();
    };
    match (
        url::Url::parse(url.as_str()),
        crate::clients::pds::headers::parse(text),
    ) {
        (Ok(u), Ok(h)) => PdsHeaders::new(vec![(u, h)]),
        _ => PdsHeaders::default(),
    }
}

/// Step 2 (module docs): the network reads and the config step's second part.
/// `version` and `snapshot_at` go in the generated file's header.
///
/// # Errors
///
/// The document's and the owner's refusals, and `ImportConfigInvalid` from
/// the loader over the generated text.
pub async fn complete(
    p: Prepared,
    net: Option<Net>,
    version: &str,
    snapshot_at: chrono::DateTime<chrono::Utc>,
) -> Result<Plan, Refusal> {
    let Prepared {
        inputs,
        plan,
        existing,
        public_key,
        twin,
        target_url,
        mut items,
    } = p;
    let net = net.unwrap_or_else(|| match &existing {
        Some(l) => {
            let http = crate::cli::serve::upstream_http(l);
            Net {
                dids: crate::cli::serve::upstream_resolver(l, http.clone()),
                handles: HandleResolver::new(http),
            }
        }
        None => {
            let http = crate::clients::http::HttpClient::new();
            Net {
                dids: DidResolver::new(http.clone()),
                handles: HandleResolver::new(http),
            }
        }
    });
    let mut given = Given {
        pds_url: inputs.pds_url.clone().map(|u| (u, GivenBy::Flag)),
        repo_key: inputs.repo_key.clone().map(|k| (k, GivenBy::Flag)),
        handle: inputs.handle.clone().map(|h| (h, GivenBy::Flag)),
    };
    if let Some(l) = &existing {
        if given.pds_url.is_none() {
            given.pds_url = l
                .config
                .service
                .pds_url
                .clone()
                .map(|u| (u, GivenBy::Config));
        }
        if given.repo_key.is_none() {
            given.repo_key = l
                .config
                .service
                .repo_key
                .clone()
                .map(|k| (k, GivenBy::Config));
        }
    }
    let document = identity::document(
        &net.dids,
        &plan.service_did,
        &plan.public_url,
        &plan.key,
        &given,
    )
    .await?;
    items.extend(document.items.iter().cloned());
    let owner = identity::owner(&inputs.owner, &twin.did, &net.handles, &net.dids).await?;
    let doc_mode = crate::model::labeler::import::doc_mode_of(&plan.service_did, &plan.public_url);

    let mut files = Vec::new();
    let (config, config_text, pds_headers, key_dir) = match existing {
        Some(loaded) => {
            if let Some(PublicKeyFile::Write(path)) = &public_key {
                files.push(Planned::new(
                    path.clone(),
                    SECRET_MODE,
                    plan.key.file_text().as_bytes(),
                ));
            }
            if let KryphocronTwinKey::Generated(k) = &twin.key {
                files.push(Planned::new(
                    twin.key_path.clone(),
                    SECRET_MODE,
                    k.file_text().as_bytes(),
                ));
            }
            let headers = crate::clients::pds::headers::load(&loaded.config.enforcement)
                .map_err(|e| Refusal::ConfigInvalid(e.to_string()))?;
            (loaded, None, headers, None)
        }
        None => {
            let snapshot = snapshot_at.to_rfc3339();
            let text = generate::render(
                &plan,
                &generate::Render {
                    source_version: version,
                    snapshot_at: &snapshot,
                    pds_url: document.pds_url.as_ref().map(NormalizedUrl::as_str),
                    repo_key: document.repo_key.as_deref(),
                    kryphocron_twin_did: &twin.did,
                    kryphocron_twin_origin: twin.origin.as_str(),
                    prism_did: inputs.prism_did.as_str(),
                    config_dir: &inputs.config_dir,
                    key_dir: &inputs.key_dir,
                },
            );
            let loaded = generate::verify(&text, DEFAULT_DATABASE_URL_ENV, &target_url, None)?;
            items.extend(generate::set_aside_items(&loaded));
            let dir = &inputs.config_dir;
            files.push(Planned::new(
                dir.join(generate::LABEL_KEY),
                SECRET_MODE,
                plan.key.file_text().as_bytes(),
            ));
            files.push(Planned::new(
                twin.key_path.clone(),
                SECRET_MODE,
                twin.signing_key().file_text().as_bytes(),
            ));
            files.push(Planned::new(
                dir.join(generate::OAUTH_KEY),
                SECRET_MODE,
                oauth_key_text().as_bytes(),
            ));
            files.extend(generate::secret_files(&plan, dir));
            files.push(generate::config_file(&inputs.config, &text));
            let headers = generated_headers(&plan);
            (loaded, Some(text), headers, Some(inputs.key_dir.clone()))
        }
    };
    items.extend(plan.items.iter().cloned());
    Ok(Plan {
        service_did: plan.service_did.clone(),
        public_url: plan.public_url.clone(),
        key: Arc::clone(&plan.key),
        doc_mode,
        document,
        twin,
        owner,
        config,
        config_text,
        pds_headers,
        team_dids: plan.team_dids.clone(),
        files,
        key_dir,
        config_dir: inputs.config_dir,
        items,
    })
}

impl Plan {
    /// The twin refusals the plan pass makes over the source: a source
    /// `member` row naming the twin, or the twin's key one of the source's
    /// older keys.
    pub fn kryphocron_twin_refusal<'a>(
        &self,
        members: impl IntoIterator<Item = &'a str>,
        older_keys: &[String],
    ) -> Option<Refusal> {
        identity::kryphocron_twin_member_refusal(
            &self.twin.did,
            members.into_iter().map(|d| ("a source member row", d)),
        )
        .or_else(|| identity::kryphocron_twin_key_refusal(&self.twin, older_keys))
    }

    /// Step 3: the key directory when absent (mode `0700`), then every file
    /// under the marker. A run as root is warned first.
    ///
    /// # Errors
    ///
    /// `ImportPathExists`, with what the removal of the files made so far
    /// left.
    pub fn write(&self) -> Result<Created, Box<(Refusal, Vec<String>)>> {
        if crate::auth::key::euid() == 0 {
            tracing::warn!(
                event = "import_as_root",
                "the import runs as root, so its key and secret files are root's: the first cairn serve exits 78 unless it runs as root too, or the files are chowned to its user"
            );
            eprintln!(
                "cairn import ozone: warning: running as root, so the files are owned by root; cairn serve must run as root too, or chown them to its user"
            );
        }
        if let Some(dir) = &self.key_dir
            && !dir.exists()
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| {
                    Box::new((
                        Refusal::PathExists(format!(
                            "--key-dir {} cannot be created: {}",
                            dir.display(),
                            e.kind()
                        )),
                        Vec::new(),
                    ))
                })?;
        }
        if self.files.is_empty() {
            return Ok(Created::default());
        }
        files::create_all(&self.config_dir, &self.files)
    }
}

#[cfg(test)]
pub(crate) mod tests;
