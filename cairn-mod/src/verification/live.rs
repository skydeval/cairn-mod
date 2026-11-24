//! The verifier in force, followed without a restart.
//!
//! [`Live`] holds the current [`Verifier`] in a watch channel. With
//! `[verification]` in the file it is that one, fixed for the process. Else
//! it is built from the settings saved in Configure → Verification
//! ([`super::settings`]) and rebuilt whenever they are saved or removed
//! ([`Live::reload`]), so grants, revocations, the getConfig and
//! getTrustedVerifier answers and the screens use the new value at once.
//!
//! [`supervise`] runs the verifier's background work (the DID document
//! check, the jetstream listener and the daily reconcile) for whichever
//! verifier is in force: on a change, the old tasks are stopped and new ones
//! started for the new settings (none while there is no verifier).

use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::Verifier;
use crate::clients::http::FetchPolicy;
use crate::config::{NormalizedUrl, VerificationConfig};

/// Builds a verifier for a configuration (the clients, the trust link, the
/// OAuth session and the badge list `cairn serve` holds).
pub type Factory = Arc<dyn Fn(VerificationConfig) -> Verifier + Send + Sync>;

/// The connect policy of a jetstream URL.
pub type JetstreamPolicy = Arc<dyn Fn(&NormalizedUrl) -> FetchPolicy + Send + Sync>;

/// The verifier in force. Cheap to share (`Arc`).
pub struct Live {
    pool: Option<PgPool>,
    in_file: bool,
    factory: Option<Factory>,
    tx: watch::Sender<Option<Arc<Verifier>>>,
    reloading: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Live {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Live")
            .field("in_file", &self.in_file)
            .field("current", &self.current())
            .finish_non_exhaustive()
    }
}

impl Live {
    fn with(
        pool: Option<PgPool>,
        in_file: bool,
        factory: Option<Factory>,
        v: Option<Arc<Verifier>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            pool,
            in_file,
            factory,
            tx: watch::Sender::new(v),
            reloading: tokio::sync::Mutex::new(()),
        })
    }

    /// The verifier pinned by `[verification]` in the file: fixed, and the
    /// setup form changes nothing.
    pub fn file(v: Arc<Verifier>) -> Arc<Self> {
        Self::with(None, true, None, Some(v))
    }

    /// No verifier, and none can be set up (a test without the database
    /// settings).
    pub fn none() -> Arc<Self> {
        Self::with(None, false, None, None)
    }

    /// The verifier saved in the database, built by `factory`: none until
    /// [`Live::reload`] reads the settings.
    pub fn database(pool: PgPool, factory: Factory) -> Arc<Self> {
        Self::with(Some(pool), false, Some(factory), None)
    }

    /// The verifier in force now.
    pub fn current(&self) -> Option<Arc<Verifier>> {
        self.tx.borrow().clone()
    }

    /// Whether `[verification]` in the file pins it.
    pub fn in_file(&self) -> bool {
        self.in_file
    }

    /// Whether the setup form may set it (no file section, and the settings
    /// can be read).
    pub fn can_set_up(&self) -> bool {
        !self.in_file && self.factory.is_some() && self.pool.is_some()
    }

    /// A receiver of every change.
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<Verifier>>> {
        self.tx.subscribe()
    }

    /// Read the saved settings again and put the verifier they make in
    /// force (none when they are removed, or no longer parse). A verifier
    /// whose configuration did not change is kept as it is. With the file
    /// section, nothing changes.
    ///
    /// # Errors
    ///
    /// A database error: the verifier in force is kept.
    pub async fn reload(&self) -> Result<(), sqlx::Error> {
        let (Some(pool), Some(factory), false) = (&self.pool, &self.factory, self.in_file) else {
            return Ok(());
        };
        let _one = self.reloading.lock().await;
        let saved = super::settings::load(pool).await?;
        let config = saved.as_ref().and_then(super::settings::Settings::config);
        if saved.is_some() && config.is_none() {
            tracing::warn!(
                event = "verifier_settings_unusable",
                "the saved verifier settings no longer parse; no verifier is in force"
            );
        }
        let now = self.current();
        let same = match (&now, &config) {
            (Some(v), Some(c)) => v.config() == c,
            (None, None) => true,
            _ => false,
        };
        if same {
            return Ok(());
        }
        let next = config.map(|c| Arc::new(factory(c)));
        match &next {
            Some(v) => tracing::info!(event = "verifier_changed", did = %v.did()),
            None => tracing::info!(event = "verifier_removed"),
        }
        self.tx.send_replace(next);
        Ok(())
    }
}

/// The tasks of one verifier, stopped when dropped (on a change, and when
/// the supervisor itself is stopped).
struct Tasks(Vec<JoinHandle<()>>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

fn start(v: &Arc<Verifier>, jetstream: &JetstreamPolicy) -> Tasks {
    let mut tasks = Vec::new();
    // The DID document: a banner, never an exit.
    let first = v.clone();
    tasks.push(tokio::spawn(async move {
        let _ = first.check_document().await;
    }));
    if let Some(j) = &v.config().jetstream_url
        && let Ok(url) = url::Url::parse(j.as_str())
    {
        tasks.push(tokio::spawn(super::listener::run(
            v.clone(),
            url,
            jetstream(j),
        )));
    }
    tasks.push(tokio::spawn(super::reconcile::run(v.clone())));
    Tasks(tasks)
}

/// Run the background work of whichever verifier is in force, for good.
pub async fn supervise(live: Arc<Live>, jetstream: JetstreamPolicy) {
    let mut rx = live.subscribe();
    let mut running: Option<Tasks> = None;
    loop {
        let current = rx.borrow_and_update().clone();
        // The old verifier's tasks stop before the new one's start.
        drop(running.take());
        if let Some(v) = &current {
            tracing::info!(event = "verifier_tasks_started", did = %v.did());
            running = Some(start(v, &jetstream));
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}
