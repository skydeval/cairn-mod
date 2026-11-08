//! The media concurrency limits ( step 1,
//! "Concurrency", "Finishing the check", "Memory bound"; L47).
//!
//! One in-memory ledger, under one lock, holds every count:
//!
//! - **stream slots:** at most `max_concurrent_streams` upstream fetches at
//!   once, and at most [`STREAMS_PER_HOST`] to one source host (an
//!   `[[enforcement.pds]]` host included);
//! - **image-check slots:** at most `max_concurrent_image_checks`, held from
//!   the grant until the response ends; a **host share** of at most
//!   [`IMAGES_PER_HOST`] fetching from one host (none for an
//!   `[[enforcement.pds]]` host), held while the upstream fetch runs; a
//!   **session share** of at most `ceil(max_concurrent_image_checks / 2)`
//!   per UI session, held with the global slot;
//! - **drains:** at most [`DRAINS_PER_HOST`] per host and [`DRAINS_TOTAL`] in
//!   all, separate from the stream slots.
//!
//! **One grant.** An image fetch takes the global slot, its host share, its
//! session share and a stream slot together, all or nothing
//! ([`Limits::grant`]), or waits holding none of them; so no request holds
//! part of a grant while it waits for the rest. Every hold is a guard that
//! releases on drop and wakes the waiters.
//!
//! The gauges `cairn_media_streams`, `cairn_media_image_checks`,
//! `cairn_media_image_bytes` and `cairn_media_drains` are set from the
//! ledger on every change.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use tokio::time::Instant;

/// Upstream fetches to one source host at once (fixed in ).
pub const STREAMS_PER_HOST: usize = 8;
/// Image fetches to one host at once (fixed; none for an exempt host).
pub const IMAGES_PER_HOST: usize = 2;
/// Drains of one host at once (fixed).
pub const DRAINS_PER_HOST: usize = 2;
/// Drains in all (fixed).
pub const DRAINS_TOTAL: usize = 8;

/// The `host[:port]` key of a URL, as the sources use it.
pub fn host_key(url: &url::Url) -> String {
    match (url.host_str(), url.port()) {
        (Some(h), Some(p)) => format!("{h}:{p}"),
        (Some(h), None) => h.to_owned(),
        _ => String::new(),
    }
}

/// The hosts of every `[[enforcement.pds]]` identity (current and
/// previous): they have no image host share.
pub fn exempt_hosts(cfg: &crate::config::EnforcementConfig) -> HashSet<String> {
    cfg.pds
        .iter()
        .flat_map(|t| std::iter::once(&t.current).chain(t.previous.iter()))
        .filter_map(|id| url::Url::parse(id.url.as_str()).ok())
        .map(|u| host_key(&u))
        .collect()
}

/// The image copies' memory bound: `max_concurrent_image_checks` ×
/// (`max_image_bytes` + one 64 KiB block).
pub fn memory_bound(cfg: &crate::config::MediaConfig) -> u64 {
    u64::from(cfg.max_concurrent_image_checks).saturating_mul(
        cfg.max_image_bytes
            .saturating_add(super::image::BLOCK as u64),
    )
}

/// A cgroup memory limit file's value (`max` is none).
pub fn parse_cgroup_limit(text: &str) -> Option<u64> {
    let t = text.trim();
    // cgroup v1 reports "no limit" as a huge page-rounded number.
    t.parse::<u64>().ok().filter(|n| *n < (1 << 62))
}

/// Log the memory bound at startup, and warn when it exceeds half the
/// process's cgroup memory limit, where one is set.
pub fn log_memory_bound(cfg: &crate::config::MediaConfig) {
    let bound = memory_bound(cfg);
    tracing::info!(
        event = "media_memory_bound",
        bytes = bound,
        image_checks = cfg.max_concurrent_image_checks
    );
    let limit = [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ]
    .iter()
    .find_map(|p| {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|t| parse_cgroup_limit(&t))
    });
    if let Some(limit) = limit
        && bound > limit / 2
    {
        tracing::warn!(
            event = "media_memory_bound_high",
            bytes = bound,
            cgroup_limit = limit
        );
    }
}

/// The limits in force.
#[derive(Debug, Clone)]
pub struct LimitConfig {
    /// `max_concurrent_streams`.
    pub streams: usize,
    /// `max_concurrent_image_checks`.
    pub image_checks: usize,
    /// Hosts with no image host share (`[[enforcement.pds]]`).
    pub exempt: HashSet<String>,
}

impl LimitConfig {
    /// The per-session image share: half the image-check limit, rounded up.
    pub fn session_share(&self) -> usize {
        self.image_checks.div_ceil(2)
    }
}

#[derive(Debug, Default)]
struct Ledger {
    streams: usize,
    host_streams: HashMap<String, usize>,
    images: usize,
    host_images: HashMap<String, usize>,
    session_images: HashMap<Vec<u8>, usize>,
    drains: usize,
    host_drains: HashMap<String, usize>,
    image_bytes: u64,
}

fn dec(map: &mut HashMap<String, usize>, k: &str) {
    if let Some(n) = map.get_mut(k) {
        *n -= 1;
        if *n == 0 {
            map.remove(k);
        }
    }
}

/// The ledger and its waiters.
pub struct Limits {
    cfg: LimitConfig,
    ledger: Mutex<Ledger>,
    changed: Notify,
}

impl std::fmt::Debug for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limits")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// A snapshot of the counts (the gauges' values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Stream slots held.
    pub streams: usize,
    /// Image-check slots held.
    pub image_checks: usize,
    /// Bytes the image copies hold.
    pub image_bytes: u64,
    /// Drains running.
    pub drains: usize,
}

impl Limits {
    /// A ledger for `cfg`.
    pub fn new(cfg: LimitConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            ledger: Mutex::default(),
            changed: Notify::new(),
        })
    }

    /// The configuration.
    pub fn config(&self) -> &LimitConfig {
        &self.cfg
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The counts now.
    pub fn counts(&self) -> Counts {
        let l = self.lock();
        Counts {
            streams: l.streams,
            image_checks: l.images,
            image_bytes: l.image_bytes,
            drains: l.drains,
        }
    }

    /// The image-check slots `session` holds.
    pub fn session_holds(&self, session: &[u8]) -> usize {
        self.lock()
            .session_images
            .get(session)
            .copied()
            .unwrap_or(0)
    }

    fn publish(&self, l: &Ledger) {
        metrics::gauge!("cairn_media_streams").set(l.streams as f64);
        metrics::gauge!("cairn_media_image_checks").set(l.images as f64);
        metrics::gauge!("cairn_media_image_bytes").set(l.image_bytes as f64);
        metrics::gauge!("cairn_media_drains").set(l.drains as f64);
    }

    fn released(&self, l: &Ledger) {
        self.publish(l);
        self.changed.notify_waiters();
    }

    fn stream_free(&self, l: &Ledger, host: &str) -> bool {
        l.streams < self.cfg.streams
            && l.host_streams.get(host).copied().unwrap_or(0) < STREAMS_PER_HOST
    }

    fn share_free(&self, l: &Ledger, host: &str) -> bool {
        self.cfg.exempt.contains(host)
            || l.host_images.get(host).copied().unwrap_or(0) < IMAGES_PER_HOST
    }

    fn take_stream(&self, l: &mut Ledger, host: &str) {
        l.streams += 1;
        *l.host_streams.entry(host.to_owned()).or_default() += 1;
    }

    fn take_share(&self, l: &mut Ledger, host: &str) -> bool {
        if self.cfg.exempt.contains(host) {
            return false;
        }
        *l.host_images.entry(host.to_owned()).or_default() += 1;
        true
    }

    /// Wait until `f` succeeds under the lock, or `deadline`.
    async fn wait<T>(
        self: &Arc<Self>,
        deadline: Instant,
        mut f: impl FnMut(&Arc<Self>, &mut Ledger) -> Option<T>,
    ) -> Option<T> {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut l = self.lock();
                if let Some(t) = f(self, &mut l) {
                    self.publish(&l);
                    return Some(t);
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return None;
            }
        }
    }

    /// A stream slot to `host` (a video, a range, a head), waiting until
    /// `deadline`.
    pub async fn stream(self: &Arc<Self>, host: &str, deadline: Instant) -> Option<StreamSlot> {
        self.wait(deadline, |me, l| {
            me.stream_free(l, host).then(|| {
                me.take_stream(l, host);
                StreamSlot {
                    limits: me.clone(),
                    host: host.to_owned(),
                }
            })
        })
        .await
    }

    /// One grant for an image fetch from `host` for `session`: the global
    /// slot, the session share, the host share and a stream slot, all at
    /// once, waiting holding none of them until `deadline`.
    pub async fn grant(
        self: &Arc<Self>,
        host: &str,
        session: &[u8],
        deadline: Instant,
    ) -> Option<(ImageHold, FetchHold)> {
        self.wait(deadline, |me, l| {
            let free = l.images < me.cfg.image_checks
                && l.session_images.get(session).copied().unwrap_or(0) < me.cfg.session_share()
                && me.share_free(l, host)
                && me.stream_free(l, host);
            free.then(|| {
                l.images += 1;
                *l.session_images.entry(session.to_vec()).or_default() += 1;
                let hold = ImageHold {
                    limits: me.clone(),
                    session: session.to_vec(),
                    bytes: 0,
                };
                (hold, me.fetch_parts(l, host))
            })
        })
        .await
    }

    fn fetch_parts(self: &Arc<Self>, l: &mut Ledger, host: &str) -> FetchHold {
        let share = self.take_share(l, host);
        self.take_stream(l, host);
        FetchHold {
            stream: Some(StreamSlot {
                limits: self.clone(),
                host: host.to_owned(),
            }),
            share: share.then(|| HostShare {
                limits: self.clone(),
                host: host.to_owned(),
            }),
        }
    }

    /// The fetch parts for a retry to `host` under a held global slot: only
    /// when its host share and a stream slot are both free now.
    pub fn try_fetch(self: &Arc<Self>, host: &str) -> Option<FetchHold> {
        let mut l = self.lock();
        if !(self.share_free(&l, host) && self.stream_free(&l, host)) {
            return None;
        }
        let f = self.fetch_parts(&mut l, host);
        self.publish(&l);
        Some(f)
    }

    /// A drain slot for `host`, now or never.
    pub fn drain(self: &Arc<Self>, host: &str) -> Option<DrainSlot> {
        let mut l = self.lock();
        if l.drains >= DRAINS_TOTAL
            || l.host_drains.get(host).copied().unwrap_or(0) >= DRAINS_PER_HOST
        {
            return None;
        }
        l.drains += 1;
        *l.host_drains.entry(host.to_owned()).or_default() += 1;
        self.publish(&l);
        Some(DrainSlot {
            limits: self.clone(),
            host: host.to_owned(),
        })
    }
}

/// One stream slot (and its host's count). Released on drop.
pub struct StreamSlot {
    limits: Arc<Limits>,
    host: String,
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut l = self.limits.lock();
        l.streams -= 1;
        dec(&mut l.host_streams, &self.host);
        self.limits.released(&l);
    }
}

/// One image fetch's host share. Released on drop.
pub struct HostShare {
    limits: Arc<Limits>,
    host: String,
}

impl Drop for HostShare {
    fn drop(&mut self) {
        let mut l = self.limits.lock();
        dec(&mut l.host_images, &self.host);
        self.limits.released(&l);
    }
}

/// The parts of a grant held while the upstream fetch runs.
pub struct FetchHold {
    /// The stream slot.
    pub stream: Option<StreamSlot>,
    /// The host share (none for an exempt host).
    pub share: Option<HostShare>,
}

impl FetchHold {
    /// Keep only the stream slot (a video head under a grant).
    pub fn into_stream(mut self) -> Option<StreamSlot> {
        self.share = None;
        self.stream.take()
    }
}

/// The global image-check slot and session share, held until the response
/// ends; it also accounts the copy's bytes. Released on drop.
pub struct ImageHold {
    limits: Arc<Limits>,
    session: Vec<u8>,
    bytes: u64,
}

impl ImageHold {
    /// The copy grew by `n` bytes (a new 64 KiB block).
    pub fn add_bytes(&mut self, n: u64) {
        self.bytes += n;
        let mut l = self.limits.lock();
        l.image_bytes += n;
        self.limits.publish(&l);
    }

    /// The copy was dropped.
    pub fn clear_bytes(&mut self) {
        let mut l = self.limits.lock();
        l.image_bytes -= self.bytes;
        self.bytes = 0;
        self.limits.publish(&l);
    }
}

impl Drop for ImageHold {
    fn drop(&mut self) {
        let mut l = self.limits.lock();
        l.images -= 1;
        l.image_bytes -= self.bytes;
        if let Some(n) = l.session_images.get_mut(&self.session) {
            *n -= 1;
            if *n == 0 {
                l.session_images.remove(&self.session);
            }
        }
        self.limits.released(&l);
    }
}

/// One drain. Released on drop.
pub struct DrainSlot {
    limits: Arc<Limits>,
    host: String,
}

impl Drop for DrainSlot {
    fn drop(&mut self) {
        let mut l = self.limits.lock();
        l.drains -= 1;
        dec(&mut l.host_drains, &self.host);
        self.limits.released(&l);
    }
}
