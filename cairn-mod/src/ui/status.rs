//! The status header on every UI screen, with the restore holds and
//! connection list:
//!
//! - no mode line: the mode is gathered ([`ModeLine`]) but not shown, as
//!   it rarely matters to a moderator; a problem with it still shows;
//! - banners: unscoped, clamped, `prism_endpoint_mismatch`,
//!   service-record drift naming each drifting labeler (replacing the
//!   mode-only banner), the label hold (one hold over
//!   both labelers) and the subscribeLabels connections recorded during it,
//!   each with its labeler, the timed-reversal hold, relays silent
//!   for 5 minutes, relay log off, a labeler whose DID document
//!   did not match at the last check, and, from the key ring,
//!   each identity unable to sign, each lost
//!   identity, and a key directory that cannot be read or written; and,
//!   for a member holding `takedowns` on a labeler, that labeler's failed
//!   CDN invalidations.
//!
//! [`StatusView::gather`] reads the live sources; the view itself is plain
//! data, so each banner renders from a fixture. Also served alone at
//! `/ui/partials/status` for an htmx refresh.
//!
//! The home screen shows it condensed ([`StatusView::condense`]): while all
//! is well ([`StatusView::healthy`]) one quiet line says so
//! ([`StatusView::quiet_line`]); otherwise only the problems show, as
//! banners.

use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tokio::time::Instant;

use crate::clients::prism::PrismClient;
use crate::model::labeler::keyring::{KeyHeader, KeyRing};
use crate::model::labeler::publish::DriftLine;
use crate::model::labels::sequencer::{CONNECTIONS_KEY, HOLD_KEY};
use crate::model::scope::{ModeView, ScopeHandle};
use crate::relay::RelayStatus;
use crate::xrpc::discovery::DocCheck;

/// The `service_state` key of the failed CDN invalidations per labeler.
pub const CDN_FAILED_KEY: &str = crate::cdn::worker::FAILED_KEY;

/// The `service_state` key of the timed-reversal hold.
pub const TIMED_HOLD_KEY: &str = "timed_reversals_held_after_restore";
/// How long without a relay frame before the header warns.
pub const RELAY_SILENCE: Duration = Duration::from_secs(300);

/// The mode line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeLine {
    /// The effective mode.
    pub effective: String,
    /// prism's observed scope.
    pub observed: String,
    /// The configured ceiling, or `none`.
    pub ceiling: String,
    /// When the scope was last confirmed.
    pub confirmed_at: String,
}

/// One subscribeLabels connection recorded during a hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnLine {
    /// Its labeler identity: `public` or `kryphocron`.
    pub labeler: String,
    /// When it connected.
    pub at: String,
    /// Its cursor, or `none`.
    pub cursor: String,
    /// Whether it was answered `FutureCursor`.
    pub future_cursor: bool,
}

/// Everything the header shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusView {
    /// The mode line; `None` while unscoped.
    pub mode: Option<ModeLine>,
    /// The ceiling is wider than prism's scope.
    pub clamped: bool,
    /// Every drifting record, per labeler.
    pub drift: Vec<DriftLine>,
    /// `[prism] url` differs from prism's DID document.
    pub endpoint_mismatch: bool,
    /// Labels are held after a restore.
    pub labels_held: bool,
    /// Timed reversals are held after a restore.
    pub timed_held: bool,
    /// subscribeLabels connections since the restore, both labelers'.
    pub connections: Vec<ConnLine>,
    /// Labelers whose DID document did not match at the last check
    /// (`labeler_did_document_mismatch`): `(labeler, why)`.
    pub doc_mismatch: Vec<(String, String)>,
    /// `[relays] urls = []`.
    pub relays_off: bool,
    /// No relay frame for 5 minutes.
    pub relays_silent: bool,
    /// The keys: identities unable to sign, lost
    /// identities, and the key directory's state.
    pub keys: KeyHeader,
    /// Labeler accounts a trusted PDS created that this cairn did not ask
    /// for, the last 30 days': `(pds, handle, did)`.
    pub unrequested: Vec<(String, String, String)>,
    /// Writes to a managed account that this cairn did not make, the last
    /// 30 days': `(pds, did, what)`.
    pub unrequested_writes: Vec<(String, String, String)>,
    /// Managed accounts a PDS released from this cairn, the last 30 days':
    /// `(handle or DID, did, when)`.
    pub released: Vec<(String, String, String)>,
    /// Failed CDN invalidations on the labelers where the member holds
    /// `takedowns` ("N CDN invalidations failed").
    pub cdn_failed: i64,
    /// The home screen's condensed header: one quiet line while all is
    /// well ([`StatusView::healthy`], [`StatusView::quiet_line`]), else the
    /// problems' banners alone, without the mode line.
    pub condensed: bool,
}

/// Where the header's facts come from.
#[derive(Debug, Clone)]
pub struct StatusSources {
    /// The published mode.
    pub scope: ScopeHandle,
    /// prism's client (its endpoint-mismatch flag), when there is one.
    pub prism: Option<Arc<PrismClient>>,
    /// The relay log.
    pub relays: Arc<RelayStatus>,
    /// When the process started (the relay silence clock before any frame).
    pub started: Instant,
    /// The labeler DID-document check, when one runs.
    pub doc_check: Option<Arc<DocCheck>>,
    /// The key ring, when `cairn serve` runs one.
    pub keys: Option<KeyRing>,
}

fn time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl StatusView {
    /// Read the live sources.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn gather(pool: &PgPool, src: &StatusSources) -> Result<Self, sqlx::Error> {
        let state = src.scope.current();
        let mut v = Self {
            clamped: state.mode.clamped(),
            drift: state.drift.clone(),
            endpoint_mismatch: src.prism.as_ref().is_some_and(|p| p.endpoint_mismatch()),
            relays_off: src.relays.disabled,
            relays_silent: src.relays.silent_for(RELAY_SILENCE, src.started),
            doc_mismatch: src.doc_check.as_ref().map_or_else(Vec::new, |d| {
                d.mismatches()
                    .into_iter()
                    // The stored word for the Kryphocron twin is `private`.
                    .map(|(k, why)| {
                        let word = match k.as_str() {
                            "private" => "kryphocron",
                            other => other,
                        };
                        (word.to_owned(), why)
                    })
                    .chain(d.other_mismatches())
                    .collect()
            }),
            keys: src.keys.as_ref().map(KeyRing::header).unwrap_or_default(),
            ..Self::default()
        };
        if let ModeView::Scoped {
            effective,
            observed,
            ceiling,
            confirmed_at,
        } = state.mode
        {
            v.mode = Some(ModeLine {
                effective: effective.as_str().to_owned(),
                observed: observed.as_str().to_owned(),
                ceiling: ceiling.map_or("none", |c| c.as_str()).to_owned(),
                confirmed_at: time(confirmed_at),
            });
        }
        let rows: Vec<(String, Value)> =
            sqlx::query_as("SELECT key, value FROM service_state WHERE key = ANY($1)")
                .bind([HOLD_KEY, TIMED_HOLD_KEY, CONNECTIONS_KEY, CDN_FAILED_KEY])
                .fetch_all(pool)
                .await?;
        let mut cdn_failed = Vec::new();
        for (k, value) in rows {
            match k.as_str() {
                HOLD_KEY => v.labels_held = value == Value::Bool(true),
                TIMED_HOLD_KEY => v.timed_held = value == Value::Bool(true),
                CDN_FAILED_KEY => {
                    cdn_failed = value
                        .as_object()
                        .map(|m| {
                            m.iter()
                                .filter_map(|(l, n)| Some((l.parse::<i64>().ok()?, n.as_i64()?)))
                                .filter(|(_, n)| *n > 0)
                                .collect()
                        })
                        .unwrap_or_default();
                }
                _ => {
                    v.connections = value
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|c| ConnLine {
                                    // The stored word for the Kryphocron twin
                                    // is `private`.
                                    labeler: match c["labeler"].as_str() {
                                        Some("private") => "kryphocron",
                                        Some(other) => other,
                                        None => "public",
                                    }
                                    .to_owned(),
                                    at: c["at"].as_str().unwrap_or_default().to_owned(),
                                    cursor: c["cursor"].as_str().unwrap_or("none").to_owned(),
                                    future_cursor: c["futureCursor"].as_bool().unwrap_or(false),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                }
            }
        }
        v.cdn_failed = cdn_failed_for_viewer(pool, &cdn_failed).await?;
        v.unrequested = unrequested_accounts(pool).await?;
        v.unrequested_writes = unrequested_writes(pool).await?;
        v.released = released_accounts(pool).await?;
        Ok(v)
    }

    /// Whether nothing needs attention: scoped, and no banner but the mode
    /// line would show.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.mode.is_some()
            && !self.clamped
            && self.drift.is_empty()
            && !self.endpoint_mismatch
            && !self.labels_held
            && !self.timed_held
            && self.doc_mismatch.is_empty()
            && !self.relays_off
            && !self.relays_silent
            && self.keys.unable.is_empty()
            && self.keys.lost.is_empty()
            && self.keys.dir_unreadable.is_none()
            && self.keys.dir_unusable.is_none()
            && self.unrequested.is_empty()
            && self.unrequested_writes.is_empty()
            && self.released.is_empty()
            && self.cdn_failed == 0
    }

    /// The home screen's one line while all is well ("quiet today"): what
    /// is fine, plainly.
    #[must_use]
    pub fn quiet_line(&self) -> String {
        if self.mode.is_some() {
            "All quiet: cairn is running normally, and the relays are delivering.".to_owned()
        } else {
            "All quiet.".to_owned()
        }
    }

    /// This view, condensed for the home screen ([`Self::condensed`]).
    #[must_use]
    pub fn condense(mut self) -> Self {
        self.condensed = true;
        self
    }
}

/// The failed CDN invalidations the request's member sees in the header:
/// those of `failed` (`(labeler, count)`, as the worker last counted them)
/// on the labelers where the member holds `takedowns`. None outside a
/// signed-in page.
///
/// # Errors
///
/// A database error.
pub async fn cdn_failed_for_viewer(
    pool: &PgPool,
    failed: &[(i64, i64)],
) -> Result<i64, sqlx::Error> {
    if failed.is_empty() {
        return Ok(0);
    }
    let Some(hash) = super::prefs::session_hash() else {
        return Ok(0);
    };
    let mut conn = pool.acquire().await?;
    let did: Option<String> = sqlx::query_scalar(
        "SELECT did FROM ui_session WHERE token_hash = $1 AND expires_at > clock_timestamp()",
    )
    .bind(&hash)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(did) = did else {
        return Ok(0);
    };
    let mut n = 0;
    for (labeler, count) in failed {
        let grants = crate::auth::roles::grants_on(&mut conn, &did, *labeler).await?;
        if grants.is_some_and(|g| g.has(crate::auth::roles::Permission::Takedowns)) {
            n += count;
        }
    }
    Ok(n)
}

/// The writes to a managed account that this cairn did not make, the last
/// 30 days' (at most 20): `(pds, did, what)`.
///
/// # Errors
///
/// A database error.
pub async fn unrequested_writes(
    pool: &PgPool,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT coalesce(body->>'pdsDid', ''), coalesce(body->>'did', ''),
                trim(coalesce(body->>'op', '') || ' ' || coalesce(body->>'collection', '')
                     || ' at ' || coalesce(body->>'at', ''))
         FROM config_change
         WHERE kind = $1 AND created_at > $2
         ORDER BY id DESC LIMIT 20",
    )
    .bind(crate::model::labeler::managed::WRITE_UNREQUESTED)
    .bind(Utc::now() - chrono::TimeDelta::days(30))
    .fetch_all(pool)
    .await
}

/// The managed accounts a PDS released from this cairn, the last 30 days'
/// (at most 20): `(handle or DID, did, when)`.
///
/// # Errors
///
/// A database error.
pub async fn released_accounts(
    pool: &PgPool,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT coalesce(body->>'handle', body->>'did', ''), coalesce(body->>'did', ''),
                coalesce(body->>'at', '')
         FROM config_change
         WHERE kind = $1 AND created_at > $2
         ORDER BY id DESC LIMIT 20",
    )
    .bind(crate::model::labeler::managed::ACCOUNT_RELEASED)
    .bind(Utc::now() - chrono::TimeDelta::days(30))
    .fetch_all(pool)
    .await
}

/// The labeler accounts a trusted PDS created that this cairn did not ask
/// for, the last 30 days' (at most 20): `(pds, handle, did)`.
///
/// # Errors
///
/// A database error.
pub async fn unrequested_accounts(
    pool: &PgPool,
) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT coalesce(body->>'pds', ''), coalesce(body->>'handle', ''),
                coalesce(body->>'did', '')
         FROM config_change
         WHERE kind = $1 AND created_at > $2
         ORDER BY id DESC LIMIT 20",
    )
    .bind(crate::model::labeler::setup::ACCOUNT_UNREQUESTED)
    .bind(Utc::now() - chrono::TimeDelta::days(30))
    .fetch_all(pool)
    .await
}

/// The header alone.
#[derive(Template)]
#[template(path = "status.html")]
pub struct StatusTemplate<'a> {
    /// The facts.
    pub status: &'a StatusView,
}
