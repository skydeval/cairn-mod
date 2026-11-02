//! The hydration chain: what shows an account's profile
//! or an `app.bsky.*` subject on screen. Hydration is chosen by the
//! subject's kind, never the mode, and is never the record of evidence (that
//! is the snapshot,).
//!
//! Order, in every mode, each step tried only when the one before did not
//! answer (any non-success: a `501`, not found, a blocked or taken-down
//! answer, a failed read):
//!
//! 1. `[hydration] appview_url` (prism), when configured;
//! 2. `[hydration] fallback_appview_url`;
//! 3. the author's PDS (`com.atproto.repo.getRecord`; for an account, its
//!    `app.bsky.actor.profile/self`), at the `#atproto_pds` of its DID
//!    document (cached resolution), after account check: an account
//!    that is not active there is no answer, never a record its PDS passed
//!    through from elsewhere;
//! 4. for an account only, cairn's own account snapshot: the stored current
//!    version of its `app.bsky.actor.profile/self`.
//!
//! A record subject's chain ends at step 3: cairn's stored versions of a
//! record are evidence, shown on the subject screen as such, not hydration.
//!
//! **Media.** An appview view carries media URLs (prism's
//! point at the author's PDS, the fallback's at its CDN). They are never
//! rendered as they are: the `media` of a [`Hydrated::View`] lists each one with its
//! JSON pointer and the blob CID it names, if any, so the UI rewrites it to
//! cairn's public media path or shows "media not shown here". A raw
//! record (steps 3 and 4) carries blob refs, not URLs.
//!
//! Private posts are never hydrated here (: the snapshot's clear fields
//! only).

use serde_json::Value;
use sqlx::PgPool;
use url::Url;

use super::appview::{AppviewClient, ViewAnswer};
use super::did::{DidResolver, Freshness};
use super::pds::{ReadFailure, RecordAnswer, RecordRef, RecordSource};
use crate::model::cid::BlobCid;
use crate::model::record::{decode_block, value_to_json};
use crate::model::snapshot::chain::{account_check, read_after_check};
use crate::model::snapshot::current_version;
use crate::telemetry::Redacted;

/// The profile record's collection.
pub const PROFILE: &str = "app.bsky.actor.profile";

/// The view keys whose string values are media URLs in `app.bsky.*` views.
pub const MEDIA_KEYS: [&str; 5] = ["avatar", "banner", "thumb", "fullsize", "playlist"];

/// Which step answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HydrationSource {
    /// `[hydration] appview_url`.
    PrimaryAppview,
    /// `[hydration] fallback_appview_url`.
    FallbackAppview,
    /// The author's PDS.
    AuthorPds,
    /// cairn's account snapshot.
    AccountSnapshot,
}

/// A media URL in a hydrated view, to be rewritten before rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaUrl {
    /// The JSON pointer of the URL in the view (`/avatar`,
    /// `/embed/images/0/thumb`).
    pub pointer: String,
    /// The blob CID the URL names (canonical), when it names one.
    pub cid: Option<String>,
}

/// What the chain produced.
#[derive(Debug, Clone, PartialEq)]
pub enum Hydrated {
    /// An appview's view.
    View {
        /// The step.
        source: HydrationSource,
        /// The view (never logged).
        view: Redacted<Value>,
        /// Its media URLs, marked for rewrite.
        media: Vec<MediaUrl>,
    },
    /// A raw record (the author's PDS, or the account snapshot).
    Record {
        /// The step.
        source: HydrationSource,
        /// The record's CID, when known.
        cid: Option<String>,
        /// The value (never logged).
        value: Redacted<Value>,
    },
    /// No step answered.
    Unavailable,
}

/// The canonical blob CID a media URL names: the first path segment, query
/// value or `@`-suffixed segment that parses as a blob CID.
pub fn cid_in_url(url: &str) -> Option<String> {
    url.split(['/', '?', '&', '=', '@'])
        .find_map(|t| BlobCid::parse(t).ok())
        .map(|c| c.canonical())
}

fn walk(v: &Value, pointer: &mut String, out: &mut Vec<MediaUrl>) {
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                let len = pointer.len();
                pointer.push('/');
                pointer.push_str(&k.replace('~', "~0").replace('/', "~1"));
                match child {
                    Value::String(s)
                        if MEDIA_KEYS.contains(&k.as_str())
                            && (s.starts_with("https://") || s.starts_with("http://")) =>
                    {
                        out.push(MediaUrl {
                            pointer: pointer.clone(),
                            cid: cid_in_url(s),
                        });
                    }
                    _ => walk(child, pointer, out),
                }
                pointer.truncate(len);
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                let len = pointer.len();
                pointer.push('/');
                pointer.push_str(&i.to_string());
                walk(child, pointer, out);
                pointer.truncate(len);
            }
        }
        _ => {}
    }
}

/// Every media URL in a view (see [`MEDIA_KEYS`]).
pub fn media_urls(view: &Value) -> Vec<MediaUrl> {
    let mut out = Vec::new();
    walk(view, &mut String::new(), &mut out);
    out
}

/// The hydration chain.
#[derive(Debug, Clone)]
pub struct Hydrator<R> {
    appview: AppviewClient,
    pds: R,
    resolver: DidResolver,
    primary: Option<Url>,
    fallback: Url,
}

impl<R: RecordSource> Hydrator<R> {
    /// A chain over `[hydration]`'s two appviews, the author PDS reader and
    /// the DID resolver.
    pub fn new(
        appview: AppviewClient,
        pds: R,
        resolver: DidResolver,
        primary: Option<Url>,
        fallback: Url,
    ) -> Self {
        Self {
            appview,
            pds,
            resolver,
            primary,
            fallback,
        }
    }

    async fn appviews(&self, subject: &str) -> Option<Hydrated> {
        let steps = self
            .primary
            .iter()
            .map(|u| (u, HydrationSource::PrimaryAppview))
            .chain(std::iter::once((
                &self.fallback,
                HydrationSource::FallbackAppview,
            )));
        for (host, source) in steps {
            match self.appview.view(host, subject).await {
                ViewAnswer::View(view) => {
                    let media = media_urls(&view.0);
                    return Some(Hydrated::View {
                        source,
                        view,
                        media,
                    });
                }
                ViewAnswer::NoAnswer(reason) => {
                    tracing::debug!(event = "hydration_step_skipped", step = ?source, reason);
                }
            }
        }
        None
    }

    /// The author's PDS step: the account check ( "Reading the author's
    /// PDS" steps 1–2) and, only for an active repo, `getRecord`. A
    /// taken-down, deactivated or gone account, or a failed check, is no
    /// answer: the chain moves on. Unauthenticated.
    async fn author_pds(&self, record: &RecordRef<'_>) -> Option<Hydrated> {
        let doc = self
            .resolver
            .resolve(record.did, Freshness::Cached)
            .await
            .ok()?;
        let host = doc.pds_endpoint()?;
        let account = account_check(&self.pds, &host, record.did, None, None).await;
        match read_after_check(&self.pds, &host, record, &account, None)
            .await
            .outcome
        {
            RecordAnswer::Version(v) => Some(Hydrated::Record {
                source: HydrationSource::AuthorPds,
                cid: v.cid,
                value: v.value,
            }),
            other => {
                let reason = match &other {
                    RecordAnswer::Failed(ReadFailure::AccountInactive(s)) => s.as_str(),
                    RecordAnswer::NotFound => "not found",
                    _ => "failed read",
                };
                tracing::debug!(
                    event = "hydration_step_skipped",
                    step = ?HydrationSource::AuthorPds,
                    reason,
                );
                None
            }
        }
    }

    /// Hydrate an account's profile.
    pub async fn profile(&self, pool: &PgPool, did: &str) -> Hydrated {
        if let Some(h) = self.appviews(did).await {
            return h;
        }
        let record = RecordRef {
            did,
            collection: PROFILE,
            rkey: "self",
        };
        if let Some(h) = self.author_pds(&record).await {
            return h;
        }
        account_snapshot(pool, did)
            .await
            .unwrap_or(Hydrated::Unavailable)
    }

    /// Hydrate an `app.bsky.*` record subject.
    pub async fn record(&self, record: &RecordRef<'_>) -> Hydrated {
        if let Some(h) = self.appviews(&record.uri()).await {
            return h;
        }
        self.author_pds(record)
            .await
            .unwrap_or(Hydrated::Unavailable)
    }
}

/// cairn's account snapshot: the stored current version of the account's
/// profile record, if any.
async fn account_snapshot(pool: &PgPool, did: &str) -> Option<Hydrated> {
    let uri = format!("at://{did}/{PROFILE}/self");
    let mut conn = pool.acquire().await.ok()?;
    let v = current_version(&mut conn, &uri).await.ok()??;
    let value = value_to_json(&decode_block(&v.value_cbor).ok()?);
    Some(Hydrated::Record {
        source: HydrationSource::AccountSnapshot,
        cid: Some(v.cid),
        value: Redacted(value),
    })
}

#[cfg(test)]
mod tests;
