//! Media: blob fetch and serving to moderators, the image check, the
//! kryphocron and Umbrae paths and blob facts. **No media bytes are
//! kept**: not in the database, on disk, in a cache or a log. Bytes exist
//! only in process memory, for the one response that fetched them.
//!
//! - [`kind`]: the type allowlist, from magic numbers;
//! - [`kryphocron`]: what the kryphocron path serves for a DID (held and decoded
//!   refs of its stored kryphocron posts);
//! - [`gate`]: the routes `/ui/media/kryphocron/<did>/<cid>`,
//!   `/ui/media/public/<did>/<cid>` and `/ui/media/umbrae/<did>/<cid>`,
//!   their gates and the response headers;
//! - [`umbrae_blobs`]: what the Umbrae path serves (an Umbrae post's
//!   blobs, fetched from prism alone);
//! - [`fetch`]: the sources, the head, video streaming with the withheld
//!   tail and the check at the end, and range responses;
//! - [`image`]: the image check's block copy and its bounded send;
//! - [`limits`]: stream slots, the image-check grant and the gauges;
//! - [`memory`]: the failure memory and the running partials it aborts;
//! - [`facts`]: `subject_blob`, its writes and the refusals it makes;
//! - [`check`]: the worker's blob check (a hash pass).
//!
//! A request that passed its gate is a [`MediaRequest`], answered by the
//! [`Serve`] in [`Media`].

pub mod check;
pub mod facts;
pub mod fetch;
pub mod gate;
pub mod image;
pub mod kind;
pub mod kryphocron;
pub mod limits;
pub mod memory;
pub mod umbrae_blobs;

#[cfg(test)]
mod bounds_tests;
#[cfg(test)]
mod fetch_tests;
#[cfg(test)]
mod image_tests;
#[cfg(test)]
mod limits_tests;

use std::sync::Arc;

use axum::response::Response;
use futures_util::future::BoxFuture;
use tokio::time::Instant;

use crate::model::cid::BlobCid;
use crate::model::record::Declared;

/// Which route a request came by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// `/ui/media/public/<did>/<cid>`.
    Public,
    /// `/ui/media/kryphocron/<did>/<cid>`.
    Kryphocron,
    /// `/ui/media/umbrae/<did>/<cid>`: an Umbrae post's media,
    /// through prism alone ([`umbrae_blobs`]).
    Umbrae,
}

/// A media request that passed its gate. Its `Debug` prints no CID.
#[derive(Clone)]
pub struct MediaRequest {
    /// The blob's DID (the record's author).
    pub did: String,
    /// The blob.
    pub cid: BlobCid,
    /// The declared facts of the qualifying refs (a declared `image/*`
    /// chooses the image path).
    pub declared: Declared,
    /// Which route.
    pub path: PathKind,
    /// The CID is from a stored record value: it may be recorded in
    /// `subject_blob` and named in logs. A decode-only CID is neither.
    pub stored_value: bool,
    /// The request's `Range` header, as sent.
    pub range: Option<String>,
    /// The UI session's key (its image-check share).
    pub session: Vec<u8>,
    /// A hard end set by the caller; without one, the response ends 10
    /// minutes after its first byte.
    pub hard_end: Option<Instant>,
    /// When the request arrived (its 120 s wait for a status line).
    pub arrived: Instant,
}

impl std::fmt::Debug for MediaRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaRequest")
            .field("path", &self.path)
            .field("stored_value", &self.stored_value)
            .finish_non_exhaustive()
    }
}

/// What answers a gated media request.
pub trait Serve: Send + Sync {
    /// Answer `req`.
    fn serve(&self, req: MediaRequest) -> BoxFuture<'static, Response>;
}

/// A [`Serve`] that has no source to fetch from: every request is `503`
/// "busy" (a test state that needs no media).
#[derive(Debug, Default)]
pub struct NoSources;

impl Serve for NoSources {
    fn serve(&self, _req: MediaRequest) -> BoxFuture<'static, Response> {
        Box::pin(async { gate::busy() })
    }
}

/// The media state the UI routes share.
#[derive(Clone)]
pub struct Media {
    /// What serves a gated request.
    pub serve: Arc<dyn Serve>,
    /// Where an Umbrae post's media comes from (prism alone; nothing by
    /// default).
    pub umbrae: Arc<dyn umbrae_blobs::UmbraeBlobs>,
    /// `[dev] media_allow_http10` (a `stubs` build only): answer
    /// HTTP/1.0 on `/ui/media/` instead of `505`, for a positive control
    /// test. Off by default.
    #[cfg(feature = "stubs")]
    pub allow_http10: bool,
}

#[cfg(feature = "stubs")]
impl Media {
    /// Set only in a build with the `stubs` feature; a build without it has
    /// no such constant, and so no HTTP/1.0 switch. A test of the default
    /// build checks that (as `HttpClient::STUB_ORIGINS_BUILT`).
    pub const HTTP10_SWITCH_BUILT: bool = true;
}

impl std::fmt::Debug for Media {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Media").finish_non_exhaustive()
    }
}

impl Default for Media {
    fn default() -> Self {
        Self::new(Arc::new(NoSources))
    }
}

impl Media {
    /// The media state with `serve`.
    pub fn new(serve: Arc<dyn Serve>) -> Self {
        Self {
            serve,
            umbrae: Arc::new(umbrae_blobs::NoUmbraeBlobs),
            #[cfg(feature = "stubs")]
            allow_http10: false,
        }
    }

    /// The same state with Umbrae-post media from `umbrae`.
    #[must_use]
    pub fn with_umbrae(mut self, umbrae: Arc<dyn umbrae_blobs::UmbraeBlobs>) -> Self {
        self.umbrae = umbrae;
        self
    }
}
