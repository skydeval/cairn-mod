//! Outbound clients: prism (E1, E5), author PDSes, public
//! record sources and DID resolution, all through the SSRF-hardened HTTP
//! client. Each implements a trait the core model defines.
//!
//! - [`http`]: the hardened client every call goes through;
//! - [`appview`]: public appviews (the `appview:` snapshot source and
//!   hydration views); a `record_cache:` source is read with the PDS
//!   client's `getRecord` at the cache's host;
//! - [`chat`]: the chat service's moderation reads (`[chat]`);
//! - [`hydration`]: the hydration chain for profiles and `app.bsky.*`
//!   subjects;
//! - [`did`]: DID resolution with its cache and fallback order;
//! - [`handle`]: handle resolution (DNS TXT, then HTTPS, checked against
//!   the DID document);
//! - [`lexicon`]: answers checked against the committed lexicons;
//! - [`pds`]: author PDS reads and the admin calls;
//! - [`prism`]: E1 and E5;
//! - `stub_origins` (a `stubs` build only): the dev relaxation that lets
//!   `cairn serve` reach the loopback test stubs.

pub mod appview;
pub mod chat;
pub mod did;
pub mod handle;
pub mod http;
pub mod hydration;
pub mod lexicon;
pub mod pds;
pub mod prism;
// Never in a default or release build: see `http`'s test
// `a_build_without_the_stubs_feature_has_no_fetch_relaxation`.
#[cfg(feature = "stubs")]
pub mod stub_origins;
