//! Outbound clients: prism (E1, E5), author PDSes, public
//! record sources and DID resolution, all through the SSRF-hardened HTTP
//! client. Each implements a trait the core model defines.
//!
//! - [`http`]: the hardened client every call goes through;
//! - [`appview`]: public appviews (the `appview:` snapshot source and
//!   hydration views); a `record_cache:` source is read with the PDS
//!   client's `getRecord` at the cache's host;
//! - [`hydration`]: the hydration chain for profiles and `app.bsky.*`
//!   subjects;
//! - [`did`]: DID resolution with its cache and fallback order;
//! - [`lexicon`]: answers checked against the committed lexicons;
//! - [`pds`]: author PDS reads and the admin calls;
//! - [`prism`]: E1 and E5.

pub mod appview;
pub mod did;
pub mod http;
pub mod hydration;
pub mod lexicon;
pub mod pds;
pub mod prism;
