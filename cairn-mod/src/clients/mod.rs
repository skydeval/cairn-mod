//! Outbound clients: prism (E1, E5), author PDSes, public
//! record sources and DID resolution, all through the SSRF-hardened HTTP
//! client. Each implements a trait the core model defines.
//!
//! - [`http`]: the hardened client every call goes through;
//! - [`did`]: DID resolution with its cache and fallback order;
//! - [`lexicon`]: answers checked against the committed lexicons;
//! - [`pds`]: author PDS reads and the admin calls;
//! - [`prism`]: E1 and E5.

pub mod did;
pub mod http;
pub mod lexicon;
pub mod pds;
pub mod prism;
