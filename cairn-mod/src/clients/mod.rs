//! Outbound clients: prism (E1, E5), author PDSes, public
//! record sources and DID resolution, all through the SSRF-hardened HTTP
//! client. Each implements a trait the core model defines.

pub mod pds;
pub mod prism;
