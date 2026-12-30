//! Who a request comes from, as the proxy in front of cairn reports it, for
//! limits shared out by address.
//!
//! cairn runs behind a reverse proxy, which adds the address of its own peer
//! at the end of `X-Forwarded-For`: only that last entry is the proxy's word,
//! everything before it is the client's. When it is one of Cloudflare's
//! ([`crate::proxy::is_cloudflare`]), the visitor is Cloudflare's own
//! `CF-Connecting-IP`.
//!
//! A request without a usable address (no proxy, or a private address, such
//! as another proxy's) has no visitor and is held to the overall limits only,
//! as many visitors may share it. An address only ever adds a limit: nothing
//! is allowed because of one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use axum::http::HeaderMap;

/// One visitor: an IPv4 address, or an IPv6 `/64` (what one household or
/// server is usually given).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Visitor(IpAddr);

impl Visitor {
    /// The visitor behind `headers` (module docs).
    pub fn of(headers: &HeaderMap) -> Option<Self> {
        let forwarded = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()?
            .to_str()
            .ok()?;
        let mut ip = parse(forwarded.rsplit(',').next()?)?;
        if crate::proxy::is_cloudflare(ip) {
            ip = parse(headers.get("cf-connecting-ip")?.to_str().ok()?)?;
        }
        if crate::clients::http::is_blocked_ip(ip) {
            return None;
        }
        Some(Self(match ip {
            IpAddr::V4(_) => ip,
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        }))
    }
}

/// An address, with or without a port.
fn parse(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .or_else(|_| s.parse::<SocketAddr>().map(|a| a.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// How much of something each visitor holds now.
#[derive(Debug, Clone, Default)]
pub struct Shares(Arc<Mutex<HashMap<Visitor, usize>>>);

/// One held share, given back when dropped.
#[derive(Debug)]
pub struct Share {
    of: Shares,
    visitor: Visitor,
}

impl Shares {
    /// One more share for `visitor`, or `None` when it holds `max` already.
    pub fn take(&self, visitor: Visitor, max: usize) -> Option<Share> {
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let n = held.entry(visitor).or_default();
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(Share {
            of: self.clone(),
            visitor,
        })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.of.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = held.get_mut(&self.visitor) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.visitor);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(pairs: &[(&'static str, &str)]) -> Option<String> {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        Visitor::of(&h).map(|v| v.0.to_string())
    }

    /// Only the last forwarded entry counts; Cloudflare's own header only
    /// behind Cloudflare; a private or unreadable address is nobody.
    #[test]
    fn the_visitor_is_the_proxys_word() {
        let xff = "x-forwarded-for";
        let cf = "cf-connecting-ip";
        assert_eq!(of(&[(xff, "8.8.8.8")]).as_deref(), Some("8.8.8.8"));
        assert_eq!(of(&[(xff, "1.1.1.1, 8.8.8.8")]).as_deref(), Some("8.8.8.8"));
        assert_eq!(
            of(&[(xff, "1.1.1.1"), (xff, "8.8.4.4:5555")]).as_deref(),
            Some("8.8.4.4")
        );
        // A client's own CF-Connecting-IP is not read.
        assert_eq!(
            of(&[(xff, "8.8.8.8"), (cf, "9.9.9.9")]).as_deref(),
            Some("8.8.8.8")
        );
        assert_eq!(
            of(&[(xff, "8.8.8.8, 172.64.0.1"), (cf, "9.9.9.9")]).as_deref(),
            Some("9.9.9.9")
        );
        assert_eq!(of(&[(xff, "172.64.0.1")]), None);
        // An IPv6 address counts as its /64, a mapped one as its IPv4.
        assert_eq!(
            of(&[(xff, "2a00:1450:4001:82a::200e")]).as_deref(),
            Some("2a00:1450:4001:82a::")
        );
        assert_eq!(of(&[(xff, "::ffff:8.8.8.8")]).as_deref(), Some("8.8.8.8"));
        for none in ["10.0.0.1", "127.0.0.1", "fd00::1", "nonsense", ""] {
            assert_eq!(of(&[(xff, none)]), None, "{none}");
        }
        assert_eq!(of(&[(cf, "9.9.9.9")]), None);
    }

    #[test]
    fn a_share_is_given_back_when_dropped() {
        let shares = Shares::default();
        let a = Visitor("8.8.8.8".parse().unwrap());
        let b = Visitor("9.9.9.9".parse().unwrap());
        let one = shares.take(a, 2).unwrap();
        let _two = shares.take(a, 2).unwrap();
        assert!(shares.take(a, 2).is_none());
        assert!(shares.take(b, 2).is_some(), "another visitor has its own");
        drop(one);
        assert!(shares.take(a, 2).is_some());
        assert_eq!(shares.0.lock().unwrap().len(), 1, "nothing left behind");
    }
}
