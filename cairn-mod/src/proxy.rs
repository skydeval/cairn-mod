//! What cairn tells the proxy in front of it, through one shared folder.
//!
//! The compose setup mounts a folder into both cairn (read-write, named by
//! `CAIRN_PROXY_DIR`) and Caddy (read-only). cairn writes one file there,
//! [`CLOUDFLARE_FILE`], when the site is behind Cloudflare's proxy, and
//! removes it when it is not. Caddy's start script watches for it:
//!
//! - **Absent.** Caddy gets a public certificate for the domain, with its
//!   internal certificate until one is issued.
//! - **Present.** Caddy asks for no public certificate (it serves a
//!   Cloudflare origin certificate from the configuration folder when one is
//!   there, otherwise its internal certificate) and imports the file: the
//!   client address is taken from `CF-Connecting-IP` on connections from
//!   [`CLOUDFLARE_RANGES`].
//!
//! cairn has no other way to reach the proxy: no Docker socket, and not
//! Caddy's admin address.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// The environment variable naming the shared folder. Unset: cairn does not
/// manage a proxy.
pub const DIR_ENV: &str = "CAIRN_PROXY_DIR";

/// The file cairn writes for a site behind Cloudflare's proxy.
pub const CLOUDFLARE_FILE: &str = "cloudflare.caddy";

/// Cloudflare's proxy addresses, as published at
/// <https://www.cloudflare.com/ips/>. The list is fixed in the build:
/// refresh it when Cloudflare changes theirs.
pub const CLOUDFLARE_RANGES: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// The shared folder, when `CAIRN_PROXY_DIR` names one.
pub fn dir() -> Option<PathBuf> {
    std::env::var_os(DIR_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Whether `ip` is in `range` (`address/prefix length`).
fn in_range(ip: IpAddr, range: &str) -> bool {
    let Some((net, len)) = range.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u32>()) else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) if len <= 32 => {
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) if len <= 128 => {
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

/// Whether `ip` is one of Cloudflare's proxy addresses.
pub fn is_cloudflare(ip: IpAddr) -> bool {
    CLOUDFLARE_RANGES.iter().any(|r| in_range(ip, r))
}

/// The text of [`CLOUDFLARE_FILE`]: Caddy global options.
pub fn cloudflare_snippet() -> String {
    format!(
        "# Written by cairn: the site is behind Cloudflare's proxy.\nservers {{\n\ttrusted_proxies static {}\n\tclient_ip_headers CF-Connecting-IP\n}}\n",
        CLOUDFLARE_RANGES.join(" ")
    )
}

/// Whether the proxy is told the site is behind Cloudflare.
pub fn cloudflare(dir: &Path) -> bool {
    dir.join(CLOUDFLARE_FILE).is_file()
}

/// Tell the proxy whether the site is behind Cloudflare: write the file
/// (to a temporary name, then renamed, so the proxy never reads half of it)
/// or remove it.
///
/// # Errors
///
/// The folder cannot be written.
pub fn set_cloudflare(dir: &Path, on: bool) -> std::io::Result<()> {
    let path = dir.join(CLOUDFLARE_FILE);
    if on {
        let tmp = dir.join(".cloudflare.caddy.new");
        std::fs::write(&tmp, cloudflare_snippet())?;
        std::fs::rename(&tmp, &path)
    } else {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflare_addresses_are_recognised() {
        for ip in [
            "173.245.48.1",
            "104.23.255.255",
            "162.159.0.1",
            "2606:4700::1",
        ] {
            assert!(is_cloudflare(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "104.32.0.0",
            "162.160.0.0",
            "2606:4701::1",
            "::1",
        ] {
            assert!(!is_cloudflare(ip.parse().unwrap()), "{ip}");
        }
        for r in CLOUDFLARE_RANGES {
            let (net, _) = r.split_once('/').unwrap();
            assert!(in_range(net.parse().unwrap(), r), "{r}");
        }
    }

    #[test]
    fn the_file_is_written_and_removed() {
        let dir = std::env::temp_dir().join(format!("cairn-proxy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!cloudflare(&dir));
        set_cloudflare(&dir, false).unwrap();
        set_cloudflare(&dir, true).unwrap();
        assert!(cloudflare(&dir));
        let text = std::fs::read_to_string(dir.join(CLOUDFLARE_FILE)).unwrap();
        assert!(text.contains("trusted_proxies static 173.245.48.0/20"));
        assert!(text.contains("client_ip_headers CF-Connecting-IP"));
        set_cloudflare(&dir, false).unwrap();
        assert!(!cloudflare(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
