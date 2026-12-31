//! The proxy blocks for one identity's host: what the shipped
//! templates (`Caddyfile`, `deploy/nginx/cairn.conf`) carry, commented, per
//! further labeler, and what a labeler's Overview shows to copy.
//!
//! - **A moderation labeler's public host** proxies everything to cairn,
//!   with the long-request timeouts of the primary's host for its
//!   `tools.ozone.*` routes (no UI routes: the UI is the primary's only).
//! - **A twin's host** proxies only `/.well-known/did.json`, the two
//!   `com.atproto.label.*` paths (the stream's websocket upgrade passing
//!   through) and the twin's two profile paths
//!   ([`super::labeler_profile`]), answers `404` to anything else, and
//!   keeps no access log, so prism's `Authorization` header is never
//!   logged.
//! - **A labels-only labeler's host** proxies `did.json`, `atproto-did`
//!   (its handle's proof, when its handle is the host), the two label
//!   paths and `createReport` (so a report a PDS proxies to it gets cairn's
//!   `400`, not the proxy's answer), and answers `404` to anything else.
//!
//! Every block passes `Host` through as is: cairn picks the identity by it.
//! The upstream is the templates' (`cairn:8080` for Caddy, the `cairn`
//! upstream for nginx), and nginx's certificate paths are placeholders
//! named after the host.

use crate::model::labeler::registry::{Kind, Side};

/// The paths a twin's host proxies: every route cairn serves on it.
pub const TWIN_PATHS: [&str; 5] = [
    "/.well-known/did.json",
    "/xrpc/com.atproto.label.queryLabels",
    "/xrpc/com.atproto.label.subscribeLabels",
    "/xrpc/tools.cairn.labeler.getKryphocronProfile",
    "/xrpc/tools.cairn.labeler.getKryphocronProfileBlob",
];

/// The paths a labels-only labeler's host proxies.
pub const LABELS_ONLY_PATHS: [&str; 5] = [
    "/.well-known/did.json",
    "/.well-known/atproto-did",
    "/xrpc/com.atproto.label.queryLabels",
    "/xrpc/com.atproto.label.subscribeLabels",
    "/xrpc/com.atproto.moderation.createReport",
];

/// The `tools.ozone.*` routes the templates give a 200 s read timeout
/// (`ui::LONG_READ_ROUTES` without the UI's).
const LONG: [&str; 3] = [
    "/xrpc/tools.ozone.moderation.emitEvent",
    "/xrpc/tools.ozone.moderation.emitEvents",
    "/xrpc/tools.ozone.report.refreshStats",
];

/// Which surface a host carries, for its proxy block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// A moderation labeler's public host, other than the primary's.
    Moderation,
    /// A twin's host.
    KryphocronTwin,
    /// A labels-only labeler's host.
    LabelsOnly,
}

impl HostKind {
    /// The surface of an identity on `side` of a labeler of `kind`.
    pub fn of(kind: Kind, side: Side) -> Self {
        match (kind, side) {
            (_, Side::Kryphocron) => Self::KryphocronTwin,
            (Kind::Moderation, Side::Public) => Self::Moderation,
            (Kind::LabelsOnly, Side::Public) => Self::LabelsOnly,
        }
    }
}

/// One host's blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyBlocks {
    /// The Caddy site block.
    pub caddy: String,
    /// The nginx server blocks.
    pub nginx: String,
}

const HSTS: &str = "Strict-Transport-Security \"max-age=31536000; includeSubDomains\"";

fn caddy(kind: HostKind, authority: &str) -> String {
    let mut out = format!("{authority} {{\n\theader {HSTS}\n\n");
    match kind {
        HostKind::Moderation => {
            out.push_str(&format!("\t@long path {}\n", LONG.join(" ")));
            out.push_str(
                "\thandle @long {\n\t\treverse_proxy cairn:8080 {\n\t\t\ttransport http {\n\
                 \t\t\t\tresponse_header_timeout 200s\n\t\t\t\tread_timeout 200s\n\t\t\t}\n\
                 \t\t}\n\t}\n\n\thandle {\n\t\treverse_proxy cairn:8080\n\t}\n",
            );
        }
        HostKind::KryphocronTwin | HostKind::LabelsOnly => {
            let paths: &[&str] = if kind == HostKind::KryphocronTwin {
                &TWIN_PATHS
            } else {
                &LABELS_ONLY_PATHS
            };
            out.push_str(&format!("\t@labels path {}\n", paths.join(" ")));
            out.push_str(
                "\thandle @labels {\n\t\treverse_proxy cairn:8080\n\t}\n\n\
                 \thandle {\n\t\trespond 404\n\t}\n",
            );
        }
    }
    out.push_str("}\n");
    out
}

fn location(path: &str, extra: &[&str]) -> String {
    let mut out = format!(
        "    location = {path} {{\n        proxy_pass http://cairn;\n        proxy_http_version 1.1;\n"
    );
    for line in extra {
        out.push_str(&format!("        {line}\n"));
    }
    out.push_str("    }\n\n");
    out
}

/// The WebSocket location's own lines. A location that sets any
/// `proxy_set_header` inherits none from its server, so `Host` (cairn
/// routes by it) and `X-Forwarded-*` are repeated here.
const STREAM: [&str; 8] = [
    "# A location with its own proxy_set_header inherits none from the",
    "# server, so the server-level headers are repeated here.",
    "proxy_set_header Host $host;",
    "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
    "proxy_set_header X-Forwarded-Proto $scheme;",
    "proxy_set_header Upgrade $http_upgrade;",
    "proxy_set_header Connection \"upgrade\";",
    "proxy_read_timeout 1h;",
];

fn nginx(kind: HostKind, authority: &str) -> String {
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !authority.starts_with('[') || h.ends_with(']') => (h, Some(p)),
        _ => (authority, None),
    };
    let listen = port.unwrap_or("443");
    let mut out = format!(
        "server {{\n    listen {listen} ssl;\n    http2 on;\n    server_name {host};\n\n\
         \x20   ssl_certificate     /etc/nginx/tls/{host}-fullchain.pem;\n\
         \x20   ssl_certificate_key /etc/nginx/tls/{host}-privkey.pem;\n\n\
         \x20   add_header {HSTS} always;\n"
    );
    if kind == HostKind::KryphocronTwin {
        out.push_str("    access_log off;\n");
    }
    // A link feed's `syncSource` body may be 5 MiB; nginx's default is 1.
    if kind == HostKind::Moderation {
        out.push_str("\n    client_max_body_size 6m;\n");
    }
    out.push_str(
        "\n    proxy_set_header Host $host;\n\
         \x20   proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
         \x20   proxy_set_header X-Forwarded-Proto $scheme;\n\n",
    );
    match kind {
        HostKind::Moderation => {
            out.push_str("    # subscribeLabels is a WebSocket.\n");
            out.push_str(&location(TWIN_PATHS[2], &STREAM));
            for path in LONG {
                out.push_str(&location(path, &["proxy_read_timeout 200s;"]));
            }
            out.push_str(
                "    location / {\n        proxy_pass http://cairn;\n        proxy_http_version 1.1;\n    }\n",
            );
        }
        HostKind::KryphocronTwin | HostKind::LabelsOnly => {
            let paths: &[&str] = if kind == HostKind::KryphocronTwin {
                &TWIN_PATHS
            } else {
                &LABELS_ONLY_PATHS
            };
            for path in paths {
                if *path == TWIN_PATHS[2] {
                    out.push_str("    # subscribeLabels is a WebSocket.\n");
                    out.push_str(&location(path, &STREAM));
                } else {
                    out.push_str(&location(path, &[]));
                }
            }
            out.push_str("    location / {\n        return 404;\n    }\n");
        }
    }
    out.push_str("}\n");
    if port.is_none() {
        out.push_str(&format!(
            "\nserver {{\n    listen 80;\n    server_name {host};\n    return 301 https://$host$request_uri;\n}}\n"
        ));
    }
    out
}

/// The blocks for the host `authority` (an identity's `host`: the host and,
/// when not 443, `:port`) carrying `kind`'s surface.
pub fn blocks(kind: HostKind, authority: &str) -> ProxyBlocks {
    ProxyBlocks {
        caddy: caddy(kind, authority),
        nginx: nginx(kind, authority),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(rel: &str) -> String {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("deploy");
        std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }

    /// `text` as the templates comment it out: `#` before an indented line,
    /// `# ` before any other, `#` alone for an empty one.
    fn commented(text: &str) -> String {
        text.lines()
            .map(|l| {
                if l.is_empty() {
                    "#\n".to_owned()
                } else if l.starts_with([' ', '\t']) {
                    format!("#{l}\n")
                } else {
                    format!("# {l}\n")
                }
            })
            .collect()
    }

    const EXAMPLES: [(HostKind, &str); 3] = [
        (HostKind::Moderation, "eu.cairn.example"),
        (HostKind::KryphocronTwin, "eu-kryphocron.cairn.example"),
        (HostKind::LabelsOnly, "pronouns.cairn.example"),
    ];

    /// The shipped templates carry, commented, exactly the blocks the
    /// Overview shows, one per kind of further host.
    #[test]
    fn the_templates_carry_the_blocks_commented() {
        let caddyfile = read("Caddyfile");
        let nginx_conf = read("nginx/cairn.conf");
        for (kind, host) in EXAMPLES {
            let b = blocks(kind, host);
            assert!(
                caddyfile.contains(&commented(&b.caddy)),
                "Caddyfile lacks {kind:?}:\n{}",
                commented(&b.caddy)
            );
            assert!(
                nginx_conf.contains(&commented(&b.nginx)),
                "cairn.conf lacks {kind:?}:\n{}",
                commented(&b.nginx)
            );
        }
    }

    fn proxied_caddy(block: &str) -> Vec<&str> {
        block
            .lines()
            .find(|l| l.trim_start().starts_with("@labels path"))
            .map(|l| l.split_whitespace().skip(2).collect())
            .unwrap_or_default()
    }

    fn proxied_nginx(block: &str) -> Vec<&str> {
        block
            .lines()
            .filter_map(|l| l.trim().strip_prefix("location = "))
            .map(|l| l.trim_end_matches(" {"))
            .collect()
    }

    /// A twin's host proxies its five paths only (the profile's two are the
    /// routes cairn serves under those names), keeps no access log, and
    /// passes `Host` and the upgrade through; a labels-only host proxies
    /// its own five; a moderation host proxies everything.
    #[test]
    fn each_kind_proxies_only_its_paths() {
        use crate::xrpc::labeler_profile::{GET_KRYPHOCRON_PROFILE, GET_KRYPHOCRON_PROFILE_BLOB};
        assert_eq!(TWIN_PATHS[3], format!("/xrpc/{GET_KRYPHOCRON_PROFILE}"));
        assert_eq!(
            TWIN_PATHS[4],
            format!("/xrpc/{GET_KRYPHOCRON_PROFILE_BLOB}")
        );
        let twin = blocks(HostKind::KryphocronTwin, "eu-kryphocron.cairn.example");
        assert_eq!(proxied_caddy(&twin.caddy), TWIN_PATHS);
        assert_eq!(twin.caddy.matches("reverse_proxy").count(), 1);
        assert!(twin.caddy.contains("respond 404"));
        assert_eq!(proxied_nginx(&twin.nginx), TWIN_PATHS);
        assert!(twin.nginx.contains("access_log off;"));
        assert!(twin.nginx.contains("return 404;"));
        assert!(
            twin.nginx
                .contains("proxy_set_header Upgrade $http_upgrade;")
        );

        let only = blocks(HostKind::LabelsOnly, "pronouns.cairn.example");
        assert_eq!(proxied_caddy(&only.caddy), LABELS_ONLY_PATHS);
        assert_eq!(proxied_nginx(&only.nginx), LABELS_ONLY_PATHS);
        assert!(only.nginx.contains("return 404;"));

        let m = blocks(HostKind::Moderation, "eu.cairn.example");
        assert!(!m.caddy.contains("respond 404") && !m.nginx.contains("return 404;"));
        assert!(
            m.caddy
                .contains("\thandle {\n\t\treverse_proxy cairn:8080\n\t}")
        );
        assert!(
            m.nginx
                .contains("    location / {\n        proxy_pass http://cairn;")
        );
        for b in [&twin, &only, &m] {
            assert!(!b.caddy.contains("header_up Host"));
            assert!(!b.caddy.contains("log"));
            assert!(b.nginx.contains("proxy_set_header Host $host;"));
            assert!(!b.nginx.to_ascii_lowercase().contains("$http_authorization"));
        }
        assert_eq!(
            HostKind::of(Kind::Moderation, Side::Kryphocron),
            HostKind::KryphocronTwin
        );
        assert_eq!(
            HostKind::of(Kind::LabelsOnly, Side::Public),
            HostKind::LabelsOnly
        );
    }

    #[test]
    fn a_ported_host_listens_on_its_port_without_a_redirect() {
        let b = blocks(HostKind::KryphocronTwin, "eu-kryphocron.cairn.example:8443");
        assert!(b.caddy.starts_with("eu-kryphocron.cairn.example:8443 {"));
        assert!(b.nginx.contains("listen 8443 ssl;"));
        assert!(b.nginx.contains("server_name eu-kryphocron.cairn.example;"));
        assert!(!b.nginx.contains("listen 80;"));
        let b = blocks(HostKind::KryphocronTwin, "eu-kryphocron.cairn.example");
        assert!(b.nginx.contains("listen 443 ssl;"));
        assert!(b.nginx.contains("listen 80;"));
    }
}
