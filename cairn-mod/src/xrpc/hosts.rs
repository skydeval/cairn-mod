//! The host map: which identity's surface a request is served.
//!
//! The request's host (`Host`, else the URI's authority), compared
//! case-insensitively and with an explicit `:443` dropped, selects:
//!
//! - **a known host**, the host of any identity the registry holds (draft,
//!   active or retired): that identity's surface ([`Surfaces::build`]);
//! - **a lost host**, one a `key_dir` sidecar names for a DID no identity
//!   row has: `404` with an empty body on every
//!   path. A host a known identity holds always wins over a lost one, so the
//!   primary's origin can never be made lost;
//! - **any other host**: the primary's public origin, so a proxy
//!   that rewrites `Host` can only make other identities unreachable, never
//!   serve one identity's labels on another's origin. While `key_dir` cannot
//!   be read at all, such a host answers `404` instead, except loopback
//!   addresses and `localhost` (health probes).
//!
//! The map is built from the live registry on each request, so an identity
//! the registry learns of is served at once. Each identity's router is built
//! once and kept while its DID, origin, side and labeler type (and, for a
//! moderation labeler's public identity, its twin's DID) stay the same.
//!
//! The lost hosts and the `key_dir` verdict ([`LostHosts`]) are a [`Live`]
//! slot that the key ring fills from the key directory's sidecars at each
//! of its loads ([`crate::model::labeler::keyring::KeyRing::lost_hosts`]).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::HOST;
use axum::response::{IntoResponse, Response};

use super::Surfaces;
use crate::model::labeler::registry::{Identity, Kind, Labeler, Side};
use crate::model::labeler::{Live, PRIMARY, Registry};

/// What the key directory tells the host map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LostHosts {
    /// Each lost host (normalized, [`normalize`]) and the DID its sidecar
    /// names.
    pub hosts: BTreeMap<String, String>,
    /// `key_dir` is set (or needed) but cannot be read at all.
    pub key_dir_unreadable: bool,
}

/// Where a request goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// A known identity's surface.
    Identity {
        /// Its labeler.
        labeler: i64,
        /// `labeler_identity.id`.
        identity: i64,
    },
    /// A lost identity's host: `404` on every path.
    Lost,
    /// An unknown host: the primary's public origin.
    Primary,
    /// An unknown host while `key_dir` cannot be read: `404`.
    Closed,
}

/// A request host as the map compares it: trimmed, lowercase, without an
/// explicit default port.
pub fn normalize(raw: &str) -> String {
    let host = raw.trim().to_ascii_lowercase();
    match host.strip_suffix(":443") {
        Some(h) => h.to_owned(),
        None => host,
    }
}

/// Whether `host` (normalized) is a loopback address or `localhost`, with
/// any port.
pub fn is_loopback(host: &str) -> bool {
    let bare = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if host.matches(':').count() > 1 {
        // An IPv6 literal without brackets has no port.
        host
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    bare == "localhost" || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The target of a request whose host is `host` (`None`: neither `Host` nor
/// an authority), given every labeler and the key directory's verdict.
pub fn target(labelers: &[Arc<Labeler>], lost: &LostHosts, host: Option<&str>) -> Target {
    let host = host.map(normalize);
    if let Some(h) = &host {
        for l in labelers {
            if let Some(i) = l.identities.iter().find(|i| i.host == *h) {
                return Target::Identity {
                    labeler: l.id,
                    identity: i.id,
                };
            }
        }
        if lost.hosts.contains_key(h) {
            return Target::Lost;
        }
    }
    if lost.key_dir_unreadable && !host.as_deref().is_some_and(is_loopback) {
        return Target::Closed;
    }
    Target::Primary
}

/// The request's host: `Host`, else the URI's authority.
fn request_host(req: &Request) -> Option<String> {
    req.headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()))
}

/// What an identity's router was built from: a change rebuilds it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fingerprint {
    kind: Kind,
    is_primary: bool,
    side: Side,
    did: String,
    origin: String,
    twin: Option<String>,
}

fn fingerprint(labeler: &Labeler, identity: &Identity) -> Fingerprint {
    Fingerprint {
        kind: labeler.kind,
        is_primary: labeler.is_primary,
        side: identity.side,
        did: identity.did.clone(),
        origin: identity.origin.clone(),
        twin: (identity.side == Side::Public)
            .then(|| labeler.identity(Side::Kryphocron).map(|t| t.did.clone()))
            .flatten(),
    }
}

/// The dispatcher's shared parts.
struct Dispatch {
    registry: Registry,
    lost: Live<LostHosts>,
    surfaces: Arc<Surfaces>,
    built: Mutex<HashMap<i64, (Fingerprint, Router)>>,
}

impl Dispatch {
    /// The router for `identity` of `labeler`, built on first use and
    /// whenever what it was built from changed.
    fn router(&self, labeler: &Labeler, identity: &Identity) -> Router {
        let want = fingerprint(labeler, identity);
        let mut built = self.built.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((have, r)) = built.get(&identity.id)
            && *have == want
        {
            return r.clone();
        }
        let r = self.surfaces.build(labeler, identity);
        built.insert(identity.id, (want, r.clone()));
        r
    }

    /// Whether `host` is served at all: every host but a lost one and a
    /// closed unknown one.
    fn serves(&self, host: Option<&str>) -> bool {
        !matches!(
            target(&self.registry.labelers(), &self.lost.get(), host),
            Target::Lost | Target::Closed
        )
    }

    fn route(&self, host: Option<&str>) -> Option<Router> {
        let labelers = self.registry.labelers();
        let lost = self.lost.get();
        let (labeler, identity) = match target(&labelers, &lost, host) {
            Target::Identity { labeler, identity } => (labeler, identity),
            Target::Primary => {
                let primary = labelers.iter().find(|l| l.id == PRIMARY)?;
                let public = primary.identity(Side::Public)?;
                (primary.id, public.id)
            }
            Target::Lost | Target::Closed => return None,
        };
        let l = labelers.iter().find(|l| l.id == labeler)?;
        let i = l.identities.iter().find(|i| i.id == identity)?;
        Some(self.router(l, i))
    }
}

/// The one router `cairn serve` listens with: every request goes to the
/// surface its host selects (module docs). A lost host, a closed unknown
/// host, and a registry without the primary answer `404` with an empty
/// body. `tools.cairn.instance.getPrimaryLabeler` is answered here, the same
/// on every served host ([`super::instance`]).
pub fn dispatch(registry: Registry, lost: Live<LostHosts>, surfaces: Arc<Surfaces>) -> Router {
    let d = Arc::new(Dispatch {
        registry,
        lost,
        surfaces,
        built: Mutex::default(),
    });
    Router::new().fallback(move |req: Request| {
        let host = request_host(&req);
        let instance = super::instance::is_path(req.uri().path()) && d.serves(host.as_deref());
        let target = if instance {
            None
        } else {
            d.route(host.as_deref())
        };
        let d = d.clone();
        async move {
            if instance {
                let p = &d.surfaces.primary;
                return super::instance::respond(
                    &p.pool,
                    &d.registry,
                    req.method(),
                    req.uri().path(),
                )
                .await;
            }
            let Some(mut target) = target else {
                return StatusCode::NOT_FOUND.into_response();
            };
            // A Router is always ready.
            let r: Response = match tower_service::Service::call(&mut target, req).await {
                Ok(r) => r.into_response(),
                Err(never) => match never {},
            };
            r
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::labeler::registry::DocMode;

    fn identity(id: i64, side: Side, host: &str) -> Identity {
        Identity {
            id,
            uuid: format!("00000000-0000-0000-0000-{id:012}"),
            side,
            did: format!("did:web:{host}"),
            origin: format!("https://{host}"),
            host: host.to_owned(),
            doc_mode: DocMode::CairnWeb,
            pds_url: None,
            repo_key: None,
            active_key: None,
            handle: None,
            did_document_base: None,
        }
    }

    fn labeler(id: i64, kind: Kind, identities: Vec<Identity>) -> Arc<Labeler> {
        Arc::new(Labeler {
            id,
            slug: format!("l{id}"),
            display_name: format!("L{id}"),
            kind,
            state: "active".into(),
            is_primary: id == PRIMARY,
            hidden: false,
            identities,
            reporting: Default::default(),
            umbrae_id: None,
            umbrae_twin_of: None,
        })
    }

    fn labelers() -> Vec<Arc<Labeler>> {
        vec![
            labeler(
                1,
                Kind::Moderation,
                vec![
                    identity(1, Side::Public, "mod.example"),
                    identity(2, Side::Kryphocron, "labels-kryphocron.mod.example"),
                ],
            ),
            labeler(
                2,
                Kind::Moderation,
                vec![
                    identity(3, Side::Public, "eu.mod.example"),
                    identity(4, Side::Kryphocron, "eu-kryphocron.mod.example:8443"),
                ],
            ),
            labeler(
                3,
                Kind::LabelsOnly,
                vec![identity(5, Side::Public, "pronouns.example")],
            ),
        ]
    }

    #[test]
    fn a_known_host_selects_its_identity_and_any_other_is_the_primary() {
        let l = labelers();
        let none = LostHosts::default();
        for (host, want) in [
            ("mod.example", (1, 1)),
            ("MOD.example:443", (1, 1)),
            ("labels-kryphocron.mod.example", (1, 2)),
            ("eu.mod.example", (2, 3)),
            ("eu-kryphocron.mod.example:8443", (2, 4)),
            ("pronouns.example", (3, 5)),
        ] {
            assert_eq!(
                target(&l, &none, Some(host)),
                Target::Identity {
                    labeler: want.0,
                    identity: want.1
                },
                "{host}"
            );
        }
        for host in [
            "eu-kryphocron.mod.example",
            "eu.mod.example:8443",
            "eu.mod.example.evil",
            "elsewhere.example",
            "127.0.0.1:8080",
            "",
        ] {
            assert_eq!(target(&l, &none, Some(host)), Target::Primary, "{host}");
        }
        assert_eq!(target(&l, &none, None), Target::Primary);
    }

    #[test]
    fn a_lost_host_is_404_and_a_known_host_wins_over_it() {
        let l = labelers();
        let lost = LostHosts {
            hosts: BTreeMap::from([
                ("gone.mod.example".into(), "did:web:gone.mod.example".into()),
                ("mod.example".into(), "did:web:old.example".into()),
            ]),
            key_dir_unreadable: false,
        };
        assert_eq!(target(&l, &lost, Some("GONE.mod.example")), Target::Lost);
        assert_eq!(
            target(&l, &lost, Some("mod.example")),
            Target::Identity {
                labeler: 1,
                identity: 1
            },
            "the primary's origin can never be made lost"
        );
        assert_eq!(target(&l, &lost, Some("other.example")), Target::Primary);
    }

    #[test]
    fn an_unreadable_key_dir_closes_unknown_hosts_except_loopback() {
        let l = labelers();
        let closed = LostHosts {
            hosts: BTreeMap::new(),
            key_dir_unreadable: true,
        };
        for host in ["elsewhere.example", "10.0.0.1:8080", ""] {
            assert_eq!(target(&l, &closed, Some(host)), Target::Closed, "{host}");
        }
        assert_eq!(target(&l, &closed, None), Target::Closed);
        for host in [
            "127.0.0.1:8080",
            "127.1.2.3",
            "localhost",
            "LOCALHOST:8080",
            "[::1]:8080",
            "::1",
        ] {
            assert_eq!(target(&l, &closed, Some(host)), Target::Primary, "{host}");
        }
        assert_eq!(
            target(&l, &closed, Some("eu.mod.example")),
            Target::Identity {
                labeler: 2,
                identity: 3
            },
            "known hosts are served"
        );
    }
}
