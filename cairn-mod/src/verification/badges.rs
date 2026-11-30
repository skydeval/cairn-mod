//! The badges a verifier can award: prism defines them, cairn reads the
//! list.
//!
//! - **The list** is `GET <prism>/xrpc/app.nearhorizon.verification.getBadges`
//!   (public, no token) → `{badges: [{id, name, description, color:
//!   "#RRGGBB", icon?, default}]}`, at the `#bsky_appview` endpoint of
//!   `[prism] did`'s DID document (checked against `[prism] url` when set,
//!   as every prism read is). It is kept for [`FRESH_FOR`], an unusable
//!   answer for [`RETRY_AFTER`].
//! - **The fallback.** While prism cannot be reached, or answers that it
//!   does not have the method (`404`, or `MethodNotImplemented`), the list
//!   is the default badge alone ([`fallback`]), so the stock grant keeps
//!   working.
//! - **What is kept of an entry:** an `id` prism takes (1 to 64 bytes, no
//!   whitespace, `|`, `,` or `=`; any other entry is dropped, and so is a
//!   repeated id), written unchanged; the
//!   `name` (the id when it has none); the `description`; the `color` only
//!   when it is exactly `#RRGGBB` (anything else is dropped before it can
//!   reach a page); the `icon`; `default`.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::http::HeaderMap;
use futures_util::future::BoxFuture;
use serde_json::Value;
use tokio::time::Instant;

use super::record::{self, DEFAULT_BADGE};
use super::session;
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{HttpClient, Limits};
use crate::config::{NormalizedUrl, normalize_url};

/// prism's method.
pub const GET_BADGES: &str = "app.nearhorizon.verification.getBadges";

/// How long a list prism answered is kept.
pub const FRESH_FOR: Duration = Duration::from_secs(300);

/// How long the fallback is kept before prism is asked again.
pub const RETRY_AFTER: Duration = Duration::from_secs(60);

/// The read's limits.
const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: 256 * 1024,
};

/// One badge prism defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Badge {
    /// Its id, as the award record names it.
    pub id: String,
    /// Its name.
    pub name: String,
    /// What it means.
    pub description: String,
    /// Its colour, `#RRGGBB`, when prism gave a valid one.
    pub color: Option<String>,
    /// Its icon, when prism names one.
    pub icon: Option<String>,
    /// prism's default badge.
    pub default: bool,
}

/// The default badge alone: the list while prism has none to give.
pub fn fallback() -> Vec<Badge> {
    vec![Badge {
        id: DEFAULT_BADGE.to_owned(),
        name: "Verified".to_owned(),
        description: "The account is who it says it is.".to_owned(),
        color: None,
        icon: None,
        default: true,
    }]
}

/// Whether `c` is exactly `#RRGGBB`.
pub fn valid_color(c: &str) -> bool {
    let b = c.as_bytes();
    b.len() == 7 && b[0] == b'#' && b[1..].iter().all(u8::is_ascii_hexdigit)
}

/// The badges of a `getBadges` answer (module docs); `None` when it is not
/// one or lists none.
pub fn parse_list(body: &Value) -> Option<Vec<Badge>> {
    let mut out: Vec<Badge> = Vec::new();
    for b in body.get("badges")?.as_array()? {
        let Some(id) = b["id"].as_str().filter(|i| record::badge_id_ok(i)) else {
            continue;
        };
        if out.iter().any(|x| x.id == id) {
            continue;
        }
        out.push(Badge {
            id: id.to_owned(),
            name: b["name"]
                .as_str()
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .unwrap_or(id)
                .to_owned(),
            description: b["description"].as_str().unwrap_or_default().to_owned(),
            color: b["color"]
                .as_str()
                .filter(|c| valid_color(c))
                .map(str::to_owned),
            icon: b["icon"].as_str().map(str::to_owned),
            default: b["default"].as_bool() == Some(true),
        });
    }
    (!out.is_empty()).then_some(out)
}

/// Where the list is read.
pub trait BadgeSource: Send + Sync + 'static {
    /// prism's badges; `Ok(None)` when prism answers that it does not have
    /// the method; `Err` when it could not be read.
    fn fetch(&self) -> BoxFuture<'_, Result<Option<Vec<Badge>>, String>>;
}

/// The list from prism.
#[derive(Debug, Clone)]
pub struct PrismBadges {
    http: HttpClient,
    resolver: DidResolver,
    prism_did: String,
    configured_url: Option<NormalizedUrl>,
}

impl PrismBadges {
    /// The list from `prism_did`'s `#bsky_appview` endpoint, which must be
    /// `configured_url` when that is set.
    pub fn new(
        http: HttpClient,
        resolver: DidResolver,
        prism_did: &str,
        configured_url: Option<NormalizedUrl>,
    ) -> Self {
        Self {
            http,
            resolver,
            prism_did: prism_did.to_owned(),
            configured_url,
        }
    }

    async fn read(&self) -> Result<Option<Vec<Badge>>, String> {
        let doc = self
            .resolver
            .resolve(&self.prism_did, Freshness::Cached)
            .await
            .map_err(|e| format!("prism's DID document cannot be resolved: {e}"))?;
        let endpoint = doc
            .appview_endpoint()
            .ok_or("prism's DID document has no #bsky_appview endpoint")?;
        if let Some(configured) = &self.configured_url
            && normalize_url(endpoint.as_str()).ok().as_ref() != Some(configured)
        {
            return Err("[prism] url does not match prism's #bsky_appview endpoint".into());
        }
        let url =
            session::xrpc(endpoint.as_str(), GET_BADGES).ok_or("prism's URL is not usable")?;
        let a = self
            .http
            .get(&url, HeaderMap::new(), LIMITS)
            .await
            .map_err(|e| format!("prism did not answer: {e}"))?;
        if a.status == 404 || session::error_name(&a) == "MethodNotImplemented" {
            return Ok(None);
        }
        if a.status != 200 {
            return Err(format!("prism refused: {}", session::words(&a)));
        }
        let body: Value =
            serde_json::from_slice(&a.body).map_err(|_| "prism's answer is not JSON".to_owned())?;
        parse_list(&body)
            .map(Some)
            .ok_or_else(|| "prism's answer lists no usable badge".to_owned())
    }
}

impl BadgeSource for PrismBadges {
    fn fetch(&self) -> BoxFuture<'_, Result<Option<Vec<Badge>>, String>> {
        Box::pin(self.read())
    }
}

/// The list as the screens use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The badges, prism's default first when it marks one.
    pub badges: Vec<Badge>,
    /// The list is prism's (not the fallback).
    pub from_prism: bool,
    /// Why prism's list is not in use, or empty.
    pub problem: String,
}

impl Listed {
    /// The badge `id`, when listed.
    pub fn find(&self, id: &str) -> Option<&Badge> {
        self.badges.iter().find(|b| b.id == id)
    }

    /// The badge a grant starts on: prism's default, else the first.
    pub fn default_id(&self) -> &str {
        self.badges
            .iter()
            .find(|b| b.default)
            .or_else(|| self.badges.first())
            .map_or(DEFAULT_BADGE, |b| b.id.as_str())
    }
}

/// The cached list. Cheap to share.
#[derive(Clone)]
pub struct Badges {
    source: Option<Arc<dyn BadgeSource>>,
    cache: Arc<Mutex<Option<(Instant, Listed)>>>,
}

impl std::fmt::Debug for Badges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Badges")
            .field("source", &self.source.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for Badges {
    fn default() -> Self {
        Self::fallback_only()
    }
}

impl Badges {
    /// The default badge only (no prism to ask).
    pub fn fallback_only() -> Self {
        Self {
            source: None,
            cache: Arc::default(),
        }
    }

    /// The list read from `source`.
    pub fn new(source: Arc<dyn BadgeSource>) -> Self {
        Self {
            source: Some(source),
            cache: Arc::default(),
        }
    }

    /// The list: the cached one while fresh, else read again.
    pub async fn list(&self) -> Listed {
        let Some(source) = &self.source else {
            return Listed {
                badges: fallback(),
                from_prism: false,
                problem: "no prism is asked".to_owned(),
            };
        };
        if let Some((at, l)) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let keep = if l.from_prism { FRESH_FOR } else { RETRY_AFTER };
            if at.elapsed() < keep {
                return l.clone();
            }
        }
        let listed = match source.fetch().await {
            Ok(Some(mut badges)) => {
                // prism's default first.
                badges.sort_by_key(|b| !b.default);
                Listed {
                    badges,
                    from_prism: true,
                    problem: String::new(),
                }
            }
            Ok(None) => Listed {
                badges: fallback(),
                from_prism: false,
                problem: "prism does not serve badges".to_owned(),
            },
            Err(why) => {
                tracing::warn!(event = "verification_badges_unavailable", why = %why);
                Listed {
                    badges: fallback(),
                    from_prism: false,
                    problem: why,
                }
            }
        };
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Instant::now(), listed.clone()));
        listed
    }

    /// The badge `id`, when the list has it.
    pub async fn find(&self, id: &str) -> Option<Badge> {
        self.list().await.find(id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_list_keeps_only_usable_entries_and_valid_colours() {
        let body = json!({"badges": [
            {"id": "verified", "name": "Verified", "description": "d", "color": "#1D9BF0",
             "default": true},
            {"id": "founder", "name": "", "color": "red"},
            {"id": "x\"><script>", "name": "<b>bold</b>", "color": "#12345"},
            {"id": "", "name": "empty"},
            {"id": "b".repeat(65), "name": "long"},
            {"id": "a b", "name": "space"},
            {"id": "a|b", "name": "bar"},
            {"id": "a,b", "name": "comma"},
            {"id": "a=b", "name": "equals"},
            {"id": "verified", "name": "again"},
            {"name": "no id"}
        ]});
        let l = parse_list(&body).unwrap();
        let ids: Vec<&str> = l.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids, ["verified", "founder", "x\"><script>"]);
        assert_eq!(l[0].color.as_deref(), Some("#1D9BF0"));
        assert!(l[0].default);
        assert_eq!(l[1].name, "founder", "the id stands in for no name");
        assert_eq!(l[1].color, None, "not #RRGGBB: dropped");
        assert_eq!(l[2].color, None);
        assert!(parse_list(&json!({"badges": []})).is_none());
        assert!(parse_list(&json!({})).is_none());
        for ok in ["#000000", "#abcDEF"] {
            assert!(valid_color(ok), "{ok}");
        }
        for bad in ["#abcdeg", "abcdef0", "#abc", "#abcdef ", "url(x)"] {
            assert!(!valid_color(bad), "{bad}");
        }
    }

    struct Scripted(Mutex<Vec<Result<Option<Vec<Badge>>, String>>>);

    impl BadgeSource for Scripted {
        fn fetch(&self) -> BoxFuture<'_, Result<Option<Vec<Badge>>, String>> {
            let next = self.0.lock().unwrap().remove(0);
            Box::pin(async move { next })
        }
    }

    /// prism unreachable or without the method: the default badge alone; a
    /// list prism gives is used, its default first, and kept.
    #[tokio::test(start_paused = true)]
    async fn the_fallback_is_the_default_badge_and_a_list_is_kept() {
        let founder = Badge {
            id: "founder".into(),
            name: "Founder".into(),
            description: String::new(),
            color: None,
            icon: None,
            default: false,
        };
        let verified = Badge {
            default: true,
            ..fallback()[0].clone()
        };
        let b = Badges::new(Arc::new(Scripted(Mutex::new(vec![
            Err("down".into()),
            Ok(None),
            Ok(Some(vec![founder.clone(), verified.clone()])),
        ]))));
        let l = b.list().await;
        assert!(!l.from_prism);
        assert_eq!(l.badges, fallback());
        assert_eq!(l.problem, "down");
        tokio::time::advance(RETRY_AFTER).await;
        let l = b.list().await;
        assert_eq!(l.badges, fallback(), "no method yet");
        assert_eq!(l.default_id(), DEFAULT_BADGE);
        tokio::time::advance(RETRY_AFTER).await;
        let l = b.list().await;
        assert!(l.from_prism);
        assert_eq!(
            l.badges,
            vec![verified, founder.clone()],
            "the default first"
        );
        assert_eq!(
            b.find("founder").await,
            Some(founder),
            "kept: not read again"
        );
        assert_eq!(Badges::fallback_only().list().await.badges, fallback());
    }
}
