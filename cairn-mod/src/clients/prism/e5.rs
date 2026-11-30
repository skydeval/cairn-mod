//! E5: `tools.cairn.appview.getRecordVersions`
//! (the [`IndexSource`]) and `tools.cairn.appview.listKryphocronPosts`.
//!
//! **Versions.** `?uri=…` only (cairn never sends `cid`); 16 MiB. An Umbrae
//! post's versions ([`IndexSource::get_umbrae_versions`]) and a listing
//! whose parameter is an Umbrae post's URI go as `POST` bodies, never in a
//! query string, and only while `[prism] umbrae_posts = "read"`
//! ([`E5Client::with_umbrae_reads`]).
//! Only these answers are parsed:
//!
//! - a `200` valid against the committed lexicon and about the URI asked:
//!   at most one version (its `value` in ATProto JSON, kept exactly as sent
//!   so `$bytes` and `$link` survive for the CID check the store makes), the
//!   `live` state and `degraded`;
//! - an XRPC error body `{"error": "RecordNotFound"}` with status **400**.
//!
//! Everything else is [`IndexAnswer::Failed`]: the same body at any other
//! status (a `404` included), a `400` with another error, the `501` of a
//! prism without E5, `401`, `429`, `500`, a redirect, an endpoint problem, a
//! body over the cap or not valid against the lexicon, an answer about
//! another URI, a version whose value's `$type` is not the URI's collection.
//!
//! **Listing.** Exactly one of `author`, `replyParent`, `quoteOf`
//! ([`ListBy`]), `limit` 1 to 25, `cursor`; 1 MiB. Only a `200` valid against
//! the lexicon is a page; anything else is [`ListAnswer::Failed`] (the page
//! says it failed). Its items are display data: [`ListedPost`] has no path
//! into the snapshot store, so a `verified: false` value is never stored,
//! CID-checked or read for an edge. The listing never moves the E5
//! failure clocks (it is not a version query).
//!
//! The call class is the caller's: [`E5Client::with_class`] gives a view of
//! the same client for interactive, background or exempt (the probe) calls.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::{CallClass, PrismClient, PrismReadError, SMALL_CAP, VERSIONS_CAP};
use crate::clients::http::{Answer, Limits};
use crate::clients::lexicon::Lexicons;
use crate::clients::pds::xrpc_error_name;
use crate::model::snapshot::chain::{IndexAnswer, IndexLive, IndexSource, IndexVersion, NO_TOKEN};
use crate::model::subject::{
    POST_PRIVATE, ReadTier, UmbraeKind, UmbraeUri, read_tier, umbrae_author_segment,
    umbrae_collection_segment,
};
use crate::telemetry::Redacted;

/// The versions method, also its `lxm`.
pub const VERSIONS_NSID: &str = "tools.cairn.appview.getRecordVersions";
/// The listing method, also its `lxm`.
pub const LIST_NSID: &str = "tools.cairn.appview.listKryphocronPosts";
/// A versions call's limits: 16 MiB, 30 s (the request budget cuts an
/// interactive read sooner).
pub const VERSIONS_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: VERSIONS_CAP,
};
/// A listing call's limits: 1 MiB, 10 s (a page a moderator opened).
pub const LIST_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: SMALL_CAP,
};
/// The listing's largest page.
pub const MAX_LIMIT: u8 = 25;

/// The gated fields a listing value must not carry (clear fields
/// only). Dropped if present, so nothing gated reaches a listing page.
const GATED: [&str; 4] = ["text", "facets", "embed", "encodedContent"];

#[derive(Deserialize)]
struct VersionsBody {
    uri: String,
    versions: Vec<VersionItem>,
    live: LiveItem,
    degraded: bool,
}

#[derive(Deserialize)]
struct VersionItem {
    cid: String,
    #[serde(rename = "indexedAt")]
    indexed_at: String,
    value: serde_json::Value,
}

#[derive(Deserialize)]
struct LiveItem {
    cid: String,
    at: String,
    #[serde(default)]
    tracking: Option<bool>,
}

fn time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

fn failed(reason: impl Into<String>) -> IndexAnswer {
    IndexAnswer::Failed(reason.into())
}

/// A stand-in AT-URI for an Umbrae post's URI in the lexicon check: the
/// committed lexicon types `uri` as an `at-uri`, which an Umbrae post's URI
/// is not. Only the check sees it; the answer is read as prism sent it.
const UMBRAE_STAND_IN: &str = "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/tools.umbrae.post/umbrae";

/// `json` for the lexicon check: an answer about the Umbrae post `uri`
/// with its `uri` field, when that is exactly `uri`, replaced by
/// [`UMBRAE_STAND_IN`]. Any other answer is checked as sent.
fn masked<'a>(json: &'a serde_json::Value, uri: &str) -> std::borrow::Cow<'a, serde_json::Value> {
    if read_tier(uri) != ReadTier::Umbrae
        || json
            .get("uri")
            .and_then(serde_json::Value::as_str)
            .map(crate::model::subject::umbrae_uri::accept_legacy_input)
            .as_deref()
            != Some(uri)
    {
        return std::borrow::Cow::Borrowed(json);
    }
    let mut v = json.clone();
    v["uri"] = UMBRAE_STAND_IN.into();
    std::borrow::Cow::Owned(v)
}

/// A listing for the lexicon check: each item URI that is an Umbrae post's
/// replaced by [`UMBRAE_STAND_IN`] (the items are checked one by one after).
fn masked_listing(json: &serde_json::Value) -> serde_json::Value {
    let mut v = json.clone();
    if let Some(posts) = v.get_mut("posts").and_then(serde_json::Value::as_array_mut) {
        for p in posts {
            let umbrae = p
                .get("uri")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|u| read_tier(u) == ReadTier::Umbrae);
            if umbrae {
                p["uri"] = UMBRAE_STAND_IN.into();
            }
        }
    }
    v
}

/// Parse one `getRecordVersions` answer for `uri`.
pub fn parse_versions(uri: &str, answer: &Answer) -> IndexAnswer {
    if answer.status == 400 && xrpc_error_name(answer).as_deref() == Some("RecordNotFound") {
        let degraded = serde_json::from_slice::<serde_json::Value>(&answer.body)
            .ok()
            .and_then(|v| v.get("degraded").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        return IndexAnswer::NotFound { degraded };
    }
    if answer.status != 200 {
        return match xrpc_error_name(answer) {
            Some(e) => failed(format!("status {} {e}", answer.status)),
            None => failed(format!("status {}", answer.status)),
        };
    }
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&answer.body) else {
        return failed("the answer is not JSON");
    };
    if let Err(e) = Lexicons::appview().validate_output(VERSIONS_NSID, &masked(&json, uri)) {
        return failed(e.to_string());
    }
    let Ok(body) = serde_json::from_value::<VersionsBody>(json) else {
        return failed("the answer does not parse");
    };
    // An answer may spell an Umbrae post's URI in its legacy form.
    if crate::model::subject::umbrae_uri::accept_legacy_input(&body.uri) != uri {
        return failed("the answer is about another record");
    }
    let Some(live_at) = time(&body.live.at) else {
        return failed("live.at does not parse");
    };
    // A version whose value is not a record of the URI's collection is an
    // answer about another record: the whole answer is a failed read. An
    // Umbrae record's URI is not an AT-URI; its versions are
    // `tools.umbrae.post` or `tools.umbrae.repost` records, as its URI
    // names, and (in a build with Umbrae support) each must be a record
    // Umbrae's own rules accept as that kind.
    let umbrae = read_tier(uri) == ReadTier::Umbrae;
    let collection = if umbrae {
        umbrae_collection_segment(uri)
            .filter(|c| UmbraeKind::of_collection(c).is_some())
            .map(str::to_owned)
    } else {
        proto_blue::syntax::AtUri::new(uri)
            .ok()
            .and_then(|u| u.collection().map(str::to_owned))
    };
    let mut versions = Vec::with_capacity(body.versions.len());
    for v in body.versions {
        if collection.is_none()
            || v.value.get("$type").and_then(serde_json::Value::as_str) != collection.as_deref()
        {
            return failed("the answer is about another record");
        }
        #[cfg(feature = "umbrae")]
        if umbrae && crate::umbrae_labeler::posts::classify(uri, &v.value).is_none() {
            return failed("a version is not an Umbrae record Umbrae's rules accept");
        }
        let Some(indexed_at) = time(&v.indexed_at) else {
            return failed("indexedAt does not parse");
        };
        versions.push(IndexVersion {
            cid: v.cid,
            indexed_at,
            value: Redacted(v.value),
        });
    }
    IndexAnswer::Versions {
        versions,
        live: Some(IndexLive {
            cid: body.live.cid,
            at: live_at,
            tracking: body.live.tracking,
        }),
        degraded: body.degraded,
    }
}

/// What a listing selects: exactly one of the three.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListBy {
    /// An author's kryphocron posts (`author`).
    Author(String),
    /// Replies to a post (`replyParent`).
    ReplyParent(String),
    /// Quotes of a post (`quoteOf`).
    QuoteOf(String),
}

impl ListBy {
    fn param(&self) -> (&'static str, &str) {
        match self {
            Self::Author(d) => ("author", d),
            Self::ReplyParent(u) => ("replyParent", u),
            Self::QuoteOf(u) => ("quoteOf", u),
        }
    }
}

/// One listing item: for display in the listing and context sections only.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedPost {
    /// The post's URI.
    pub uri: String,
    /// The CID prism holds now.
    pub cid: String,
    /// Its `createdAt` as prism indexed it.
    pub created_at: DateTime<Utc>,
    /// Clear fields only (never logged).
    pub value: Redacted<serde_json::Value>,
    /// `false`: assembled from indexed fields, not the lossless record.
    pub verified: bool,
}

/// A listing answer.
#[derive(Debug, Clone, PartialEq)]
pub enum ListAnswer {
    /// A page.
    Page {
        /// Newest `createdAt` first.
        posts: Vec<ListedPost>,
        /// The next page's cursor.
        cursor: Option<String>,
        /// prism's `degraded`.
        degraded: bool,
    },
    /// The page failed.
    Failed(String),
}

#[derive(Deserialize)]
struct ListBody {
    #[serde(default)]
    cursor: Option<String>,
    posts: Vec<ListItem>,
    degraded: bool,
}

#[derive(Deserialize)]
struct ListItem {
    uri: String,
    cid: String,
    #[serde(rename = "createdAt")]
    created_at: String,
    value: serde_json::Value,
    verified: bool,
}

/// Parse one listing answer for `by`. Every item must be a
/// `tools.kryphocron.feed.postPrivate` URI (by the author, for an `author`
/// listing); a page with any other item is failed whole.
pub fn parse_listing(by: &ListBy, answer: &Answer) -> ListAnswer {
    let fail = |r: &str| ListAnswer::Failed(r.to_owned());
    if answer.status != 200 {
        return ListAnswer::Failed(format!("status {}", answer.status));
    }
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&answer.body) else {
        return fail("the answer is not JSON");
    };
    if let Err(e) = Lexicons::appview().validate_output(LIST_NSID, &masked_listing(&json)) {
        return ListAnswer::Failed(e.to_string());
    }
    let Ok(body) = serde_json::from_value::<ListBody>(json) else {
        return fail("the answer does not parse");
    };
    let mut posts = Vec::with_capacity(body.posts.len());
    for item in body.posts {
        let mut uri = item.uri;
        // An Umbrae post (a build with Umbrae support only): its author is
        // its `<author>` segment, never the group's owner. It is kept in its
        // new form, however the answer spells it.
        if read_tier(&uri) == ReadTier::Umbrae {
            let Some(h) = UmbraeUri::parse_post(&uri).filter(|_| cfg!(feature = "umbrae")) else {
                return fail("an item is not a kryphocron post");
            };
            uri = h.as_bind().to_owned();
            if let ListBy::Author(did) = by
                && umbrae_author_segment(&uri) != Some(did.as_str())
            {
                return fail("an item is by another author");
            }
        } else {
            let Ok(parsed) = proto_blue::syntax::AtUri::new(&uri) else {
                return fail("an item URI does not parse");
            };
            if parsed.collection() != Some(POST_PRIVATE) || parsed.rkey().is_none() {
                return fail("an item is not a kryphocron post");
            }
            if let ListBy::Author(did) = by
                && parsed.authority() != did.as_str()
            {
                return fail("an item is by another author");
            }
        }
        let Some(created_at) = time(&item.created_at) else {
            return fail("createdAt does not parse");
        };
        let mut value = item.value;
        if let Some(obj) = value.as_object_mut() {
            for k in GATED {
                obj.remove(k);
            }
        }
        posts.push(ListedPost {
            uri,
            cid: item.cid,
            created_at,
            value: Redacted(value),
            verified: item.verified,
        });
    }
    ListAnswer::Page {
        posts,
        cursor: body.cursor,
        degraded: body.degraded,
    }
}

/// The E5 client: one call class over the shared prism base.
#[derive(Debug, Clone)]
pub struct E5Client {
    prism: Arc<PrismClient>,
    class: CallClass,
    umbrae: bool,
}

impl E5Client {
    /// An E5 client whose calls take `class` tokens. It reads no Umbrae
    /// post until [`Self::with_umbrae_reads`] turns them on.
    pub fn new(prism: Arc<PrismClient>, class: CallClass) -> Self {
        Self {
            prism,
            class,
            umbrae: false,
        }
    }

    /// The same client, reading Umbrae posts when `on` (`[prism]
    /// umbrae_posts = "read"`).
    #[must_use]
    pub fn with_umbrae_reads(mut self, on: bool) -> Self {
        self.umbrae = on;
        self
    }

    /// The same client with another call class.
    pub fn with_class(&self, class: CallClass) -> Self {
        Self {
            prism: self.prism.clone(),
            class,
            umbrae: self.umbrae,
        }
    }

    /// The call class.
    pub fn class(&self) -> CallClass {
        self.class
    }

    /// One listing page (`limit` clamped to 1..=25).
    pub async fn list_kryphocron_posts(
        &self,
        by: &ListBy,
        limit: u8,
        cursor: Option<&str>,
    ) -> ListAnswer {
        let limit = limit.clamp(1, MAX_LIMIT);
        let (key, value) = by.param();
        // An Umbrae post's URI goes only in a `POST` body, and only while
        // Umbrae-post reads are on.
        let answer = if read_tier(value) == ReadTier::Umbrae {
            let Some(h) = UmbraeUri::parse_post(value).filter(|_| self.umbrae) else {
                return ListAnswer::Failed(crate::model::snapshot::chain::UMBRAE_UNREAD.to_owned());
            };
            let mut body = serde_json::Map::new();
            // Always the new form.
            body.insert(key.to_owned(), h.as_bind().into());
            body.insert("limit".to_owned(), limit.into());
            if let Some(c) = cursor {
                body.insert("cursor".to_owned(), c.into());
            }
            let body = serde_json::Value::Object(body);
            self.prism
                .procedure(LIST_NSID, &body, self.class, LIST_LIMITS)
                .await
        } else {
            let limit = limit.to_string();
            let mut params = vec![(key, value), ("limit", limit.as_str())];
            if let Some(c) = cursor {
                params.push(("cursor", c));
            }
            self.prism
                .query(LIST_NSID, &params, self.class, LIST_LIMITS)
                .await
        };
        match answer {
            Ok(answer) => parse_listing(by, &answer),
            Err(e) => ListAnswer::Failed(e.to_string()),
        }
    }
}

/// E5's listing (`listKryphocronPosts`), as the UI's Kryphocron posts and Context
/// sections call it. Display data only: nothing it returns is stored.
pub trait KryphocronListing: Send + Sync {
    /// One page (`limit` 1 to 25).
    fn list_kryphocron_posts(
        &self,
        by: &ListBy,
        limit: u8,
        cursor: Option<&str>,
    ) -> impl std::future::Future<Output = ListAnswer> + Send;
}

impl KryphocronListing for E5Client {
    async fn list_kryphocron_posts(
        &self,
        by: &ListBy,
        limit: u8,
        cursor: Option<&str>,
    ) -> ListAnswer {
        E5Client::list_kryphocron_posts(self, by, limit, cursor).await
    }
}

impl IndexSource for E5Client {
    async fn get_record_versions(&self, uri: &str) -> IndexAnswer {
        match self
            .prism
            .query(VERSIONS_NSID, &[("uri", uri)], self.class, VERSIONS_LIMITS)
            .await
        {
            Ok(answer) => parse_versions(uri, &answer),
            // Never sent: no failure clock moves.
            Err(PrismReadError::Busy(_)) => IndexAnswer::Failed(NO_TOKEN.to_owned()),
            Err(e) => IndexAnswer::Failed(e.to_string()),
        }
    }

    fn umbrae_reads(&self) -> bool {
        self.umbrae
    }

    async fn get_umbrae_versions(&self, uri: &UmbraeUri) -> IndexAnswer {
        if !self.umbrae {
            return IndexAnswer::Failed(crate::model::snapshot::chain::UMBRAE_UNREAD.to_owned());
        }
        let body = serde_json::json!({ "uri": uri });
        match self
            .prism
            .procedure(VERSIONS_NSID, &body, self.class, VERSIONS_LIMITS)
            .await
        {
            Ok(answer) => parse_versions(uri.as_bind(), &answer),
            Err(PrismReadError::Busy(_)) => IndexAnswer::Failed(NO_TOKEN.to_owned()),
            Err(e) => IndexAnswer::Failed(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests;
