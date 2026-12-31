//! E5: `tools.cairn.appview.getRecordVersions` (the [`IndexSource`]).
//!
//! **Versions.** `?uri=…` only (cairn never sends `cid`); 16 MiB. An Umbrae
//! post's versions ([`IndexSource::get_umbrae_versions`]) are asked for in a
//! `POST` body, never in a query string, and only while `[prism] umbrae_posts = "read"`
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
//! E5's listing of an author's, a post's replies' or its quotes' kryphocron
//! posts (`tools.cairn.appview.listKryphocronPosts`) is not called.
//!
//! The call class is the caller's: [`E5Client::with_class`] gives a view of
//! the same client for interactive, background or exempt (the probe) calls.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::{CallClass, PrismClient, PrismReadError, VERSIONS_CAP};
use crate::clients::http::{Answer, Limits};
use crate::clients::lexicon::Lexicons;
use crate::clients::pds::xrpc_error_name;
use crate::model::snapshot::chain::{IndexAnswer, IndexLive, IndexSource, IndexVersion, NO_TOKEN};
use crate::model::subject::{
    ReadTier, UmbraeKind, UmbraeUri, read_tier, umbrae_collection_segment,
};
use crate::telemetry::Redacted;

/// The versions method, also its `lxm`.
pub const VERSIONS_NSID: &str = "tools.cairn.appview.getRecordVersions";
/// A versions call's limits: 16 MiB, 30 s (the request budget cuts an
/// interactive read sooner).
pub const VERSIONS_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: VERSIONS_CAP,
};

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
