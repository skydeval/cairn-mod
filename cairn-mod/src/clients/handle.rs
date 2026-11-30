//! Handle resolution (the atproto handle spec): a handle to the DID it
//! claims, checked both ways.
//!
//! - **Syntax first.** The input is trimmed, a leading `@` dropped and the
//!   rest lowercased. It must be a valid atproto handle, not
//!   `handle.invalid`, and not under a TLD the spec disallows (`.local`,
//!   `.onion`, …). Nothing is looked up for an input that fails.
//! - **DNS TXT, then HTTPS**, the reference implementations' order.
//!   - DNS: the TXT records of `_atproto.<handle>.` through the system
//!     resolver (`/etc/resolv.conf`), bounded by [`DNS_TIMEOUT`]. There is
//!     never a DNS-over-HTTPS fallback to a third party, which would tell
//!     it who is signing in. Each record's strings are joined; exactly one
//!     `did=<did>` value with valid DID syntax is the answer. None, several,
//!     or a lookup failure is no answer from DNS.
//!   - HTTPS: `https://<handle>/.well-known/atproto-did` through the
//!     hardened client (https only, public addresses, no redirects) with
//!     [`HTTPS_LIMITS`]. Only a `200` whose trimmed body is a bare DID
//!     (`did:` prefix, at most [`MAX_DID_LEN`] bytes, valid syntax) is an
//!     answer. An HTML homepage is no answer.
//! - **Bidirectional.** The DID's document must list `at://<handle>` in
//!   `alsoKnownAs` (compared case-insensitively). Otherwise the handle does
//!   not resolve, whichever method answered.
//!
//! The UI sign-in uses it (`ui::oauth`). It is shared so other places that
//! take a handle can use the same rules.

#[cfg(test)]
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::proto::rr::rdata::TXT;
use proto_blue::syntax::{Did, HANDLE_INVALID, Handle, is_valid_tld};
use reqwest::header::HeaderMap;
use url::Url;

use super::did::{DidDocument, DidResolver, Freshness};
use super::http::{HttpClient, Limits};

/// The bound on one DNS TXT lookup.
pub const DNS_TIMEOUT: Duration = Duration::from_secs(3);

/// The limits of the HTTPS well-known fetch: a DID is small.
pub const HTTPS_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(5),
    max_bytes: 4096,
};

/// The longest DID accepted from either method (the DID spec's 2 KiB).
pub const MAX_DID_LEN: usize = 2048;

/// Why a handle did not resolve.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandleError {
    /// Not a usable handle; nothing was looked up.
    #[error("not a valid handle")]
    Syntax,
    /// Neither DNS nor HTTPS gave a DID.
    #[error("the handle does not name a DID")]
    NotFound,
    /// The DID's document could not be resolved.
    #[error("the DID document could not be resolved")]
    Document,
    /// The DID's document does not claim the handle.
    #[error("the DID document does not claim the handle")]
    Mismatch,
}

/// A resolved, verified handle.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// The handle, normalized.
    pub handle: String,
    /// The DID it names.
    pub did: String,
    /// The DID's document, which claims the handle.
    pub doc: Arc<DidDocument>,
}

/// The input as a normalized handle.
///
/// # Errors
///
/// [`HandleError::Syntax`].
pub fn normalize(input: &str) -> Result<String, HandleError> {
    let h = input.trim().trim_start_matches('@').to_ascii_lowercase();
    if h == HANDLE_INVALID || !Handle::is_valid(&h) || !is_valid_tld(&h) {
        return Err(HandleError::Syntax);
    }
    Ok(h)
}

/// A bare DID: trimmed, `did:`, at most [`MAX_DID_LEN`] bytes, valid
/// syntax.
fn bare_did(text: &str) -> Option<String> {
    let t = text.trim();
    (t.starts_with("did:") && t.len() <= MAX_DID_LEN && Did::new(t).is_ok()).then(|| t.to_owned())
}

/// The DID named by a name's TXT values (each one record's strings
/// joined): exactly one `did=` value, with valid syntax.
pub fn did_from_txt<S: AsRef<str>>(values: &[S]) -> Option<String> {
    let mut dids = values
        .iter()
        .filter_map(|v| v.as_ref().strip_prefix("did="));
    let first = dids.next()?;
    if dids.next().is_some() {
        return None;
    }
    bare_did(first).filter(|d| d == first)
}

/// Whether `doc` claims `handle` (normalized) in `alsoKnownAs`.
pub fn claims(doc: &DidDocument, handle: &str) -> bool {
    doc.also_known_as.iter().any(|a| {
        a.strip_prefix("at://")
            .is_some_and(|h| h.eq_ignore_ascii_case(handle))
    })
}

#[derive(Clone)]
enum Dns {
    /// The system resolver, built on first use; `None` when the system
    /// configuration could not be read (DNS then gives no answer).
    System(Arc<OnceLock<Option<TokioResolver>>>),
    /// Test builds only: fixed TXT values per name.
    #[cfg(test)]
    Fixed(Arc<HashMap<String, Vec<String>>>),
}

impl std::fmt::Debug for Dns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::System(_) => f.write_str("Dns::System"),
            #[cfg(test)]
            Self::Fixed(_) => f.write_str("Dns::Fixed"),
        }
    }
}

fn system_resolver() -> Option<TokioResolver> {
    let mut builder = match TokioResolver::builder_tokio() {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(event = "dns_resolver_unavailable", error = %e);
            return None;
        }
    };
    builder.options_mut().timeout = DNS_TIMEOUT;
    builder.options_mut().attempts = 1;
    match builder.build() {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::warn!(event = "dns_resolver_unavailable", error = %e);
            None
        }
    }
}

/// The handle resolver: DNS TXT, then HTTPS, then the bidirectional check.
#[derive(Debug, Clone)]
pub struct HandleResolver {
    http: HttpClient,
    dns: Dns,
    /// Test builds only: a stub host every well-known is read from
    /// ([`HandleResolver::with_https_host`]).
    #[cfg(test)]
    https_host: Option<Url>,
}

impl HandleResolver {
    /// A resolver over the system DNS configuration and `http` (the
    /// hardened client).
    pub fn new(http: HttpClient) -> Self {
        Self {
            http,
            dns: Dns::System(Arc::default()),
            #[cfg(test)]
            https_host: None,
        }
    }

    /// Test builds only: DNS answers from `records` (name without the
    /// trailing dot → its TXT values); every other name has none.
    #[cfg(test)]
    pub fn with_txt_records(mut self, records: HashMap<String, Vec<String>>) -> Self {
        self.dns = Dns::Fixed(Arc::new(records));
        self
    }

    /// Test builds only: read `https://<handle>/.well-known/atproto-did`
    /// from `<host>/<handle>/.well-known/atproto-did` instead.
    #[cfg(test)]
    pub fn with_https_host(mut self, host: Url) -> Self {
        self.https_host = Some(host);
        self
    }

    /// The TXT values of `name` (no trailing dot), each record's strings
    /// joined. Empty on any failure.
    async fn txt(&self, name: &str) -> Vec<String> {
        match &self.dns {
            Dns::System(cell) => {
                let Some(resolver) = cell.get_or_init(system_resolver) else {
                    return Vec::new();
                };
                let fqdn = format!("{name}.");
                let lookup =
                    match tokio::time::timeout(DNS_TIMEOUT, resolver.txt_lookup(fqdn.as_str()))
                        .await
                    {
                        Ok(Ok(l)) => l,
                        _ => return Vec::new(),
                    };
                lookup
                    .answers()
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::TXT(TXT { txt_data, .. }) => {
                            let joined: Vec<u8> =
                                txt_data.iter().flat_map(|s| s.iter().copied()).collect();
                            String::from_utf8(joined).ok()
                        }
                        _ => None,
                    })
                    .collect()
            }
            #[cfg(test)]
            Dns::Fixed(records) => records.get(name).cloned().unwrap_or_default(),
        }
    }

    /// The DNS method's DID for `handle` (normalized), if any.
    async fn by_dns(&self, handle: &str) -> Option<String> {
        did_from_txt(&self.txt(&format!("_atproto.{handle}")).await)
    }

    fn well_known(&self, handle: &str) -> Option<Url> {
        #[cfg(test)]
        if let Some(host) = &self.https_host {
            let base = host.as_str().trim_end_matches('/');
            return Url::parse(&format!("{base}/{handle}/.well-known/atproto-did")).ok();
        }
        Url::parse(&format!("https://{handle}/.well-known/atproto-did")).ok()
    }

    /// The HTTPS method's DID for `handle` (normalized), if any.
    async fn by_https(&self, handle: &str) -> Option<String> {
        let url = self.well_known(handle)?;
        let a = self
            .http
            .get(&url, HeaderMap::new(), HTTPS_LIMITS)
            .await
            .ok()?;
        if a.status != 200 {
            return None;
        }
        bare_did(std::str::from_utf8(&a.body).ok()?)
    }

    /// The DID `input` names, by DNS then HTTPS, without the bidirectional
    /// check. Most callers want [`Self::resolve`].
    ///
    /// # Errors
    ///
    /// [`HandleError::Syntax`] or [`HandleError::NotFound`].
    pub async fn did_of(&self, input: &str) -> Result<(String, String), HandleError> {
        let handle = normalize(input)?;
        if let Some(did) = self.by_dns(&handle).await {
            return Ok((handle, did));
        }
        match self.by_https(&handle).await {
            Some(did) => Ok((handle, did)),
            None => Err(HandleError::NotFound),
        }
    }

    /// Resolve `input` and check that the DID's document (from `dids`, with
    /// `freshness`) claims the handle.
    ///
    /// # Errors
    ///
    /// [`HandleError`].
    pub async fn resolve(
        &self,
        input: &str,
        dids: &DidResolver,
        freshness: Freshness,
    ) -> Result<Resolved, HandleError> {
        let (handle, did) = self.did_of(input).await?;
        let doc = dids
            .resolve(&did, freshness)
            .await
            .map_err(|_| HandleError::Document)?;
        if !claims(&doc, &handle) {
            return Err(HandleError::Mismatch);
        }
        Ok(Resolved { handle, did, doc })
    }
}

/// An account named by a handle or a DID, wherever cairn takes one: the
/// DID is what is stored and audited; the handle, when one was
/// given and verified, is shown beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// The DID.
    pub did: String,
    /// The verified handle, when the input was one.
    pub handle: Option<String>,
}

impl Account {
    /// `handle (did)`, or the DID alone.
    pub fn label(&self) -> String {
        match &self.handle {
            Some(h) => format!("{h} ({})", self.did),
            None => self.did.clone(),
        }
    }
}

/// `input` (a DID, or a handle, with or without `@`) as an account: a DID
/// is checked for syntax only; a handle must resolve and be claimed back by
/// its DID's document ([`HandleResolver::resolve`]). Never guessed.
///
/// # Errors
///
/// [`HandleError`]: [`HandleError::Syntax`] for a malformed DID too.
pub async fn account_of(
    handles: &HandleResolver,
    dids: &DidResolver,
    input: &str,
) -> Result<Account, HandleError> {
    let trimmed = input.trim().trim_start_matches('@');
    if trimmed.starts_with("did:") {
        return match Did::new(trimmed) {
            Ok(_) => Ok(Account {
                did: trimmed.to_owned(),
                handle: None,
            }),
            Err(_) => Err(HandleError::Syntax),
        };
    }
    let r = handles.resolve(trimmed, dids, Freshness::Cached).await?;
    Ok(Account {
        did: r.did,
        handle: Some(r.handle),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::http::FetchPolicy;
    use crate::clock::ManualClock;
    use crate::testing::{Reply, StubServer};

    const STUB: FetchPolicy = FetchPolicy {
        allow_http: true,
        allow_private: true,
    };
    const DID: &str = "did:plc:dnsverifiedownerzaaaaaaa";

    fn doc(did: &str, aka: &[&str]) -> serde_json::Value {
        serde_json::json!({"id": did, "alsoKnownAs": aka, "service": []})
    }

    /// One stub as the PLC directory and every handle's HTTPS host.
    async fn setup(txt: &[(&str, &[&str])]) -> (StubServer, HandleResolver, DidResolver) {
        let stub = StubServer::start().await;
        let base = Url::parse(&stub.url()).unwrap();
        let http = HttpClient::with_policy(STUB);
        let dids = DidResolver::with(
            http.clone(),
            base.clone(),
            Arc::new(ManualClock::at(chrono::Utc::now())),
        );
        let records = txt
            .iter()
            .map(|(n, v)| ((*n).to_owned(), v.iter().map(|s| (*s).to_owned()).collect()))
            .collect();
        let handles = HandleResolver::new(http)
            .with_txt_records(records)
            .with_https_host(base);
        (stub, handles, dids)
    }

    #[test]
    fn handle_syntax_is_checked_and_normalized() {
        assert_eq!(normalize(" @Alice.Test ").unwrap(), "alice.test");
        for bad in [
            "",
            "alice",
            "alice..test",
            "-alice.test",
            "alice.test/x",
            "alice test.test",
            "handle.invalid",
            "alice.local",
            "alice.onion",
            "127.0.0.1",
            "alice.test:443",
            "ålice.test",
        ] {
            assert_eq!(normalize(bad), Err(HandleError::Syntax), "{bad}");
        }
    }

    #[test]
    fn exactly_one_valid_did_value_is_a_dns_answer() {
        assert_eq!(did_from_txt(&[format!("did={DID}")]), Some(DID.to_owned()));
        assert_eq!(
            did_from_txt(&["v=spf1 -all".to_owned(), format!("did={DID}")]),
            Some(DID.to_owned())
        );
        assert_eq!(did_from_txt::<String>(&[]), None);
        assert_eq!(
            did_from_txt(&[
                format!("did={DID}"),
                "did=did:plc:otherzaaaaaaaaaaaaaaaaaa".to_owned()
            ]),
            None,
            "two did= values"
        );
        for bad in [
            "did=",
            "did=plc:x",
            "did= did:plc:xzaaaaaaaaaaaaaaaaaaaaaa",
            "did=<html>",
        ] {
            assert_eq!(did_from_txt(&[bad]), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn a_dns_verified_handle_resolves() {
        let txt = format!("did={DID}");
        let (stub, handles, dids) = setup(&[("_atproto.alice.test", &[txt.as_str()])]).await;
        stub.script(
            "GET",
            &format!("/{DID}"),
            [Reply::json(200, &doc(DID, &["at://alice.test"]))],
        );
        let r = handles
            .resolve("@Alice.test", &dids, Freshness::Fresh)
            .await
            .unwrap();
        assert_eq!((r.handle.as_str(), r.did.as_str()), ("alice.test", DID));
        assert!(
            stub.requests_to("/alice.test/.well-known/atproto-did")
                .is_empty(),
            "DNS answered, so HTTPS was not asked"
        );
    }

    #[tokio::test]
    async fn an_https_verified_handle_resolves() {
        let (stub, handles, dids) = setup(&[]).await;
        stub.script(
            "GET",
            "/bob.test/.well-known/atproto-did",
            [Reply::status(200).body(format!("{DID}\n"))],
        );
        stub.script(
            "GET",
            &format!("/{DID}"),
            [Reply::json(200, &doc(DID, &["at://bob.test"]))],
        );
        let r = handles
            .resolve("bob.test", &dids, Freshness::Fresh)
            .await
            .unwrap();
        assert_eq!(r.did, DID);
    }

    /// A site that serves its HTML homepage at the well-known path: the page
    /// is no answer, and the handle resolves through its DNS TXT record.
    #[tokio::test]
    async fn an_html_homepage_with_a_txt_record_resolves_through_dns() {
        let txt = format!("did={DID}");
        let (stub, handles, dids) = setup(&[("_atproto.mod.example.test", &[txt.as_str()])]).await;
        let html = "<!doctype html><html><body>did:plc:notthiszaaaaaaaaaaaaaaaa</body></html>";
        stub.script(
            "GET",
            "/mod.example.test/.well-known/atproto-did",
            [Reply::status(200)
                .header("content-type", "text/html")
                .body(html)],
        );
        stub.script(
            "GET",
            &format!("/{DID}"),
            [Reply::json(200, &doc(DID, &["at://mod.example.test"]))],
        );
        let r = handles
            .resolve("mod.example.test", &dids, Freshness::Fresh)
            .await
            .unwrap();
        assert_eq!(r.did, DID);
        // Without the TXT record the HTML page is no answer.
        let (stub, handles, dids) = setup(&[]).await;
        stub.script(
            "GET",
            "/mod.example.test/.well-known/atproto-did",
            [Reply::status(200)
                .header("content-type", "text/html")
                .body(html)],
        );
        assert_eq!(
            handles
                .resolve("mod.example.test", &dids, Freshness::Fresh)
                .await
                .unwrap_err(),
            HandleError::NotFound
        );
        assert!(
            stub.requests_to("/did:plc:notthiszaaaaaaaaaaaaaaaa")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn two_did_values_in_txt_are_refused() {
        let a = format!("did={DID}");
        let (stub, handles, dids) = setup(&[(
            "_atproto.carol.test",
            &[a.as_str(), "did=did:plc:otherzaaaaaaaaaaaaaaaaaa"],
        )])
        .await;
        stub.script(
            "GET",
            &format!("/{DID}"),
            [Reply::json(200, &doc(DID, &["at://carol.test"]))],
        );
        assert_eq!(
            handles
                .resolve("carol.test", &dids, Freshness::Fresh)
                .await
                .unwrap_err(),
            HandleError::NotFound
        );
        assert!(
            stub.requests_to(&format!("/{DID}")).is_empty(),
            "no DID was taken"
        );
    }

    #[tokio::test]
    async fn a_document_that_does_not_claim_the_handle_is_refused() {
        let txt = format!("did={DID}");
        let (stub, handles, dids) = setup(&[("_atproto.dave.test", &[txt.as_str()])]).await;
        stub.script(
            "GET",
            &format!("/{DID}"),
            [Reply::json(
                200,
                &doc(DID, &["at://someone-else.test", "https://dave.test"]),
            )],
        );
        assert_eq!(
            handles
                .resolve("dave.test", &dids, Freshness::Fresh)
                .await
                .unwrap_err(),
            HandleError::Mismatch
        );
    }

    #[tokio::test]
    async fn a_bad_handle_is_refused_before_any_lookup() {
        let (stub, handles, dids) = setup(&[(
            "_atproto.not a handle",
            &["did=did:plc:xzaaaaaaaaaaaaaaaaaaaaaa"],
        )])
        .await;
        for bad in ["not a handle", "alice.local", "x"] {
            assert_eq!(
                handles
                    .resolve(bad, &dids, Freshness::Fresh)
                    .await
                    .unwrap_err(),
                HandleError::Syntax,
                "{bad}"
            );
        }
        assert!(stub.requests().is_empty(), "nothing was fetched");
    }

    /// The real DNS path, against a live TXT record: run by hand with
    /// `CAIRN_LIVE_HANDLE=<handle> CAIRN_LIVE_DID=<did> cargo test --lib
    /// live_txt -- --ignored`.
    #[tokio::test]
    #[ignore = "needs the network and CAIRN_LIVE_HANDLE / CAIRN_LIVE_DID"]
    async fn the_system_resolver_reads_a_live_txt_record() {
        let handle = std::env::var("CAIRN_LIVE_HANDLE").expect("CAIRN_LIVE_HANDLE");
        let did = std::env::var("CAIRN_LIVE_DID").expect("CAIRN_LIVE_DID");
        let handles = HandleResolver::new(HttpClient::new());
        assert_eq!(
            handles.by_dns(&normalize(&handle).unwrap()).await,
            Some(did)
        );
    }
}
