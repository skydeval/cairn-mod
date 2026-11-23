//! A moderation service's calls to a PDS target beyond the takedown
//! pushes: the credential revocation (which cannot be undone), an account's
//! preferences and the reads passed on to a PDS. Each goes through
//! [`PdsClient`], so a target's `headers_file` entries go with it.
//!
//! The event path and the proxies hold it as [`PdsCalls`], which tests
//! script.

use url::Url;

use super::divert::BoxFut;
use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{Answer, FetchError};
use crate::clients::pds::{PdsClient, PushOutcome, revocation_outcome};

/// A PDS target's moderation-service calls.
pub trait PdsCalls: Send + Sync + std::fmt::Debug {
    /// The account's PDS, resolved fresh; `None` when the DID or its PDS
    /// does not resolve.
    fn resolve_pds<'a>(&'a self, did: &'a str) -> BoxFut<'a, Option<Url>>;

    /// `com.atproto.temp.revokeAccountCredentials {account}` at the target
    /// `host` whose DID is `target_did`, classified by
    /// `revocation_outcome`.
    fn revoke<'a>(
        &'a self,
        host: &'a Url,
        target_did: &'a str,
        account: &'a str,
    ) -> BoxFut<'a, PushOutcome>;

    /// `app.bsky.actor.getPreferences` for `did` at the PDS `host`, with
    /// service auth for the DID the PDS's `describeServer` names (Ozone's
    /// rule); the error says which call failed.
    fn get_preferences<'a>(
        &'a self,
        host: &'a Url,
        did: &'a str,
    ) -> BoxFut<'a, Result<Answer, String>>;

    /// The read `nsid` passed on to the target with `query`.
    fn proxy<'a>(
        &'a self,
        host: &'a Url,
        target_did: &'a str,
        nsid: &'a str,
        query: &'a [(String, String)],
    ) -> BoxFut<'a, Result<Answer, FetchError>>;
}

/// [`PdsCalls`] over HTTP.
#[derive(Debug, Clone)]
pub struct HttpPdsCalls {
    client: PdsClient,
    resolver: DidResolver,
}

impl HttpPdsCalls {
    /// Calls through `client`, resolving with `resolver`.
    pub fn new(client: PdsClient, resolver: DidResolver) -> Self {
        Self { client, resolver }
    }
}

impl PdsCalls for HttpPdsCalls {
    fn resolve_pds<'a>(&'a self, did: &'a str) -> BoxFut<'a, Option<Url>> {
        Box::pin(async move {
            match self.resolver.resolve(did, Freshness::Fresh).await {
                Ok(doc) => doc.pds_endpoint(),
                Err(e) => {
                    tracing::warn!(event = "did_resolution_failed", did, error = %e);
                    None
                }
            }
        })
    }

    fn revoke<'a>(
        &'a self,
        host: &'a Url,
        target_did: &'a str,
        account: &'a str,
    ) -> BoxFut<'a, PushOutcome> {
        Box::pin(async move {
            revocation_outcome(
                self.client
                    .revoke_account_credentials(host, target_did, account)
                    .await,
            )
        })
    }

    fn get_preferences<'a>(
        &'a self,
        host: &'a Url,
        did: &'a str,
    ) -> BoxFut<'a, Result<Answer, String>> {
        Box::pin(async move {
            use crate::clients::pds::email::{DescribeOutcome, EmailSender};
            let aud = match self.client.describe_server(host).await {
                DescribeOutcome::Did(d) => d,
                DescribeOutcome::Failed(f) => return Err(format!("describeServer failed: {f:?}")),
            };
            self.client
                .get_preferences(host, &aud, did)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn proxy<'a>(
        &'a self,
        host: &'a Url,
        target_did: &'a str,
        nsid: &'a str,
        query: &'a [(String, String)],
    ) -> BoxFut<'a, Result<Answer, FetchError>> {
        Box::pin(async move {
            let pairs: Vec<(&str, &str)> = query
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            self.client.proxy(host, target_did, nsid, &pairs).await
        })
    }
}
