//! The PLC audit log: a `did:plc`'s
//! operation history, for `getAccountTimeline`.
//!
//! One `GET <plc>/<did>/log/audit` from the same PLC directory the resolver
//! uses (`[dev] plc_url` in stub runs), through the hardened client, with
//! [`AUDIT_LIMITS`] (5 s, 1 MiB). The log is all or nothing: any failure
//! (fetch, status, a body over the bound, an entry that does not parse) is
//! an error, never a partial log. A `did:web` has no PLC history and makes
//! no request. Errors carry fixed text only, never the URL.

use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::HeaderMap;
use serde::Deserialize;

use super::{DidResolver, ResolveError};
use crate::clients::http::Limits;

/// The limits of the audit-log read: 5 s, 1 MiB.
pub const AUDIT_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(5),
    max_bytes: 1024 * 1024,
};

/// One audit-log entry: what the timeline reads of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlcAuditEntry {
    /// `operation.type` (`create`, `plc_operation`, `plc_tombstone`, or
    /// any other the directory writes; the caller filters).
    pub kind: String,
    /// `createdAt`.
    pub created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct RawOperation {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct RawEntry {
    operation: RawOperation,
    #[serde(rename = "createdAt")]
    created_at: String,
}

impl DidResolver {
    /// The audit log of `did`, in the directory's order. A `did:web` (or
    /// any DID that is not `did:plc`) has none: `Ok(vec![])`, with no
    /// request.
    ///
    /// # Errors
    ///
    /// A malformed `did:plc`, or any failure of the one read; the whole log
    /// is refused, never a part of it.
    pub async fn plc_audit_log(&self, did: &str) -> Result<Vec<PlcAuditEntry>, ResolveError> {
        if !did.starts_with("did:plc:") {
            return Ok(Vec::new());
        }
        let mut url = self.document_url(did)?;
        url.set_path(&format!("{}/log/audit", url.path().trim_end_matches('/')));
        let answer = self.http.get(&url, HeaderMap::new(), AUDIT_LIMITS).await?;
        if answer.status != 200 {
            return Err(ResolveError::Status(answer.status));
        }
        let raw: Vec<RawEntry> =
            serde_json::from_slice(&answer.body).map_err(|_| ResolveError::Parse)?;
        raw.into_iter()
            .map(|e| {
                let created_at = DateTime::parse_from_rfc3339(&e.created_at)
                    .map_err(|_| ResolveError::Parse)?
                    .with_timezone(&Utc);
                Ok(PlcAuditEntry {
                    kind: e.operation.kind,
                    created_at,
                })
            })
            .collect()
    }
}

impl DidResolver {
    /// A `did:plc`'s current PLC data: one `GET
    /// <plc>/<did>/data` from the same directory, with [`AUDIT_LIMITS`]:
    /// `rotationKeys`, `verificationMethods`, `alsoKnownAs` and `services`,
    /// as the directory answers them. Never cached.
    ///
    /// # Errors
    ///
    /// A DID that is not `did:plc`, or any failure of the read.
    pub async fn plc_data(&self, did: &str) -> Result<serde_json::Value, ResolveError> {
        if !did.starts_with("did:plc:") {
            return Err(ResolveError::Unsupported);
        }
        let mut url = self.document_url(did)?;
        url.set_path(&format!("{}/data", url.path().trim_end_matches('/')));
        let answer = self.http.get(&url, HeaderMap::new(), AUDIT_LIMITS).await?;
        if answer.status != 200 {
            return Err(ResolveError::Status(answer.status));
        }
        let v: serde_json::Value =
            serde_json::from_slice(&answer.body).map_err(|_| ResolveError::Parse)?;
        if !v.is_object() {
            return Err(ResolveError::Parse);
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests;
