//! The verification listener: one jetstream connection per instance (when
//! `[verification] jetstream_url` is set), Ozone's listener ported.
//!
//! - **The subscription:** `wantedCollections` both award collections
//!   (`app.bsky.graph.verification` and `app.nearhorizon.verification.badge`);
//!   in every-issuer mode no `wantedDids` (the network's verification
//!   commits, and every `#identity` and `#account` frame, which a jetstream
//!   does not filter by collection); in listed mode `wantedDids` = the list
//!   plus the verifier. Always from the stored cursor
//!   (`verification_cursor`, a jetstream `time_us`) less [`OVERLAP_US`],
//!   since jetstream servers stamp the same event with different times.
//! - **The first start** stores the time the listener started as the cursor
//!   before it connects, so what happens before the first verification
//!   commit is read, whatever fails until then. A cursor already stored is
//!   never replaced.
//! - **Replays** change nothing: a create whose URI is held and a delete of
//!   a revoked row write nothing, and the cursor never moves back. The one
//!   exception is a record key deleted and used again within a replay, where
//!   cairn never held the first record: the replayed delete names only the
//!   URI, so it revokes the second. Record keys are timestamps, so issuers
//!   do not use one twice.
//! - **Frames:** only commit frames of the two collections are read; every other
//!   frame is dropped after reading its `kind`. A create whose record passes
//!   the record checks and whose URI is a strict AT-URI is inserted unless
//!   its URI is held (`ON CONFLICT DO NOTHING`); a delete marks the row
//!   revoked by the record's DID unless it already is; an invalid record, or
//!   one the database refuses to store, is skipped with
//!   `verification_record_invalid` (the URI only).
//! - **The cursor** moves forward only, after a verification commit's row is
//!   written; dropped frames never move it, so a reconnect replays from the
//!   last verification commit (parity, and the mode's largest burst). Frames
//!   are applied one at a time as they are read, so at most one write is in
//!   flight (Ozone's queue holds at most 50 before it closes, drains and
//!   reconnects; here the socket's own buffer holds the rest).
//! - **Reconnects:** a refused, dropped or failed connection, or a write that
//!   failed, reconnects from the stored cursor, 1 s doubling to 5 minutes
//!   (reset once a connection delivers a frame that is applied or skipped,
//!   however the connection then ends). A connection quiet for
//!   [`PING_EVERY`] is pinged, and one that sends nothing for [`STALL`], not
//!   even a pong, is given up.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::time::{Instant, timeout};
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use super::record::{self, COLLECTIONS};
use super::{Verifier, store};
use crate::clients::http::FetchPolicy;

/// The first reconnect delay.
pub const BACKOFF_START: Duration = Duration::from_secs(1);
/// The longest reconnect delay.
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// How long a quiet connection waits before it is pinged.
pub const PING_EVERY: Duration = Duration::from_secs(30);
/// Nothing at all for this long, pongs included, is a stall.
pub const STALL: Duration = Duration::from_secs(90);

/// How far before the stored cursor a connection starts, in microseconds.
pub const OVERLAP_US: i64 = 5_000_000;

/// The subscription URL: the configured jetstream URL with the collection,
/// the mode's `wantedDids` and the stored cursor `cursor` less
/// [`OVERLAP_US`].
pub fn subscribe_url(v: &Verifier, base: &Url, cursor: i64) -> Url {
    let mut url = base.clone();
    {
        let mut q = url.query_pairs_mut();
        for c in COLLECTIONS {
            q.append_pair("wantedCollections", c);
        }
        if !v.config().every_issuer() {
            for d in &v.config().issuers_to_index {
                q.append_pair("wantedDids", d.as_str());
            }
            if !v
                .config()
                .issuers_to_index
                .iter()
                .any(|d| d.as_str() == v.did())
            {
                q.append_pair("wantedDids", v.did());
            }
        }
        let from = cursor.saturating_sub(OVERLAP_US).max(0);
        q.append_pair("cursor", &from.to_string());
    }
    url
}

/// What one frame came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// Not a verification commit (or an update): dropped, the cursor kept.
    Dropped,
    /// A create or a delete, applied; the cursor moved.
    Applied,
    /// A create whose record or URI failed the checks, or that the database
    /// refused: skipped.
    Invalid,
}

/// Whether the listed mode indexes `did`.
fn indexed(v: &Verifier, did: &str) -> bool {
    v.config().every_issuer()
        || did == v.did()
        || v.config()
            .issuers_to_index
            .iter()
            .any(|d| d.as_str() == did)
}

/// Apply one frame's text.
///
/// # Errors
///
/// A database error other than a refusal of the record itself: nothing
/// moved, and the caller reconnects from the stored cursor.
pub async fn apply(v: &Verifier, text: &str) -> Result<Applied, sqlx::Error> {
    let frame: Value = serde_json::from_str(text).unwrap_or(Value::Null);
    if frame["kind"] != "commit" {
        return Ok(Applied::Dropped);
    }
    let commit = &frame["commit"];
    let Some(collection) = commit["collection"]
        .as_str()
        .filter(|c| COLLECTIONS.contains(c))
    else {
        return Ok(Applied::Dropped);
    };
    let (Some(did), Some(rkey), Some(time_us)) = (
        frame["did"].as_str(),
        commit["rkey"].as_str(),
        frame["time_us"].as_i64(),
    ) else {
        return Ok(Applied::Dropped);
    };
    if !indexed(v, did) {
        return Ok(Applied::Dropped);
    }
    let uri = record::uri_in(did, collection, rkey);
    match commit["operation"].as_str() {
        Some("create") => {
            let fields = record::parse(collection, &commit["record"]);
            let cid = commit["cid"].as_str().unwrap_or_default();
            let (Some(fields), true, true) =
                (fields, record::strict_uri(&uri), record::cid_ok(cid))
            else {
                tracing::warn!(event = "verification_record_invalid", uri = %uri);
                return Ok(Applied::Invalid);
            };
            match store::insert_indexed(v.pool(), &uri, cid, did, &fields).await {
                Ok(_) => {}
                // Read again it would be refused again, and hold every later
                // frame back.
                Err(e) if store::refused(&e) => {
                    tracing::warn!(event = "verification_record_invalid", uri = %uri,
                        error = %crate::error::Error::from(e));
                    return Ok(Applied::Invalid);
                }
                Err(e) => return Err(e),
            }
        }
        Some("delete") => {
            store::revoke_indexed(v.pool(), &uri, did).await?;
        }
        _ => return Ok(Applied::Dropped),
    }
    store::advance_cursor(v.pool(), time_us).await?;
    Ok(Applied::Applied)
}

/// One connection, from the stored cursor (`start` when none is stored yet),
/// until it ends. `got` is set once it has delivered a frame that was dealt
/// with, however it ends.
async fn session(
    v: &Verifier,
    base: &Url,
    policy: FetchPolicy,
    start: i64,
    got: &mut bool,
) -> Result<(), String> {
    let cursor = store::cursor_or_start(v.pool(), start).await.map_err(|e| {
        format!(
            "the cursor could not be read: {}",
            crate::error::Error::from(e)
        )
    })?;
    let url = subscribe_url(v, base, cursor);
    let mut ws = timeout(
        crate::relay::stream::CONNECT_TIMEOUT,
        crate::relay::stream::connect(&url, policy),
    )
    .await
    .map_err(|_| "the connect timed out".to_owned())?
    .map_err(|e| e.to_string())?;
    tracing::info!(event = "verification_listener_connected", cursor);
    v.note(|h| {
        h.jetstream_connected = true;
        h.jetstream_error = None;
    });
    let mut heard = Instant::now();
    loop {
        let Ok(next) = timeout(PING_EVERY, ws.next()).await else {
            if heard.elapsed() >= STALL {
                return Err("the jetstream went silent".to_owned());
            }
            match timeout(PING_EVERY, ws.send(Message::Ping(Vec::new().into()))).await {
                Ok(Ok(())) => continue,
                _ => return Err("the connection failed: a ping was not sent".to_owned()),
            }
        };
        let Some(msg) = next else { break };
        heard = Instant::now();
        let text = match msg {
            Ok(Message::Text(t)) => t.to_string(),
            Ok(Message::Close(_)) => break,
            Ok(_) => continue,
            Err(e) => return Err(format!("the connection failed: {e}")),
        };
        v.note(|h| h.jetstream_last_frame = Some(Utc::now()));
        if let Err(e) = apply(v, &text).await {
            return Err(format!(
                "a frame could not be applied: {}",
                crate::error::Error::from(e)
            ));
        }
        *got = true;
    }
    Ok(())
}

/// Run the listener for good.
pub async fn run(v: Arc<Verifier>, base: Url, policy: FetchPolicy) {
    let start = Utc::now().timestamp_micros();
    let mut backoff = BACKOFF_START;
    loop {
        let mut got = false;
        let why = match session(&v, &base, policy, start, &mut got).await {
            Ok(()) => "the jetstream closed the connection".to_owned(),
            Err(e) => e,
        };
        if got {
            backoff = BACKOFF_START;
        }
        tracing::warn!(event = "verification_listener_disconnected", why = %why);
        v.note(|h| {
            h.jetstream_connected = false;
            h.jetstream_error = Some(why);
        });
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}
