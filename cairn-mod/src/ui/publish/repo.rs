//! The writes of a publish or an unpublish, by either path ( design
//! step 4, A4): signed in as the account (OAuth, [`Repo::OAuth`])
//! or through the Locus trust link for a managed account
//! ([`Repo::Managed`]). Both run the same steps:
//!
//! - **A record** (the service record, the reason set): read fresh, its CID
//!   compared with the plan's read-back, then written with `swapRecord` (or
//!   created at `self`).
//! - **The profile**: read fresh and compared the same way; before
//!   cairn's first profile write, the account's record and its avatar and
//!   banner bytes are kept (`labeler_profile_original`, fetched with
//!   `com.atproto.sync.getBlob`); the images cairn sets are uploaded, then
//!   the account's record is written back with cairn's fields replaced and
//!   every other field kept ([`profile::merged`]).
//! - **An unpublish** deletes each published record with `swapRecord`, and
//!   puts the original profile back (its images uploaded again, its record
//!   written back, or the record deleted when there was none), then drops
//!   the copy.

use reqwest::header::HeaderMap;
use serde_json::{Value, json};
use url::Url;

use super::{CHANGED_AT_PDS, Publisher, UiState, error_of, xrpc};
use crate::clients::did::Freshness;
use crate::clients::http::Limits;
use crate::error::Error;
use crate::model::labeler::managed::{Managed, WriteError};
use crate::model::labeler::profile::{self, PROFILE_COLLECTION, Which};
use crate::model::labeler::publish::{
    self as model, IdentityPlan, Publisher as Who, ReadBack, RecordKind, RecordPlan, audit_logged,
    get_record, identity_plan, store_published,
};
use crate::model::labeler::registry::Identity;
use crate::ui::oauth::{Flows, Tokens};

/// A blob read's limits (the account's current avatar or banner).
const BLOB_READ: Limits = Limits {
    timeout: std::time::Duration::from_secs(30),
    max_bytes: 2 * 1024 * 1024,
};

/// Where the writes go.
pub(super) enum Repo<'a> {
    /// Signed in as the account.
    OAuth {
        /// The flows (their DPoP-bound resource-server calls).
        flows: &'a Flows,
        /// The session's tokens.
        tokens: &'a mut Tokens,
        /// The account's PDS.
        pds: Url,
    },
    /// A managed account, through the trust link.
    Managed {
        /// The writer.
        m: Managed<'a>,
        /// The account's PDS.
        pds: Url,
    },
}

/// Why a write did not happen.
pub(super) enum Fail {
    /// The record changed at the PDS.
    Swap,
    /// The trust link is not open for the account (nothing was written).
    Fallback(String),
    /// Anything else: what the admin is told.
    Failed(String),
}

/// Why the writes stopped.
pub(super) enum Stop {
    /// The trust link is not open for the account and nothing was written:
    /// sign in instead.
    Fallback(String),
    /// What the admin is told.
    Message(String),
}

/// One run's facts.
pub(super) struct Job<'a> {
    /// The labeler.
    pub labeler_id: i64,
    /// The member.
    pub actor: &'a str,
    /// The confirmed plan.
    pub plan: &'a IdentityPlan,
    /// Its hash (a publish's, or an unpublish's).
    pub hash: &'a str,
}

impl Job<'_> {
    fn did(&self) -> &str {
        &self.plan.identity.did
    }
}

fn managed_fail(e: WriteError) -> Fail {
    match e {
        WriteError::Fallback(w) => Fail::Fallback(w),
        WriteError::Swap => Fail::Swap,
        other => Fail::Failed(format!(
            "The write was not made: {other}; nothing more was written."
        )),
    }
}

impl Repo<'_> {
    /// The account's PDS.
    pub(super) fn pds(&self) -> &Url {
        match self {
            Self::OAuth { pds, .. } | Self::Managed { pds, .. } => pds,
        }
    }

    /// Write `record` at `collection`/`self`, swapping `swap` (`None`:
    /// create it). Its CID.
    async fn put(
        &mut self,
        did: &str,
        collection: &str,
        record: &Value,
        swap: Option<&str>,
    ) -> Result<String, Fail> {
        match self {
            Self::Managed { m, .. } => m.put(collection, record, swap).await.map_err(managed_fail),
            Self::OAuth { flows, tokens, pds } => {
                let (nsid, input) = match swap {
                    Some(cid) => (
                        "com.atproto.repo.putRecord",
                        json!({"repo": did, "collection": collection, "rkey": "self",
                               "record": record, "swapRecord": cid}),
                    ),
                    None => (
                        "com.atproto.repo.createRecord",
                        json!({"repo": did, "collection": collection, "rkey": "self",
                               "record": record}),
                    ),
                };
                let url =
                    xrpc(pds, nsid).ok_or(Fail::Failed("The PDS URL is not usable.".into()))?;
                let a = flows.rs_post(tokens, &url, &input).await.map_err(|e| {
                    Fail::Failed(format!("{nsid} failed: {e}; nothing more was written."))
                })?;
                if a.status != 200 {
                    let (error, message) = error_of(&a.body);
                    if error == "InvalidSwap"
                        || (swap.is_none() && message.contains("already exists"))
                    {
                        return Err(Fail::Swap);
                    }
                    return Err(Fail::Failed(format!(
                        "{nsid} {collection} was refused (status {} {error}); nothing more was \
                         written.",
                        a.status
                    )));
                }
                Ok(serde_json::from_slice::<Value>(&a.body)
                    .ok()
                    .and_then(|v| v.get("cid")?.as_str().map(str::to_owned))
                    .unwrap_or_default())
            }
        }
    }

    /// Delete `collection`/`self`, swapping `swap`.
    async fn delete(
        &mut self,
        did: &str,
        collection: &str,
        swap: Option<&str>,
    ) -> Result<(), Fail> {
        match self {
            Self::Managed { m, .. } => m.delete(collection, swap).await.map_err(managed_fail),
            Self::OAuth { flows, tokens, pds } => {
                let nsid = "com.atproto.repo.deleteRecord";
                let input = json!({"repo": did, "collection": collection, "rkey": "self",
                                   "swapRecord": swap});
                let url =
                    xrpc(pds, nsid).ok_or(Fail::Failed("The PDS URL is not usable.".into()))?;
                let a = flows.rs_post(tokens, &url, &input).await.map_err(|e| {
                    Fail::Failed(format!("{nsid} failed: {e}; nothing more was deleted."))
                })?;
                if a.status != 200 {
                    let (error, _) = error_of(&a.body);
                    if error == "InvalidSwap" {
                        return Err(Fail::Swap);
                    }
                    return Err(Fail::Failed(format!(
                        "{nsid} {collection} was refused (status {} {error}); nothing more was \
                         deleted.",
                        a.status
                    )));
                }
                Ok(())
            }
        }
    }

    /// Upload `bytes` (`mime`): the blob reference the PDS answers.
    async fn upload(&mut self, bytes: &[u8], mime: &str) -> Result<Value, Fail> {
        match self {
            Self::Managed { m, .. } => m.upload(bytes, mime).await.map_err(managed_fail),
            Self::OAuth { flows, tokens, pds } => {
                let nsid = "com.atproto.repo.uploadBlob";
                let url =
                    xrpc(pds, nsid).ok_or(Fail::Failed("The PDS URL is not usable.".into()))?;
                let a = flows
                    .rs_post_bytes(tokens, &url, mime, bytes)
                    .await
                    .map_err(|e| {
                        Fail::Failed(format!("{nsid} failed: {e}; nothing more was written."))
                    })?;
                if a.status != 200 {
                    let (error, _) = error_of(&a.body);
                    return Err(Fail::Failed(format!(
                        "{nsid} was refused (status {} {error}); nothing more was written.",
                        a.status
                    )));
                }
                serde_json::from_slice::<Value>(&a.body)
                    .ok()
                    .and_then(|v| v.get("blob").cloned())
                    .filter(Value::is_object)
                    .ok_or(Fail::Failed(
                        "The PDS answered the upload with no blob.".into(),
                    ))
            }
        }
    }
}

/// A record's current CID at the PDS (`None`: no record), read fresh.
async fn current(
    st: &UiState,
    pds: &Url,
    did: &str,
    collection: &str,
    what: &str,
) -> Result<Option<(String, Value)>, Fail> {
    match get_record(st.flows.http(), pds, did, collection).await {
        ReadBack::Found { cid, value } => Ok(Some((cid, value))),
        ReadBack::Missing => Ok(None),
        ReadBack::Failed(why) => Err(Fail::Failed(format!(
            "{collection} could not be read before the {what} ({why}); nothing more was written."
        ))),
        // `get_record` reads a record, not the account's state.
        ReadBack::AccountGone | ReadBack::AccountDown(_) => Err(Fail::Failed(format!(
            "{collection} could not be read before the {what} (the account is not active); \
             nothing more was written."
        ))),
    }
}

/// The account's blob `cid`, from its PDS (`com.atproto.sync.getBlob`).
async fn fetch_blob(st: &UiState, pds: &Url, did: &str, cid: &str) -> Result<Vec<u8>, String> {
    let mut url = xrpc(pds, "com.atproto.sync.getBlob").ok_or("the PDS URL is not usable")?;
    url.query_pairs_mut()
        .append_pair("did", did)
        .append_pair("cid", cid);
    let a = st
        .flows
        .http()
        .get(&url, HeaderMap::new(), BLOB_READ)
        .await
        .map_err(|e| e.to_string())?;
    if a.status != 200 {
        return Err(format!("getBlob answered {}", a.status));
    }
    Ok(a.body)
}

/// Keep the account's profile as it is now, before cairn's first profile
/// write: the record and its avatar and banner bytes.
async fn keep_original(
    st: &UiState,
    pds: &Url,
    did: &str,
    identity: &Identity,
    now: Option<&(String, Value)>,
) -> Result<(), Fail> {
    let kept = profile::original(&st.pool, identity.id)
        .await
        .map_err(|_| Fail::Failed("The database could not be read.".into()))?;
    if kept.is_some() {
        return Ok(());
    }
    let mut o = profile::Original {
        record: now.map(|n| n.1.clone()),
        record_cid: now.map(|n| n.0.clone()),
        avatar: None,
        banner: None,
    };
    if let Some((_, v)) = now {
        for (which, cid, mime) in profile::blob_refs(v) {
            let bytes = fetch_blob(st, pds, did, &cid).await.map_err(|e| {
                Fail::Failed(format!(
                    "cairn could not keep a copy of the account's current {} ({e}), so it could \
                     not put it back later; nothing was written.",
                    which.as_str()
                ))
            })?;
            match which {
                Which::Avatar => o.avatar = Some((bytes, mime)),
                Which::Banner => o.banner = Some((bytes, mime)),
            }
        }
    }
    profile::keep_original(&st.pool, identity.id, &o)
        .await
        .map_err(|_| Fail::Failed("The database could not be written.".into()))?;
    tracing::info!(
        event = "labeler_profile_original_kept",
        did,
        had_record = o.record.is_some()
    );
    Ok(())
}

/// The profile write (module docs). Its CID.
async fn write_profile(
    st: &UiState,
    job: &Job<'_>,
    repo: &mut Repo<'_>,
    identity: &Identity,
    r: &RecordPlan,
) -> Result<String, Fail> {
    let did = job.did();
    let pds = repo.pds().clone();
    let now = current(st, &pds, did, PROFILE_COLLECTION, "write").await?;
    if now.as_ref().map(|n| n.0.as_str()) != r.base_cid() {
        return Err(Fail::Swap);
    }
    let mut local = r.local.clone().unwrap_or(Value::Null);
    keep_original(st, &pds, did, identity, now.as_ref()).await?;
    let mut uploaded = false;
    for which in Which::ALL {
        let Some(want) = local
            .pointer(&format!("/{}/ref/$link", which.as_str()))
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        let (bytes, mime) = profile::image(&st.pool, identity.id, which)
            .await
            .map_err(|_| Fail::Failed("The database could not be read.".into()))?
            .filter(|(b, _)| profile::blob_cid(b) == want)
            .ok_or(Fail::Failed(
                "The profile changed since you confirmed it; nothing more was written. Review the \
                 new plan."
                    .into(),
            ))?;
        let blob = match repo.upload(&bytes, &mime).await {
            Err(Fail::Fallback(w)) if uploaded => {
                return Err(Fail::Failed(format!(
                    "The PDS stopped taking cairn's writes ({w}); nothing more was written."
                )));
            }
            other => other?,
        };
        uploaded = true;
        local[which.as_str()] = blob;
    }
    let record = profile::merged(now.as_ref().map(|n| &n.1), &local);
    match repo
        .put(
            did,
            PROFILE_COLLECTION,
            &record,
            now.as_ref().map(|n| n.0.as_str()),
        )
        .await
    {
        Err(Fail::Fallback(w)) if uploaded => Err(Fail::Failed(format!(
            "The PDS stopped taking cairn's writes ({w}); nothing more was written."
        ))),
        other => other,
    }
}

/// Put the account's original profile back (module docs) and drop the copy.
async fn restore_profile(
    st: &UiState,
    job: &Job<'_>,
    repo: &mut Repo<'_>,
    identity: &Identity,
    r: &RecordPlan,
) -> Result<(), Fail> {
    let did = job.did();
    let Some(original) = profile::original(&st.pool, identity.id)
        .await
        .map_err(|_| Fail::Failed("The database could not be read.".into()))?
    else {
        return Ok(());
    };
    let pds = repo.pds().clone();
    let now = current(st, &pds, did, PROFILE_COLLECTION, "restore").await?;
    if now.as_ref().map(|n| n.0.as_str()) != r.base_cid() {
        return Err(Fail::Swap);
    }
    let swap = now.as_ref().map(|n| n.0.as_str());
    match &original.record {
        Some(v) => {
            for (which, _, _) in profile::blob_refs(v) {
                if let Some((bytes, mime)) = original.image(which) {
                    repo.upload(bytes, mime).await?;
                }
            }
            let cid = repo.put(did, PROFILE_COLLECTION, v, swap).await?;
            audit_logged(
                &st.pool,
                job.labeler_id,
                job.actor,
                "unpublish_profile_restored",
                json!({"did": did, "cidBefore": swap, "cidAfter": cid}),
            )
            .await;
        }
        None if now.is_some() => {
            repo.delete(did, PROFILE_COLLECTION, swap).await?;
            audit_logged(
                &st.pool,
                job.labeler_id,
                job.actor,
                "unpublish_profile_restored",
                json!({"did": did, "cidBefore": swap, "cidAfter": null}),
            )
            .await;
        }
        None => {}
    }
    if let Err(e) = profile::drop_original(&st.pool, identity.id).await {
        tracing::error!(event = "labeler_profile_original_drop_failed", error = %Error::from(e));
    }
    let stored = async {
        let mut conn = st.pool.acquire().await?;
        model::store_unpublished(&mut conn, identity.id, RecordKind::Profile).await
    };
    if let Err(e) = stored.await {
        tracing::error!(event = "unpublish_record_store_failed", error = %Error::from(e));
    }
    Ok(())
}

/// One record (not the profile): read fresh, compared, written.
async fn write_record(
    st: &UiState,
    job: &Job<'_>,
    repo: &mut Repo<'_>,
    r: &RecordPlan,
    created_at: &str,
) -> Result<String, Fail> {
    let collection = r.kind.collection();
    let pds = repo.pds().clone();
    let now = current(st, &pds, job.did(), collection, "write").await?;
    if now.as_ref().map(|n| n.0.as_str()) != r.base_cid() {
        return Err(Fail::Swap);
    }
    let mut record = r.local.clone().unwrap_or(Value::Null);
    record["createdAt"] = json!(created_at);
    repo.put(job.did(), collection, &record, r.base_cid()).await
}

fn stop(e: Fail, wrote: bool) -> Stop {
    match e {
        Fail::Fallback(w) if !wrote => Stop::Fallback(w),
        Fail::Fallback(w) => Stop::Message(format!(
            "The PDS stopped taking cairn's writes ({w}); nothing more was written. Publish again."
        )),
        Fail::Swap => Stop::Message(CHANGED_AT_PDS.into()),
        Fail::Failed(m) => Stop::Message(m),
    }
}

/// Step 4: the plan re-computed and its hash compared, then each record
/// written (module docs).
pub(super) async fn write_records(
    st: &UiState,
    p: &Publisher,
    job: &Job<'_>,
    repo: &mut Repo<'_>,
) -> Result<(), Stop> {
    let changed_plan = "The plan changed since you confirmed it (a definition, a reason, the \
                        profile or the document changed); nothing was written. Review the new plan."
        .to_owned();
    let entry = p
        .registry
        .entry(job.labeler_id)
        .ok_or_else(|| Stop::Message("the labeler is gone".into()))?;
    let identity = p
        .identity_of(job.labeler_id, job.plan.identity.id)
        .ok_or_else(|| Stop::Message("the identity is gone".into()))?;
    let fresh = identity_plan(
        &st.pool,
        st.flows.resolver(),
        &entry,
        &identity,
        p.mode(),
        Freshness::Fresh,
    )
    .await
    .map_err(|_| Stop::Message("the plan could not be re-computed".into()))?;
    if fresh.hash() != job.hash {
        return Err(Stop::Message(changed_plan));
    }
    let created_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&st.pool)
        .await
        .map_err(|_| Stop::Message("the database could not be read".into()))?;
    let created_at = crate::model::labels::label_time(created_at);
    let did = job.did();
    let via = if matches!(repo, Repo::Managed { .. }) {
        "trust link"
    } else {
        "sign-in"
    };
    let mut wrote = false;
    for r in job.plan.records.iter().filter(|r| r.writes()) {
        let written = match r.kind {
            RecordKind::Profile => write_profile(st, job, repo, &identity, r).await,
            _ => write_record(st, job, repo, r, &created_at).await,
        };
        let cid = written.map_err(|e| stop(e, wrote))?;
        wrote = true;
        audit_logged(
            &st.pool,
            job.labeler_id,
            job.actor,
            "publish_record_written",
            json!({"did": did, "collection": r.kind.collection(), "cidBefore": r.base_cid(),
                   "cidAfter": cid, "via": via}),
        )
        .await;
        let stored = async {
            let mut conn = st.pool.acquire().await?;
            store_published(
                &mut conn,
                identity.id,
                r.kind,
                &cid,
                Who {
                    by: job.actor,
                    via: "ui",
                    plan_hash: Some(job.hash),
                },
                job.plan.mode,
            )
            .await
        };
        if let Err(e) = stored.await {
            tracing::error!(event = "publish_record_store_failed", error = %Error::from(e));
        }
    }
    Ok(())
}

/// The unpublish's writes: the plan re-computed and its unpublish hash
/// compared, then each published record deleted and the original profile
/// put back (module docs).
pub(super) async fn delete_records(
    st: &UiState,
    p: &Publisher,
    job: &Job<'_>,
    repo: &mut Repo<'_>,
) -> Result<(), Stop> {
    let entry = p
        .registry
        .entry(job.labeler_id)
        .ok_or_else(|| Stop::Message("the labeler is gone".into()))?;
    let identity = p
        .identity_of(job.labeler_id, job.plan.identity.id)
        .ok_or_else(|| Stop::Message("the identity is gone".into()))?;
    let fresh = identity_plan(
        &st.pool,
        st.flows.resolver(),
        &entry,
        &identity,
        p.mode(),
        Freshness::Fresh,
    )
    .await
    .map_err(|_| Stop::Message("the plan could not be re-computed".into()))?;
    if fresh.unpublish_hash() != job.hash {
        return Err(Stop::Message(
            "The published records changed since you confirmed; nothing was deleted. Check \
             again and unpublish."
                .into(),
        ));
    }
    let did = job.did();
    let mut wrote = false;
    for r in job.plan.deletes() {
        let collection = r.kind.collection();
        let pds = repo.pds().clone();
        let now = current(st, &pds, did, collection, "delete")
            .await
            .map_err(|e| stop(e, wrote))?;
        if now.as_ref().map(|n| n.0.as_str()) != r.base_cid() {
            return Err(Stop::Message(CHANGED_AT_PDS.into()));
        }
        repo.delete(did, collection, r.base_cid())
            .await
            .map_err(|e| stop(e, wrote))?;
        wrote = true;
        audit_logged(
            &st.pool,
            job.labeler_id,
            job.actor,
            "unpublish_record_deleted",
            json!({"did": did, "collection": collection, "cidBefore": r.base_cid()}),
        )
        .await;
        let stored = async {
            let mut conn = st.pool.acquire().await?;
            model::store_unpublished(&mut conn, identity.id, r.kind).await
        };
        if let Err(e) = stored.await {
            tracing::error!(event = "unpublish_record_store_failed", error = %Error::from(e));
        }
    }
    if job.plan.restores_profile()
        && let Some(r) = job.plan.profile()
    {
        restore_profile(st, job, repo, &identity, r)
            .await
            .map_err(|e| stop(e, wrote))?;
    }
    Ok(())
}
