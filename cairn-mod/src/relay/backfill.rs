//! The relay-proof backfill: `cairn admin relay-proof-backfill`.
//!
//! A relay cannot re-send an old frame, so a relay version stored before
//! verification existed (`commit_proof = 'unverified'`, reason
//! `not_checked`) can be proved only by the author's PDS. For each such
//! version whose CID is still the URI's `current_cid`, in URI order:
//!
//! 1. the author's DID document is **fetched** (once per DID per run), and
//!    its `#atproto_pds` names the PDS;
//! 2. the first two steps of reading the author's PDS (`getRepoStatus`, then
//!    `getLatestCommit`) run at that PDS; any answer but an active repo ends
//!    the read and proves nothing, and `sync.getRecord` is not sent;
//! 3. `com.atproto.sync.getRecord` is read in place of step 3;
//! 4. its CAR runs the commit and MST checks ([`verify`]) with the CAR's
//!    first root as the commit, any valid signed rev, and the commit's `did`
//!    the URI's ([`FrameKind::Proof`]), against the fetched document's
//!    `#atproto` key, and the leaf must be the version's CID;
//! 5. under the URI's lock, with the version still `not_checked` and still
//!    current, and the own-takedown rule not holding for the read (judged
//!    with step 1's send time), a match writes the proof row
//!    (`proof_source = 'pds_sync_get_record'`, `proof_host` the PDS URL; not
//!    kept over 64 KiB, `relay_proof_too_large`) and raises the version's
//!    `commit_proof` to `verified`.
//!
//! That is all it writes. `sync.getRecord` still serves a record taken down
//! on its own, so the answer proves **presence in the signed repo only**:
//! no live state, provenance, report row, hosting row, signed-rev mark or
//! takedown fact changes, and a not-found, an error, a mismatch or an answer
//! under the own-takedown rule changes nothing. A version no longer current
//! is never read and stays unverified for good.
//!
//! The own-takedown rule is the [`OwnTakedownCheck`] the follow-up reads
//! use; the shared predicate replaces the interim check later.
//!
//! Each version's result is logged (`relay_proof_backfill`) and returned.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::HashMap;
use std::sync::Arc;

use proto_blue::lex_data::Cid;
use sqlx::PgPool;
use url::Url;

use super::car_index::CarIndex;
use super::followup::OwnTakedownCheck;
use super::frame::Action;
use super::outcome::{
    ProofMark, ProofRow, ProofSource, insert_proof, mark_commit_proof, proof_car, visited_blocks,
};
use super::verify::{self, Class, FrameKind, KeyCheck, Lookup};
use crate::clients::did::{DidDocument, DidResolver, Freshness};
use crate::clients::pds::{AccountState, AccountStep, PdsClient, RecordRef};
use crate::db::{OrderedTx, TxError};
use crate::model::subject::Subject;

/// What the backfill made of one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Proved: `commit_proof` raised to `verified`; `proof_kept` is false
    /// when the proof was over 64 KiB and not kept.
    Verified {
        /// The proof row was written (or one was already there).
        proof_kept: bool,
    },
    /// The URI is not a moderable record URI, or the version's CID does not
    /// parse.
    Unreadable,
    /// The DID document could not be fetched.
    IdentityUnavailable,
    /// The document names no PDS.
    NoPds,
    /// The account check found the repo not active (no `sync.getRecord`).
    AccountInactive(AccountState),
    /// The account check failed (no `sync.getRecord`).
    AccountCheckFailed,
    /// `sync.getRecord` failed (a not-found, an error, a refused answer).
    ReadFailed,
    /// The CAR proves nothing: the class it reached.
    Unproved(Class),
    /// cairn's own takedown may be applied at that PDS: the answer proves
    /// nothing.
    OwnTakedown,
    /// By the write, the version was no longer `not_checked` or no longer
    /// current: nothing written.
    NoLongerEligible,
}

impl Outcome {
    /// The outcome as the output and the log give it.
    pub fn text(&self) -> String {
        match self {
            Self::Verified { proof_kept: true } => "verified".to_owned(),
            Self::Verified { proof_kept: false } => "verified (proof too large to keep)".to_owned(),
            Self::Unreadable => "unproved: not a readable record version".to_owned(),
            Self::IdentityUnavailable => "unproved: identity_unavailable".to_owned(),
            Self::NoPds => "unproved: the DID document names no PDS".to_owned(),
            Self::AccountInactive(s) => format!("unproved: account {}", s.as_str()),
            Self::AccountCheckFailed => "unproved: the account check failed".to_owned(),
            Self::ReadFailed => "unproved: sync.getRecord failed".to_owned(),
            Self::Unproved(c) => format!("unproved: {c}"),
            Self::OwnTakedown => "unproved: cairn's own takedown may be applied".to_owned(),
            Self::NoLongerEligible => "skipped: no longer not_checked and current".to_owned(),
        }
    }
}

/// One version's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionResult {
    /// The record URI.
    pub uri: String,
    /// The version's CID.
    pub cid: String,
    /// What became of it.
    pub outcome: Outcome,
}

/// The versions the backfill reads: `not_checked` relay versions whose CID
/// is the URI's `current_cid`.
///
/// # Errors
///
/// A database error.
pub async fn candidates(pool: &PgPool) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.uri, s.did, s.cid FROM subject_snapshot s
         JOIN subject_record_state r ON r.uri = s.uri AND r.current_cid = s.cid
         WHERE s.source = 'relay' AND s.commit_proof = 'unverified'
               AND s.commit_proof_reason = 'not_checked'
         ORDER BY s.uri, s.cid",
    )
    .fetch_all(pool)
    .await
}

/// A checked proof, ready to write.
struct Checked {
    host: Url,
    sent_at: chrono::DateTime<chrono::Utc>,
    commit_cid: String,
    rev: String,
    key: String,
    car: Vec<u8>,
}

/// Steps 1–4 for one version (no lock held): the checked proof, or why
/// there is none.
async fn read_and_check(
    pds: &PdsClient,
    docs: &mut HashMap<String, Option<Arc<DidDocument>>>,
    resolver: &DidResolver,
    uri: &str,
    cid: &str,
) -> Result<Checked, Outcome> {
    let subject = Subject::record(uri).map_err(|_| Outcome::Unreadable)?;
    let crate::model::subject::SubjectKind::Record(path) = subject.kind() else {
        return Err(Outcome::Unreadable);
    };
    let want: Cid = cid.parse().map_err(|_| Outcome::Unreadable)?;
    let did = subject.did();
    let doc = match docs.get(did) {
        Some(d) => d.clone(),
        None => {
            let d = resolver.resolve(did, Freshness::Fresh).await.ok();
            docs.insert(did.to_owned(), d.clone());
            d
        }
    };
    let doc = doc.ok_or(Outcome::IdentityUnavailable)?;
    let host = doc.pds_endpoint().ok_or(Outcome::NoPds)?;

    // `getRepoStatus`, then `getLatestCommit`; `sync.getRecord` only for an
    // active repo.
    let account = pds.account_state(&host, did).await;
    match account.outcome {
        AccountStep::State(AccountState::Active) => {}
        AccountStep::State(s) => return Err(Outcome::AccountInactive(s)),
        AccountStep::Failed(_) => return Err(Outcome::AccountCheckFailed),
    }
    let record = RecordRef {
        did,
        collection: path.collection(),
        rkey: path.rkey(),
    };
    let car = pds
        .sync_get_record(&host, &record)
        .await
        .outcome
        .map_err(|_| Outcome::ReadFailed)?;

    // The commit checks with the CAR's root as the commit, against the
    // fetched document.
    let mut index = CarIndex::new(&car);
    let commit =
        verify::check_commit(&mut index, FrameKind::Proof { did }).map_err(Outcome::Unproved)?;
    let answer = verify::verify_with_key(&commit, doc.verification_key("atproto"));
    let lookup = Lookup::new().find(
        &mut index,
        &commit.data,
        &verify::op_key(path.collection(), path.rkey()),
    );
    let class = verify::classify(
        Action::Update,
        Some(&want),
        &lookup.outcome,
        Some(&answer),
        true,
    );
    let KeyCheck::Verified { key } = answer else {
        return Err(Outcome::Unproved(class));
    };
    if class != Class::Verified {
        return Err(Outcome::Unproved(class));
    }
    let blocks = visited_blocks(&mut index, &lookup.visited);
    Ok(Checked {
        host,
        sent_at: account.sent_at,
        commit_cid: commit.cid.to_string_base32(),
        rev: commit.rev.clone(),
        key,
        car: proof_car(&commit, blocks),
    })
}

/// Step 5: write a checked proof under the URI's lock, unless the version
/// stopped being eligible or the own-takedown rule holds for the read.
async fn write<O: OwnTakedownCheck>(
    pool: &PgPool,
    own: &O,
    uri: &str,
    did: &str,
    cid: &str,
    checked: &Checked,
) -> Result<Outcome, TxError> {
    let mut tx = OrderedTx::begin(pool).await?;
    tx.lock_uri(uri).await?;
    // Nothing is written for a DID being purged or purged.
    if crate::purge::marked(tx.conn(), did).await? {
        tx.rollback().await?;
        return Ok(Outcome::NoLongerEligible);
    }
    let eligible: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subject_snapshot s
                        JOIN subject_record_state r ON r.uri = s.uri AND r.current_cid = s.cid
                        WHERE s.uri = $1 AND s.cid = $2 AND s.source = 'relay'
                              AND s.commit_proof = 'unverified'
                              AND s.commit_proof_reason = 'not_checked')",
    )
    .bind(uri)
    .bind(cid)
    .fetch_one(tx.conn())
    .await?;
    if !eligible {
        tx.rollback().await?;
        return Ok(Outcome::NoLongerEligible);
    }
    if own
        .may_be_applied(tx.conn(), &checked.host, uri, did, checked.sent_at)
        .await?
    {
        tx.rollback().await?;
        return Ok(Outcome::OwnTakedown);
    }
    let now = tx.db_now().await?;
    let host = checked.host.as_str();
    let proof_kept = insert_proof(
        tx.conn(),
        &ProofRow {
            uri,
            cid,
            did,
            commit_cid: &checked.commit_cid,
            rev: &checked.rev,
            key: &checked.key,
            source: ProofSource::PdsSyncGetRecord,
            host,
            blocks: &checked.car,
            created_at: now,
        },
    )
    .await?;
    if !proof_kept {
        tracing::info!(event = "relay_proof_too_large", proof_host = host, uri);
    }
    mark_commit_proof(
        tx.conn(),
        uri,
        cid,
        ProofMark::Verified {
            rev: &checked.rev,
            commit_cid: &checked.commit_cid,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Verified { proof_kept })
}

/// Run the backfill over every candidate version, one at a time (each read
/// with no lock held, each write in its own short transaction). Returns
/// each version's result, in order.
///
/// # Errors
///
/// A database error (the versions already written stay written).
pub async fn run<O: OwnTakedownCheck>(
    pool: &PgPool,
    resolver: &DidResolver,
    pds: &PdsClient,
    own: &O,
) -> Result<Vec<VersionResult>, TxError> {
    let mut docs = HashMap::new();
    let mut out = Vec::new();
    for (uri, did, cid) in candidates(pool).await? {
        let outcome = match read_and_check(pds, &mut docs, resolver, &uri, &cid).await {
            Ok(checked) => write(pool, own, &uri, &did, &cid, &checked).await?,
            Err(o) => o,
        };
        tracing::info!(
            event = "relay_proof_backfill",
            uri = %uri,
            cid = %cid,
            result = %outcome.text()
        );
        out.push(VersionResult { uri, cid, outcome });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
