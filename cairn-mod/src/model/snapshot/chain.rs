//! The source chain.
//!
//! [`read_sources`] runs the reads, with no lock held; [`apply_read`] then
//! stores what they returned, under the URI's lock, in the caller's
//! transaction.
//!
//! - **`tools.kryphocron.feed.postPrivate`:** E5, then the author's PDS when
//!   E5 answers `RecordNotFound`, or, as the flagged fallback, when E5's read
//!   failed and the fallback is open (the fallback clocks are 's; the
//!   caller says whether it is open). When the stored live state is a
//!   deletion the author's PDS reported, an E5 `RecordNotFound` ends the read
//!   there.
//! - **Public `app.bsky.*`:** `[snapshot] public_sources` in order, the first
//!   that has the record; `prism` is skipped for `app.bsky.feed.generator`,
//!   an `appview:` source is used only for `app.bsky.feed.post` and
//!   `app.bsky.graph.starterpack`. A failed read moves on. The same deletion
//!   rule ends the read at an E5 `RecordNotFound`.
//!
//! A source "has the record" on success; it "does not have it" only on a
//! parsed not-found; anything else is a failed read. A read is
//! **completed** when some source gave a parsed answer; a completed read
//! re-evaluates the URI's report rows.

use std::future::Future;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use url::Url;

use super::{
    LiveFact, LiveSource, NewVersion, Provenance, SourceKind, Stored, apply_live, reevaluate,
    store_version,
};
use crate::clients::pds::{Read, RecordAnswer, RecordRef, RecordSource};
use crate::config::PublicSource;
use crate::telemetry::Redacted;

/// One version E5 holds.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexVersion {
    /// Its CID.
    pub cid: String,
    /// When prism indexed it becoming current.
    pub indexed_at: DateTime<Utc>,
    /// The value, ATProto JSON (never logged).
    pub value: Redacted<serde_json::Value>,
}

/// E5's `live`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexLive {
    /// The CID prism holds now.
    pub cid: String,
    /// When that CID became current at prism.
    pub at: DateTime<Utc>,
    /// Public records: whether prism still follows changes.
    pub tracking: Option<bool>,
}

/// An E5 `getRecordVersions` answer.
#[derive(Debug, Clone, PartialEq)]
pub enum IndexAnswer {
    /// A parsed answer.
    Versions {
        /// At most one version.
        versions: Vec<IndexVersion>,
        /// The live state, when given.
        live: Option<IndexLive>,
        /// prism's `degraded` flag (refined by ).
        degraded: bool,
    },
    /// A parsed `RecordNotFound` (status 400): prism does not hold the
    /// record now. Never a deletion.
    NotFound,
    /// A failed read.
    Failed(String),
}

/// E5, `tools.cairn.appview.getRecordVersions` (the client is ).
pub trait IndexSource: Send + Sync {
    /// Read the version prism holds now for `uri`.
    fn get_record_versions(&self, uri: &str) -> impl Future<Output = IndexAnswer> + Send;
}

/// An appview's answer for one record (: a parsed 200 listing no
/// record is "does not have").
#[derive(Debug, Clone, PartialEq)]
pub enum AppviewAnswer {
    /// The record, with its CID.
    Version {
        /// The CID.
        cid: String,
        /// The value (never logged).
        value: Redacted<serde_json::Value>,
    },
    /// A parsed answer without the record.
    NotFound,
    /// A failed read.
    Failed(String),
}

/// A public appview (`app.bsky.feed.getPosts`,
/// `app.bsky.graph.getStarterPack`; the client is ).
pub trait AppviewSource: Send + Sync {
    /// Read `uri` from the appview at `host`.
    fn get_record(&self, host: &Url, uri: &str) -> impl Future<Output = AppviewAnswer> + Send;
}

/// What the chain needs about the subject and the moment.
#[derive(Debug, Clone)]
pub struct ChainInput<'a> {
    /// The record URI.
    pub uri: &'a str,
    /// Its author.
    pub did: &'a str,
    /// Its collection.
    pub collection: &'a str,
    /// Its record key.
    pub rkey: &'a str,
    /// A `postPrivate` (else a public `app.bsky.*` record).
    pub private: bool,
    /// `[snapshot] public_sources`.
    pub public_sources: &'a [PublicSource],
    /// The author's PDS, when the DID resolved.
    pub pds_host: Option<&'a Url>,
    /// The E5 fallback is open for this URI (#21; always for intake and
    /// the capture, L58).
    pub fallback_open: bool,
    /// The stored live state is a deletion the author's PDS reported
    /// ([`super::deletion_stands`], read before the reads).
    pub deletion_stands: bool,
}

/// Why the PDS was read for a private post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdsReason {
    /// E5 has no record.
    NoRecord,
    /// The flagged fallback: E5's read failed.
    Fallback,
}

/// One source's answer.
#[derive(Debug, Clone)]
pub enum Answer {
    /// E5.
    Index(IndexAnswer),
    /// The author's PDS.
    Pds(Read<RecordAnswer>, Option<PdsReason>),
    /// A record cache.
    Cache(Read<RecordAnswer>),
    /// An appview.
    Appview(AppviewAnswer),
}

/// The reads of one pass over the chain.
#[derive(Debug, Clone)]
pub struct ReadOutcome {
    /// Every answer, in the order read.
    pub answers: Vec<Answer>,
    /// Some source gave a parsed answer.
    pub completed: bool,
}

/// Whether an appview serves this collection's raw records.
pub fn appview_serves(collection: &str) -> bool {
    matches!(
        collection,
        "app.bsky.feed.post" | "app.bsky.graph.starterpack"
    )
}

fn failed_pds() -> Read<RecordAnswer> {
    Read {
        sent_at: Utc::now(),
        host: Url::parse("https://unresolved.invalid").expect("static url"),
        outcome: RecordAnswer::Failed(crate::clients::pds::ReadFailure::Fetch(
            "the author's PDS is not known".into(),
        )),
    }
}

/// Read the subject's sources in order (no lock held).
pub async fn read_sources<I: IndexSource, R: RecordSource, A: AppviewSource>(
    input: &ChainInput<'_>,
    index: &I,
    pds: &R,
    appview: &A,
) -> ReadOutcome {
    let record = RecordRef {
        did: input.did,
        collection: input.collection,
        rkey: input.rkey,
    };
    let mut answers = Vec::new();
    let mut completed = false;

    let read_pds = |reason: Option<PdsReason>| {
        let record = &record;
        async move {
            let read = match input.pds_host {
                Some(host) => pds.get_record(host, record, None).await,
                None => failed_pds(),
            };
            Answer::Pds(read, reason)
        }
    };

    if input.private {
        let e5 = index.get_record_versions(input.uri).await;
        let next = match &e5 {
            IndexAnswer::Versions { .. } => {
                completed = true;
                None
            }
            IndexAnswer::NotFound => {
                completed = true;
                (!input.deletion_stands).then_some(PdsReason::NoRecord)
            }
            IndexAnswer::Failed(_) => input.fallback_open.then_some(PdsReason::Fallback),
        };
        answers.push(Answer::Index(e5));
        if let Some(reason) = next {
            let a = read_pds(Some(reason)).await;
            if let Answer::Pds(r, _) = &a {
                completed |= !matches!(r.outcome, RecordAnswer::Failed(_));
            }
            answers.push(a);
        }
        return ReadOutcome { answers, completed };
    }

    for source in input.public_sources {
        let (has, parsed, answer) = match source {
            PublicSource::Prism => {
                if input.collection == "app.bsky.feed.generator" {
                    continue;
                }
                let a = index.get_record_versions(input.uri).await;
                let has = matches!(&a, IndexAnswer::Versions { .. });
                let parsed = !matches!(&a, IndexAnswer::Failed(_));
                if matches!(&a, IndexAnswer::NotFound) && input.deletion_stands {
                    answers.push(Answer::Index(a));
                    return ReadOutcome {
                        answers,
                        completed: true,
                    };
                }
                (has, parsed, Answer::Index(a))
            }
            PublicSource::Pds => {
                let a = read_pds(None).await;
                let (has, parsed) = match &a {
                    Answer::Pds(r, _) => (
                        matches!(r.outcome, RecordAnswer::Version(_)),
                        !matches!(r.outcome, RecordAnswer::Failed(_)),
                    ),
                    _ => (false, false),
                };
                (has, parsed, a)
            }
            PublicSource::RecordCache(url) => {
                let Ok(host) = Url::parse(url.as_str()) else {
                    continue;
                };
                let r = pds.get_record(&host, &record, None).await;
                let has = matches!(r.outcome, RecordAnswer::Version(_));
                let parsed = !matches!(r.outcome, RecordAnswer::Failed(_));
                (has, parsed, Answer::Cache(r))
            }
            PublicSource::Appview(url) => {
                if !appview_serves(input.collection) {
                    continue;
                }
                let Ok(host) = Url::parse(url.as_str()) else {
                    continue;
                };
                let a = appview.get_record(&host, input.uri).await;
                let has = matches!(a, AppviewAnswer::Version { .. });
                let parsed = !matches!(a, AppviewAnswer::Failed(_));
                (has, parsed, Answer::Appview(a))
            }
        };
        completed |= parsed;
        answers.push(answer);
        if has {
            break;
        }
    }
    ReadOutcome { answers, completed }
}

/// What [`apply_read`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// CIDs stored (new or already held).
    pub stored: Vec<String>,
    /// Versions dropped by the CID check.
    pub dropped: usize,
    /// Report rows whose status changed.
    pub reevaluated: u64,
}

/// Store a pass's answers under the URI's lock (in the caller's
/// transaction): versions, live state, and, for a completed read, the
/// re-evaluation. `intake` marks intake's write (it relabels a
/// `reveal_fetch` row).
///
/// # Errors
///
/// A database error.
pub async fn apply_read(
    conn: &mut PgConnection,
    input: &ChainInput<'_>,
    outcome: &ReadOutcome,
    intake: bool,
) -> Result<Applied, sqlx::Error> {
    let mut applied = Applied::default();
    #[allow(clippy::too_many_arguments)]
    fn nv<'a>(
        input: &'a ChainInput<'a>,
        intake: bool,
        source: SourceKind,
        provenance: Provenance,
        e5_fallback: bool,
        given_cid: Option<&'a str>,
        value: &'a serde_json::Value,
        indexed_at: Option<DateTime<Utc>>,
    ) -> NewVersion<'a> {
        NewVersion {
            uri: input.uri,
            did: input.did,
            given_cid,
            value,
            source,
            provenance,
            e5_fallback,
            source_relay: None,
            indexed_at,
            intake,
        }
    }
    for answer in &outcome.answers {
        match answer {
            Answer::Index(IndexAnswer::Versions { versions, live, .. }) => {
                for v in versions {
                    let r = store_version(
                        conn,
                        nv(
                            input,
                            intake,
                            SourceKind::PrismIndex,
                            Provenance::Index,
                            false,
                            Some(v.cid.as_str()),
                            &v.value.0,
                            Some(v.indexed_at),
                        ),
                    )
                    .await?;
                    note(&mut applied, r);
                }
                if let Some(l) = live {
                    apply_live(
                        conn,
                        input.uri,
                        input.did,
                        &LiveFact::Current(l.cid.clone()),
                        LiveSource::PrismIndex { at: l.at },
                        input.private,
                    )
                    .await?;
                }
            }
            Answer::Index(_) => {}
            Answer::Pds(read, reason) => match &read.outcome {
                RecordAnswer::Version(v) => {
                    let r = store_version(
                        conn,
                        nv(
                            input,
                            intake,
                            SourceKind::Pds,
                            Provenance::AuthorPds,
                            *reason == Some(PdsReason::Fallback),
                            v.cid.as_deref(),
                            &v.value.0,
                            None,
                        ),
                    )
                    .await?;
                    if let Stored::Version { cid, .. } = &r {
                        apply_live(
                            conn,
                            input.uri,
                            input.did,
                            &LiveFact::Current(cid.clone()),
                            LiveSource::Pds,
                            input.private,
                        )
                        .await?;
                    }
                    note(&mut applied, r);
                }
                RecordAnswer::NotFound => {
                    apply_live(
                        conn,
                        input.uri,
                        input.did,
                        &LiveFact::Deleted,
                        LiveSource::Pds,
                        input.private,
                    )
                    .await?;
                }
                RecordAnswer::Failed(_) => {}
            },
            Answer::Cache(read) => {
                if let RecordAnswer::Version(v) = &read.outcome {
                    let r = store_version(
                        conn,
                        nv(
                            input,
                            intake,
                            SourceKind::RecordCache,
                            Provenance::SourceAsserted,
                            false,
                            v.cid.as_deref(),
                            &v.value.0,
                            None,
                        ),
                    )
                    .await?;
                    note(&mut applied, r);
                }
            }
            Answer::Appview(AppviewAnswer::Version { cid, value }) => {
                let r = store_version(
                    conn,
                    nv(
                        input,
                        intake,
                        SourceKind::Appview,
                        Provenance::SourceAsserted,
                        false,
                        Some(cid.as_str()),
                        &value.0,
                        None,
                    ),
                )
                .await?;
                note(&mut applied, r);
            }
            Answer::Appview(_) => {}
        }
    }
    if outcome.completed {
        applied.reevaluated = reevaluate(conn, input.uri).await?;
    }
    Ok(applied)
}

fn note(applied: &mut Applied, r: Stored) {
    match r {
        Stored::Version { cid, .. } => applied.stored.push(cid),
        Stored::Dropped => applied.dropped += 1,
    }
}
