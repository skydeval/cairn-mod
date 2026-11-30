//! The source chain: sources in order, deletions, the E5 fallback, parsed
//! answers that are not final, and the request budget.
//!
//! [`read_sources`] runs the reads, with no lock held; [`apply_read`] then
//! stores what they returned, under the URI's lock, in the caller's
//! transaction.
//!
//! - **`tools.kryphocron.feed.postPrivate`:** E5, then the author's PDS when
//!   E5 answers `RecordNotFound`, or, as the flagged fallback, when E5's read
//!   failed and the fallback is open (the caller decides, from the clocks of
//!   [`super::e5`]); under `e5 = "absent"` E5 is not called and the PDS read
//!   is the flagged fallback. When the stored live state is a deletion the
//!   author's PDS reported, an E5 `RecordNotFound` ends the read there.
//! - **Public `app.bsky.*`:** `[snapshot] public_sources` in order, the first
//!   that has the record; `prism` is skipped for `app.bsky.feed.generator`
//!   and under `e5 = "absent"`; an `appview:` source is used only for
//!   `app.bsky.feed.post` and `app.bsky.graph.starterpack`. A failed read
//!   moves on. The same deletion rule ends the read at an E5
//!   `RecordNotFound`.
//! - **Not final:** a `degraded` E5 answer is stored and applied but settles
//!   nothing ([`ReadOutcome::degraded`]); `versions: []` with `live` applies
//!   the live state, stores no version and is not a "no record": the PDS is
//!   read only on a capture read.
//! - **Budget:** with a deadline, every source read is cut at it (a cut read
//!   is a failed read), E5 at most `e5_cap`; the author's DID is resolved
//!   concurrently with the first E5 read, and only a PDS read waits for it.
//! - **The author's PDS:** every read
//!   of it runs steps 1–2 first ([`account_check`]: `getRepoStatus`, then
//!   `getLatestCommit`), once per DID per request (on a capture read they
//!   start beside E5 once the DID is resolved; a request's earlier check is
//!   passed in [`ChainInput::account`]), and sends `getRecord` only for an
//!   active repo ([`read_after_check`]). A repo the host no longer has is
//!   that PDS's `RecordNotFound`; a taken-down or deactivated account is a
//!   failed read, logged `pds_account_inactive` when applied; the account
//!   state goes back to the caller in [`ReadOutcome::account`]; the answer
//!   carries step 1's send time. A record cache gets no account check.
//!
//! A source "has the record" on success; it "does not have it" only on a
//! parsed not-found; anything else is a failed read. A read is
//! **completed** when some source gave a parsed answer; a completed read
//! re-evaluates the URI's report rows.

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tokio::time::Instant;
use url::Url;

use super::{
    LiveFact, LiveSource, NewVersion, Provenance, SourceKind, Stored, apply_live, reevaluate,
    store_version,
};
use crate::clients::pds::{
    AccountRead, AccountState, AccountStep, Read, ReadFailure, RecordAnswer, RecordRef,
    RecordSource,
};
use crate::config::PublicSource;
use crate::model::subject::{ReadTier, UmbraeUri, read_tier};
use crate::outbox::own_takedown::{Covered, Judgment, OwnTakedownCheck};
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
        /// prism's `degraded` flag: parsed, but settles nothing.
        degraded: bool,
    },
    /// A parsed `RecordNotFound` (status 400): prism does not hold the
    /// record now. Never a deletion.
    NotFound {
        /// prism's `degraded` flag.
        degraded: bool,
    },
    /// A failed read (a `429` included).
    Failed(String),
}

/// The failure text of an E5 call that got no prism token: it never reached
/// prism, so it counts on neither E5 failure clock.
pub const NO_TOKEN: &str = "no prism request token";

impl IndexAnswer {
    /// Whether the answer is parsed (it clears the failure clocks).
    pub fn is_parsed(&self) -> bool {
        !matches!(self, Self::Failed(_))
    }

    /// Whether this is a client-side token miss ([`NO_TOKEN`]): a failed
    /// read that moves no failure clock.
    pub fn is_token_miss(&self) -> bool {
        matches!(self, Self::Failed(m) if m == NO_TOKEN)
    }

    /// Whether prism flagged the answer `degraded`.
    pub fn is_degraded(&self) -> bool {
        matches!(
            self,
            Self::Versions { degraded: true, .. } | Self::NotFound { degraded: true }
        )
    }
}

/// The failure text of an Umbrae-post read that sent nothing: reads are off
/// (`[prism] umbrae_posts = "off"`), `[snapshot] e5 = "absent"`, or the URI
/// does not parse in this build.
pub const UMBRAE_UNREAD: &str = "Umbrae-post reads are not available";

/// E5, `tools.cairn.appview.getRecordVersions`.
pub trait IndexSource: Send + Sync {
    /// Read the version prism holds now for `uri`.
    fn get_record_versions(&self, uri: &str) -> impl Future<Output = IndexAnswer> + Send;

    /// Whether this source reads Umbrae posts (`[prism] umbrae_posts =
    /// "read"`). `false` unless a source says so: the chain then reads no
    /// Umbrae post at all.
    fn umbrae_reads(&self) -> bool {
        false
    }

    /// Read the version prism holds now for the Umbrae post `uri`, with
    /// the URI in a `POST` body. A source that does not read Umbrae posts
    /// sends nothing.
    fn get_umbrae_versions(&self, uri: &UmbraeUri) -> impl Future<Output = IndexAnswer> + Send {
        let _ = uri;
        std::future::ready(IndexAnswer::Failed(UMBRAE_UNREAD.to_owned()))
    }
}

/// E5's answer for the Umbrae post `uri`: one `POST` when `index` reads
/// Umbrae posts, E5 is present and the URI parses; otherwise
/// [`UMBRAE_UNREAD`], with nothing sent.
pub async fn umbrae_versions<I: IndexSource>(
    uri: &str,
    index: &I,
    e5_absent: bool,
    deadline: Option<Instant>,
    e5_cap: Option<Duration>,
) -> IndexAnswer {
    match UmbraeUri::parse(uri) {
        Some(h) if index.umbrae_reads() && !e5_absent => {
            within(deadline, e5_cap, index.get_umbrae_versions(&h), || {
                IndexAnswer::Failed("over the request budget".into())
            })
            .await
        }
        _ => IndexAnswer::Failed(UMBRAE_UNREAD.to_owned()),
    }
}

/// E5's answer for `uri` by its read tier: an Umbrae post's by
/// [`umbrae_versions`], any other's by `getRecordVersions`.
pub async fn e5_versions<I: IndexSource>(
    uri: &str,
    index: &I,
    deadline: Option<Instant>,
    e5_cap: Option<Duration>,
) -> IndexAnswer {
    if read_tier(uri) == ReadTier::Umbrae {
        return umbrae_versions(uri, index, false, deadline, e5_cap).await;
    }
    within(deadline, e5_cap, index.get_record_versions(uri), || {
        IndexAnswer::Failed("over the request budget".into())
    })
    .await
}

/// Whether `answer` is an Umbrae-post read that sent nothing.
pub fn is_unread(answer: &IndexAnswer) -> bool {
    matches!(answer, IndexAnswer::Failed(m) if m == UMBRAE_UNREAD)
}

/// The read of an Umbrae post: E5 alone, by `POST`, and only when `index`
/// reads Umbrae posts, E5 is present and the URI parses; otherwise an
/// incomplete read that sends nothing. No DID resolution, no PDS, record
/// cache or AppView read, and never a [`PdsReason`]. `NotFound` and
/// `Versions` complete it; `Failed` leaves it for the site's own retry.
pub async fn read_umbrae<I: IndexSource>(
    uri: &str,
    index: &I,
    e5_absent: bool,
    deadline: Option<Instant>,
    e5_cap: Option<Duration>,
) -> ReadOutcome {
    let answer = umbrae_versions(uri, index, e5_absent, deadline, e5_cap).await;
    let sent = !is_unread(&answer);
    ReadOutcome {
        completed: answer.is_parsed(),
        degraded: answer.is_degraded(),
        // An answer never sent is not recorded at all: no clock moves.
        answers: if sent {
            vec![Answer::Index(answer)]
        } else {
            Vec::new()
        },
        pds_host: None,
        account: None,
        e5_sent_at: None,
    }
}

/// An appview's answer for one record (a parsed 200 listing no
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
/// `app.bsky.graph.getStarterPack`).
pub trait AppviewSource: Send + Sync {
    /// Read `uri` from the appview at `host`.
    fn get_record(&self, host: &Url, uri: &str) -> impl Future<Output = AppviewAnswer> + Send;

    /// The `langs` of each post in `did`'s author feed at `host`
    /// (`app.bsky.feed.getAuthorFeed`, its default first page), or `None` when
    /// the appview did not answer it.
    fn author_feed_langs(
        &self,
        host: &Url,
        did: &str,
    ) -> impl Future<Output = Option<Vec<Vec<String>>>> + Send;

    /// The public thread around the post `uri` at `host`
    /// (`app.bsky.feed.getPostThread`, display data for the Thread lens), or
    /// `None` when the appview did not answer it. A source without it never
    /// answers.
    fn post_thread(
        &self,
        _host: &Url,
        _uri: &str,
    ) -> impl Future<Output = Option<Vec<crate::clients::appview::ThreadItem>>> + Send {
        std::future::ready(None)
    }

    /// One page of `did`'s replies at `host` from `cursor`
    /// (`getAuthorFeed` with `filter=posts_with_replies`, display data for the
    /// Thread lens), or `None` when the appview did not answer it. A source
    /// without it never answers.
    fn author_reply_feed(
        &self,
        _host: &Url,
        _did: &str,
        _cursor: Option<&str>,
    ) -> impl Future<Output = Option<crate::clients::appview::AuthorPage>> + Send {
        std::future::ready(None)
    }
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
    /// The read tier, from the URI ([`read_tier`]): a `postPrivate`, an
    /// Umbrae post, or a public record.
    pub tier: ReadTier,
    /// `[snapshot] public_sources`.
    pub public_sources: &'a [PublicSource],
    /// The author's PDS, when already resolved (see
    /// [`read_sources_resolving`] to resolve beside E5).
    pub pds_host: Option<&'a Url>,
    /// The E5 fallback is open for this URI ([`super::e5::fallback_open`]).
    pub fallback_open: bool,
    /// A capture read: report intake, or the capture before a
    /// takedown. The fallback is always open, and `versions: []` with
    /// `live` reads the PDS.
    pub capture: bool,
    /// `[snapshot] e5 = "absent"`.
    pub e5_absent: bool,
    /// The stored live state is a deletion the author's PDS reported
    /// ([`super::deletion_stands`], read before the reads).
    pub deletion_stands: bool,
    /// The request's deadline (10 s from its start), when inside one.
    pub deadline: Option<Instant>,
    /// E5's own cap within the budget (5 s while the fallback is open, 3 s
    /// on intake's capture read; [`super::e5::e5_cap`]).
    pub e5_cap: Option<Duration>,
    /// The account check ([`account_check`]) already made for this DID in
    /// this request (an account takedown's capture, the re-index check's
    /// probe URIs): used instead of a new check when made at the same host.
    pub account: Option<&'a AccountRead>,
    /// The E5 re-read's own read ([`crate::workers::e5_reread`]): a held
    /// disagreement it sees neither re-sets `e5_reread_due` nor brings
    /// `e5_reread_next_at` forward (the re-read books its own backoff).
    pub e5_reread: bool,
    /// A reveal-time fetch: the versions E5 and the author's PDS
    /// serve are stored with `source = 'reveal_fetch'` (provenance `index`
    /// or `author_pds` as on any path).
    pub reveal_fetch: bool,
}

impl<'a> ChainInput<'a> {
    /// An input for `uri` with every option off. Its tier is the URI's
    /// ([`read_tier`]), so no caller picks a tier by its own test.
    pub fn new(
        uri: &'a str,
        did: &'a str,
        collection: &'a str,
        rkey: &'a str,
        public_sources: &'a [PublicSource],
    ) -> Self {
        Self {
            uri,
            did,
            collection,
            rkey,
            tier: read_tier(uri),
            public_sources,
            pds_host: None,
            fallback_open: false,
            capture: false,
            e5_absent: false,
            deletion_stands: false,
            deadline: None,
            e5_cap: None,
            account: None,
            e5_reread: false,
            reveal_fetch: false,
        }
    }

    /// Whether the tier is not public: a kryphocron post's or an Umbrae
    /// post's, whose E5 answers keep the kryphocron tier's clocks and marks.
    pub fn kryphocron(&self) -> bool {
        self.tier != ReadTier::Public
    }
}

/// Why the PDS was read for a kryphocron post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdsReason {
    /// E5 has no record.
    NoRecord,
    /// The flagged fallback: E5's read failed and the fallback is open, or
    /// `e5 = "absent"`.
    Fallback,
    /// A capture read's PDS read on an E5 answer without a version: flagged
    /// like the fallback.
    Capture,
}

impl PdsReason {
    /// Whether versions it stores are flagged `e5_fallback`.
    pub fn flagged(self) -> bool {
        matches!(self, Self::Fallback | Self::Capture)
    }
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
    /// An E5 answer was `degraded`: the read settles nothing (a report row
    /// stays due on its schedule).
    pub degraded: bool,
    /// The author's PDS as resolved for this read.
    pub pds_host: Option<Url>,
    /// The account state steps 1–2 found at the author's PDS (active,
    /// `takendown`, `deactivated`, gone, or a failed read), when they ran
    /// or were given: the caller's to read.
    pub account: Option<AccountRead>,
    /// The database time taken at or before the send of this read's E5
    /// request ([`e5_send_stamp`]), set by the caller; `None` when not taken.
    /// An E5 answer serving the URI counts toward
    /// `e5_served_since_deletion` against a deletion another reading stored
    /// only when this is after that deletion's `state_at` (one clock, the
    /// database's). `None` never counts:
    /// the safe direction.
    pub e5_sent_at: Option<DateTime<Utc>>,
}

/// The database time now, taken just before a read's E5 request for
/// [`ReadOutcome::e5_sent_at`]: earlier than the send, never later.
///
/// # Errors
///
/// A database error.
pub async fn e5_send_stamp(conn: &mut PgConnection) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(conn)
        .await
}

/// Whether an appview serves this collection's raw records.
pub fn appview_serves(collection: &str) -> bool {
    matches!(
        collection,
        "app.bsky.feed.post" | "app.bsky.graph.starterpack"
    )
}

fn unread_pds(why: &str) -> Read<RecordAnswer> {
    Read {
        sent_at: Utc::now(),
        host: Url::parse("https://unresolved.invalid").expect("static url"),
        outcome: RecordAnswer::Failed(ReadFailure::Fetch(why.to_owned())),
    }
}

/// An account check that did not finish (the request's budget).
pub fn unfinished_account(host: &Url, why: &str) -> AccountRead {
    AccountRead {
        sent_at: Utc::now(),
        latest_commit_sent_at: None,
        host: host.clone(),
        outcome: AccountStep::Failed(ReadFailure::Fetch(why.to_owned())),
    }
}

/// The account check (`getRepoStatus`, then `getLatestCommit`) for `did` at
/// `host`, cut at `deadline`: `known` when it was made at that host, else a new check.
pub async fn account_check<R: RecordSource>(
    pds: &R,
    host: &Url,
    did: &str,
    known: Option<&AccountRead>,
    deadline: Option<Instant>,
) -> AccountRead {
    match known {
        Some(a) if a.host == *host => a.clone(),
        _ => {
            within(deadline, None, pds.account_state(host, did), || {
                unfinished_account(host, "over the request budget")
            })
            .await
        }
    }
}

/// A read of `record` from the author's PDS at `host` after the account
/// check `account`: step 3, `getRecord`,
/// only when steps 1–2 showed the repo active; a repo the host no longer
/// has (`RepoNotFound`) is that PDS's `RecordNotFound`; a taken-down or
/// deactivated account is a failed read
/// ([`ReadFailure::AccountInactive`]), as is a failed check. The answer's
/// send time is step 1's, which the own-takedown rule's timing test uses.
pub async fn read_after_check<R: RecordSource>(
    pds: &R,
    host: &Url,
    record: &RecordRef<'_>,
    account: &AccountRead,
    deadline: Option<Instant>,
) -> Read<RecordAnswer> {
    let outcome = match &account.outcome {
        AccountStep::State(AccountState::Active) => {
            within(deadline, None, pds.get_record(host, record, None), || {
                unread_pds("over the request budget")
            })
            .await
            .outcome
        }
        AccountStep::State(AccountState::Gone) => RecordAnswer::NotFound,
        AccountStep::State(s) => RecordAnswer::Failed(ReadFailure::AccountInactive(*s)),
        AccountStep::Failed(f) => RecordAnswer::Failed(f.clone()),
    };
    Read {
        sent_at: account.sent_at,
        host: host.clone(),
        outcome,
    }
}

/// `fut` cut at `deadline`, and at `cap` from now; `on_timeout` answers for
/// a cut read.
pub async fn within<T>(
    deadline: Option<Instant>,
    cap: Option<Duration>,
    fut: impl Future<Output = T>,
    on_timeout: impl FnOnce() -> T,
) -> T {
    let mut until = deadline;
    if let Some(c) = cap {
        let capped = Instant::now() + c;
        until = Some(until.map_or(capped, |d| d.min(capped)));
    }
    match until {
        None => fut.await,
        Some(u) => tokio::time::timeout_at(u, fut)
            .await
            .unwrap_or_else(|_| on_timeout()),
    }
}

/// Read the subject's sources in order (no lock held), with the PDS host
/// given in the input.
pub async fn read_sources<I: IndexSource, R: RecordSource, A: AppviewSource>(
    input: &ChainInput<'_>,
    index: &I,
    pds: &R,
    appview: &A,
) -> ReadOutcome {
    let host = input.pds_host.cloned();
    read_sources_resolving(input, index, pds, appview, async move { host }).await
}

/// Read the subject's sources in order (no lock held), resolving the
/// author's PDS with `resolve` concurrently with the first E5 read.
pub async fn read_sources_resolving<I, R, A, F>(
    input: &ChainInput<'_>,
    index: &I,
    pds: &R,
    appview: &A,
    resolve: F,
) -> ReadOutcome
where
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    F: Future<Output = Option<Url>>,
{
    // An Umbrae post: E5 alone. `resolve` is dropped unpolled, so the
    // author's DID is not resolved either.
    if input.tier == ReadTier::Umbrae {
        return read_umbrae(
            input.uri,
            index,
            input.e5_absent,
            input.deadline,
            input.e5_cap,
        )
        .await;
    }
    let record = RecordRef {
        did: input.did,
        collection: input.collection,
        rkey: input.rkey,
    };
    let deadline = input.deadline;
    let e5_read = || {
        within(
            deadline,
            input.e5_cap,
            index.get_record_versions(input.uri),
            || IndexAnswer::Failed("over the request budget".into()),
        )
    };
    let resolve = within(deadline, None, resolve, || None);
    // The account check needs only the DID: on a capture read (intake,
    // the capture before a takedown) it starts beside the E5 read once
    // the DID is resolved; otherwise just before `getRecord`.
    let resolve = async {
        let host = resolve.await;
        let account = match &host {
            Some(h) if input.capture => {
                Some(account_check(pds, h, input.did, input.account, deadline).await)
            }
            _ => None,
        };
        (host, account)
    };
    // A read of the author's PDS: the account check (once per request),
    // then `getRecord` only for an active repo.
    let author_read = |host: Option<Url>, known: Option<AccountRead>| {
        let record = &record;
        async move {
            match host {
                Some(h) => {
                    let known = known.as_ref().or(input.account);
                    let account = account_check(pds, &h, input.did, known, deadline).await;
                    let r = read_after_check(pds, &h, record, &account, deadline).await;
                    (r, Some(account))
                }
                None => (unread_pds("the author's PDS is not known"), known),
            }
        }
    };
    // A record cache serves `getRecord` too; it is not the author's PDS, so
    // it has no account check.
    let cache_read = |host: Option<Url>| {
        let record = &record;
        async move {
            match host {
                Some(h) => {
                    within(deadline, None, pds.get_record(&h, record, None), || {
                        unread_pds("over the request budget")
                    })
                    .await
                }
                None => unread_pds("the record cache URL is not usable"),
            }
        }
    };

    let mut answers = Vec::new();
    let mut completed = false;
    let mut degraded = false;

    if input.kryphocron() {
        let ((host, account), next) = if input.e5_absent {
            (resolve.await, Some(PdsReason::Fallback))
        } else {
            let (host, e5) = tokio::join!(resolve, e5_read());
            degraded |= e5.is_degraded();
            let next = match &e5 {
                IndexAnswer::Versions { versions, .. } => {
                    completed = true;
                    (versions.is_empty() && input.capture).then_some(PdsReason::Capture)
                }
                IndexAnswer::NotFound { .. } => {
                    completed = true;
                    (!input.deletion_stands).then_some(PdsReason::NoRecord)
                }
                IndexAnswer::Failed(_) => {
                    (input.fallback_open || input.capture).then_some(PdsReason::Fallback)
                }
            };
            answers.push(Answer::Index(e5));
            (host, next)
        };
        let mut account = account;
        if let Some(reason) = next {
            let (r, a) = author_read(host.clone(), account.take()).await;
            account = a;
            completed |= !matches!(r.outcome, RecordAnswer::Failed(_));
            answers.push(Answer::Pds(r, Some(reason)));
        }
        return ReadOutcome {
            answers,
            completed,
            degraded,
            pds_host: host,
            account,
            e5_sent_at: None,
        };
    }

    let applicable: Vec<&PublicSource> = input
        .public_sources
        .iter()
        .filter(|s| match s {
            PublicSource::Prism => {
                !input.e5_absent && input.collection != "app.bsky.feed.generator"
            }
            PublicSource::Appview(_) => appview_serves(input.collection),
            _ => true,
        })
        .collect();
    // DID resolution beside the first E5 read, when E5 comes first.
    let ((host, mut account), mut first_e5) =
        if matches!(applicable.first(), Some(PublicSource::Prism)) {
            let (h, a) = tokio::join!(resolve, e5_read());
            (h, Some(a))
        } else {
            (resolve.await, None)
        };

    for source in applicable {
        let (has, parsed, answer) = match source {
            PublicSource::Prism => {
                let a = match first_e5.take() {
                    Some(a) => a,
                    None => e5_read().await,
                };
                degraded |= a.is_degraded();
                let has =
                    matches!(&a, IndexAnswer::Versions { versions, .. } if !versions.is_empty());
                if matches!(&a, IndexAnswer::NotFound { .. }) && input.deletion_stands {
                    answers.push(Answer::Index(a));
                    return ReadOutcome {
                        answers,
                        completed: true,
                        degraded,
                        pds_host: host,
                        account,
                        e5_sent_at: None,
                    };
                }
                // `versions: []` with `live` is parsed and not a "no
                // record": it ends the read like an answer with a version.
                let ends = matches!(&a, IndexAnswer::Versions { .. });
                (has || ends, a.is_parsed(), Answer::Index(a))
            }
            PublicSource::Pds => {
                let (r, a) = author_read(host.clone(), account.take()).await;
                account = a;
                let has = matches!(r.outcome, RecordAnswer::Version(_));
                let parsed = !matches!(r.outcome, RecordAnswer::Failed(_));
                (has, parsed, Answer::Pds(r, None))
            }
            PublicSource::RecordCache(url) => {
                let host = Url::parse(url.as_str()).ok();
                let r = cache_read(host).await;
                let has = matches!(r.outcome, RecordAnswer::Version(_));
                let parsed = !matches!(r.outcome, RecordAnswer::Failed(_));
                (has, parsed, Answer::Cache(r))
            }
            PublicSource::Appview(url) => {
                let a = match Url::parse(url.as_str()) {
                    Ok(h) => {
                        within(deadline, None, appview.get_record(&h, input.uri), || {
                            AppviewAnswer::Failed("over the request budget".into())
                        })
                        .await
                    }
                    Err(_) => AppviewAnswer::Failed("bad appview url".into()),
                };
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
    ReadOutcome {
        answers,
        completed,
        degraded,
        pds_host: host,
        account,
        e5_sent_at: None,
    }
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
    /// The read is completed once the own-takedown rule is applied: some
    /// source gave a parsed answer that the rule did not turn into a failed
    /// read.
    pub completed: bool,
    /// The own-takedown rule held for a PDS answer of this pass (cairn's own
    /// takedown is not a deletion).
    pub pds_own_takedown: bool,
    /// A PDS version was taken as under an account row of cairn's:
    /// `source_asserted`, no live state.
    pub pds_version_asserted: bool,
}

/// Whether an answer is parsed (a source "has" or "does not have" it).
fn parsed(answer: &Answer) -> bool {
    match answer {
        Answer::Index(e) => e.is_parsed(),
        Answer::Pds(r, _) | Answer::Cache(r) => !matches!(r.outcome, RecordAnswer::Failed(_)),
        Answer::Appview(a) => !matches!(a, AppviewAnswer::Failed(_)),
    }
}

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
    // A reveal-time fetch reads the kryphocron-post sources only (E5, then the
    // author's PDS); what they serve is labelled as the fetch's.
    let source = match source {
        SourceKind::PrismIndex | SourceKind::Pds if input.reveal_fetch => SourceKind::RevealFetch,
        s => s,
    };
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

/// What starts (or moves) an E5 re-read episode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Episode {
    /// A flagged PDS reading (the fallback): starts an episode when none is
    /// running, due at once; a running one is left as it is (`reread_since`
    /// is not moved by later PDS writes).
    Fallback,
    /// Another path saw a disagreeing E5 live state held by the marker:
    /// starts an episode when none is running, due within 5 minutes, or
    /// brings a running one's `e5_reread_next_at` to at most 5 minutes from
    /// now.
    HeldDisagreement,
    /// A moderator's manual re-read: always a new episode, due at once.
    Manual,
}

/// The pull-forward of a held disagreement seen by another path.
pub const PULL_FORWARD_SECS: i32 = 5 * 60;

/// Start or move an E5 re-read episode for `uri` (see [`Episode`]), under
/// the caller's lock. A new episode sets `e5_reread_due` and a new
/// `reread_since`, clears `e5_reread_stopped_at` and `e5_state_at_stop`,
/// and resets `e5_reread_attempts` and the backoff.
///
/// # Errors
///
/// A database error.
pub async fn start_reread_episode(
    conn: &mut PgConnection,
    uri: &str,
    did: &str,
    why: Episode,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did) VALUES ($1, $2) ON CONFLICT (uri) DO NOTHING",
    )
    .bind(uri)
    .bind(did)
    .execute(&mut *conn)
    .await?;
    // Every expression reads the row as it was before the update.
    sqlx::query(
        "UPDATE subject_record_state SET
             reread_since = CASE WHEN $2 OR NOT e5_reread_due THEN clock_timestamp()
                                 ELSE reread_since END,
             e5_reread_stopped_at = CASE WHEN $2 OR NOT e5_reread_due THEN NULL
                                         ELSE e5_reread_stopped_at END,
             e5_state_at_stop = CASE WHEN $2 OR NOT e5_reread_due THEN NULL
                                     ELSE e5_state_at_stop END,
             e5_reread_attempts = CASE WHEN $2 OR NOT e5_reread_due THEN 0
                                       ELSE e5_reread_attempts END,
             e5_reread_last_attempt_at = CASE WHEN $2 OR NOT e5_reread_due THEN '-infinity'
                                              ELSE e5_reread_last_attempt_at END,
             e5_reread_next_at = CASE
                 WHEN $3 AND NOT e5_reread_due
                     THEN clock_timestamp() + $4 * interval '1 second'
                 WHEN $3 THEN least(e5_reread_next_at, clock_timestamp() + $4 * interval '1 second')
                 WHEN $2 OR NOT e5_reread_due THEN '-infinity'
                 ELSE e5_reread_next_at END,
             e5_reread_due = true
         WHERE uri = $1",
    )
    .bind(uri)
    .bind(why == Episode::Manual)
    .bind(why == Episode::HeldDisagreement)
    .bind(PULL_FORWARD_SECS)
    .execute(conn)
    .await?;
    Ok(())
}

async fn set_state_flags(
    conn: &mut PgConnection,
    input: &ChainInput<'_>,
    reread_due: bool,
    e5_last_state: Option<&str>,
) -> Result<(), sqlx::Error> {
    if reread_due {
        start_reread_episode(conn, input.uri, input.did, Episode::Fallback).await?;
    }
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did) VALUES ($1, $2) ON CONFLICT (uri) DO NOTHING",
    )
    .bind(input.uri)
    .bind(input.did)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE subject_record_state SET e5_last_state = coalesce($2, e5_last_state)
         WHERE uri = $1",
    )
    .bind(input.uri)
    .bind(e5_last_state)
    .execute(conn)
    .await?;
    Ok(())
}

/// Another path saw E5's live state `cid` disagree with the PDS-sourced
/// stored state: a running episode is
/// brought forward; with none running, a new one starts, unless the last
/// one stopped on this same E5 state (`e5_state_at_stop`; null counts as
/// different).
async fn held_disagreement(
    conn: &mut PgConnection,
    input: &ChainInput<'_>,
    cid: &str,
) -> Result<(), sqlx::Error> {
    let row: Option<(bool, Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
        "SELECT e5_reread_due, e5_reread_stopped_at, e5_state_at_stop
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(input.uri)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((false, Some(_), Some(at_stop))) = &row
        && at_stop == cid
    {
        return Ok(());
    }
    start_reread_episode(conn, input.uri, input.did, Episode::HeldDisagreement).await
}

/// Store a pass's answers under the URI's lock (in the caller's
/// transaction): versions, live state, the URI's E5 failure clock (a
/// kryphocron post's version query only), the flagged-fallback marks
/// (`e5_reread_due`), `e5_last_state`, and, for a completed read, the
/// re-evaluation. `intake` marks intake's write (it relabels a
/// `reveal_fetch` row).
///
/// **cairn's own takedown (`own`).** Each PDS answer is judged by the
/// own-takedown rule for the host it was sent to, from its send time, under
/// the caller's lock: while the rule holds, an answer other than a version
/// is a failed read (no `deleted_at`, no `e5_reread_due`, no
/// `pds_account_inactive` log, and it completes nothing); a version under an
/// account row of cairn's that may be applied (or, in the restore window,
/// one whose request did not show the repo active) is stored
/// `source_asserted` and sets no live state. An E5 `RecordNotFound` for a URI
/// under cairn's takedown at prism leaves `e5_last_state` unchanged; an E5
/// answer with a version or a `live` field stamps `e5_served_at`.
///
/// **Served since the deletion.** For a kryphocron post, an applied PDS
/// reading of a deletion sets `e5_served_since_deletion` to whether this
/// pass's own E5 answer served the URI (a stored version or a `live` field);
/// an E5 answer serving the URI otherwise sets it only when sent after the
/// stored deletion's `state_at` ([`ReadOutcome::e5_sent_at`]). An E5
/// `RecordNotFound` clears the marker on a stored deletion only when it is
/// set and no fallback version is held.
///
/// **Takedown re-reads.** While the URI is flagged, a pass that stored no
/// version sets `takedown_reread_failing` (unless set) and one that stored a
/// version clears it ([`super::takedown_reread::note_read`]).
///
/// # Errors
///
/// A database error.
pub async fn apply_read<O: OwnTakedownCheck>(
    conn: &mut PgConnection,
    input: &ChainInput<'_>,
    outcome: &ReadOutcome,
    intake: bool,
    own: &O,
) -> Result<Applied, sqlx::Error> {
    let mut applied = Applied::default();
    let mut completed = false;
    // This read's own E5 answer served the URI (a stored version, or a
    // `live` field; `degraded` or not): what an applied PDS reading of a
    // deletion in the same read sets `e5_served_since_deletion` to.
    let mut e5_served = false;
    for answer in &outcome.answers {
        let mut ruled = false;
        match answer {
            Answer::Index(e5) => {
                if input.kryphocron() && !e5.is_token_miss() {
                    super::e5::record_uri_clock(conn, input.uri, input.did, e5.is_parsed()).await?;
                }
                if let IndexAnswer::Versions { versions, live, .. } = e5
                    && (!versions.is_empty() || live.is_some())
                {
                    stamp_e5_served(conn, input).await?;
                }
                match e5 {
                    IndexAnswer::Versions {
                        versions,
                        live,
                        degraded,
                    } => {
                        let mut stored_any = false;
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
                            stored_any |= matches!(r, Stored::Version { .. });
                            note(&mut applied, r);
                        }
                        // A version dropped by the CID check stored nothing
                        // and does not count as served.
                        if input.kryphocron() && (stored_any || live.is_some()) {
                            e5_served = true;
                            super::note_e5_served(conn, input.uri, outcome.e5_sent_at).await?;
                        }
                        if let Some(l) = live {
                            let applied_live = apply_live(
                                conn,
                                input.uri,
                                input.did,
                                &LiveFact::Current(l.cid.clone()),
                                LiveSource::PrismIndex {
                                    at: l.at,
                                    degraded: *degraded,
                                },
                                input.kryphocron(),
                            )
                            .await?;
                            // A held disagreement always has a re-read
                            // behind it (a degraded answer settles nothing).
                            if input.kryphocron()
                                && !input.e5_reread
                                && !*degraded
                                && applied_live == super::LiveOutcome::HeldByFallback
                            {
                                held_disagreement(conn, input, &l.cid).await?;
                            }
                        }
                        if input.kryphocron() {
                            let last = live
                                .as_ref()
                                .map(|l| l.cid.clone())
                                .or_else(|| versions.first().map(|v| v.cid.clone()));
                            set_state_flags(conn, input, false, last.as_deref()).await?;
                        }
                    }
                    IndexAnswer::NotFound { degraded } => {
                        // Under cairn's takedown at prism a `RecordNotFound`
                        // is prism's removal, never "prism lost the record".
                        if input.kryphocron()
                            && !degraded
                            && !own.under_prism_takedown(conn, input.uri, input.did).await?
                        {
                            set_state_flags(conn, input, false, Some("not_held")).await?;
                            // "Not held" agrees with a PDS-sourced deletion:
                            // the marker clears, on any path, unless a
                            // fallback version is held (only the PDS settles
                            // it then), and only once E5 has served the URI
                            // since the deletion was read (before that, prism
                            // may not have drained the create).
                            if !super::fallback_version_held(conn, input.uri).await? {
                                sqlx::query(
                                    "UPDATE subject_record_state SET live_from_fallback = false
                                     WHERE uri = $1 AND live_from_fallback
                                       AND deleted_at IS NOT NULL AND e5_served_since_deletion",
                                )
                                .bind(input.uri)
                                .execute(&mut *conn)
                                .await?;
                            }
                        }
                    }
                    IndexAnswer::Failed(_) => {}
                }
            }
            Answer::Pds(read, reason) => {
                let flagged = reason.is_some_and(PdsReason::flagged);
                // A failed read is one whatever the rule says; every other
                // answer is judged for the host it was sent to.
                let judgment = match &read.outcome {
                    RecordAnswer::Failed(f) if !matches!(f, ReadFailure::AccountInactive(_)) => {
                        Judgment::default()
                    }
                    _ => {
                        own.judge(
                            conn,
                            &read.host,
                            Covered::Record {
                                uri: input.uri,
                                did: input.did,
                            },
                            read.sent_at,
                        )
                        .await?
                    }
                };
                let account_active = outcome.account.as_ref().is_some_and(|a| {
                    a.host == read.host && a.outcome == AccountStep::State(AccountState::Active)
                });
                if judgment.holds() {
                    applied.pds_own_takedown = true;
                }
                match &read.outcome {
                    RecordAnswer::Version(v) if !judgment.version_first_party(account_active) => {
                        // Under an account row of cairn's the PDS may pass the
                        // read through to its appview: asserted, no
                        // live state, still a stored version.
                        applied.pds_version_asserted = true;
                        let r = store_version(
                            conn,
                            nv(
                                input,
                                intake,
                                SourceKind::Pds,
                                Provenance::SourceAsserted,
                                flagged,
                                v.cid.as_deref(),
                                &v.value.0,
                                None,
                            ),
                        )
                        .await?;
                        note(&mut applied, r);
                    }
                    RecordAnswer::NotFound | RecordAnswer::Failed(_) if judgment.holds() => {
                        ruled = true;
                    }
                    RecordAnswer::Version(v) => {
                        let r = store_version(
                            conn,
                            nv(
                                input,
                                intake,
                                SourceKind::Pds,
                                Provenance::AuthorPds,
                                flagged,
                                v.cid.as_deref(),
                                &v.value.0,
                                None,
                            ),
                        )
                        .await?;
                        if let Stored::Version { cid, .. } = &r {
                            let live = apply_live(
                                conn,
                                input.uri,
                                input.did,
                                &LiveFact::Current(cid.clone()),
                                LiveSource::Pds,
                                input.kryphocron(),
                            )
                            .await?;
                            // A PDS write ignored under the `state_at` rule
                            // sets no marker (the version is still stored).
                            if flagged && live != super::LiveOutcome::Older {
                                set_state_flags(conn, input, true, None).await?;
                            }
                        }
                        note(&mut applied, r);
                    }
                    RecordAnswer::NotFound => {
                        let live = apply_live(
                            conn,
                            input.uri,
                            input.did,
                            &LiveFact::Deleted,
                            LiveSource::Pds,
                            input.kryphocron(),
                        )
                        .await?;
                        // An applied reading of the deletion, first or
                        // repeat: whether this read's own E5 answer served
                        // the URI (a relay follow-up, a "no record" read or
                        // a fallback reading: no).
                        if input.kryphocron() && live == super::LiveOutcome::Written {
                            super::note_deletion_reading(conn, input.uri, e5_served).await?;
                        }
                        if *reason == Some(PdsReason::Fallback) {
                            set_state_flags(conn, input, true, None).await?;
                        }
                    }
                    // A taken-down or deactivated account: the record was not
                    // deleted (no `deleted_at`), and the takedown is another
                    // party's or a lost one of cairn's.
                    RecordAnswer::Failed(ReadFailure::AccountInactive(state)) => {
                        tracing::warn!(
                            event = "pds_account_inactive",
                            did = input.did,
                            uri = input.uri,
                            status = state.as_str()
                        );
                    }
                    RecordAnswer::Failed(_) => {}
                }
            }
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
        completed |= !ruled && parsed(answer);
    }
    applied.completed = outcome.completed && completed;
    if applied.completed {
        applied.reevaluated = reevaluate(conn, input.uri).await?;
    }
    // A takedown re-read's failing mark, on every path: a version
    // answer is a version some source served that passed the CID check.
    super::takedown_reread::note_read(conn, input.uri, !applied.stored.is_empty()).await?;
    note_did_resolution(conn, input.uri, outcome).await?;
    Ok(applied)
}

/// An account whose membership ended: a read that tried the
/// author's PDS with no host (the DID did not resolve) stamps
/// `pds_unresolved_at` for the subject screen's note, kept from the first
/// such read; a read that reached a PDS host clears it. A read that did not
/// try the PDS changes nothing.
async fn note_did_resolution(
    conn: &mut PgConnection,
    uri: &str,
    outcome: &ReadOutcome,
) -> Result<(), sqlx::Error> {
    if !outcome.answers.iter().any(|a| matches!(a, Answer::Pds(..))) {
        return Ok(());
    }
    sqlx::query(
        "UPDATE subject_record_state
         SET pds_unresolved_at = CASE WHEN $2 THEN coalesce(pds_unresolved_at, clock_timestamp()) END
         WHERE uri = $1 AND (pds_unresolved_at IS NULL) = $2",
    )
    .bind(uri)
    .bind(outcome.pds_host.is_none())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// `e5_served_at`: E5 answered with a version or a `live` field for the URI,
/// on the database clock.
async fn stamp_e5_served(
    conn: &mut PgConnection,
    input: &ChainInput<'_>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO subject_record_state (uri, did, e5_served_at)
         VALUES ($1, $2, clock_timestamp())
         ON CONFLICT (uri) DO UPDATE SET e5_served_at = clock_timestamp()",
    )
    .bind(input.uri)
    .bind(input.did)
    .execute(&mut *conn)
    .await?;
    // prism has the subject again: its re-index notes are hidden.
    crate::reindex::hide_by_e5(conn, input.uri, input.did).await?;
    Ok(())
}

fn note(applied: &mut Applied, r: Stored) {
    match r {
        Stored::Version { cid, .. } => applied.stored.push(cid),
        Stored::Dropped => applied.dropped += 1,
    }
}
