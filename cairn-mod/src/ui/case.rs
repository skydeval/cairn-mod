//! The case view-model: what every work layout renders from.
//!
//! **A case** is one of:
//!
//! - **a reports case:** one subject (an account, a record, a message, a
//!   conversation or an Umbrae post) in the selected labeler's case space,
//!   with its non-closed reports that are not appeals;
//! - **an appeal case:** one appeal report on its own. Appeals keep their
//!   own flow and are never merged into a reports case.
//!
//! **What a member sees.** A case holds only reports the member could see
//! on the report screen, and is built the same way for every layout:
//!
//! - the selected labeler must be one the member sees
//!   ([`umbrae_gate::sees`]); for one they don't, there are no cases;
//! - a report in a queue strict access hides from the member
//!   ([`QueueAccess`]) is left out, so a subject whose only open reports
//!   are hidden is no case at all, and choosing a hidden queue is
//!   `QueueNotFound`, as on the Reports screen;
//! - a kryphocron post's text and media come from the Post card's builder
//!   ([`preview`]), only once a report opened it and only for a member of the
//!   moderation team ([`preview::Viewing::closed`]); any other shows the words
//!   for a closed post and no media. An Umbrae post's come the same way, from the
//!   versions cairn holds as Umbrae's rules read them, its media through the
//!   Umbrae media path; an Umbrae repost's are those of the post it reposts
//!   ([`preview::reposted_post`]), and with no version held its excerpt is
//!   [`preview::NO_COPY`]. A message and a conversation show no content
//!   here, as their Post card shows none;
//! - muted reports are left out, as the Reports screen leaves them out by
//!   default.
//!
//! **Order:** overdue first (a report past its priority target), then the
//! highest priority score, then the oldest report, then the key.
//!
//! **Cost.** A list reads its reports in one query and groups them by
//! subject in Rust; the page's status rows and viewers are one query each;
//! each listed case's author, excerpt and media are a few stored-row reads
//! ([`preview::compact`]). Nothing here fetches over the network.
//!
//! DIDs are printed as DIDs: [`super::handles`] shows them as handles.

#![deny(clippy::wildcard_enum_match_arm)]

pub mod story;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder};

use self::story::StoryLine;
use super::actions::{ActionPanel, PanelConfig};
use super::preview::{self, Author, Preview, Viewing};
use super::reports::{queue_label, queue_names};
use super::session::Session;
use crate::auth::roles::Grants;
use crate::error::Error;
use crate::model::labeler::umbrae_gate;
use crate::model::openings::{self, How};
use crate::model::queues::{QueueAccess, queue_not_found};
use crate::model::reports::is_appeal;
use crate::model::subject::{Subject, SubjectKind, UmbraeKind};
use crate::xrpc::compat::{self, STATUS_COLUMNS, STATUS_FROM, StatusRow};
use crate::xrpc::moderation::{Params, query_event_rows};
use crate::xrpc::report::reads::push_reason_class;
use crate::xrpc::report::views::{
    ACTIVITY_COLUMNS, ActivityRow, REPORT_COLUMNS, REPORT_FROM, ReportRow,
};

/// Cases on one page of a list.
pub const PAGE: usize = 25;
/// The most non-closed reports one list reads.
pub const MAX_REPORTS: i64 = 5000;
/// The excerpt's length, in characters.
pub const EXCERPT_CHARS: usize = 200;
/// The media a summary carries: every picture of a full gallery.
pub const MEDIA_SHOWN: usize = 20;
/// The story's lines (events and activities), after the reported line.
pub const STORY_LINES: usize = 5;

/// What kind of case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaseKind {
    /// One subject's reports.
    Reports,
    /// One appeal report.
    Appeal,
}

/// A case's identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CaseKey {
    /// The labeler whose case space it is in.
    pub labeler_id: i64,
    /// Its kind.
    pub kind: CaseKind,
    /// The subject ([`Subject::to_param`]).
    pub subject: String,
    /// A message's convo id, when it has one.
    pub convo: Option<String>,
    /// The appeal report, for an appeal case.
    pub appeal_report: Option<i64>,
}

impl CaseKey {
    /// The key as a link or form value (`after=`, `skip=`): `a:<id>` for an
    /// appeal, else `r:<subject>` with ` <convo>` after it for a message
    /// with a convo id. The labeler is the session's.
    pub fn to_param(&self) -> String {
        if self.kind == CaseKind::Appeal
            && let Some(id) = self.appeal_report
        {
            return format!("a:{id}");
        }
        match &self.convo {
            Some(c) => format!("r:{} {c}", self.subject),
            None => format!("r:{}", self.subject),
        }
    }

    /// The key [`CaseKey::to_param`] wrote, in labeler `labeler_id`'s case
    /// space; `None` for anything else. An appeal's subject is filled in
    /// when its case is found.
    pub fn parse(labeler_id: i64, s: &str) -> Option<Self> {
        if let Some(id) = s.strip_prefix("a:") {
            return Some(Self {
                labeler_id,
                kind: CaseKind::Appeal,
                subject: String::new(),
                convo: None,
                appeal_report: Some(id.parse().ok()?),
            });
        }
        let rest = s.strip_prefix("r:")?;
        let (subject, convo) = match rest.split_once(' ') {
            Some((s, c)) if !c.is_empty() => (s, Some(c.to_owned())),
            Some((s, _)) => (s, None),
            None => (rest, None),
        };
        if subject.is_empty() {
            return None;
        }
        Some(Self {
            labeler_id,
            kind: CaseKind::Reports,
            subject: subject.to_owned(),
            convo,
            appeal_report: None,
        })
    }

    /// Whether `other` names the same case (an appeal by its report id)
    /// among those one viewer lists. The labeler row is not compared: a
    /// key from a link carries the session's labeler, while the case may
    /// be on its Umbrae layer's row, and a subject is on one of the two.
    fn same(&self, other: &Self) -> bool {
        match (self.kind, other.kind) {
            (CaseKind::Appeal, CaseKind::Appeal) => self.appeal_report == other.appeal_report,
            (CaseKind::Reports, CaseKind::Reports) => {
                self.subject == other.subject && self.convo == other.convo
            }
            (CaseKind::Appeal, CaseKind::Reports) | (CaseKind::Reports, CaseKind::Appeal) => false,
        }
    }
}

/// A list's tab.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CaseTab {
    /// Every case.
    #[default]
    All,
    /// Cases with a report claimed by the member.
    Mine,
    /// Cases with an escalated report.
    Escalated,
    /// Appeal cases only.
    Appeals,
}

impl CaseTab {
    /// The tab a link names (`all`, `mine`, `escalated`, `appeals`); any
    /// other value is [`CaseTab::All`].
    pub fn parse(s: &str) -> Self {
        match s {
            "mine" => Self::Mine,
            "escalated" => Self::Escalated,
            "appeals" => Self::Appeals,
            _ => Self::All,
        }
    }

    /// Its name in a link.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Mine => "mine",
            Self::Escalated => "escalated",
            Self::Appeals => "appeals",
        }
    }
}

/// What a list shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaseFilter {
    /// One queue (`-1`: unmatched), or every queue the member sees.
    pub queue: Option<i32>,
    /// The tab.
    pub tab: CaseTab,
    /// The case the list starts after ([`CaseKey::to_param`]); a key no
    /// longer listed (the case was just closed) starts from the top.
    pub after: Option<String>,
    /// Cases to leave out (skipped), as keys.
    pub skip: Vec<String>,
    /// Cases per page (0: [`PAGE`]).
    pub limit: usize,
}

/// One image or video of a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRef {
    /// cairn's public or kryphocron media path.
    pub src: String,
    /// The alt text, or empty.
    pub alt: String,
    /// A video (else an image).
    pub video: bool,
    /// Shown veiled until revealed: always true here.
    pub veiled: bool,
}

/// A case for rows, cards and thumbnails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseSummary {
    /// Its key.
    pub key: CaseKey,
    /// Its layer's name, where the labeler has more than one
    /// ([`super::layer::mark`]); else empty.
    pub layer: &'static str,
    /// The report actions post to: the highest priority, then the oldest.
    pub anchor_report: i64,
    /// The account's DID.
    pub account_did: String,
    /// Name and avatar from the stored profile.
    pub author: Author,
    /// The first [`EXCERPT_CHARS`] characters of the post's text; what shows
    /// in its place for a post the member may not read
    /// ([`preview::Viewing::closed`]); else empty.
    pub excerpt: String,
    /// The most common reason, short ("spam").
    pub top_reason: String,
    /// Every reason token with its count, most common first.
    pub reasons: Vec<(String, u32)>,
    /// Its reports.
    pub report_count: u32,
    /// Their distinct reporters.
    pub reporter_count: u32,
    /// The account's active strikes.
    pub strikes_active: i64,
    /// Its strikes in all.
    pub strikes_total: i64,
    /// The subject's review state, or empty without a status row.
    pub review_state: String,
    /// Tagged `no-action`, on the subject or its account.
    pub no_action: bool,
    /// Taken down.
    pub takendown: bool,
    /// Muted now.
    pub muted: bool,
    /// The highest priority score of its reports.
    pub priority_score: Option<i32>,
    /// A report is past its priority target.
    pub overdue: bool,
    /// Who holds a claim on one of its reports.
    pub claimed_by: Option<String>,
    /// Other members viewing one of its reports now.
    pub viewers: Vec<String>,
    /// The oldest report's time.
    pub oldest_at: DateTime<Utc>,
    /// The first [`MEDIA_SHOWN`] images and videos, veiled.
    pub media: Vec<MediaRef>,
    /// The post the excerpt and media are from (`content`); none when the
    /// excerpt is a note.
    pub post: Option<String>,
    /// Restricted media (never sent before reveal): always false here.
    pub restricted: bool,
}

impl CaseSummary {
    /// The post a row that draws only the excerpt opens ([`drawn`]).
    #[must_use]
    pub fn text_post(&self) -> Option<String> {
        drawn(self.post.as_deref(), &self.excerpt, &[])
    }
}

/// The post `post` when a row draws some of its `text` or `media`, for the
/// openings log ([`crate::model::openings::show`]); a caller leaves out what
/// its row does not draw.
#[must_use]
pub fn drawn(post: Option<&str>, text: &str, media: &[MediaRef]) -> Option<String> {
    post.filter(|_| !text.is_empty() || !media.is_empty())
        .map(str::to_owned)
}

/// One report of a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseReport {
    /// The report id.
    pub id: i64,
    /// The reason token.
    pub reason: String,
    /// The reporter.
    pub reporter: String,
    /// The reporter's comment, or empty.
    pub comment: String,
    /// The moment of the video a report points at.
    pub moment: Option<super::moment::Moment>,
    /// When reported.
    pub created_at: DateTime<Utc>,
    /// Its status.
    pub status: String,
    /// Its queue, as the Reports screen names it.
    pub queue: String,
    /// Its permanent assignee.
    pub claimed_by: Option<String>,
}

/// Where a post sits in its thread, from what cairn holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRef {
    /// The post it replies to.
    pub parent: String,
    /// The posts above it the Post card shows, oldest first.
    pub ancestors: Vec<String>,
}

/// A full case: one screen's worth.
#[derive(Debug, Clone)]
pub struct Case {
    /// Its summary.
    pub summary: CaseSummary,
    /// The event of the report actions post to: a kryphocron or Umbrae
    /// post's thread is the one it opened.
    pub anchor_event: i64,
    /// Its reports, oldest first.
    pub reports: Vec<CaseReport>,
    /// The selected labeler's labels in force on the subject.
    pub labels_in_force: Vec<String>,
    /// The Post card (a record), with the version the anchor report names.
    pub post: Option<Preview>,
    /// The reported line, then the newest events and activities.
    pub story: Vec<StoryLine>,
    /// The thread above the post, when it replies.
    pub thread: Option<ThreadRef>,
    /// The action panel, gathered once.
    pub panel: ActionPanel,
}

/// A page of a list.
#[derive(Debug, Clone)]
pub struct CaseQueue {
    /// What it shows.
    pub filter: CaseFilter,
    /// This page's cases.
    pub cases: Vec<CaseSummary>,
    /// Cases left in the list (skipped ones not counted).
    pub remaining: u32,
    /// Reports the member closed today in the list's queues.
    pub done_today_by_me: u32,
    /// The next page's `after`, when more follow.
    pub next_cursor: Option<String>,
}

/// Who is looking: the member, their grants and the selected labeler.
#[derive(Debug, Clone, Copy)]
pub struct Viewer<'a> {
    /// The member's DID.
    pub did: &'a str,
    /// Their grants on the labeler.
    pub role: Grants,
    /// The selected labeler.
    pub labeler_id: i64,
    /// Its Umbrae layer's row, read beside it ([`Session::umbrae`]).
    pub umbrae: Option<i64>,
    /// One layer of the labeler's own rows ([`Session::kryphocron`]).
    pub kryphocron: Option<bool>,
}

impl<'a> From<&'a Session> for Viewer<'a> {
    fn from(s: &'a Session) -> Self {
        Self {
            did: &s.did,
            role: s.role,
            labeler_id: s.labeler_id,
            umbrae: s.umbrae,
            kryphocron: s.kryphocron,
        }
    }
}

impl Viewer<'_> {
    /// The labeler rows the viewer's lists read.
    fn row_ids(&self) -> Vec<i64> {
        std::iter::once(self.labeler_id)
            .chain(self.umbrae)
            .collect()
    }

    /// The rows the viewer's lists read.
    fn rows(&self) -> crate::model::subject::sql::Rows {
        crate::model::subject::sql::Rows {
            labelers: self.row_ids(),
            kryphocron: self.kryphocron,
        }
    }
}

/// One case's reports, before its summary is built.
#[derive(Debug, Clone)]
struct Group {
    key: CaseKey,
    subject: Subject,
    reports: Vec<ReportRow>,
}

/// The order of a case in a list ([`Rank::cmp`] puts the first first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rank {
    /// A report is past its priority target.
    pub overdue: bool,
    /// The highest priority score.
    pub priority: Option<i32>,
    /// The oldest report.
    pub oldest: DateTime<Utc>,
    /// The key, last.
    pub tie: String,
}

impl Ord for Rank {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .overdue
            .cmp(&self.overdue)
            .then_with(|| other.priority.cmp(&self.priority))
            .then_with(|| self.oldest.cmp(&other.oldest))
            .then_with(|| self.tie.cmp(&other.tie))
    }
}

impl PartialOrd for Rank {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Whether report `r` is past its priority target at `now`.
pub fn overdue(r: &ReportRow, now: DateTime<Utc>) -> bool {
    r.priority_target_minutes
        .is_some_and(|m| r.created_at + Duration::minutes(i64::from(m)) < now)
}

impl Group {
    fn rank(&self, now: DateTime<Utc>) -> Rank {
        Rank {
            overdue: self.reports.iter().any(|r| overdue(r, now)),
            priority: self.reports.iter().filter_map(|r| r.priority_score).max(),
            oldest: self.oldest(),
            tie: self.key.to_param(),
        }
    }

    fn oldest(&self) -> DateTime<Utc> {
        self.reports
            .iter()
            .map(|r| r.created_at)
            .min()
            .unwrap_or_default()
    }

    /// The highest priority, then the oldest, then the lowest id.
    fn anchor(&self) -> Option<&ReportRow> {
        self.reports.iter().min_by(|a, b| {
            b.priority_score
                .cmp(&a.priority_score)
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        })
    }
}

/// The non-closed, unmuted reports `v` may see in its labeler's case space
/// for `filter` (and, with `did`, that account's only), oldest first; with
/// `closed_today`, the unmuted ones closed today (the database clock's day)
/// instead. No rows for a labeler `v` does not see.
///
/// # Errors
///
/// A hidden queue chosen (`400 QueueNotFound`) or a database error.
async fn visible_reports(
    pool: &PgPool,
    v: Viewer<'_>,
    queue: Option<i32>,
    tab: CaseTab,
    did: Option<&str>,
    closed_today: bool,
) -> Result<Vec<ReportRow>, Error> {
    let mut conn = pool.acquire().await?;
    if !umbrae_gate::sees(&mut conn, v.did, v.labeler_id).await? {
        return Ok(Vec::new());
    }
    let access = QueueAccess::for_caller(pool, v.did, v.role).await?;
    if let Some(q) = queue
        && !access.can_access(q)
    {
        return Err(queue_not_found().into());
    }
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new(format!("SELECT {REPORT_COLUMNS} FROM {REPORT_FROM} WHERE "));
    v.rows().push_where(&mut qb, "r");
    if closed_today {
        qb.push(" AND r.status = 'closed' AND r.closed_at >= date_trunc('day', clock_timestamp())");
    } else {
        qb.push(" AND r.status <> 'closed'");
    }
    qb.push(" AND NOT r.is_muted AND r.queue_id <> ALL(")
        .push_bind(access.hidden().to_vec())
        .push(")");
    if let Some(q) = queue {
        qb.push(" AND r.queue_id = ").push_bind(q);
    }
    if let Some(d) = did {
        qb.push(" AND r.did = ").push_bind(d.to_owned());
    }
    match tab {
        CaseTab::All => {}
        CaseTab::Mine => {
            qb.push(" AND r.assigned_to = ").push_bind(v.did.to_owned());
        }
        CaseTab::Escalated => {
            qb.push(" AND r.status = 'escalated'");
        }
        CaseTab::Appeals => push_reason_class(&mut qb, "r", true),
    }
    qb.push(" ORDER BY r.created_at, r.id LIMIT ")
        .push_bind(MAX_REPORTS);
    let rows: Vec<ReportRow> = qb.build_query_as().fetch_all(&mut *conn).await?;
    // The same rule as the SQL, kept here too: nothing hidden is grouped.
    Ok(rows
        .into_iter()
        .filter(|r| access.can_access(r.queue_id))
        .collect())
}

/// `rows` as cases, each on its report's labeler row, in the order they
/// first appear: a subject's non-appeal reports together, each appeal on
/// its own.
fn group(rows: Vec<ReportRow>) -> Vec<Group> {
    let mut out: Vec<Group> = Vec::new();
    let mut at: HashMap<CaseKey, usize> = HashMap::new();
    for r in rows {
        let subject = r.key.to_subject();
        let appeal = is_appeal(&r.report_type);
        let key = CaseKey {
            labeler_id: r.labeler_id,
            kind: if appeal {
                CaseKind::Appeal
            } else {
                CaseKind::Reports
            },
            subject: subject.to_param(),
            convo: subject.convo_param().map(str::to_owned),
            appeal_report: appeal.then_some(r.id),
        };
        match at.get(&key) {
            Some(&i) => out[i].reports.push(r),
            None => {
                at.insert(key.clone(), out.len());
                out.push(Group {
                    key,
                    subject,
                    reports: vec![r],
                });
            }
        }
    }
    out
}

/// What a story calls the subject.
pub(crate) fn what(subject: &Subject) -> &'static str {
    match subject.kind() {
        SubjectKind::Account => "the account",
        SubjectKind::Record(r) => {
            if r.collection() == "app.bsky.feed.post" || subject.is_kryphocron_post() {
                "the post"
            } else {
                "the record"
            }
        }
        SubjectKind::Message { .. } => "the message",
        SubjectKind::Convo { .. } => "the conversation",
        SubjectKind::Umbrae(h) => match h.kind() {
            Some(crate::model::subject::UmbraeKind::Repost) => "the Umbrae repost",
            Some(crate::model::subject::UmbraeKind::Post) | None => "the Umbrae post",
        },
    }
}

fn excerpt_of(card: &preview::PostCard) -> String {
    if card.refused {
        return preview::REFUSED.to_owned();
    }
    if card.repost {
        return "A repost of an Umbrae post.".to_owned();
    }
    let text: String = card.text.iter().map(|s| s.text.as_str()).collect();
    let text = match &card.app {
        Some(a) if !a.title.is_empty() => a.title.as_str(),
        _ => text.trim(),
    };
    if text.chars().count() <= EXCERPT_CHARS {
        return text.to_owned();
    }
    let cut: String = text.chars().take(EXCERPT_CHARS).collect();
    format!("{cut}…")
}

/// What [`content`] answers: the author, the excerpt, the media and the post
/// they came from.
pub(crate) type Content = (Author, String, Vec<MediaRef>, Option<String>);

fn media_of(card: &preview::PostCard) -> Vec<MediaRef> {
    card.images
        .iter()
        .map(|m| (m, false))
        .chain(card.video.iter().map(|m| (m, true)))
        .take(MEDIA_SHOWN)
        .map(|(m, video)| MediaRef {
            src: m.src.clone(),
            alt: m.alt.clone(),
            video,
            veiled: true,
        })
        .collect()
}

/// The author, excerpt and media of `subject`, from stored rows only, and the
/// post the last two came from: none when the excerpt is a note (a closed,
/// uncaptured or unreadable post). It logs nothing: the screen that draws them
/// does.
pub(crate) async fn content(
    conn: &mut PgConnection,
    subject: &Subject,
    viewing: Viewing<'_>,
) -> Result<Content, sqlx::Error> {
    let of = |t: &preview::ThreadPost, uri: &str| {
        t.post
            .as_ref()
            .filter(|c| c.draws())
            .map(|_| uri.to_owned())
    };
    let did = subject.did();
    match subject.kind() {
        SubjectKind::Record(r) => {
            let uri = format!("at://{did}/{}", r.path());
            let t = preview::compact(conn, &uri, viewing).await?;
            if !t.closed.is_empty() {
                return Ok((t.author, t.closed.to_owned(), Vec::new(), None));
            }
            let post = of(&t, &uri);
            let (excerpt, media) = t
                .post
                .as_ref()
                .map(|c| (excerpt_of(c), media_of(c)))
                .unwrap_or_default();
            Ok((t.author, excerpt, media, post))
        }
        // An Umbrae post's own; an Umbrae repost's post's, under the
        // reposter's card. The subject's DID is the `<author>` segment.
        SubjectKind::Umbrae(h) => {
            let mut uri = h.as_bind().to_owned();
            let mut t = preview::compact_by(conn, &uri, did, viewing).await?;
            if t.closed.is_empty()
                && h.kind() == Some(UmbraeKind::Repost)
                && let Some(post) = preview::reposted_post(conn, h.as_bind()).await?
            {
                let of = preview::compact(conn, &post, viewing).await?;
                (t.post, t.closed) = (of.post, of.closed);
                uri = post;
            }
            if !t.closed.is_empty() {
                return Ok((t.author, t.closed.to_owned(), Vec::new(), None));
            }
            let post = of(&t, &uri);
            let (excerpt, media) = t.post.as_ref().map_or_else(
                || (preview::NO_COPY.to_owned(), Vec::new()),
                |c| (excerpt_of(c), media_of(c)),
            );
            Ok((t.author, excerpt, media, post))
        }
        // The account's card only, as the Post card shows for these.
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => {
            let uri = format!("at://{did}/{}", preview::PROFILE_PATH);
            let t = preview::compact(conn, &uri, viewing).await?;
            Ok((t.author, String::new(), Vec::new(), None))
        }
    }
}

/// The status rows of `subjects` on labeler rows `labelers` (a labeler's
/// and its Umbrae layer's: a subject is on one of the two), by subject
/// param, in one read.
async fn statuses(
    pool: &PgPool,
    labelers: &[i64],
    subjects: &[&Subject],
) -> Result<HashMap<String, StatusRow>, sqlx::Error> {
    let mut dids = Vec::with_capacity(subjects.len());
    let mut paths = Vec::with_capacity(subjects.len());
    let mut convos = Vec::with_capacity(subjects.len());
    let mut by_key = HashMap::new();
    for s in subjects {
        let k = s.status_key();
        let [d, p, c] = k.columns();
        dids.push(d.to_owned());
        paths.push(p.to_owned());
        convos.push(c.to_owned());
        by_key.insert(k, s.to_param());
    }
    let rows: Vec<StatusRow> = sqlx::query_as(&format!(
        "SELECT {STATUS_COLUMNS} FROM {STATUS_FROM}
         JOIN unnest($2::text[], $3::text[], $4::text[]) AS k(did, record_path, convo_id)
           ON s.did = k.did AND s.record_path = k.record_path AND s.convo_id = k.convo_id
         WHERE s.labeler_id = ANY($1)"
    ))
    .bind(labelers)
    .bind(dids)
    .bind(paths)
    .bind(convos)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| by_key.get(&r.key).cloned().map(|p| (p, r)))
        .collect())
}

/// The other members' active temporary claims on `ids` (the database
/// clock), by report id.
async fn viewers_of(
    pool: &PgPool,
    labelers: &[i64],
    ids: &[i64],
    me: &str,
) -> Result<HashMap<i64, Vec<String>>, sqlx::Error> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT DISTINCT report_id, did FROM moderator_assignment
         WHERE report_id = ANY($1) AND did <> $2 AND labeler_id = ANY($3)
           AND end_at IS NOT NULL AND end_at > clock_timestamp()
         ORDER BY report_id, did",
    )
    .bind(ids)
    .bind(me)
    .bind(labelers)
    .fetch_all(pool)
    .await?;
    let mut out: HashMap<i64, Vec<String>> = HashMap::new();
    for (id, did) in rows {
        out.entry(id).or_default().push(did);
    }
    Ok(out)
}

/// The reasons of `reports` with their counts, most common first.
fn reasons(reports: &[ReportRow]) -> Vec<(String, u32)> {
    let mut counts: Vec<(String, u32)> = Vec::new();
    for r in reports {
        match counts.iter_mut().find(|(t, _)| *t == r.report_type) {
            Some((_, n)) => *n += 1,
            None => counts.push((r.report_type.clone(), 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    counts
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The summaries of `groups` for `v`, judged at `now`.
async fn summarize(
    pool: &PgPool,
    v: Viewer<'_>,
    groups: &[Group],
    now: DateTime<Utc>,
) -> Result<Vec<CaseSummary>, Error> {
    let subjects: Vec<&Subject> = groups.iter().map(|g| &g.subject).collect();
    let rows = v.row_ids();
    let status = statuses(pool, &rows, &subjects).await?;
    let marked = crate::model::no_action::marked(pool, &rows, &subjects).await?;
    let ids: Vec<i64> = groups
        .iter()
        .flat_map(|g| g.reports.iter().map(|r| r.id))
        .collect();
    let viewing_of = viewers_of(pool, &rows, &ids, v.did).await?;
    let mut conn = pool.acquire().await?;
    let viewing = Viewing::of(&mut conn, v.did).await?;
    let mut out = Vec::with_capacity(groups.len());
    for (g, no_action) in groups.iter().zip(marked) {
        let Some(anchor) = g.anchor() else {
            continue;
        };
        let (author, excerpt, media, post) = content(&mut conn, &g.subject, viewing).await?;
        let reasons = reasons(&g.reports);
        let reporters: HashSet<&str> = g.reports.iter().map(|r| r.reporter_did.as_str()).collect();
        let st = status.get(&g.key.subject);
        let mut viewers: Vec<String> = g
            .reports
            .iter()
            .flat_map(|r| viewing_of.get(&r.id).cloned().unwrap_or_default())
            .collect();
        viewers.sort();
        viewers.dedup();
        let rank = g.rank(now);
        out.push(CaseSummary {
            key: g.key.clone(),
            layer: super::layer::mark(&g.subject),
            anchor_report: anchor.id,
            account_did: g.subject.did().to_owned(),
            author,
            excerpt,
            top_reason: reasons
                .first()
                .map(|(t, _)| story::short_reason(t))
                .unwrap_or_default(),
            reasons,
            report_count: count(g.reports.len()),
            reporter_count: count(reporters.len()),
            strikes_active: st.and_then(|s| s.active_strike_count).unwrap_or(0),
            strikes_total: st.and_then(|s| s.total_strike_count).unwrap_or(0),
            review_state: st.map(|s| s.review_state.clone()).unwrap_or_default(),
            no_action,
            takendown: st.is_some_and(|s| s.takendown),
            muted: st.is_some_and(|s| s.mute_until.is_some_and(|t| t > now)),
            priority_score: rank.priority,
            overdue: rank.overdue,
            claimed_by: std::iter::once(anchor)
                .chain(g.reports.iter())
                .find_map(|r| r.assigned_to.clone()),
            viewers,
            oldest_at: rank.oldest,
            media,
            post,
            restricted: false,
        });
    }
    Ok(out)
}

/// The reports `v` closed today (the database clock's day) in the list's
/// queues: those it sees, or `queue`.
async fn done_today(pool: &PgPool, v: Viewer<'_>, queue: Option<i32>) -> Result<u32, Error> {
    let access = QueueAccess::for_caller(pool, v.did, v.role).await?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT count(DISTINCT a.report_id) FROM report_activity a
         JOIN report r ON r.id = a.report_id
         WHERE a.activity_type = 'closeActivity'
           AND a.created_at >= date_trunc('day', clock_timestamp())
           AND ",
    );
    v.rows().push_where(&mut qb, "r");
    qb.push(" AND a.created_by = ")
        .push_bind(v.did.to_owned())
        .push(" AND r.queue_id <> ALL(")
        .push_bind(access.hidden().to_vec())
        .push(")");
    if let Some(q) = queue {
        qb.push(" AND r.queue_id = ").push_bind(q);
    }
    let n: i64 = qb.build_query_scalar().fetch_one(pool).await?;
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// The ordered cases `v` sees for `queue` and `tab` (with `did`, that
/// account's only), judged at `now`.
async fn ordered(
    pool: &PgPool,
    v: Viewer<'_>,
    queue: Option<i32>,
    tab: CaseTab,
    did: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Vec<Group>, Error> {
    let rows = visible_reports(pool, v, queue, tab, did, false).await?;
    let mut groups = group(rows);
    groups.sort_by_cached_key(|g| g.rank(now));
    Ok(groups)
}

/// The cases `v` sees whose reports were closed today (the database
/// clock's day), in `queue` or every queue it sees: the most recently
/// closed first, at most `limit` summarized, with how many there are in
/// all. A case here may also be open (a report of its subject still is):
/// these are the closed reports' cases.
///
/// # Errors
///
/// A hidden queue chosen (`400 QueueNotFound`) or a database error.
pub async fn closed_today(
    pool: &PgPool,
    v: Viewer<'_>,
    queue: Option<i32>,
    limit: usize,
) -> Result<(Vec<CaseSummary>, u32), Error> {
    let now = compat::db_now(pool).await?;
    let rows = visible_reports(pool, v, queue, CaseTab::All, None, true).await?;
    let mut groups = group(rows);
    let closed = |g: &Group| g.reports.iter().filter_map(|r| r.closed_at).max();
    groups.sort_by(|a, b| {
        closed(b)
            .cmp(&closed(a))
            .then_with(|| a.key.to_param().cmp(&b.key.to_param()))
    });
    let total = count(groups.len());
    groups.truncate(limit);
    Ok((summarize(pool, v, &groups, now).await?, total))
}

impl CaseQueue {
    /// A page of the cases `v` sees for `filter`.
    ///
    /// # Errors
    ///
    /// A hidden queue chosen (`400 QueueNotFound`) or a database error.
    pub async fn gather(pool: &PgPool, v: Viewer<'_>, filter: CaseFilter) -> Result<Self, Error> {
        let now = compat::db_now(pool).await?;
        let skip: Vec<CaseKey> = filter
            .skip
            .iter()
            .filter_map(|s| CaseKey::parse(v.labeler_id, s))
            .collect();
        let groups: Vec<Group> = ordered(pool, v, filter.queue, filter.tab, None, now)
            .await?
            .into_iter()
            .filter(|g| !skip.iter().any(|k| k.same(&g.key)))
            .collect();
        let start = filter
            .after
            .as_deref()
            .and_then(|a| CaseKey::parse(v.labeler_id, a))
            .and_then(|a| groups.iter().position(|g| a.same(&g.key)))
            .map_or(0, |i| i + 1);
        let limit = if filter.limit == 0 {
            PAGE
        } else {
            filter.limit
        };
        let end = groups.len().min(start + limit);
        let page = groups.get(start..end).unwrap_or_default();
        let next_cursor = (end < groups.len())
            .then(|| page.last().map(|g| g.key.to_param()))
            .flatten();
        let cases = summarize(pool, v, page, now).await?;
        let done_today_by_me = done_today(pool, v, filter.queue).await?;
        Ok(Self {
            remaining: count(groups.len()),
            filter,
            cases,
            done_today_by_me,
            next_cursor,
        })
    }
}

/// What a list knows of a case before it is built: enough to count it and
/// sort it into the home screen's lanes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseFacts {
    /// Its key.
    pub key: CaseKey,
    /// A report is past its priority target.
    pub overdue: bool,
    /// A report is escalated.
    pub escalated: bool,
    /// A report is claimed by the member.
    pub mine: bool,
    /// The queues its reports are in, each once, lowest first.
    pub queues: Vec<i32>,
}

/// Every case a member sees on a labeler, in list order, read once: the
/// facts of each, and the summaries of the ones picked
/// ([`CaseIndex::summaries`]).
#[derive(Debug, Clone)]
pub struct CaseIndex {
    groups: Vec<Group>,
    facts: Vec<CaseFacts>,
    now: DateTime<Utc>,
}

impl CaseIndex {
    /// The cases `v` sees, every queue's.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn gather(pool: &PgPool, v: Viewer<'_>) -> Result<Self, Error> {
        let now = compat::db_now(pool).await?;
        let groups = ordered(pool, v, None, CaseTab::All, None, now).await?;
        let facts = groups
            .iter()
            .map(|g| {
                let mut queues: Vec<i32> = g.reports.iter().map(|r| r.queue_id).collect();
                queues.sort_unstable();
                queues.dedup();
                CaseFacts {
                    key: g.key.clone(),
                    overdue: g.reports.iter().any(|r| overdue(r, now)),
                    escalated: g.reports.iter().any(|r| r.status == "escalated"),
                    mine: g
                        .reports
                        .iter()
                        .any(|r| r.assigned_to.as_deref() == Some(v.did)),
                    queues,
                }
            })
            .collect();
        Ok(Self { groups, facts, now })
    }

    /// Each case's facts, in list order.
    #[must_use]
    pub fn facts(&self) -> &[CaseFacts] {
        &self.facts
    }

    /// Whether the case at `i` (an index into [`Self::facts`]) has a report
    /// claimed by anyone; false past the end.
    #[must_use]
    pub fn claimed(&self, i: usize) -> bool {
        self.groups
            .get(i)
            .is_some_and(|g| g.reports.iter().any(|r| r.assigned_to.is_some()))
    }

    /// The summaries of the cases at `which` (indexes into
    /// [`Self::facts`]), in that order; an index past the end is left out.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn summaries(
        &self,
        pool: &PgPool,
        v: Viewer<'_>,
        which: &[usize],
    ) -> Result<Vec<CaseSummary>, Error> {
        let picked: Vec<Group> = which
            .iter()
            .filter_map(|&i| self.groups.get(i).cloned())
            .collect();
        summarize(pool, v, &picked, self.now).await
    }
}

/// Log that the rows of a list draw the content of `posts` for `s`
/// ([`CaseSummary::text_post`], [`drawn`]).
///
/// # Errors
///
/// A database error: the list must not be shown.
pub async fn log_rows(pool: &PgPool, s: &Session, posts: Vec<String>) -> Result<(), Error> {
    let mut conn = pool.acquire().await?;
    Ok(openings::show(&mut conn, &s.did, How::List, None, posts).await?)
}

impl Case {
    /// Log that a screen draws this case's post for `s`: the post, its
    /// reported version and the one it reposts, and with `above` the posts
    /// above it. [`Case::load`] logs nothing, as many of its callers draw
    /// nothing; each screen that draws the case asks for this once it is
    /// chosen.
    ///
    /// # Errors
    ///
    /// A database error: the case must not be shown.
    pub async fn log(&self, pool: &PgPool, s: &Session, above: bool) -> Result<(), Error> {
        let Some(p) = &self.post else {
            return Ok(());
        };
        let mut posts = p.posts();
        posts.extend(p.reposted_posts());
        if above {
            posts.extend(p.above_posts());
        }
        let mut conn = pool.acquire().await?;
        let viewed = Some(self.anchor_event);
        Ok(openings::show(&mut conn, &s.did, How::Case, viewed, posts).await?)
    }

    /// The case `key` names, for the session's member: `None` when it is
    /// not one they could see (another labeler's, closed, hidden by strict
    /// access, or on a labeler they don't see).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn load(
        pool: &PgPool,
        cfg: &PanelConfig,
        s: &Session,
        key: &CaseKey,
    ) -> Result<Option<Self>, Error> {
        // A case is opened whatever layer the list is narrowed to.
        let v = Viewer {
            kryphocron: None,
            ..Viewer::from(s)
        };
        if !v.row_ids().contains(&key.labeler_id) {
            return Ok(None);
        }
        let now = compat::db_now(pool).await?;
        // An appeal's account is its report's; a reports case's its subject's.
        let did = match key.kind {
            CaseKind::Appeal => {
                let Some(id) = key.appeal_report else {
                    return Ok(None);
                };
                let d: Option<String> = sqlx::query_scalar(
                    "SELECT did FROM report WHERE id = $1 AND labeler_id = ANY($2)",
                )
                .bind(id)
                .bind(v.row_ids())
                .fetch_optional(pool)
                .await?;
                match d {
                    Some(d) => d,
                    None => return Ok(None),
                }
            }
            CaseKind::Reports => super::nav::account_of(&key.subject),
        };
        let groups = ordered(pool, v, None, CaseTab::All, Some(&did), now).await?;
        let Some(g) = groups.into_iter().find(|g| key.same(&g.key)) else {
            return Ok(None);
        };
        let Some(summary) = summarize(pool, v, std::slice::from_ref(&g), now)
            .await?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        let mut qids: Vec<i32> = g
            .reports
            .iter()
            .map(|r| r.queue_id)
            .filter(|q| *q > 0)
            .collect();
        qids.sort_unstable();
        qids.dedup();
        let names = queue_names(pool, &qids).await?;
        let events: Vec<i64> = g.reports.iter().map(|r| r.event_id).collect();
        let mut moments = {
            let mut conn = pool.acquire().await?;
            super::moment::of_events(&mut conn, &events).await?
        };
        let reports = g
            .reports
            .iter()
            .map(|r| CaseReport {
                id: r.id,
                reason: r.report_type.clone(),
                reporter: r.reporter_did.clone(),
                comment: r.comment.clone().unwrap_or_default(),
                moment: moments.remove(&r.event_id),
                created_at: r.created_at,
                status: r.status.clone(),
                queue: queue_label(&names, r.queue_id),
                claimed_by: r.assigned_to.clone(),
            })
            .collect();
        // The panel is the one of the layer that carries the subject's work.
        let seated = super::layer::for_subject(pool, s, &g.subject).await?;
        let panel = ActionPanel::gather(pool, cfg, &seated, &g.subject).await?;
        let mut conn = pool.acquire().await?;
        let viewing = Viewing::of(&mut conn, v.did).await?;
        let event_id = g
            .reports
            .iter()
            .find(|r| r.id == summary.anchor_report)
            .map_or(0, |r| r.event_id);
        let post = if matches!(
            g.subject.kind(),
            SubjectKind::Record(_) | SubjectKind::Umbrae(_)
        ) {
            let reported: Option<Option<String>> =
                sqlx::query_scalar("SELECT reported_cid FROM report_snapshot WHERE event_id = $1")
                    .bind(event_id)
                    .fetch_optional(&mut *conn)
                    .await?;
            let view = super::subject::SubjectView::default();
            let reported = reported.flatten();
            let reported = preview::Reported {
                event: event_id,
                cid: reported.as_deref(),
            };
            let mut p =
                preview::gather(&mut conn, &g.subject, &view, Some(reported), viewing).await?;
            p.labels.clone_from(&panel.negations);
            Some(p)
        } else {
            None
        };
        let thread = post.as_ref().and_then(|p| {
            p.ancestors.last().map(|parent| ThreadRef {
                parent: parent.uri.clone(),
                ancestors: p.ancestors.iter().map(|a| a.uri.clone()).collect(),
            })
        });
        let story = story_of(pool, g.key.labeler_id, &g, &summary, now).await?;
        Ok(Some(Self {
            labels_in_force: panel.negations.clone(),
            anchor_event: event_id,
            summary,
            reports,
            post,
            story,
            thread,
            panel,
        }))
    }
}

/// The case's story: the reported line, then the newest of the subject's
/// events and its reports' activities.
async fn story_of(
    pool: &PgPool,
    labeler_id: i64,
    g: &Group,
    summary: &CaseSummary,
    now: DateTime<Utc>,
) -> Result<Vec<StoryLine>, Error> {
    let n = i64::try_from(STORY_LINES).unwrap_or(5);
    let p = vec![
        ("limit".to_owned(), n.to_string()),
        ("subject".to_owned(), g.subject.to_param()),
    ];
    let (events, _) = query_event_rows(pool, labeler_id, &Params::from_pairs(p)).await?;
    let ids: Vec<i64> = g.reports.iter().map(|r| r.id).collect();
    let activities: Vec<ActivityRow> = sqlx::query_as(&format!(
        "SELECT {ACTIVITY_COLUMNS} FROM report_activity
         WHERE labeler_id = $1 AND report_id = ANY($2)
         ORDER BY created_at DESC, id DESC LIMIT $3"
    ))
    .bind(labeler_id)
    .bind(&ids)
    .bind(n)
    .fetch_all(pool)
    .await?;
    let mut out = vec![StoryLine {
        at: summary.oldest_at,
        text: story::reported_line(
            summary.report_count,
            summary.reasons.first().map_or("", |(t, _)| t.as_str()),
            summary.oldest_at,
            now,
        ),
    }];
    out.extend(story::lines(
        &events,
        &activities,
        what(&g.subject),
        STORY_LINES,
    ));
    Ok(out)
}
