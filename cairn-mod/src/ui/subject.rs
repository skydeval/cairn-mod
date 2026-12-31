//! The subject screen.
//!
//! `GET /ui/subject?subject=<did or at-uri>`, every role. The screen is a
//! set of panels ([`SubjectView`], rendered by `subject_panel.html`) that a
//! report page can embed unchanged:
//!
//! - the status row, the current labels (each marked public or kryphocron by
//!   its labeler), the pending-negation or release note, and
//!   the account's rows at its PDS targets or the label-only note;
//! - for a kryphocron or Umbrae post no report opened
//!   ([`crate::model::opened`]): what the team did and can do, and the words
//!   for a closed post in place of everything read from a stored version, the
//!   same whether or not cairn holds one;
//! - for a record: the history of **what cairn captured**, newest
//!   first, with CID, source, provenance, `observed_at`, the fallback mark
//!   and the `e5_reread_due` note; for a kryphocron post each version
//!   shows its clear fields, marked encoder-asserted (the Post card
//!   above shows it decoded), the gated
//!   fields never reaching the page; the live state (current, changed,
//!   deleted); the reports with their snapshot status in words and
//!   their ticket's status, queue and permanent assignee, linking to the
//!   report detail; the
//!   capture before a takedown and the takedown re-read note;
//! - prism's restore state as the re-index check last read it, its outcome,
//!   the failing-restore line and the re-index notes;
//! - cairn's hosting log for the URI and its DID, "per the relay log",
//!   worded by each row's class, and the purge line;
//! - the event history and, where there is one, the `kryphocron_view` history
//!   of reveals recorded before cairn decoded kryphocron posts on capture.
//!
//! Below the panels, outside the refreshed part, the action panels
//! ([`super::actions`]).
//!
//! **Refresh.** The panel's history section asks
//! `GET /ui/subject/refresh?subject=…` on load and every 5 minutes (htmx):
//! for a subject the member may read, at most once per 5 minutes per subject
//! ([`super::service::RefreshGate`]),
//! it runs a completed read of the subject's sources
//! ([`super::service::UiService::refresh`]), then answers the panel. The
//! compat read endpoints never fetch.
//!
//! Every time shown is as stored (database clock, or a frame's own time
//! where the log says so); "now" is one database clock read per request.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgConnection;

use super::actions::{ActionPanel, ActionPanelTemplate};
use super::preview::Viewing;
use super::screens::{EventLine, event_line};
use super::status::StatusView;
use super::{UiState, no_store, page, render, signed_in};
use crate::config::PublicSource;
use crate::error::Error;
use crate::intake::wording::{Facts, SnapshotStatus, status_text};
use crate::model::labeler::umbrae_gate;
use crate::model::no_action;
use crate::model::opened::{self, Reader};
use crate::model::record::{decode_block, value_to_json};
use crate::model::snapshot::takedown_reread;
use crate::model::subject::{Enforceable, Pred, Subject, SubjectKind, SubjectType, sql};
use crate::outbox;
use crate::outbox::release;
use crate::reindex;
use crate::xrpc::compat::{self, REDACTED_KEY};
use crate::xrpc::moderation::{self, Params};

/// The events the screen lists.
pub const EVENT_LIMIT: i64 = 100;

/// The E5 re-read's limit note when it stopped on `e5_state_at_stop`
/// `not_held`, word for word.
pub const REREAD_NOT_HELD: &str = "prism's index does not hold the record";
/// The note while the author's DID does not resolve, word for word.
pub const DID_UNRESOLVED: &str =
    "the author's DID no longer resolves; the live state shown is the last one cairn learned";
/// The limit note when it stopped on a CID (or no parsed answer), word for
/// word.
pub const REREAD_DISAGREES: &str = "the index still disagrees with the author's PDS";

/// The limit note's line: when the re-read stopped and which limit.
fn stopped_line(at: DateTime<Utc>, state_at_stop: Option<&str>) -> String {
    let limit = match state_at_stop {
        Some("not_held") => REREAD_NOT_HELD,
        _ => REREAD_DISAGREES,
    };
    format!("The E5 re-read stopped at {}: {limit}.", when(at))
}

fn when(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn when_opt(t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(|| "not given".to_owned(), when)
}

/// Parse a form's or link's `subject` (a DID, a record at-URI or a
/// synthetic chat URI) with the live bounds, as an action takes it.
pub fn parse_subject(s: &str) -> Option<Subject> {
    parse_subject_in(s, None)
}

/// [`parse_subject`] with a message's convo id from the form's `convo`
/// field (empty or absent: none).
pub fn parse_subject_in(s: &str, convo: Option<&str>) -> Option<Subject> {
    Subject::parse_live(s, convo.filter(|c| !c.is_empty())).ok()
}

/// The subject screen's `subject` read leniently ([`Subject::parse_stored`]),
/// so a stored subject a live bound would refuse still opens; a message's
/// convo id from `convo`.
pub fn parse_shown(s: &str, convo: Option<&str>) -> Option<Subject> {
    // An Umbrae post opens by its URI (closed when this build cannot parse
    // it, so no action is offered on it).
    if crate::model::subject::is_umbrae_uri(s) {
        return Subject::umbrae_screen(s);
    }
    let parsed = Subject::parse_stored(s).ok()?;
    Some(match (parsed.kind(), convo.filter(|c| !c.is_empty())) {
        (SubjectKind::Message { message_id, .. }, Some(c)) => Subject::from_stored(
            SubjectType::Message,
            parsed.did(),
            "",
            None,
            Some(c),
            Some(message_id),
        ),
        (
            SubjectKind::Account
            | SubjectKind::Record(_)
            | SubjectKind::Message { .. }
            | SubjectKind::Convo { .. }
            | SubjectKind::Umbrae(_),
            _,
        ) => parsed,
    })
}

/// A record subject's URI, or an Umbrae post's (for reads of what cairn
/// stores about it).
pub(crate) fn record_uri(subject: &Subject) -> Option<String> {
    match subject.kind() {
        SubjectKind::Record(r) => Some(format!("at://{}/{}", subject.did(), r.path())),
        SubjectKind::Umbrae(h) => Some(h.as_bind().to_owned()),
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => None,
    }
}

/// One current label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelLine {
    /// The value.
    pub val: String,
    /// `public` or `kryphocron`: its labeler's identity.
    pub labeler: &'static str,
    /// The version it names, or empty.
    pub cid: String,
    /// Its expiry, or empty.
    pub exp: String,
    /// Its labeler and identity: `name · side · DID`.
    pub source: String,
    /// The first label of its labeler and identity (a group heading).
    pub group_start: bool,
}

/// Another labeler with a case on the subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherCase {
    /// Its name.
    pub name: String,
    /// Its link, or empty where the member has no role on it.
    pub href: String,
}

/// One clear field of a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldLine {
    /// The field name.
    pub name: String,
    /// Its value as JSON text.
    pub value: String,
}

/// One stored version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionLine {
    /// The CID.
    pub cid: String,
    /// The source (`prism_index`, `pds`, …).
    pub source: String,
    /// The provenance.
    pub provenance: String,
    /// When cairn observed it.
    pub observed_at: String,
    /// Flagged `e5_fallback`: from the author's PDS and not (yet) in prism's
    /// index (including any `author_pds` version of a `postPrivate` E5 has
    /// not served).
    pub fallback: bool,
    /// The relay it came from, for a relay capture.
    pub relay: String,
    /// Its commit-proof marker, or empty.
    pub proof: String,
    /// A report named it.
    pub reported: bool,
    /// The fields shown: a kryphocron post's clear fields only.
    pub fields: Vec<FieldLine>,
    /// The stored block does not decode.
    pub unreadable: bool,
    /// A public (`app.bsky.*`) version's media, through cairn's public path;
    /// a kryphocron post's show on its Post card.
    pub media: Vec<crate::media::kryphocron::MediaItem>,
    /// The name of its video ([`super::moment::video_key`]), or empty when it
    /// has none or more than one.
    pub video: String,
}

/// The media of a stored public version: every blob ref, served from
/// `/ui/media/public/<did>/<cid>`. Empty for any other collection.
pub fn public_media(
    collection: &str,
    did: &str,
    block: &[u8],
) -> Vec<crate::media::kryphocron::MediaItem> {
    if !collection.starts_with("app.bsky.") {
        return Vec::new();
    }
    let Ok(value) = decode_block(block) else {
        return Vec::new();
    };
    crate::model::record::blob_refs(&value)
        .into_iter()
        .map(|(cid, d)| crate::media::kryphocron::MediaItem {
            src: crate::media::gate::public_path(did, &cid),
            cid: cid.canonical(),
            kind: crate::media::kryphocron::kind_of(&d),
            place: "",
            coverage: "",
            facts: String::new(),
        })
        .collect()
}

/// One report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportLine {
    /// The event id.
    pub id: i64,
    /// When.
    pub at: String,
    /// Who.
    pub by: String,
    /// The reason token.
    pub reason: String,
    /// The reported CID, or empty.
    pub cid: String,
    /// The snapshot status (`matched`, …), or empty (an account report).
    pub status: String,
    /// The words for a non-`matched` status.
    pub words: String,
    /// The record has changed since the reported version.
    pub changed: bool,
    /// The relay log's evidence after the report (a `not_found` row).
    pub relay: Vec<String>,
    /// Its report ticket, once the router has made it.
    pub ticket: Option<TicketLine>,
}

/// A report's ticket as the subject screen lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketLine {
    /// The report id (its detail is `/ui/reports/{id}`).
    pub id: i64,
    /// The ticket status.
    pub status: String,
    /// The queue's name, "Unmatched", or `#id`.
    pub queue: String,
    /// The permanent assignee, or empty.
    pub claimed_by: String,
    /// The assignee is no longer an active member.
    pub former: bool,
}

/// prism's restore state, as the re-index check last read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreLine {
    /// "prism: restoring since …, last answer “takedown”, next attempt …",
    /// or that prism could not be asked.
    pub answer: String,
    /// The check's outcome, with its words; empty while open.
    pub outcome: String,
    /// prism's restore keeps failing on its side.
    pub failing: bool,
}

/// One re-index note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteLine {
    /// The note id (`cairn admin reindex-note resolve <id>`).
    pub id: i64,
    /// Its cause and remedy.
    pub text: String,
    /// Verified or not.
    pub verified: bool,
    /// prism's last answer behind it, or empty.
    pub prism_last_answer: String,
    /// When written.
    pub at: String,
}

/// One `kryphocron_view` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewLine {
    /// The moderator.
    pub by: String,
    /// The version.
    pub cid: String,
    /// `record`, `account` or `context` (with its relation).
    pub basis: String,
    /// The rationale.
    pub rationale: String,
    /// When.
    pub at: String,
}

/// Everything the subject panels show; plain data, so each part renders
/// from a fixture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectView {
    /// The DID, the record at-URI or the synthetic chat URI.
    pub subject: String,
    /// A message's convo id, or empty.
    pub convo: String,
    /// The DID.
    pub did: String,
    /// The stored handle, or empty.
    pub handle: String,
    /// A record subject.
    pub is_record: bool,
    /// A kryphocron post.
    pub kryphocron: bool,
    /// What shows in place of the versions of a post this member may not
    /// read, or empty ([`super::preview::Viewing::closed`]).
    pub closed: &'static str,
    /// The review state, or `none` with no status row.
    pub review: String,
    /// Tagged `no-action`, on the subject or its account.
    pub no_action: bool,
    /// Taken down.
    pub takendown: bool,
    /// Status details (suspend/mute end, sticky comment, tags).
    pub status_details: Vec<String>,
    /// Current labels, of every labeler, grouped by labeler and identity.
    pub labels: Vec<LabelLine>,
    /// The other labelers with a case on the subject.
    pub other_cases: Vec<OtherCase>,
    /// The pending-negation or release note.
    pub pending: String,
    /// The account's rows at its PDS targets.
    pub pds_rows: Vec<String>,
    /// Suspended (a timed account takedown: `suspend_until` is set).
    pub suspended: bool,
    /// While the subject is taken down and a takedown had no matching PDS
    /// target (label only): the label it is taken down with (`!suspend` for
    /// a timed account suspension, else `!takedown`); empty otherwise.
    pub label_only: String,
    /// The account's data was purged.
    pub purged: String,
    /// The live state sentence (a record).
    pub live: String,
    /// The `e5_reread_due` note is shown.
    pub reread_due: bool,
    /// The last read could not reach the author's PDS because the DID did
    /// not resolve ([`DID_UNRESOLVED`]).
    pub did_unresolved: bool,
    /// The E5 re-read's limit note once it has stopped
    /// ([`REREAD_NOT_HELD`] or [`REREAD_DISAGREES`]), or empty.
    pub reread_stopped: String,
    /// The history.
    pub versions: Vec<VersionLine>,
    /// The reports.
    pub reports: Vec<ReportLine>,
    /// The capture before a takedown, while one stands.
    pub capture: Vec<String>,
    /// The takedown re-read note.
    pub reread_note: String,
    /// prism's restore state.
    pub restore: Option<RestoreLine>,
    /// The re-index notes shown.
    pub notes: Vec<NoteLine>,
    /// When tracking began (the log's start), or empty.
    pub tracked_since: String,
    /// The hosting log lines, newest first.
    pub hosting: Vec<String>,
    /// The event history.
    pub events: Vec<EventLine>,
    /// The reveal history (rows recorded before decode on capture).
    pub views: Vec<ViewLine>,
}

/// What [`SubjectView::gather`] needs besides the database.
#[derive(Debug, Clone, Copy)]
pub struct GatherCtx<'a> {
    /// The selected labeler: its status row and its reports.
    pub labeler_id: i64,
    /// The kryphocron twin's DID (any other `src` is the public one's).
    pub kryphocron_labeler: &'a str,
    /// `[snapshot] public_sources`.
    pub public_sources: &'a [PublicSource],
    /// Some relay is connected (the re-read note's "may never succeed").
    pub relay_reachable: bool,
    /// The signed-in member: "Also a case at" lists only labelers where it
    /// holds a role.
    pub viewer: &'a str,
}

/// Words for a stored version's clear fields: the decoded value, a kryphocron
/// post's (or any encoded record's) through the compat serializer, so the
/// gated fields never reach the page.
pub(crate) fn version_fields(
    collection: &str,
    block: &[u8],
) -> Option<(Vec<FieldLine>, Vec<String>)> {
    let value = value_to_json(&decode_block(block).ok()?);
    let mut shown = compat::compat_value(collection, value);
    let map = shown.as_object_mut()?;
    let gated = map
        .remove(REDACTED_KEY)
        .and_then(|m| m.get("fields").cloned())
        .and_then(|f| serde_json::from_value::<Vec<String>>(f).ok())
        .unwrap_or_default();
    let fields = map
        .iter()
        .map(|(k, v)| FieldLine {
            name: k.clone(),
            value: match v {
                Value::String(s) => s.clone(),
                other @ (Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_)) => other.to_string(),
            },
        })
        .collect();
    Some((fields, gated))
}

/// A hosting-log row's line.
#[derive(Debug, sqlx::FromRow)]
struct HostingRow {
    kind: String,
    op: Option<String>,
    status: Option<String>,
    active: Option<bool>,
    cid: Option<String>,
    rev: Option<String>,
    handle: Option<String>,
    event_time: Option<DateTime<Utc>>,
    received_at: DateTime<Utc>,
    verification: Option<String>,
    signed_rev: Option<String>,
    signed_state: Option<String>,
    content_held: Option<bool>,
    relay: Option<String>,
    held: bool,
}

fn hosting_line(r: &HostingRow) -> String {
    // A frame's own time where it carries one, else its receipt.
    let t = r.event_time.map_or_else(
        || format!("{} (received)", when(r.received_at)),
        |t| format!("{} (frame time)", when(t)),
    );
    match r.kind.as_str() {
        // Worded by class.
        kind @ ("record" | "sync") => {
            super::relay_words::hosting_record(&super::relay_words::HostingRecord {
                kind,
                op: r.op.as_deref(),
                cid: r.cid.as_deref().unwrap_or_default(),
                rev: r.rev.as_deref().unwrap_or_default(),
                verification: r.verification.as_deref(),
                signed_state: r.signed_state.as_deref(),
                signed_rev: r.signed_rev.as_deref(),
                content_held: r.content_held,
                held: r.held,
                relay: r.relay.as_deref().unwrap_or_default(),
                time: &t,
            })
        }
        "account" => format!(
            "account {} (active: {}) at {t}",
            r.status.as_deref().unwrap_or("status"),
            r.active.map_or("unknown", |a| if a { "yes" } else { "no" })
        ),
        "identity" => match &r.handle {
            Some(h) => format!("handle changed to {h} at {t}"),
            None => format!("identity event at {t}"),
        },
        _ => format!(
            "repo sync at {t}, rev {}",
            r.rev.as_deref().unwrap_or_default()
        ),
    }
}

impl SubjectView {
    /// Read everything the panels show for `subject`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn gather(
        conn: &mut PgConnection,
        subject: &Subject,
        ctx: GatherCtx<'_>,
    ) -> Result<Self, sqlx::Error> {
        let did = subject.did().to_owned();
        let uri = record_uri(subject);
        let mut v = Self {
            subject: subject.to_param(),
            convo: subject.convo_param().unwrap_or_default().to_owned(),
            did: did.clone(),
            is_record: matches!(subject.kind(), SubjectKind::Record(_)),
            kryphocron: subject.is_kryphocron_post(),
            review: "none".to_owned(),
            ..Self::default()
        };
        // Asked before anything of a post is read. A closed one is given no
        // URI below, so no part can read its record.
        let shown = match &uri {
            Some(u) => {
                let viewing = Viewing::of(&mut *conn, ctx.viewer).await?;
                v.closed = viewing.closed(&mut *conn, u).await?;
                v.closed.is_empty()
            }
            None => true,
        };
        v.handle = sqlx::query_scalar::<_, Option<String>>(
            "SELECT handle FROM stored_did_document WHERE did = $1",
        )
        .bind(&did)
        .fetch_optional(&mut *conn)
        .await?
        .flatten()
        .unwrap_or_default();
        self::status(conn, ctx.labeler_id, subject, &mut v).await?;
        let rows = no_action::labeler_rows(&mut *conn, ctx.labeler_id, ctx.viewer).await?;
        v.no_action = no_action::marked(&mut *conn, &rows, &[subject])
            .await?
            .contains(&true);
        if let Some(target) = subject.label_target() {
            v.labels = labels(conn, &target, ctx.kryphocron_labeler).await?;
            v.labels
                .extend(umbrae_labels(conn, &target, ctx.viewer).await?);
        }
        // The other labelers with a case on the subject
        // where the viewer holds a role, each opening the subject there
        // through the switcher.
        let key = subject.status_key();
        let k = key.pred("s");
        let others: Vec<(i64, String)> = k
            .bind(
                sqlx::query_as(&format!(
                    "SELECT l.id, l.display_name FROM labeler l
                     WHERE l.id <> $1 AND EXISTS (SELECT 1 FROM moderation_subject_status s
                         WHERE s.labeler_id = l.id AND {})
                       AND EXISTS (SELECT 1 FROM member_effective e
                                   WHERE e.did = $2 AND e.labeler_id = l.id)
                       AND {}
                     ORDER BY l.id",
                    k.render(3),
                    umbrae_gate::sees_sql("l", "$2")
                ))
                .bind(ctx.labeler_id)
                .bind(ctx.viewer),
            )
            .fetch_all(&mut *conn)
            .await?;
        let to = super::nav::subject_link(subject);
        v.other_cases = others
            .into_iter()
            .map(|(id, name)| {
                let mut q = url::form_urlencoded::Serializer::new(String::new());
                q.append_pair("labeler", &id.to_string());
                q.append_pair("to", &to);
                OtherCase {
                    name,
                    href: format!("{}?{}", super::team::SWITCH_PATH, q.finish()),
                }
            })
            .collect();
        v.pending = match subject.enforceable() {
            Some(e) => release::pending_note(conn, &e)
                .await?
                .map(|n| n.text().to_owned())
                .unwrap_or_default(),
            None => String::new(),
        };
        pds_state(conn, subject, &mut v).await?;
        if let Some(t) = crate::purge::purged_at(&mut *conn, &did).await? {
            v.purged = format!(
                "The account's data was purged on {} after the account was deleted.",
                when(t)
            );
        }
        if let (Some(u), SubjectKind::Record(r)) = (&uri, subject.kind()) {
            if shown {
                record_parts(conn, subject, r.collection(), u, ctx, &mut v).await?;
            } else {
                reports_of(conn, subject, u, ctx, None, &mut v).await?;
            }
        }
        restore_parts(conn, subject, &mut v).await?;
        let read = uri.as_deref().filter(|_| shown);
        hosting(conn, &did, read, &mut v).await?;
        v.views = views(conn, read).await?;
        Ok(v)
    }
}

async fn status(
    conn: &mut PgConnection,
    labeler_id: i64,
    subject: &Subject,
    v: &mut SubjectView,
) -> Result<(), sqlx::Error> {
    type Row = (
        String,
        bool,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<String>,
        Vec<String>,
        DateTime<Utc>,
    );
    let key = subject.status_key();
    let k = key.pred("");
    let row: Option<Row> = k
        .bind(
            sqlx::query_as(&format!(
                "SELECT review_state, takendown, suspend_until, mute_until, comment, tags,
                        created_at
                 FROM moderation_subject_status WHERE labeler_id = $1 AND {}",
                k.render(2)
            ))
            .bind(labeler_id),
        )
        .fetch_optional(&mut *conn)
        .await?;
    if let Some((review, takendown, suspend, mute, comment, tags, created)) = row {
        v.review = review;
        v.takendown = takendown;
        v.suspended = takendown && suspend.is_some();
        if let Some(t) = suspend {
            v.status_details
                .push(format!("suspended until {}", when(t)));
        }
        if let Some(t) = mute {
            v.status_details.push(format!("muted until {}", when(t)));
        }
        if let Some(c) = comment {
            v.status_details.push(format!("sticky comment: {c}"));
        }
        if !tags.is_empty() {
            v.status_details.push(format!("tags: {}", tags.join(", ")));
        }
        v.tracked_since = when(created);
    }
    Ok(())
}

async fn labels(
    conn: &mut PgConnection,
    uri: &str,
    kryphocron_labeler: &str,
) -> Result<Vec<LabelLine>, sqlx::Error> {
    type Row = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    // Every labeler's labels, grouped by labeler and
    // identity (the primary first, the public identity before its twin).
    let on = crate::model::labels::keys::uri_sql("", uri);
    let rows: Vec<Row> = on
        .bind(sqlx::query_as(&format!(
            "SELECT latest.src, latest.cid, latest.val, latest.exp, l.display_name, i.side
             FROM (
                 SELECT DISTINCT ON (src, cid, val) src, cid, val, neg, exp, id
                 FROM label WHERE {}
                 ORDER BY src, cid, val, id DESC
             ) latest
             LEFT JOIN labeler_identity i ON i.did = latest.src
             LEFT JOIN labeler l ON l.id = i.labeler_id
             WHERE NOT latest.neg
               AND (latest.exp IS NULL OR {} > clock_timestamp())
             ORDER BY l.id NULLS LAST, i.side = 'kryphocron', latest.src, latest.id",
            on.render(1),
            crate::model::labels::store::exp_time_sql("latest.exp")
        )))
        .fetch_all(conn)
        .await?;
    let mut last = None;
    Ok(rows
        .into_iter()
        .map(|(src, cid, val, exp, name, side)| {
            let kryphocron = match side.as_deref() {
                Some(s) => s == "kryphocron",
                None => src == kryphocron_labeler,
            };
            let side_word = if kryphocron { "kryphocron" } else { "public" };
            let source = format!(
                "{} · {side_word} · {src}",
                name.unwrap_or_else(|| "unknown labeler".into())
            );
            let group_start = last.as_ref() != Some(&src);
            last = Some(src);
            LabelLine {
                val,
                labeler: side_word,
                cid,
                exp: exp.unwrap_or_default(),
                source,
                group_start,
            }
        })
        .collect())
}

/// The labels in force on `uri` of each Umbrae labeler the member `viewer`
/// sees, after every public labeler's, by labeler. A member who sees none
/// gets none, so the panel is the same as on a subject with no Umbrae
/// label (none in a build without Umbrae support).
async fn umbrae_labels(
    conn: &mut PgConnection,
    uri: &str,
    viewer: &str,
) -> Result<Vec<LabelLine>, sqlx::Error> {
    let seen: Vec<(i64, String, String)> = sqlx::query_as(&format!(
        "SELECT l.id, l.display_name, l.umbrae_id FROM labeler l
         WHERE l.umbrae_id IS NOT NULL AND l.state <> 'deleted' AND {}
         ORDER BY l.id",
        umbrae_gate::sees_sql("l", "$1")
    ))
    .bind(viewer)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for (id, name, umbrae_id) in seen {
        let values = umbrae_gate::values_in_force(conn, id, &umbrae_id, uri).await?;
        for (n, val) in values.into_iter().enumerate() {
            out.push(LabelLine {
                val,
                labeler: "Umbrae",
                cid: String::new(),
                exp: String::new(),
                source: format!("{name} · Umbrae"),
                group_start: n == 0,
            });
        }
    }
    Ok(out)
}

/// The subject's rows at its enforcement targets, PDS and AppView (the
/// account's for an account, the record's for a record), and whether a
/// takedown found no matching PDS target.
async fn pds_state(
    conn: &mut PgConnection,
    subject: &Subject,
    v: &mut SubjectView,
) -> Result<(), sqlx::Error> {
    // Only an account or a record has push rows.
    let Some(e) = subject.enforceable() else {
        return Ok(());
    };
    let rows_of = match &e {
        Enforceable::Account { did } => Pred::sql("kind = 'account' AND did = ").and_text(did),
        Enforceable::Record { uri, .. } => outbox::record_sql("", uri),
    };
    type Row = (String, bool, bool, bool, bool, bool, bool, bool, String);
    // Every target's row, of both kinds, each naming its kind.
    let rows: Vec<Row> = rows_of
        .bind(sqlx::query_as(&format!(
            "SELECT target_url, applied, pushed_applied, pushed_generation >= generation,
                    dead, reconcile_failed, restore_frozen, uncertain_until <> '-infinity',
                    target_kind
             FROM enforcement_outbox WHERE {} ORDER BY id",
            rows_of.render(1)
        )))
        .fetch_all(&mut *conn)
        .await?;
    for (url, applied, pushed, confirmed, dead, failed, frozen, uncertain, kind) in rows {
        let kind = if kind == "appview" { "AppView" } else { "PDS" };
        let want = if applied { "taken down" } else { "lifted" };
        let state = if dead {
            "dead".to_owned()
        } else if failed {
            "reconcile failed".to_owned()
        } else if frozen {
            "frozen after a restore".to_owned()
        } else if uncertain {
            "uncertain, being reconciled".to_owned()
        } else if confirmed {
            format!("confirmed {}", if pushed { "taken down" } else { "lifted" })
        } else {
            "pending".to_owned()
        };
        v.pds_rows
            .push(format!("at {url} ({kind}): cairn wants it {want}; {state}"));
    }
    // The note stays after a reversal; the line shows only while the
    // subject is still taken down, naming the label it carries.
    if !v.takendown {
        return Ok(());
    }
    if target_unmatched(conn, &e).await? {
        let val = if matches!(e, Enforceable::Account { .. }) && v.suspended {
            crate::model::label_values::SUSPEND
        } else {
            crate::model::label_values::TAKEDOWN
        };
        val.clone_into(&mut v.label_only);
    }
    Ok(())
}

/// Whether a takedown of `e` found no matching PDS target (its
/// `pds_target_unmatched` note).
async fn target_unmatched(conn: &mut PgConnection, e: &Enforceable) -> Result<bool, sqlx::Error> {
    match e {
        Enforceable::Account { did } => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM outbox_note
                                WHERE kind = 'pds_target_unmatched' AND did = $1 AND uri IS NULL)",
            )
            .bind(did)
            .fetch_one(conn)
            .await
        }
        Enforceable::Record { did, uri, .. } => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM outbox_note
                                WHERE kind = 'pds_target_unmatched' AND did = $1 AND uri = $2)",
            )
            .bind(did)
            .bind(uri)
            .fetch_one(conn)
            .await
        }
    }
}

/// A record's history, live state, reports, capture and re-read note.
async fn record_parts(
    conn: &mut PgConnection,
    subject: &Subject,
    collection: &str,
    uri: &str,
    ctx: GatherCtx<'_>,
    v: &mut SubjectView,
) -> Result<(), sqlx::Error> {
    let collection = collection.to_owned();
    type State = (
        Option<String>,
        Option<DateTime<Utc>>,
        bool,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<String>,
        Option<DateTime<Utc>>,
    );
    let state: Option<State> = sqlx::query_as(
        "SELECT current_cid, deleted_at, e5_reread_due, takedown_capture, takedown_capture_at,
                takedown_capture_pds, e5_reread_stopped_at, e5_state_at_stop, pds_unresolved_at
         FROM subject_record_state WHERE uri = $1",
    )
    .bind(uri)
    .fetch_optional(&mut *conn)
    .await?;
    let (
        current,
        deleted_at,
        reread_due,
        capture,
        capture_at,
        capture_pds,
        stopped_at,
        at_stop,
        unresolved_at,
    ) = state.unwrap_or_default();
    v.reread_due = reread_due;
    v.did_unresolved = unresolved_at.is_some();
    v.reread_stopped = stopped_at
        .map(|t| stopped_line(t, at_stop.as_deref()))
        .unwrap_or_default();
    v.live = match (&current, deleted_at) {
        (_, Some(t)) => format!("deleted (found deleted at the author's PDS at {})", when(t)),
        (Some(c), None) => format!("current version {c}"),
        (None, None) => "not yet read".to_owned(),
    };
    let reported = reports_of(conn, subject, uri, ctx, Some((current, deleted_at)), v).await?;

    // The history: what cairn captured, newest first.
    type Version = (
        String,
        String,
        String,
        bool,
        Option<String>,
        DateTime<Utc>,
        Vec<u8>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let versions: Vec<Version> = sqlx::query_as(
        "SELECT cid, source, provenance, e5_fallback, source_relay, observed_at, value_cbor,
                commit_proof, commit_proof_reason, commit_proof_rev
         FROM subject_snapshot WHERE uri = $1 ORDER BY observed_at DESC, id DESC",
    )
    .bind(uri)
    .fetch_all(&mut *conn)
    .await?;
    for (cid, source, provenance, fallback, relay, observed, block, proof, reason, proof_rev) in
        versions
    {
        let proof = super::relay_words::version_marker(
            proof.as_deref(),
            reason.as_deref(),
            proof_rev.as_deref(),
        );
        let (fields, unreadable) = match version_fields(&collection, &block) {
            Some((f, _)) => (f, false),
            None => (Vec::new(), true),
        };
        let mut media = public_media(&collection, subject.did(), &block);
        for m in &mut media {
            if let Ok(cid) = crate::model::cid::BlobCid::parse(&m.cid)
                && let Some(r) = crate::media::facts::row(&mut *conn, subject.did(), &cid).await?
            {
                m.facts = super::actions::media_facts(
                    &mut *conn,
                    Reader::Member(ctx.viewer),
                    subject.did(),
                    &cid,
                    &r,
                )
                .await?;
            }
        }
        let one_video = media.iter().filter(|m| m.kind == "video").count() == 1;
        v.versions.push(VersionLine {
            video: if one_video {
                super::moment::video_key(uri, &cid)
            } else {
                String::new()
            },
            media,
            reported: reported.contains(&cid),
            cid,
            source,
            provenance,
            observed_at: when(observed),
            fallback,
            relay: relay.unwrap_or_default(),
            proof,
            fields,
            unreadable,
        });
    }

    // The capture before a takedown, shown only while a takedown of the
    // record or its account stands.
    let own = subject.status_key();
    let k = own.pred("");
    let stands: bool = k
        .bind(
            sqlx::query_scalar(&format!(
                "SELECT EXISTS (SELECT 1 FROM moderation_subject_status
                                WHERE did = $1 AND takendown AND (({}) OR ({})))",
                sql::account_status_sql(""),
                k.render(2)
            ))
            .bind(subject.did()),
        )
        .fetch_one(&mut *conn)
        .await?;
    if stands {
        capture_lines(conn, uri, capture, capture_at, capture_pds, v).await?;
    }
    v.reread_note = takedown_reread::note(
        conn,
        uri,
        subject.did(),
        &collection,
        ctx.public_sources,
        ctx.relay_reachable,
    )
    .await?
    .map(|n| n.text())
    .unwrap_or_default();
    Ok(())
}

/// The reports of the record `uri`, with the versions they name and their
/// tickets: one joined read. `state` is the record's current version and when
/// it was found deleted; without it (a closed post) no report says how its
/// version compares with what cairn holds. Answers the CIDs reported.
async fn reports_of(
    conn: &mut PgConnection,
    subject: &Subject,
    uri: &str,
    ctx: GatherCtx<'_>,
    state: Option<(Option<String>, Option<DateTime<Utc>>)>,
    v: &mut SubjectView,
) -> Result<Vec<String>, sqlx::Error> {
    let (current, deleted_at) = state.clone().unwrap_or_default();
    type Report = (
        i64,
        DateTime<Utc>,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        bool,
        Option<i64>,
        Option<String>,
        Option<i32>,
        Option<String>,
        Option<String>,
        bool,
    );
    let reports: Vec<Report> = sqlx::query_as(
        "SELECT e.id, e.created_at, e.created_by, e.report_type, r.reported_cid, r.status,
                coalesce(r.next_attempt_at = 'infinity', false),
                t.id, t.status, t.queue_id,
                q.name || CASE WHEN q.deleted_at IS NULL THEN '' ELSE ' (deleted)' END,
                t.assigned_to, m.did IS NOT NULL
         FROM moderation_event e
         LEFT JOIN report_snapshot r ON r.event_id = e.id
         LEFT JOIN report t ON t.event_id = e.id
         LEFT JOIN report_queue q ON q.id = t.queue_id
         LEFT JOIN member_effective m ON m.did = t.assigned_to
              AND m.labeler_id = coalesce(
                  (SELECT l.umbrae_twin_of FROM labeler l WHERE l.id = $3), $3)
         WHERE e.action = 'modEventReport' AND e.subject_did = $1
           AND (e.subject_uri = $2 OR e.subject_uri = cairn_umbrae_legacy($2))
           AND e.labeler_id = $3
         ORDER BY e.id DESC",
    )
    .bind(subject.did())
    .bind(uri)
    .bind(ctx.labeler_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut reported = Vec::new();
    for (
        id,
        at,
        by,
        reason,
        cid,
        status,
        retry_ended,
        ticket_id,
        ticket_status,
        queue_id,
        queue_name,
        claimed_by,
        active,
    ) in reports
    {
        let ticket = ticket_id.map(|tid| TicketLine {
            id: tid,
            status: ticket_status.unwrap_or_default(),
            queue: match (queue_id, queue_name) {
                (Some(q), _) if q < 0 => "Unmatched".to_owned(),
                (_, Some(n)) => n,
                (q, None) => format!("#{}", q.unwrap_or_default()),
            },
            former: claimed_by.is_some() && !active,
            claimed_by: claimed_by.unwrap_or_default(),
        });
        // How the read of the reported version went is not said of a closed
        // post.
        let status = status.filter(|_| state.is_some());
        let parsed = status.as_deref().and_then(SnapshotStatus::parse);
        let words = parsed
            .and_then(|s| {
                status_text(
                    s,
                    Facts {
                        reported_cid: cid.as_deref(),
                        deleted_at,
                        retry_ended,
                    },
                )
            })
            .unwrap_or_default();
        let relay = if parsed == Some(SnapshotStatus::NotFound) {
            relay_after(conn, uri, at).await?
        } else {
            Vec::new()
        };
        let changed = matches!((&cid, &current), (Some(r), Some(c)) if r != c);
        if let Some(c) = &cid {
            reported.push(c.clone());
        }
        v.reports.push(ReportLine {
            id,
            at: when(at),
            by,
            reason: reason.unwrap_or_default(),
            cid: cid.unwrap_or_default(),
            status: status.unwrap_or_default(),
            words,
            changed,
            relay,
            ticket,
        });
    }
    Ok(reported)
}

async fn capture_lines(
    conn: &mut PgConnection,
    uri: &str,
    capture: Option<String>,
    capture_at: Option<DateTime<Utc>>,
    capture_pds: Option<String>,
    v: &mut SubjectView,
) -> Result<(), sqlx::Error> {
    match capture.as_deref() {
        Some("captured") => v.capture.push(format!(
            "Captured before the takedown at {}.",
            when_opt(capture_at)
        )),
        Some("deleted") => v.capture.push(
            "Nothing to capture before the takedown: the author's PDS reported the record deleted."
                .to_owned(),
        ),
        Some("captured_late") => v.capture.push(format!(
            "Not captured before the takedown; captured later, at {}.",
            when_opt(capture_at)
        )),
        Some("failed") => {
            let newest: Option<DateTime<Utc>> =
                sqlx::query_scalar("SELECT max(observed_at) FROM subject_snapshot WHERE uri = $1")
                    .bind(uri)
                    .fetch_one(&mut *conn)
                    .await?;
            v.capture.push(match newest {
                Some(t) => format!(
                    "Not captured before takedown; cairn holds only the versions it captured \
                     earlier (the newest from {}).",
                    when(t)
                ),
                None => "Not captured before takedown; cairn holds no version.".to_owned(),
            });
        }
        _ => {}
    }
    // The PDS note, until a later read stores an `author_pds` version.
    let later_pds: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subject_snapshot
                        WHERE uri = $1 AND provenance = 'author_pds' AND observed_at > $2)",
    )
    .bind(uri)
    .bind(capture_at)
    .fetch_one(conn)
    .await?;
    if !later_pds {
        match capture_pds.as_deref() {
            Some("failed") => v.capture.push(
                "The author's PDS could not be read before the takedown; a newer version it \
                 held may not be captured."
                    .to_owned(),
            ),
            Some("own_takedown") => v.capture.push(
                "The author's PDS refused the record under an earlier takedown of cairn's; a \
                 newer version it held may not be captured."
                    .to_owned(),
            ),
            _ => {}
        }
    }
    Ok(())
}

/// The relay log's updates and deletes of `uri` after a report at `after`
/// that are relay evidence, worded by class.
async fn relay_after(
    conn: &mut PgConnection,
    uri: &str,
    after: DateTime<Utc>,
) -> Result<Vec<String>, sqlx::Error> {
    let rows = takedown_reread::relay_ops_after(conn, uri, after).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let (op, cid) = (r.row.op.as_str(), r.cid.as_str());
            let t = when(r.event_time.unwrap_or(r.received_at));
            if r.row.verified() {
                let rev = r.row.signed_rev.clone().unwrap_or_default();
                if op == "delete" {
                    format!("per the relay log (signed repo state): no record at rev {rev}")
                } else {
                    format!("per the relay log (signed repo state): CID {cid} at rev {rev}")
                }
            } else if op == "delete" {
                format!("per the relay log (unverified): deleted at {t}")
            } else {
                format!("per the relay log (unverified): edited at {t}, CID {cid}")
            }
        })
        .collect())
}

/// prism's restore state, the check's outcome and the notes.
async fn restore_parts(
    conn: &mut PgConnection,
    subject: &Subject,
    v: &mut SubjectView,
) -> Result<(), sqlx::Error> {
    type Row = (
        Option<String>,
        Option<String>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        bool,
        Option<String>,
        bool,
        bool,
    );
    // Re-index checks and notes are about an account or a record only.
    let Some(e) = subject.enforceable() else {
        return Ok(());
    };
    let row: Option<Row> = sqlx::query_as(
        "SELECT prism_state, prism_last_answer, prism_changed_at, prism_waiting_since,
                prism_next_attempt_at, prism_updated_at, prism_read_at,
                prism_asked_at IS NOT NULL
                    AND (prism_read_at IS NULL OR prism_asked_at > prism_read_at),
                outcome, follows_did,
                coalesce(prism_state = 'restoring' AND prism_last_answer = 'failed'
                         AND prism_failing_since <= clock_timestamp() - $3, false)
         FROM prism_reindex_check
         WHERE subject_did = $1 AND coalesce(subject_uri, '') = $2",
    )
    .bind(e.did())
    .bind(e.uri().unwrap_or_default())
    .bind(reindex::FAILING_FOR)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((
        state,
        last,
        changed,
        waiting,
        next,
        updated,
        read,
        not_asked,
        outcome,
        follows,
        failing,
    )) = row
    {
        let answer = match &state {
            _ if not_asked && state.is_none() => "prism could not be asked".to_owned(),
            None => "prism not yet asked".to_owned(),
            Some(s) => {
                let mut a = format!("prism: {s}");
                if let Some(t) = changed {
                    a.push_str(&format!(" since {}", when(t)));
                }
                if let Some(l) = &last {
                    a.push_str(&format!(", last answer “{l}”"));
                }
                if let Some(t) = waiting {
                    a.push_str(&format!(", waiting since {}", when(t)));
                }
                if let Some(t) = next {
                    a.push_str(&format!(", next attempt {}", when(t)));
                }
                if let Some(t) = updated {
                    a.push_str(&format!(", updated {}", when(t)));
                }
                if let Some(t) = read {
                    a.push_str(&format!(" (read by cairn at {})", when(t)));
                }
                if not_asked {
                    a.push_str("; prism could not be asked since");
                }
                a
            }
        };
        let outcome = match outcome.as_deref() {
            None => String::new(),
            Some("held_elsewhere") => {
                let words = if follows || last.as_deref() == Some("refused") {
                    reindex::HELD_ELSEWHERE_ACCOUNT
                } else if state.as_deref() == Some("active") {
                    reindex::HELD_ELSEWHERE_ACTIVE
                } else {
                    reindex::HELD_ELSEWHERE_NEW_CYCLE
                };
                format!("held_elsewhere: {words}")
            }
            Some("held_by_account") => format!("held_by_account: {}", reindex::HELD_BY_ACCOUNT),
            Some(o) => o.to_owned(),
        };
        v.restore = Some(RestoreLine {
            answer,
            outcome,
            failing,
        });
    }
    let notes = reindex::shown_notes(conn, &e).await?;
    for n in notes {
        let text = match n.cause.as_str() {
            "prism_abandoned" => reindex::NoteCause::PrismAbandoned.text(),
            _ => reindex::NoteCause::PrismNotReindexed.text(),
        };
        v.notes.push(NoteLine {
            id: n.id,
            text: if n.verified {
                text
            } else {
                format!("{}; {text}", reindex::UNVERIFIED)
            },
            verified: n.verified,
            prism_last_answer: n.prism_last_answer.unwrap_or_default(),
            at: when(n.created_at),
        });
    }
    Ok(())
}

/// The hosting log: the URI's record rows (a record) and the DID's account
/// and identity events, newest first.
async fn hosting(
    conn: &mut PgConnection,
    did: &str,
    uri: Option<&str>,
    v: &mut SubjectView,
) -> Result<(), sqlx::Error> {
    let rows: Vec<HostingRow> = sqlx::query_as(
        "SELECT h.kind, h.op, h.status, h.active, h.cid, h.rev, h.handle, h.event_time,
                h.received_at, h.verification, h.signed_rev, h.signed_state, h.content_held,
                h.relay,
                EXISTS (SELECT 1 FROM subject_snapshot s WHERE s.uri = h.uri AND s.cid = h.cid)
                    AS held
         FROM hosting_event h
         WHERE h.did = $1
           AND ((h.kind = 'record' AND h.uri = $2) OR h.kind IN ('account', 'identity'))
         ORDER BY h.received_at DESC, h.id DESC
         LIMIT 200",
    )
    .bind(did)
    .bind(uri)
    .fetch_all(conn)
    .await?;
    v.hosting = rows.iter().map(hosting_line).collect();
    Ok(())
}

async fn views(conn: &mut PgConnection, uri: Option<&str>) -> Result<Vec<ViewLine>, sqlx::Error> {
    let Some(uri) = uri else {
        return Ok(Vec::new());
    };
    type Row = (
        String,
        String,
        String,
        Option<String>,
        String,
        DateTime<Utc>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT moderator_did, cid, basis, relation, rationale, created_at
         FROM kryphocron_view
         WHERE subject_uri = $1 OR subject_uri = cairn_umbrae_legacy($1)
         ORDER BY id DESC",
    )
    .bind(uri)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(by, cid, basis, relation, rationale, at)| ViewLine {
            by,
            cid,
            basis: match relation {
                Some(r) => format!("{basis} ({r})"),
                None => basis,
            },
            rationale,
            at: when(at),
        })
        .collect())
}

/// The subject panels (embeddable: a report page includes them as is).
#[derive(Template)]
#[template(path = "subject_panel.html")]
pub struct SubjectPanelTemplate<'a> {
    /// The panels.
    pub view: &'a SubjectView,
    /// The refresh URL.
    pub refresh: &'a str,
    /// The htmx trigger ([`TRIGGER_OPEN`] or [`TRIGGER_AGAIN`]).
    pub trigger: &'a str,
}

/// The panel's trigger on the screen: one refresh once open, then every 5
/// minutes.
pub const TRIGGER_OPEN: &str = "load delay:1s, every 300s";
/// The refreshed panel's trigger: every 5 minutes (a `load` here would ask
/// again at once after each swap).
pub const TRIGGER_AGAIN: &str = "every 300s";

/// The Subject screen.
#[derive(Template)]
#[template(path = "subject.html")]
pub struct SubjectTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The panels.
    pub view: &'a SubjectView,
    /// The refresh URL.
    pub refresh: &'a str,
    /// The htmx trigger ([`TRIGGER_OPEN`]).
    pub trigger: &'a str,
    /// The action panels, rendered ([`super::actions::ActionPanelTemplate`]),
    /// outside the refreshed panel so a refresh never clears a form.
    pub actions: &'a str,
    /// The Context section
    /// ([`super::context::section_for`]), rendered, or empty.
    pub reveal: &'a str,
    /// An account's inbox preview tab ([`super::inbox::inbox_link`]), or
    /// empty for a record.
    pub inbox_link: &'a str,
    /// An account's Standing tab, or empty for a record.
    pub standing_link: &'a str,
    /// This screen's link (the tabs' other half).
    pub subject_link: &'a str,
    /// The appeal-on-behalf form ([`super::inbox::form_for`]), rendered, or
    /// empty when the subject has no appealable action.
    pub appeal: &'a str,
    /// An account's reporter stats and timeline panels
    /// ([`super::analytics::account_panels`]), rendered, or
    /// empty for a record.
    pub account_stats: &'a str,
    /// An account's Communication section with "Email user"
    /// ([`super::compose::section_for`]), rendered, or empty.
    pub communication: &'a str,
    /// The action panel's Email form on an account, moderator+
    /// ([`super::compose::panel_for`]), rendered, or empty.
    pub email_panel: &'a str,
    /// Reports received and the network pages ([`super::network::links`]).
    pub more: Vec<super::network::MoreLink>,
    /// The Post card ([`super::preview`]), rendered.
    pub preview: &'a str,
    /// An account's Verification card ([`super::verification::card_for`]),
    /// rendered, or empty.
    pub verification: &'a str,
    /// An account's Age assurance card ([`super::age_assurance::card_for`]),
    /// rendered, or empty.
    pub age_assurance: &'a str,
    /// The Manual labeling page's input, rendered, when the screen is shown
    /// on that page; empty on the subject screen.
    pub manual: &'a str,
}

/// The screen's query.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SubjectQuery {
    /// A DID, a record at-URI or a synthetic chat URI.
    pub subject: String,
    /// A message's convo id, when it has one.
    #[serde(default)]
    pub convo: Option<String>,
}

/// An account's Standing tab.
pub fn standing_link(did: &str) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("did", did);
    format!("{}?{}", super::standing::STANDING_PATH, s.finish())
}

pub(crate) fn refresh_url(view: &SubjectView) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.append_pair("subject", &view.subject);
    if !view.convo.is_empty() {
        s.append_pair("convo", &view.convo);
    }
    format!("/ui/subject/refresh?{}", s.finish())
}

/// The subject screen's panels for `subject`, in labeler `labeler_id`'s case
/// space (the session's selection).
pub(crate) async fn view_for(
    st: &UiState,
    s: &super::session::Session,
    subject: &Subject,
) -> Result<SubjectView, Error> {
    let labeler_id = s.labeler_id;
    let mut conn = st.pool.acquire().await?;
    let ctx = GatherCtx {
        labeler_id,
        kryphocron_labeler: &st.kryphocron_labeler_did,
        public_sources: &st.public_sources,
        relay_reachable: st.status.relays.any_connected(),
        viewer: &s.did,
    };
    let mut v = SubjectView::gather(&mut conn, subject, ctx).await?;
    // The subject's own events (an account's records' are on their screens).
    let p = vec![
        ("limit".to_owned(), EVENT_LIMIT.to_string()),
        ("subject".to_owned(), v.subject.clone()),
    ];
    // Purged age-assurance attempts listed as purged.
    let ui = moderation::UiEventFilters {
        include_purged: true,
        ..moderation::UiEventFilters::default()
    };
    let (rows, _) =
        moderation::query_event_rows_with(&st.pool, labeler_id, &Params::from_pairs(p), ui).await?;
    let privacy = crate::auth::privacy::Privacy::of(Some(s.role));
    v.events = rows.iter().map(|r| event_line(r, privacy)).collect();
    // Each record takedown's CDN invalidations, read by its event. A closed
    // post's are not listed: there is one per blob its stored versions name.
    let listed = v.closed.is_empty();
    for e in v
        .events
        .iter_mut()
        .filter(|e| listed && e.kind == "Takedown")
    {
        e.cdn = crate::cdn::rows_of_event(&mut conn, e.id)
            .await?
            .iter()
            .map(super::screens::cdn_line)
            .collect();
    }
    Ok(v)
}

fn bad_subject() -> Response {
    no_store(page(
        StatusCode::BAD_REQUEST,
        "refused",
        "Not a DID or a record at-URI cairn can moderate.",
    ))
}

/// `GET /ui/subject`.
pub async fn subject(
    State(st): State<UiState>,
    ext: super::verification::Ext,
    headers: HeaderMap,
    Query(q): Query<SubjectQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(subject) = parse_shown(&q.subject, q.convo.as_deref()) else {
        // A handle: resolved both ways to its account's DID,
        // then the account's screen; never guessed.
        let typed = q.subject.trim().trim_start_matches('@');
        if !typed.is_empty()
            && !typed.starts_with("did:")
            && !typed.starts_with("at://")
            && !crate::model::subject::is_umbrae_uri(typed)
            && let Ok(a) = st.flows.account(typed).await
        {
            let mut to = url::form_urlencoded::Serializer::new(String::new());
            to.append_pair("subject", &a.did);
            return no_store(super::see_other(&format!("/ui/subject?{}", to.finish())));
        }
        // A post link, or a record's address by its author's handle, read
        // as the Manual labeling page reads it: that record's screen.
        if let Ok(
            t @ (super::manual::Typed::Record { .. } | super::manual::Typed::UmbraeLink { .. }),
        ) = super::manual::read(&q.subject)
            && let Ok(Ok(found)) = super::manual::resolve(&st, &s.did, t).await
        {
            return no_store(super::see_other(&super::nav::subject_link(&found)));
        }
        return bad_subject();
    };
    screen_of(st, ext, s, subject, String::new()).await
}

/// The subject screen of `subject` for session `s`: its preview, panels and
/// action forms. `manual` is the Manual labeling page's input, rendered,
/// when the screen is shown on that page ([`super::manual`]); empty on the
/// subject screen itself.
pub(crate) async fn screen_of(
    st: UiState,
    ext: super::verification::Ext,
    s: super::session::Session,
    subject: Subject,
    manual: String,
) -> Response {
    // An Umbrae post or repost is the labeler's Umbrae layer's; every other
    // subject is the labeler's own ([`super::layer`]).
    let s = match super::layer::for_subject(&st.pool, &s, &subject).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    let view = match view_for(&st, &s, &subject).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    let panel = match ActionPanel::gather(&st.pool, &st.panel, &s, &subject).await {
        Ok(p) => p,
        Err(e) => return Error::from(e).into_response(),
    };
    let Ok(actions) = (ActionPanelTemplate {
        panel: &panel,
        report: None,
    })
    .render() else {
        return crate::error::XrpcError::internal().into_response();
    };
    // The Resolve section above the panels, while the subject has open
    // reports ([`super::resolve`]).
    let actions = match super::resolve::card_for(&st.pool, &s, &subject, &panel, None).await {
        Ok(Some(card)) => format!(
            "{}{actions}",
            super::resolve::ResolveTemplate { card: &card }.html()
        ),
        Ok(None) => actions,
        Err(e) => return Error::from(e).into_response(),
    };
    let reveal = match super::context::section_for(&st.pool, &s, &subject, None).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    // A message's or a conversation's section, its context loaded live.
    let reveal = match super::chat::section(&subject).map(|c| c.render()) {
        Some(Ok(c)) => format!("{c}{reveal}"),
        Some(Err(_)) => return crate::error::XrpcError::internal().into_response(),
        None => reveal,
    };
    let preview = match super::preview::render_for(
        &st.pool,
        &subject,
        &view,
        None,
        &s.did,
        st.panel.horizon_url.as_deref(),
        false,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let refresh = refresh_url(&view);
    let subject_link = super::nav::subject_link(&subject);
    let account = matches!(subject.kind(), SubjectKind::Account);
    // The pending schedule and Add to workspace,
    // above the action panels.
    let actions =
        match super::scheduled::subject_section(&st.pool, &s, &subject, &subject_link).await {
            Ok(x) => format!("{x}{actions}"),
            Err(e) => return e.into_response(),
        };
    let inbox_link = if account {
        super::inbox::inbox_link(subject.did())
    } else {
        String::new()
    };
    let appeal =
        match super::inbox::form_for(&st.pool, s.labeler_id, &s.did, &subject, &subject_link).await
        {
            Ok(Some(form)) => match (super::inbox::AppealFormTemplate {
                form: &form,
                csrf: &s.csrf,
            })
            .render()
            {
                Ok(a) => a,
                Err(_) => return crate::error::XrpcError::internal().into_response(),
            },
            Ok(None) => String::new(),
            Err(e) => return Error::from(e).into_response(),
        };
    let account_stats = if account {
        match super::analytics::account_panels(&st, s.labeler_id, subject.did()).await {
            Ok(a) => a,
            Err(e) => return e.into_response(),
        }
    } else {
        String::new()
    };
    let communication = match super::compose::section_for(&st, &s, &subject).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let email_panel = match super::compose::panel_for(&st, &s, &subject).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let verification = if account {
        match super::verification::card_for(&st, &ext, &s, subject.did()).await {
            Ok(c) => c,
            Err(e) => return e.into_response(),
        }
    } else {
        String::new()
    };
    let age_assurance = if account {
        match super::age_assurance::card_for(&st, &s, subject.did()).await {
            Ok(c) => c,
            Err(e) => return e.into_response(),
        }
    } else {
        String::new()
    };
    no_store(render(
        StatusCode::OK,
        &SubjectTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            view: &view,
            refresh: &refresh,
            trigger: TRIGGER_OPEN,
            actions: &actions,
            reveal: &reveal,
            account_stats: &account_stats,
            standing_link: &if account {
                standing_link(subject.did())
            } else {
                String::new()
            },
            inbox_link: &inbox_link,
            subject_link: &subject_link,
            appeal: &appeal,
            communication: &communication,
            email_panel: &email_panel,
            more: super::network::links(&subject),
            preview: &preview,
            verification: &verification,
            age_assurance: &age_assurance,
            manual: &manual,
        },
    ))
}

/// `GET /ui/subject/refresh`: at most once per 5 minutes per subject, a
/// completed read of its sources; then the panels (an htmx swap). Nothing is
/// read for a kryphocron or Umbrae post the member may not read.
pub async fn refresh(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<SubjectQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(subject) = parse_shown(&q.subject, q.convo.as_deref()) else {
        return bad_subject();
    };
    // An Umbrae post or repost is the labeler's Umbrae layer's; every other
    // subject is the labeler's own ([`super::layer`]).
    let s = match super::layer::for_subject(&st.pool, &s, &subject).await {
        Ok(s) => s,
        Err(e) => return Error::from(e).into_response(),
    };
    let open = async {
        let mut conn = st.pool.acquire().await?;
        opened::may_read(&mut conn, Reader::Member(&s.did), &subject).await
    };
    let open = match open.await {
        Ok(o) => o,
        Err(e) => return Error::from(e).into_response(),
    };
    // A chat subject has no PDS record or profile to read.
    let readable = open && subject.enforceable().is_some();
    if let Some(svc) = &st.service
        && readable
        && st.refresh_gate.take(&subject.to_param())
        && let Err(e) = svc.refresh(&subject).await
    {
        // An Umbrae post's URI is not logged (its author's DID is).
        let named = match subject.umbrae_uri() {
            Some(_) => subject.did().to_owned(),
            None => subject.to_param(),
        };
        tracing::warn!(event = "subject_refresh_failed", subject = %named, status = %e.status());
    }
    let view = match view_for(&st, &s, &subject).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let refresh = refresh_url(&view);
    no_store(render(
        StatusCode::OK,
        &SubjectPanelTemplate {
            view: &view,
            refresh: &refresh,
            trigger: TRIGGER_AGAIN,
        },
    ))
}
