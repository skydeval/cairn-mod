//! The Outbox screen and re-index note resolution.
//!
//! `GET /ui/outbox`, every role: the enforcement rows by state, from stored
//! rows only:
//!
//! - **pending** (a generation the PDS has not confirmed, or a row being
//!   reconciled), **`dead`** and **`reconcile_failed`**, each with its
//!   `cairn admin retry <row>` hint; a `dead` or `reconcile_failed` row
//!   whose desired state is `applied = false` is a reversal whose label was
//!   released, marked [`RELEASED_UNCONFIRMED`]; a row whose PDS does not
//!   answer is marked [`UNANSWERED`] with since when;
//! - **`restore_frozen`**, with its `cairn admin unfreeze <row>` hint: each
//!   frozen blob row under every record row of its target whose URI's
//!   latest reversal named its CID, and also alone when that record row is
//!   not frozen, when two or more record rows name it, or when none does;
//! - the `pds_target_unmatched` takedowns and the `takedown_blob_joined`
//!   joins, each as a count with the latest few (not as an alert);
//! - the open re-index notes with **Resolve** (moderator+, a reason
//!   required), and the subjects whose prism restore keeps failing on
//!   prism's side;
//! - the **CDN** invalidations not delivered yet, with their sender, blob,
//!   attempts and last error, and **Retry** on a failed one for a member
//!   holding `takedowns` on its labeler (`POST /ui/cdn/retry`, CSRF), which
//!   recomputes its paths from the current `[cdn]` configuration.
//!
//! A blob's CID is left out ([`CLOSED_BLOB`]) unless a post the member may
//! read ([`crate::model::opened`]) is known to name it: a public one or an
//! open kryphocron one. That is a record the blob is taken down with, or one
//! of the author's taken down or reversed before whose event or stored
//! version names it. An account's or a record's row has no blob.
//!
//! `POST /ui/reindex-note/resolve` (CSRF): moderator+
//! (`ResolveReindexNote`), a non-empty reason; [`reindex::resolve_note`]
//! writes `resolved_by` (the member's DID), `resolved_at` and the reason and
//! logs `reindex_note_resolved`. Answers back to the Outbox screen, or to
//! the subject screen it was posted from.

use std::collections::{BTreeMap, BTreeSet};

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::PgConnection;

use super::status::StatusView;
use super::subject::parse_subject;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::opened::{self, Reader};
use crate::outbox::rows::{self, NoteKind};
use crate::reindex::{self, Resolve};

/// The screen.
pub const OUTBOX_PATH: &str = "/ui/outbox";

/// The Resolve form's target.
pub const RESOLVE_PATH: &str = "/ui/reindex-note/resolve";

/// How many of the unmatched takedowns and joins are listed beside their
/// counts.
pub const LATEST: i64 = 10;

/// A `dead` or `reconcile_failed` reversal's mark.
pub const RELEASED_UNCONFIRMED: &str = "label released, PDS not confirmed";

/// The mark of a row whose target does not answer, before when that began.
/// cairn keeps trying it for a day.
pub const UNANSWERED: &str = "not answering";

/// In place of the CID of a blob no post the member may read names.
pub const CLOSED_BLOB: &str = "(of a closed post)";

fn when(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// One outbox row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowLine {
    /// The row id.
    pub id: i64,
    /// `account`, `record` or `blob`.
    pub kind: String,
    /// The DID, URI or `did` + blob CID.
    pub subject: String,
    /// The target's URL.
    pub target: String,
    /// "taken down" or "lifted": what cairn wants at the PDS.
    pub wants: String,
    /// [`RELEASED_UNCONFIRMED`], or empty.
    pub mark: String,
    /// The operator's command for it, or empty.
    pub hint: String,
}

/// A frozen record or account row with the frozen blob rows under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenGroup {
    /// The record or account row.
    pub head: RowLine,
    /// The head row is itself frozen.
    pub head_frozen: bool,
    /// The frozen blob rows listed under it.
    pub blobs: Vec<RowLine>,
}

/// One open re-index note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxNoteLine {
    /// The note id.
    pub id: i64,
    /// Its subject (a DID or at-URI).
    pub subject: String,
    /// Its words.
    pub text: String,
    /// prism's last answer behind it, or empty.
    pub prism_last_answer: String,
    /// When written.
    pub at: String,
}

/// Everything the screen shows; plain data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboxView {
    /// Pending rows.
    pub pending: Vec<RowLine>,
    /// `dead` rows.
    pub dead: Vec<RowLine>,
    /// `reconcile_failed` rows.
    pub reconcile_failed: Vec<RowLine>,
    /// Frozen rows grouped under their record or account row.
    pub frozen: Vec<FrozenGroup>,
    /// Frozen blob rows listed alone.
    pub frozen_alone: Vec<RowLine>,
    /// Rows the PDS confirmed (not listed).
    pub settled: i64,
    /// `pds_target_unmatched` takedowns.
    pub unmatched_count: i64,
    /// The latest of them.
    pub unmatched: Vec<String>,
    /// `takedown_blob_joined` joins.
    pub joined_count: i64,
    /// The latest of them.
    pub joined: Vec<String>,
    /// The open re-index notes.
    pub notes: Vec<OutboxNoteLine>,
    /// Subjects whose prism restore keeps failing on prism's side.
    pub failing: Vec<String>,
    /// The CDN invalidations not delivered yet: pending, then failed.
    pub cdn: Vec<CdnLine>,
}

/// How many CDN invalidations the screen lists.
pub const CDN_LISTED: i64 = 200;

/// The CDN section's Retry form's target.
pub const CDN_RETRY_PATH: &str = "/ui/cdn/retry";

/// One CDN invalidation not delivered yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdnLine {
    /// The row id.
    pub id: i64,
    /// Its labeler.
    pub labeler_id: i64,
    /// The sender's name.
    pub sender: String,
    /// The author's DID.
    pub did: String,
    /// The blob CID.
    pub cid: String,
    /// `pending` or `failed`.
    pub state: String,
    /// Attempts made.
    pub attempts: i32,
    /// The last error (a status and code), or empty.
    pub last_error: String,
    /// The member may retry it (a failed row, `takedowns` on its labeler).
    pub retry: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct Row {
    id: i64,
    kind: String,
    target_did: String,
    target_url: String,
    did: String,
    uri: Option<String>,
    blob_cid: Option<String>,
    applied: bool,
    confirmed: bool,
    uncertain: bool,
    dead: bool,
    reconcile_failed: bool,
    restore_frozen: bool,
    target_kind: String,
    unanswered_since: Option<DateTime<Utc>>,
    parents: Vec<String>,
}

/// The record a blob row's parent entry (`<labeler> <uri>`) names.
fn parent_uri(p: &str) -> &str {
    p.split_once(' ').map_or(p, |(_, u)| u)
}

impl Row {
    /// Nothing is left to do for it, so it is only counted.
    fn settled(&self) -> bool {
        self.confirmed
            && !self.uncertain
            && !self.dead
            && !self.reconcile_failed
            && !self.restore_frozen
    }

    fn line(&self) -> RowLine {
        let subject = match (&self.uri, &self.blob_cid) {
            (Some(u), _) => u.clone(),
            (None, Some(c)) => format!("{} blob {c}", self.did),
            (None, None) => self.did.clone(),
        };
        let mark = if !self.applied && (self.dead || self.reconcile_failed) {
            RELEASED_UNCONFIRMED.to_owned()
        } else if let Some(since) = self.unanswered_since.filter(|_| !self.restore_frozen) {
            format!("{UNANSWERED} since {}", when(since))
        } else {
            String::new()
        };
        let hint = if self.restore_frozen {
            format!("cairn admin unfreeze {}", self.id)
        } else if self.dead || self.reconcile_failed {
            format!("cairn admin retry {}", self.id)
        } else {
            String::new()
        };
        RowLine {
            id: self.id,
            kind: self.kind.clone(),
            subject,
            // The target and its kind.
            target: if self.target_kind == "appview" {
                format!("{} (AppView)", self.target_url)
            } else {
                self.target_url.clone()
            },
            wants: if self.applied { "taken down" } else { "lifted" }.to_owned(),
            mark,
            hint,
        }
    }
}

/// An enforcement row's subject as the screen shows it: the record's URI,
/// else the account's DID (only an account or a record writes these rows).
fn subject_of(did: &str, uri: Option<&str>) -> String {
    crate::model::subject::Enforceable::from_enforcement_row(did, uri)
        .label_uri()
        .to_owned()
}

/// Leave out the blob CID of every listed row of `rows` that no post `reader`
/// may read is known to name (module docs).
async fn cover(
    conn: &mut PgConnection,
    reader: Reader<'_>,
    rows: &mut [Row],
) -> Result<(), sqlx::Error> {
    let parents: Vec<&str> = rows
        .iter()
        .flat_map(|r| r.parents.iter().map(|p| parent_uri(p)))
        .collect();
    let open = opened::may_read_among(&mut *conn, reader, &parents).await?;
    let mut left: Vec<&mut Row> = rows
        .iter_mut()
        .filter(|r| r.blob_cid.is_some() && !r.settled())
        .filter(|r| !r.parents.iter().any(|p| open.has(parent_uri(p))))
        .collect();
    if left.is_empty() {
        return Ok(());
    }
    // A reversal takes its record off the row, so the events say which did.
    let dids: Vec<String> = left.iter().map(|r| r.did.clone()).collect();
    let events: Vec<(String, Option<String>, Vec<String>)> = sqlx::query_as(
        "SELECT DISTINCT subject_did, subject_uri, subject_blob_cids FROM moderation_event
         WHERE action IN ('modEventTakedown', 'modEventReverseTakedown')
           AND subject_did = ANY($1)",
    )
    .bind(&dids)
    .fetch_all(&mut *conn)
    .await?;
    let uris: Vec<&str> = events.iter().filter_map(|e| e.1.as_deref()).collect();
    let open = opened::may_read_among(&mut *conn, reader, &uris).await?;
    let mut named: BTreeSet<(&str, String)> = BTreeSet::new();
    let mut posts: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (did, uri, cids) in &events {
        if let Some(uri) = uri.as_deref().filter(|u| open.has(u)) {
            posts.insert((did, uri));
            named.extend(cids.iter().map(|c| (did.as_str(), c.clone())));
        }
    }
    // An event that pushed nothing to a PDS lists no blob; the versions do.
    for (did, uri) in posts {
        let held = rows::covered_set(&mut *conn, uri).await?;
        named.extend(held.cids.into_iter().map(|c| (did, c)));
    }
    for r in &mut left {
        let known = r
            .blob_cid
            .as_ref()
            .is_some_and(|c| named.contains(&(r.did.as_str(), c.clone())));
        if !known {
            r.blob_cid = Some(CLOSED_BLOB.to_owned());
        }
    }
    Ok(())
}

impl OutboxView {
    /// Read the screen's rows for the member `viewer`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn gather(conn: &mut PgConnection, viewer: &str) -> Result<Self, sqlx::Error> {
        let mut v = Self::default();
        let reader = Reader::Member(viewer);
        let mut rows: Vec<Row> = sqlx::query_as(
            "SELECT id, kind, target_did, target_url, did, uri, blob_cid, applied,
                    pushed_generation >= generation AS confirmed,
                    isfinite(uncertain_until) AS uncertain,
                    dead, reconcile_failed, restore_frozen, target_kind,
                    CASE WHEN isfinite(unanswered_since) THEN unanswered_since END
                        AS unanswered_since,
                    parents
             FROM enforcement_outbox ORDER BY id",
        )
        .fetch_all(&mut *conn)
        .await?;
        // The frozen blobs' record rows are found by their CIDs.
        let cids: BTreeMap<i64, Option<String>> =
            rows.iter().map(|r| (r.id, r.blob_cid.clone())).collect();
        cover(&mut *conn, reader, &mut rows).await?;
        let by_id: BTreeMap<i64, &Row> = rows.iter().map(|r| (r.id, r)).collect();
        let mut groups: BTreeMap<i64, FrozenGroup> = BTreeMap::new();
        for r in &rows {
            if r.restore_frozen {
                if r.kind != "blob" {
                    groups.entry(r.id).or_insert_with(|| FrozenGroup {
                        head: r.line(),
                        head_frozen: true,
                        blobs: Vec::new(),
                    });
                }
            } else if r.dead {
                v.dead.push(r.line());
            } else if r.reconcile_failed {
                v.reconcile_failed.push(r.line());
            } else if r.settled() {
                v.settled += 1;
            } else {
                v.pending.push(r.line());
            }
        }
        for b in rows.iter().filter(|r| r.restore_frozen && r.kind == "blob") {
            let parents: Vec<i64> = sqlx::query_scalar(
                "SELECT r.id FROM enforcement_outbox r
                 WHERE r.kind = 'record' AND r.target_did = $1
                   AND $2 = ANY (coalesce((
                       SELECT subject_blob_cids FROM moderation_event
                       WHERE action = 'modEventReverseTakedown' AND subject_uri = r.uri
                       ORDER BY id DESC LIMIT 1), '{}'))
                 ORDER BY r.id",
            )
            .bind(&b.target_did)
            .bind(cids.get(&b.id).cloned().flatten())
            .fetch_all(&mut *conn)
            .await?;
            let mut alone = parents.len() != 1;
            for p in &parents {
                let Some(head) = by_id.get(p) else {
                    continue;
                };
                if !head.restore_frozen {
                    alone = true;
                }
                groups
                    .entry(*p)
                    .or_insert_with(|| FrozenGroup {
                        head: head.line(),
                        head_frozen: head.restore_frozen,
                        blobs: Vec::new(),
                    })
                    .blobs
                    .push(b.line());
            }
            if alone {
                v.frozen_alone.push(b.line());
            }
        }
        v.frozen = groups.into_values().collect();

        let (n, latest) = rows::notes(&mut *conn, NoteKind::PdsTargetUnmatched, LATEST).await?;
        v.unmatched_count = n;
        v.unmatched = latest
            .iter()
            .map(|u| {
                format!(
                    "{} at {}: takedown #{} was label-only (PDS {})",
                    subject_of(&u.did, u.uri.as_deref()),
                    when(u.created_at),
                    u.event_id.unwrap_or_default(),
                    u.pds_url.as_deref().unwrap_or("not named")
                )
            })
            .collect();
        let (n, latest) = rows::notes(&mut *conn, NoteKind::TakedownBlobJoined, LATEST).await?;
        v.joined_count = n;
        let named: Vec<&str> = latest.iter().filter_map(|j| j.uri.as_deref()).collect();
        let open = opened::may_read_among(&mut *conn, reader, &named).await?;
        v.joined = latest
            .iter()
            .map(|j| {
                format!(
                    "{} at {}: blob {} joined its takedown at {}",
                    subject_of(&j.did, j.uri.as_deref()),
                    when(j.created_at),
                    if j.uri.as_deref().is_none_or(|u| open.has(u)) {
                        j.blob_cid.as_deref().unwrap_or_default()
                    } else {
                        CLOSED_BLOB
                    },
                    j.target_did.as_deref().unwrap_or_default()
                )
            })
            .collect();
        v.notes = reindex::all_shown_notes(&mut *conn)
            .await?
            .iter()
            .map(|n| OutboxNoteLine {
                id: n.id,
                subject: subject_of(&n.subject_did, n.subject_uri.as_deref()),
                text: reindex::note_text(n),
                prism_last_answer: n.prism_last_answer.clone().unwrap_or_default(),
                at: when(n.created_at),
            })
            .collect();
        v.failing = reindex::failing_restores(&mut *conn)
            .await?
            .iter()
            .map(|(d, u)| subject_of(d, u.as_deref()))
            .collect();
        let cdn: Vec<crate::cdn::worker::RowView> = sqlx::query_as(&format!(
            "SELECT {} FROM cdn_invalidation i WHERE i.state <> 'done'
             ORDER BY i.state DESC, i.id DESC LIMIT $1",
            crate::cdn::worker::ROW_VIEW_COLUMNS
        ))
        .bind(CDN_LISTED)
        .fetch_all(&mut *conn)
        .await?;
        // The record each invalidation's takedown is about.
        let events: Vec<i64> = cdn.iter().map(|r| r.event_id).collect();
        let about: BTreeMap<i64, String> = sqlx::query_as::<_, (i64, Option<String>)>(
            "SELECT id, subject_uri FROM moderation_event WHERE id = ANY($1)",
        )
        .bind(&events)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .filter_map(|(id, uri)| Some((id, uri?)))
        .collect();
        let named: Vec<&str> = about.values().map(String::as_str).collect();
        let open = opened::may_read_among(&mut *conn, reader, &named).await?;
        v.cdn = cdn
            .into_iter()
            .map(|mut r| {
                if about.get(&r.event_id).is_some_and(|u| !open.has(u)) {
                    CLOSED_BLOB.clone_into(&mut r.blob_cid);
                }
                r
            })
            .map(|r| CdnLine {
                id: r.id,
                labeler_id: r.labeler_id,
                sender: crate::cdn::Sender::parse(&r.sender)
                    .map_or(r.sender.clone(), |s| s.label().to_owned()),
                did: r.did,
                cid: r.blob_cid,
                state: r.state,
                attempts: r.attempts,
                last_error: r.last_error.unwrap_or_default(),
                retry: false,
            })
            .collect();
        Ok(v)
    }
}

/// The Outbox screen.
#[derive(Template)]
#[template(path = "outbox.html")]
pub struct OutboxTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// The rows.
    pub view: &'a OutboxView,
    /// The member may resolve notes.
    pub can_resolve: bool,
    /// [`reindex::PRISM_RESTORE_FAILING`].
    pub failing_text: &'a str,
}

/// `GET /ui/outbox`.
pub async fn outbox(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let view = async {
        let mut c = st.pool.acquire().await?;
        OutboxView::gather(&mut c, &s.did).await
    };
    let mut view = match view.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    // Retry is offered on the selected labeler's failed rows to a
    // `takedowns` holder; the POST checks again.
    let can_retry = s.role.has(Permission::Takedowns);
    for l in &mut view.cdn {
        l.retry = can_retry && l.state == "failed" && l.labeler_id == s.labeler_id;
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &OutboxTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            view: &view,
            can_resolve: s.role.has(Permission::ReindexResolve),
            failing_text: reindex::PRISM_RESTORE_FAILING,
        },
    ))
}

/// `POST /ui/cdn/retry` (CSRF): a failed CDN invalidation requeued, its
/// paths recomputed from the current `[cdn]` configuration, for a member
/// holding `takedowns` on the row's labeler. Answers back to the Outbox
/// screen with the `done` notice.
pub async fn cdn_retry(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    use crate::cdn::worker::{self, Retried};
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let id = url::form_urlencoded::parse(&body)
        .find(|(k, _)| k == "id")
        .and_then(|(_, v)| v.trim().parse::<i64>().ok());
    let Some(id) = id else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "No invalidation named.",
        ));
    };
    let allowed = async {
        let mut c = st.pool.acquire().await?;
        let labeler: Option<i64> =
            sqlx::query_scalar("SELECT labeler_id FROM cdn_invalidation WHERE id = $1")
                .bind(id)
                .fetch_optional(&mut *c)
                .await?;
        let Some(labeler) = labeler else {
            return Ok::<_, sqlx::Error>(None);
        };
        let grants = crate::auth::roles::grants_on(&mut c, &s.did, labeler).await?;
        Ok(Some(grants.is_some_and(|g| g.has(Permission::Takedowns))))
    };
    match allowed.await {
        Ok(None) => {
            return no_store(page(
                StatusCode::NOT_FOUND,
                "refused",
                "No such invalidation.",
            ));
        }
        Ok(Some(false)) => {
            tracing::warn!(event = "ui_cdn_retry_refused", did = %s.did, row = id);
            return no_store(page(
                StatusCode::FORBIDDEN,
                "refused",
                "Only a member who can take things down on this labeler can retry it.",
            ));
        }
        Ok(Some(true)) => {}
        Err(e) => return Error::from(e).into_response(),
    }
    match worker::retry(&st.pool, &st.panel.cdn, id, Utc::now()).await {
        Ok(Retried::Requeued { .. }) => {
            no_store(see_other(&format!("{OUTBOX_PATH}?outcome=done#cdn")))
        }
        Ok(Retried::NotFound) => no_store(page(
            StatusCode::NOT_FOUND,
            "refused",
            "No such invalidation.",
        )),
        Ok(Retried::NotFailed) => no_store(page(
            StatusCode::CONFLICT,
            "refused",
            "The invalidation has not failed.",
        )),
        Err(e) => Error::from(e).into_response(),
    }
}

/// `POST /ui/reindex-note/resolve`.
pub async fn resolve(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    if !s.role.has(Permission::ReindexResolve) {
        tracing::warn!(event = "ui_reindex_note_resolve_refused", did = %s.did, role = s.role.as_str());
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Only a moderator or admin can resolve a re-index note.",
        ));
    }
    let field = |name: &str| {
        url::form_urlencoded::parse(&body)
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default()
    };
    let Ok(id) = field("id").trim().parse::<i64>() else {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", "No note named."));
    };
    let reason = field("reason");
    let reason = reason.trim();
    if reason.is_empty() {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Resolving a note needs a reason.",
        ));
    }
    let back = match parse_subject(&field("subject")) {
        Some(subject) => super::nav::subject_link(&subject),
        None => OUTBOX_PATH.to_owned(),
    };
    match reindex::resolve_note(&st.pool, id, &s.did, reason).await {
        Ok(Resolve::Resolved) => no_store(see_other(&back)),
        Ok(Resolve::NotFound) => no_store(page(StatusCode::NOT_FOUND, "refused", "No such note.")),
        Ok(Resolve::AlreadyResolved) => no_store(page(
            StatusCode::CONFLICT,
            "refused",
            "The note was already resolved.",
        )),
        Err(e) => Error::from(e).into_response(),
    }
}
