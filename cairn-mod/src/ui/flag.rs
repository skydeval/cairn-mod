//! The flag: an Umbrae moderation labeler's moderator reports a subject to
//! a public moderation labeler's moderators, who act. There is no XRPC
//! method for it.
//!
//! The action panel of a session on an Umbrae moderation labeler offers it
//! to a member holding `cases.triage` there: a target (any active public
//! moderation labeler), a reason type from the target's reasons, a comment
//! for the target's moderators, and whether to escalate the target's case
//! too, which takes effect only where the member also holds `cases.triage`
//! on the target. `POST /ui/subject/flag` (CSRF) checks all of that again
//! and files it through [`crate::intake::Intake::file_flag`], in one
//! transaction.
//!
//! The panel shows the subject's flags from the labeler as "Flagged to
//! `<target>`"; a member with a role on the target also sees the target
//! case's state, read live from its status row.

#![deny(clippy::wildcard_enum_match_arm)]

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::PgConnection;

use super::actions::{ActionPanel, Fields};
use super::session::Session;
use super::subject::parse_subject_in;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, see_other, signed_in};
use crate::auth::roles::{self, Permission};
use crate::error::{Error, XrpcError};
use crate::intake::flag::Flag;
use crate::model::labeler::umbrae_gate;
use crate::model::subject::keys::{EventKey, StatusKey};
use crate::model::subject::{Subject, SubjectKind};

/// The flag form's target.
pub const FLAG_PATH: &str = "/ui/subject/flag";

/// The active public moderation labelers a flag may go to, over `labeler
/// l`.
pub(crate) const TARGET_SQL: &str =
    "l.umbrae_id IS NULL AND l.kind = 'moderation' AND l.state = 'active'
     AND l.hidden_at IS NULL
     AND EXISTS (SELECT 1 FROM labeler_identity i
                 WHERE i.labeler_id = l.id AND i.side = 'public')";

/// One reason the flag form offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReasonChoice {
    /// The token.
    pub token: String,
    /// Its name (English first), or the token.
    pub name: String,
}

/// One labeler the flag form offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlagTarget {
    /// `labeler.id`.
    pub id: i64,
    /// Its display name.
    pub name: String,
    /// Its reasons.
    pub reasons: Vec<ReasonChoice>,
    /// The member holds `cases.triage` on it.
    pub can_escalate: bool,
}

/// One flag of the subject, as the panel shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlagLine {
    /// The target's display name.
    pub target: String,
    /// The target case's review state, for a member with a role on the
    /// target; else empty.
    pub state: String,
}

#[derive(Debug, sqlx::FromRow)]
struct FlagRow {
    target_id: i64,
    target_name: String,
    #[sqlx(flatten)]
    key: EventKey,
    report_did: String,
    report_path: String,
}

/// Whether `subject` can be flagged: an account, a record or an Umbrae post
/// (an Umbrae labeler acts on no chat subject).
fn flaggable(subject: &Subject) -> bool {
    match subject.kind() {
        SubjectKind::Account | SubjectKind::Record(_) | SubjectKind::Umbrae(_) => true,
        SubjectKind::Message { .. } | SubjectKind::Convo { .. } => false,
    }
}

/// The flag parts of the panel for session `s` on an Umbrae moderation
/// labeler: the subject's flags, and the form's targets for a member
/// holding `cases.triage`.
///
/// # Errors
///
/// A database error.
pub(crate) async fn panel_parts(
    conn: &mut PgConnection,
    s: &Session,
    subject: &Subject,
    p: &mut ActionPanel,
) -> Result<(), sqlx::Error> {
    if !umbrae_gate::SUPPORTED || !flaggable(subject) {
        return Ok(());
    }
    let rows: Vec<FlagRow> = sqlx::query_as(
        "SELECT f.target_id, t.display_name AS target_name,
                e.subject_did, e.subject_type, e.subject_record_path, e.subject_uri,
                e.subject_message_id, e.subject_convo_id,
                r.subject_did AS report_did, r.subject_record_path AS report_path
         FROM umbrae_flag f
         JOIN labeler t ON t.id = f.target_id
         JOIN moderation_event e ON e.id = f.escalate_event
         JOIN moderation_event r ON r.id = f.report_event
         WHERE f.labeler_id = $1 AND e.subject_did = $2
         ORDER BY f.id",
    )
    .bind(s.labeler_id)
    .bind(subject.did())
    .fetch_all(&mut *conn)
    .await?;
    let key = subject.status_key();
    for r in rows.iter().filter(|r| r.key.status_key() == key) {
        let mut state = String::new();
        if roles::grants_on(&mut *conn, &s.did, r.target_id)
            .await?
            .is_some()
        {
            let k = StatusKey::new(&r.report_did, &r.report_path, "").pred("");
            let st: Option<String> = k
                .bind(
                    sqlx::query_scalar(&format!(
                        "SELECT review_state FROM moderation_subject_status
                         WHERE labeler_id = $1 AND {}",
                        k.render(2)
                    ))
                    .bind(r.target_id),
                )
                .fetch_optional(&mut *conn)
                .await?;
            state = st.unwrap_or_default();
        }
        p.flags.push(FlagLine {
            target: r.target_name.clone(),
            state,
        });
    }
    if !s.role.has(Permission::CasesTriage) {
        return Ok(());
    }
    let targets: Vec<(i64, String)> = sqlx::query_as(&format!(
        "SELECT l.id, l.display_name FROM labeler l WHERE {TARGET_SQL} ORDER BY l.id"
    ))
    .fetch_all(&mut *conn)
    .await?;
    for (id, name) in targets {
        let list = crate::model::labeler::store::reasons(&mut *conn, id).await?;
        let reasons = list
            .reasons
            .iter()
            .filter(|r| list.accepts(&r.token))
            .map(|r| ReasonChoice {
                token: r.token.clone(),
                name: r
                    .locales
                    .iter()
                    .find(|l| l.lang == "en")
                    .or_else(|| r.locales.first())
                    .map_or_else(|| r.token.clone(), |l| l.name.clone()),
            })
            .collect();
        let can_escalate = roles::grants_on(&mut *conn, &s.did, id)
            .await?
            .is_some_and(|g| g.has(Permission::CasesTriage));
        p.flag_escalate |= can_escalate;
        p.flag_targets.push(FlagTarget {
            id,
            name,
            reasons,
            can_escalate,
        });
    }
    Ok(())
}

fn refused(status: StatusCode, msg: &str) -> Response {
    no_store(page(status, "refused", msg))
}

fn refusal(e: &XrpcError) -> Response {
    let b = e.body();
    let msg = b.message.as_deref().unwrap_or(b.error.as_ref());
    refused(e.status(), &format!("{}: {msg}", b.error))
}

/// `POST /ui/subject/flag` (module docs).
pub async fn flag(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let f = Fields::parse(&body);
    let s = match super::subject::parse_subject(f.get("subject")) {
        Some(subject) => match super::layer::for_subject(&st.pool, &s, &subject).await {
            Ok(s) => s,
            Err(e) => return Error::from(e).into_response(),
        },
        None => s,
    };
    match file(&st, &s, &f).await {
        Ok(Ok(back)) => no_store(see_other(&back)),
        Ok(Err(r)) => r,
        Err(e) => Error::from(e).into_response(),
    }
}

/// The flag of form `f` for session `s`: where to go back to, a refusal
/// page, or a database error.
async fn file(
    st: &UiState,
    s: &Session,
    f: &Fields,
) -> Result<Result<String, Response>, sqlx::Error> {
    let mut conn = st.pool.acquire().await?;
    // The session's labeler: an active Umbrae moderation labeler.
    let labeler: Option<(Option<String>, String, String)> =
        sqlx::query_as("SELECT umbrae_id, kind, state FROM labeler WHERE id = $1")
            .bind(s.labeler_id)
            .fetch_optional(&mut *conn)
            .await?;
    let umbrae = matches!(&labeler, Some((Some(u), kind, state))
        if umbrae_gate::loadable(Some(u.as_str())) && umbrae_gate::SUPPORTED
            && kind == "moderation" && state == "active");
    if !umbrae {
        return Ok(Err(refused(
            StatusCode::BAD_REQUEST,
            "Select an active Umbrae moderation labeler to flag a subject.",
        )));
    }
    if !s.role.has(Permission::CasesTriage) {
        return Ok(Err(refused(
            StatusCode::FORBIDDEN,
            "This needs the cases.triage permission.",
        )));
    }
    let Some(subject) = parse_subject_in(f.get("subject"), None).filter(flaggable) else {
        return Ok(Err(refused(
            StatusCode::BAD_REQUEST,
            "Not an account, a record or an Umbrae post.",
        )));
    };
    let target: Option<(i64, String)> = match f.get("target").trim().parse::<i64>() {
        Ok(id) => {
            sqlx::query_as(&format!(
                "SELECT l.id, l.display_name FROM labeler l WHERE l.id = $1 AND {TARGET_SQL}"
            ))
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?
        }
        Err(_) => None,
    };
    let Some((target_id, target_name)) = target else {
        return Ok(Err(refused(
            StatusCode::BAD_REQUEST,
            "Pick an active public moderation labeler.",
        )));
    };
    let reason = f.get("reason").trim().to_owned();
    let reasons = crate::model::labeler::store::reasons(&mut conn, target_id).await?;
    if let Err(e) = reasons.check(&reason) {
        return Ok(Err(refusal(&e)));
    }
    // Escalating the target's case needs `cases.triage` there; without it
    // the report alone joins the target's queue.
    let escalate_target = f.on("escalate")
        && roles::grants_on(&mut conn, &s.did, target_id)
            .await?
            .is_some_and(|g| g.has(Permission::CasesTriage));
    drop(conn);
    let cid = match subject.kind() {
        SubjectKind::Record(_) | SubjectKind::Umbrae(_) => f.text("cid"),
        SubjectKind::Account | SubjectKind::Message { .. } | SubjectKind::Convo { .. } => None,
    };
    let Some(svc) = &st.service else {
        return Ok(Err(refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Events cannot be written here.",
        )));
    };
    let back = super::nav::subject_link(&subject);
    let flag = Flag {
        labeler_id: s.labeler_id,
        target_id,
        target_name,
        subject,
        cid,
        moderator: s.did.clone(),
        reason_type: reason,
        comment: f.text("comment"),
        escalate_target,
    };
    match svc.flag(flag).await {
        Ok(done) => {
            tracing::debug!(
                event = "ui_flag_filed",
                labeler_id = s.labeler_id,
                target_id,
                flag_id = done.flag_id
            );
            Ok(Ok(back))
        }
        Err(e) => {
            tracing::debug!(
                event = "ui_flag_refused",
                labeler_id = s.labeler_id,
                target_id,
                error = %e.body().error
            );
            Ok(Err(refusal(&e)))
        }
    }
}
