//! One labeler on three layers: Public, Kryphocron and Umbrae.
//!
//! A moderation labeler's Umbrae layer is a labeler row of its own
//! (`labeler.umbrae_twin_of`), but the screens never ask a member to pick
//! it. A request about one subject, or one report, is carried out on the
//! layer that subject belongs to
//! ([`crate::model::labeler::umbrae_gate::acting_for`]): an Umbrae post or
//! repost on the Umbrae layer, everything else on the labeler itself. The
//! session is seated there for that one request ([`for_subject`],
//! [`for_report`]); `ui_session.labeler_id` does not change.
//!
//! The storage rule is unchanged: what is done to an Umbrae subject is stored
//! on the Umbrae layer's row, never on the labeler's own, whose public API
//! and label stream never carry it. The member's grants are the same on
//! both, since an Umbrae layer's team is its labeler's.

#![deny(clippy::wildcard_enum_match_arm)]

use sqlx::PgPool;

use super::session::Session;
use crate::model::labeler::umbrae_gate::{self, Acting};
use crate::model::subject::{HiddenKind, Subject, SubjectKind};

/// Which layer carries out session `s`'s work on `subject`.
///
/// # Errors
///
/// A database error.
pub async fn acting(pool: &PgPool, s: &Session, subject: &Subject) -> Result<Acting, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    umbrae_gate::acting_for(&mut conn, s.labeler_id, subject.hidden_uri().is_some()).await
}

/// Session `s` seated on the layer that carries out its work on `subject`
/// (itself when the subject is its own layer's, and when no layer takes it:
/// the screens then say [`umbrae_gate::NO_UMBRAE_LAYER`]).
///
/// # Errors
///
/// A database error.
pub async fn for_subject(
    pool: &PgPool,
    s: &Session,
    subject: &Subject,
) -> Result<Session, sqlx::Error> {
    Ok(match acting(pool, s, subject).await? {
        Acting::Other(id) => s.seated_on(id),
        Acting::Same | Acting::NoLayer => s.clone(),
    })
}

/// Session `s` seated on report `id`'s labeler when that is the other layer
/// of the session's labeler (its Umbrae layer, or the labeler an Umbrae
/// layer belongs to); `s` itself otherwise, so another labeler's report
/// stays not found.
///
/// # Errors
///
/// A database error.
pub async fn for_report(pool: &PgPool, s: &Session, id: i64) -> Result<Session, sqlx::Error> {
    if !umbrae_gate::SUPPORTED {
        return Ok(s.clone());
    }
    let other: Option<i64> = sqlx::query_scalar(
        "SELECT r.labeler_id FROM report r JOIN labeler rl ON rl.id = r.labeler_id
         WHERE r.id = $1 AND r.labeler_id <> $2 AND rl.state = 'active'
           AND (rl.umbrae_twin_of = $2
                OR rl.id = (SELECT me.umbrae_twin_of FROM labeler me WHERE me.id = $2))",
    )
    .bind(id)
    .bind(s.labeler_id)
    .fetch_optional(pool)
    .await?;
    Ok(other.map_or_else(|| s.clone(), |id| s.seated_on(id)))
}

/// What kind of subject `subject` is, for a log line: never its URI or DID.
pub fn subject_kind(subject: &Subject) -> &'static str {
    match subject.kind() {
        SubjectKind::Account => "account",
        SubjectKind::Record(_) if subject.is_private_post() => "kryphocron_post",
        SubjectKind::Record(_) => "record",
        SubjectKind::Message { .. } => "message",
        SubjectKind::Convo { .. } => "conversation",
        SubjectKind::Hidden(h) => match h.kind() {
            Some(HiddenKind::Post) => "hidden_post",
            Some(HiddenKind::Repost) => "hidden_repost",
            None => "hidden_record",
        },
    }
}
