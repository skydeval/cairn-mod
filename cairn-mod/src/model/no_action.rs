//! The `no-action` tag: a team's mark that a subject is to be left alone.
//!
//! A subject is marked when its own status or its account's carries the tag,
//! on the labeler or its Umbrae layer. The mark is a warning on the subject's
//! screens, and it stops a workspace batch: with one marked subject in the
//! workspace, only a comment or an escalation runs ([`stops`]). It blocks
//! nothing else; a tag that forbids actions by role is a protected tag
//! ([`super::protected_tags`]).

use sqlx::PgExecutor;

use super::labeler::umbrae_gate;
use super::subject::Subject;

/// The tag.
pub const TAG: &str = "no-action";

/// What a marked subject's screens say.
pub const WARNING: &str = "Tagged no-action, on this subject or its account. Read the account \
     and the team's notes before you act.";

/// Whether a marked subject stops a workspace batch of the event type
/// `action`: every type but a comment, an escalation and a priority score.
#[must_use]
pub fn stops(action: &str) -> bool {
    !matches!(
        action,
        "modEventComment" | "modEventEscalate" | "modEventPriorityScore"
    )
}

/// Which of `subjects` are marked on labeler rows `labelers`, in order.
///
/// # Errors
///
/// A database error.
pub async fn marked(
    conn: impl PgExecutor<'_>,
    labelers: &[i64],
    subjects: &[&Subject],
) -> Result<Vec<bool>, sqlx::Error> {
    let (mut dids, mut paths, mut convos) = (Vec::new(), Vec::new(), Vec::new());
    for s in subjects {
        let k = s.status_key();
        let [d, p, c] = k.columns().map(str::to_owned);
        dids.push(d);
        paths.push(p);
        convos.push(c);
    }
    // A message listed without its conversation matches the message in any.
    let hits: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT k.n
         FROM unnest($2::text[], $3::text[], $4::text[])
              WITH ORDINALITY AS k(did, record_path, convo_id, n)
         JOIN moderation_subject_status s ON s.did = k.did
         WHERE s.labeler_id = ANY($1) AND $5 = ANY(s.tags)
           AND ((s.record_path = '' AND s.convo_id = '')
                OR (s.record_path = k.record_path
                    AND (s.convo_id = k.convo_id
                         OR (k.record_path <> '' AND k.convo_id = ''))))",
    )
    .bind(labelers)
    .bind(dids)
    .bind(paths)
    .bind(convos)
    .bind(TAG)
    .fetch_all(conn)
    .await?;
    let mut out = vec![false; subjects.len()];
    for n in hits {
        if let Some(m) = usize::try_from(n - 1).ok().and_then(|i| out.get_mut(i)) {
            *m = true;
        }
    }
    Ok(out)
}

/// The rows a mark is read from for the member `viewer` working on labeler
/// row `labeler_id`: the labeler's own and its active Umbrae layer's, those
/// the member sees.
///
/// # Errors
///
/// A database error.
pub async fn labeler_rows(
    conn: impl PgExecutor<'_>,
    labeler_id: i64,
    viewer: &str,
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(&format!(
        "SELECT l.id FROM labeler l
         JOIN labeler b ON coalesce(b.umbrae_twin_of, b.id) = coalesce(l.umbrae_twin_of, l.id)
         WHERE b.id = $1 AND (l.id = $1 OR (l.state = 'active' AND {}))",
        umbrae_gate::sees_sql("l", "$2")
    ))
    .bind(labeler_id)
    .bind(viewer)
    .fetch_all(conn)
    .await
}
