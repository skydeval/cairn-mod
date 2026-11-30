//! A flag from an Umbrae moderation labeler to a public moderation labeler.
//!
//! An Umbrae labeler takes nothing down. Where a public labeler would, its
//! moderator flags the subject to a public moderation labeler's moderators,
//! who act. [`Intake::file_flag`] writes, in **one** event transaction:
//!
//! 1. on the Umbrae labeler, a `modEventEscalate` on the subject, its
//!    comment "Flagged to `<target>`";
//! 2. on the target, a `modEventReport` with `created_by` the moderator, the
//!    reason type, the moderator's comment and nothing else: served as any
//!    team member's report, with no marker. An Umbrae post is reported as its
//!    author's account, with the post as its `umbrae_evidence` and the
//!    comment ending with [`super::umbrae_report::UMBRAE_ATTACHED`];
//! 3. when asked (and the caller checked the moderator's `cases.triage` on
//!    the target), a `modEventEscalate` on the target's case;
//! 4. the `umbrae_flag` row joining the escalation and the report, the only
//!    link between them.
//!
//! Every refusal comes before any read or write: the comment naming an Umbrae
//! post (`400 UmbraePostUriInText`, since the target's moderators read it
//! through their PDS), an Umbrae post while Umbrae-post reads are off (`400
//! UmbraePostsUnavailable`), the Umbrae labeler's own refusals (a kryphocron
//! post or a chat subject), the target's identity for the subject, and the
//! scope rule for each event.
//!
//! The subject's sources are read once, outside the transaction, when the
//! Umbrae labeler does not track it yet (an Umbrae post through E5 alone).
//! The transaction takes the one per-URI lock: the read's, else the
//! subject's record URI.

use tokio::time::Instant;

use super::emit::{EmitOptions, check_umbrae, public_texts, write_umbrae_evidence};
use super::umbrae_report::umbrae_report_comment;
use super::{AuthorResolver, Intake, db_error, event_error, is_tracked, record_uri, tx_error};
use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::model::events::{Event, EventType, write_event};
use crate::model::labeler::umbrae_gate;
use crate::model::labels::Labelers;
use crate::model::scope::{self, MembershipSource};
use crate::model::snapshot::chain::{self, AppviewSource, IndexSource};
use crate::model::subject::{Subject, UmbraeUri};
use crate::outbox::rows::TargetResolver;

/// What a flag files.
#[derive(Debug, Clone)]
pub struct Flag {
    /// The Umbrae moderation labeler flagging.
    pub labeler_id: i64,
    /// The public moderation labeler flagged to.
    pub target_id: i64,
    /// The target's display name, for the escalation's comment.
    pub target_name: String,
    /// The Umbrae case's subject.
    pub subject: Subject,
    /// A record subject's version, when the moderator named one.
    pub cid: Option<String>,
    /// The flagging moderator.
    pub moderator: String,
    /// A reason type from the target's reasons (checked by the caller).
    pub reason_type: String,
    /// The comment for the target's moderators.
    pub comment: Option<String>,
    /// Escalate the target's case too (the caller checked the moderator's
    /// `cases.triage` on the target).
    pub escalate_target: bool,
}

/// What a flag wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flagged {
    /// The Umbrae labeler's escalation.
    pub escalate_event: i64,
    /// The target's report.
    pub report_event: i64,
    /// The target's escalation, when asked.
    pub target_escalate_event: Option<i64>,
    /// The `umbrae_flag` row.
    pub flag_id: i64,
}

/// The escalation comment on the Umbrae case.
pub fn flagged_comment(target_name: &str) -> String {
    format!("Flagged to {target_name}")
}

impl Flag {
    /// The three events, unwritten: the Umbrae escalation, the target's
    /// report (on the author's account for an Umbrae post), and the target's
    /// escalation when asked; and the Umbrae post carried as evidence.
    fn events(&self) -> Result<(Event, Event, Option<Event>, Option<UmbraeUri>), XrpcError> {
        let mut esc = Event::new(EventType::Escalate, self.subject.clone(), &self.moderator);
        esc.labeler_id = self.labeler_id;
        esc.subject_cid.clone_from(&self.cid);
        esc.comment = Some(flagged_comment(&self.target_name));
        let umbrae = self.subject.umbrae_uri().cloned();
        let (subject, comment, cid) = match &umbrae {
            Some(h) => {
                let author = h.author().ok_or_else(|| {
                    XrpcError::invalid_request("this Umbrae post cannot be acted on here")
                })?;
                let account = Subject::account(author).map_err(XrpcError::from)?;
                (
                    account,
                    Some(umbrae_report_comment(self.comment.as_deref())),
                    None,
                )
            }
            None => (self.subject.clone(), self.comment.clone(), self.cid.clone()),
        };
        let mut report = Event::new(EventType::Report, subject.clone(), &self.moderator);
        report.labeler_id = self.target_id;
        report.report_type = Some(self.reason_type.clone());
        report.comment = comment;
        report.subject_cid.clone_from(&cid);
        let target_esc = self.escalate_target.then(|| {
            let mut e = Event::new(EventType::Escalate, subject, &self.moderator);
            e.labeler_id = self.target_id;
            e.subject_cid = cid;
            e
        });
        Ok((esc, report, target_esc, umbrae))
    }
}

impl<M, I, R, A, D> Intake<M, I, R, A, D>
where
    M: MembershipSource,
    I: IndexSource,
    R: RecordSource,
    A: AppviewSource,
    D: AuthorResolver + TargetResolver,
{
    /// File `flag` (module docs). The caller has checked that the flagging
    /// labeler is an active Umbrae moderation labeler on which the moderator
    /// holds `cases.triage`, that the target is an active public moderation
    /// labeler, and that the reason type is one of the target's.
    ///
    /// # Errors
    ///
    /// The refusals of the module docs, `503 SubjectBusy`, or `500`; none
    /// writes a row.
    pub async fn file_flag(
        &self,
        flag: &Flag,
        labelers: &Labelers,
        background: &I,
        deadline: Instant,
    ) -> Result<Flagged, XrpcError> {
        if let Some(c) = &flag.comment {
            umbrae_gate::check_public_text([c.as_str()])?;
        }
        let (esc, report, target_esc, umbrae) = flag.events()?;
        let evidence = umbrae.map(|h| (h, flag.cid.clone()));
        check_umbrae(&esc, None, self.config.prism.umbrae_posts)?;
        check_umbrae(&report, evidence.as_ref(), self.config.prism.umbrae_posts)?;
        // Each event's first checks: the Umbrae labeler's refusals; the target's
        // identity for the subject, and its text.
        if labelers.umbrae_id(flag.labeler_id).is_none() {
            return Err(XrpcError::invalid_request("labeler not available"));
        }
        umbrae_gate::admit_event(&esc)?;
        if labelers.umbrae_id(flag.target_id).is_some() {
            return Err(XrpcError::invalid_request("labeler not available"));
        }
        labelers
            .route(flag.target_id, &report.subject)
            .map_err(crate::model::labels::RouteError::to_xrpc)?;
        umbrae_gate::check_public_text(public_texts(&report))?;
        // Scope, with the mode read once, for each event.
        let mode = self.scope.current().mode;
        let tracked = is_tracked(&self.pool, flag.labeler_id, &esc.subject)
            .await
            .map_err(db_error)?;
        scope::enforce(
            &mode,
            scope::emit_path(&esc),
            &esc.subject,
            tracked,
            &*self.membership,
        )
        .await?;
        let on_target = is_tracked(&self.pool, flag.target_id, &report.subject)
            .await
            .map_err(db_error)?;
        for ev in std::iter::once(&report).chain(target_esc.as_ref()) {
            scope::enforce(
                &mode,
                scope::emit_path(ev),
                &ev.subject,
                on_target,
                &*self.membership,
            )
            .await?;
        }
        // The reads, with no lock held: the subject as the Umbrae labeler
        // does not track it yet.
        let (reads, pre) = if tracked {
            (None, Vec::new())
        } else {
            let uri = record_uri(&esc.subject);
            let pre = self.tracked.pre_add(uri.as_deref(), esc.subject.did());
            let reads = self
                .reads_for(&esc.subject, esc.subject_cid.as_deref(), deadline)
                .await
                .map_err(db_error)?;
            (reads, vec![pre])
        };
        let opts = EmitOptions {
            outside: Default::default(),
            labelers,
            deadline,
            interactive_first: 0,
            background,
            cascade: false,
            caller: None,
            scheduled: None,
            mailer: None,
            audience: None,
            umbrae_evidence: None,
        };
        let (reads, esc, report, target_esc, evidence) = (
            reads.as_ref(),
            &esc,
            &report,
            target_esc.as_ref(),
            evidence.as_ref(),
        );
        let flagged = self
            .run_tx(&opts, pre, |mut tx| async move {
                let r: Result<Flagged, XrpcError> = async {
                    // The one per-URI lock: the read's, else the record's.
                    if let Some(r) = reads {
                        tx.lock_uri(&r.uri).await.map_err(tx_error)?;
                        let input = r.input(&self.config.snapshot.public_sources);
                        chain::apply_read(tx.conn(), &input, &r.outcome, true, &*self.own)
                            .await
                            .map_err(db_error)?;
                    } else if let Some(u) = record_uri(&esc.subject) {
                        tx.lock_uri(&u).await.map_err(tx_error)?;
                    }
                    let escalated = write_event(&mut tx, esc).await.map_err(event_error)?;
                    let filed = self
                        .write_report_event(&mut tx, report, None, false, &None)
                        .await?;
                    if let Some(e) = evidence {
                        write_umbrae_evidence(&mut tx, filed.event_id, e).await?;
                    }
                    let target_escalated = match target_esc {
                        Some(e) => {
                            Some(write_event(&mut tx, e).await.map_err(event_error)?.event_id)
                        }
                        None => None,
                    };
                    let conn = tx.after_chain_tip().map_err(|e| tx_error(e.into()))?;
                    let flag_id: i64 = sqlx::query_scalar(
                        "INSERT INTO umbrae_flag (labeler_id, target_id, escalate_event,
                                                  report_event, created_at)
                         VALUES ($1, $2, $3, $4, $5) RETURNING id",
                    )
                    .bind(esc.labeler_id)
                    .bind(report.labeler_id)
                    .bind(escalated.event_id)
                    .bind(filed.event_id)
                    .bind(escalated.created_at)
                    .fetch_one(conn)
                    .await
                    .map_err(db_error)?;
                    Ok(Flagged {
                        escalate_event: escalated.event_id,
                        report_event: filed.event_id,
                        target_escalate_event: target_escalated,
                        flag_id,
                    })
                }
                .await;
                (tx, r)
            })
            .await?;
        tracing::debug!(
            event = "umbrae_flag_filed",
            labeler_id = flag.labeler_id,
            target_id = flag.target_id,
            flag_id = flagged.flag_id
        );
        Ok(flagged)
    }
}

#[cfg(test)]
#[path = "flag_tests.rs"]
mod tests;
