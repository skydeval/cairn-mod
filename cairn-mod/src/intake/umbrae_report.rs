//! An Umbrae-post report to a public labeler.
//!
//! A public labeler never holds an Umbrae post as a subject. A
//! report about one, or a flag from an Umbrae moderation labeler, is filed
//! as an ordinary `modEventReport` on the **author's account** at the
//! public labeler ([`Intake::file_umbrae_account_report`]), with the Umbrae
//! post attached as a `umbrae_evidence` row keyed by that event's id and
//! written in the event's transaction
//! ([`super::emit::EmitOptions::umbrae_evidence`]). The report's comment
//! ends with [`UMBRAE_ATTACHED`]: public moderators read the post in
//! cairn's UI, and act at account level. No `tools.ozone.*` method reads
//! `umbrae_evidence`.

use tokio::time::Instant;

use super::emit::{EmitOptions, Emitted};
use super::{AuthorResolver, Intake};
use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::labels::Labelers;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::subject::{Subject, UmbraeUri};
use crate::outbox::rows::TargetResolver;

/// The sentence every Umbrae-post account report's comment ends with.
pub const UMBRAE_ATTACHED: &str = "An Umbrae post is attached; open this report in cairn.";

/// What an Umbrae-post account report files.
#[derive(Debug, Clone)]
pub struct UmbraeReport {
    /// The public moderation labeler reported to.
    pub labeler_id: i64,
    /// The Umbrae post (open: parsed by Umbrae's rules).
    pub umbrae: UmbraeUri,
    /// The post's CID, when the reporter named one.
    pub cid: Option<String>,
    /// The reporter (a Horizon member, or the flagging moderator).
    pub reporter: String,
    /// The reason type.
    pub reason_type: String,
    /// The reporter's text, before [`UMBRAE_ATTACHED`].
    pub reason: Option<String>,
}

/// The comment of an Umbrae-post account report: the reporter's text, then
/// [`UMBRAE_ATTACHED`].
pub fn umbrae_report_comment(reason: Option<&str>) -> String {
    match reason.map(str::trim).filter(|r| !r.is_empty()) {
        Some(r) => format!("{r}\n\n{UMBRAE_ATTACHED}"),
        None => UMBRAE_ATTACHED.to_owned(),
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
    /// File `report` as a `modEventReport` on the Umbrae post's author's
    /// account at `report.labeler_id`, with the post as its evidence (module
    /// docs), through [`Intake::emit`] and its refusals
    /// (`UmbraePostsUnavailable` while Umbrae-post reads are off among
    /// them). The caller has checked that the labeler is a public
    /// moderation labeler.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest` for an Umbrae post that is not open, or whose
    /// author is not a DID within the live bound; then [`Intake::emit`]'s.
    pub async fn file_umbrae_account_report(
        &self,
        report: &UmbraeReport,
        labelers: &Labelers,
        background: &I,
        deadline: Instant,
    ) -> Result<Emitted, XrpcError> {
        let author = report.umbrae.author().ok_or_else(|| {
            XrpcError::invalid_request("this Umbrae post cannot be reported here")
        })?;
        let account = Subject::account(author).map_err(XrpcError::from)?;
        let mut ev = Event::new(EventType::Report, account, &report.reporter);
        ev.labeler_id = report.labeler_id;
        ev.report_type = Some(report.reason_type.clone());
        ev.comment = Some(umbrae_report_comment(report.reason.as_deref()));
        let opts = EmitOptions {
            outside: Default::default(),
            umbrae_evidence: Some((report.umbrae.clone(), report.cid.clone())),
            labelers,
            deadline,
            interactive_first: 0,
            background,
            cascade: false,
            caller: None,
            scheduled: None,
            mailer: None,
            audience: None,
        };
        self.emit(&ev, &opts).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_comment_ends_with_the_fixed_sentence() {
        assert_eq!(umbrae_report_comment(None), UMBRAE_ATTACHED);
        assert_eq!(umbrae_report_comment(Some("  ")), UMBRAE_ATTACHED);
        assert_eq!(
            umbrae_report_comment(Some("spam")),
            format!("spam\n\n{UMBRAE_ATTACHED}")
        );
    }
}
