//! A hidden-post report to a public labeler.
//!
//! A public labeler never holds an Umbrae hidden post as a subject. A
//! report about one, or a flag from an Umbrae moderation labeler, is filed
//! as an ordinary `modEventReport` on the **author's account** at the
//! public labeler ([`Intake::file_hidden_account_report`]), with the hidden
//! post attached as a `hidden_evidence` row keyed by that event's id and
//! written in the event's transaction
//! ([`super::emit::EmitOptions::hidden_evidence`]). The report's comment
//! ends with [`HIDDEN_ATTACHED`]: public moderators read the post in
//! cairn's UI, and act at account level. No `tools.ozone.*` method reads
//! `hidden_evidence`.

use tokio::time::Instant;

use super::emit::{EmitOptions, Emitted};
use super::{AuthorResolver, Intake};
use crate::clients::pds::RecordSource;
use crate::error::XrpcError;
use crate::model::events::{Event, EventType};
use crate::model::labels::Labelers;
use crate::model::scope::MembershipSource;
use crate::model::snapshot::chain::{AppviewSource, IndexSource};
use crate::model::subject::{HiddenUri, Subject};
use crate::outbox::rows::TargetResolver;

/// The sentence every hidden-post account report's comment ends with.
pub const HIDDEN_ATTACHED: &str = "A hidden post is attached; open this report in cairn.";

/// What a hidden-post account report files.
#[derive(Debug, Clone)]
pub struct HiddenReport {
    /// The public moderation labeler reported to.
    pub labeler_id: i64,
    /// The hidden post (open: parsed by Umbrae's rules).
    pub hidden: HiddenUri,
    /// The post's CID, when the reporter named one.
    pub cid: Option<String>,
    /// The reporter (a Horizon member, or the flagging moderator).
    pub reporter: String,
    /// The reason type.
    pub reason_type: String,
    /// The reporter's text, before [`HIDDEN_ATTACHED`].
    pub reason: Option<String>,
}

/// The comment of a hidden-post account report: the reporter's text, then
/// [`HIDDEN_ATTACHED`].
pub fn hidden_report_comment(reason: Option<&str>) -> String {
    match reason.map(str::trim).filter(|r| !r.is_empty()) {
        Some(r) => format!("{r}\n\n{HIDDEN_ATTACHED}"),
        None => HIDDEN_ATTACHED.to_owned(),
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
    /// File `report` as a `modEventReport` on the hidden post's author's
    /// account at `report.labeler_id`, with the post as its evidence (module
    /// docs), through [`Intake::emit`] and its refusals
    /// (`HiddenPostsUnavailable` while hidden-post reads are off among
    /// them). The caller has checked that the labeler is a public
    /// moderation labeler.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest` for a hidden post that is not open, or whose
    /// author is not a DID within the live bound; then [`Intake::emit`]'s.
    pub async fn file_hidden_account_report(
        &self,
        report: &HiddenReport,
        labelers: &Labelers,
        background: &I,
        deadline: Instant,
    ) -> Result<Emitted, XrpcError> {
        let author = report.hidden.author().ok_or_else(|| {
            XrpcError::invalid_request("this hidden post cannot be reported here")
        })?;
        let account = Subject::account(author).map_err(XrpcError::from)?;
        let mut ev = Event::new(EventType::Report, account, &report.reporter);
        ev.labeler_id = report.labeler_id;
        ev.report_type = Some(report.reason_type.clone());
        ev.comment = Some(hidden_report_comment(report.reason.as_deref()));
        let opts = EmitOptions {
            outside: Default::default(),
            hidden_evidence: Some((report.hidden.clone(), report.cid.clone())),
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
        assert_eq!(hidden_report_comment(None), HIDDEN_ATTACHED);
        assert_eq!(hidden_report_comment(Some("  ")), HIDDEN_ATTACHED);
        assert_eq!(
            hidden_report_comment(Some("spam")),
            format!("spam\n\n{HIDDEN_ATTACHED}")
        );
    }
}
