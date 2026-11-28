//! The action registry: what a case layout offers a member on one case,
//! one key and one button per action, and where each one posts.
//!
//! **Nothing here decides a permission.** Every offer is read from the
//! structs the Classic screens render from: the subject's
//! [`ActionPanel`] (its role flags and labeler gates,
//! [`ActionPanel::offer`]), the report screen's Resolve card
//! ([`ResolveCard`], whose outcomes are [`super::resolve::outcomes`]) and
//! the report's [`report::Offers`]. On top of those it is only ever
//! stricter:
//!
//! - the triage actions (dismiss, escalate, comment, tag, assign, keep an
//!   appeal) need `cases.triage`, which the server checks and the Classic
//!   panel does not;
//! - on an Umbrae labeler, an event the server's Umbrae rule refuses
//!   ([`umbrae_gate::admit_event`]: a conversation or message, a private
//!   post, a takedown) is never offered, and on any other labeler no event
//!   on a hidden post or repost is;
//! - a message takes no label or takedown reversal, as the server refuses.
//!
//! So the registry offers at most what Classic offers, never more, and the
//! server re-checks every post as before.
//!
//! **Every offer posts to an existing handler**, with the form's
//! `return_to`: after a written change the handler goes on to that path
//! instead of back to the report ([`advance`]), which is how a layout moves
//! to its next case. `return_to` must be a path of cairn's own UI under
//! `/ui/` ([`super::nav::return_to`]); anything else is ignored and the
//! handler answers as Classic does.
//!
//! **Undo windows.** A quick dismissal (a swipe, a press from an alert)
//! waits before it is sent, so the reporter, who is told at once when a
//! report is closed, is told only once the window has passed: about 5
//! seconds for a swipe, about 2 minutes for an alert ([`Hold`]). The
//! registry marks the actions that wait ([`ActionDef::hold`]) and those
//! that tell the reporter ([`ActionDef::tells_reporter`]); an offer is a
//! plain path and fields, so the holder sends it unchanged when the window
//! ends, and nothing at all when it is undone. Past the window, undo is the
//! action's [`ActionDef::reversible`].

#![deny(clippy::wildcard_enum_match_arm)]

use std::time::Duration;

use axum::response::Response;

use super::actions::{ActionPanel, Fields};
use super::nav;
use super::report;
use super::resolve::ResolveCard;
use crate::auth::roles::{Grants, Permission};
use crate::model::age_assurance as age;
use crate::model::events::{Event, EventType};
use crate::model::labeler::umbrae_gate;
use crate::model::subject::{Subject, SubjectKind};

/// The case layouts' route family: a redirect there is a case flow's next
/// case ([`is_work`]).
pub const WORK_ROOT: &str = "/ui/work";

/// How long a swiped dismissal waits before it is sent.
pub const SWIPE_UNDO: Duration = Duration::from_secs(5);

/// How long a dismissal pressed from an alert waits before it is sent.
pub const ALERT_UNDO: Duration = Duration::from_secs(120);

/// One action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionId {
    /// Apply the n-th suggested label (1 to 3).
    Label(u8),
    /// Pick a label to apply.
    LabelPick,
    /// Close the report with no action.
    Dismiss,
    /// Escalate the report.
    Escalate,
    /// Take the subject or its account down (never one press).
    Takedown,
    /// Reverse the subject's takedown.
    ReverseTakedown,
    /// Send a record's media to the divert service, then take it down
    /// (never one press: its form confirms what goes where).
    Divert,
    /// Revoke the account's credentials at its PDS (never one press: its
    /// form confirms, and takes a comment).
    RevokeCredentials,
    /// A note on the report (or a comment on the subject).
    Comment,
    /// Mute the reporter.
    MuteReporter,
    /// Mute the subject.
    Mute,
    /// Tag the subject.
    Tag,
    /// Override an account's age-assurance state.
    AgeOverride,
    /// Purge an account's age-assurance details.
    AgePurge,
    /// Claim the report for oneself.
    Assign,
    /// End one's claim.
    Unassign,
    /// Open the closed report again (an undo).
    Reopen,
    /// Answer an appeal: the decision stands.
    AppealKeep,
    /// Answer an appeal: the takedown is reversed.
    AppealReverse,
    /// Leave the case for later.
    Skip,
    /// Open the case's Classic screen.
    Open,
}

/// Where an action shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// A big button (at most four per case).
    Primary,
    /// The one-line "more" row.
    More,
    /// Only on the full case (an undo).
    Case,
}

/// How an action is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// One press posts it.
    Direct,
    /// A press opens a short form first; a key never submits it.
    Fields,
    /// A link (a GET), not a change.
    Nav,
}

/// How a sent action is undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undo {
    /// Remove the label.
    Negate,
    /// Open the report again ([`ActionId::Reopen`]).
    Reopen,
    /// End the claim ([`ActionId::Unassign`]).
    Unassign,
    /// Claim again ([`ActionId::Assign`]).
    Assign,
    /// Unmute.
    Unmute,
    /// Unmute the reporter.
    UnmuteReporter,
    /// Remove the tags.
    Untag,
    /// A later decision moves the report on.
    MovesOn,
    /// Nothing to undo: a note stays, and changes nothing.
    Stays,
}

/// The undo window an action waits through before it is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hold {
    /// After a swipe.
    pub swipe: Duration,
    /// After a press from an alert.
    pub alert: Duration,
}

/// The fixed facts of one action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionDef {
    /// The action ([`ActionId::Label`] with 0 for every suggested label).
    pub id: ActionId,
    /// Its button's words.
    pub label: &'static str,
    /// Its key, shown on the button; the same key means the same action in
    /// every layout.
    pub key: Option<&'static str>,
    /// Where it shows by default (a case's primary four are picked per
    /// case, [`offers`]).
    pub tier: Tier,
    /// How it is sent.
    pub form: Form,
    /// How it is undone once sent, or `None`: it cannot be.
    pub reversible: Option<Undo>,
    /// It is destructive (styled as such, confirmed by its form).
    pub danger: bool,
    /// The undo window a quick press of it waits through before it is sent.
    pub hold: Option<Hold>,
    /// Sending it changes what the reporter (or an appeal's author) is told.
    pub tells_reporter: bool,
}

const fn def(
    id: ActionId,
    label: &'static str,
    key: Option<&'static str>,
    tier: Tier,
    form: Form,
    reversible: Option<Undo>,
) -> ActionDef {
    ActionDef {
        id,
        label,
        key,
        tier,
        form,
        reversible,
        danger: false,
        hold: None,
        tells_reporter: false,
    }
}

/// Every action, in the order the "more" row lists them.
pub const DEFS: &[ActionDef] = &[
    ActionDef {
        tells_reporter: true,
        ..def(
            ActionId::Label(0),
            "Label",
            None,
            Tier::Primary,
            Form::Direct,
            Some(Undo::Negate),
        )
    },
    ActionDef {
        tells_reporter: true,
        ..def(
            ActionId::LabelPick,
            "Label…",
            Some("l"),
            Tier::Primary,
            Form::Fields,
            Some(Undo::Negate),
        )
    },
    ActionDef {
        hold: Some(Hold {
            swipe: SWIPE_UNDO,
            alert: ALERT_UNDO,
        }),
        tells_reporter: true,
        ..def(
            ActionId::Dismiss,
            "Dismiss, no action",
            Some("d"),
            Tier::Primary,
            Form::Direct,
            Some(Undo::Reopen),
        )
    },
    def(
        ActionId::Escalate,
        "Escalate",
        Some("e"),
        Tier::Primary,
        Form::Direct,
        Some(Undo::MovesOn),
    ),
    ActionDef {
        danger: true,
        tells_reporter: true,
        ..def(
            ActionId::Takedown,
            "Take down…",
            Some("t"),
            Tier::Primary,
            Form::Fields,
            None,
        )
    },
    def(
        ActionId::ReverseTakedown,
        "Reverse takedown…",
        None,
        Tier::More,
        Form::Fields,
        None,
    ),
    ActionDef {
        danger: true,
        ..def(
            ActionId::Divert,
            "Divert and take down…",
            None,
            Tier::More,
            Form::Fields,
            None,
        )
    },
    ActionDef {
        danger: true,
        ..def(
            ActionId::RevokeCredentials,
            "Revoke credentials…",
            None,
            Tier::More,
            Form::Fields,
            None,
        )
    },
    def(
        ActionId::Comment,
        "Comment",
        Some("c"),
        Tier::More,
        Form::Fields,
        Some(Undo::Stays),
    ),
    def(
        ActionId::MuteReporter,
        "Mute reporter",
        Some("m"),
        Tier::More,
        Form::Fields,
        Some(Undo::UnmuteReporter),
    ),
    def(
        ActionId::Mute,
        "Mute",
        None,
        Tier::More,
        Form::Fields,
        Some(Undo::Unmute),
    ),
    def(
        ActionId::Tag,
        "Tag",
        None,
        Tier::More,
        Form::Fields,
        Some(Undo::Untag),
    ),
    def(
        ActionId::AgeOverride,
        "Override age assurance…",
        None,
        Tier::More,
        Form::Fields,
        None,
    ),
    ActionDef {
        danger: true,
        ..def(
            ActionId::AgePurge,
            "Purge age assurance…",
            None,
            Tier::More,
            Form::Fields,
            None,
        )
    },
    def(
        ActionId::Assign,
        "Assign to me",
        Some("a"),
        Tier::More,
        Form::Direct,
        Some(Undo::Unassign),
    ),
    def(
        ActionId::Unassign,
        "Unassign me",
        Some("a"),
        Tier::More,
        Form::Direct,
        Some(Undo::Assign),
    ),
    def(
        ActionId::Reopen,
        "Re-open",
        None,
        Tier::Case,
        Form::Direct,
        None,
    ),
    ActionDef {
        tells_reporter: true,
        ..def(
            ActionId::AppealKeep,
            "Keep the decision",
            Some("d"),
            Tier::Primary,
            Form::Direct,
            None,
        )
    },
    ActionDef {
        tells_reporter: true,
        ..def(
            ActionId::AppealReverse,
            "Reverse it…",
            Some("r"),
            Tier::Primary,
            Form::Fields,
            None,
        )
    },
    def(
        ActionId::Skip,
        "Skip",
        Some("s"),
        Tier::More,
        Form::Nav,
        None,
    ),
    def(
        ActionId::Open,
        "Open",
        Some("o"),
        Tier::More,
        Form::Nav,
        None,
    ),
];

impl ActionId {
    /// Its fixed facts.
    pub fn def(self) -> &'static ActionDef {
        let id = if let Self::Label(_) = self {
            Self::Label(0)
        } else {
            self
        };
        DEFS.iter()
            .find(|d| d.id == id)
            .unwrap_or(&DEFS[DEFS.len() - 1])
    }

    /// Its name in a page (`data-action`): `label-1` to `label-3` for the
    /// suggested labels, else the action's own (`dismiss`, `label-pick`, …).
    pub fn name(self) -> &'static str {
        match self {
            Self::Label(1) => "label-1",
            Self::Label(2) => "label-2",
            Self::Label(3) => "label-3",
            Self::Label(_) => "label",
            Self::LabelPick => "label-pick",
            Self::Dismiss => "dismiss",
            Self::Escalate => "escalate",
            Self::Takedown => "takedown",
            Self::ReverseTakedown => "reverse-takedown",
            Self::Divert => "divert",
            Self::RevokeCredentials => "revoke-credentials",
            Self::Comment => "comment",
            Self::MuteReporter => "mute-reporter",
            Self::Mute => "mute",
            Self::Tag => "tag",
            Self::AgeOverride => "age-override",
            Self::AgePurge => "age-purge",
            Self::Assign => "assign",
            Self::Unassign => "unassign",
            Self::Reopen => "reopen",
            Self::AppealKeep => "appeal-keep",
            Self::AppealReverse => "appeal-reverse",
            Self::Skip => "skip",
            Self::Open => "open",
        }
    }

    /// Its key: a suggested label's is its number.
    pub fn key(self) -> Option<&'static str> {
        match self {
            Self::Label(1) => Some("1"),
            Self::Label(2) => Some("2"),
            Self::Label(3) => Some("3"),
            Self::Label(_) => None,
            Self::LabelPick
            | Self::Dismiss
            | Self::Escalate
            | Self::Takedown
            | Self::ReverseTakedown
            | Self::Divert
            | Self::RevokeCredentials
            | Self::Comment
            | Self::MuteReporter
            | Self::Mute
            | Self::Tag
            | Self::AgeOverride
            | Self::AgePurge
            | Self::Assign
            | Self::Unassign
            | Self::Reopen
            | Self::AppealKeep
            | Self::AppealReverse
            | Self::Skip
            | Self::Open => self.def().key,
        }
    }
}

/// How an offer is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// A form post (CSRF in its fields).
    Post,
    /// A link.
    Get,
}

/// One action offered on one case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The action.
    pub id: ActionId,
    /// Its fixed facts.
    pub def: &'static ActionDef,
    /// Its button's words for this case ("Label: spam").
    pub label: String,
    /// Its key.
    pub key: Option<&'static str>,
    /// Where it shows on this case.
    pub tier: Tier,
    /// How it is sent.
    pub method: Method,
    /// The existing handler it goes to.
    pub path: String,
    /// The fixed fields it sends (hidden inputs).
    pub fields: Vec<(String, String)>,
    /// The values a [`Form::Fields`] form offers to pick, by field name
    /// (`create`, `outcome`, `policy`, …); empty for the others.
    pub choices: Vec<(&'static str, String)>,
    /// What a [`Form::Fields`] form says before its submit, and has the
    /// member confirm (a divert's service, blob count and private-post
    /// line); empty for the others.
    pub confirm: Vec<String>,
    /// The words beside the confirmation's required checkbox ("Send them"
    /// for a divert, "Revoke them" for a revocation); empty when there is
    /// no confirmation.
    pub confirm_check: &'static str,
}

/// A divert's confirmation checkbox.
pub const DIVERT_CHECK: &str = "Send them";
/// A credential revocation's confirmation checkbox.
pub const REVOKE_CHECK: &str = "Revoke them";

/// The report a case is anchored on: the one its actions post to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportCase<'a> {
    /// Its id.
    pub id: i64,
    /// What its status offers.
    pub offers: report::Offers,
    /// It is an appeal.
    pub appeal: bool,
    /// The active permanent claim's DID.
    pub claimed_by: Option<&'a str>,
}

/// One case, as the registry reads it.
#[derive(Debug, Clone, Copy)]
pub struct CaseCtx<'a> {
    /// The subject.
    pub subject: &'a Subject,
    /// The member.
    pub me: &'a str,
    /// The member's CSRF token.
    pub csrf: &'a str,
    /// The report actions post to, or `None` for a subject alone.
    pub report: Option<ReportCase<'a>>,
    /// The suggested labels (the report queue's recommended ones), in order.
    pub suggested: &'a [String],
    /// The panel of the reporter's account, for muting the reporter.
    pub reporter: Option<&'a ActionPanel>,
    /// Where the layout goes after an action (checked by [`advance`]).
    pub return_to: Option<&'a str>,
}

/// The tiers by which a case's offers are listed.
const fn tier_rank(t: Tier) -> u8 {
    match t {
        Tier::Primary => 0,
        Tier::More => 1,
        Tier::Case => 2,
    }
}

/// `to` with `key=value` added to its query.
fn with_query(to: &str, key: &str, value: &str) -> String {
    let (base, anchor) = to.split_once('#').unwrap_or((to, ""));
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair(key, value);
    let q = q.finish();
    if anchor.is_empty() {
        format!("{base}{sep}{q}")
    } else {
        format!("{base}{sep}{q}#{anchor}")
    }
}

/// The offers being built for one case.
struct Build<'a> {
    c: &'a CaseCtx<'a>,
    panel: &'a ActionPanel,
    return_to: Option<&'a str>,
    out: Vec<Offer>,
}

impl Build<'_> {
    /// Whether the selected labeler may emit an event of `kind` on
    /// `subject` (creating `create`): on an Umbrae labeler, by the server's
    /// own Umbrae rule; elsewhere the panel's flags have decided, except that
    /// only an Umbrae labeler acts on a hidden post or repost.
    fn emits(&self, kind: EventType, subject: &Subject, create: &[&str]) -> bool {
        if !self.panel.umbrae {
            return subject.hidden_uri().is_none();
        }
        let mut ev = Event::new(kind, subject.clone(), self.c.me);
        ev.create_label_vals = create.iter().map(|v| (*v).to_owned()).collect();
        let community = self
            .panel
            .umbrae_community
            .as_ref()
            .map(|(a, k)| (a.as_str(), k.as_str()));
        umbrae_gate::admit_event_as(&ev, community).is_ok()
    }

    /// The fields every post carries: the CSRF token and the `return_to`.
    fn base(&self) -> Vec<(String, String)> {
        let mut f = vec![("csrf".to_owned(), self.c.csrf.to_owned())];
        if let Some(to) = self.return_to {
            f.push((nav::RETURN_TO.to_owned(), to.to_owned()));
        }
        f
    }

    /// The subject's own fields (as the Classic forms carry them).
    fn subject_fields(&self) -> Vec<(String, String)> {
        let mut f = vec![("subject".to_owned(), self.panel.subject.clone())];
        if !self.panel.convo.is_empty() {
            f.push(("convo".to_owned(), self.panel.convo.clone()));
        }
        f.push(("cid".to_owned(), self.panel.cid.clone()));
        f
    }

    fn push(
        &mut self,
        id: ActionId,
        label: String,
        method: Method,
        path: String,
        extra: &[(&str, &str)],
        choices: Vec<(&'static str, String)>,
    ) {
        let mut fields = if method == Method::Post {
            self.base()
        } else {
            Vec::new()
        };
        fields.extend(
            extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        let def = id.def();
        self.out.push(Offer {
            id,
            def,
            label,
            key: id.key(),
            tier: def.tier,
            method,
            path,
            fields,
            choices,
            confirm: Vec::new(),
            confirm_check: "",
        });
    }

    /// An action of the subject's own action form: the report's
    /// (`/ui/reports/{id}/action`, this report only) or, with no report,
    /// the subject screen's.
    fn panel_action(
        &mut self,
        id: ActionId,
        action: &str,
        report: Option<i64>,
        choices: Vec<(&'static str, String)>,
    ) {
        let mut extra: Vec<(String, String)> = self.subject_fields();
        extra.push(("action".to_owned(), action.to_owned()));
        let path = match report {
            Some(r) => {
                extra.push(("scope".to_owned(), "this".to_owned()));
                format!("{}/{r}/action", super::reports::REPORTS_PATH)
            }
            None => super::actions::ACTION_PATH.to_owned(),
        };
        let extra = refs(&extra);
        self.push(
            id,
            id.def().label.to_owned(),
            Method::Post,
            path,
            &extra,
            choices,
        );
    }
}

/// Borrowed field pairs.
fn refs(f: &[(String, String)]) -> Vec<(&str, &str)> {
    f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

/// The label values the panel offers that the labeler may apply on the
/// subject.
fn label_values(b: &Build<'_>) -> Vec<String> {
    b.panel
        .label_choices
        .iter()
        .map(|c| c.val.clone())
        .filter(|v| b.emits(EventType::Label, b.c.subject, &[v.as_str()]))
        .collect()
}

/// The first three suggested labels that are among `values`, each once,
/// numbered from 1.
fn suggestions<'a>(suggested: &'a [String], values: &[String]) -> Vec<(u8, &'a String)> {
    let mut out: Vec<(u8, &String)> = Vec::new();
    for v in suggested {
        if out.len() == 3 {
            break;
        }
        if values.contains(v) && !out.iter().any(|(_, x)| *x == v) {
            out.push((u8::try_from(out.len() + 1).unwrap_or(u8::MAX), v));
        }
    }
    out
}

/// The takedown durations a suspension offers, in hours.
const SUSPEND_HOURS: [&str; 6] = ["24", "72", "168", "336", "720", "2160"];

/// The reporter mute's durations, in hours (0 is the 24-hour default).
const MUTE_REPORTER_HOURS: [&str; 5] = ["0", "1", "24", "168", "720"];

/// A mute's durations, in hours (empty: no end).
const MUTE_HOURS: [&str; 6] = ["24", "72", "168", "336", "720", "2160"];

/// The actions member `role` is offered on case `c`, whose subject's panel
/// is `panel` and whose report's Resolve card (for an actionable report
/// that is not an appeal) is `resolve`: the primary four first, in order
/// (a reports case: the first suggested label or the label picker, dismiss,
/// escalate, take down; an appeal: keep, reverse, comment, open), then the
/// rest.
pub fn offers(
    c: &CaseCtx<'_>,
    panel: &ActionPanel,
    role: Grants,
    resolve: Option<&ResolveCard>,
) -> Vec<Offer> {
    let mut b = Build {
        c,
        panel,
        return_to: c.return_to.and_then(advance),
        out: Vec::new(),
    };
    let triage = role.has(Permission::CasesTriage);
    // The labeler acts on the subject at all (a loadable moderation labeler,
    // with a twin for a private post); every change needs it.
    let live = panel.open();
    let subject = c.subject;
    let message = matches!(subject.kind(), SubjectKind::Message { .. });
    // A message carries no labels.
    let labels = live && panel.can_label && subject.label_target().is_some();
    let reports = super::reports::REPORTS_PATH;
    match c.report {
        Some(r) if !r.appeal => {
            // The Resolve card is the report screen's own, offered only on an
            // actionable report.
            let card = resolve.filter(|_| r.offers.actionable && live);
            let outcome = |v: &str| card.is_some_and(|k| k.outcomes.iter().any(|o| o.value == v));
            if let Some(k) = card {
                let resolve_fields = |o: &str| {
                    let mut f = vec![("subject".to_owned(), k.subject.clone())];
                    if !k.convo.is_empty() {
                        f.push(("convo".to_owned(), k.convo.clone()));
                    }
                    f.push(("cid".to_owned(), k.cid.clone()));
                    f.push(("outcome".to_owned(), o.to_owned()));
                    f
                };
                if labels && outcome("labeled") {
                    let values = label_values(&b);
                    for (n, v) in suggestions(c.suggested, &values) {
                        let mut f = resolve_fields("labeled");
                        f.push(("create".to_owned(), v.clone()));
                        let f = refs(&f);
                        b.push(
                            ActionId::Label(n),
                            format!("Label: {v}"),
                            Method::Post,
                            k.path.clone(),
                            &f,
                            Vec::new(),
                        );
                    }
                    if !values.is_empty() {
                        let f = resolve_fields("labeled");
                        let f = refs(&f);
                        let choices = values.into_iter().map(|v| ("create", v)).collect();
                        b.push(
                            ActionId::LabelPick,
                            ActionId::LabelPick.def().label.to_owned(),
                            Method::Post,
                            k.path.clone(),
                            &f,
                            choices,
                        );
                    }
                }
                if triage && outcome("no_action") && b.emits(EventType::Acknowledge, subject, &[]) {
                    let f = resolve_fields("no_action");
                    let f = refs(&f);
                    b.push(
                        ActionId::Dismiss,
                        ActionId::Dismiss.def().label.to_owned(),
                        Method::Post,
                        k.path.clone(),
                        &f,
                        Vec::new(),
                    );
                }
                if panel.can_takedown && !panel.takendown {
                    let account = Subject::account(subject.did()).ok();
                    let mut choices: Vec<(&'static str, String)> = Vec::new();
                    for o in &k.outcomes {
                        let target = match o.value {
                            "post_removed" => Some(subject),
                            "account_suspended" | "account_takedown" => account.as_ref(),
                            _ => None,
                        };
                        if target.is_some_and(|t| b.emits(EventType::Takedown, t, &[])) {
                            choices.push(("outcome", o.value.to_owned()));
                        }
                    }
                    if !choices.is_empty() {
                        if choices.iter().any(|(_, v)| v == "account_suspended") {
                            choices.extend(
                                SUSPEND_HOURS
                                    .iter()
                                    .map(|h| ("suspend_duration", (*h).to_owned())),
                            );
                        }
                        choices.extend(k.policies.iter().map(|p| ("policy", p.clone())));
                        choices.extend(k.severities.iter().map(|s| ("severity", s.clone())));
                        let mut f = vec![("subject".to_owned(), k.subject.clone())];
                        if !k.convo.is_empty() {
                            f.push(("convo".to_owned(), k.convo.clone()));
                        }
                        f.push(("cid".to_owned(), k.cid.clone()));
                        let f = refs(&f);
                        b.push(
                            ActionId::Takedown,
                            ActionId::Takedown.def().label.to_owned(),
                            Method::Post,
                            k.path.clone(),
                            &f,
                            choices,
                        );
                    }
                }
            }
            if triage && live && r.offers.can_escalate {
                b.push(
                    ActionId::Escalate,
                    ActionId::Escalate.def().label.to_owned(),
                    Method::Post,
                    format!("{reports}/{}/activity", r.id),
                    &[("kind", "escalate")],
                    Vec::new(),
                );
            }
            if r.offers.actionable
                && live
                && panel.can_takedown
                && panel.takendown
                && !message
                && b.emits(EventType::ReverseTakedown, subject, &[])
            {
                b.panel_action(
                    ActionId::ReverseTakedown,
                    EventType::ReverseTakedown.action(),
                    Some(r.id),
                    Vec::new(),
                );
            }
            common_report(&mut b, r, triage, live);
        }
        Some(r) => {
            // An appeal keeps its own flow.
            if triage
                && live
                && r.offers.actionable
                && b.emits(EventType::ResolveAppeal, subject, &[])
                && b.emits(EventType::Acknowledge, subject, &[])
            {
                b.push(
                    ActionId::AppealKeep,
                    ActionId::AppealKeep.def().label.to_owned(),
                    Method::Post,
                    format!("{reports}/{}/no-action", r.id),
                    &[("cid", panel.cid.as_str()), ("scope", "this")],
                    Vec::new(),
                );
            }
            if r.offers.actionable
                && live
                && panel.can_takedown
                && panel.takendown
                && !message
                && b.emits(EventType::ReverseTakedown, subject, &[])
            {
                b.panel_action(
                    ActionId::AppealReverse,
                    EventType::ReverseTakedown.action(),
                    Some(r.id),
                    Vec::new(),
                );
            }
            if triage && live && r.offers.can_escalate {
                b.push(
                    ActionId::Escalate,
                    ActionId::Escalate.def().label.to_owned(),
                    Method::Post,
                    format!("{reports}/{}/activity", r.id),
                    &[("kind", "escalate")],
                    Vec::new(),
                );
            }
            common_report(&mut b, r, triage, live);
        }
        None => {
            // A subject alone: the subject screen's own action form.
            if labels {
                let values = label_values(&b);
                for (n, v) in suggestions(c.suggested, &values) {
                    let mut extra = b.subject_fields();
                    extra.push(("action".to_owned(), EventType::Label.action().to_owned()));
                    extra.push(("create".to_owned(), v.clone()));
                    let extra = refs(&extra);
                    b.push(
                        ActionId::Label(n),
                        format!("Label: {v}"),
                        Method::Post,
                        super::actions::ACTION_PATH.to_owned(),
                        &extra,
                        Vec::new(),
                    );
                }
                if !values.is_empty() {
                    let choices = values.into_iter().map(|v| ("create", v)).collect();
                    b.panel_action(
                        ActionId::LabelPick,
                        EventType::Label.action(),
                        None,
                        choices,
                    );
                }
            }
            if live
                && panel.can_takedown
                && panel.takendown
                && !message
                && b.emits(EventType::ReverseTakedown, subject, &[])
            {
                b.panel_action(
                    ActionId::ReverseTakedown,
                    EventType::ReverseTakedown.action(),
                    None,
                    Vec::new(),
                );
            }
            if triage && live && b.emits(EventType::Comment, subject, &[]) {
                b.panel_action(
                    ActionId::Comment,
                    EventType::Comment.action(),
                    None,
                    Vec::new(),
                );
            }
            if live && panel.can_mute && b.emits(EventType::Mute, subject, &[]) {
                let choices = MUTE_HOURS
                    .iter()
                    .map(|h| ("duration", (*h).to_owned()))
                    .collect();
                b.panel_action(ActionId::Mute, EventType::Mute.action(), None, choices);
            }
            if triage && live && b.emits(EventType::Tag, subject, &[]) {
                b.panel_action(ActionId::Tag, EventType::Tag.action(), None, Vec::new());
            }
            // An account's age assurance, as the panel's own drawers.
            if live && panel.can_age_override {
                let choices = age::OVERRIDE_STATUSES
                    .iter()
                    .map(|v| ("status", (*v).to_owned()))
                    .chain(age::ACCESS.iter().map(|v| ("access", (*v).to_owned())))
                    .collect();
                b.panel_action(
                    ActionId::AgeOverride,
                    EventType::AgeAssuranceOverride.action(),
                    None,
                    choices,
                );
            }
            if live && panel.can_age_purge {
                b.panel_action(
                    ActionId::AgePurge,
                    EventType::AgeAssurancePurge.action(),
                    None,
                    Vec::new(),
                );
            }
        }
    }
    // The divert: a record with blobs, where a divert service is configured
    // and the member holds `divert` and the takedown's gate (the panel's
    // `divert_service`), on a labeler that takes things down. It posts to
    // the subject's action form, whose blobs are the record's covered set,
    // behind a confirmation naming the service and the blob count.
    if live
        && !panel.divert_service.is_empty()
        && !panel.divert_cids.is_empty()
        && b.emits(EventType::Divert, subject, &[])
    {
        let mut extra: Vec<(String, String)> = b.subject_fields();
        extra.push(("action".to_owned(), EventType::Divert.action().to_owned()));
        for cid in &panel.divert_cids {
            extra.push(("blob".to_owned(), cid.clone()));
        }
        let extra = refs(&extra);
        b.push(
            ActionId::Divert,
            ActionId::Divert.def().label.to_owned(),
            Method::Post,
            super::actions::ACTION_PATH.to_owned(),
            &extra,
            Vec::new(),
        );
        if let Some(o) = b.out.last_mut() {
            o.confirm_check = DIVERT_CHECK;
            o.confirm.push(panel.divert_confirm.clone());
            if !panel.divert_private.is_empty() {
                o.confirm.push(panel.divert_private.clone());
            }
        }
    }
    // The credential revocation: an account, where a PDS target is
    // configured and the member holds `credentials.revoke` (the panel's
    // `revoke_credentials`). It posts to the subject's action form behind a
    // confirmation, with the comment its event requires.
    if live
        && panel.revoke_credentials
        && b.emits(EventType::RevokeAccountCredentials, subject, &[])
    {
        let mut extra: Vec<(String, String)> = b.subject_fields();
        extra.push((
            "action".to_owned(),
            EventType::RevokeAccountCredentials.action().to_owned(),
        ));
        let extra = refs(&extra);
        b.push(
            ActionId::RevokeCredentials,
            ActionId::RevokeCredentials.def().label.to_owned(),
            Method::Post,
            super::actions::ACTION_PATH.to_owned(),
            &extra,
            Vec::new(),
        );
        if let Some(o) = b.out.last_mut() {
            o.confirm_check = REVOKE_CHECK;
            o.confirm.push(super::actions::REVOKE_CONFIRM.to_owned());
        }
    }
    // Muting the reporter is an act on the reporter's account, by that
    // account's own panel.
    if let (Some(rp), Some(_)) = (c.reporter, c.report)
        && rp.open()
        && rp.can_mute
        && rp.account
        && let Ok(acct) = Subject::account(&rp.subject)
        && b.emits(EventType::MuteReporter, &acct, &[])
    {
        let choices = MUTE_REPORTER_HOURS
            .iter()
            .map(|h| ("duration", (*h).to_owned()))
            .collect();
        let extra = [
            ("subject", rp.subject.as_str()),
            ("action", EventType::MuteReporter.action()),
        ];
        b.push(
            ActionId::MuteReporter,
            ActionId::MuteReporter.def().label.to_owned(),
            Method::Post,
            super::actions::ACTION_PATH.to_owned(),
            &extra,
            choices,
        );
    }
    // The navigation: open the case's Classic screen, or skip it.
    let open = match c.report {
        Some(r) => format!("{reports}/{}", r.id),
        None => nav::subject_link(subject),
    };
    let skip = b
        .return_to
        .map(|to| with_query(to, "skip", &subject.to_param()));
    if let Some(to) = skip {
        b.push(
            ActionId::Skip,
            ActionId::Skip.def().label.to_owned(),
            Method::Get,
            to,
            &[],
            Vec::new(),
        );
    }
    b.push(
        ActionId::Open,
        ActionId::Open.def().label.to_owned(),
        Method::Get,
        open,
        &[],
        Vec::new(),
    );
    order(b.out, c.report.is_some_and(|r| r.appeal))
}

/// The report actions every case anchored on a report has: comment, mute,
/// tag, assign or unassign, and re-open as the undo.
fn common_report(b: &mut Build<'_>, r: ReportCase<'_>, triage: bool, live: bool) {
    let reports = super::reports::REPORTS_PATH;
    let subject = b.c.subject;
    if triage && live {
        b.push(
            ActionId::Comment,
            ActionId::Comment.def().label.to_owned(),
            Method::Post,
            format!("{reports}/{}/activity", r.id),
            &[("kind", "note")],
            Vec::new(),
        );
    }
    if r.offers.actionable && live && b.panel.can_mute && b.emits(EventType::Mute, subject, &[]) {
        let choices = MUTE_HOURS
            .iter()
            .map(|h| ("duration", (*h).to_owned()))
            .collect();
        b.panel_action(
            ActionId::Mute,
            EventType::Mute.action(),
            Some(r.id),
            choices,
        );
    }
    if r.offers.actionable && triage && live && b.emits(EventType::Tag, subject, &[]) {
        b.panel_action(
            ActionId::Tag,
            EventType::Tag.action(),
            Some(r.id),
            Vec::new(),
        );
    }
    if triage && live {
        match r.claimed_by {
            None if r.offers.actionable => {
                b.push(
                    ActionId::Assign,
                    ActionId::Assign.def().label.to_owned(),
                    Method::Post,
                    format!("{reports}/{}/claim", r.id),
                    &[],
                    Vec::new(),
                );
            }
            Some(d) if d == b.c.me => {
                b.push(
                    ActionId::Unassign,
                    ActionId::Unassign.def().label.to_owned(),
                    Method::Post,
                    format!("{reports}/{}/unclaim", r.id),
                    &[],
                    Vec::new(),
                );
            }
            None | Some(_) => {}
        }
        if r.offers.can_reopen {
            b.push(
                ActionId::Reopen,
                ActionId::Reopen.def().label.to_owned(),
                Method::Post,
                format!("{reports}/{}/activity", r.id),
                &[("kind", "reopen")],
                Vec::new(),
            );
        }
    }
}

/// The primary four of a case, in order, then the rest by tier and in
/// [`DEFS`] order.
fn order(mut out: Vec<Offer>, appeal: bool) -> Vec<Offer> {
    let label_first = out.iter().any(|o| o.id == ActionId::Label(1));
    let primary: [ActionId; 4] = if appeal {
        [
            ActionId::AppealKeep,
            ActionId::AppealReverse,
            ActionId::Comment,
            ActionId::Open,
        ]
    } else {
        [
            if label_first {
                ActionId::Label(1)
            } else {
                ActionId::LabelPick
            },
            ActionId::Dismiss,
            ActionId::Escalate,
            ActionId::Takedown,
        ]
    };
    for o in &mut out {
        o.tier = if primary.contains(&o.id) {
            Tier::Primary
        } else if o.def.tier == Tier::Case {
            Tier::Case
        } else {
            Tier::More
        };
    }
    let def_rank = |id: ActionId| {
        DEFS.iter()
            .position(|d| d.id == id.def().id)
            .unwrap_or(DEFS.len())
    };
    out.sort_by_key(|o| {
        let p = primary
            .iter()
            .position(|x| *x == o.id)
            .unwrap_or(primary.len());
        let n = if let ActionId::Label(n) = o.id { n } else { 0 };
        (tier_rank(o.tier), p, def_rank(o.id), n)
    });
    out
}

/// The Resolve card [`offers`] reads for case `c`: the report screen's own
/// ([`super::resolve::report_card`]), shown there only on an actionable
/// report that is not an appeal; `None` otherwise.
pub fn resolve_card(c: &CaseCtx<'_>, panel: &ActionPanel, role: Grants) -> Option<ResolveCard> {
    let r = c.report.filter(|r| r.offers.actionable && !r.appeal)?;
    super::resolve::report_card(role, c.csrf, c.subject, panel, r.id, "")
}

/// `raw` when it may be gone on to after an action: a path of cairn's own
/// UI under `/ui/` that [`super::nav::return_to`] admits (no other site, no
/// dot segment, no control or non-ASCII character); `None` otherwise.
#[must_use]
pub fn advance(raw: &str) -> Option<&str> {
    nav::return_to(raw).filter(|to| to.starts_with("/ui/"))
}

/// The checked `return_to` of form `f` ([`advance`]).
pub(crate) fn advance_of(f: &Fields) -> Option<String> {
    advance(f.get(nav::RETURN_TO)).map(str::to_owned)
}

/// Whether `to` is a case flow's next case: a checked path under
/// [`WORK_ROOT`].
#[must_use]
pub fn is_work(to: &str) -> bool {
    advance(to).is_some_and(|to| {
        to.strip_prefix(WORK_ROOT)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
    })
}

/// The redirect on to `to` (already checked) after a written change, with
/// the "done" notice word.
pub(crate) fn advance_to(to: &str) -> Response {
    super::no_store(super::see_other(&nav::with_outcome(to, "done")))
}

#[cfg(test)]
pub(crate) mod tests;
