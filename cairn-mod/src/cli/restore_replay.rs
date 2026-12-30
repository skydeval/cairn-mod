//! `cairn admin restore-replay`: the restore runbook's step 6, scripted,
//! with the restore steps of strikes, scheduled actions, link safety and
//! statistics.
//!
//! **Tiers.** The replay is a moderator's work, so it acts as one: every
//! re-issued takedown, reversal, comment and label, every scheduled-action
//! cancel and schedule, and every link-safety rule write goes to cairn over
//! admin XRPC (with a service token the moderator's PDS mints for that
//! method), through the same path as any moderator's, and reads the current
//! state the same way (`queryStatuses`, `getRecord`, `getRepo`,
//! `queryEvents`, `listScheduledActions`, `tools.ozone.safelink.*`). The
//! database is read only for the runbook's position ([`replay_gate`]), the
//! one clock every remaining duration is measured from, the restore
//! epoch and time (`restore_at`, which bounds the history a re-run reads for
//! the replay's own earlier events), and the queue router's position; the
//! one in-process write is the optional statistics refresh, which writes
//! only `report_stat`. The operator-tier commands of the other steps
//! (`restored`, `release-labels`, `unfreeze`, `restore-done`) stay as they are.
//!
//! **Input.** The team's records ([`TeamRecords`]: each subject acted on
//! after the backup, with its final state; the strikes lost with their
//! events; each account's schedule at the restore), prism's export
//! ([`PrismExport`], step 2), and, for link services, the link-safety input
//! ([`link_safety::LinkInput`]). Nothing is replayed event by event.
//!
//! **Plan, then act.** [`plan_with`] is a pure function of the input and
//! what cairn holds now. It returns the steps in the runbook's order
//! ([`Stage`]): the takedowns pass, the reversals pass, the ends pass, the
//! strikes step (which attaches strike fields to the first two passes'
//! events, [`strikes`]), the other labels, the scheduled actions
//! ([`scheduled`]), link safety ([`link_safety`]), and the optional
//! statistics refresh. `--dry-run` prints the plan and stops. A run sends
//! the steps in order and stops at the first failure; running it again
//! rebuilds the plan from the state cairn then holds, so what was done is
//! not done twice.
//!
//! **Never email.** The replay sends no email and never replays a
//! lost `modEventEmail`: it has no email action at all, a schedule it
//! re-creates carries no email fields, and strikes a lost email carried are
//! not re-issued. Message templates are not in the audit chain; re-creating
//! them stays manual.
//!
//! **Mode-free.** Nothing here reads the indexing mode: every step is
//! keyed on the configured `[[enforcement.pds]]` targets and the team's
//! records.

pub mod link_safety;
pub mod scheduled;
pub mod strikes;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;
use zeroize::Zeroizing;

use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{HttpClient, Limits};
use crate::config::Loaded;
use crate::error::exit;
use crate::outbox::restore::{ReplayGate, replay_gate};
use crate::outbox::rows::match_target;

use link_safety::{CairnEvent, CairnRule, LinkExec, LinkFacts, LinkInput, LinkPlan, Write};
use scheduled::{ScheduleRecord, Times};
use strikes::{Counted, Origin, Strike, StrikeRecord};

#[cfg(test)]
mod integration;
#[cfg(test)]
mod parity_tests;
#[cfg(test)]
mod tests;

/// The NSID every replayed action is sent to.
pub const EMIT_EVENT: &str = "tools.ozone.moderation.emitEvent";
const QUERY_STATUSES: &str = "tools.ozone.moderation.queryStatuses";
const QUERY_EVENTS: &str = "tools.ozone.moderation.queryEvents";
const GET_RECORD: &str = "tools.ozone.moderation.getRecord";
const GET_REPO: &str = "tools.ozone.moderation.getRepo";
const DEFS: &str = "tools.ozone.moderation.defs";
const REPO_REF: &str = "com.atproto.admin.defs#repoRef";
const STRONG_REF: &str = "com.atproto.repo.strongRef";
use crate::xrpc::safelink::{
    ADD_RULE, QUERY_EVENTS as SAFELINK_EVENTS, QUERY_RULES, REMOVE_RULE, UPDATE_RULE,
};
use crate::xrpc::scheduled::{CANCEL_SCHEDULED_ACTIONS, LIST_SCHEDULED_ACTIONS, SCHEDULE_ACTION};

/// The comment every replayed takedown and reversal carries.
pub const REPLAY_COMMENT: &str = "restore replay (runbook step 6)";

/// The replay refused to start (no restore hold, labels still held, bad
/// input).
pub const REPLAY_REFUSED: u8 = 65;
/// A step failed, or the restore log could not be written; what ran before it
/// stands, and a re-run continues.
pub const REPLAY_FAILED: u8 = 1;

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

/// The team's records: every subject acted on after the backup.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamRecords {
    /// One entry per subject.
    pub subjects: Vec<TeamRecord>,
    /// The strike events made after the backup.
    #[serde(default)]
    pub strikes: Vec<StrikeRecord>,
    /// Each account whose schedule changed after the backup, with its state
    /// at the restore.
    #[serde(default)]
    pub scheduled: Vec<ScheduleRecord>,
}

/// One subject's final state after the backup, from the team's records.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamRecord {
    /// An account DID or a record AT-URI.
    pub subject: String,
    /// A record's CID, when cairn holds none (else cairn's current one).
    #[serde(default)]
    pub cid: Option<String>,
    /// Whether its final state is taken down.
    #[serde(default)]
    pub taken_down: bool,
    /// The intended end (RFC 3339), for a timed takedown.
    #[serde(default)]
    pub until: Option<String>,
    /// The team's records say the takedown is permanent. A takedown with
    /// neither this nor `until` has no known end: it is replayed as
    /// permanent and listed for the team to confirm.
    #[serde(default)]
    pub permanent: bool,
    /// A takedown of it was made after the backup (whatever its final
    /// state), so a reversal of it may need a row to push.
    #[serde(default)]
    pub taken_down_after_backup: bool,
    /// When an account's running suspension started (RFC 3339), for the
    /// `suspensionStart` marker on a re-issued suspension. Without it, the
    /// ends pass uses the current suspension's start in cairn.
    #[serde(default)]
    pub suspension_start: Option<String>,
    /// Its other label values, present or not.
    #[serde(default)]
    pub labels: Vec<LabelFinal>,
}

/// One label value's final state.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelFinal {
    /// The value.
    pub val: String,
    /// Whether it is on the subject.
    pub present: bool,
    /// Its expiry (RFC 3339), if any.
    #[serde(default)]
    pub exp: Option<String>,
}

/// prism's export (runbook step 2), for both labelers.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrismExport {
    /// prism's verified rows of cairn's labels above each labeler's head.
    #[serde(default)]
    pub labels: Vec<ExportLabel>,
    /// prism's stored cursor per labeler DID (kept with the export; not
    /// used by the plan).
    #[serde(default)]
    pub cursors: BTreeMap<String, i64>,
    /// prism's own takedown state per account DID, when its operator can
    /// give it. When given, it decides instead of the rows: `restoring` or
    /// `abandoned` means prism removed the account; a DID it does not list
    /// has no row.
    #[serde(default)]
    pub takedown_states: Option<BTreeMap<String, String>>,
}

/// One exported label row.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportLabel {
    /// The labeler's DID.
    #[serde(default)]
    pub src: Option<String>,
    /// The subject: a DID or an AT-URI.
    pub uri: String,
    /// The record CID, if any.
    #[serde(default)]
    pub cid: Option<String>,
    /// The value.
    pub val: String,
    /// A negation.
    #[serde(default)]
    pub neg: bool,
    /// Its sequence number on its labeler's stream.
    pub seq: i64,
}

impl PrismExport {
    /// Whether prism removed the account `did`: its takedown state is
    /// `restoring` or `abandoned` when the states are given, else its
    /// latest `!takedown` row on the DID is active.
    pub fn removed(&self, did: &str) -> bool {
        if let Some(states) = &self.takedown_states {
            return states
                .get(did)
                .is_some_and(|s| s == "restoring" || s == "abandoned");
        }
        self.labels
            .iter()
            .filter(|l| l.uri == did && l.val == "!takedown")
            .max_by_key(|l| l.seq)
            .is_some_and(|l| !l.neg)
    }
}

/// Bad input: what is wrong, for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError(pub String);

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn time(field: &str, subject: &str, s: &str) -> Result<DateTime<Utc>, InputError> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| InputError(format!("{subject}: {field} is not an RFC 3339 time: {s}")))
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

/// A takedown's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// No end.
    Permanent,
    /// Ends at this time.
    Until(DateTime<Utc>),
}

/// A subject's current state in cairn, read over XRPC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Current {
    /// Its takedown, if one stands (`queryStatuses`).
    pub takedown: Option<End>,
    /// Its active label values and their expiries (`getRecord`/`getRepo`).
    pub labels: BTreeMap<String, Option<DateTime<Utc>>>,
    /// A record's CID, from cairn's view.
    pub cid: Option<String>,
    /// (An account with a timed takedown) the start `S` of its continuous
    /// suspension: its latest account takedown with a duration's
    /// `suspensionStart` marker, else that takedown's time (`queryEvents`).
    pub suspension_start: Option<DateTime<Utc>>,
    /// cairn's history since the restore (`restore_at`) holds the replay's
    /// own reversal of it (a `modEventReverseTakedown` with
    /// [`REPLAY_COMMENT`]): an earlier run already took it down and
    /// reversed it, so its reversal has its row (`queryEvents`; read only
    /// for a subject taken down after the backup and not taken down now).
    pub replay_reversed: bool,
}

/// What [`plan`] needs of one subject.
#[derive(Debug, Clone)]
pub struct Facts {
    /// The team's record of it.
    pub record: TeamRecord,
    /// Its current state.
    pub current: Current,
    /// Its PDS is a configured `[[enforcement.pds]]` target.
    pub on_target: bool,
    /// (An account) prism removed it, by the export (step 2).
    pub removed: bool,
}

/// The runbook's passes, in order (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Stage {
    /// Takedowns pass.
    Takedowns,
    /// Reversals pass.
    Reversals,
    /// Ends pass.
    Ends,
    /// Other labels.
    Labels,
    /// Scheduled actions.
    Scheduled,
    /// Link safety step 5.
    LinkSafety,
    /// The optional statistics refresh.
    Stats,
}

impl Stage {
    /// Its name in the printed plan.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Takedowns => "takedowns",
            Self::Reversals => "reversals",
            Self::Ends => "ends",
            Self::Labels => "labels",
            Self::Scheduled => "scheduled",
            Self::LinkSafety => "link-safety",
            Self::Stats => "stats",
        }
    }
}

/// One action the replay sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// A takedown, with a duration in hours (`!suspend`) or none
    /// (`!takedown`).
    Takedown {
        /// The duration.
        hours: Option<u32>,
    },
    /// A reversal.
    Reverse,
    /// A sticky comment.
    Comment {
        /// The text.
        text: String,
    },
    /// A label event.
    Label {
        /// Values to add.
        create: Vec<String>,
        /// Values to negate.
        negate: Vec<String>,
        /// The added values' duration in hours.
        hours: Option<u32>,
    },
    /// `cancelScheduledActions` on the account.
    CancelSchedule {
        /// The cancel's comment.
        comment: String,
    },
    /// `scheduleAction` on the account.
    Schedule(Box<scheduled::Schedule>),
    /// Link safety step 5's writes on one key.
    Link(Box<link_safety::Item>),
    /// The in-process statistics refresh of `start..=end`.
    RefreshStats {
        /// The first date.
        start: NaiveDate,
        /// The last date.
        end: NaiveDate,
    },
}

/// One step of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Its pass.
    pub stage: Stage,
    /// Its subject (a DID or an AT-URI; a link-safety key; a date range).
    pub subject: String,
    /// What it sends.
    pub action: Action,
    /// Why, for the printed plan.
    pub why: &'static str,
    /// The strike fields it carries (the strikes step).
    pub strike: Option<Strike>,
    /// The `suspensionStart` marker it carries.
    pub suspension_start: Option<DateTime<Utc>>,
}

impl Step {
    /// A step with no strike and no marker.
    pub fn new(stage: Stage, subject: &str, action: Action, why: &'static str) -> Self {
        Self {
            stage,
            subject: subject.to_owned(),
            action,
            why,
            strike: None,
            suspension_start: None,
        }
    }
}

/// The plan, and what the team must confirm or know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// Lines for the team to confirm: ends no record gives, values the
    /// replay never sends as labels.
    pub notes: Vec<String>,
    /// Lines for the team to know: what the restore lost and the replay
    /// cannot bring back, strikes not re-attached, link-safety items left or
    /// open, the steps that stay manual.
    pub report: Vec<String>,
}

/// The statistics refresh's facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsFacts {
    /// The backup's date.
    pub from: NaiveDate,
    /// Yesterday, on the database clock.
    pub yesterday: NaiveDate,
    /// The queue router has caught up with every report event.
    pub caught_up: bool,
}

/// Everything [`plan_with`] reads.
#[derive(Debug, Clone, Default)]
pub struct Input {
    /// Each subject's facts.
    pub facts: Vec<Facts>,
    /// The strikes lost with their events.
    pub strikes: Vec<StrikeRecord>,
    /// Each strike DID's strike history in cairn.
    pub strike_history: BTreeMap<String, Vec<Counted>>,
    /// Each schedule record with the account's current pending row.
    pub scheduled: Vec<(ScheduleRecord, Option<Times>)>,
    /// The link-safety step, planned.
    pub link: Option<LinkPlan>,
    /// The statistics refresh, when asked for.
    pub stats: Option<StatsFacts>,
}

/// Whole hours from `now` to `end`, rounded up, at least 1; `None` when it
/// has passed.
pub fn hours_until(end: DateTime<Utc>, now: DateTime<Utc>) -> Option<u32> {
    let secs = (end - now).num_seconds();
    if secs <= 0 {
        return None;
    }
    Some(
        u32::try_from((secs + 3599) / 3600)
            .unwrap_or(u32::MAX)
            .max(1),
    )
}

/// The pieces each pass reads.
struct Ctx<'a> {
    input: &'a Input,
    facts: &'a [Facts],
    finals: Vec<Option<End>>,
    starts: Vec<Option<DateTime<Utc>>>,
    strike_groups: BTreeMap<String, Vec<Strike>>,
    now: DateTime<Utc>,
}

impl Ctx<'_> {
    fn account(f: &Facts) -> bool {
        f.record.subject.starts_with("did:")
    }

    /// The takedowns pass re-takes down a reversed subject so its reversal
    /// has a row to push, once: not when an earlier run already sent the
    /// replay's reversal of it. A run stopped between the two finds
    /// it taken down and the reversals pass finishes it.
    fn retaken(&self, i: usize) -> bool {
        let f = &self.facts[i];
        self.finals[i].is_none()
            && f.on_target
            && f.record.taken_down_after_backup
            && f.current.takedown.is_none()
            && !f.current.replay_reversed
    }

    fn hours(&self, end: End) -> Option<u32> {
        match end {
            End::Permanent => None,
            End::Until(t) => hours_until(t, self.now),
        }
    }
}

fn by_hand(end: DateTime<Utc>) -> Action {
    Action::Comment {
        text: format!(
            "Restore replay: this takedown is meant to end at {}. Reverse it by hand then, \
             without a duration (a timed takedown here would leave prism unable to restore \
             the account).",
            end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
    }
}

/// The marker a re-issued account suspension carries.
fn marked(mut s: Step, account: bool, start: Option<DateTime<Utc>>) -> Step {
    if account && matches!(s.action, Action::Takedown { hours: Some(_) }) {
        s.suspension_start = start;
    }
    s
}

fn takedowns(cx: &Ctx<'_>, plan: &mut Plan) {
    let out = &mut plan.steps;
    for (i, f) in cx.facts.iter().enumerate() {
        let step = |action, why| Step::new(Stage::Takedowns, &f.record.subject, action, why);
        let account = Ctx::account(f);
        match (cx.finals[i], f.current.takedown) {
            (Some(end), None) if account && f.on_target && f.removed => {
                out.push(step(
                    Action::Takedown { hours: None },
                    "taken down at its end; prism removed the account, so without a duration",
                ));
                if let End::Until(t) = end {
                    out.push(step(by_hand(t), "its intended end is a time"));
                }
            }
            (Some(end), None) => out.push(marked(
                step(
                    Action::Takedown {
                        hours: cx.hours(end),
                    },
                    "taken down at its end, not now: the remaining duration",
                ),
                account,
                // Only the team's records know a post-backup suspension's
                // start.
                cx.starts[i],
            )),
            _ if cx.retaken(i) => {
                let hours = if account && !f.removed { Some(1) } else { None };
                out.push(step(
                    Action::Takedown { hours },
                    "reversed at its end, taken down after the backup: a row for the reversal",
                ));
            }
            _ => {}
        }
    }
}

fn reversals(cx: &Ctx<'_>, plan: &mut Plan) {
    for (i, f) in cx.facts.iter().enumerate() {
        if cx.finals[i].is_none() && (f.current.takedown.is_some() || cx.retaken(i)) {
            plan.steps.push(Step::new(
                Stage::Reversals,
                &f.record.subject,
                Action::Reverse,
                "reversed at its end, taken down now",
            ));
        }
    }
}

/// Two ends differ: one is permanent and the other not, or the times are
/// an hour or more apart (durations are whole hours).
fn differ(a: End, b: End) -> bool {
    match (a, b) {
        (End::Permanent, End::Permanent) => false,
        (End::Until(x), End::Until(y)) => (x - y).num_seconds().abs() >= 3600,
        _ => true,
    }
}

fn ends(cx: &Ctx<'_>, plan: &mut Plan) {
    let out = &mut plan.steps;
    for (i, f) in cx.facts.iter().enumerate() {
        let (Some(want), Some(now_end)) = (cx.finals[i], f.current.takedown) else {
            continue;
        };
        let step = |action, why| Step::new(Stage::Ends, &f.record.subject, action, why);
        let account = Ctx::account(f);
        let account_on_target = account && f.on_target;
        match (now_end, want) {
            // The exception: never turn a permanent account takedown on a
            // target into a timed one by a reversal.
            (End::Permanent, End::Until(t)) if account_on_target => {
                out.push(step(
                    by_hand(t),
                    "permanent now, timed at its end: left permanent",
                ));
            }
            (End::Until(_), _) if account_on_target && f.removed => {
                out.push(step(
                    Action::Reverse,
                    "timed now, but prism removed the account",
                ));
                out.push(step(
                    Action::Takedown { hours: None },
                    "taken down again without a duration",
                ));
                if let End::Until(t) = want {
                    out.push(step(by_hand(t), "its intended end is a time"));
                }
            }
            _ if differ(want, now_end) => {
                out.push(step(
                    Action::Reverse,
                    "its end differs from the current one",
                ));
                // A running suspension re-issued here keeps its original
                // start: the records' start, else cairn's.
                let start = cx.starts[i].or(f.current.suspension_start);
                out.push(marked(
                    step(
                        Action::Takedown {
                            hours: cx.hours(want),
                        },
                        "taken down again at once with the intended end",
                    ),
                    account,
                    start,
                ));
            }
            _ => {}
        }
    }
}

/// The strikes step: attach each DID's strikes to the takedowns and
/// reversals passes' events; what is left is reported.
fn strikes_step(cx: &Ctx<'_>, plan: &mut Plan) {
    strikes::attach(&mut plan.steps, &cx.strike_groups, &mut plan.report);
}

fn labels(cx: &Ctx<'_>, plan: &mut Plan) {
    let out = &mut plan.steps;
    for f in cx.facts {
        let mut create: BTreeMap<Option<u32>, Vec<String>> = BTreeMap::new();
        let mut negate = Vec::new();
        for l in &f.record.labels {
            // `modEventLabel` refuses these; they belong to the passes above.
            if l.val == "!takedown" || l.val == "!suspend" {
                continue;
            }
            // Validated by [`facts_finals`]: every exp parses.
            let exp = l.exp.as_deref().and_then(|e| time("exp", "", e).ok());
            let want = l.present && exp.is_none_or(|t| t > cx.now);
            let have = f.current.labels.get(&l.val);
            if want {
                let hours = exp.and_then(|t| hours_until(t, cx.now));
                let same = have.is_some_and(|h| match (h, exp) {
                    (None, None) => true,
                    (Some(a), Some(b)) => (*a - b).num_seconds().abs() < 3600,
                    _ => false,
                });
                if !same {
                    create.entry(hours).or_default().push(l.val.clone());
                }
            } else if have.is_some() {
                negate.push(l.val.clone());
            }
        }
        for (hours, vals) in create {
            out.push(Step::new(
                Stage::Labels,
                &f.record.subject,
                Action::Label {
                    create: vals,
                    negate: Vec::new(),
                    hours,
                },
                "present at its end, absent or with another expiry now",
            ));
        }
        if !negate.is_empty() {
            out.push(Step::new(
                Stage::Labels,
                &f.record.subject,
                Action::Label {
                    create: Vec::new(),
                    negate,
                    hours: None,
                },
                "absent at its end, present now",
            ));
        }
    }
}

/// The scheduled-actions step (validated in [`plan_with`]).
fn scheduled_step(cx: &Ctx<'_>, plan: &mut Plan) {
    if let Ok(steps) = scheduled::plan(&cx.input.scheduled) {
        plan.steps.extend(steps);
    }
}

fn link_step(cx: &Ctx<'_>, plan: &mut Plan) {
    if let Some(l) = &cx.input.link {
        plan.steps.extend(l.steps.iter().cloned());
        plan.report.extend(l.report.iter().cloned());
    }
}

/// The optional statistics refresh: once the queue router has caught up,
/// every date from the backup's to yesterday, in ranges of at most
/// [`crate::stats::refresh::MAX_DAYS`] days.
fn stats_step(cx: &Ctx<'_>, plan: &mut Plan) {
    let Some(s) = cx.input.stats else {
        return;
    };
    if !s.caught_up {
        plan.report.push(
            "statistics: the queue router has not caught up with the report events; no \
             refresh now. Recompute later from the Recompute form or refreshStats (from the \
             backup's date to yesterday)"
                .to_owned(),
        );
        return;
    }
    let mut start = s.from;
    while start <= s.yesterday {
        let end = (start + TimeDelta::days(crate::stats::refresh::MAX_DAYS - 1)).min(s.yesterday);
        plan.steps.push(Step::new(
            Stage::Stats,
            &format!("{start}..{end}"),
            Action::RefreshStats { start, end },
            "statistics after the backup are gone: recompute (never marks a day final)",
        ));
        start = end + TimeDelta::days(1);
    }
}

/// What the restore loses and the replay cannot bring back, and what stays
/// manual (the inbox and email), printed with every plan.
fn standing_report(plan: &mut Plan) {
    for line in [
        "inbox: inbox appeals (their events and tickets), notifications, seen markers and \
         notification preferences written after the backup are lost; they exist nowhere else. \
         An author appeals again; a lost appeal's appealed flag is simply absent",
        "inbox: each re-issued takedown and reversal writes its author's notifications again \
         (a second actionTaken for a re-issued takedown) and takes target_services from the \
         current target resolution",
        "inbox: run cairn admin restore-done only after this replay: until then expired \
         suspensions still read takendown with standing atRisk; the ends pass above settles \
         them before the hold is released",
        "email: the replay sends no email and never re-sends a lost modEventEmail (the accounts \
         already have those emails)",
        "email: message templates are not in the audit chain: re-create any made or changed \
         after the backup from the team's records on the templates screen",
    ] {
        plan.report.push(line.to_owned());
    }
}

/// One pass of the plan.
type Pass = fn(&Ctx<'_>, &mut Plan);

/// The passes, in runbook order (module docs).
const PASSES: &[Pass] = &[
    takedowns,
    reversals,
    ends,
    strikes_step,
    labels,
    scheduled_step,
    link_step,
    stats_step,
];

/// Each subject's final takedown and recorded suspension start, and the
/// notes its input asks for.
#[allow(clippy::type_complexity)]
fn facts_finals(
    facts: &[Facts],
    now: DateTime<Utc>,
) -> Result<(Vec<Option<End>>, Vec<Option<DateTime<Utc>>>, Vec<String>), InputError> {
    let mut finals = Vec::with_capacity(facts.len());
    let mut starts = Vec::with_capacity(facts.len());
    let mut notes = Vec::new();
    for f in facts {
        let r = &f.record;
        for l in &r.labels {
            if let Some(e) = &l.exp {
                time("exp", &r.subject, e)?;
            }
            if l.val == "!takedown" || l.val == "!suspend" {
                notes.push(format!(
                    "{}: {} is never replayed as a label; give it as taken_down",
                    r.subject, l.val
                ));
            }
        }
        starts.push(
            r.suspension_start
                .as_deref()
                .map(|s| time("suspension_start", &r.subject, s))
                .transpose()?,
        );
        let until = r
            .until
            .as_deref()
            .map(|u| time("until", &r.subject, u))
            .transpose()?;
        if r.permanent && until.is_some() {
            return Err(InputError(format!(
                "{}: permanent and until are both given",
                r.subject
            )));
        }
        finals.push(match (r.taken_down, until) {
            (false, _) => None,
            (true, Some(t)) if t <= now => None,
            (true, Some(t)) => Some(End::Until(t)),
            (true, None) => {
                if !r.permanent {
                    notes.push(format!(
                        "{}: taken down with no end in the team's records; replayed as \
                         permanent: the team confirms it",
                        r.subject
                    ));
                }
                Some(End::Permanent)
            }
        });
    }
    Ok((finals, starts, notes))
}

/// The replay's plan for `facts` alone at `now` (the database clock).
///
/// # Errors
///
/// A time in the input that does not parse, or a subject both permanent
/// and timed.
pub fn plan(facts: &[Facts], now: DateTime<Utc>) -> Result<Plan, InputError> {
    plan_with(
        &Input {
            facts: facts.to_vec(),
            ..Input::default()
        },
        now,
    )
}

/// The replay's whole plan for `input` at `now` (the database clock).
///
/// # Errors
///
/// Bad input: a time that does not parse, a subject both permanent and
/// timed, a strike or schedule record that is not usable.
pub fn plan_with(input: &Input, now: DateTime<Utc>) -> Result<Plan, InputError> {
    let (finals, starts, notes) = facts_finals(&input.facts, now)?;
    let (strike_groups, strike_report) = strikes::groups(&input.strikes, &input.strike_history)?;
    // Validated here so the pass cannot fail.
    scheduled::plan(&input.scheduled)?;
    let cx = Ctx {
        input,
        facts: &input.facts,
        finals,
        starts,
        strike_groups,
        now,
    };
    let mut plan = Plan {
        steps: Vec::new(),
        notes,
        report: strike_report,
    };
    for pass in PASSES {
        pass(&cx, &mut plan);
    }
    standing_report(&mut plan);
    Ok(plan)
}

impl Step {
    /// One line of the printed plan.
    pub fn describe(&self) -> String {
        let what = match &self.action {
            Action::Takedown { hours: None } => "takedown, no duration (!takedown)".to_owned(),
            Action::Takedown { hours: Some(h) } => format!("takedown for {h} h"),
            Action::Reverse => "reverse takedown".to_owned(),
            Action::Comment { text } => format!("sticky comment: {text}"),
            Action::Label {
                create,
                negate,
                hours,
            } => {
                let mut parts = Vec::new();
                if !create.is_empty() {
                    parts.push(format!(
                        "add {}{}",
                        create.join(","),
                        hours.map_or(String::new(), |h| format!(" for {h} h"))
                    ));
                }
                if !negate.is_empty() {
                    parts.push(format!("negate {}", negate.join(",")));
                }
                format!("label: {}", parts.join("; "))
            }
            Action::CancelSchedule { .. } => "cancel the pending scheduled takedown".to_owned(),
            Action::Schedule(s) => s.describe(),
            Action::Link(item) => item.describe(),
            Action::RefreshStats { .. } => "refreshStats, in-process".to_owned(),
        };
        let mut extra = String::new();
        if let Some(s) = &self.strike {
            extra.push_str(&format!(", carrying {}", s.describe()));
        }
        if let Some(t) = self.suspension_start {
            extra.push_str(&format!(
                ", suspensionStart {}",
                t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ));
        }
        format!(
            "[{}] {}: {}{} ({})",
            self.stage.as_str(),
            self.subject,
            what,
            extra,
            self.why
        )
    }
}

// ---------------------------------------------------------------------------
// Over XRPC, as a moderator
// ---------------------------------------------------------------------------

/// A failure talking to the moderator's PDS or to cairn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallError(pub String);

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

const READ: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 4 << 20,
};
/// emitEvent may take as long as the proxy allows it (200 s).
const EMIT: Limits = Limits {
    timeout: Duration::from_secs(200),
    max_bytes: 1 << 20,
};

fn xrpc(base: &Url, nsid: &str, query: &[(&str, &str)]) -> Result<Url, CallError> {
    let mut u = Url::parse(&format!(
        "{}/xrpc/{nsid}",
        base.as_str().trim_end_matches('/')
    ))
    .map_err(|_| CallError(format!("{base} is not a usable origin")))?;
    if !query.is_empty() {
        u.query_pairs_mut().extend_pairs(query);
    }
    Ok(u)
}

fn bearer(token: &str) -> Result<HeaderMap, CallError> {
    let mut v = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| CallError("an unusable token".into()))?;
    v.set_sensitive(true);
    let mut h = HeaderMap::new();
    h.insert(AUTHORIZATION, v);
    Ok(h)
}

fn failure(call: &str, status: u16, body: &[u8]) -> CallError {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let error = v.get("error").and_then(Value::as_str).unwrap_or("");
    let message = v.get("message").and_then(Value::as_str).unwrap_or("");
    CallError(
        format!("{call}: status {status} {error} {message}")
            .trim_end()
            .to_owned(),
    )
}

/// The moderator's session on their own PDS, which mints a service token
/// for each call to cairn.
#[derive(Debug)]
pub struct Moderator {
    http: HttpClient,
    pds: Url,
    access: Zeroizing<String>,
    /// The moderator's DID (the session's).
    pub did: String,
}

impl Moderator {
    /// An app-password session for `did` on `pds`.
    ///
    /// # Errors
    ///
    /// The PDS refused or could not be reached, or the session is another
    /// account's.
    pub async fn login(
        http: &HttpClient,
        pds: &Url,
        did: &str,
        password: &str,
    ) -> Result<Self, CallError> {
        let a = http
            .post_json(
                &xrpc(pds, "com.atproto.server.createSession", &[])?,
                HeaderMap::new(),
                &json!({"identifier": did, "password": password}),
                READ,
            )
            .await
            .map_err(|e| CallError(format!("createSession: {e}")))?;
        if a.status != 200 {
            return Err(failure("createSession", a.status, &a.body));
        }
        let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
        let (Some(access), Some(session_did)) = (
            v.get("accessJwt").and_then(Value::as_str),
            v.get("did").and_then(Value::as_str),
        ) else {
            return Err(CallError("createSession answered no session".into()));
        };
        if session_did != did {
            return Err(CallError(format!(
                "createSession answered a session for {session_did}, not {did}"
            )));
        }
        Ok(Self {
            http: http.clone(),
            pds: pds.clone(),
            access: Zeroizing::new(access.to_owned()),
            did: did.to_owned(),
        })
    }

    /// A service token for `lxm` at `aud`, from the moderator's PDS.
    async fn token(&self, aud: &str, lxm: &str) -> Result<Zeroizing<String>, CallError> {
        let a = self
            .http
            .get(
                &xrpc(
                    &self.pds,
                    "com.atproto.server.getServiceAuth",
                    &[("aud", aud), ("lxm", lxm)],
                )?,
                bearer(&self.access)?,
                READ,
            )
            .await
            .map_err(|e| CallError(format!("getServiceAuth: {e}")))?;
        if a.status != 200 {
            return Err(failure("getServiceAuth", a.status, &a.body));
        }
        serde_json::from_slice::<Value>(&a.body)
            .ok()
            .and_then(|v| {
                v.get("token")?
                    .as_str()
                    .map(|t| Zeroizing::new(t.to_owned()))
            })
            .ok_or_else(|| CallError("getServiceAuth answered no token".into()))
    }
}

/// cairn's admin XRPC, called as the moderator.
#[derive(Debug)]
pub struct CairnApi {
    /// cairn's public origin (`[service] public_url`).
    pub base: Url,
    /// cairn's service DID (`[service] did`), the tokens' `aud`.
    pub aud: String,
    /// The moderator.
    pub moderator: Moderator,
}

/// A refused or failed write: the XRPC error name when cairn answered one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteError {
    /// cairn's `error`, when it answered.
    pub error: Option<String>,
    /// The failure.
    pub call: CallError,
}

fn page_cursor(v: &Value) -> Option<String> {
    v.get("cursor").and_then(Value::as_str).map(str::to_owned)
}

impl CairnApi {
    async fn get(&self, nsid: &str, query: &[(&str, &str)]) -> Result<(u16, Value), CallError> {
        let token = self.moderator.token(&self.aud, nsid).await?;
        let a = self
            .moderator
            .http
            .get(&xrpc(&self.base, nsid, query)?, bearer(&token)?, READ)
            .await
            .map_err(|e| CallError(format!("{nsid}: {e}")))?;
        let v = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
        Ok((a.status, v))
    }

    async fn post(&self, nsid: &str, body: &Value) -> Result<(u16, Value), CallError> {
        let token = self.moderator.token(&self.aud, nsid).await?;
        let a = self
            .moderator
            .http
            .post_json(&xrpc(&self.base, nsid, &[])?, bearer(&token)?, body, EMIT)
            .await
            .map_err(|e| CallError(format!("{nsid}: {e}")))?;
        let v = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
        Ok((a.status, v))
    }

    async fn post_ok(&self, nsid: &str, body: &Value) -> Result<Value, CallError> {
        let (status, v) = self.post(nsid, body).await?;
        if status != 200 {
            return Err(failure(nsid, status, &v.to_string().into_bytes()));
        }
        Ok(v)
    }

    /// Every `queryEvents` page for `query` (with `cursor` added per page).
    async fn events(&self, query: &[(&str, &str)]) -> Result<Vec<Value>, CallError> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut q: Vec<(&str, &str)> = query.to_vec();
            q.push(("limit", "100"));
            if let Some(c) = &cursor {
                q.push(("cursor", c));
            }
            let (status, v) = self.get(QUERY_EVENTS, &q).await?;
            if status != 200 {
                return Err(failure(QUERY_EVENTS, status, &v.to_string().into_bytes()));
            }
            let page = v
                .get("events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let done = page.is_empty();
            out.extend(page);
            cursor = page_cursor(&v);
            if done || cursor.is_none() {
                return Ok(out);
            }
        }
    }

    /// `subject`'s current state in cairn.
    ///
    /// # Errors
    ///
    /// A failed read.
    pub async fn current(&self, subject: &str) -> Result<Current, CallError> {
        let (status, v) = self.get(QUERY_STATUSES, &[("subject", subject)]).await?;
        if status != 200 {
            return Err(failure(QUERY_STATUSES, status, &v.to_string().into_bytes()));
        }
        let s = v
            .get("subjectStatuses")
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        let takedown = s
            .filter(|s| s.get("takendown").and_then(Value::as_bool) == Some(true))
            .map(|s| {
                s.get("suspendUntil")
                    .and_then(Value::as_str)
                    .and_then(|t| time("suspendUntil", subject, t).ok())
                    .map_or(End::Permanent, End::Until)
            });
        let (nsid, key) = if subject.starts_with("did:") {
            (GET_REPO, "did")
        } else {
            (GET_RECORD, "uri")
        };
        let (status, view) = self.get(nsid, &[(key, subject)]).await?;
        let view = match status {
            200 => view,
            // Nothing held of it: no labels, no CID.
            400 | 404 => Value::Null,
            _ => return Err(failure(nsid, status, &view.to_string().into_bytes())),
        };
        let mut labels = BTreeMap::new();
        for l in view
            .get("labels")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if l.get("neg").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(val) = l.get("val").and_then(Value::as_str) else {
                continue;
            };
            let exp = l
                .get("exp")
                .and_then(Value::as_str)
                .and_then(|t| time("exp", subject, t).ok());
            labels.insert(val.to_owned(), exp);
        }
        let suspension_start =
            if subject.starts_with("did:") && matches!(takedown, Some(End::Until(_))) {
                self.suspension_start(subject).await?
            } else {
                None
            };
        Ok(Current {
            takedown,
            labels,
            cid: view.get("cid").and_then(Value::as_str).map(str::to_owned),
            suspension_start,
            replay_reversed: false,
        })
    }

    /// Whether cairn's history since `since` (the restore's `restore_at`)
    /// holds the replay's own reversal of `subject`: a
    /// `modEventReverseTakedown` carrying [`REPLAY_COMMENT`], by whichever
    /// moderator ran the replay.
    ///
    /// # Errors
    ///
    /// A failed read.
    pub async fn replay_reversed(
        &self,
        subject: &str,
        since: DateTime<Utc>,
    ) -> Result<bool, CallError> {
        let types = format!("{DEFS}#modEventReverseTakedown");
        let after = crate::xrpc::compat::time(since);
        let events = self
            .events(&[
                ("subject", subject),
                ("types", &types),
                ("createdAfter", &after),
            ])
            .await?;
        Ok(events
            .iter()
            .any(|e| e.pointer("/event/comment").and_then(Value::as_str) == Some(REPLAY_COMMENT)))
    }

    /// The start `S` of `did`'s continuous suspension, as time served reads
    /// it: its latest account takedown with a duration's
    /// `modTool.meta.suspensionStart`, else that takedown's time.
    ///
    /// # Errors
    ///
    /// A failed read.
    pub async fn suspension_start(&self, did: &str) -> Result<Option<DateTime<Utc>>, CallError> {
        let types = format!("{DEFS}#modEventTakedown");
        let events = self.events(&[("subject", did), ("types", &types)]).await?;
        let rfc = |v: Option<&Value>| {
            v.and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|s| s.with_timezone(&Utc))
        };
        Ok(events
            .iter()
            .find(|e| {
                e.pointer("/event/durationInHours")
                    .and_then(Value::as_i64)
                    .is_some_and(|h| h > 0)
            })
            .and_then(|e| {
                rfc(e.pointer("/modTool/meta/suspensionStart")).or_else(|| rfc(e.get("createdAt")))
            }))
    }

    /// `did`'s strike history in cairn: every event with strike fields on
    /// the account or any of its records, each with where it came from (an
    /// earlier run of the replay, by its comment; another event made since
    /// `restore_at`; else the backup).
    ///
    /// # Errors
    ///
    /// A failed read.
    pub async fn strike_history(
        &self,
        did: &str,
        restore_at: Option<DateTime<Utc>>,
    ) -> Result<Vec<Counted>, CallError> {
        let events = self
            .events(&[
                ("subject", did),
                ("includeAllUserRecords", "true"),
                ("withStrike", "true"),
            ])
            .await?;
        Ok(events
            .iter()
            .filter_map(|e| {
                let count = e
                    .pointer("/event/strikeCount")
                    .and_then(Value::as_i64)
                    .and_then(|n| i32::try_from(n).ok())?;
                let expires_at = e
                    .pointer("/event/strikeExpiresAt")
                    .and_then(Value::as_str)
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|s| s.with_timezone(&Utc));
                let created_at = e
                    .get("createdAt")
                    .and_then(Value::as_str)
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|s| s.with_timezone(&Utc));
                let origin = if e.pointer("/event/comment").and_then(Value::as_str)
                    == Some(REPLAY_COMMENT)
                {
                    Origin::EarlierRun
                } else if restore_at.zip(created_at).is_some_and(|(r, c)| c >= r) {
                    Origin::SinceRestore
                } else {
                    Origin::Backup
                };
                Some(Counted {
                    count,
                    expires_at,
                    origin,
                })
            })
            .collect())
    }

    /// `did`'s pending scheduled takedown's times, if one is pending.
    ///
    /// # Errors
    ///
    /// A failed read.
    pub async fn pending_schedule(&self, did: &str) -> Result<Option<Times>, CallError> {
        let v = self
            .post_ok(
                LIST_SCHEDULED_ACTIONS,
                &json!({"statuses": ["pending"], "subjects": [did]}),
            )
            .await?;
        Ok(v.get("actions")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .map(scheduled::view_times))
    }

    /// Every link-safety event with an id above `m`, ascending.
    ///
    /// # Errors
    ///
    /// A failed read.
    pub async fn safelink_events(&self, m: i64) -> Result<Vec<CairnEvent>, CallError> {
        let mut out = Vec::new();
        let mut cursor = m.to_string();
        loop {
            let v = self
                .post_ok(
                    SAFELINK_EVENTS,
                    &json!({"cursor": cursor, "sortDirection": "asc", "limit": 100}),
                )
                .await?;
            let page = v
                .get("events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let s = |e: &Value, k: &str| {
                e.get(k)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            for e in &page {
                out.push(CairnEvent {
                    id: e.get("id").and_then(Value::as_i64).unwrap_or(0),
                    event_type: s(e, "eventType"),
                    url: s(e, "url"),
                    pattern: s(e, "pattern"),
                    action: s(e, "action"),
                    created_by: s(e, "createdBy"),
                });
            }
            match page_cursor(&v) {
                Some(c) if !page.is_empty() && c != cursor => cursor = c,
                _ => return Ok(out),
            }
        }
    }

    /// Every current link-safety rule.
    ///
    /// # Errors
    ///
    /// A failed read.
    pub async fn safelink_rules(&self) -> Result<Vec<CairnRule>, CallError> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut body = json!({"limit": 100});
            if let Some(c) = &cursor {
                body["cursor"] = c.clone().into();
            }
            let v = self.post_ok(QUERY_RULES, &body).await?;
            let page = v
                .get("rules")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let s = |e: &Value, k: &str| {
                e.get(k)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            for r in &page {
                out.push(CairnRule {
                    url: s(r, "url"),
                    pattern: s(r, "pattern"),
                    action: s(r, "action"),
                    reason: s(r, "reason"),
                    source: s(r, "source"),
                    comment: r.get("comment").and_then(Value::as_str).map(str::to_owned),
                });
            }
            let next = page_cursor(&v);
            if page.is_empty() || next.is_none() || next == cursor {
                return Ok(out);
            }
            cursor = next;
        }
    }

    /// One link-safety write; the event id it returns.
    async fn safelink_write(&self, nsid: &str, body: &Value) -> Result<i64, WriteError> {
        let (status, v) = self
            .post(nsid, body)
            .await
            .map_err(|call| WriteError { error: None, call })?;
        if status != 200 {
            return Err(WriteError {
                error: v.get("error").and_then(Value::as_str).map(str::to_owned),
                call: failure(nsid, status, &v.to_string().into_bytes()),
            });
        }
        v.get("id").and_then(Value::as_i64).ok_or(WriteError {
            error: None,
            call: CallError(format!("{nsid} answered no event id")),
        })
    }

    /// Send `step` as an `emitEvent`. `cid` is a record subject's CID.
    ///
    /// # Errors
    ///
    /// cairn refused it or could not be reached.
    pub async fn emit(&self, step: &Step, cid: Option<&str>) -> Result<(), CallError> {
        let body = emit_body(step, cid, &self.moderator.did)?;
        self.post_ok(EMIT_EVENT, &body).await.map(|_| ())
    }
}

/// The `emitEvent` body for `step`: its strike fields and `suspensionStart`
/// marker included.
///
/// # Errors
///
/// A record subject with no CID, or a step that is not a moderation event.
pub fn emit_body(step: &Step, cid: Option<&str>, created_by: &str) -> Result<Value, CallError> {
    let subject = if step.subject.starts_with("did:") {
        json!({"$type": REPO_REF, "did": step.subject})
    } else {
        let cid = cid.ok_or_else(|| {
            CallError(format!(
                "{}: cairn holds no version of it; give its cid in the team's records",
                step.subject
            ))
        })?;
        json!({"$type": STRONG_REF, "uri": step.subject, "cid": cid})
    };
    let mut event = match &step.action {
        Action::Takedown { .. } => {
            json!({"$type": format!("{DEFS}#modEventTakedown"), "comment": REPLAY_COMMENT})
        }
        Action::Reverse => {
            json!({"$type": format!("{DEFS}#modEventReverseTakedown"), "comment": REPLAY_COMMENT})
        }
        Action::Comment { text } => {
            json!({"$type": format!("{DEFS}#modEventComment"), "comment": text, "sticky": true})
        }
        Action::Label { create, negate, .. } => json!({
            "$type": format!("{DEFS}#modEventLabel"),
            "comment": REPLAY_COMMENT,
            "createLabelVals": create,
            "negateLabelVals": negate,
        }),
        _ => {
            return Err(CallError(format!(
                "{}: not a moderation event",
                step.subject
            )));
        }
    };
    if let Action::Takedown { hours: Some(h) } | Action::Label { hours: Some(h), .. } = &step.action
    {
        event["durationInHours"] = json!(h);
    }
    if let Some(s) = &step.strike {
        event["strikeCount"] = json!(s.count);
        if let Some(t) = s.expires_at {
            event["strikeExpiresAt"] = crate::xrpc::compat::time(t).into();
        }
        if let Some(v) = &s.severity {
            event["severityLevel"] = v.clone().into();
        }
        if !s.policies.is_empty() {
            event["policies"] = json!(s.policies);
        }
    }
    let mut body = json!({"event": event, "subject": subject, "createdBy": created_by});
    if let Some(t) = step.suspension_start {
        body["modTool"] = json!({"name": crate::ui::strikes::TOOL, "meta": {
            "suspensionStart": t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        }});
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

/// `cairn admin restore-replay`'s arguments.
#[derive(Debug, Clone)]
pub struct Args<'a> {
    /// The team's records (JSON, [`TeamRecords`]).
    pub records: &'a Path,
    /// prism's export (JSON, [`PrismExport`]).
    pub export: &'a Path,
    /// The moderator acting.
    pub moderator: &'a str,
    /// The moderator's app password file (mode 0600).
    pub password_file: &'a Path,
    /// The moderator's PDS, else their DID document's.
    pub moderator_pds: Option<&'a Url>,
    /// The link-safety input (JSON, [`LinkInput`]).
    pub link_safety: Option<&'a Path>,
    /// Refresh statistics from this date (the backup's) to yesterday.
    pub refresh_stats_from: Option<NaiveDate>,
    /// Print the plan only.
    pub dry_run: bool,
}

fn read_json<T: serde::de::DeserializeOwned>(what: &str, path: &Path) -> Result<T, InputError> {
    let bytes = std::fs::read(path)
        .map_err(|e| InputError(format!("{what} {}: {}", path.display(), e.kind())))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| InputError(format!("{what} {}: {e}", path.display())))
}

/// Why the gate refuses a run, if it does.
pub fn gate_refusal(gate: &ReplayGate) -> Option<&'static str> {
    if !gate.timed_held {
        Some(
            "no restore hold is set: the replay is runbook step 6, after cairn admin restored \
             and before cairn admin restore-done",
        )
    } else if gate.labels_held {
        Some("labels are still held: run cairn admin release-labels first (runbook step 5)")
    } else {
        None
    }
}

/// The DID a subject belongs to.
fn did_of(subject: &str) -> &str {
    subject
        .strip_prefix("at://")
        .and_then(|r| r.split('/').next())
        .unwrap_or(subject)
}

/// Run the replay.
pub fn run(config_path: &Path, args: &Args<'_>) -> ExitCode {
    let loaded = match super::load_config(config_path) {
        Ok(l) => l,
        Err(code) => return code,
    };
    super::runtime().block_on(run_loaded(&loaded, args))
}

/// The replay's HTTP client and DID resolver: the upstream pair `cairn
/// serve` uses, so every DID resolves where serve resolves it. In a `stubs`
/// build that is `[dev] plc_url` over a client admitting `[dev]
/// stub_origins`; a plain client there could not fetch from the stub PLC.
fn replay_clients(loaded: &Loaded) -> (HttpClient, DidResolver) {
    let http = super::serve::upstream_http(loaded);
    let resolver = super::serve::upstream_resolver(loaded, http.clone());
    (http, resolver)
}

/// Whether a DID's PDS is a configured target (the replay's one outside
/// lookup besides cairn's XRPC).
pub trait TargetMatch {
    /// `did`'s PDS is a configured `[[enforcement.pds]]` target.
    fn on_target(&self, did: &str) -> impl std::future::Future<Output = Result<bool, String>>;
}

struct Resolved<'a> {
    resolver: &'a DidResolver,
    targets: &'a [crate::config::PdsTarget],
}

impl TargetMatch for Resolved<'_> {
    async fn on_target(&self, did: &str) -> Result<bool, String> {
        if self.targets.is_empty() {
            return Ok(false);
        }
        match self.resolver.resolve(did, Freshness::Fresh).await {
            Ok(doc) => Ok(doc
                .pds_endpoint()
                .is_some_and(|u| match_target(self.targets, &u).is_some())),
            Err(e) => Err(format!("cannot resolve {did} to match its PDS: {e}")),
        }
    }
}

/// The input files, read.
#[derive(Debug, Clone)]
pub struct Files {
    /// The team's records.
    pub records: TeamRecords,
    /// prism's export.
    pub export: PrismExport,
    /// The link-safety input.
    pub link: Option<LinkInput>,
}

/// Read what cairn holds now and plan (everything a run and a dry run
/// share). `gate.now` is the clock; `pool` gives the restore epoch, the
/// router's position and the statistics date.
///
/// # Errors
///
/// A failed read, or bad input.
pub async fn gather(
    api: &CairnApi,
    pool: &PgPool,
    now: DateTime<Utc>,
    files: &Files,
    targets: &impl TargetMatch,
    refresh_stats_from: Option<NaiveDate>,
) -> Result<Plan, InputError> {
    let mut input = Input::default();
    let restore_at = restore_at(pool).await?;
    for record in &files.records.subjects {
        let mut current = api
            .current(&record.subject)
            .await
            .map_err(|e| InputError(format!("{}: {e}", record.subject)))?;
        // Only a subject the takedowns pass could re-take down needs it.
        if let Some(since) = restore_at
            && record.taken_down_after_backup
            && current.takedown.is_none()
        {
            current.replay_reversed = api
                .replay_reversed(&record.subject, since)
                .await
                .map_err(|e| InputError(format!("{}: {e}", record.subject)))?;
        }
        let did = did_of(&record.subject).to_owned();
        let on_target = targets
            .on_target(&did)
            .await
            .map_err(|e| InputError(format!("{}: {e}", record.subject)))?;
        let removed = record.subject.starts_with("did:") && files.export.removed(&did);
        input.facts.push(Facts {
            record: record.clone(),
            current,
            on_target,
            removed,
        });
    }
    input.strikes.clone_from(&files.records.strikes);
    let dids: BTreeSet<&str> = files
        .records
        .strikes
        .iter()
        .map(|s| s.did.as_str())
        .collect();
    for did in dids {
        let h = api
            .strike_history(did, restore_at)
            .await
            .map_err(|e| InputError(format!("{did}: {e}")))?;
        input.strike_history.insert(did.to_owned(), h);
    }
    for r in &files.records.scheduled {
        let pending = if r.subject.starts_with("did:") {
            api.pending_schedule(&r.subject)
                .await
                .map_err(|e| InputError(format!("{}: {e}", r.subject)))?
        } else {
            None
        };
        input.scheduled.push((r.clone(), pending));
    }
    if let Some(link) = &files.link {
        let mut facts = LinkFacts {
            own: link_safety::read_ledger(&link.ledger)?,
            ..LinkFacts::default()
        };
        if let Some(p) = &link.restore_log {
            let epoch = current_epoch(pool).await?;
            let mut log = link_safety::read_log(p)?;
            log.retain(|e| e.new_epoch != epoch);
            facts.log = Some(log);
        }
        let m = link_safety::lineage(link, facts.log.as_deref()).m;
        facts.events = api.safelink_events(m).await.map_err(|e| InputError(e.0))?;
        facts.rules = api.safelink_rules().await.map_err(|e| InputError(e.0))?;
        input.link = Some(link_safety::plan(link, &facts));
    }
    if let Some(from) = refresh_stats_from {
        let db = |e: sqlx::Error| InputError(crate::db::describe_connect_error(&e));
        let today = crate::stats::read::today(pool).await.map_err(db)?;
        let caught_up = crate::stats::worker::router_caught_up(pool, now)
            .await
            .map_err(db)?;
        input.stats = Some(StatsFacts {
            from,
            yesterday: today - TimeDelta::days(1),
            caught_up,
        });
    }
    plan_with(&input, now)
}

/// When `cairn admin restored` ran (`service_state.restore_at`), if it has.
async fn restore_at(pool: &PgPool) -> Result<Option<DateTime<Utc>>, InputError> {
    let at: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT (value #>> '{}')::timestamptz FROM service_state WHERE key = $1",
    )
    .bind(crate::outbox::own_takedown::RESTORE_AT_KEY)
    .fetch_optional(pool)
    .await
    .map_err(|e| InputError(crate::db::describe_connect_error(&e)))?;
    Ok(at.flatten())
}

async fn current_epoch(pool: &PgPool) -> Result<String, InputError> {
    sqlx::query_scalar(
        "SELECT coalesce((SELECT value #>> '{}' FROM service_state WHERE key = 'restore_epoch'),
                         '0')",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| InputError(crate::db::describe_connect_error(&e)))
}

#[allow(clippy::too_many_lines)]
async fn run_loaded(loaded: &Loaded, args: &Args<'_>) -> ExitCode {
    let refused = |msg: &str| {
        eprintln!("cairn admin restore-replay: {msg}");
        ExitCode::from(REPLAY_REFUSED)
    };
    let records: TeamRecords = match read_json("records", args.records) {
        Ok(r) => r,
        Err(e) => return refused(&e.0),
    };
    let export: PrismExport = match read_json("export", args.export) {
        Ok(r) => r,
        Err(e) => return refused(&e.0),
    };
    let link: Option<LinkInput> = match args.link_safety.map(|p| read_json("link-safety", p)) {
        None => None,
        Some(Ok(l)) => Some(l),
        Some(Err(e)) => return refused(&e.0),
    };
    let password = match super::publish_service_record::read_password(args.password_file) {
        Ok(p) => p,
        Err(e) => return refused(&e.to_string()),
    };
    let pool = match super::connect(loaded).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    let gate = match replay_gate(&pool).await {
        Ok(g) => g,
        Err(e) => {
            eprintln!(
                "cairn admin restore-replay: {}",
                crate::db::describe_connect_error(&e)
            );
            return ExitCode::from(exit::DATABASE);
        }
    };
    if let Some(why) = gate_refusal(&gate) {
        if !args.dry_run {
            return refused(why);
        }
        println!("note: {why}; printing the plan only");
    }
    let (http, resolver) = replay_clients(loaded);
    let pds = match args.moderator_pds {
        Some(u) => u.clone(),
        None => match resolver.resolve(args.moderator, Freshness::Fresh).await {
            Ok(doc) => match doc.pds_endpoint() {
                Some(u) => u,
                None => return refused("the moderator's DID document names no PDS"),
            },
            Err(e) => return refused(&format!("cannot resolve the moderator's DID: {e}")),
        },
    };
    let moderator = match Moderator::login(&http, &pds, args.moderator, &password).await {
        Ok(m) => m,
        Err(e) => return refused(&e.0),
    };
    let api = CairnApi {
        base: match Url::parse(loaded.config.service.public_url.as_str()) {
            Ok(u) => u,
            Err(_) => return refused("[service] public_url is not usable"),
        },
        aud: loaded.config.service.did.as_str().to_owned(),
        moderator,
    };
    let files = Files {
        records,
        export,
        link,
    };
    let targets = Resolved {
        resolver: &resolver,
        targets: &loaded.config.enforcement.pds,
    };
    let plan = match gather(
        &api,
        &pool,
        gate.now,
        &files,
        &targets,
        args.refresh_stats_from,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => return refused(&e.0),
    };
    print!("{}", render(&plan));
    if args.dry_run {
        return ExitCode::SUCCESS;
    }
    let mut code = match run_plan(&api, &pool, &files, &plan).await {
        Ok(n) => {
            println!("restore-replay: {n} steps sent");
            ExitCode::SUCCESS
        }
        Err((done, e)) => {
            eprintln!(
                "cairn admin restore-replay: step {} failed: {e}; {done} steps before it stand. \
                 Run the replay again to continue: it plans from the state cairn now holds.",
                done + 1
            );
            ExitCode::from(REPLAY_FAILED)
        }
    };
    if let Some(link) = &files.link
        && let Some(log) = &link.restore_log
    {
        match record_restore(&pool, link, log).await {
            Ok(()) => println!(
                "restore log {}: this restore's entry written",
                log.display()
            ),
            Err(e) => {
                eprintln!(
                    "cairn admin restore-replay: this restore's restore log entry was not \
                     written: {e}. Run the replay again once it can be: a later restore reads \
                     the log."
                );
                code = ExitCode::from(REPLAY_FAILED);
            }
        }
    }
    code
}

/// Write this restore's restore log entry (link-safety "Keep a restore
/// log"): the backup's M and B, the epoch `restored` set, and whether step
/// 6 was completed.
///
/// # Errors
///
/// The epoch cannot be read, or the log cannot be written.
pub async fn record_restore(pool: &PgPool, link: &LinkInput, log: &Path) -> Result<(), InputError> {
    let new_epoch = current_epoch(pool).await?;
    link_safety::upsert_log(
        log,
        link_safety::LogEntry {
            date: Utc::now().format("%Y-%m-%d").to_string(),
            backup: link.backup_name.clone().unwrap_or_default(),
            head: link.backup.head,
            epoch: link.backup.epoch.clone(),
            new_epoch,
            reset_done: link.reset_done,
        },
    )
}

/// Execute `plan` with everything the run reads in place: cairn's XRPC as
/// the moderator, the database for the statistics refresh, the link-safety
/// ledger. The number of steps sent (a link-safety item the guard left is
/// not one), or how many steps came before the one that failed and why.
///
/// # Errors
///
/// The first failed step.
pub async fn run_plan(
    api: &CairnApi,
    pool: &PgPool,
    files: &Files,
    plan: &Plan,
) -> Result<usize, (usize, CallError)> {
    let cids: BTreeMap<&str, Option<&str>> = files
        .records
        .subjects
        .iter()
        .map(|r| (r.subject.as_str(), r.cid.as_deref()))
        .collect();
    let mut current_cids = BTreeMap::new();
    for (s, c) in &cids {
        // cairn's current CID when the records give none.
        let cid = match c {
            Some(c) => Some((*c).to_owned()),
            None if !s.starts_with("did:") => api.current(s).await.ok().and_then(|c| c.cid),
            None => None,
        };
        current_cids.insert(*s, cid);
    }
    let cids: BTreeMap<&str, Option<&str>> = current_cids
        .iter()
        .map(|(s, c)| (*s, c.as_deref()))
        .collect();
    let link = link_exec(files);
    let exec = Exec {
        api,
        pool: Some(pool),
        link: link.as_ref(),
        own: Mutex::new(
            files
                .link
                .as_ref()
                .and_then(|l| link_safety::read_ledger(&l.ledger).ok())
                .unwrap_or_default(),
        ),
    };
    execute_with(&exec, plan, &cids).await
}

/// The link step's guard facts, from the input (M does not depend on the
/// restore log: only the branch does).
fn link_exec(files: &Files) -> Option<LinkExec> {
    let link = files.link.as_ref()?;
    Some(LinkExec {
        m: link_safety::lineage(link, None).m,
        feed_accounts: link
            .feeds
            .iter()
            .flat_map(|f| f.accounts.iter().cloned())
            .collect(),
        ledger: link.ledger.clone(),
    })
}

/// The printed plan.
pub fn render(plan: &Plan) -> String {
    let mut out = String::new();
    for n in &plan.notes {
        out.push_str(&format!("confirm: {n}\n"));
    }
    if plan.steps.is_empty() {
        out.push_str("plan: nothing to replay\n");
    }
    for (i, s) in plan.steps.iter().enumerate() {
        out.push_str(&format!("{:>4}. {}\n", i + 1, s.describe()));
    }
    for r in &plan.report {
        out.push_str(&format!("report: {r}\n"));
    }
    out
}

/// What the executor acts through.
#[derive(Debug)]
pub struct Exec<'a> {
    /// cairn's XRPC, as the moderator.
    pub api: &'a CairnApi,
    /// The database, for the in-process statistics refresh.
    pub pool: Option<&'a PgPool>,
    /// The link-safety guard's facts and ledger.
    pub link: Option<&'a LinkExec>,
    /// The ids of the script's own link-safety writes.
    pub own: Mutex<BTreeSet<i64>>,
}

/// Send the plan's steps in order; on a failure, how many were sent and
/// why the next failed.
///
/// # Errors
///
/// The first failed step.
pub async fn execute(
    api: &CairnApi,
    plan: &Plan,
    cids: &BTreeMap<&str, Option<&str>>,
) -> Result<(), (usize, CallError)> {
    let exec = Exec {
        api,
        pool: None,
        link: None,
        own: Mutex::new(BTreeSet::new()),
    };
    execute_with(&exec, plan, cids).await.map(|_| ())
}

/// [`execute`] with the database and the link-safety facts: the number of
/// steps sent. A link-safety item the guard left at its re-check is printed
/// as left and not counted.
///
/// # Errors
///
/// The first failed step: how many steps came before it, and why.
pub async fn execute_with(
    exec: &Exec<'_>,
    plan: &Plan,
    cids: &BTreeMap<&str, Option<&str>>,
) -> Result<usize, (usize, CallError)> {
    let mut sent = 0;
    for (i, s) in plan.steps.iter().enumerate() {
        let r = match &s.action {
            Action::CancelSchedule { comment } => schedule_call(
                exec.api,
                CANCEL_SCHEDULED_ACTIONS,
                &json!({"subjects": [s.subject], "comment": comment}),
            )
            .await
            .map(|()| Sent::Written),
            Action::Schedule(sch) => schedule_call(
                exec.api,
                SCHEDULE_ACTION,
                &sch.body(&s.subject, &exec.api.moderator.did),
            )
            .await
            .map(|()| Sent::Written),
            Action::Link(item) => link_item(exec, item).await,
            Action::RefreshStats { start, end } => match exec.pool {
                // The replay's calls are the primary's (its origin).
                Some(pool) => crate::stats::refresh::refresh(
                    pool,
                    crate::model::labeler::PRIMARY,
                    *start,
                    *end,
                    &[],
                )
                .await
                .map(|_| Sent::Written)
                .map_err(|e| CallError(format!("refreshStats {start}..{end}: {e}"))),
                None => Err(CallError("refreshStats needs the database".into())),
            },
            _ => {
                let cid = cids.get(s.subject.as_str()).copied().flatten();
                exec.api.emit(s, cid).await.map(|()| Sent::Written)
            }
        };
        match r.map_err(|e| (i, e))? {
            Sent::Written => {
                sent += 1;
                println!("sent {:>4}. {}", i + 1, s.describe());
            }
            Sent::Left => println!(
                "left {:>4}. [{}] {}: nothing sent: a newer decision landed since the plan \
                 (guard)",
                i + 1,
                s.stage.as_str(),
                s.subject
            ),
        }
    }
    Ok(sent)
}

/// What one step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Its writes were sent.
    Written,
    /// The guard's re-check left it: nothing was sent.
    Left,
}

/// `scheduleAction` or `cancelScheduledActions`: `200` with nothing failed.
async fn schedule_call(api: &CairnApi, nsid: &str, body: &Value) -> Result<(), CallError> {
    let v = api.post_ok(nsid, body).await?;
    match v.get("failed").and_then(Value::as_array) {
        Some(f) if !f.is_empty() => Err(CallError(format!("{nsid}: {}", Value::from(f.clone())))),
        _ => Ok(()),
    }
}

/// One link-safety item: the guard again over every event since M, then
/// its writes, each id recorded in the ledger. [`Sent::Left`] when the
/// guard leaves it: nothing is written.
async fn link_item(exec: &Exec<'_>, item: &link_safety::Item) -> Result<Sent, CallError> {
    let Some(lx) = exec.link else {
        return Err(CallError("link safety needs its input".into()));
    };
    let key = (item.pattern.clone(), item.key.clone());
    let events = exec.api.safelink_events(lx.m).await?;
    let own = exec.own.lock().map(|o| o.clone()).unwrap_or_default();
    if link_safety::guarded(&events, &key, &own, &lx.feed_accounts, lx.m) {
        return Ok(Sent::Left);
    }
    let last = events.iter().map(|e| e.id).max().unwrap_or(lx.m);
    let did = exec.api.moderator.did.clone();
    let add = |url: &str, pattern: &str, action: &str, reason: &str, comment: &Option<String>| {
        let mut b = json!({"url": url, "pattern": pattern, "action": action, "reason": reason,
                           "createdBy": did});
        if let Some(c) = comment {
            b["comment"] = c.clone().into();
        }
        b
    };
    for w in &item.writes {
        match w {
            Write::Add {
                url,
                pattern,
                action,
                reason,
                comment,
            } => {
                let b = add(url, pattern, action, reason, comment);
                link_write(exec, lx, ADD_RULE, &b, &key, action, last).await?;
            }
            Write::Update {
                url,
                pattern,
                action,
                reason,
                comment,
            } => {
                let b = add(url, pattern, action, reason, comment);
                link_write(exec, lx, UPDATE_RULE, &b, &key, action, last).await?;
            }
            Write::Remove {
                url,
                pattern,
                source,
            } => {
                let b = json!({"url": url, "pattern": pattern, "source": source,
                               "comment": link_safety::REPLAY_COMMENT, "createdBy": did});
                link_write(exec, lx, REMOVE_RULE, &b, &key, "", last).await?;
            }
            Write::Replace {
                remove_url,
                source,
                url,
                pattern,
                action,
                reason,
                comment,
            } => {
                let rm = json!({"url": remove_url, "pattern": pattern, "source": source,
                                "comment": link_safety::REPLAY_COMMENT, "createdBy": did});
                let b = add(url, pattern, action, reason, comment);
                let mut tries = 0;
                loop {
                    tries += 1;
                    link_write(exec, lx, REMOVE_RULE, &rm, &key, "", last).await?;
                    match link_write(exec, lx, ADD_RULE, &b, &key, action, last).await {
                        Ok(()) => break,
                        // A feed sync landed between the two: repeat both.
                        Err(e) if tries < 3 && e.0.contains("RuleSourceConflict") => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
    Ok(Sent::Written)
}

/// One write, its id recorded; a lost response is recovered from the
/// events since `last`: the one event of this write's type, key and action
/// under the moderator's DID.
async fn link_write(
    exec: &Exec<'_>,
    lx: &LinkExec,
    nsid: &str,
    body: &Value,
    key: &link_safety::Key,
    action: &str,
    last: i64,
) -> Result<(), CallError> {
    let record = |id: i64| -> Result<(), CallError> {
        let mut own = exec
            .own
            .lock()
            .map_err(|_| CallError("the ledger lock".into()))?;
        own.insert(id);
        link_safety::write_ledger(&lx.ledger, &own)
            .map_err(|e| CallError(format!("ledger {}: {}", lx.ledger.display(), e.kind())))
    };
    match exec.api.safelink_write(nsid, body).await {
        Ok(id) => record(id),
        Err(WriteError {
            error: Some(e),
            call,
        }) => Err(CallError(format!("{e}: {call}"))),
        Err(WriteError { error: None, call }) => {
            let ty = nsid.rsplit('.').next().unwrap_or("");
            let own = exec.own.lock().map(|o| o.clone()).unwrap_or_default();
            let found: Vec<i64> = exec
                .api
                .safelink_events(last)
                .await?
                .into_iter()
                .filter(|e| {
                    !own.contains(&e.id)
                        && e.created_by == exec.api.moderator.did
                        && e.event_type == ty
                        && e.key().as_ref() == Some(key)
                        && (action.is_empty() || e.action == action)
                })
                .map(|e| e.id)
                .collect();
            match found.as_slice() {
                [id] => record(*id),
                _ => Err(call),
            }
        }
    }
}
