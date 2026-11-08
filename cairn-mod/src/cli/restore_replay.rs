//! `cairn admin restore-replay`: the restore runbook's step 6, scripted
//!.
//!
//! **Tiers.** The replay is a moderator's work, so it acts as one: every
//! re-issued takedown, reversal, comment and label goes to cairn over admin
//! XRPC (`tools.ozone.moderation.emitEvent`, with a service token the
//! moderator's PDS mints for that method), through the same path as any
//! moderator's event, and reads the current state the same way
//! (`queryStatuses`, `getRecord`, `getRepo`). The database is read only for
//! the runbook's position (`restored` run, `release-labels` run,
//! `restore-done` not yet: [`replay_gate`]) and the one clock every
//! remaining duration is measured from. The operator-tier commands of
//! the other steps (`restored`, `release-labels`, `unfreeze`,
//! `restore-done`) stay as they are.
//!
//! **Input.** The team's records ([`TeamRecords`]: each subject acted on
//! after the backup, with its final state) and prism's export
//! ([`PrismExport`], step 2). Nothing is replayed event by event.
//!
//! **Plan, then act.** [`plan`] is a pure function of the input, each
//! subject's current state and whether its PDS is a configured target. It
//! returns the steps in the runbook's order: the takedowns pass, then the
//! reversals pass, then the ends pass, then the other labels ([`Stage`]).
//! `--dry-run` prints the plan and stops. A run sends the steps in order and
//! stops at the first failure; running it again rebuilds the plan from the
//! state cairn then holds, so what was done is not done twice.
//!
//! **Later stages.** Each pass is one entry of the private `PASSES`
//! table; later
//! slices add theirs there in runbook order (strikes after the ends pass,
//! scheduled actions after the labels, derived data and link safety around
//! the runbook), each with a [`Stage`] of its own.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

use crate::clients::did::{DidResolver, Freshness};
use crate::clients::http::{HttpClient, Limits};
use crate::config::Loaded;
use crate::error::exit;
use crate::outbox::restore::{ReplayGate, replay_gate};
use crate::outbox::rows::match_target;

#[cfg(test)]
mod tests;

/// The NSID every replayed action is sent to.
pub const EMIT_EVENT: &str = "tools.ozone.moderation.emitEvent";
const QUERY_STATUSES: &str = "tools.ozone.moderation.queryStatuses";
const GET_RECORD: &str = "tools.ozone.moderation.getRecord";
const GET_REPO: &str = "tools.ozone.moderation.getRepo";
const DEFS: &str = "tools.ozone.moderation.defs";
const REPO_REF: &str = "com.atproto.admin.defs#repoRef";
const STRONG_REF: &str = "com.atproto.repo.strongRef";

/// The comment every replayed takedown and reversal carries.
pub const REPLAY_COMMENT: &str = "restore replay (runbook step 6)";

/// The replay refused to start (no restore hold, labels still held, bad
/// input).
pub const REPLAY_REFUSED: u8 = 65;
/// A step failed; what ran before it stands, and a re-run continues.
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

/// The runbook's passes, in order (module docs, "Later stages").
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
}

impl Stage {
    /// Its name in the printed plan.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Takedowns => "takedowns",
            Self::Reversals => "reversals",
            Self::Ends => "ends",
            Self::Labels => "labels",
        }
    }
}

/// One moderation event the replay sends.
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
}

/// One step of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Its pass.
    pub stage: Stage,
    /// Its subject (a DID or an AT-URI).
    pub subject: String,
    /// What it sends.
    pub action: Action,
    /// Why, for the printed plan.
    pub why: &'static str,
}

/// The plan, and what the team must confirm or know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// Lines for the team: ends no record gives, values the replay never
    /// sends as labels.
    pub notes: Vec<String>,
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
    facts: &'a [Facts],
    finals: Vec<Option<End>>,
    now: DateTime<Utc>,
}

impl Ctx<'_> {
    fn account(f: &Facts) -> bool {
        f.record.subject.starts_with("did:")
    }

    /// The takedowns pass re-takes down a reversed subject so its reversal
    /// has a row to push.
    fn retaken(&self, i: usize) -> bool {
        let f = &self.facts[i];
        self.finals[i].is_none()
            && f.on_target
            && f.record.taken_down_after_backup
            && f.current.takedown.is_none()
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

fn takedowns(cx: &Ctx<'_>, out: &mut Vec<Step>) {
    for (i, f) in cx.facts.iter().enumerate() {
        let step = |action, why| Step {
            stage: Stage::Takedowns,
            subject: f.record.subject.clone(),
            action,
            why,
        };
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
            (Some(end), None) => out.push(step(
                Action::Takedown {
                    hours: cx.hours(end),
                },
                "taken down at its end, not now: the remaining duration",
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

fn reversals(cx: &Ctx<'_>, out: &mut Vec<Step>) {
    for (i, f) in cx.facts.iter().enumerate() {
        if cx.finals[i].is_none() && (f.current.takedown.is_some() || cx.retaken(i)) {
            out.push(Step {
                stage: Stage::Reversals,
                subject: f.record.subject.clone(),
                action: Action::Reverse,
                why: "reversed at its end, taken down now",
            });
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

fn ends(cx: &Ctx<'_>, out: &mut Vec<Step>) {
    for (i, f) in cx.facts.iter().enumerate() {
        let (Some(want), Some(now_end)) = (cx.finals[i], f.current.takedown) else {
            continue;
        };
        let step = |action, why| Step {
            stage: Stage::Ends,
            subject: f.record.subject.clone(),
            action,
            why,
        };
        let account_on_target = Ctx::account(f) && f.on_target;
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
                out.push(step(
                    Action::Takedown {
                        hours: cx.hours(want),
                    },
                    "taken down again at once with the intended end",
                ));
            }
            _ => {}
        }
    }
}

fn labels(cx: &Ctx<'_>, out: &mut Vec<Step>) {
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
            out.push(Step {
                stage: Stage::Labels,
                subject: f.record.subject.clone(),
                action: Action::Label {
                    create: vals,
                    negate: Vec::new(),
                    hours,
                },
                why: "present at its end, absent or with another expiry now",
            });
        }
        if !negate.is_empty() {
            out.push(Step {
                stage: Stage::Labels,
                subject: f.record.subject.clone(),
                action: Action::Label {
                    create: Vec::new(),
                    negate,
                    hours: None,
                },
                why: "absent at its end, present now",
            });
        }
    }
}

/// One pass of the plan.
type Pass = fn(&Ctx<'_>, &mut Vec<Step>);

/// The passes, in runbook order (module docs, "Later stages").
const PASSES: &[(Stage, Pass)] = &[
    (Stage::Takedowns, takedowns),
    (Stage::Reversals, reversals),
    (Stage::Ends, ends),
    (Stage::Labels, labels),
];

/// Each subject's final takedown, and the notes its input asks for.
fn facts_finals(
    facts: &[Facts],
    now: DateTime<Utc>,
) -> Result<(Vec<Option<End>>, Vec<String>), InputError> {
    let mut finals = Vec::with_capacity(facts.len());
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
    Ok((finals, notes))
}

/// The replay's plan for `facts` at `now` (the database clock).
///
/// # Errors
///
/// A time in the input that does not parse, or a subject both permanent
/// and timed.
pub fn plan(facts: &[Facts], now: DateTime<Utc>) -> Result<Plan, InputError> {
    let (finals, notes) = facts_finals(facts, now)?;
    let cx = Ctx { facts, finals, now };
    let mut steps = Vec::new();
    for (_, pass) in PASSES {
        pass(&cx, &mut steps);
    }
    Ok(Plan { steps, notes })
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
        };
        format!(
            "[{}] {}: {} ({})",
            self.stage.as_str(),
            self.subject,
            what,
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
        Ok(Current {
            takedown,
            labels,
            cid: view.get("cid").and_then(Value::as_str).map(str::to_owned),
        })
    }

    /// Send `step` as an `emitEvent`. `cid` is a record subject's CID.
    ///
    /// # Errors
    ///
    /// cairn refused it or could not be reached.
    pub async fn emit(&self, step: &Step, cid: Option<&str>) -> Result<(), CallError> {
        let token = self.moderator.token(&self.aud, EMIT_EVENT).await?;
        let a = self
            .moderator
            .http
            .post_json(
                &xrpc(&self.base, EMIT_EVENT, &[])?,
                bearer(&token)?,
                &emit_body(step, cid, &self.moderator.did)?,
                EMIT,
            )
            .await
            .map_err(|e| CallError(format!("{EMIT_EVENT}: {e}")))?;
        if a.status != 200 {
            return Err(failure(EMIT_EVENT, a.status, &a.body));
        }
        Ok(())
    }
}

/// The `emitEvent` body for `step`.
///
/// # Errors
///
/// A record subject with no CID.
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
    };
    if let Action::Takedown { hours: Some(h) } | Action::Label { hours: Some(h), .. } = &step.action
    {
        event["durationInHours"] = json!(h);
    }
    Ok(json!({"event": event, "subject": subject, "createdBy": created_by}))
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
    let targets = &loaded.config.enforcement.pds;
    let mut facts = Vec::with_capacity(records.subjects.len());
    for record in records.subjects {
        let current = match api.current(&record.subject).await {
            Ok(c) => c,
            Err(e) => return refused(&format!("{}: {e}", record.subject)),
        };
        let did = did_of(&record.subject).to_owned();
        let on_target = !targets.is_empty()
            && match resolver.resolve(&did, Freshness::Fresh).await {
                Ok(doc) => doc
                    .pds_endpoint()
                    .is_some_and(|u| match_target(targets, &u).is_some()),
                Err(e) => {
                    return refused(&format!(
                        "{}: cannot resolve {did} to match its PDS: {e}",
                        record.subject
                    ));
                }
            };
        let removed = record.subject.starts_with("did:") && export.removed(&did);
        facts.push(Facts {
            record,
            current,
            on_target,
            removed,
        });
    }
    let plan = match plan(&facts, gate.now) {
        Ok(p) => p,
        Err(e) => return refused(&e.0),
    };
    print!("{}", render(&plan));
    if args.dry_run {
        return ExitCode::SUCCESS;
    }
    let cids: BTreeMap<&str, Option<&str>> = facts
        .iter()
        .map(|f| {
            (
                f.record.subject.as_str(),
                f.record.cid.as_deref().or(f.current.cid.as_deref()),
            )
        })
        .collect();
    match execute(&api, &plan, &cids).await {
        Ok(()) => {
            println!("restore-replay: {} steps sent", plan.steps.len());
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
    }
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
    out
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
    for (i, s) in plan.steps.iter().enumerate() {
        let cid = cids.get(s.subject.as_str()).copied().flatten();
        api.emit(s, cid).await.map_err(|e| (i, e))?;
        println!("sent {:>4}. {}", i + 1, s.describe());
    }
    Ok(())
}
