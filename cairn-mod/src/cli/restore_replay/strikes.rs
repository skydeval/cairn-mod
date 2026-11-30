//! The strikes step (docs/restoring.md step 7a, scripted).
//!
//! A restore loses the strike events made after the backup, and the state
//! passes re-issue by final state, so they cannot carry strikes. This step
//! takes each account's post-backup strikes from the team's records and
//! attaches them **only** to a takedown or reversal the replay re-issues as a
//! new post-backup action (the takedowns and reversals passes), one
//! `strikeExpiresAt` per event, never to an ends-pass re-takedown of a
//! takedown already in the backup. What no such event can carry is reported
//! as lost.
//!
//! **No double count.** Each DID's strike history in the restored database
//! (`queryEvents {subject, includeAllUserRecords, withStrike}`) is read
//! first: a record whose count and expiry an event there already carries is
//! dropped (it was in the backup), and so is a group that an event the replay
//! already sent carries (a re-run).
//!
//! **Email.** Strikes carried by a lost `modEventEmail` are never
//! re-issued: an email is not used to carry strikes in the replay.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::{Action, InputError, Stage, Step, did_of, time};

/// The most policies one event carries (`Event::validate`).
pub const MAX_POLICIES: usize = 5;

/// One lost strike event, from the team's records.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrikeRecord {
    /// The account's DID.
    pub did: String,
    /// Its `strikeCount` (negative on a reversal that removed strikes).
    pub count: i32,
    /// Its `strikeExpiresAt` (RFC 3339), if any.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Its `severityLevel`.
    #[serde(default)]
    pub severity: Option<String>,
    /// Its `policies`.
    #[serde(default)]
    pub policies: Vec<String>,
    /// The lost event's type (`modEventTakedown`, …), when the records say.
    /// A `modEventEmail`'s strikes are never re-issued.
    #[serde(default)]
    pub event: Option<String>,
}

/// The strike fields one re-issued event carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Strike {
    /// `strikeCount`.
    pub count: i32,
    /// `strikeExpiresAt`.
    pub expires_at: Option<DateTime<Utc>>,
    /// `severityLevel`.
    pub severity: Option<String>,
    /// `policies`.
    pub policies: Vec<String>,
}

/// One strike event already in cairn (the restored database's history, or
/// one the replay sent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// Its `strikeCount`.
    pub count: i32,
    /// Its `strikeExpiresAt`.
    pub expires_at: Option<DateTime<Utc>>,
    /// Where it came from, for the report.
    pub origin: Origin,
}

/// Where a strike event in cairn's history came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The restored backup (made before `restore_at`).
    Backup,
    /// An earlier run of the replay (it carries the replay's comment).
    EarlierRun,
    /// Another event made since the restore.
    SinceRestore,
}

impl Origin {
    fn words(self) -> &'static str {
        match self {
            Self::Backup => "in the backup",
            Self::EarlierRun => "sent by an earlier run",
            Self::SinceRestore => "made since the restore",
        }
    }
}

/// Two expiries are the same instant (to the second: the records may give
/// whole seconds, cairn stores milliseconds).
pub fn same_expiry(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => (x - y).num_milliseconds().abs() < 1000,
        _ => false,
    }
}

fn exp_text(exp: Option<DateTime<Utc>>) -> String {
    exp.map_or_else(
        || " with no expiry".to_owned(),
        |t| {
            format!(
                " expiring {}",
                t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            )
        },
    )
}

impl Strike {
    /// Its words in the printed plan.
    pub fn describe(&self) -> String {
        format!("{} strike(s){}", self.count, exp_text(self.expires_at))
    }
}

/// Each DID's strike groups.
pub type Groups = BTreeMap<String, Vec<Strike>>;

/// Take the first unused history event with this count and expiry: where it
/// came from, if one matches.
fn take(
    hist: &[Counted],
    used: &mut [bool],
    count: i32,
    exp: Option<DateTime<Utc>>,
) -> Option<Origin> {
    let i = (0..hist.len())
        .find(|&i| !used[i] && hist[i].count == count && same_expiry(hist[i].expires_at, exp))?;
    used[i] = true;
    Some(hist[i].origin)
}

/// Each DID's strike groups still to attach (one per distinct expiry, in
/// expiry order), and the report lines: records dropped as already counted
/// or carried by an email, groups that sum to zero, policies over the bound.
///
/// # Errors
///
/// A DID that is not one, or an expiry that is not an RFC 3339 time.
pub fn groups(
    records: &[StrikeRecord],
    history: &BTreeMap<String, Vec<Counted>>,
) -> Result<(Groups, Vec<String>), InputError> {
    let mut report = Vec::new();
    let empty = Vec::new();
    let mut used: BTreeMap<String, Vec<bool>> = BTreeMap::new();
    let mut pending: BTreeMap<String, Vec<Strike>> = BTreeMap::new();
    for r in records {
        if !r.did.starts_with("did:") {
            return Err(InputError(format!("strikes: {} is not a DID", r.did)));
        }
        let exp = r
            .expires_at
            .as_deref()
            .map(|e| time("expires_at", &r.did, e))
            .transpose()?;
        if r.event
            .as_deref()
            .is_some_and(|e| e.ends_with("modEventEmail"))
        {
            report.push(format!(
                "strikes: {}: {} strike(s){} carried by a lost email event are not re-issued \
                 (an email never carries strikes in the replay); record them",
                r.did,
                r.count,
                exp_text(exp)
            ));
            continue;
        }
        let hist = history.get(&r.did).unwrap_or(&empty);
        let u = used
            .entry(r.did.clone())
            .or_insert_with(|| vec![false; hist.len()]);
        if let Some(origin) = take(hist, u, r.count, exp) {
            report.push(format!(
                "strikes: {}: {} strike(s){} are already in cairn's strike history ({}); not \
                 attached again",
                r.did,
                r.count,
                exp_text(exp),
                origin.words()
            ));
            continue;
        }
        let gs = pending.entry(r.did.clone()).or_default();
        match gs.iter_mut().find(|g| same_expiry(g.expires_at, exp)) {
            Some(g) => {
                g.count = g.count.saturating_add(r.count);
                if r.severity.is_some() && g.severity.is_some() && r.severity != g.severity {
                    report.push(format!(
                        "strikes: {}: strikes{} give different severities; the last one is sent",
                        r.did,
                        exp_text(exp)
                    ));
                }
                if r.severity.is_some() {
                    g.severity.clone_from(&r.severity);
                }
                for p in &r.policies {
                    if !g.policies.contains(p) {
                        g.policies.push(p.clone());
                    }
                }
            }
            None => {
                let mut policies: Vec<String> = Vec::new();
                for p in &r.policies {
                    if !policies.contains(p) {
                        policies.push(p.clone());
                    }
                }
                gs.push(Strike {
                    count: r.count,
                    expires_at: exp,
                    severity: r.severity.clone(),
                    policies,
                });
            }
        }
    }
    let mut out = BTreeMap::new();
    for (did, mut gs) in pending {
        let hist = history.get(&did).unwrap_or(&empty);
        let u = used
            .entry(did.clone())
            .or_insert_with(|| vec![false; hist.len()]);
        gs.retain(|g| {
            if g.count == 0 {
                report.push(format!(
                    "strikes: {did}: the strikes{} sum to zero; nothing to attach",
                    exp_text(g.expires_at)
                ));
                return false;
            }
            if let Some(origin) = take(hist, u, g.count, g.expires_at) {
                report.push(format!(
                    "strikes: {did}: {} already carried by an event in cairn ({}); not attached \
                     again",
                    g.describe(),
                    origin.words()
                ));
                return false;
            }
            true
        });
        for g in &mut gs {
            if g.policies.len() > MAX_POLICIES {
                report.push(format!(
                    "strikes: {did}: {} name {} policies; only the first {MAX_POLICIES} are sent",
                    g.describe(),
                    g.policies.len()
                ));
                g.policies.truncate(MAX_POLICIES);
            }
        }
        gs.sort_by_key(|g| g.expires_at);
        if !gs.is_empty() {
            out.insert(did, gs);
        }
    }
    Ok((out, report))
}

/// Whether `s` may carry strikes: a takedown or reversal re-issued as a new
/// post-backup action (the takedowns and reversals passes), never the ends
/// pass's.
pub fn carrier(s: &Step) -> bool {
    matches!(
        (s.stage, &s.action),
        (Stage::Takedowns, Action::Takedown { .. }) | (Stage::Reversals, Action::Reverse)
    )
}

/// Attach each DID's groups to its carriers in plan order, one group per
/// event; report what is left over as lost.
pub fn attach(
    steps: &mut [Step],
    groups: &BTreeMap<String, Vec<Strike>>,
    report: &mut Vec<String>,
) {
    for (did, gs) in groups {
        let mut left = gs.iter().peekable();
        for s in steps.iter_mut() {
            if left.peek().is_none() {
                break;
            }
            if carrier(s) && s.strike.is_none() && did_of(&s.subject) == did {
                s.strike = left.next().cloned();
            }
        }
        for g in left {
            report.push(format!(
                "strikes: {did}: {} not re-attached: the replay re-issues no new takedown or \
                 reversal to carry it. It is lost from the account's strike totals and \
                 standing; record it",
                g.describe()
            ));
        }
    }
}
