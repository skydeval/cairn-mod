//! Custom actions: a team's own named lists of steps, run from a report.
//!
//! They are stored in the setting [`SETTING_KEY`], as
//! `{"version": 1, "customActions": [...]}`, with the shape Ozone's screens
//! give it: [`read`] checks everything they check, so either can edit what
//! the other stored. This file only reads the setting and answers whether
//! an action is offered ([`CustomAction::unavailable`]) and which of its
//! steps would run ([`condition_error`]); it runs nothing.
//!
//! An action gives nobody a permission. Its steps run as the member who
//! pressed the button, each with the checks it has anywhere else.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value, json};

use super::settings::ROLES;

/// The setting's key.
pub const SETTING_KEY: &str = "tools.ozone.setting.customActions";

/// The queue id of a report in no queue.
pub const UNMATCHED: i64 = -1;

/// The largest whole number JSON readers agree on.
const MAX_SAFE: i64 = 9_007_199_254_740_991;

const EVENTS: &str = "tools.ozone.moderation.defs#";
const ACTIVITIES: &str = "tools.ozone.report.defs#";

/// Tags, labels and the appeal mark a subject or its account must have, or
/// must not have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Condition {
    /// On the account, else on the subject.
    pub account: bool,
    /// Tags it must have.
    pub required_tags: Vec<String>,
    /// Tags it must not have.
    pub absent_tags: Vec<String>,
    /// Labels it must have, from this labeler.
    pub required_labels: Vec<String>,
    /// Labels it must not have.
    pub absent_labels: Vec<String>,
    /// Whether it must, or must not, have an unresolved appeal.
    pub appealed: Option<bool>,
}

/// Which reports an event step also acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reports {
    /// The report the action runs on.
    Current {
        /// The note to the reporter.
        note: Option<String>,
    },
    /// The open reports of these types on the step's target.
    Matching {
        /// The report types.
        types: Vec<String>,
        /// The report the action runs on as well, when it fits.
        include_current: bool,
        /// The note to the reporters.
        note: Option<String>,
    },
}

/// What a step does.
#[derive(Debug, Clone, PartialEq)]
pub enum StepKind {
    /// Writes a moderation event.
    Event {
        /// On the account, else on the subject.
        account: bool,
        /// The event, as `emitEvent` takes it.
        event: Value,
        /// The reports it also acts on.
        reports: Option<Reports>,
        /// A failure does not stop the run.
        continue_on_error: bool,
    },
    /// Writes an activity on the report.
    Activity {
        /// The activity, as `createActivity` takes it.
        activity: Value,
        /// The team's note.
        internal_note: Option<String>,
        /// The note to the reporter.
        public_note: Option<String>,
    },
    /// Closes open reports with no action.
    CloseReports {
        /// On the account, else on the subject.
        account: bool,
        /// The report types.
        types: Vec<String>,
        /// The team's note.
        internal_note: Option<String>,
    },
    /// Verifies the account.
    Verify,
}

/// One step.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    /// Its id, unique in the action.
    pub id: String,
    /// It is skipped unless these hold.
    pub when: Vec<Condition>,
    /// What it does.
    pub kind: StepKind,
}

/// One custom action.
#[derive(Debug, Clone, PartialEq)]
pub struct CustomAction {
    /// Its id, unique in the setting.
    pub id: String,
    /// Its name.
    pub name: String,
    /// When to use it.
    pub help_text: Option<String>,
    /// The team's description.
    pub description: Option<String>,
    /// Switched on.
    pub enabled: bool,
    /// The roles it is offered to.
    pub roles: Vec<String>,
    /// The only members it is offered to.
    pub moderators: Option<Vec<String>>,
    /// The only queues it is offered in ([`UNMATCHED`] for none).
    pub queue_ids: Option<Vec<i64>>,
    /// The only report types it is offered on.
    pub report_types: Option<Vec<String>>,
    /// Offered on accounts.
    pub accounts: bool,
    /// Offered on records.
    pub records: bool,
    /// The only collections it is offered on.
    pub collections: Option<Vec<String>>,
    /// It is offered only while these hold.
    pub when: Vec<Condition>,
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// The action as stored.
    pub raw: Value,
}

/// Where and by whom an action would run.
#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    /// The member's Ozone role.
    pub role: &'a str,
    /// The member.
    pub did: &'a str,
    /// The report's queue, [`UNMATCHED`] for none.
    pub queue_id: i64,
    /// The report's type.
    pub report_type: &'a str,
    /// The record's collection; `None` for an account.
    pub collection: Option<&'a str>,
}

/// What the conditions are judged on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    /// The subject's.
    pub subject: Marks,
    /// Its account's (the same for an account).
    pub account: Marks,
}

/// One subject's tags, labels and appeal mark.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Marks {
    /// Tags.
    pub tags: Vec<String>,
    /// Active labels from this labeler.
    pub labels: Vec<String>,
    /// An unresolved appeal.
    pub appealed: bool,
}

/// Why `conditions` do not all hold in `state`; `None` when they do.
#[must_use]
pub fn condition_error(conditions: &[Condition], state: &State) -> Option<String> {
    for c in conditions {
        let (on, marks) = if c.account {
            ("the account", &state.account)
        } else {
            ("the subject", &state.subject)
        };
        for (kind, have, required, absent) in [
            ("tag", &marks.tags, &c.required_tags, &c.absent_tags),
            ("label", &marks.labels, &c.required_labels, &c.absent_labels),
        ] {
            let list = |v: Vec<&String>| {
                let words: Vec<&str> = v.into_iter().map(String::as_str).collect();
                format!("{kind}{} {}", s(words.len()), words.join(", "))
            };
            let missing: Vec<&String> = required.iter().filter(|v| !have.contains(v)).collect();
            if !missing.is_empty() {
                return Some(format!("{on} does not have the {}", list(missing)));
            }
            let present: Vec<&String> = absent.iter().filter(|v| have.contains(v)).collect();
            if !present.is_empty() {
                return Some(format!("{on} has the {}", list(present)));
            }
        }
        match c.appealed {
            Some(true) if !marks.appealed => {
                return Some(format!("{on} has no unresolved appeal"));
            }
            Some(false) if marks.appealed => {
                return Some(format!("{on} has an unresolved appeal"));
            }
            _ => {}
        }
    }
    None
}

fn s(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

impl CustomAction {
    /// Why the action is not offered at `p`; `None` when it is, as far as
    /// everything but [`Self::when`] goes.
    #[must_use]
    pub fn unavailable(&self, p: &Place<'_>) -> Option<&'static str> {
        let within = |list: &Option<Vec<String>>, v: &str| {
            list.as_ref().is_none_or(|l| l.iter().any(|x| x == v))
        };
        if !self.enabled {
            return Some("This custom action is switched off.");
        }
        if !self.roles.iter().any(|r| r == p.role) {
            return Some("This custom action is not for your role.");
        }
        if !within(&self.moderators, p.did) {
            return Some("This custom action is not for you.");
        }
        if self
            .queue_ids
            .as_ref()
            .is_some_and(|q| !q.contains(&p.queue_id))
        {
            return Some("This custom action is not for this report's queue.");
        }
        if !within(&self.report_types, p.report_type) {
            return Some("This custom action is not for this type of report.");
        }
        let kind = match p.collection {
            None => self.accounts,
            Some(_) => self.records,
        };
        if !kind {
            return Some("This custom action is not for this kind of subject.");
        }
        if let (Some(_), Some(c)) = (&self.collections, p.collection)
            && !within(&self.collections, c)
        {
            return Some("This custom action is not for this kind of record.");
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Reading the setting
// ---------------------------------------------------------------------------

/// Whether JavaScript's `\s` matches `c`: Rust's list, with the byte order
/// mark and without the next-line control.
fn is_js_space(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}

/// One line of text with no space at either end.
fn is_text(v: &str) -> bool {
    let ends = |c: Option<char>| c.is_some_and(|c| !is_js_space(c));
    ends(v.chars().next())
        && ends(v.chars().next_back())
        && !v.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
}

fn is_id(v: &str) -> bool {
    v.len() <= 64
        && v.starts_with(|c: char| c.is_ascii_lowercase())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_moderator_did(v: &str) -> bool {
    let Some((method, id)) = v.strip_prefix("did:").and_then(|r| r.split_once(':')) else {
        return false;
    };
    v.len() <= 2048
        && !method.is_empty()
        && method.chars().all(|c| c.is_ascii_lowercase())
        && !id.is_empty()
        && !id.ends_with([':', '%'])
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:%-".contains(c))
}

fn is_collection(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    let word = |p: &str| {
        !p.is_empty()
            && p.len() <= 63
            && !p.ends_with('-')
            && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let letter = |p: &str| p.starts_with(|c: char| c.is_ascii_alphabetic());
    v.len() <= 317
        && parts.len() >= 3
        && parts.iter().all(|p| word(p) && !p.starts_with('-'))
        && parts.first().is_some_and(|p| letter(p))
        && parts.last().is_some_and(|p| letter(p) && !p.contains('-'))
}

/// An RFC 3339 date and time with a time zone, a leap second included.
fn is_date_time(v: &str) -> bool {
    let b = v.as_bytes();
    if !v.is_ascii() || b.len() < 20 {
        return false;
    }
    if !(matches!(b[10], b'T' | b't') || b[10].is_ascii_whitespace()) {
        return false;
    }
    let t = &v[11..];
    if chrono::NaiveDate::parse_from_str(&v[..10], "%Y-%m-%d").is_err() {
        return false;
    }
    chrono::DateTime::parse_from_rfc3339(&format!("2000-01-01T{}", t.to_ascii_uppercase())).is_ok()
        && !(t.get(6..8) == Some("60") && t.get(..5) != Some("23:59"))
}

/// A whole number, `1.0` included.
fn whole(v: &Value) -> Option<i64> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let from_float = || {
        v.as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() <= MAX_SAFE as f64)
            .map(|f| f as i64)
    };
    v.as_i64().or_else(from_float)
}

/// An object being read: its keys are checked against the ones it may have,
/// and `at` names the place in an error.
struct Obj<'a> {
    at: String,
    map: &'a Map<String, Value>,
}

type Read<T> = Result<T, String>;

impl<'a> Obj<'a> {
    fn new(at: impl Into<String>, v: &'a Value, keys: &[&str]) -> Read<Self> {
        let at = at.into();
        let Some(map) = v.as_object() else {
            return Err(format!("{at} must be an object"));
        };
        if let Some(k) = map.keys().find(|k| !keys.contains(&k.as_str())) {
            return Err(format!("{at} has an unknown key \"{k}\""));
        }
        Ok(Self { at, map })
    }

    fn err<T>(&self, key: &str, must: &str) -> Read<T> {
        Err(format!("{}: {key} {must}", self.at))
    }

    fn need(&self, key: &str) -> Read<&'a Value> {
        self.map
            .get(key)
            .ok_or_else(|| format!("{} needs {key}", self.at))
    }

    fn string(&self, key: &str) -> Read<Option<&'a str>> {
        match self.map.get(key) {
            None => Ok(None),
            Some(Value::String(v)) => Ok(Some(v)),
            Some(_) => self.err(key, "must be text"),
        }
    }

    fn text(&self, key: &str) -> Read<Option<String>> {
        let v = self.string(key)?;
        if v.is_some_and(|v| !is_text(v)) {
            return self.err(key, "must be one line with no space at either end");
        }
        Ok(v.map(str::to_owned))
    }

    fn need_text(&self, key: &str) -> Read<String> {
        self.need(key)?;
        Ok(self.text(key)?.unwrap_or_default())
    }

    fn id(&self) -> Read<String> {
        self.need("id")?;
        let v = self.string("id")?.unwrap_or_default();
        if !is_id(v) {
            return self.err(
                "id",
                "must start with a small letter and have only letters, digits, - and _, \
                 at most 64",
            );
        }
        Ok(v.to_owned())
    }

    fn flag(&self, key: &str) -> Read<Option<bool>> {
        match self.map.get(key) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => self.err(key, "must be true or false"),
        }
    }

    fn at_least(&self, key: &str, min: i64) -> Read<()> {
        match self.map.get(key) {
            Some(v) if whole(v).is_none_or(|n| n < min) => {
                self.err(key, &format!("must be a whole number, {min} or more"))
            }
            _ => Ok(()),
        }
    }

    /// A list of different texts that pass `ok`, at least `min` of them.
    fn list(
        &self,
        key: &str,
        min: usize,
        ok: impl Fn(&str) -> bool,
        each: &str,
    ) -> Read<Option<Vec<String>>> {
        let Some(v) = self.map.get(key) else {
            return Ok(None);
        };
        let Some(v) = v.as_array() else {
            return self.err(key, "must be a list");
        };
        if v.len() < min {
            return self.err(key, "must not be empty");
        }
        let mut out: Vec<String> = Vec::new();
        for x in v {
            let Some(x) = x.as_str().filter(|x| ok(x)) else {
                return self.err(key, &format!("must hold only {each}"));
            };
            if out.iter().any(|o| o == x) {
                return self.err(key, &format!("has \"{x}\" twice"));
            }
            out.push(x.to_owned());
        }
        Ok(Some(out))
    }

    fn texts(&self, key: &str, min: usize) -> Read<Option<Vec<String>>> {
        self.list(key, min, is_text, "lines with no space at either end")
    }

    fn need_texts(&self, key: &str) -> Read<Vec<String>> {
        self.need(key)?;
        Ok(self.texts(key, 1)?.unwrap_or_default())
    }

    /// `target`: whether it is the account.
    fn target(&self) -> Read<bool> {
        match self.need("target")?.as_str() {
            Some("account") => Ok(true),
            Some("subject") => Ok(false),
            _ => self.err("target", "must be \"subject\" or \"account\""),
        }
    }

    fn fixed(&self, key: &str, to: &str) -> Read<()> {
        if self.need(key)?.as_str() == Some(to) {
            Ok(())
        } else {
            self.err(key, &format!("must be \"{to}\""))
        }
    }

    fn when(&self) -> Read<Vec<Condition>> {
        let Some(v) = self.map.get("when") else {
            return Ok(Vec::new());
        };
        let Some(v) = v.as_array().filter(|v| !v.is_empty()) else {
            return self.err("when", "must be a list with at least one condition");
        };
        v.iter()
            .enumerate()
            .map(|(i, c)| condition(&format!("{}: condition {}", self.at, i + 1), c))
            .collect()
    }
}

fn condition(at: &str, v: &Value) -> Read<Condition> {
    let o = Obj::new(
        at,
        v,
        &[
            "target",
            "requiredTags",
            "absentTags",
            "requiredLabels",
            "absentLabels",
            "appealed",
        ],
    )?;
    let list = |k: &str| Ok::<_, String>(o.texts(k, 0)?.unwrap_or_default());
    let c = Condition {
        account: o.target()?,
        required_tags: list("requiredTags")?,
        absent_tags: list("absentTags")?,
        required_labels: list("requiredLabels")?,
        absent_labels: list("absentLabels")?,
        appealed: o.flag("appealed")?,
    };
    let lists = [
        &c.required_tags,
        &c.absent_tags,
        &c.required_labels,
        &c.absent_labels,
    ];
    if c.appealed.is_none() && lists.iter().all(|l| l.is_empty()) {
        return Err(format!("{at} must name a tag, a label or appealed"));
    }
    Ok(c)
}

/// No value of `a` is in `b`.
fn disjoint(at: &str, a: &[String], b: &[String], what: &str) -> Read<()> {
    match a.iter().find(|v| b.contains(v)) {
        Some(v) => Err(format!("{at}: \"{v}\" is both {what}")),
        None => Ok(()),
    }
}

/// The conditions of one list do not contradict each other. On an action
/// for accounts only, the subject is the account.
fn consistent(at: &str, when: &[Condition], accounts_only: bool) -> Read<()> {
    for account in [false, true] {
        let on: Vec<&Condition> = when
            .iter()
            .filter(|c| accounts_only || c.account == account)
            .collect();
        let all = |f: fn(&Condition) -> &Vec<String>| {
            on.iter()
                .flat_map(|c| f(c).iter().cloned())
                .collect::<Vec<String>>()
        };
        let what = "required and absent";
        disjoint(
            at,
            &all(|c| &c.required_tags),
            &all(|c| &c.absent_tags),
            what,
        )?;
        disjoint(
            at,
            &all(|c| &c.required_labels),
            &all(|c| &c.absent_labels),
            what,
        )?;
        let has = |b| on.iter().any(|c| c.appealed == Some(b));
        if has(true) && has(false) {
            return Err(format!("{at}: appealed is both true and false"));
        }
    }
    Ok(())
}

/// An event a step may write, checked; its type without the prefix.
fn event(at: &str, v: &Value) -> Read<String> {
    let kind = v
        .get("$type")
        .and_then(Value::as_str)
        .and_then(|t| t.strip_prefix(EVENTS))
        .unwrap_or_default();
    let at = format!("{at}: event");
    let keys: &[&str] = match kind {
        "modEventTag" => &["$type", "add", "remove", "comment", "durationInHours"],
        "modEventLabel" => &[
            "$type",
            "comment",
            "createLabelVals",
            "negateLabelVals",
            "durationInHours",
        ],
        "modEventTakedown" => &[
            "$type",
            "comment",
            "durationInHours",
            "policies",
            "severityLevel",
            "targetServices",
            "strikeCount",
            "strikeExpiresAt",
        ],
        "modEventComment" => &["$type", "comment", "sticky"],
        "modEventAcknowledge" | "modEventEscalate" | "modEventResolveAppeal" => {
            &["$type", "comment"]
        }
        _ => {
            return Err(format!(
                "{at} must be a tag, label, takedown, acknowledge, comment, escalate or \
                 resolve-appeal event"
            ));
        }
    };
    let o = Obj::new(at, v, keys)?;
    o.string("comment")?;
    o.at_least("durationInHours", 1)?;
    let filled = |v: &str| !v.is_empty();
    match kind {
        "modEventTag" => {
            o.need("add")?;
            o.need("remove")?;
            let add = o.texts("add", 0)?.unwrap_or_default();
            let remove = o.texts("remove", 0)?.unwrap_or_default();
            if add.is_empty() && remove.is_empty() {
                return Err(format!("{} must add or remove a tag", o.at));
            }
            disjoint(&o.at, &add, &remove, "added and removed")?;
        }
        "modEventLabel" => {
            let list = |k: &str| {
                o.need(k)?;
                Ok::<_, String>(o.list(k, 0, filled, "labels")?.unwrap_or_default())
            };
            let create = list("createLabelVals")?;
            let negate = list("negateLabelVals")?;
            if create.is_empty() && negate.is_empty() {
                return Err(format!("{} must create or negate a label", o.at));
            }
            disjoint(&o.at, &create, &negate, "created and negated")?;
        }
        "modEventTakedown" => {
            let policies = o.list("policies", 0, filled, "policy keys")?;
            if policies.is_some_and(|p| p.len() > 5) {
                return o.err("policies", "must have at most 5");
            }
            o.string("severityLevel")?;
            o.list(
                "targetServices",
                0,
                |v| v == "appview" || v == "pds",
                "\"appview\" and \"pds\"",
            )?;
            o.at_least("strikeCount", 0)?;
            if o.string("strikeExpiresAt")?
                .is_some_and(|v| !is_date_time(v))
            {
                return o.err(
                    "strikeExpiresAt",
                    "must be a date and time with a time zone",
                );
            }
        }
        "modEventComment" => {
            o.flag("sticky")?;
        }
        _ => {}
    }
    Ok(kind.to_owned())
}

fn reports(at: &str, v: &Value) -> Read<Reports> {
    let at = format!("{at}: reportAction");
    match v.get("scope").and_then(Value::as_str) {
        Some("current") => {
            let o = Obj::new(at, v, &["scope", "note"])?;
            Ok(Reports::Current {
                note: o.text("note")?,
            })
        }
        Some("matching") => {
            let o = Obj::new(at, v, &["scope", "types", "includeCurrent", "note"])?;
            Ok(Reports::Matching {
                types: o.need_texts("types")?,
                include_current: o.flag("includeCurrent")?.unwrap_or(false),
                note: o.text("note")?,
            })
        }
        _ => Err(format!("{at}: scope must be \"current\" or \"matching\"")),
    }
}

fn event_step(at: &str, v: &Value) -> Read<(String, Vec<Condition>, StepKind)> {
    let o = Obj::new(
        at,
        v,
        &[
            "id",
            "type",
            "target",
            "event",
            "when",
            "reportAction",
            "continueOnError",
        ],
    )?;
    let raw = o.need("event")?;
    let kind = event(at, raw)?;
    let reports = o
        .map
        .get("reportAction")
        .map(|r| reports(at, r))
        .transpose()?;
    if reports.is_some() && matches!(kind.as_str(), "modEventTag" | "modEventResolveAppeal") {
        return Err(format!(
            "{at}: reportAction goes with a label, takedown, acknowledge, comment or escalate \
             event"
        ));
    }
    let go_on = o.flag("continueOnError")?;
    if go_on.is_some() && !matches!(kind.as_str(), "modEventTag" | "modEventLabel") {
        return Err(format!(
            "{at}: continueOnError goes with a tag or label event"
        ));
    }
    Ok((
        o.id()?,
        o.when()?,
        StepKind::Event {
            account: o.target()?,
            event: raw.clone(),
            reports,
            continue_on_error: go_on.unwrap_or(false),
        },
    ))
}

fn activity_step(at: &str, v: &Value) -> Read<(String, Vec<Condition>, StepKind)> {
    let o = Obj::new(
        at,
        v,
        &[
            "id",
            "type",
            "target",
            "activity",
            "internalNote",
            "publicNote",
        ],
    )?;
    o.fixed("target", "report")?;
    let activity = o.need("activity")?;
    let a = Obj::new(format!("{at}: activity"), activity, &["$type"])?;
    let kind = a
        .need("$type")?
        .as_str()
        .and_then(|t| t.strip_prefix(ACTIVITIES))
        .unwrap_or_default();
    if !matches!(
        kind,
        "closeActivity" | "reopenActivity" | "escalationActivity" | "noteActivity"
    ) {
        return Err(format!(
            "{at}: activity must be a close, reopen, escalation or note activity"
        ));
    }
    let internal_note = o.text("internalNote")?;
    let public_note = o.text("publicNote")?;
    if kind == "noteActivity" && internal_note.is_none() && public_note.is_none() {
        return Err(format!("{at}: a note needs internalNote or publicNote"));
    }
    Ok((
        o.id()?,
        Vec::new(),
        StepKind::Activity {
            activity: activity.clone(),
            internal_note,
            public_note,
        },
    ))
}

fn step(at: &str, v: &Value) -> Read<Step> {
    let (id, when, kind) = match v.get("type").and_then(Value::as_str) {
        Some("event") => event_step(at, v)?,
        Some("activity") => activity_step(at, v)?,
        Some("closeReports") => {
            let o = Obj::new(
                at,
                v,
                &[
                    "id",
                    "type",
                    "target",
                    "reportTypes",
                    "when",
                    "internalNote",
                ],
            )?;
            let kind = StepKind::CloseReports {
                account: o.target()?,
                types: o.need_texts("reportTypes")?,
                internal_note: o.text("internalNote")?,
            };
            (o.id()?, o.when()?, kind)
        }
        Some("verify") => {
            let o = Obj::new(at, v, &["id", "type", "target"])?;
            o.fixed("target", "account")?;
            (o.id()?, Vec::new(), StepKind::Verify)
        }
        _ => {
            return Err(format!(
                "{at}: type must be \"event\", \"activity\", \"closeReports\" or \"verify\""
            ));
        }
    };
    Ok(Step { id, when, kind })
}

fn queue_ids(o: &Obj<'_>) -> Read<Option<Vec<i64>>> {
    let Some(v) = o.map.get("queueIds") else {
        return Ok(None);
    };
    let Some(v) = v.as_array().filter(|v| !v.is_empty()) else {
        return o.err("queueIds", "must be a list with at least one queue id");
    };
    let mut out = Vec::new();
    for x in v {
        let Some(id) = whole(x).filter(|n| *n == UNMATCHED || (1..=MAX_SAFE).contains(n)) else {
            return o.err(
                "queueIds",
                "must hold only queue ids, or -1 for reports in no queue",
            );
        };
        if out.contains(&id) {
            return o.err("queueIds", &format!("has {id} twice"));
        }
        out.push(id);
    }
    Ok(Some(out))
}

/// One action, checked by itself.
///
/// # Errors
///
/// What is wrong with it, naming it.
pub fn read_action(v: &Value) -> Result<CustomAction, String> {
    let at = match v.get("id").and_then(Value::as_str) {
        Some(id) => format!("Custom action \"{id}\""),
        None => "A custom action".to_owned(),
    };
    let o = Obj::new(
        at.clone(),
        v,
        &[
            "id",
            "name",
            "helpText",
            "description",
            "enabled",
            "allowedRoles",
            "allowedModeratorDids",
            "queueIds",
            "reportTypes",
            "subjectTypes",
            "collections",
            "when",
            "actions",
        ],
    )?;
    let id = o.id()?;
    let help = o.string("helpText")?;
    if help.is_some_and(|h| h.chars().all(is_js_space)) {
        return o.err("helpText", "must not be blank");
    }
    for k in ["allowedRoles", "subjectTypes"] {
        o.need(k)?;
    }
    let roles = o.list(
        "allowedRoles",
        1,
        |r| ROLES.contains(&r),
        "Ozone's four role names, such as tools.ozone.team.defs#roleModerator",
    )?;
    let subjects = o
        .list(
            "subjectTypes",
            1,
            |t| t == "account" || t == "record",
            "\"account\" and \"record\"",
        )?
        .unwrap_or_default();
    let has = |t: &str| subjects.iter().any(|x| x == t);
    let collections = o.list(
        "collections",
        1,
        |c| is_text(c) && is_collection(c),
        "collection names, such as app.bsky.feed.post",
    )?;
    if collections.is_some() && (has("account") || !has("record")) {
        return o.err("collections", "goes only with subjectTypes [\"record\"]");
    }
    let Some(steps) = o.need("actions")?.as_array().filter(|a| !a.is_empty()) else {
        return o.err("actions", "must be a list with at least one step");
    };
    let steps: Vec<Step> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let name = match s.get("id").and_then(Value::as_str) {
                Some(id) => format!("{at}: step \"{id}\""),
                None => format!("{at}: step {}", i + 1),
            };
            step(&name, s)
        })
        .collect::<Read<_>>()?;
    let mut seen = BTreeSet::new();
    if let Some(s) = steps.iter().find(|s| !seen.insert(s.id.as_str())) {
        return Err(format!("{at} has two steps with the id \"{}\"", s.id));
    }
    let when = o.when()?;
    let accounts_only = !has("record");
    consistent(&at, &when, accounts_only)?;
    for s in &steps {
        consistent(&format!("{at}: step \"{}\"", s.id), &s.when, accounts_only)?;
    }
    Ok(CustomAction {
        id,
        name: o.need_text("name")?,
        help_text: help.map(str::to_owned),
        description: o.text("description")?,
        enabled: o.flag("enabled")?.unwrap_or(true),
        roles: roles.unwrap_or_default(),
        moderators: o.list(
            "allowedModeratorDids",
            1,
            is_moderator_did,
            "DIDs, such as did:plc:...",
        )?,
        queue_ids: queue_ids(&o)?,
        report_types: o.texts("reportTypes", 1)?,
        accounts: has("account"),
        records: has("record"),
        collections,
        when,
        steps,
        raw: v.clone(),
    })
}

/// The whole setting, checked; its actions in their stored order.
///
/// # Errors
///
/// What is wrong with it, naming the action.
pub fn read(v: &Value) -> Result<Vec<CustomAction>, String> {
    let o = Obj::new("The setting", v, &["version", "customActions"])?;
    if whole(o.need("version")?) != Some(1) {
        return o.err("version", "must be 1");
    }
    let Some(list) = o.need("customActions")?.as_array() else {
        return o.err("customActions", "must be a list");
    };
    let out: Vec<CustomAction> = list.iter().map(read_action).collect::<Result<_, _>>()?;
    let (mut ids, mut names) = (BTreeSet::new(), BTreeSet::new());
    for a in &out {
        if !ids.insert(a.id.as_str()) {
            return Err(format!("Two custom actions have the id \"{}\"", a.id));
        }
        if !names.insert(a.name.as_str()) {
            return Err(format!("Two custom actions have the name \"{}\"", a.name));
        }
    }
    Ok(out)
}

/// The setting that holds `actions`.
#[must_use]
pub fn setting(actions: Vec<Value>) -> Value {
    json!({"version": 1, "customActions": actions})
}

/// A new action's starting text: switched off, for admins, with one comment.
#[must_use]
pub fn starter(existing: &[CustomAction]) -> Value {
    let mut n = 1_u32;
    let (id, name) = loop {
        let (id, name) = if n == 1 {
            ("new-action".to_owned(), "New custom action".to_owned())
        } else {
            (format!("new-action-{n}"), format!("New custom action {n}"))
        };
        if !existing.iter().any(|a| a.id == id || a.name == name) {
            break (id, name);
        }
        n += 1;
    };
    json!({
        "id": id,
        "name": name,
        "enabled": false,
        "allowedRoles": ["tools.ozone.team.defs#roleAdmin"],
        "subjectTypes": ["account", "record"],
        "actions": [{
            "id": "review",
            "type": "event",
            "target": "subject",
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventComment",
                "comment": "Reviewed."
            }
        }]
    })
}

// ---------------------------------------------------------------------------
// The text an editor takes and shows
// ---------------------------------------------------------------------------

/// JSON in which an object with one key twice is an error.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
                Ok(Strict(
                    Number::from_f64(v).map_or(Value::Null, Value::Number),
                ))
            }
            fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
                Ok(Strict(v.into()))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut out = Vec::new();
                while let Some(Strict(v)) = a.next_element()? {
                    out.push(v);
                }
                Ok(Strict(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
                let mut out = Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if out.contains_key(&k) {
                        return Err(serde::de::Error::custom(format!(
                            "the key \"{k}\" is given twice"
                        )));
                    }
                    let Strict(v) = a.next_value()?;
                    out.insert(k, v);
                }
                Ok(Strict(Value::Object(out)))
            }
        }
        d.deserialize_any(V)
    }
}

/// JSON typed into an editor; a key given twice in one object is an error.
///
/// # Errors
///
/// What is wrong with the text, with its line.
pub fn parse_text(text: &str) -> Result<Value, String> {
    serde_json::from_str::<Strict>(text)
        .map(|s| s.0)
        .map_err(|e| format!("This is not valid JSON: {e}"))
}

/// A whole setting from an editor or a file: the setting itself, or an
/// export of Ozone's `listOptions`, whose first option is taken.
#[must_use]
pub fn unwrap_export(v: Value) -> Value {
    match v.get("options") {
        Some(o) => o.get(0).and_then(|o| o.get("value")).cloned(),
        None => Some(v),
    }
    .unwrap_or(Value::Null)
}

/// The keys in the order a person writes them; the rest follow by name.
const ORDER: [&str; 48] = [
    "version",
    "$type",
    "id",
    "name",
    "type",
    "target",
    "scope",
    "description",
    "helpText",
    "enabled",
    "allowedRoles",
    "allowedModeratorDids",
    "queueIds",
    "reportTypes",
    "subjectTypes",
    "collections",
    "types",
    "includeCurrent",
    "requiredTags",
    "absentTags",
    "requiredLabels",
    "absentLabels",
    "appealed",
    "when",
    "event",
    "activity",
    "add",
    "remove",
    "createLabelVals",
    "negateLabelVals",
    "policies",
    "severityLevel",
    "strikeCount",
    "strikeExpiresAt",
    "targetServices",
    "durationInHours",
    "comment",
    "sticky",
    "reportAction",
    "continueOnError",
    "internalNote",
    "publicNote",
    "note",
    "actions",
    "customActions",
    "key",
    "value",
    "did",
];

/// `v` as indented JSON, with the keys in the order a person writes them (the
/// database keeps no order).
#[must_use]
pub fn pretty(v: &Value) -> String {
    let mut out = String::new();
    print(v, 0, &mut out);
    out
}

fn print(v: &Value, depth: usize, out: &mut String) {
    let line = |out: &mut String, depth: usize| {
        let _ = write!(out, "\n{:width$}", "", width = depth * 2);
    };
    match v {
        Value::Array(a) if !a.is_empty() => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                print(x, depth + 1, out);
            }
            line(out, depth);
            out.push(']');
        }
        Value::Object(m) if !m.is_empty() => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by_key(|k| {
                let at = ORDER.iter().position(|o| o == k).unwrap_or(ORDER.len());
                (at, k.as_str())
            });
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                line(out, depth + 1);
                let _ = write!(out, "{}: ", Value::from(k.as_str()));
                print(&m[k], depth + 1, out);
            }
            line(out, depth);
            out.push('}');
        }
        _ => {
            let _ = write!(out, "{v}");
        }
    }
}

#[cfg(test)]
mod tests;
