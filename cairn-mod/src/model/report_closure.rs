//! The report closing settings (`tools.ozone.setting.reportClosure`): which
//! reports the action forms offer to close, preselected, for an action on a
//! report. The value is the stock Ozone UI's, so both UIs share it. The
//! server acts on none of it: a member sees the choice and can change it.
//!
//! - `defaults` is a list of rules, and the first that matches wins
//!   ([`Config::find`]). A rule matches on the event, its subject, a
//!   takedown's length, the report's reason and the policy picked. One that
//!   says nothing about reasons is off.
//! - A rule's `actioned` says which reports close with the action, and its
//!   `no-actioned` which others close as no action after it. `global` gives
//!   what a rule's block leaves out, and its exclusions add to the rule's.
//! - Appeals are never closed by a rule.
//!
//! [`Config::parse`] reads a value as the stock UI does, its older field
//! names included, and refuses what it refuses.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value, json};

use crate::model::inbox::policies::name_to_key;
use crate::model::reports::is_appeal;

/// An account.
pub const ACCOUNT: &str = "com.atproto.admin.defs#repoRef";
/// A record.
pub const RECORD: &str = "com.atproto.repo.strongRef";
/// A chat message.
pub const MESSAGE: &str = "chat.bsky.convo.defs#messageRef";
/// A conversation.
pub const CONVERSATION: &str = "chat.bsky.convo.defs#convoRef";
/// The subjects a rule may name, each with its plain name.
pub const SUBJECTS: [(&str, &str); 4] = [
    (ACCOUNT, "an account"),
    (RECORD, "a post or other record"),
    (MESSAGE, "a chat message"),
    (CONVERSATION, "a conversation"),
];

/// A takedown.
pub const TAKEDOWN: &str = "tools.ozone.moderation.defs#modEventTakedown";
/// A label.
pub const LABEL: &str = "tools.ozone.moderation.defs#modEventLabel";
/// A takedown's reversal.
pub const REVERSE: &str = "tools.ozone.moderation.defs#modEventReverseTakedown";
/// The events a rule may name, each with its plain name.
pub const EVENTS: [(&str, &str); 3] = [
    (TAKEDOWN, "Takedown"),
    (LABEL, "Label"),
    (REVERSE, "Reverse takedown"),
];

/// The kinds `actioned.subjectTypes` may list.
pub const KINDS: [&str; 4] = ["account", "record", "message", "conversation"];

/// A field that is left out or holds a value, never `null`.
fn given<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// The reports that close with the action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Actioned {
    /// The reasons preselected; without it, the report's own.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub types: Option<Vec<String>>,
    /// Which of the account's subjects are reached ([`KINDS`]).
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject_types: Option<Vec<String>>,
}

/// The other reports, closed as no action.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoActioned {
    /// Those on everything the account owns, not the subject alone.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub include_all_owned: Option<bool>,
    /// Only these reasons.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub report_types: Option<Vec<String>>,
    /// Never these reasons.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub excluded_report_types: Option<Vec<String>>,
}

/// What every rule takes over where it says nothing itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Global {
    /// For a rule's `actioned`.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub actioned: Option<Actioned>,
    /// For a rule's `no-actioned`.
    #[serde(
        default,
        rename = "no-actioned",
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub no_actioned: Option<NoActioned>,
}

/// A rule's event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WhenEvent {
    /// Its type ([`EVENTS`]).
    #[serde(rename = "$type")]
    pub kind: String,
    /// A takedown's exact length, 0 for a permanent one; any when left out.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub duration_in_hours: Option<u32>,
}

/// A rule's subject.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhenSubject {
    /// Its type ([`SUBJECTS`]).
    #[serde(rename = "$type")]
    pub kind: String,
}

/// The reasons a rule applies to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Reasons {
    /// `"all"`: any reason.
    Every(String),
    /// These.
    Listed(Vec<String>),
}

/// When a rule applies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct When {
    /// The event.
    pub event: WhenEvent,
    /// The event's subject.
    pub subject: WhenSubject,
    /// The report's reason; the rule is off without it.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub report_types: Option<Reasons>,
    /// The policy picked, by key: any of these.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub policies: Option<Vec<String>>,
}

/// One rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// When it applies.
    pub when: When,
    /// The reports that close with the action.
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub actioned: Option<Actioned>,
    /// The others, closed as no action.
    #[serde(
        default,
        rename = "no-actioned",
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub no_actioned: Option<NoActioned>,
}

/// The settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Config {
    /// 1.
    pub version: u32,
    /// What every rule takes over.
    pub global: Global,
    /// The rules, first match first.
    pub defaults: Vec<Rule>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            global: Global {
                actioned: None,
                no_actioned: Some(NoActioned {
                    excluded_report_types: Some(Vec::new()),
                    ..NoActioned::default()
                }),
            },
            defaults: Vec::new(),
        }
    }
}

/// What an action is on, as a rule reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// Its type ([`SUBJECTS`]).
    pub subject: &'static str,
    /// A takedown's length in hours, 0 for a permanent one.
    pub hours: Option<u32>,
}

/// Rename the older `old` to `new` where only `old` is there.
fn renamed(m: &mut Map<String, Value>, old: &str, new: &str) {
    if !m.contains_key(new)
        && let Some(v) = m.remove(old)
    {
        m.insert(new.to_owned(), v);
    }
}

/// `v` with the older field names replaced.
fn current(v: &Value) -> Value {
    let mut v = v.clone();
    let Some(m) = v.as_object_mut() else {
        return v;
    };
    if !m.contains_key("global")
        && let Some(x) = m.remove("excludedReportTypes")
    {
        m.insert(
            "global".to_owned(),
            json!({"no-actioned": {"excludedReportTypes": x}}),
        );
    }
    for rule in m
        .get_mut("defaults")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object_mut)
    {
        renamed(rule, "reportAction", "actioned");
        renamed(rule, "closeReports", "no-actioned");
    }
    v
}

/// Whether `v` is a report reason's full ID: an NSID, alone or with one
/// `#name`.
pub fn is_reason_id(v: &str) -> bool {
    let (nsid, name) = v.split_once('#').map_or((v, None), |(a, b)| (a, Some(b)));
    proto_blue::syntax::Nsid::new(nsid).is_ok()
        && name.is_none_or(|n| {
            n.starts_with(|c: char| c.is_ascii_alphabetic())
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        })
}

/// `list` names each value once, and at least one unless it may be empty.
fn listed(list: Option<&Vec<String>>, what: &str, may_be_empty: bool) -> Result<(), String> {
    let Some(list) = list else {
        return Ok(());
    };
    if list.is_empty() && !may_be_empty {
        return Err(format!("{what} must list at least one, or be left out"));
    }
    match list
        .iter()
        .enumerate()
        .find(|(i, v)| list[..*i].contains(v))
    {
        Some((_, twice)) => Err(format!("{what} lists {twice} twice")),
        None => Ok(()),
    }
}

/// [`listed`], and each is a reason ([`is_reason_id`]).
fn reasons(list: Option<&Vec<String>>, what: &str, may_be_empty: bool) -> Result<(), String> {
    listed(list, what, may_be_empty)?;
    match list.into_iter().flatten().find(|r| !is_reason_id(r)) {
        Some(bad) => Err(format!("{what}: {bad:?} is not a full report reason ID")),
        None => Ok(()),
    }
}

fn check_blocks(a: Option<&Actioned>, n: Option<&NoActioned>) -> Result<(), String> {
    if let Some(a) = a {
        reasons(a.types.as_ref(), "actioned.types", false)?;
        listed(a.subject_types.as_ref(), "actioned.subjectTypes", true)?;
        if let Some(bad) = a
            .subject_types
            .iter()
            .flatten()
            .find(|k| !KINDS.contains(&k.as_str()))
        {
            return Err(format!(
                "actioned.subjectTypes: {bad:?} is not account, record, message or conversation"
            ));
        }
    }
    if let Some(n) = n {
        reasons(n.report_types.as_ref(), "no-actioned.reportTypes", false)?;
        reasons(
            n.excluded_report_types.as_ref(),
            "no-actioned.excludedReportTypes",
            true,
        )?;
    }
    Ok(())
}

impl Rule {
    /// Whether it is for a permanent takedown of an account.
    pub fn permanent_account(&self) -> bool {
        self.when.event.kind == TAKEDOWN
            && self.when.event.duration_in_hours == Some(0)
            && self.when.subject.kind == ACCOUNT
    }

    /// It, with what `global` adds.
    #[must_use]
    pub fn with_global(&self, global: &Global) -> Self {
        let mut out = self.clone();
        if let (Some(a), Some(g)) = (&mut out.actioned, &global.actioned) {
            a.types = a.types.take().or_else(|| g.types.clone());
            a.subject_types = a.subject_types.take().or_else(|| g.subject_types.clone());
        }
        if let (Some(n), Some(g)) = (&mut out.no_actioned, &global.no_actioned) {
            n.include_all_owned = n.include_all_owned.or(g.include_all_owned);
            n.report_types = n.report_types.take().or_else(|| g.report_types.clone());
            let mut never = g.excluded_report_types.clone().unwrap_or_default();
            for r in n.excluded_report_types.take().unwrap_or_default() {
                if !never.contains(&r) {
                    never.push(r);
                }
            }
            n.excluded_report_types = (!never.is_empty()).then_some(never);
        }
        out
    }

    /// The checks past its shape.
    fn check(&self, global: &Global) -> Result<(), String> {
        let event = &self.when.event;
        if !EVENTS.iter().any(|(k, _)| *k == event.kind) {
            return Err(format!(
                "when.event: {:?} is not a takedown, a label or a takedown reversal",
                event.kind
            ));
        }
        if event.kind != TAKEDOWN && event.duration_in_hours.is_some() {
            return Err("when.event: only a takedown has durationInHours".to_owned());
        }
        if !SUBJECTS.iter().any(|(k, _)| *k == self.when.subject.kind) {
            return Err(format!(
                "when.subject: {:?} is not an account, record, message or conversation",
                self.when.subject.kind
            ));
        }
        match &self.when.report_types {
            Some(Reasons::Every(s)) if s != "all" => {
                return Err("when.reportTypes must be \"all\" or a list".to_owned());
            }
            Some(Reasons::Listed(v)) => reasons(Some(v), "when.reportTypes", false)?,
            Some(Reasons::Every(_)) | None => {}
        }
        listed(self.when.policies.as_ref(), "when.policies", false)?;
        if let Some(bad) = self
            .when
            .policies
            .iter()
            .flatten()
            .find(|p| p.is_empty() || **p != name_to_key(p))
        {
            return Err(format!(
                "when.policies: {bad:?} is not a policy's key (its name in lower case, with \
                 dashes for spaces)"
            ));
        }
        check_blocks(self.actioned.as_ref(), self.no_actioned.as_ref())?;
        if self.actioned.is_none() && self.no_actioned.is_none() {
            return Err("it needs actioned, no-actioned or both".to_owned());
        }
        let whole = self.with_global(global);
        let wide = whole
            .actioned
            .as_ref()
            .and_then(|a| a.subject_types.as_ref())
            .is_some_and(|k| !k.is_empty())
            || whole
                .no_actioned
                .as_ref()
                .is_some_and(|n| n.include_all_owned == Some(true));
        if wide && !self.permanent_account() {
            return Err(
                "closing reports across an account needs a permanent takedown of the account"
                    .to_owned(),
            );
        }
        Ok(())
    }

    fn matches(&self, event: &str, on: Target, reason: &str, policy: Option<&str>) -> bool {
        let w = &self.when;
        w.event.kind == event
            && w.subject.kind == on.subject
            && w.event
                .duration_in_hours
                .is_none_or(|h| on.hours == Some(h))
            && match &w.report_types {
                Some(Reasons::Every(_)) => true,
                Some(Reasons::Listed(v)) => v.iter().any(|r| r == reason),
                None => false,
            }
            && w.policies
                .as_ref()
                .is_none_or(|keys| policy.is_some_and(|p| keys.contains(&name_to_key(p))))
    }
}

impl Config {
    /// The settings in `v`.
    ///
    /// # Errors
    ///
    /// What is wrong, in words.
    pub fn parse(v: &Value) -> Result<Self, String> {
        const KEYS: [&str; 3] = ["version", "global", "defaults"];
        let v = current(v);
        let m = v.as_object().ok_or("it must be an object")?;
        if let Some(k) = m.keys().find(|k| !KEYS.contains(&k.as_str())) {
            return Err(format!("unknown field {k}"));
        }
        if m.get("version").and_then(Value::as_u64) != Some(1) {
            return Err("version must be 1".to_owned());
        }
        let global = m.get("global").ok_or("global is missing")?;
        let global: Global =
            serde_json::from_value(global.clone()).map_err(|e| format!("global: {e}"))?;
        check_blocks(global.actioned.as_ref(), global.no_actioned.as_ref())
            .map_err(|e| format!("global: {e}"))?;
        let rules = m
            .get("defaults")
            .and_then(Value::as_array)
            .ok_or("defaults must be a list")?;
        let mut defaults = Vec::with_capacity(rules.len());
        for (i, r) in rules.iter().enumerate() {
            let rule: Result<Rule, String> =
                serde_json::from_value(r.clone()).map_err(|e| e.to_string());
            let rule = rule
                .and_then(|r| r.check(&global).map(|()| r))
                .map_err(|e| format!("rule {}: {e}", i + 1))?;
            defaults.push(rule);
        }
        Ok(Self {
            version: 1,
            global,
            defaults,
        })
    }

    /// The first rule for an `event` on `on` from a report for `reason`,
    /// with `policy` (a policy's name) picked, and what `global` adds to it.
    /// Never one for an appeal.
    pub fn find(
        &self,
        event: &str,
        on: Target,
        reason: &str,
        policy: Option<&str>,
    ) -> Option<Rule> {
        if is_appeal(reason) {
            return None;
        }
        self.defaults
            .iter()
            .find(|r| r.matches(event, on, reason, policy))
            .map(|r| r.with_global(&self.global))
    }
}

/// The reasons `labeler` takes reports for that a rule may close: all but
/// appeals.
pub fn eligible(labeler: impl IntoIterator<Item = String>) -> Vec<String> {
    labeler.into_iter().filter(|r| !is_appeal(r)).collect()
}

#[cfg(test)]
mod tests;
