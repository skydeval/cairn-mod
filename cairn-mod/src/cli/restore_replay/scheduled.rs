//! The scheduled-actions step (, S5-16; restore.md step 7b,
//! scripted). It runs after the event replay and before `restore-done`,
//! while the scheduler is held, so nothing fires in between.
//!
//! Like the state passes it works by final state, per account: the team's
//! records say whether the account's schedule is pending at the restore (and
//! with which time or window) or not (cancelled, fired or failed after the
//! backup). The current pending row comes from `listScheduledActions`
//! (`statuses: ["pending"]`). Then:
//!
//! - not pending at its end, pending now: cancel it, with a comment naming
//!   the restore;
//! - pending at its end, none pending now: schedule it again with its
//!   original time or window;
//! - pending at both, with another time or window: cancel, then schedule;
//! - otherwise nothing, so a re-run sends nothing twice.
//!
//! A re-scheduled row's creator is the moderator running the replay, and
//! cancelling a row that fired or failed after the backup writes a cancel
//! event and removes the `scheduled-takedown` tag: the manual step's known
//! effects. The records carry no email fields: a schedule's email would be
//! sent when it fires, and the replay never arranges an email ().

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Action, InputError, Stage, Step, time};

/// The comment every cancel carries.
pub const CANCEL_COMMENT: &str = "restore replay: cancelled, fired or failed after the backup";

/// `scheduleAction`'s action type.
pub const TAKEDOWN_TYPE: &str = crate::model::scheduled::TAKEDOWN_TYPE;

/// One account's schedule at the restore, from the team's records.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRecord {
    /// The account's DID.
    pub subject: String,
    /// Whether a schedule of it is still pending at the restore.
    pub pending: bool,
    /// `executeAt` (RFC 3339).
    #[serde(default)]
    pub execute_at: Option<String>,
    /// `executeAfter`.
    #[serde(default)]
    pub execute_after: Option<String>,
    /// `executeUntil`.
    #[serde(default)]
    pub execute_until: Option<String>,
    /// The takedown's `durationInHours` (none: permanent).
    #[serde(default)]
    pub duration_in_hours: Option<u32>,
    /// The takedown's comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// `policies`.
    #[serde(default)]
    pub policies: Vec<String>,
    /// `severityLevel`.
    #[serde(default)]
    pub severity_level: Option<String>,
    /// `strikeCount`.
    #[serde(default)]
    pub strike_count: Option<i32>,
    /// `strikeExpiresAt`.
    #[serde(default)]
    pub strike_expires_at: Option<String>,
    /// `acknowledgeAccountSubjects`.
    #[serde(default)]
    pub acknowledge_account_subjects: Option<bool>,
}

/// A schedule's times.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Times {
    /// `executeAt`.
    pub execute_at: Option<DateTime<Utc>>,
    /// `executeAfter`.
    pub execute_after: Option<DateTime<Utc>>,
    /// `executeUntil`.
    pub execute_until: Option<DateTime<Utc>>,
}

impl Times {
    /// As the row stores them: `executeAt` wins, with no window.
    pub fn row(self) -> Self {
        match self.execute_at {
            Some(_) => Self {
                execute_after: None,
                execute_until: None,
                ..self
            },
            None => self,
        }
    }

    /// The same row times (to the second).
    pub fn same(self, other: Self) -> bool {
        let eq = |a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>| match (a, b) {
            (None, None) => true,
            (Some(x), Some(y)) => (x - y).num_milliseconds().abs() < 1000,
            _ => false,
        };
        let (a, b) = (self.row(), other.row());
        eq(a.execute_at, b.execute_at)
            && eq(a.execute_after, b.execute_after)
            && eq(a.execute_until, b.execute_until)
    }

    fn describe(self) -> String {
        let t = |x: DateTime<Utc>| x.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        match (self.execute_at, self.execute_after, self.execute_until) {
            (Some(at), ..) => format!("at {}", t(at)),
            (None, Some(a), Some(u)) => format!("between {} and {}", t(a), t(u)),
            (None, Some(a), None) => format!("after {}", t(a)),
            _ => "with no time".to_owned(),
        }
    }
}

/// A takedown to schedule again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    /// Its time or window, as given.
    pub times: Times,
    /// `durationInHours`.
    pub duration_in_hours: Option<u32>,
    /// `comment`.
    pub comment: Option<String>,
    /// `policies`.
    pub policies: Vec<String>,
    /// `severityLevel`.
    pub severity_level: Option<String>,
    /// `strikeCount`.
    pub strike_count: Option<i32>,
    /// `strikeExpiresAt`.
    pub strike_expires_at: Option<DateTime<Utc>>,
    /// `acknowledgeAccountSubjects`.
    pub acknowledge_account_subjects: Option<bool>,
}

impl Schedule {
    /// Its words in the printed plan.
    pub fn describe(&self) -> String {
        format!(
            "schedule a takedown {}{}",
            self.times.describe(),
            self.duration_in_hours
                .map_or_else(|| ", no duration".to_owned(), |h| format!(", for {h} h"))
        )
    }

    /// The `scheduleAction` body for `did`, created by `created_by`.
    pub fn body(&self, did: &str, created_by: &str) -> Value {
        let mut action = json!({"$type": TAKEDOWN_TYPE});
        if let Some(c) = &self.comment {
            action["comment"] = c.clone().into();
        }
        if let Some(h) = self.duration_in_hours {
            action["durationInHours"] = h.into();
        }
        if !self.policies.is_empty() {
            action["policies"] = json!(self.policies);
        }
        if let Some(s) = &self.severity_level {
            action["severityLevel"] = s.clone().into();
        }
        if let Some(n) = self.strike_count {
            action["strikeCount"] = n.into();
        }
        if let Some(t) = self.strike_expires_at {
            action["strikeExpiresAt"] = crate::xrpc::compat::time(t).into();
        }
        if let Some(a) = self.acknowledge_account_subjects {
            action["acknowledgeAccountSubjects"] = a.into();
        }
        let mut scheduling = json!({});
        let t = crate::xrpc::compat::time;
        if let Some(x) = self.times.execute_at {
            scheduling["executeAt"] = t(x).into();
        }
        if let Some(x) = self.times.execute_after {
            scheduling["executeAfter"] = t(x).into();
        }
        if let Some(x) = self.times.execute_until {
            scheduling["executeUntil"] = t(x).into();
        }
        json!({"action": action, "subjects": [did], "createdBy": created_by,
               "scheduling": scheduling})
    }
}

/// The schedule a record asks for, `None` when it is not pending.
///
/// # Errors
///
/// A subject that is not a DID, a bad time, a pending one with no time.
pub fn parse(r: &ScheduleRecord) -> Result<Option<Schedule>, InputError> {
    if !r.subject.starts_with("did:") {
        return Err(InputError(format!(
            "scheduled: {} is not a DID (only accounts are scheduled)",
            r.subject
        )));
    }
    let t = |field: &str, v: &Option<String>| {
        v.as_deref().map(|s| time(field, &r.subject, s)).transpose()
    };
    let times = Times {
        execute_at: t("execute_at", &r.execute_at)?,
        execute_after: t("execute_after", &r.execute_after)?,
        execute_until: t("execute_until", &r.execute_until)?,
    };
    let strike_expires_at = t("strike_expires_at", &r.strike_expires_at)?;
    if !r.pending {
        return Ok(None);
    }
    if times.execute_at.is_none() && times.execute_after.is_none() {
        return Err(InputError(format!(
            "scheduled: {}: a pending schedule needs execute_at or execute_after",
            r.subject
        )));
    }
    Ok(Some(Schedule {
        times,
        duration_in_hours: r.duration_in_hours.filter(|h| *h > 0),
        comment: r.comment.clone(),
        policies: r.policies.clone(),
        severity_level: r.severity_level.clone(),
        strike_count: r.strike_count,
        strike_expires_at,
        acknowledge_account_subjects: r.acknowledge_account_subjects,
    }))
}

/// The step's events for each record and its current pending row.
///
/// # Errors
///
/// Bad input, or one account listed twice.
pub fn plan(records: &[(ScheduleRecord, Option<Times>)]) -> Result<Vec<Step>, InputError> {
    let mut steps = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (r, current) in records {
        if !seen.insert(r.subject.as_str()) {
            return Err(InputError(format!(
                "scheduled: {} is listed twice",
                r.subject
            )));
        }
        let want = parse(r)?;
        let step = |action, why| Step::new(Stage::Scheduled, &r.subject, action, why);
        let cancel = || Action::CancelSchedule {
            comment: CANCEL_COMMENT.to_owned(),
        };
        match (want, current) {
            (None, Some(_)) => steps.push(step(
                cancel(),
                "pending now, cancelled, fired or failed after the backup",
            )),
            (Some(s), None) => steps.push(step(
                Action::Schedule(Box::new(s)),
                "pending at the restore, absent now: its original time or window",
            )),
            (Some(s), Some(now)) if !s.times.same(*now) => {
                steps.push(step(cancel(), "pending now with another time or window"));
                steps.push(step(
                    Action::Schedule(Box::new(s)),
                    "scheduled again with the time or window it had at the restore",
                ));
            }
            _ => {}
        }
    }
    Ok(steps)
}

/// The pending row's times in a `scheduledActionView`.
pub fn view_times(v: &Value) -> Times {
    let t = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|s| s.with_timezone(&Utc))
    };
    Times {
        execute_at: t("executeAt"),
        execute_after: t("executeAfter"),
        execute_until: t("executeUntil"),
    }
}
