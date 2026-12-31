//! A case's history in plain sentences: "did:plc:… took the post down for
//! 7 days (policy: spam)", "Reported 3 times for harassment since Tuesday (UTC)".
//!
//! Each sentence names the member by DID; [`crate::ui::handles`] shows it
//! as their handle on the way out. Notes and comments are not quoted: the
//! sentence says what happened, and the full case shows the text.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, Datelike, Duration, Utc};

use crate::model::events::{EventType, REPORTER_MUTE_HOURS};
use crate::model::reports::ActivityType;
use crate::xrpc::moderation::EventRow;
use crate::xrpc::report::views::ActivityRow;

/// One line of a case's story.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoryLine {
    /// When it happened.
    pub at: DateTime<Utc>,
    /// The sentence.
    pub text: String,
}

/// What a sentence about one moderation event needs from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFacts {
    /// The stored short action name (`modEventTakedown`, …).
    pub action: String,
    /// Who did it.
    pub by: String,
    /// What the subject is: "the post", "the account", ….
    pub what: String,
    /// The duration in hours, if any.
    pub hours: Option<i32>,
    /// Labels applied.
    pub labels_added: Vec<String>,
    /// Labels removed.
    pub labels_removed: Vec<String>,
    /// Tags added.
    pub tags_added: Vec<String>,
    /// Tags removed.
    pub tags_removed: Vec<String>,
    /// A takedown's policies, comma-joined.
    pub policies: Option<String>,
    /// A report's reason.
    pub reason: Option<String>,
    /// A priority score event's score.
    pub score: Option<i32>,
}

impl EventFacts {
    /// The facts of a stored event about `what`.
    pub fn of(e: &EventRow, what: &str) -> Self {
        Self {
            action: e.action.clone(),
            by: e.created_by.clone(),
            what: what.to_owned(),
            hours: e.duration_in_hours,
            labels_added: e.create_label_vals.clone(),
            labels_removed: e.negate_label_vals.clone(),
            tags_added: e.added_tags.clone(),
            tags_removed: e.removed_tags.clone(),
            policies: e.policies.clone().filter(|p| !p.is_empty()),
            reason: e.report_type.clone(),
            score: e.priority_score,
        }
    }
}

/// A reason token as a chip shows it: `…#reasonRude` is `rude`.
pub fn short_reason(token: &str) -> String {
    let tail = token.rsplit('#').next().unwrap_or(token);
    let tail = tail
        .strip_prefix("reason")
        .filter(|t| !t.is_empty())
        .unwrap_or(tail);
    let mut out = String::with_capacity(tail.len() + 4);
    for (i, c) in tail.chars().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                out.push(' ');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// "for 7 days", "for 5 hours", "permanently" (no duration).
pub fn for_how_long(hours: Option<i32>) -> String {
    match hours {
        None | Some(0) => "permanently".to_owned(),
        Some(h) if h % 24 == 0 => {
            let d = h / 24;
            format!("for {d} {}", if d == 1 { "day" } else { "days" })
        }
        Some(h) => format!("for {h} {}", if h == 1 { "hour" } else { "hours" }),
    }
}

fn list(v: &[String]) -> String {
    v.join(", ")
}

/// The sentence for one moderation event.
pub fn event_sentence(f: &EventFacts) -> String {
    let by = &f.by;
    let what = if f.what.is_empty() { "it" } else { &f.what };
    let Some(kind) = EventType::from_action(&f.action) else {
        return format!("{by} recorded {}", f.action);
    };
    match kind {
        EventType::Report => match &f.reason {
            Some(r) => format!("{by} reported {what} for {}", short_reason(r)),
            None => format!("{by} reported {what}"),
        },
        EventType::Acknowledge => format!("{by} acknowledged {what}"),
        EventType::Escalate => format!("{by} escalated {what}"),
        EventType::Takedown => {
            let mut s = format!("{by} took {what} down {}", for_how_long(f.hours));
            if let Some(p) = &f.policies {
                s.push_str(&format!(" (policy: {p})"));
            }
            s
        }
        EventType::ReverseTakedown => format!("{by} reversed the takedown of {what}"),
        EventType::ResolveAppeal => format!("{by} answered the appeal on {what}"),
        EventType::Mute => format!("{by} muted {what} {}", for_how_long(f.hours)),
        EventType::Unmute => format!("{by} unmuted {what}"),
        EventType::Comment => format!("{by} commented on {what}"),
        EventType::Tag => {
            let mut parts = Vec::new();
            if !f.tags_added.is_empty() {
                parts.push(format!("added {}", list(&f.tags_added)));
            }
            if !f.tags_removed.is_empty() {
                parts.push(format!("removed {}", list(&f.tags_removed)));
            }
            if parts.is_empty() {
                format!("{by} tagged {what}")
            } else {
                format!("{by} tagged {what}: {}", parts.join("; "))
            }
        }
        EventType::Label => match (f.labels_added.is_empty(), f.labels_removed.is_empty()) {
            (false, true) => format!("{by} labeled {what} {}", list(&f.labels_added)),
            (true, false) => format!(
                "{by} removed the label {} from {what}",
                list(&f.labels_removed)
            ),
            (false, false) => format!(
                "{by} labeled {what} {} and removed {}",
                list(&f.labels_added),
                list(&f.labels_removed)
            ),
            (true, true) => format!("{by} changed the labels on {what}"),
        },
        EventType::PriorityScore => match f.score {
            Some(n) => format!("{by} set the priority of {what} to {n}"),
            None => format!("{by} set the priority of {what}"),
        },
        EventType::MuteReporter => {
            // One stored without a duration lasts 24 hours.
            let h = f.hours.unwrap_or(REPORTER_MUTE_HOURS);
            format!("{by} muted the account's reports {}", for_how_long(Some(h)))
        }
        EventType::UnmuteReporter => format!("{by} unmuted the account's reports"),
        EventType::ScheduleTakedown => format!("{by} scheduled a takedown of {what}"),
        EventType::CancelScheduledTakedown => {
            format!("{by} cancelled a scheduled takedown of {what}")
        }
        EventType::Email => format!("{by} emailed the account"),
        EventType::Divert => format!("{by} diverted {what}"),
        EventType::AgeAssurance => "The account's age assurance was set".to_owned(),
        EventType::AgeAssuranceOverride => format!("{by} overrode the account's age assurance"),
        EventType::AgeAssurancePurge => format!("{by} purged the account's age assurance"),
        EventType::RevokeAccountCredentials => {
            format!("{by} revoked the account's credentials")
        }
        EventType::Account => "The account's hosting status changed".to_owned(),
        EventType::Identity => "The account's identity changed".to_owned(),
        EventType::Record => format!("{} changed at the author's PDS", capital(what)),
    }
}

/// A stored action's name as the event cards show it ("Label", "Takedown
/// reversed"); an action cairn does not know is shown as stored.
pub fn action_name(action: &str) -> &str {
    let Some(kind) = EventType::from_action(action) else {
        return action;
    };
    match kind {
        EventType::Report => "Report",
        EventType::Acknowledge => "Acknowledged",
        EventType::Escalate => "Escalated",
        EventType::Takedown => "Takedown",
        EventType::ReverseTakedown => "Takedown reversed",
        EventType::ResolveAppeal => "Appeal answered",
        EventType::Mute => "Muted",
        EventType::Unmute => "Unmuted",
        EventType::Comment => "Comment",
        EventType::Tag => "Tags",
        EventType::Label => "Label",
        EventType::PriorityScore => "Priority",
        EventType::MuteReporter => "Reports muted",
        EventType::UnmuteReporter => "Reports unmuted",
        EventType::ScheduleTakedown => "Takedown scheduled",
        EventType::CancelScheduledTakedown => "Scheduled takedown cancelled",
        EventType::Email => "Email",
        EventType::Divert => "Diverted",
        EventType::AgeAssurance => "Age assurance",
        EventType::AgeAssuranceOverride => "Age assurance override",
        EventType::AgeAssurancePurge => "Age assurance purged",
        EventType::RevokeAccountCredentials => "Credentials revoked",
        EventType::Account => "Hosting",
        EventType::Identity => "Identity",
        EventType::Record => "Record changed",
    }
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| {
        f.to_uppercase().collect::<String>() + c.as_str()
    })
}

/// The sentence for one report activity on report `#id`.
pub fn activity_sentence(a: &ActivityRow) -> String {
    let by = &a.created_by;
    let id = a.report_id;
    let Some(kind) = ActivityType::from_stored(&a.activity_type) else {
        return format!("{by} updated report #{id}");
    };
    let s = match kind {
        ActivityType::Queue => format!("{by} moved report #{id} to a queue"),
        ActivityType::Assignment => format!("{by} claimed report #{id}"),
        ActivityType::Escalation => format!("{by} escalated report #{id}"),
        ActivityType::Close => format!("{by} closed report #{id}"),
        ActivityType::Reopen => format!("{by} reopened report #{id}"),
        ActivityType::Note => format!("{by} added a note to report #{id}"),
        ActivityType::Unassignment => format!("{by} released report #{id}"),
    };
    if a.is_automated {
        format!("{s} (automated)")
    } else {
        s
    }
}

/// "today (UTC)", "since Tuesday (UTC)" (within the week), "since Nov 3
/// (UTC)": the days are UTC, beside times in the reader's zone.
fn since(t: DateTime<Utc>, now: DateTime<Utc>) -> String {
    if t.date_naive() == now.date_naive() {
        return "today (UTC)".to_owned();
    }
    if now - t < Duration::days(7) {
        return format!("since {} (UTC)", t.format("%A"));
    }
    if t.year() == now.year() {
        format!("since {} (UTC)", t.format("%b %-d"))
    } else {
        format!("since {} (UTC)", t.format("%b %-d, %Y"))
    }
}

/// "Reported 3 times for harassment since Tuesday (UTC)": `count` reports, the
/// most common `reason`, the oldest at `oldest`.
pub fn reported_line(
    count: u32,
    reason: &str,
    oldest: DateTime<Utc>,
    now: DateTime<Utc>,
) -> String {
    let times = if count == 1 {
        "once".to_owned()
    } else {
        format!("{count} times")
    };
    let reason = short_reason(reason);
    let when = since(oldest, now);
    if reason.is_empty() {
        format!("Reported {times} {when}")
    } else {
        format!("Reported {times} for {reason} {when}")
    }
}

/// The newest `n` of `events` and `activities`, newest first, as lines;
/// `what` names the subject ("the post").
pub fn lines(
    events: &[EventRow],
    activities: &[ActivityRow],
    what: &str,
    n: usize,
) -> Vec<StoryLine> {
    let mut out: Vec<StoryLine> = events
        .iter()
        .map(|e| StoryLine {
            at: e.created_at,
            text: event_sentence(&EventFacts::of(e, what)),
        })
        .chain(activities.iter().map(|a| StoryLine {
            at: a.created_at,
            text: activity_sentence(a),
        }))
        .collect();
    out.sort_by_key(|l| std::cmp::Reverse(l.at));
    out.truncate(n);
    out
}
