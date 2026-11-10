//! The action panel's strike rules (,; decisions
//! log , D1): cairn's UI applies the strike thresholds, as the stock UI
//! does; the server never acts on them.
//!
//! - [`recommend`]: a port of the stock UI's `getRecommendedAction`
//!   ()
//!   over the DID's strike events read live and the configured thresholds;
//! - [`after_record_takedown`]: the crossed threshold's account takedown,
//!   with the already-taken-down classification by stored columns and the
//!   escalation pair (an account reversal, then the new takedown carrying
//!   the `suspensionStart` marker);
//! - [`reversal_strikes`] and [`after_record_reversal`]: a record reversal
//!   that subtracts its takedown's still-active strikes with that
//!   takedown's own expiry, and drops a tier: the account reversal, then the
//!   lower tier's remainder after time served, rounded up to whole hours.
//!
//! Each account event is its own service-layer emit with every check of its
//! own, sent only after the previous one committed; a refused one leaves
//! the earlier ones in place and the outcome says which step failed.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::auth::roles::Role;
use crate::error::XrpcError;
use crate::model::events::{Event, EventType, mod_tool};
use crate::model::strikes::{Hours, Thresholds};
use crate::model::subject::Subject;

/// The escalation's reversal comment (cairn's own string).
pub const ESCALATION: &str = "Strike escalation - replacing account suspension";
/// The tier reduction's reversal comment (the stock UI's).
pub const REDUCTION: &str = "Strike reduction - reversing account suspension";
/// The tier reduction's re-apply comment (the stock UI's).
pub const REAPPLY: &str = "Re-applying suspension at reduced level (adjusted for time served)";
/// The `modTool` name cairn's UI writes its marker under.
pub const TOOL: &str = "cairn-ui";

/// A severity level's strike fields (`tools.ozone.setting.severityLevels`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Severity {
    /// `strikeCount`.
    pub strike_count: Option<i64>,
    /// `firstOccurrenceStrikeCount`.
    pub first_occurrence: Option<i64>,
    /// `strikeOnOccurrence`.
    pub on_occurrence: Option<i64>,
    /// `expiryInDays`.
    pub expiry_days: Option<i64>,
    /// `needsTakedown`.
    pub needs_takedown: bool,
}

impl Severity {
    /// From a stored severity level's value.
    pub fn of(v: &Value) -> Self {
        let n = |k: &str| v.get(k).and_then(Value::as_i64);
        Self {
            strike_count: n("strikeCount"),
            first_occurrence: n("firstOccurrenceStrikeCount"),
            on_occurrence: n("strikeOnOccurrence"),
            expiry_days: n("expiryInDays"),
            needs_takedown: v.get("needsTakedown").and_then(Value::as_bool) == Some(true),
        }
    }
}

/// What a takedown at a severity would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    /// Strikes to put on the record takedown.
    pub strikes: i64,
    /// The threshold crossed, with its suspension (`Infinite` for
    /// `needsTakedown`), when the active total was below it.
    pub crossed: Option<Hours>,
    /// The form's line.
    pub message: String,
}

/// `getRecommendedAction` for a takedown at `sev` of policy `policy`, with
/// `active` the DID's live active strikes and `previous` how many earlier
/// takedowns named the policy.
pub fn recommend(sev: &Severity, previous: usize, active: i64, t: &Thresholds) -> Recommendation {
    if sev.needs_takedown {
        return Recommendation {
            strikes: 0,
            crossed: Some(Hours::Infinite),
            message: format!(
                "{active} previous strikes but the account will be permanently taken down because the severity level requires takedown"
            ),
        };
    }
    let mut strikes = sev.strike_count.unwrap_or(0);
    if previous == 0 && sev.first_occurrence.is_some() {
        strikes = sev.first_occurrence.unwrap_or(0);
    } else if let Some(n) = sev.on_occurrence.filter(|n| *n > 1)
        && i64::try_from(previous).unwrap_or(i64::MAX) < n - 1
    {
        strikes = 0;
    }
    let total = active + strikes;
    let matched = t.tier_at(total);
    let crossed = matched
        .filter(|(c, _)| i64::try_from(*c).is_ok_and(|c| active < c))
        .map(|(_, h)| h);
    let message = match (crossed, matched) {
        (Some(Hours::Infinite), _) => {
            format!("{total} total strikes - the account will be permanently taken down")
        }
        (Some(Hours::Finite(h)), _) => {
            format!("{total} total strikes - the account will be suspended for {h} hours")
        }
        _ => format!("{total} total strikes - no suspension recommended"),
    };
    Recommendation {
        strikes,
        crossed,
        message,
    }
}

/// The DID's live active strike total at the database clock (not the
/// hourly-lagged stored count,).
///
/// # Errors
///
/// A database error.
pub async fn live_active(pool: &PgPool, did: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce(sum(strike_count::bigint)
                         FILTER (WHERE strike_expires_at IS NULL
                                    OR strike_expires_at > clock_timestamp()), 0)::bigint
         FROM moderation_event WHERE subject_did = $1 AND strike_count <> 0",
    )
    .bind(did)
    .fetch_one(pool)
    .await
}

/// How many earlier takedowns of the DID's subjects named `policy`.
///
/// # Errors
///
/// A database error.
pub async fn previous_occurrences(
    pool: &PgPool,
    did: &str,
    policy: &str,
) -> Result<usize, sqlx::Error> {
    let js: Vec<String> = sqlx::query_scalar(
        "SELECT policies FROM moderation_event
         WHERE subject_did = $1 AND action = 'modEventTakedown' AND policies IS NOT NULL",
    )
    .bind(did)
    .fetch_all(pool)
    .await?;
    Ok(js
        .iter()
        .filter(|j| j.split(',').any(|p| p == policy))
        .count())
}

/// The account's stored takedown columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountState {
    /// Not taken down.
    Up,
    /// Taken down with no `suspend_until`.
    Permanent,
    /// Suspended (running or ended but not yet reversed) until this.
    Suspended(DateTime<Utc>),
}

/// The account's state by its stored columns, not the clock.
///
/// # Errors
///
/// A database error.
pub async fn account_state(pool: &PgPool, did: &str) -> Result<AccountState, sqlx::Error> {
    let row: Option<(bool, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT takendown, suspend_until FROM moderation_subject_status
         WHERE did = $1 AND record_path = ''",
    )
    .bind(did)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        Some((true, None)) => AccountState::Permanent,
        Some((true, Some(t))) => AccountState::Suspended(t),
        _ => AccountState::Up,
    })
}

/// Something that emits one event through the service layer (the UI's
/// [`super::service::UiService::emit`]).
pub trait Emit {
    /// Emit `ev`, returning its id.
    fn emit_one(
        &self,
        ev: Event,
    ) -> impl std::future::Future<Output = Result<i64, XrpcError>> + Send;
}

fn marker(start: DateTime<Utc>) -> Option<Vec<u8>> {
    let v = json!({"name": TOOL, "meta": {
        "suspensionStart": start.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }});
    mod_tool::parse(&v).ok().map(|t| t.into_bytes())
}

fn account_takedown(did: &str, by: &str, comment: Option<String>, hours: Hours) -> Event {
    let mut ev = Event::new(
        EventType::Takedown,
        Subject::account(did).expect("a DID subject"),
        by,
    );
    ev.comment = comment;
    if let Hours::Finite(h) = hours {
        ev.duration_in_hours = i32::try_from(h).ok();
    }
    ev
}

fn account_reversal(did: &str, by: &str, comment: &str) -> Event {
    let mut ev = Event::new(
        EventType::ReverseTakedown,
        Subject::account(did).expect("a DID subject"),
        by,
    );
    ev.comment = Some(comment.to_owned());
    ev
}

/// The start `S` of the account's continuous suspension: the
/// `suspensionStart` marker of its latest account takedown with a
/// duration, else that takedown's own time.
///
/// # Errors
///
/// A database error.
pub async fn suspension_start(
    pool: &PgPool,
    did: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let row: Option<(DateTime<Utc>, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT created_at, mod_tool FROM moderation_event
         WHERE subject_did = $1 AND subject_record_path = '' AND action = 'modEventTakedown'
           AND duration_in_hours > 0
         ORDER BY id DESC LIMIT 1",
    )
    .bind(did)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(at, tool)| {
        tool.as_deref()
            .and_then(mod_tool::decode)
            .and_then(|t| {
                t.pointer("/meta/suspensionStart")
                    .and_then(Value::as_str)
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|s| s.with_timezone(&Utc))
            })
            .unwrap_or(at)
    }))
}

/// What the follow-up steps did, for the form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Steps {
    /// One line per step or decision.
    pub lines: Vec<String>,
    /// A step was refused.
    pub failed: bool,
}

impl Steps {
    fn say(&mut self, s: impl Into<String>) {
        self.lines.push(s.into());
    }

    async fn send<E: Emit>(&mut self, e: &E, ev: Event, what: &str) -> bool {
        match e.emit_one(ev).await {
            Ok(id) => {
                self.say(format!("{what}: event {id}."));
                true
            }
            Err(x) => {
                let b = x.body();
                self.say(format!(
                    "{what} was refused: {}: {}",
                    b.error,
                    b.message.as_deref().unwrap_or_default()
                ));
                self.failed = true;
                false
            }
        }
    }
}

/// After a record takedown that crossed a threshold with suspension
/// `hours`: the account takedown, classified by the stored columns.
///
/// # Errors
///
/// A database error reading the account.
pub async fn after_record_takedown<E: Emit>(
    pool: &PgPool,
    e: &E,
    record: &Event,
    hours: Hours,
) -> Result<Steps, sqlx::Error> {
    let did = record.subject.did();
    let by = &record.created_by;
    let mut steps = Steps::default();
    let mut takedown = account_takedown(did, by, record.comment.clone(), hours);
    takedown.policies.clone_from(&record.policies);
    takedown.severity_level.clone_from(&record.severity_level);
    match account_state(pool, did).await? {
        AccountState::Permanent => {
            steps.say("The account is already permanently taken down: no account event.");
        }
        AccountState::Up => {
            steps
                .send(e, takedown, "The threshold's account takedown")
                .await;
        }
        AccountState::Suspended(until) => {
            let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(pool)
                .await?;
            let longer = match hours {
                Hours::Infinite => true,
                Hours::Finite(h) => now + TimeDelta::hours(i64::from(h)) > until,
            };
            if !longer {
                steps.say("The account is already suspended at least as long: no account event.");
                return Ok(steps);
            }
            steps.say("The suspension will be escalated: an account reversal, then the new takedown (the author is told of both).");
            let start = suspension_start(pool, did).await?;
            if steps
                .send(
                    e,
                    account_reversal(did, by, ESCALATION),
                    "The account reversal",
                )
                .await
            {
                takedown.mod_tool = start.and_then(marker);
                if !steps
                    .send(e, takedown, "The escalated account takedown")
                    .await
                {
                    steps.say("The account is restored; take it down again from its screen.");
                }
            }
        }
    }
    Ok(steps)
}

/// The strike fields of a record reversal: the subject's latest
/// takedown's strikes negated with that takedown's own expiry, when they
/// are still active at the database clock; else none.
///
/// # Errors
///
/// A database error.
pub async fn reversal_strikes(
    pool: &PgPool,
    subject: &Subject,
) -> Result<Option<(i32, Option<DateTime<Utc>>)>, sqlx::Error> {
    let row: Option<(Option<i32>, Option<DateTime<Utc>>, bool)> = sqlx::query_as(
        "SELECT strike_count, strike_expires_at,
                strike_expires_at IS NULL OR strike_expires_at > clock_timestamp()
         FROM moderation_event
         WHERE subject_did = $1 AND subject_record_path = $2 AND action = 'modEventTakedown'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(subject.did())
    .bind(subject.status_path())
    .fetch_optional(pool)
    .await?;
    Ok(row.and_then(|(n, exp, active)| n.filter(|n| *n != 0 && active).map(|n| (-n, exp))))
}

/// After a record reversal that took `removed` (negative) strikes off an
/// active total of `before`: when the total falls below the threshold whose
/// suspension applies, the tier reduction, classified by the stored
/// columns.
///
/// # Errors
///
/// A database error.
pub async fn after_record_reversal<E: Emit>(
    pool: &PgPool,
    e: &E,
    record: &Event,
    before: i64,
    removed: i64,
    t: &Thresholds,
) -> Result<Steps, sqlx::Error> {
    let mut steps = Steps::default();
    let did = record.subject.did();
    let by = &record.created_by;
    let after = before + removed;
    let (Some((applied, _)), lower) = (t.tier_at(before), t.tier_at(after)) else {
        return Ok(steps);
    };
    if lower.is_some_and(|(c, _)| c == applied) {
        return Ok(steps);
    }
    match account_state(pool, did).await? {
        AccountState::Up => steps.say("The suspension has already ended: no account event."),
        AccountState::Permanent => steps.say(
            "A permanent takedown is not reduced by strikes; a moderator may reverse it by hand.",
        ),
        AccountState::Suspended(_) => {
            let start = suspension_start(pool, did).await?;
            if !steps
                .send(
                    e,
                    account_reversal(did, by, REDUCTION),
                    "The account reversal",
                )
                .await
            {
                return Ok(steps);
            }
            let Some((_, Hours::Finite(h))) = lower else {
                steps.say("No lower tier: the account is restored.");
                return Ok(steps);
            };
            let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(pool)
                .await?;
            let s = start.unwrap_or(now);
            let left = s + TimeDelta::hours(i64::from(h)) - now;
            let secs = left.num_seconds();
            if secs <= 0 {
                steps.say("The lower tier's time is already served: the account is restored.");
                return Ok(steps);
            }
            let hours = (secs + 3599) / 3600;
            let mut again = account_takedown(
                did,
                by,
                Some(REAPPLY.to_owned()),
                Hours::Finite(u32::try_from(hours).unwrap_or(u32::MAX)),
            );
            again.mod_tool = marker(s);
            if !steps.send(e, again, "The re-applied suspension").await {
                steps.say("The account is restored; take it down again from its screen.");
            }
        }
    }
    Ok(steps)
}

/// A role able to take the account down (the follow-ups are its own).
pub fn may_follow(role: Role) -> bool {
    role >= Role::Moderator
}

/// The UI service as an [`Emit`], for the signed-in member's role.
pub struct UiEmitter<'a> {
    /// The service layer.
    pub svc: &'a dyn super::service::UiService,
    /// The member's role (every follow-up passes its own checks).
    pub role: Role,
}

impl Emit for UiEmitter<'_> {
    fn emit_one(
        &self,
        ev: Event,
    ) -> impl std::future::Future<Output = Result<i64, XrpcError>> + Send {
        self.svc.emit(self.role, ev, Vec::new())
    }
}

/// What to do after the panel's event commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Follow {
    /// Nothing.
    Nothing,
    /// A record takedown crossed a threshold with this suspension.
    Crossed(Hours),
    /// A record reversal took `removed` strikes off `before`.
    Reduced {
        /// The live active total before the reversal.
        before: i64,
        /// The (negative) strikes it carries.
        removed: i64,
    },
}

/// The panel's  inputs for a takedown or reversal: the policy
/// (required on a takedown when the list is non-empty), the severity (which
/// fills the strike count from the recommendation), the strike expiry from
/// the database clock and `modTool.meta.strikeExpiryDays`; a record
/// reversal's strikes from its takedown. Returns what to do after.
///
/// # Errors
///
/// A database error; `Ok(Err(..))` is a refusal for the form.
pub(crate) async fn prepare(
    st: &super::UiState,
    f: &super::actions::Fields,
    ev: &mut Event,
) -> Result<Result<Follow, &'static str>, crate::error::Error> {
    let pool = &st.pool;
    match ev.kind {
        EventType::Takedown => {
            let mut c = pool.acquire().await?;
            let list = crate::model::settings::policy_list(&mut c, &st.service_did).await?;
            let policy = f.text("policy");
            if !list.is_empty() && policy.is_none() {
                return Ok(Err("Pick a policy for the takedown."));
            }
            if let Some(p) = &policy {
                ev.policies = vec![p.clone()];
            }
            let Some(sev_name) = f.text("severity") else {
                return Ok(Ok(Follow::Nothing));
            };
            let levels = crate::model::settings::severity_levels(&mut c, &st.service_did).await?;
            let Some(sev) = levels.get(&sev_name).map(Severity::of) else {
                return Ok(Err("Unknown severity level."));
            };
            ev.severity_level = Some(sev_name);
            let did = ev.subject.did().to_owned();
            let active = live_active(pool, &did).await?;
            let previous = match &policy {
                Some(p) => previous_occurrences(pool, &did, p).await?,
                None => 0,
            };
            let rec = recommend(&sev, previous, active, &st.panel.thresholds);
            ev.strike_count = i32::try_from(rec.strikes).ok();
            if rec.strikes != 0
                && let Some(days) = sev.expiry_days.filter(|d| *d > 0)
            {
                let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                    .fetch_one(pool)
                    .await?;
                ev.strike_expires_at = Some(now + TimeDelta::days(days));
                let tool = json!({"name": TOOL, "meta": {"strikeExpiryDays": days}});
                ev.mod_tool = mod_tool::parse(&tool).ok().map(|t| t.into_bytes());
            }
            Ok(Ok(match rec.crossed {
                Some(h) if ev.subject.is_record() => Follow::Crossed(h),
                _ => Follow::Nothing,
            }))
        }
        EventType::ReverseTakedown if ev.subject.is_record() => {
            let Some((n, exp)) = reversal_strikes(pool, &ev.subject).await? else {
                return Ok(Ok(Follow::Nothing));
            };
            let before = live_active(pool, ev.subject.did()).await?;
            ev.strike_count = Some(n);
            ev.strike_expires_at = exp;
            Ok(Ok(Follow::Reduced {
                before,
                removed: i64::from(n),
            }))
        }
        _ => Ok(Ok(Follow::Nothing)),
    }
}

/// The follow-up account events after `ev` committed.
///
/// # Errors
///
/// A database error.
pub async fn follow_up<E: Emit>(
    st: &super::UiState,
    e: &E,
    ev: &Event,
    follow: Follow,
) -> Result<Steps, sqlx::Error> {
    match follow {
        Follow::Nothing => Ok(Steps::default()),
        Follow::Crossed(h) => after_record_takedown(&st.pool, e, ev, h).await,
        Follow::Reduced { before, removed } => {
            after_record_reversal(&st.pool, e, ev, before, removed, &st.panel.thresholds).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Thresholds {
        Thresholds::parse(s).unwrap()
    }

    #[test]
    fn the_recommendation() {
        let th = t("3:24,6:72,9:Infinity");
        let sev = Severity {
            strike_count: Some(1),
            ..Severity::default()
        };
        let r = recommend(&sev, 1, 5, &th);
        assert_eq!((r.strikes, r.crossed), (1, Some(Hours::Finite(72))));
        let r = recommend(&sev, 1, 6, &th);
        assert_eq!(r.crossed, None, "already at the tier");
        let r = recommend(&sev, 1, 8, &th);
        assert_eq!(r.crossed, Some(Hours::Infinite));
        let first = Severity {
            strike_count: Some(1),
            first_occurrence: Some(4),
            ..Severity::default()
        };
        assert_eq!(recommend(&first, 0, 0, &th).strikes, 4);
        assert_eq!(recommend(&first, 2, 0, &th).strikes, 1);
        let every_third = Severity {
            strike_count: Some(2),
            on_occurrence: Some(3),
            ..Severity::default()
        };
        assert_eq!(recommend(&every_third, 1, 0, &th).strikes, 0);
        assert_eq!(recommend(&every_third, 2, 0, &th).strikes, 2);
        let ban = Severity {
            needs_takedown: true,
            strike_count: Some(5),
            ..Severity::default()
        };
        let r = recommend(&ban, 0, 0, &th);
        assert_eq!((r.strikes, r.crossed), (0, Some(Hours::Infinite)));
    }
}
