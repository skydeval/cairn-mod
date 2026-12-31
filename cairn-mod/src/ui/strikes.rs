//! The action panel's strike rules: cairn's UI applies the strike
//! thresholds, as the stock UI does; the server never acts on them.
//!
//! - [`recommend`]: a port of the stock UI's `getRecommendedAction`
//!   over the DID's strike events read live and the configured thresholds;
//! - [`after_record_takedown`]: the crossed threshold's account takedown,
//!   with the already-taken-down classification by stored columns and the
//!   escalation pair (an account reversal, then the new takedown carrying
//!   the `suspensionStart` marker);
//! - [`reversal_strikes`] and [`after_record_reversal`]: a record reversal
//!   that subtracts its takedown's still-active strikes with that
//!   takedown's own expiry, and drops a tier: the account reversal, then the
//!   lower tier's remainder after time served, rounded up to whole hours.
//!   A manual account reversal subtracts its takedown's strikes the same
//!   way, with no tier step (the account is restored); the timed reverser
//!   subtracts none.
//!
//! Each account event is its own service-layer emit with every check of its
//! own, sent only after the previous one committed; a refused one leaves
//! the earlier ones in place and the outcome says which step failed. A
//! refused account takedown is offered again as prepared ([`RETRY_PATH`]).
//!
//! The form says what will happen **before submit** without client script
//! (the CSP forbids inline script): the takedown form's pickers ask
//! [`PREVIEW_PATH`] through htmx ([`takedown_preview`]), and a record
//! reversal's form carries [`reversal_preview`], both from the account's
//! stored columns and the event log at the database clock. Submit reads
//! them again.

#![deny(clippy::wildcard_enum_match_arm)]

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::auth::roles::{Grants, Permission};
use crate::error::XrpcError;
use crate::model::events::{Event, EventType, mod_tool};
use crate::model::strikes::{Hours, Thresholds};
use crate::model::subject::{Subject, SubjectKind, sql};

/// Whether `s` is an account. A takedown of a record or a chat subject is
/// not an action on the account, so the strike follow-ups treat both alike.
fn is_account(s: &Subject) -> bool {
    matches!(s.kind(), SubjectKind::Account)
}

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

/// The DID's live active strike total in labeler `labeler_id`'s case space
/// (strikes are per labeler) at the database clock (not the
/// hourly-lagged stored count).
///
/// # Errors
///
/// A database error.
pub async fn live_active(pool: &PgPool, labeler_id: i64, did: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce(sum(strike_count::bigint)
                         FILTER (WHERE strike_expires_at IS NULL
                                    OR strike_expires_at > clock_timestamp()), 0)::bigint
         FROM moderation_event
         WHERE labeler_id = $2 AND subject_did = $1 AND strike_count <> 0",
    )
    .bind(did)
    .bind(labeler_id)
    .fetch_one(pool)
    .await
}

/// How many earlier takedowns by labeler `labeler_id` of the DID's subjects
/// named `policy`.
///
/// # Errors
///
/// A database error.
pub async fn previous_occurrences(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
    policy: &str,
) -> Result<usize, sqlx::Error> {
    let js: Vec<String> = sqlx::query_scalar(
        "SELECT policies FROM moderation_event
         WHERE labeler_id = $2 AND subject_did = $1 AND action = 'modEventTakedown'
           AND policies IS NOT NULL",
    )
    .bind(did)
    .bind(labeler_id)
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

/// The account's state in labeler `labeler_id`'s status row by its stored
/// columns, not the clock.
///
/// # Errors
///
/// A database error.
pub async fn account_state(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<AccountState, sqlx::Error> {
    let row: Option<(bool, Option<DateTime<Utc>>)> = sqlx::query_as(&format!(
        "SELECT takendown, suspend_until FROM moderation_subject_status
         WHERE labeler_id = $2 AND did = $1 AND {}",
        sql::account_status_sql("")
    ))
    .bind(did)
    .bind(labeler_id)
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

/// The start `S` of the account's continuous suspension in labeler
/// `labeler_id`'s case space: the `suspensionStart` marker of its latest
/// account takedown with a duration, else that takedown's own time.
///
/// # Errors
///
/// A database error.
pub async fn suspension_start(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let row: Option<(DateTime<Utc>, Option<Vec<u8>>)> = sqlx::query_as(&format!(
        "SELECT created_at, mod_tool FROM moderation_event
         WHERE labeler_id = $2 AND subject_did = $1 AND {}
           AND action = 'modEventTakedown' AND duration_in_hours > 0
         ORDER BY id DESC LIMIT 1",
        sql::account_event_sql("")
    ))
    .bind(did)
    .bind(labeler_id)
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
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Steps {
    /// One line per step or decision.
    pub lines: Vec<String>,
    /// A step was refused.
    pub failed: bool,
    /// A refused account takedown, offered again as prepared (its marker
    /// included).
    pub retry: Option<Event>,
}

impl Steps {
    pub(crate) fn say(&mut self, s: impl Into<String>) {
        self.lines.push(s.into());
    }

    /// Send an account takedown; when refused, keep it to offer again and
    /// say whether the account was left restored (a reversal was sent
    /// first) or untouched.
    async fn send_takedown<E: Emit>(&mut self, e: &E, ev: Event, what: &str) -> bool {
        let after_reversal = self
            .lines
            .iter()
            .any(|l| l.starts_with("The account reversal:"));
        let retry = ev.clone();
        if self.send(e, ev, what).await {
            return true;
        }
        if after_reversal {
            self.say("The account is restored. The takedown is offered again below.");
        } else {
            self.say("The account is not taken down. The takedown is offered again below.");
        }
        self.retry = Some(retry);
        false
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

/// What a crossed threshold's account follow-up will be, from the account's
/// stored columns, read before submit for the form and again on
/// submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossingPlan {
    /// Not taken down: the account takedown.
    Takedown,
    /// Permanently taken down: no account event.
    AlreadyPermanent,
    /// Suspended for less: an account reversal, then the new takedown.
    Escalate,
    /// Suspended at least as long: no account event.
    AlreadyLonger,
}

/// The [`CrossingPlan`] for a crossing with suspension `hours` on `did` in
/// labeler `labeler_id`'s case space.
///
/// # Errors
///
/// A database error.
pub async fn crossing_plan(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
    hours: Hours,
) -> Result<CrossingPlan, sqlx::Error> {
    Ok(match account_state(pool, labeler_id, did).await? {
        AccountState::Up => CrossingPlan::Takedown,
        AccountState::Permanent => CrossingPlan::AlreadyPermanent,
        AccountState::Suspended(until) => {
            let now = db_now(pool).await?;
            let longer = match hours {
                Hours::Infinite => true,
                Hours::Finite(h) => now + TimeDelta::hours(i64::from(h)) > until,
            };
            if longer {
                CrossingPlan::Escalate
            } else {
                CrossingPlan::AlreadyLonger
            }
        }
    })
}

/// The database clock.
async fn db_now(pool: &PgPool) -> Result<DateTime<Utc>, sqlx::Error> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
}

fn for_hours(hours: Hours) -> String {
    match hours {
        Hours::Infinite => "permanently".to_owned(),
        Hours::Finite(h) => format!("for {h} hours"),
    }
}

/// The form's words for a crossing's plan, before submit.
pub fn crossing_words(plan: CrossingPlan, hours: Hours) -> String {
    match plan {
        CrossingPlan::Takedown => format!(
            "On submit, the author's account is then taken down {}, with this takedown's comment, policy and severity and no strikes.",
            for_hours(hours)
        ),
        CrossingPlan::AlreadyPermanent => {
            "The account is already permanently taken down: no account event.".to_owned()
        }
        CrossingPlan::Escalate => format!(
            "The account's suspension will be escalated: an account reversal, then an account takedown {} (the author is told of both).",
            for_hours(hours)
        ),
        CrossingPlan::AlreadyLonger => {
            "The account is already suspended at least as long: no account event.".to_owned()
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
    // The follow-ups stay in the record event's labeler.
    let labeler = record.labeler_id;
    let mut steps = Steps::default();
    let mut takedown = account_takedown(did, by, record.comment.clone(), hours);
    takedown.labeler_id = labeler;
    takedown.policies.clone_from(&record.policies);
    takedown.severity_level.clone_from(&record.severity_level);
    match crossing_plan(pool, labeler, did, hours).await? {
        CrossingPlan::AlreadyPermanent => {
            steps.say("The account is already permanently taken down: no account event.");
        }
        CrossingPlan::AlreadyLonger => {
            steps.say("The account is already suspended at least as long: no account event.");
        }
        CrossingPlan::Takedown => {
            steps
                .send_takedown(e, takedown, "The threshold's account takedown")
                .await;
        }
        CrossingPlan::Escalate => {
            steps.say("The suspension is escalated: an account reversal, then the new takedown (the author is told of both).");
            let start = suspension_start(pool, labeler, did).await?;
            let mut reversal = account_reversal(did, by, ESCALATION);
            reversal.labeler_id = labeler;
            if steps.send(e, reversal, "The account reversal").await {
                takedown.mod_tool = start.and_then(marker);
                steps
                    .send_takedown(e, takedown, "The escalated account takedown")
                    .await;
            }
        }
    }
    Ok(steps)
}

/// The strike fields of a manual record or account reversal (never
/// the timed reverser's, whose suspension served its term): the subject's latest
/// takedown's strikes negated with that takedown's own expiry, when they
/// are still active at the database clock; else none.
///
/// # Errors
///
/// A database error.
pub async fn reversal_strikes(
    pool: &PgPool,
    labeler_id: i64,
    subject: &Subject,
) -> Result<Option<(i32, Option<DateTime<Utc>>)>, sqlx::Error> {
    let key = subject.event_key();
    let k = key.pred("");
    let row: Option<(Option<i32>, Option<DateTime<Utc>>, bool)> = k
        .bind(
            sqlx::query_as(&format!(
                "SELECT strike_count, strike_expires_at,
                        strike_expires_at IS NULL OR strike_expires_at > clock_timestamp()
                 FROM moderation_event
                 WHERE labeler_id = $1 AND {}
                   AND action = 'modEventTakedown'
                 ORDER BY id DESC LIMIT 1",
                k.render(2)
            ))
            .bind(labeler_id),
        )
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
    let labeler = record.labeler_id;
    let Some(lower) = tier_drop(before, removed, t) else {
        return Ok(steps);
    };
    match account_state(pool, labeler, did).await? {
        AccountState::Up => steps.say(ENDED),
        AccountState::Permanent => steps.say(NOT_REDUCED),
        AccountState::Suspended(_) => {
            let start = suspension_start(pool, labeler, did).await?;
            let mut reversal = account_reversal(did, by, REDUCTION);
            reversal.labeler_id = labeler;
            if !steps.send(e, reversal, "The account reversal").await {
                return Ok(steps);
            }
            let Some(Hours::Finite(h)) = lower else {
                steps.say("No lower tier: the account is restored.");
                return Ok(steps);
            };
            let now = db_now(pool).await?;
            let s = start.unwrap_or(now);
            let Some(hours) = remainder(s, h, now) else {
                steps.say("The lower tier's time is already served: the account is restored.");
                return Ok(steps);
            };
            let mut again =
                account_takedown(did, by, Some(REAPPLY.to_owned()), Hours::Finite(hours));
            again.labeler_id = labeler;
            again.mod_tool = marker(s);
            steps
                .send_takedown(e, again, "The re-applied suspension")
                .await;
        }
    }
    Ok(steps)
}

/// The tier reduction's "already ended" line.
pub const ENDED: &str = "The suspension has already ended: no account event.";
/// The tier reduction's line for a permanent takedown.
pub const NOT_REDUCED: &str = "A permanent takedown is not reduced by strikes, whether a threshold or a moderator imposed it; a moderator may reverse it by hand.";

/// When taking `removed` (negative) strikes off an active total of
/// `before` falls below the threshold whose suspension applies: the lower
/// tier's suspension (`None` inside: no lower tier).
fn tier_drop(before: i64, removed: i64, t: &Thresholds) -> Option<Option<Hours>> {
    let (applied, _) = t.tier_at(before)?;
    let lower = t.tier_at(before + removed);
    if lower.is_some_and(|(c, _)| c == applied) {
        return None;
    }
    Some(lower.map(|(_, h)| h))
}

/// The re-applied suspension's whole hours: `start + hours − now` rounded
/// up, `None` when it is not positive.
pub fn remainder(start: DateTime<Utc>, hours: u32, now: DateTime<Utc>) -> Option<u32> {
    let left = start + TimeDelta::hours(i64::from(hours)) - now;
    let ms = left.num_milliseconds();
    if ms <= 0 {
        return None;
    }
    u32::try_from((ms + 3_599_999) / 3_600_000).ok()
}

/// The form's words before submit for a record reversal of `subject`:
/// the strikes it removes and the tier reduction it causes, from the
/// account's stored columns and the event log at the database clock.
///
/// # Errors
///
/// A database error.
pub async fn reversal_preview(
    pool: &PgPool,
    labeler_id: i64,
    subject: &Subject,
    t: &Thresholds,
) -> Result<Vec<String>, sqlx::Error> {
    let Some((n, _)) = reversal_strikes(pool, labeler_id, subject).await? else {
        return Ok(Vec::new());
    };
    let did = subject.did();
    let before = live_active(pool, labeler_id, did).await?;
    let mut out = vec![format!(
        "This reversal removes the takedown's {} active strikes ({before} active now).",
        -n
    )];
    if is_account(subject) {
        // An account reversal restores the account: no tier reduction.
        return Ok(out);
    }
    let Some(lower) = tier_drop(before, i64::from(n), t) else {
        return Ok(out);
    };
    out.push(match account_state(pool, labeler_id, did).await? {
        AccountState::Up => ENDED.to_owned(),
        AccountState::Permanent => NOT_REDUCED.to_owned(),
        AccountState::Suspended(_) => {
            let re = match lower {
                Some(Hours::Finite(h)) => {
                    let now = db_now(pool).await?;
                    let s = suspension_start(pool, labeler_id, did)
                        .await?
                        .unwrap_or(now);
                    match remainder(s, h, now) {
                        Some(r) => format!(
                            "then the lower tier re-applied for {r} hours after time served"
                        ),
                        None => "and the lower tier's time is already served".to_owned(),
                    }
                }
                _ => "and no lower tier applies".to_owned(),
            };
            format!(
                "The account's suspension drops a tier: an account reversal, {re} (the author is told of each)."
            )
        }
    });
    Ok(out)
}

/// The form's words before submit for a takedown of `subject` at severity
/// `sev_name` of policy `policy`: the recommendation and, for a
/// record whose takedown crosses a threshold, the account follow-up by
/// the stored columns. Empty with no severity picked.
///
/// # Errors
///
/// A database error.
pub async fn takedown_preview(
    st: &super::UiState,
    labeler_id: i64,
    subject: &Subject,
    policy: Option<&str>,
    sev_name: Option<&str>,
) -> Result<Vec<String>, sqlx::Error> {
    let Some(sev_name) = sev_name else {
        return Ok(Vec::new());
    };
    let pool = &st.pool;
    let mut c = pool.acquire().await?;
    let levels =
        crate::model::settings::severity_levels(&mut c, labeler_id, &st.service_did).await?;
    drop(c);
    let Some(sev) = levels.get(sev_name).map(Severity::of) else {
        return Ok(vec!["Unknown severity level.".to_owned()]);
    };
    let did = subject.did();
    let active = live_active(pool, labeler_id, did).await?;
    let previous = match policy {
        Some(p) => previous_occurrences(pool, labeler_id, did, p).await?,
        None => 0,
    };
    let rec = recommend(&sev, previous, active, &st.panel.thresholds);
    let mut out = vec![format!(
        "{} (this takedown carries {} strikes).",
        rec.message, rec.strikes
    )];
    if let Some(h) = rec.crossed
        && !is_account(subject)
    {
        out.push(crossing_words(
            crossing_plan(pool, labeler_id, did, h).await?,
            h,
        ));
    }
    Ok(out)
}

/// A member able to take the account down (`takedowns`; the follow-ups are
/// its own).
pub fn may_follow(role: Grants) -> bool {
    role.has(Permission::Takedowns)
}

/// The UI service as an [`Emit`], for the signed-in member's grants.
pub struct UiEmitter<'a> {
    /// The service layer.
    pub svc: &'a dyn super::service::UiService,
    /// The member's grants (every follow-up passes its own checks).
    pub role: Grants,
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

/// The panel's strike inputs for a takedown or reversal: the policy
/// (required on a takedown when the list is non-empty), the severity (which
/// fills the strike count from the recommendation), the strike expiry from
/// the database clock and `modTool.meta.strikeExpiryDays`; a record
/// reversal's strikes from its takedown. Returns what to do after.
///
/// # Errors
///
/// A database error; `Ok(Err(..))` is a refusal for the form.
// Only a takedown and its reversal carry strikes; every other type has no
// follow-up, so that arm is a wildcard by intent.
#[allow(clippy::wildcard_enum_match_arm)]
pub(crate) async fn prepare(
    st: &super::UiState,
    f: &super::actions::Fields,
    ev: &mut Event,
) -> Result<Result<Follow, &'static str>, crate::error::Error> {
    prepare_with(
        &st.pool,
        &st.service_did,
        &st.panel.thresholds,
        f.text("policy"),
        f.text("severity"),
        ev,
    )
    .await
}

/// The panel's `prepare` from its parts: the pool, the service DID, the suspension
/// thresholds, and the policy and severity level picked (the direct
/// moderation surface's, as the panel's form gives them).
///
/// # Errors
///
/// A database error; `Ok(Err(..))` is a refusal for the form.
// As `prepare`: only a takedown and its reversal carry strikes.
#[allow(clippy::wildcard_enum_match_arm)]
pub async fn prepare_with(
    pool: &sqlx::PgPool,
    service_did: &str,
    thresholds: &crate::model::strikes::Thresholds,
    policy: Option<String>,
    severity: Option<String>,
    ev: &mut Event,
) -> Result<Result<Follow, &'static str>, crate::error::Error> {
    // The event's labeler's settings and case space.
    let labeler = ev.labeler_id;
    match ev.kind {
        EventType::Takedown => {
            let mut c = pool.acquire().await?;
            let list = crate::model::settings::policy_list(&mut c, labeler, service_did).await?;
            if !list.is_empty() && policy.is_none() {
                return Ok(Err("Pick a policy for the takedown."));
            }
            if let Some(p) = &policy {
                ev.policies = vec![p.clone()];
            }
            let Some(sev_name) = severity else {
                return Ok(Ok(Follow::Nothing));
            };
            let levels =
                crate::model::settings::severity_levels(&mut c, labeler, service_did).await?;
            let Some(sev) = levels.get(&sev_name).map(Severity::of) else {
                return Ok(Err("Unknown severity level."));
            };
            ev.severity_level = Some(sev_name);
            let did = ev.subject.did().to_owned();
            let active = live_active(pool, labeler, &did).await?;
            let previous = match &policy {
                Some(p) => previous_occurrences(pool, labeler, &did, p).await?,
                None => 0,
            };
            let rec = recommend(&sev, previous, active, thresholds);
            ev.strike_count = i32::try_from(rec.strikes).ok();
            if rec.strikes != 0
                && let Some(days) = sev.expiry_days.filter(|d| *d > 0)
            {
                let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                    .fetch_one(pool)
                    .await?;
                ev.strike_expires_at = Some(crate::model::settings::strike_expiry(now, days));
                let tool = json!({"name": TOOL, "meta": {"strikeExpiryDays": days}});
                ev.mod_tool = mod_tool::parse(&tool).ok().map(|t| t.into_bytes());
            }
            Ok(Ok(match rec.crossed {
                Some(h) if !is_account(&ev.subject) => Follow::Crossed(h),
                _ => Follow::Nothing,
            }))
        }
        // A record's or an account's manual reversal takes its takedown's
        // still-active strikes off. Only a record's brings a tier
        // reduction: an account reversal restores the account itself.
        EventType::ReverseTakedown => {
            let Some((n, exp)) = reversal_strikes(pool, labeler, &ev.subject).await? else {
                return Ok(Ok(Follow::Nothing));
            };
            let before = live_active(pool, labeler, ev.subject.did()).await?;
            ev.strike_count = Some(n);
            ev.strike_expires_at = exp;
            if is_account(&ev.subject) {
                return Ok(Ok(Follow::Nothing));
            }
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
    follow_up_with(&st.pool, &st.panel.thresholds, e, ev, follow).await
}

/// [`follow_up`] from its parts: the pool and the suspension thresholds.
///
/// # Errors
///
/// A database error.
pub async fn follow_up_with<E: Emit>(
    pool: &sqlx::PgPool,
    thresholds: &crate::model::strikes::Thresholds,
    e: &E,
    ev: &Event,
    follow: Follow,
) -> Result<Steps, sqlx::Error> {
    match follow {
        Follow::Nothing => Ok(Steps::default()),
        Follow::Crossed(h) => after_record_takedown(pool, e, ev, h).await,
        Follow::Reduced { before, removed } => {
            after_record_reversal(pool, e, ev, before, removed, thresholds).await
        }
    }
}

/// The Reverse takedown drawer's "also cancel the scheduled takedowns"
/// checkbox.
pub const CANCEL_SCHEDULED: &str = "cancel_scheduled";
/// The comment on the cancel a reversal brings.
pub const CANCEL_WITH_REVERSAL: &str = "Cancelled with a takedown reversal";

/// How many pending scheduled takedowns labeler `labeler_id` holds on
/// `did` (the Reverse takedown drawer's count).
///
/// # Errors
///
/// A database error.
pub async fn pending_scheduled(
    pool: &PgPool,
    labeler_id: i64,
    did: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM scheduled_action
         WHERE labeler_id = $1 AND did = $2 AND status = 'pending' AND action = $3",
    )
    .bind(labeler_id)
    .bind(did)
    .bind(crate::model::scheduled::ACTION_TAKEDOWN)
    .fetch_one(pool)
    .await
}

/// After a written account reversal whose form ticked [`CANCEL_SCHEDULED`]:
/// the account's pending scheduled actions cancelled through
/// `cancelScheduledActions`' own path ([`crate::model::scheduled::cancel`],
/// its events and tag removal by the member), for a member holding its
/// permission (`scheduled`). A refusal or failure is added to `steps`.
pub(crate) async fn cancel_scheduled_with(
    pool: &PgPool,
    role: Grants,
    by: &str,
    f: &super::actions::Fields,
    ev: &Event,
    steps: &mut Steps,
) {
    if ev.kind != EventType::ReverseTakedown || !is_account(&ev.subject) || !f.on(CANCEL_SCHEDULED)
    {
        return;
    }
    if !role.has(Permission::Scheduled) {
        steps.say(
            "Cancelling the scheduled takedowns was refused: only a moderator or admin can cancel a scheduled action.",
        );
        steps.failed = true;
        return;
    }
    let did = ev.subject.did().to_owned();
    let out = crate::model::scheduled::cancel(
        pool,
        ev.labeler_id,
        by,
        std::slice::from_ref(&did),
        Some(CANCEL_WITH_REVERSAL),
    )
    .await;
    let out = match out {
        Ok(out) => out,
        Err(e) => {
            steps.say(format!(
                "Cancelling the scheduled takedowns failed: {}",
                e.body().message.as_deref().unwrap_or_default()
            ));
            steps.failed = true;
            return;
        }
    };
    tracing::info!(event = "ui_reversal_cancel_scheduled", by, did = %did, cancelled = out.succeeded.len());
    for x in &out.failed {
        steps.say(format!(
            "Cancelling the scheduled takedowns failed: {}",
            x.error
        ));
        steps.failed = true;
    }
}

/// The strike preview partial: the form says so before submit.
pub const PREVIEW_PATH: &str = "/ui/subject/strike-preview";
/// The refused account takedown's retry: it offers the takedown again.
pub const RETRY_PATH: &str = "/ui/subject/strike-retry";

/// The strike preview's query: the subject and the takedown form's pickers.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct PreviewQuery {
    /// The DID or at-URI.
    pub subject: String,
    /// The policy picked.
    pub policy: String,
    /// The severity picked.
    pub severity: String,
}

#[derive(askama::Template)]
#[template(
    source = "{% for l in lines %}<p class=\"strike-preview\">{{ l }}</p>{% endfor %}",
    ext = "html"
)]
struct PreviewTemplate<'a> {
    lines: &'a [String],
}

/// `GET /ui/subject/strike-preview`: what a takedown at the picked policy
/// and severity will do ([`takedown_preview`]), asked by the takedown form
/// as the pickers change (htmx, no inline script). Reads only.
pub async fn preview(
    axum::extract::State(st): axum::extract::State<super::UiState>,
    headers: axum::http::HeaderMap,
    axum::extract::Query(q): axum::extract::Query<PreviewQuery>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let s = match super::signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(subject) = super::subject::parse_subject(&q.subject) else {
        return super::no_store(super::page(
            axum::http::StatusCode::BAD_REQUEST,
            "refused",
            "Not a DID or a record at-URI.",
        ));
    };
    let some = |s: &str| Some(s.trim()).filter(|s| !s.is_empty()).map(str::to_owned);
    let (policy, severity) = (some(&q.policy), some(&q.severity));
    match takedown_preview(
        &st,
        s.labeler_id,
        &subject,
        policy.as_deref(),
        severity.as_deref(),
    )
    .await
    {
        Ok(lines) => super::no_store(super::render(
            axum::http::StatusCode::OK,
            &PreviewTemplate { lines: &lines },
        )),
        Err(e) => crate::error::Error::from(e).into_response(),
    }
}

/// A refused account takedown as the retry form carries it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetryForm {
    /// The DID.
    pub subject: String,
    /// `durationInHours`, empty for permanent.
    pub duration: String,
    /// The comment.
    pub comment: String,
    /// The policies.
    pub policies: Vec<String>,
    /// The severity level.
    pub severity: String,
    /// The `suspensionStart` marker, or empty.
    pub suspension_start: String,
}

impl RetryForm {
    /// The form for the refused account takedown `ev`.
    pub(crate) fn of(ev: &Event) -> Self {
        Self {
            subject: ev.subject.did().to_owned(),
            duration: ev
                .duration_in_hours
                .map(|h| h.to_string())
                .unwrap_or_default(),
            comment: ev.comment.clone().unwrap_or_default(),
            policies: ev.policies.clone(),
            severity: ev.severity_level.clone().unwrap_or_default(),
            suspension_start: ev
                .mod_tool
                .as_deref()
                .and_then(mod_tool::decode)
                .and_then(|t| {
                    t.pointer("/meta/suspensionStart")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .unwrap_or_default(),
        }
    }
}

#[derive(askama::Template)]
#[template(path = "strike_steps.html")]
struct StepsTemplate<'a> {
    head: &'a str,
    failed: bool,
    lines: &'a [String],
    retry: Option<RetryForm>,
    retry_path: &'a str,
    csrf: &'a str,
    back: &'a str,
    /// `back` is a case flow's next case ([`super::registry::is_work`]): the
    /// link says "Continue to the next case".
    next: bool,
}

/// The page after a panel event with account follow-ups: what each step
/// did and, when an account takedown was refused, the form that sends it
/// again. Its link goes to `back`: the screen the action came from, or a
/// case flow's next case.
pub(crate) fn steps_page(
    event_id: i64,
    steps: &Steps,
    csrf: &str,
    back: &str,
) -> axum::response::Response {
    let head = format!("Event {event_id} written.");
    super::no_store(super::render(
        axum::http::StatusCode::OK,
        &StepsTemplate {
            head: &head,
            failed: steps.failed,
            lines: &steps.lines,
            retry: steps.retry.as_ref().map(RetryForm::of),
            retry_path: RETRY_PATH,
            csrf,
            back,
            next: super::registry::is_work(back),
        },
    ))
}

/// `POST /ui/subject/strike-retry` (CSRF): the refused account takedown
/// sent again as prepared, its `suspensionStart` marker included, through
/// the service layer with every check of its own.
pub async fn retry(
    axum::extract::State(st): axum::extract::State<super::UiState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::http::StatusCode;
    let s = match super::signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = super::csrf_refusal(&s, &headers, super::csrf_field(&body).as_deref()) {
        return r;
    }
    let f = super::actions::Fields::parse(&body);
    let refused = |m: &str| super::no_store(super::page(StatusCode::BAD_REQUEST, "refused", m));
    let Some(subject) = super::subject::parse_subject(f.get("subject")).filter(is_account) else {
        return refused("Not a DID.");
    };
    let hours = match f.text("duration") {
        None => Hours::Infinite,
        Some(d) => match d.parse::<u32>() {
            Ok(h) if h > 0 => Hours::Finite(h),
            _ => return refused("The duration must be a whole number of hours."),
        },
    };
    let mut ev = account_takedown(subject.did(), &s.did, f.text("comment"), hours);
    ev.labeler_id = s.labeler_id;
    ev.policies = f.all("policy");
    ev.severity_level = f.text("severity");
    if let Some(start) = f.text("suspension_start") {
        let Ok(start) = DateTime::parse_from_rfc3339(&start) else {
            return refused("Not a suspension start.");
        };
        ev.mod_tool = marker(start.with_timezone(&Utc));
    }
    let Some(svc) = &st.service else {
        return super::no_store(super::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "refused",
            "Events cannot be written here.",
        ));
    };
    match svc.emit(s.role, ev, Vec::new()).await {
        Ok(id) => {
            tracing::info!(event = "ui_strike_retry", id, by = %s.did);
            let mut q = url::form_urlencoded::Serializer::new(String::new());
            q.append_pair("subject", subject.did());
            super::no_store(super::see_other(&format!("/ui/subject?{}", q.finish())))
        }
        Err(e) => {
            let b = e.body();
            let msg = format!(
                "{}: {}",
                b.error,
                b.message.as_deref().unwrap_or(b.error.as_ref())
            );
            super::no_store(super::page(e.status(), "refused", &msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_remainder_rounds_up_to_whole_hours() {
        let s = DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let at = |h: f64| s + TimeDelta::milliseconds((h * 3_600_000.0) as i64);
        assert_eq!(remainder(s, 24, at(10.5)), Some(14));
        assert_eq!(remainder(s, 24, at(23.99)), Some(1));
        assert_eq!(remainder(s, 24, at(24.0)), None);
        assert_eq!(remainder(s, 24, at(30.0)), None);
        assert_eq!(remainder(s, 3, at(0.0)), Some(3));
    }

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
        // A negative active total (Ozone's unclamped sum) is below
        // every threshold, and the new total is the sum the server stores.
        assert_eq!(th.tier_at(-1), None);
        let r = recommend(&sev, 1, -1, &th);
        assert_eq!((r.strikes, r.crossed), (1, None));
        assert!(r.message.starts_with("0 total strikes"), "{}", r.message);
        let three = Severity {
            strike_count: Some(4),
            ..Severity::default()
        };
        let r = recommend(&three, 1, -1, &th);
        assert_eq!(r.crossed, Some(Hours::Finite(24)), "-1 + 4 = 3 crosses 3");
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
