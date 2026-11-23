//! The automated strike email on the takedown form, as the stock UI's
//! (`useTakedownEmail.tsx`, ).
//!
//! **When.** `[ui] strike_email_template_id` names an existing template and
//! the account (the subject's, or a record's author) passes the composer's
//! receive check ([`super::compose::can_receive`]); otherwise the form says
//! the account cannot be emailed ([`CANT_EMAIL`]) or shows nothing. Only on
//! the Subject screen's takedown form (the report detail's shared form
//! offers none).
//!
//! **What.** Once a policy is picked, the form asks [`AUTOMATED_PATH`] for an
//! editable subject and content, built here from the policy list,
//! severity levels and strike recommendation. Like the stock UI, the
//! configured template's own text is not used. cairn's differences:
//! "the community guidelines" for the stock UI's Bluesky wording,
//! the service's name ([`super::actions::PanelConfig::service_name`],
//! `[ui] oauth_client_name`; the labeler record has no display
//! name) for the stock team name, "you can appeal in the app" for its
//! appeal address, the ban threshold `B` (the lowest `[strikes] suspension`
//! tier with `Infinity` hours) for its hard-coded 16, **no record quote**,
//! and the fixed placeholder map with `recordContent` empty
//! ([`super::email::AutomatedEmailValues`]) applied across the whole text,
//! operator-written policy and severity text included. Nothing read from a
//! record reaches the email.
//!
//! **After submit.** The panel's handler sends the takedown (and any
//! threshold account takedown); then the page shows the email
//! in its 10 s countdown ([`super::compose`], posting under `/ui/email/`),
//! as its own `modEventEmail` on the account with the takedown form's
//! comment and no strike fields. A refused follow-up stops the chain: the
//! page says so and offers the email in a composer to send alone. A failed
//! email never undoes the takedown.

#![deny(clippy::wildcard_enum_match_arm)]

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Datelike, TimeDelta, Utc};
use serde::Deserialize;
use serde_json::Value;
use sqlx::PgPool;

use super::email::AutomatedEmailValues;
use super::strikes::{self, Severity};
use super::{UiState, no_store, page, signed_in};
use crate::model::strikes::{Hours, Thresholds};
use crate::model::subject::{Subject, SubjectKind};

#[cfg(test)]
mod tests;

/// The composed email partial.
pub const AUTOMATED_PATH: &str = "/ui/email/automated";

/// The form's line when the account cannot be emailed (the stock UI's
/// `showCantEmailError`).
pub const CANT_EMAIL: &str = "This account's PDS is not listed as accepting email from this \
     service, so no automated email will be sent with this takedown.";

/// A policy's email texts (`tools.ozone.setting.policyList`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyConfig {
    /// The name.
    pub name: String,
    /// Its URL, or empty.
    pub url: String,
    /// `emailSummary`.
    pub summary: String,
    /// `emailBullets`.
    pub bullets: String,
    /// `emailExtraNotes`.
    pub extra_notes: String,
}

impl PolicyConfig {
    fn of(v: &Value) -> Self {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            name: s("name"),
            url: s("url"),
            summary: s("emailSummary"),
            bullets: s("emailBullets"),
            extra_notes: s("emailExtraNotes"),
        }
    }
}

/// A severity level's email texts and strike fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeverityConfig {
    /// `accountEmailSummary`.
    pub account_summary: String,
    /// `contentEmailSummary`.
    pub content_summary: String,
    /// The strike fields.
    pub strikes: Severity,
}

/// Everything the email is built from; none of it read from a record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Input {
    /// `account`, or the record's kind (`post`, `list`, …).
    pub subject_name: String,
    /// The account's handle, or empty.
    pub handle: String,
    /// The account will be permanently taken down.
    pub is_permanent: bool,
    /// The policy.
    pub policy: PolicyConfig,
    /// The severity, when one is picked.
    pub severity: Option<SeverityConfig>,
    /// The strikes this takedown carries.
    pub strikes: i64,
    /// The active strikes before it.
    pub previous: i64,
    /// The threshold crossed, with its suspension.
    pub crossed: Option<(u64, Hours)>,
    /// The next threshold above the total, with its suspension.
    pub next: Option<(u64, Hours)>,
    /// The ban threshold `B`, if a tier is `Infinity`.
    pub ban_at: Option<u64>,
    /// When a suspension that starts now ends (the database clock).
    pub now: DateTime<Utc>,
    /// The service's name.
    pub service_name: String,
}

/// The kind of record a collection holds, as the stock UI names it.
pub fn subject_name(subject: &Subject) -> String {
    match subject.kind() {
        SubjectKind::Account => "account".to_owned(),
        SubjectKind::Message { .. } => "message".to_owned(),
        SubjectKind::Convo { .. } => "conversation".to_owned(),
        SubjectKind::Hidden(_) => "hidden post".to_owned(),
        SubjectKind::Record(r) => match r.collection() {
            "app.bsky.feed.post" | "tools.kryphocron.feed.postPrivate" => "post",
            "app.bsky.graph.list" => "list",
            "app.bsky.feed.generator" => "feed",
            "app.bsky.graph.starterpack" => "starter pack",
            "app.bsky.actor.profile" => "profile",
            _ => "record",
        }
        .to_owned(),
    }
}

/// `n` days as the stock UI's `pluralize` writes it.
fn days(hours: u32) -> String {
    let d = f64::from(hours) / 24.0;
    let text = if (d - d.round()).abs() < f64::EPSILON {
        format!("{}", d.round())
    } else {
        let s = format!("{d:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    };
    if text == "1" {
        "1 day".to_owned()
    } else {
        format!("{text} days")
    }
}

/// `do MMM, yyyy` (`3rd Jan, 2026`).
fn end_date(t: DateTime<Utc>) -> String {
    let d = t.day();
    let suffix = match (d % 10, d % 100) {
        (1, n) if n != 11 => "st",
        (2, n) if n != 12 => "nd",
        (3, n) if n != 13 => "rd",
        _ => "th",
    };
    format!("{d}{suffix} {}, {}", t.format("%b"), t.year())
}

fn finite(h: Hours) -> Option<u32> {
    match h {
        Hours::Finite(h) => Some(h),
        Hours::Infinite => None,
    }
}

impl Input {
    fn total(&self) -> i64 {
        self.previous + self.strikes
    }

    fn first_sev1(&self) -> bool {
        self.severity.as_ref().is_some_and(|s| {
            s.strikes.strike_count.unwrap_or(0) != 0
                && s.strikes.on_occurrence.is_some_and(|n| n > 0)
                && self.strikes == 0
        })
    }

    fn suspension(&self) -> Option<u32> {
        self.crossed.and_then(|(_, h)| finite(h))
    }

    /// The placeholder map, every value from this input.
    pub fn values(&self) -> AutomatedEmailValues {
        let opt = |v: Option<String>| v.unwrap_or_default();
        AutomatedEmailValues {
            handle: self.handle.clone(),
            subject_name: self.subject_name.clone(),
            is_permanent: self.is_permanent.to_string(),
            strike_count: opt(self
                .severity
                .as_ref()
                .and_then(|s| s.strikes.strike_count)
                .map(|n| n.to_string())),
            total_strikes: self.total().to_string(),
            previous_strikes: self.previous.to_string(),
            threshold_crossed: opt(self.crossed.map(|(c, _)| c.to_string())),
            next_threshold: opt(self.next.map(|(c, _)| c.to_string())),
            next_threshold_suspension_duration: opt(self
                .next
                .and_then(|(_, h)| finite(h))
                .map(days)),
            suspension_duration: opt(self.suspension().map(days)),
            suspension_end_date: opt(self
                .suspension()
                .map(|h| end_date(self.now + TimeDelta::hours(i64::from(h))))),
            is_first_sev1_for_policy: self.first_sev1().to_string(),
        }
    }

    /// `compileTakedownSubject`, with cairn's wording.
    pub fn subject_line(&self) -> String {
        if self.first_sev1() {
            "Account Warning - Community Guidelines Violation".to_owned()
        } else if self.suspension().is_some() {
            "Account Suspended - Community Guidelines Violation".to_owned()
        } else {
            "Account Notice - Community Guidelines Violation".to_owned()
        }
    }

    fn strike_info(&self) -> String {
        let total = self.total();
        let sev = self.severity.as_ref();
        if let Some(b) = self.ban_at
            && total >= i64::try_from(b).unwrap_or(i64::MAX)
        {
            return format!(
                "Because you reached {b} strikes, your account has been permanently removed. \
                 You will no longer be able to access this account."
            );
        }
        if sev.is_some_and(|s| s.strikes.needs_takedown) || self.is_permanent {
            return "You will no longer be able to access this account.".to_owned();
        }
        if sev.and_then(|s| s.strikes.strike_count).unwrap_or(0) == 0 {
            return format!(
                "Your {} was removed, but no new strikes have been applied to your account.",
                self.subject_name
            );
        }
        if self.first_sev1() {
            return "This is a warning. Future similar violations will result in strikes \
                    against your account."
                .to_owned();
        }
        let mut out = if total != 0 {
            format!("You now have {total} total strikes.")
        } else {
            String::new()
        };
        let br = if out.is_empty() { "" } else { "\n\n" };
        let v = self.values();
        let suspension_copy = self.suspension().is_some();
        if let (Some((c, _)), true) = (self.crossed, suspension_copy) {
            out.push_str(&format!(
                "{br}Because you reached {c} strikes, your account has been suspended for {}. \
                 You will be able to access your account again on {}.",
                v.suspension_duration, v.suspension_end_date
            ));
        }
        let approaching = self.ban_at.is_some_and(|b| {
            let b = i64::try_from(b).unwrap_or(i64::MAX);
            total >= b - 4 && total < b
        });
        if approaching {
            out.push_str(&format!(
                "{br}⚠️ **Warning:** You are approaching permanent account removal. At {} \
                 strikes, your account will be permanently banned.",
                self.ban_at.unwrap_or_default()
            ));
        } else if let Some((n, Hours::Finite(_))) = self.next
            && !suspension_copy
        {
            out.push_str(&format!(
                "{br}Please note that at {n} strikes, your account will be suspended for {}.",
                v.next_threshold_suspension_duration
            ));
        }
        out
    }

    /// `compileTakedownEmail`, with cairn's differences (module docs),
    /// filled from [`Self::values`].
    pub fn content(&self) -> String {
        let account = self.subject_name == "account";
        let p = &self.policy;
        let link = if p.url.is_empty() {
            p.name.clone()
        } else {
            format!("[{}]({})", p.name, p.url)
        };
        let sev = self.severity.as_ref();
        let zero = sev.is_some_and(|s| s.strikes.strike_count == Some(0));
        let what = if account {
            format!("activity on your account @{}", self.handle)
        } else {
            format!("a {} on your account @{}", self.subject_name, self.handle)
        };
        let intro = if zero {
            format!(
                "Hi,\nWe've reviewed {what} and removed it. This removal relates to the \
                 community guidelines on {link}. {}",
                p.summary
            )
        } else {
            format!(
                "Hi,\nWe've reviewed {what} and found it violates the community guidelines on \
                 {link}. {}",
                p.summary
            )
        };
        let severity_text = sev.map(|s| {
            if account {
                s.account_summary.clone()
            } else {
                s.content_summary
                    .replace(" post ", &format!(" {} ", self.subject_name.to_lowercase()))
            }
        });
        let severity_text = severity_text.filter(|_| !zero && !self.first_sev1());
        let strike_paragraph = [severity_text.unwrap_or_default(), self.strike_info()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let bullets = if p.bullets.is_empty() {
            String::new()
        } else {
            format!("For example:\n {}", p.bullets)
        };
        let outro = format!(
            "If you believe this action was taken in error, you can appeal in the app. Please \
             include context about why you believe this decision was incorrect.\n\n{}",
            self.service_name
        );
        let text = [
            intro,
            bullets,
            strike_paragraph,
            p.extra_notes.clone(),
            outro,
        ]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
        self.values().fill(&text)
    }
}

/// The ban threshold `B`: the lowest tier with `Infinity` hours.
pub fn ban_threshold(t: &Thresholds) -> Option<u64> {
    t.tiers()
        .filter(|(_, h)| *h == Hours::Infinite)
        .map(|(c, _)| c)
        .min()
}

/// The lowest tier above `total`.
pub fn next_tier(t: &Thresholds, total: i64) -> Option<(u64, Hours)> {
    t.tiers()
        .filter(|(c, _)| i64::try_from(*c).is_ok_and(|c| c > total))
        .min_by_key(|(c, _)| *c)
}

/// Whether the automated email is offered for `did`: the configured
/// template exists and the account passes the receive check. `None` when no
/// template is configured or it names none (nothing shown); `Some(false)`
/// when the account cannot be emailed ([`CANT_EMAIL`]).
///
/// # Errors
///
/// A database error.
pub async fn offered(
    st_pool: &PgPool,
    cfg: &super::actions::PanelConfig,
    did: &str,
) -> Result<Option<bool>, sqlx::Error> {
    let Some(id) = cfg.strike_email_template_id else {
        return Ok(None);
    };
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM communication_template WHERE id = $1)")
            .bind(id)
            .fetch_one(st_pool)
            .await?;
    if !exists {
        return Ok(None);
    }
    let doc = crate::clients::did::load_stored(st_pool, did).await?;
    Ok(Some(super::compose::can_receive(
        doc.and_then(|d| d.pds_endpoint()).as_ref(),
        &cfg.email_pds_domains,
    )))
}

/// The input for a takedown of `subject` at `policy` and `severity`, with
/// `duration` the form's (hours; empty or 0 is permanent). `None`
/// with no policy, or one not in the list.
///
/// # Errors
///
/// A database error.
pub async fn input_for(
    st: &UiState,
    labeler_id: i64,
    subject: &Subject,
    policy: &str,
    severity: &str,
    duration: &str,
) -> Result<Option<Input>, sqlx::Error> {
    if policy.is_empty() {
        return Ok(None);
    }
    let mut c = st.pool.acquire().await?;
    let list = crate::model::settings::policy_list(&mut c, labeler_id, &st.service_did).await?;
    let Some(policy) = list
        .values()
        .map(PolicyConfig::of)
        .find(|p| p.name == policy)
    else {
        return Ok(None);
    };
    let levels =
        crate::model::settings::severity_levels(&mut c, labeler_id, &st.service_did).await?;
    drop(c);
    let severity = levels.get(severity).map(|v| SeverityConfig {
        account_summary: v
            .get("accountEmailSummary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        content_summary: v
            .get("contentEmailSummary")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        strikes: Severity::of(v),
    });
    let did = subject.did();
    let previous = strikes::live_active(&st.pool, labeler_id, did).await?;
    let occurrences =
        strikes::previous_occurrences(&st.pool, labeler_id, did, &policy.name).await?;
    let t = &st.panel.thresholds;
    let rec = severity
        .as_ref()
        .map(|s| strikes::recommend(&s.strikes, occurrences, previous, t));
    let n = rec.as_ref().map_or(0, |r| r.strikes);
    let total = previous + n;
    let crossed = rec
        .as_ref()
        .and_then(|r| r.crossed)
        .map(|h| (t.tier_at(total).map_or(0, |(c, _)| c), h));
    let account_permanent = matches!(subject.kind(), SubjectKind::Account)
        && duration.trim().parse::<i64>().map_or(true, |h| h == 0);
    let handle: String = sqlx::query_scalar::<_, Option<String>>(
        "SELECT handle FROM stored_did_document WHERE did = $1",
    )
    .bind(did)
    .fetch_optional(&st.pool)
    .await?
    .flatten()
    .unwrap_or_default();
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&st.pool)
        .await?;
    Ok(Some(Input {
        subject_name: subject_name(subject),
        handle,
        is_permanent: account_permanent
            || crossed.is_some_and(|(_, h)| h == Hours::Infinite)
            || severity.as_ref().is_some_and(|s| s.strikes.needs_takedown),
        policy,
        severity,
        strikes: n,
        previous,
        crossed,
        next: next_tier(t, total),
        ban_at: ban_threshold(t),
        now,
        service_name: st.panel.service_name.clone(),
    }))
}

/// The page after a takedown that carries the automated email.
#[derive(Template)]
#[template(path = "takedown_email.html")]
pub struct AfterTemplate<'a> {
    /// The header.
    pub status: &'a super::status::StatusView,
    /// The member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token.
    pub csrf: &'a str,
    /// "Event N written."
    pub head: &'a str,
    /// What each follow-up did.
    pub lines: &'a [String],
    /// A follow-up was refused (the email is not sent on its own).
    pub failed: bool,
    /// A refused account takedown to offer again.
    pub retry: Option<strikes::RetryForm>,
    /// The retry's form target.
    pub retry_path: &'a str,
    /// The email box: the countdown, or a composer to send it alone.
    pub email: &'a str,
    /// Back to the subject.
    pub back: &'a str,
}

/// The chain stopped before the automated email.
pub const CHAIN_STOPPED: &str = "A step after the takedown was refused, so the automated email \
     was not sent. You can send it alone below.";

/// After the panel's takedown `ev` (event `id`) and its follow-ups
/// `steps`: the page with the automated email from the form's fields `f`,
/// in its countdown, or, when a follow-up was refused, in a composer to
/// send alone. The email is on the account (a record takedown's author),
/// with the takedown's comment and no strike fields.
pub(crate) async fn after_takedown(
    st: &UiState,
    s: &super::session::Session,
    ev: &crate::model::events::Event,
    id: i64,
    steps: &strikes::Steps,
    f: &super::actions::Fields,
    back: &str,
) -> Response {
    use super::compose::{Draft, Mode, PendingTemplate, Picker, SENDING, composer};
    let draft = Draft {
        did: ev.subject.did().to_owned(),
        subject_line: f.get("auto_subject").to_owned(),
        content: f.get("auto_content").to_owned(),
        comment: ev.comment.clone().unwrap_or_default(),
        ..Draft::default()
    };
    let guard = super::email::needs_confirmation(&draft.content);
    let email = if steps.failed || guard {
        let pick = Picker {
            anyway: "on".to_owned(),
            ..Picker::default()
        };
        let msg = if steps.failed { CHAIN_STOPPED } else { "" };
        match composer(st, s, Mode::Auto, &draft, &pick, guard, msg).await {
            Ok(h) => h,
            Err(e) => return e.into_response(),
        }
    } else {
        match (PendingTemplate {
            mode: Mode::Auto.as_str(),
            csrf: &s.csrf,
            draft: &draft,
            sending: SENDING,
        })
        .render()
        {
            Ok(h) => h,
            Err(_) => return crate::error::XrpcError::internal().into_response(),
        }
    };
    let status = match super::status::StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return crate::error::Error::from(e).into_response(),
    };
    let head = format!("Event {id} written.");
    no_store(super::render(
        StatusCode::OK,
        &AfterTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            head: &head,
            lines: &steps.lines,
            failed: steps.failed,
            retry: steps.retry.as_ref().map(strikes::RetryForm::of),
            retry_path: strikes::RETRY_PATH,
            email: &email,
            back,
        },
    ))
}

/// The partial's query: the takedown form's fields.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AutomatedQuery {
    /// The DID or at-URI.
    pub subject: String,
    /// The policy picked.
    pub policy: String,
    /// The severity picked.
    pub severity: String,
    /// The duration picked.
    pub duration: String,
    /// The "or hours" input, which wins when filled.
    pub duration_custom: String,
}

/// The editable automated email, inside the takedown form.
#[derive(Template)]
#[template(path = "email_automated.html")]
pub struct AutomatedTemplate<'a> {
    /// The subject line.
    pub subject_line: &'a str,
    /// The markdown content.
    pub content: &'a str,
    /// [`super::compose::EMAIL_WARNING`].
    pub warning: &'a str,
}

/// `GET /ui/email/automated`: the composed email for the takedown form's
/// policy and severity, or nothing (no policy, or the email not offered).
/// Reads only.
pub async fn automated(
    State(st): State<UiState>,
    headers: HeaderMap,
    Query(q): Query<AutomatedQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !super::compose::may_email(s.role) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Only a moderator or admin can send email.",
        ));
    }
    let Some(subject) = super::subject::parse_subject(&q.subject) else {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Not a DID or a record at-URI.",
        ));
    };
    let r = async {
        if offered(&st.pool, &st.panel, subject.did()).await? != Some(true) {
            return Ok(None);
        }
        input_for(
            &st,
            s.labeler_id,
            &subject,
            q.policy.trim(),
            q.severity.trim(),
            super::actions::pick_duration(&q.duration, &q.duration_custom),
        )
        .await
    }
    .await;
    match r {
        Ok(None) => no_store((StatusCode::OK, axum::response::Html(String::new())).into_response()),
        Ok(Some(i)) => {
            let html = AutomatedTemplate {
                subject_line: &i.subject_line(),
                content: &i.content(),
                warning: super::compose::EMAIL_WARNING,
            }
            .render();
            match html {
                Ok(h) => no_store((StatusCode::OK, axum::response::Html(h)).into_response()),
                Err(_) => crate::error::XrpcError::internal().into_response(),
            }
        }
        Err(e) => crate::error::Error::from(e).into_response(),
    }
}
