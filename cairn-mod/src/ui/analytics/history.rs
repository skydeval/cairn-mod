//! `GET /ui/analytics/history`: one member's work, newest first, for a holder
//! of `stats.moderators` (`403` for anyone else), as
//! `tools.ozone.report.queryModeratorActivity` lists it: the moderation
//! events the member made and what they did to reports, automated ones left
//! out, on the selected labeler and its Umbrae layer.
//!
//! - **Range.** `period`: the current 8-hour UTC block (the default), or the
//!   overview's periods; or `start` with `end`, or with `duration` and `unit`
//!   (`minutes`, `hours`, `days`), which set the end. At most 100 days. Times
//!   are UTC, the end not included.
//! - **Types.** `types`, repeated: the member's report activities and event
//!   types to list, all of them when none is given.
//! - **Summary.** The member's daily figures over the range's whole UTC days,
//!   whatever the types.
//!
//! It shows what a member did, never what a post says, and nothing of which
//! posts a member opened.

use askama::Template;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, TimeDelta, Utc};

use super::{
    Card, Link, MAX_DETAIL_DAYS, Period, count, duration, percent, span, summarize, window,
};
use crate::auth::privacy::Privacy;
use crate::auth::roles::Permission;
use crate::error::Error;
use crate::model::queues::QueueAccess;
use crate::model::reports::ActivityType;
use crate::stats::groups::Group;
use crate::ui::case::story::action_name;
use crate::ui::openings::Choice;
use crate::ui::report::{ActivityLine, activity_line};
use crate::ui::screens::{EventLine, event_line};
use crate::ui::status::StatusView;
use crate::ui::{UiState, nav, no_store, page, render, signed_in};
use crate::xrpc::moderation::{EVENT_TYPES, Params};
use crate::xrpc::report::moderator_activity::{self, Item};

/// The screen.
pub const HISTORY_PATH: &str = "/ui/analytics/history";
/// The page sizes, the first one the default.
pub const SIZES: [i64; 4] = [25, 50, 75, 100];
/// A time block's hours.
const BLOCK_HOURS: i64 = 8;

/// A report activity's name.
fn activity_name(t: ActivityType) -> &'static str {
    match t {
        ActivityType::Queue => "Moved to a queue",
        ActivityType::Assignment => "Claimed",
        ActivityType::Unassignment => "Released",
        ActivityType::Escalation => "Escalated",
        ActivityType::Close => "Closed",
        ActivityType::Reopen => "Reopened",
        ActivityType::Note => "Note",
    }
}

/// A range of times, the end not included.
type Range = (DateTime<Utc>, DateTime<Utc>);

/// The UTC block of [`BLOCK_HOURS`] that holds `now`.
fn block(now: DateTime<Utc>) -> Range {
    let hours = i64::from(chrono::Timelike::hour(&now)) / BLOCK_HOURS * BLOCK_HOURS;
    let start = now.date_naive().and_time(NaiveTime::MIN).and_utc() + TimeDelta::hours(hours);
    (start, start + TimeDelta::hours(BLOCK_HOURS))
}

fn days(p: Period, today: NaiveDate) -> Range {
    let w = window(p, today);
    let at = |d: NaiveDate| d.and_time(NaiveTime::MIN).and_utc();
    (at(w.start), at(w.end) + TimeDelta::days(1))
}

/// A `datetime-local` field's value, read as UTC.
fn moment(v: &str) -> Option<DateTime<Utc>> {
    let v = v.trim().trim_end_matches('Z');
    span::day(v.get(..10)?)?;
    ["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S%.f"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(v, f).ok())
        .map(|t| t.and_utc())
}

/// The same back, to the millisecond.
fn field(t: DateTime<Utc>) -> String {
    let short = t.timestamp_millis() % 60_000 == 0;
    t.format(if short {
        "%Y-%m-%dT%H:%M"
    } else {
        "%Y-%m-%dT%H:%M:%S%.3f"
    })
    .to_string()
}

/// `n` `unit`s: a positive number, whole for days.
fn length(n: &str, unit: &str) -> Option<TimeDelta> {
    let n: f64 = n.trim().parse().ok()?;
    let ms = match unit {
        "minutes" => 60_000.0,
        "hours" => 3_600_000.0,
        "days" if n.fract() == 0.0 => 86_400_000.0,
        _ => return None,
    };
    let max = MAX_DETAIL_DAYS as f64 * 86_400_000.0;
    // Past the longest range by any amount is refused with the range's words.
    #[allow(clippy::cast_possible_truncation)]
    let ms = (n.is_finite() && n > 0.0).then(|| (n * ms).round().min(max + 1.0) as i64)?;
    (ms > 0).then(|| TimeDelta::milliseconds(ms))
}

/// What a request asks for.
#[derive(Debug)]
struct Asked {
    member: String,
    /// The preset's name (`block`, `today`, …), or `custom`.
    period: &'static str,
    range: Range,
    types: Vec<String>,
    limit: i64,
    cursor: Option<String>,
}

impl Asked {
    fn read(p: &Params, now: DateTime<Utc>) -> Result<Self, String> {
        let one = |k: &str| p.one(k).unwrap_or_default().trim();
        let member = one("member").to_owned();
        if !member.is_empty() && !crate::xrpc::report::stats::is_did(&member) {
            return Err("The member is a DID.".to_owned());
        }
        let own = ["start", "end", "duration"]
            .iter()
            .any(|k| !one(k).is_empty());
        let (period, range) = match one("period") {
            "" | "block" if !own => ("block", block(now)),
            "" | "custom" => ("custom", Self::custom(&one)?),
            name => {
                let p = Period::ALL
                    .into_iter()
                    .find(|p| p.as_str() == name && !own)
                    .ok_or("Choose a period, or a start and an end.")?;
                (p.as_str(), days(p, now.date_naive()))
            }
        };
        let types = p.all("types");
        if let Some(t) = types
            .iter()
            .find(|t| ActivityType::from_stored(t).is_none() && !EVENT_TYPES.contains(&t.as_str()))
        {
            return Err(format!("{t:?} is not an activity type."));
        }
        let limit = match one("limit") {
            "" => SIZES[0],
            v => SIZES
                .into_iter()
                .find(|s| s.to_string() == v)
                .ok_or("A page holds 25, 50, 75 or 100 entries.")?,
        };
        Ok(Self {
            member,
            period,
            range,
            types,
            limit,
            cursor: p.one("cursor").map(str::to_owned),
        })
    }

    fn custom<'a>(one: &impl Fn(&str) -> &'a str) -> Result<Range, String> {
        let start = moment(one("start")).ok_or("Write the start as a date and a time, in UTC.")?;
        let end = match one("duration") {
            "" => moment(one("end")).ok_or("Give an end, or how long the range lasts.")?,
            n => length(n, one("unit"))
                .and_then(|l| start.checked_add_signed(l))
                .ok_or("A length is a positive number, and a whole number for days.")?,
        };
        if start >= end || end - start > TimeDelta::days(MAX_DETAIL_DAYS) {
            return Err(format!(
                "The end must be after the start, and at most {MAX_DETAIL_DAYS} days after it."
            ));
        }
        Ok((start, end))
    }

    /// The first and last UTC day the range touches.
    fn days(&self) -> (NaiveDate, NaiveDate) {
        let (start, end) = self.range;
        let last = end - TimeDelta::milliseconds(1);
        (start.date_naive(), last.date_naive())
    }

    /// The screen's address for `period`, this member, types and page size.
    fn link(&self, period: &str) -> String {
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        q.append_pair("member", &self.member);
        q.append_pair("period", period);
        if period == "custom" {
            q.append_pair("start", &field(self.range.0));
            q.append_pair("end", &field(self.range.1));
        }
        for t in &self.types {
            q.append_pair("types", t);
        }
        q.append_pair("limit", &self.limit.to_string());
        format!("{HISTORY_PATH}?{}", q.finish())
    }
}

/// One type's checkbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeBox {
    /// The stored type.
    pub value: &'static str,
    /// Its name.
    pub name: &'static str,
    /// Chosen.
    pub on: bool,
}

/// What one entry is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// A moderation event.
    Event(Box<EventLine>),
    /// A report activity, a closure's outcome (else empty), and the action
    /// it names.
    Activity(Box<ActivityLine>, &'static str, Option<i64>),
}

/// One entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// When, as a machine reads it.
    pub at: String,
    /// When, shown.
    pub shown: String,
    /// The action's name.
    pub title: String,
    /// The report's or the subject's screen.
    pub href: String,
    /// "Report #12", or the subject.
    pub about: String,
    /// What a schedule of theirs did when it ran.
    pub scheduled: bool,
    /// The rest.
    pub what: What,
}

fn entry(item: &Item, privacy: Privacy) -> Entry {
    let shown = |t: DateTime<Utc>| t.format("%Y-%m-%d %H:%M UTC").to_string();
    match item {
        Item::Event(e, subject) => {
            let line = event_line(e, privacy);
            Entry {
                at: line.at.clone(),
                shown: shown(e.created_at),
                title: line.name.clone(),
                href: nav::subject_link(&e.key.view_subject(&e.meta)),
                about: subject.clone(),
                scheduled: false,
                what: What::Event(Box::new(line)),
            }
        }
        Item::Activity(a, _) => {
            let line = activity_line(a);
            let kind = ActivityType::from_stored(&a.activity_type);
            let action = item.action();
            let outcome = if kind != Some(ActivityType::Close) {
                ""
            } else if action.is_some() {
                "Linked to an action"
            } else if a
                .meta
                .as_ref()
                .is_some_and(|m| m["resolution"] == "noAction")
            {
                "No action"
            } else {
                "Outcome not recorded"
            };
            Entry {
                at: line.at.clone(),
                shown: shown(a.created_at),
                title: kind.map_or_else(|| a.activity_type.clone(), |k| activity_name(k).into()),
                href: format!("/ui/reports/{}", a.report_id),
                about: format!("Report #{}", a.report_id),
                scheduled: false,
                what: What::Activity(Box::new(line), outcome, action),
            }
        }
    }
}

/// The page's entries, those a schedule wrote marked.
async fn entries(
    pool: &sqlx::PgPool,
    rows: &[Item],
    privacy: Privacy,
) -> Result<Vec<Entry>, sqlx::Error> {
    let ids: Vec<i64> = rows
        .iter()
        .filter_map(|i| match i {
            Item::Event(e, _) => Some(e.id),
            Item::Activity(..) => None,
        })
        .collect();
    let fired: Vec<i64> = sqlx::query_scalar(&format!(
        "SELECT e.id FROM moderation_event e WHERE e.id = ANY($1) AND {}",
        crate::model::scheduled::fired_sql("e")
    ))
    .bind(&ids)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|i| Entry {
            scheduled: matches!(i, Item::Event(e, _) if fired.contains(&e.id)),
            ..entry(i, privacy)
        })
        .collect())
}

/// A member's summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totals {
    /// The cards.
    pub cards: Vec<Card>,
    /// The first and last day.
    pub days: String,
    /// "Figures for 3 of 7 days.", or empty when every day has its own.
    pub partial: String,
}

/// The screen.
#[derive(Template)]
#[template(path = "analytics_history.html")]
pub struct HistoryTemplate<'a> {
    /// The header.
    pub status: &'a StatusView,
    /// The signed-in member.
    pub did: &'a str,
    /// Its role.
    pub role: &'a str,
    /// The CSRF token (sign-out).
    pub csrf: &'a str,
    /// The member shown, or empty.
    pub member: &'a str,
    /// The members to choose from.
    pub members: Vec<Choice>,
    /// The preset links.
    pub periods: Vec<Link>,
    /// The start, as its field holds it.
    pub start: String,
    /// The end.
    pub end: String,
    /// The report activities' boxes, then the events'.
    pub types: [Vec<TypeBox>; 2],
    /// How many are chosen.
    pub chosen: usize,
    /// The page sizes.
    pub sizes: Vec<(i64, bool)>,
    /// The summary, with a member chosen.
    pub totals: Option<Totals>,
    /// The labeler has an Umbrae layer, whose reports the summary leaves out.
    pub umbrae: bool,
    /// The page.
    pub entries: Vec<Entry>,
    /// The first page, when this is a later one, or empty.
    pub newest: String,
    /// The next page, or empty.
    pub older: String,
}

fn bad(why: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "analytics", why))
}

/// The screen (module docs).
pub async fn history(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !s.role.has(Permission::StatsModerators) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "analytics",
            "A member's history is for admins.",
        ));
    }
    let now = match crate::xrpc::compat::db_now(&st.pool).await {
        Ok(t) => t,
        Err(e) => return Error::from(e).into_response(),
    };
    let f = match Asked::read(&Params::parse(q.as_deref()), now) {
        Ok(f) => f,
        Err(why) => return bad(&why),
    };
    match show(&st, &s, &f, now).await {
        Ok(r) => r,
        // A cursor cairn did not write.
        Err(Error::Xrpc(e)) if e.status() == StatusCode::BAD_REQUEST => {
            bad(e.body().message.as_deref().unwrap_or("bad request"))
        }
        Err(e) => e.into_response(),
    }
}

async fn show(
    st: &UiState,
    s: &crate::ui::session::Session,
    f: &Asked,
    now: DateTime<Utc>,
) -> Result<Response, Error> {
    let mut members: Vec<Choice> = crate::xrpc::team::all_members(&st.pool, s.labeler_id)
        .await?
        .into_iter()
        .filter(|m| m.did != st.service_did)
        .map(|m| Choice {
            selected: m.did == f.member,
            words: if m.disabled {
                format!("{} (not active)", m.did)
            } else {
                m.did.clone()
            },
            value: m.did,
        })
        .collect();
    if !f.member.is_empty() && !members.iter().any(|m| m.selected) {
        members.push(Choice {
            value: f.member.clone(),
            words: format!("{} (not on the team)", f.member),
            selected: true,
        });
    }
    let labelers: Vec<i64> = std::iter::once(s.labeler_id).chain(s.umbrae).collect();
    let access = QueueAccess::for_caller(&st.pool, &s.did, s.role).await?;
    let (found, totals) = if f.member.is_empty() {
        (moderator_activity::Page::default(), None)
    } else {
        let found = moderator_activity::read(
            &st.pool,
            &moderator_activity::Ask {
                labelers: &labelers,
                hidden: access.hidden(),
                moderator: &f.member,
                after: f.range.0,
                before: f.range.1,
                types: &f.types,
                cursor: f.cursor.as_deref(),
                limit: f.limit,
            },
        )
        .await?;
        (found, Some(totals(st, s.labeler_id, f, now).await?))
    };
    let privacy = Privacy::of(Some(s.role));
    let on = |t: &str| f.types.iter().any(|x| x == t);
    let status = StatusView::gather(&st.pool, &st.status).await?;
    Ok(no_store(render(
        StatusCode::OK,
        &HistoryTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            member: &f.member,
            members,
            periods: std::iter::once(("block", "This 8-hour block"))
                .chain(Period::ALL.map(|p| (p.as_str(), p.name())))
                .map(|(v, name)| Link {
                    name,
                    href: f.link(v),
                    current: f.period == v,
                })
                .collect(),
            start: field(f.range.0),
            end: field(f.range.1),
            types: [
                ActivityType::ALL
                    .map(|t| TypeBox {
                        value: t.as_str(),
                        name: activity_name(t),
                        on: on(t.as_str()),
                    })
                    .to_vec(),
                EVENT_TYPES
                    .map(|t| TypeBox {
                        value: t,
                        name: action_name(t),
                        on: on(t),
                    })
                    .to_vec(),
            ],
            chosen: f.types.len(),
            sizes: SIZES.map(|n| (n, n == f.limit)).to_vec(),
            totals,
            umbrae: s.umbrae.is_some(),
            entries: entries(&st.pool, &found.rows, privacy).await?,
            newest: f
                .cursor
                .as_ref()
                .map_or_else(String::new, |_| f.link("custom")),
            // The range as it is now: a block or a day may end before the
            // link is followed.
            older: found
                .cursor
                .map_or_else(String::new, |c| format!("{}&cursor={c}", f.link("custom"))),
        },
    )))
}

async fn totals(
    st: &UiState,
    labeler_id: i64,
    f: &Asked,
    now: DateTime<Utc>,
) -> Result<Totals, Error> {
    let (first, last) = f.days();
    let group = Group {
        moderator_did: Some(f.member.clone()),
        ..Group::aggregate()
    };
    let rows = crate::stats::read::range(&st.pool, labeler_id, &[group.key()], first, last).await?;
    let t = summarize(&rows.iter().collect::<Vec<_>>(), None);
    let card = |label, value| Card { label, value };
    let wanted = ((last.min(now.date_naive()) - first).num_days() + 1).max(0);
    Ok(Totals {
        cards: vec![
            card("Assigned reports closed", count(t.closed)),
            card("Actioned", count(t.actioned)),
            card("Action rate", percent(t.action_rate)),
            card("Escalated", count(t.escalated)),
            card("Avg handling time", duration(t.avg_handling)),
            card("Closure target met", percent(t.met_rate)),
        ],
        days: if first == last {
            first.to_string()
        } else {
            format!("{first} to {last}")
        },
        partial: if i64::try_from(t.days).unwrap_or(i64::MAX) < wanted {
            format!("Figures for {} of {wanted} days.", t.days)
        } else {
            String::new()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(q: &str) -> Result<(&'static str, String), String> {
        let now = moment("2026-05-20T17:45").unwrap();
        Asked::read(&Params::parse(Some(q)), now).map(|a| {
            (
                a.period,
                format!("{} {}", field(a.range.0), field(a.range.1)),
            )
        })
    }

    #[test]
    fn a_range_is_a_preset_two_times_or_a_length() {
        let ok = |q: &str| read(q).unwrap();
        assert_eq!(
            ok(""),
            ("block", "2026-05-20T16:00 2026-05-21T00:00".into())
        );
        assert_eq!(
            ok("period=7d"),
            ("7d", "2026-05-14T00:00 2026-05-21T00:00".into())
        );
        assert_eq!(
            ok("start=2026-05-01T09:30&end=2026-05-01T09:30:01.5"),
            ("custom", "2026-05-01T09:30 2026-05-01T09:30:01.500".into())
        );
        assert_eq!(
            ok("period=custom&start=2026-05-01T09:00&end=2020-01-01T00:00&duration=1.5&unit=hours")
                .1,
            "2026-05-01T09:00 2026-05-01T10:30",
            "a length sets the end"
        );
        for q in [
            "period=year",
            "period=7d&start=2026-05-01T09:00",
            "start=2026-05-01T09:00",
            "start=2026-05-01&end=2026-05-02",
            "start=2026-05-02T09:00&end=2026-05-02T09:00",
            "start=2026-01-01T00:00&end=2026-05-01T00:00",
            "start=2026-05-01T09:00&duration=1.5&unit=days",
            "start=2026-05-01T09:00&duration=-1&unit=hours",
            "start=2026-05-01T09:00&duration=1e300&unit=minutes",
            "start=2026-05-01T09:00&duration=NaN&unit=hours",
            "start=2026-05-01T09:00&duration=2&unit=weeks",
            "start=%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9&end=2026-05-02T09:00",
            "types=revealed",
            "limit=1000",
            "member=alice.example",
        ] {
            assert!(read(q).is_err(), "{q}");
        }
    }
}
