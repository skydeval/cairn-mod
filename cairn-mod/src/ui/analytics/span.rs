//! The Analytics screens' date ranges: UTC days, both ends included.

use chrono::{Datelike, Days, Months, NaiveDate, TimeDelta};

use super::{Link, MAX_DETAIL_DAYS};

/// A `YYYY-MM-DD` date: a four-digit year, so never one at the calendar's
/// ends, where date arithmetic overflows.
pub(super) fn day(v: &str) -> Option<NaiveDate> {
    (v.len() == 10 && v.starts_with(|c: char| c.is_ascii_digit()))
        .then(|| NaiveDate::parse_from_str(v, "%Y-%m-%d").ok())
        .flatten()
}

/// The days a request asks for: `end` is today when empty and never later,
/// `start` 29 days before it when empty.
///
/// # Errors
///
/// What is wrong, for the member to read.
pub(super) fn asked(
    start: &str,
    end: &str,
    today: NaiveDate,
) -> Result<(NaiveDate, NaiveDate), String> {
    let read = |v: &str| match v.trim() {
        "" => Ok(None),
        v => day(v)
            .map(Some)
            .ok_or_else(|| format!("{v:?} is not a date. Write it as 2026-01-31.")),
    };
    let (start, end) = (read(start)?, read(end)?.unwrap_or(today).min(today));
    let start = start.unwrap_or(end - TimeDelta::days(29));
    if start > end || (end - start).num_days() + 1 > MAX_DETAIL_DAYS {
        return Err(format!(
            "A range is at most {MAX_DETAIL_DAYS} days, its start on or before its end and not \
             after today."
        ));
    }
    Ok((start, end))
}

/// A calendar span the detail steps by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// One day.
    Day,
    /// Monday to Sunday.
    Week,
    /// A calendar month.
    Month,
    /// A calendar quarter.
    Quarter,
}

impl Step {
    /// Every step, in the selector's order.
    pub const ALL: [Self; 4] = [Self::Day, Self::Week, Self::Month, Self::Quarter];

    /// The query value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::Quarter => "quarter",
        }
    }

    /// The link's text.
    pub fn name(self) -> &'static str {
        match self {
            Self::Day => "Day",
            Self::Week => "Week",
            Self::Month => "Month",
            Self::Quarter => "Quarter",
        }
    }

    /// The span that holds `d`, cut at `today`.
    pub fn around(self, d: NaiveDate, today: NaiveDate) -> (NaiveDate, NaiveDate) {
        let first = d.with_day(1).unwrap_or(d);
        let months = |start: NaiveDate, n: u32| (start, start + Months::new(n) - Days::new(1));
        let (start, end) = match self {
            Self::Day => (d, d),
            Self::Week => {
                let monday = d - Days::new(d.weekday().num_days_from_monday().into());
                (monday, monday + Days::new(6))
            }
            Self::Month => months(first, 1),
            Self::Quarter => months(first - Months::new(first.month0() % 3), 3),
        };
        (start, end.min(today))
    }

    /// The step `s` names, if `start` to `end` is one of its spans.
    pub(super) fn of(
        s: &str,
        (start, end): (NaiveDate, NaiveDate),
        today: NaiveDate,
    ) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|x| x.as_str() == s && x.around(end, today) == (start, end))
    }
}

/// The detail's range links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Steps {
    /// Day, Week, Month and Quarter, each around the range's last day.
    pub spans: Vec<Link>,
    /// The span before, of the same step or length.
    pub earlier: String,
    /// The span after, or empty when it would start after today.
    pub later: String,
}

/// The links around `range`, viewed as `step`; `base` is the page's address
/// up to its range.
pub(super) fn steps(
    base: &str,
    step: Option<Step>,
    range: (NaiveDate, NaiveDate),
    today: NaiveDate,
) -> Steps {
    let (start, end) = range;
    let link = |s: Option<Step>, (a, b): (NaiveDate, NaiveDate)| {
        let s = s.map_or_else(String::new, |s| format!("&step={}", s.as_str()));
        format!("{base}&start={a}&end={b}{s}")
    };
    let len = TimeDelta::days((end - start).num_days() + 1);
    let earlier = step.map_or((start - len, end - len), |s| {
        s.around(start - Days::new(1), today)
    });
    let later = step.map_or((start + len, (end + len).min(today)), |s| {
        s.around(end + Days::new(1), today)
    });
    Steps {
        spans: Step::ALL
            .into_iter()
            .map(|s| Link {
                name: s.name(),
                href: link(Some(s), s.around(end, today)),
                current: step == Some(s),
            })
            .collect(),
        earlier: link(step, earlier),
        later: if end < today {
            link(step, later)
        } else {
            String::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> NaiveDate {
        day(s).unwrap()
    }

    #[test]
    fn a_step_is_a_calendar_span_cut_at_today() {
        let today = d("2026-05-20"); // a Wednesday
        let at = |s: Step, on: &str| {
            let (a, b) = s.around(d(on), today);
            format!("{a} {b}")
        };
        assert_eq!(at(Step::Day, "2026-05-03"), "2026-05-03 2026-05-03");
        assert_eq!(at(Step::Week, "2026-05-03"), "2026-04-27 2026-05-03");
        assert_eq!(at(Step::Week, "2026-05-20"), "2026-05-18 2026-05-20");
        assert_eq!(at(Step::Month, "2024-02-29"), "2024-02-01 2024-02-29");
        assert_eq!(at(Step::Quarter, "2025-12-31"), "2025-10-01 2025-12-31");
        assert_eq!(at(Step::Quarter, "2026-05-20"), "2026-04-01 2026-05-20");
    }

    #[test]
    fn earlier_and_later_keep_the_step_or_the_length() {
        let today = d("2026-05-20");
        let r = |a: &str, b: &str| (d(a), d(b));
        let s = steps("x", Some(Step::Month), r("2026-04-01", "2026-04-30"), today);
        assert_eq!(s.earlier, "x&start=2026-03-01&end=2026-03-31&step=month");
        assert_eq!(s.later, "x&start=2026-05-01&end=2026-05-20&step=month");
        // A range of its own length, exactly.
        let s = steps("x", None, r("2026-05-05", "2026-05-14"), today);
        assert_eq!(s.earlier, "x&start=2026-04-25&end=2026-05-04");
        assert_eq!(s.later, "x&start=2026-05-15&end=2026-05-20");
        let s = steps("x", None, r("2026-05-05", "2026-05-20"), today);
        assert_eq!(s.later, "", "nothing after today");
        assert_eq!(
            Step::of("month", r("2026-04-02", "2026-04-30"), today),
            None
        );
    }

    #[test]
    fn a_range_is_checked() {
        let today = d("2026-05-20");
        let ok = |a: &str, b: &str| asked(a, b, today).map(|(a, b)| format!("{a} {b}"));
        assert_eq!(ok("", "").unwrap(), "2026-04-21 2026-05-20");
        assert_eq!(
            ok("2026-05-01", "2026-06-30").unwrap(),
            "2026-05-01 2026-05-20"
        );
        for (a, b) in [
            ("2026-05-02", "2026-05-01"),
            ("2026-05-21", ""),
            ("2026-01-01", "2026-05-01"),
            ("tomorrow", ""),
            ("", "-262143-01-01"),
        ] {
            assert!(ok(a, b).is_err(), "{a} {b}");
        }
    }
}
