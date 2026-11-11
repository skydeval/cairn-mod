//! `tools.ozone.safelink.queryRules` and `queryEvents` (,
//!; Q7), ported from .
//!
//! Rows are ordered by their internal id in the sort direction (default
//! `desc`); with a cursor, only rows strictly after it in that direction. The
//! cursor returned is the last row's id in decimal, **whenever the page is
//! non-empty**, as Ozone does (though the lexicons say "only present if
//! there are more results"), and none on an empty page: the link-service
//! consumer keeps its stored cursor on an empty page and polls again.
//! An empty-string cursor is no cursor.
//!
//! Filters, each skipped when absent, an empty array or an empty string
//! (Ozone tests them by truthiness): rules by `urls` (exact, any of),
//! `patternType`, `actions` (any of), `reason`, `source` (exact; an empty
//! string is a filter here, as Ozone tests `source !== undefined`) and
//! `createdBy`; events by `urls` and `patternType` only.
//!
//! Reads take no lock and see committed rows. [`RulesQuery::lexicon`] and
//! [`EventsQuery::lexicon`] are the lexicon checks the handler runs before the
//! role check; [`query_rules`] and [`query_events`] check the role (any team
//! member) and then the filter values.

#[cfg(test)]
mod tests;

use serde::Deserialize;
use sqlx::{PgPool, Postgres, QueryBuilder};

use super::write::{EVENT_COLUMNS, RULE_COLUMNS, lexicon_bounds};
use super::{
    Action, EventRow, Pattern, Reason, RuleRow, SortDirection, check_text, cursor, filter, limit,
};
use crate::auth::roles::{Grants, Permission, require};
use crate::error::{Error, XrpcError};

/// A `queryRules` body (`lex/safelink/queryRules.json:12-62`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RulesQuery {
    /// The previous page's cursor.
    #[serde(default)]
    pub cursor: Option<String>,
    /// 1–100, default 50.
    #[serde(default)]
    pub limit: Option<i64>,
    /// Exact URLs or domains, any of.
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    /// `domain` or `url`.
    #[serde(default)]
    pub pattern_type: Option<String>,
    /// Actions, any of.
    #[serde(default)]
    pub actions: Option<Vec<String>>,
    /// A reason.
    #[serde(default)]
    pub reason: Option<String>,
    /// An exact source.
    #[serde(default)]
    pub source: Option<String>,
    /// The rule's author.
    #[serde(default)]
    pub created_by: Option<String>,
    /// `asc` or `desc`.
    #[serde(default)]
    pub sort_direction: Option<String>,
}

/// A `queryEvents` body (`lex/safelink/queryEvents.json:12-41`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EventsQuery {
    /// The previous page's cursor.
    #[serde(default)]
    pub cursor: Option<String>,
    /// 1–100, default 50.
    #[serde(default)]
    pub limit: Option<i64>,
    /// Exact URLs or domains, any of.
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    /// `domain` or `url`.
    #[serde(default)]
    pub pattern_type: Option<String>,
    /// `asc` or `desc`.
    #[serde(default)]
    pub sort_direction: Option<String>,
}

impl RulesQuery {
    /// The lexicon checks beyond the JSON shape: `limit`'s range, `source`'s
    /// length, `createdBy` as a DID.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn lexicon(&self) -> Result<(), XrpcError> {
        limit(self.limit)?;
        lexicon_bounds(self.source.as_deref(), self.created_by.as_deref())
    }
}

impl EventsQuery {
    /// The lexicon checks beyond the JSON shape: `limit`'s range.
    ///
    /// # Errors
    ///
    /// `400 InvalidRequest`.
    pub fn lexicon(&self) -> Result<(), XrpcError> {
        limit(self.limit).map(|_| ())
    }
}

/// A page and its cursor.
#[derive(Debug, Clone)]
pub struct Page<T> {
    /// The rows.
    pub rows: Vec<T>,
    /// The last row's id, when the page is non-empty.
    pub cursor: Option<String>,
}

fn urls_filter(urls: Option<&[String]>) -> Result<Option<Vec<String>>, XrpcError> {
    match urls {
        None | Some([]) => Ok(None),
        Some(u) => {
            for s in u {
                check_text("urls", s)?;
            }
            Ok(Some(u.to_vec()))
        }
    }
}

/// The common tail: cursor, order, limit.
fn page_tail(
    qb: &mut QueryBuilder<'_, Postgres>,
    cursor: Option<i64>,
    dir: SortDirection,
    limit: i64,
) {
    if let Some(c) = cursor {
        qb.push(match dir {
            SortDirection::Asc => " AND id > ",
            SortDirection::Desc => " AND id < ",
        })
        .push_bind(c);
    }
    qb.push(" ORDER BY id ")
        .push(dir.sql())
        .push(" LIMIT ")
        .push_bind(limit);
}

fn page<T>(rows: Vec<T>, id: impl Fn(&T) -> i64) -> Page<T> {
    let cursor = rows.last().map(|r| id(r).to_string());
    Page { rows, cursor }
}

/// `queryRules` over labeler `labeler_id`'s rules for a
/// caller with `role`.
///
/// # Errors
///
/// `401` for a non-member, a filter's `400`, or a database error.
pub async fn query_rules(
    pool: &PgPool,
    labeler_id: i64,
    role: Option<Grants>,
    q: &RulesQuery,
) -> Result<Page<RuleRow>, Error> {
    require(role, Permission::CasesView)?;
    let n = limit(q.limit)?;
    let dir = SortDirection::parse(q.sort_direction.as_deref())?;
    let after = cursor(q.cursor.as_deref())?;
    let urls = urls_filter(q.urls.as_deref())?;
    let pattern = filter(q.pattern_type.as_deref(), Pattern::parse)?;
    let actions = match q.actions.as_deref() {
        None | Some([]) => None,
        Some(a) => Some(
            a.iter()
                .map(|s| Action::parse(s).map(|v| v.as_str().to_owned()))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    };
    let reason = filter(q.reason.as_deref(), Reason::parse)?;
    if let Some(s) = &q.source {
        check_text("source", s)?;
    }
    let created_by = q.created_by.as_deref().filter(|s| !s.is_empty());
    if let Some(d) = created_by {
        check_text("createdBy", d)?;
    }

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {RULE_COLUMNS} FROM safelink_rule WHERE labeler_id = "
    ));
    qb.push_bind(labeler_id);
    if let Some(u) = urls {
        qb.push(" AND url = ANY(").push_bind(u).push(")");
    }
    if let Some(p) = pattern {
        qb.push(" AND pattern = ").push_bind(p.as_str());
    }
    if let Some(a) = actions {
        qb.push(" AND action = ANY(").push_bind(a).push(")");
    }
    if let Some(r) = reason {
        qb.push(" AND reason = ").push_bind(r.as_str());
    }
    if let Some(s) = &q.source {
        qb.push(" AND source = ").push_bind(s.clone());
    }
    if let Some(d) = created_by {
        qb.push(" AND created_by = ").push_bind(d.to_owned());
    }
    page_tail(&mut qb, after, dir, n);
    let rows: Vec<RuleRow> = qb.build_query_as().fetch_all(pool).await?;
    Ok(page(rows, |r| r.id))
}

/// `queryEvents` over labeler `labeler_id`'s audit log for a
/// caller with `role`.
///
/// # Errors
///
/// `401` for a non-member, a filter's `400`, or a database error.
pub async fn query_events(
    pool: &PgPool,
    labeler_id: i64,
    role: Option<Grants>,
    q: &EventsQuery,
) -> Result<Page<EventRow>, Error> {
    require(role, Permission::CasesView)?;
    let n = limit(q.limit)?;
    let dir = SortDirection::parse(q.sort_direction.as_deref())?;
    let after = cursor(q.cursor.as_deref())?;
    let urls = urls_filter(q.urls.as_deref())?;
    let pattern = filter(q.pattern_type.as_deref(), Pattern::parse)?;

    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {EVENT_COLUMNS} FROM safelink_event WHERE labeler_id = "
    ));
    qb.push_bind(labeler_id);
    if let Some(u) = urls {
        qb.push(" AND url = ANY(").push_bind(u).push(")");
    }
    if let Some(p) = pattern {
        qb.push(" AND pattern = ").push_bind(p.as_str());
    }
    page_tail(&mut qb, after, dir, n);
    let rows: Vec<EventRow> = qb.build_query_as().fetch_all(pool).await?;
    Ok(page(rows, |e| e.id))
}

/// One of labeler `labeler_id`'s rules by its internal id (the UI's edit
/// and remove pages,), for a caller with `role`.
///
/// # Errors
///
/// `401` for a non-member, or a database error.
pub async fn rule_by_id(
    pool: &PgPool,
    labeler_id: i64,
    role: Option<Grants>,
    id: i64,
) -> Result<Option<RuleRow>, Error> {
    require(role, Permission::CasesView)?;
    Ok(sqlx::query_as(&format!(
        "SELECT {RULE_COLUMNS} FROM safelink_rule WHERE id = $1 AND labeler_id = $2"
    ))
    .bind(id)
    .bind(labeler_id)
    .fetch_optional(pool)
    .await?)
}
