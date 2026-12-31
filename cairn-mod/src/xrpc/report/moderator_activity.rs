//! `tools.ozone.report.queryModeratorActivity` (as
//! Ozone's): one moderator's events and report
//! activities in one newest-first history, on the origin's labeler.
//!
//! - **Who.** A team member holding `stats.moderators` (Ozone's admin):
//!   another member is `403 Forbidden` "Unauthorized", a non-member `401`.
//! - **What.** `moderator` (a DID), `createdAfter` (inclusive) and
//!   `createdBefore` (exclusive), both datetimes with the start before the
//!   end (`400` "Activity start must precede end"); `types`, at most 40, an
//!   event's `$type` (its short name too) or an activity's short type, which
//!   is what a row's `type` holds; `limit` 1 to 100, default 50; `cursor`.
//! - **Rows.** The moderator's events whose `modTool.meta.isAutomated` is
//!   not `true`, and its report activities that are not automated, by
//!   `(createdAt, source, id)` descending, `event` before `activity` at one
//!   time. An event row carries its `modEventView` (`privacy.view` as the
//!   caller holds it) and its subject (the URI, else the DID); an activity
//!   row its `reportActivityView` (no moderator or report hydrated, as
//!   Ozone's), its report id, its report's subject and a positive integer
//!   `meta.actionEventId`. An activity whose report is gone, or is in a
//!   queue hidden from the caller, is left out.
//! - **Cursor.** The page's last `{id, createdAt, source}` as base64url
//!   JSON; anything else is `400` "Invalid activity cursor".

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::stats::forbidden;
use super::views::{ACTIVITY_COLUMNS, ActivityRow, activity_object};
use crate::auth::privacy::Privacy;
use crate::auth::roles::Permission;
use crate::error::{Error, XrpcError};
use crate::model::opened::Reader;
use crate::model::queues::QueueAccess;
use crate::xrpc::compat::{DEFS, time};
use crate::xrpc::moderation::{EventRow, Params, event_rows_by_ids, event_views};
use crate::xrpc::{AppState, caller};

/// `tools.ozone.report.queryModeratorActivity`.
pub const QUERY_MODERATOR_ACTIVITY: &str = "tools.ozone.report.queryModeratorActivity";

/// The events read per pass while the automated ones are skipped.
const EVENT_CHUNK: i64 = 200;

/// One row's sort key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    created_at: DateTime<Utc>,
    /// `event` or `activity`.
    source: &'static str,
    id: i64,
}

impl Key {
    fn order(&self) -> (DateTime<Utc>, &'static str, i64) {
        (self.created_at, self.source, self.id)
    }
}

fn bad_cursor() -> XrpcError {
    XrpcError::invalid_request("Invalid activity cursor")
}

fn unpack_cursor(token: &str) -> Result<Key, XrpcError> {
    if token.len() > 512
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(bad_cursor());
    }
    let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| bad_cursor())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| bad_cursor())?;
    let created_at = v["createdAt"]
        .as_str()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
        .ok_or_else(bad_cursor)?;
    let source = match v["source"].as_str() {
        Some("event") => "event",
        Some("activity") => "activity",
        _ => return Err(bad_cursor()),
    };
    let id = v["id"]
        .as_i64()
        .filter(|i| *i >= 1)
        .ok_or_else(bad_cursor)?;
    Ok(Key {
        created_at,
        source,
        id,
    })
}

fn pack_cursor(k: &Key) -> String {
    // To the microsecond, as stored: cut short, the rows of the same
    // millisecond would not come after it.
    let at = k
        .created_at
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    URL_SAFE_NO_PAD.encode(json!({"id": k.id, "createdAt": at, "source": k.source}).to_string())
}

/// Whether a `modTool` view says it is automated
/// (`modTool.meta.isAutomated` read as text is `true`).
fn automated(tool: Option<&Value>) -> bool {
    match tool
        .and_then(|t| t.get("meta"))
        .and_then(|m| m.get("isAutomated"))
    {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    }
}

struct Query<'a> {
    labelers: &'a [i64],
    hidden: &'a [i32],
    moderator: &'a str,
    after: DateTime<Utc>,
    before: DateTime<Utc>,
    types: &'a [String],
    previous: Option<&'a Key>,
    limit: i64,
}

/// The moderator's non-automated events, newest first, up to `limit + 1`,
/// after the cursor.
async fn event_keys(pool: &sqlx::PgPool, q: &Query<'_>) -> Result<Vec<Key>, sqlx::Error> {
    type Row = (i64, DateTime<Utc>, Option<Vec<u8>>, Option<Value>);
    let mut out = Vec::new();
    let mut seek: Option<(DateTime<Utc>, &str, i64)> = q.previous.map(Key::order);
    loop {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, created_at, mod_tool, mod_tool_json FROM moderation_event
             WHERE labeler_id = ANY($1) AND created_by = $2
               AND created_at >= $3 AND created_at < $4
               AND (cardinality($5::text[]) = 0 OR action = ANY($5))
               AND coalesce(mod_tool_json #>> '{meta,isAutomated}', '') <> 'true'
               AND ($6::timestamptz IS NULL OR (created_at, 'event'::text, id) < ($6, $7::text, $8))
             ORDER BY created_at DESC, id DESC LIMIT $9",
        )
        .bind(q.labelers)
        .bind(q.moderator)
        .bind(q.after)
        .bind(q.before)
        .bind(q.types)
        .bind(seek.map(|s| s.0))
        .bind(seek.map(|s| s.1))
        .bind(seek.map(|s| s.2))
        .bind(EVENT_CHUNK)
        .fetch_all(pool)
        .await?;
        let full = rows.len() as i64 == EVENT_CHUNK;
        for (id, created_at, tool, tool_json) in &rows {
            let view = crate::model::events::mod_tool::view(tool.as_deref(), tool_json.as_ref());
            if !automated(view.as_ref()) {
                out.push(Key {
                    created_at: *created_at,
                    source: "event",
                    id: *id,
                });
                if out.len() as i64 > q.limit {
                    return Ok(out);
                }
            }
        }
        match rows.last() {
            Some((id, t, _, _)) if full => seek = Some((*t, "event", *id)),
            _ => return Ok(out),
        }
    }
}

/// The moderator's non-automated report activities, newest first, up to
/// `limit + 1`, after the cursor.
async fn activity_keys(pool: &sqlx::PgPool, q: &Query<'_>) -> Result<Vec<Key>, sqlx::Error> {
    let seek = q.previous.map(Key::order);
    let rows: Vec<(i64, DateTime<Utc>)> = sqlx::query_as(
        "SELECT id, created_at FROM report_activity
         WHERE labeler_id = ANY($1) AND created_by = $2
           AND created_at >= $3 AND created_at < $4
           AND (cardinality($5::text[]) = 0 OR activity_type = ANY($5))
           AND ($6::timestamptz IS NULL OR (created_at, 'activity'::text, id) < ($6, $7::text, $8))
           AND NOT is_automated
           AND NOT EXISTS (SELECT 1 FROM report r WHERE r.id = report_id AND r.queue_id = ANY($10))
         ORDER BY created_at DESC, id DESC LIMIT $9",
    )
    .bind(q.labelers)
    .bind(q.moderator)
    .bind(q.after)
    .bind(q.before)
    .bind(q.types)
    .bind(seek.map(|s| s.0))
    .bind(seek.map(|s| s.1))
    .bind(seek.map(|s| s.2))
    .bind(q.limit + 1)
    .bind(q.hidden)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, created_at)| Key {
            created_at,
            source: "activity",
            id,
        })
        .collect())
}

/// What [`read`] lists.
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    /// The labeler rows read.
    pub labelers: &'a [i64],
    /// The queues whose reports' activities are left out.
    pub hidden: &'a [i32],
    /// The moderator's DID.
    pub moderator: &'a str,
    /// The first moment.
    pub after: DateTime<Utc>,
    /// The end, not included.
    pub before: DateTime<Utc>,
    /// Stored actions and activity types; empty for all.
    pub types: &'a [String],
    /// The page before's cursor.
    pub cursor: Option<&'a str>,
    /// Rows at most.
    pub limit: i64,
}

/// One row, with its subject (the URI, else the DID).
#[derive(Debug, Clone)]
pub enum Item {
    /// A moderation event.
    Event(Box<EventRow>, String),
    /// A report activity, with its report's subject.
    Activity(Box<ActivityRow>, String),
}

impl Item {
    /// The moderation event a report activity names (`meta.actionEventId`).
    #[must_use]
    pub fn action(&self) -> Option<i64> {
        match self {
            Self::Event(..) => None,
            Self::Activity(a, _) => a
                .meta
                .as_ref()
                .and_then(|m| m.get("actionEventId"))
                .and_then(Value::as_i64)
                .filter(|i| *i > 0),
        }
    }
}

/// One page of rows, newest first.
#[derive(Debug, Clone, Default)]
pub struct Page {
    /// The rows.
    pub rows: Vec<Item>,
    /// The next page's cursor.
    pub cursor: Option<String>,
}

/// The page `ask` names (module docs, "Rows").
///
/// # Errors
///
/// A bad cursor (`400`), or a database error.
pub async fn read(pool: &sqlx::PgPool, ask: &Ask<'_>) -> Result<Page, Error> {
    let previous = ask.cursor.map(unpack_cursor).transpose()?;
    let limit = ask.limit;
    let q = Query {
        labelers: ask.labelers,
        hidden: ask.hidden,
        moderator: ask.moderator,
        after: ask.after,
        before: ask.before,
        types: ask.types,
        previous: previous.as_ref(),
        limit,
    };
    let mut keys = event_keys(pool, &q).await?;
    keys.extend(activity_keys(pool, &q).await?);
    keys.sort_by(|a, b| b.order().cmp(&a.order()));
    let more = keys.len() as i64 > limit;
    keys.truncate(usize::try_from(limit).unwrap_or(usize::MAX));

    let event_ids: Vec<i64> = keys
        .iter()
        .filter(|k| k.source == "event")
        .map(|k| k.id)
        .collect();
    let activity_ids: Vec<i64> = keys
        .iter()
        .filter(|k| k.source == "activity")
        .map(|k| k.id)
        .collect();
    let events = event_rows_by_ids(pool, &event_ids).await?;
    let subjects: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, coalesce(subject_uri, subject_did) FROM moderation_event WHERE id = ANY($1)",
    )
    .bind(&event_ids)
    .fetch_all(pool)
    .await?;
    #[derive(sqlx::FromRow)]
    struct Activity {
        #[sqlx(flatten)]
        row: ActivityRow,
        report_subject: String,
    }
    let activities: Vec<Activity> = sqlx::query_as(&format!(
        "SELECT {}, coalesce(e.subject_uri, e.subject_did) AS report_subject
         FROM report_activity a JOIN report r ON r.id = a.report_id
         JOIN moderation_event e ON e.id = r.event_id
         WHERE a.id = ANY($1)",
        ACTIVITY_COLUMNS
            .split(", ")
            .map(|c| format!("a.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ")
    ))
    .bind(&activity_ids)
    .fetch_all(pool)
    .await?;

    let rows = keys
        .iter()
        .filter_map(|k| {
            if k.source == "event" {
                let e = events.iter().find(|e| e.id == k.id)?;
                let subject = subjects.iter().find(|(id, _)| *id == k.id);
                Some(Item::Event(
                    Box::new(e.clone()),
                    subject.map(|(_, s)| s.clone()).unwrap_or_default(),
                ))
            } else {
                let a = activities.iter().find(|a| a.row.id == k.id)?;
                Some(Item::Activity(
                    Box::new(a.row.clone()),
                    a.report_subject.clone(),
                ))
            }
        })
        .collect();
    Ok(Page {
        rows,
        cursor: keys.last().filter(|_| more).map(pack_cursor),
    })
}

/// A type as stored: an event's short name, without its lexicon's prefix.
fn stored_type(t: &str) -> &str {
    t.strip_prefix(DEFS)
        .and_then(|n| n.strip_prefix('#'))
        .unwrap_or(t)
}

/// The answer (module docs) for `reader`, of `privacy`, the queues `hidden`
/// from them left out.
///
/// # Errors
///
/// A bad parameter or cursor (`400`), or a database error.
pub async fn body(
    st: &AppState,
    reader: Reader<'_>,
    p: &Params,
    privacy: Privacy,
    hidden: &[i32],
) -> Result<Value, Error> {
    let moderator = p
        .one("moderator")
        .filter(|d| crate::config::Did::parse(d).is_some())
        .ok_or_else(|| XrpcError::invalid_request("moderator must be a DID"))?;
    let after = p
        .time("createdAfter")?
        .ok_or_else(|| XrpcError::invalid_request("createdAfter is required"))?;
    let before = p
        .time("createdBefore")?
        .ok_or_else(|| XrpcError::invalid_request("createdBefore is required"))?;
    if after >= before {
        return Err(XrpcError::invalid_request("Activity start must precede end").into());
    }
    let types = p.all("types");
    if types.len() > 40 {
        return Err(XrpcError::invalid_request("at most 40 types").into());
    }
    let types: Vec<String> = types.iter().map(|t| stored_type(t).to_owned()).collect();
    let page = read(
        &st.pool,
        &Ask {
            labelers: &[st.origin.labeler_id],
            hidden,
            moderator,
            after,
            before,
            types: &types,
            cursor: p.one("cursor"),
            limit: p.limit(50, 100)?,
        },
    )
    .await?;
    let events: Vec<EventRow> = page
        .rows
        .iter()
        .filter_map(|i| match i {
            Item::Event(e, _) => Some((**e).clone()),
            Item::Activity(..) => None,
        })
        .collect();
    let mut views = event_views(&st.pool, reader, &events, privacy)
        .await?
        .into_iter();
    let mut rows = Vec::with_capacity(page.rows.len());
    for item in &page.rows {
        rows.push(match item {
            Item::Event(e, subject) => json!({
                "source": "event",
                "id": e.id,
                "type": format!("{DEFS}#{}", e.action),
                "createdAt": time(e.created_at),
                "createdBy": e.created_by,
                "subject": subject,
                "event": views.next().unwrap_or_default(),
            }),
            Item::Activity(r, subject) => {
                let mut view = json!({
                    "id": r.id,
                    "reportId": r.report_id,
                    "activity": activity_object(&r.activity_type, r.previous_status.as_deref(), r.meta.as_ref()),
                    "isAutomated": r.is_automated,
                    "createdBy": r.created_by,
                    "createdAt": time(r.created_at),
                });
                if let Some(n) = &r.internal_note {
                    view["internalNote"] = n.clone().into();
                }
                if let Some(n) = &r.public_note {
                    view["publicNote"] = n.clone().into();
                }
                if let Some(m) = r.meta.as_ref().filter(|m| !m.is_null()) {
                    view["meta"] = m.clone();
                }
                let mut row = json!({
                    "source": "activity",
                    "id": r.id,
                    "type": r.activity_type,
                    "createdAt": time(r.created_at),
                    "createdBy": r.created_by,
                    "subject": subject,
                    "reportId": r.report_id,
                    "activity": view,
                });
                if let Some(id) = item.action() {
                    row["actionEventId"] = id.into();
                }
                row
            }
        });
    }
    let mut out = json!({"rows": rows});
    if let Some(c) = page.cursor {
        out["cursor"] = c.into();
    }
    Ok(out)
}

/// `GET /xrpc/tools.ozone.report.queryModeratorActivity`.
pub async fn query_moderator_activity(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let r: Result<Value, Error> = async {
        let c = caller(&st, &headers, QUERY_MODERATOR_ACTIVITY).await?;
        let Some(role) = c.role else {
            return Err(XrpcError::authentication_required().into());
        };
        if !role.has(Permission::StatsModerators) {
            return Err(forbidden().into());
        }
        let access = QueueAccess::for_caller(&st.pool, &c.did, role).await?;
        body(
            &st,
            Reader::Member(&c.did),
            &Params::parse(q.as_deref()),
            Privacy::of(Some(role)),
            access.hidden(),
        )
        .await
    }
    .await;
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::roles::Role;
    use crate::testing::fixtures::{ReportFixture, TestSubject};

    /// Rows written at one time (`closeReports` stamps a whole batch with
    /// one), and others in the same millisecond, are each listed once across
    /// the pages.
    #[crate::testing::cairn_test]
    async fn rows_of_one_microsecond_survive_a_page_break(pool: sqlx::PgPool) {
        let e = crate::xrpc::tests::env(&pool).await;
        let admin = e
            .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
            .await;
        let (r, _) = ReportFixture::new(&TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa"))
            .insert(&pool)
            .await;
        let mut want: Vec<i64> = Vec::new();
        for micros in ["123100", "123456", "123456", "123456", "123456", "123900"] {
            want.push(
                sqlx::query_scalar(
                    "INSERT INTO report_activity
                         (report_id, activity_type, is_automated, created_by, created_at)
                     VALUES ($1, 'closeActivity', false, 'did:plc:modzaaaaaaaaaaaaaaaaaaaa',
                             $2::text::timestamptz)
                     RETURNING id",
                )
                .bind(r)
                .bind(format!("2026-11-20T10:00:00.{micros}Z"))
                .fetch_one(&pool)
                .await
                .unwrap(),
            );
        }
        want.reverse();
        let mut got = Vec::new();
        let mut cursor = String::new();
        for _ in 0..want.len() {
            let q = format!(
                "moderator=did:plc:modzaaaaaaaaaaaaaaaaaaaa&createdAfter=2026-11-20T00:00:00Z\
                 &createdBefore=2026-11-21T00:00:00Z&limit=2{cursor}"
            );
            let (s, v) = e.get(QUERY_MODERATOR_ACTIVITY, &q, Some(&admin)).await;
            assert_eq!(s, 200, "{v}");
            got.extend(
                v["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r["id"].as_i64().unwrap()),
            );
            match v["cursor"].as_str() {
                Some(c) => cursor = format!("&cursor={c}"),
                None => break,
            }
        }
        assert_eq!(got, want);
    }

    /// An event's type is its `$type`, in the filter and in the answer; the
    /// stored short name selects it too.
    #[crate::testing::cairn_test]
    async fn an_event_is_selected_by_its_lexicon_type(pool: sqlx::PgPool) {
        let e = crate::xrpc::tests::env(&pool).await;
        let admin = e
            .member("did:plc:adminzaaaaaaaaaaaaaaaaaa", Role::Admin)
            .await;
        let s = TestSubject::account("did:plc:szaaaaaaaaaaaaaaaaaaaaaa");
        for action in ["modEventTag", "modEventComment"] {
            crate::testing::fixtures::EventFixture::new(action, &s)
                .insert(&pool)
                .await;
        }
        let by: String = sqlx::query_scalar("SELECT created_by FROM moderation_event LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        for name in ["tools.ozone.moderation.defs%23modEventTag", "modEventTag"] {
            let q = format!(
                "moderator={by}&createdAfter=2020-01-01T00:00:00Z\
                 &createdBefore=2100-01-01T00:00:00Z&types={name}"
            );
            let (s, v) = e.get(QUERY_MODERATOR_ACTIVITY, &q, Some(&admin)).await;
            assert_eq!(s, 200, "{v}");
            assert_eq!(v["rows"].as_array().unwrap().len(), 1, "{v}");
            assert_eq!(
                v["rows"][0]["type"],
                "tools.ozone.moderation.defs#modEventTag"
            );
        }
    }

    #[test]
    fn the_cursor_round_trips_and_refuses_anything_else() {
        let k = Key {
            created_at: DateTime::parse_from_rfc3339("2026-11-20T10:00:00.123456Z")
                .unwrap()
                .with_timezone(&Utc),
            source: "activity",
            id: 7,
        };
        assert_eq!(unpack_cursor(&pack_cursor(&k)).unwrap(), k);
        for bad in ["", "not base64!", &"a".repeat(513)] {
            assert!(unpack_cursor(bad).is_err(), "{bad:?}");
        }
        let zero = URL_SAFE_NO_PAD.encode(
            json!({"id": 0, "createdAt": "2026-11-20T10:00:00Z", "source": "event"}).to_string(),
        );
        assert!(unpack_cursor(&zero).is_err());
    }

    #[test]
    fn an_automated_tool_is_left_out() {
        assert!(automated(Some(
            &json!({"name": "x", "meta": {"isAutomated": true}})
        )));
        assert!(automated(Some(
            &json!({"name": "x", "meta": {"isAutomated": "true"}})
        )));
        assert!(!automated(Some(
            &json!({"name": "x", "meta": {"isAutomated": false}})
        )));
        assert!(!automated(None));
    }
}
