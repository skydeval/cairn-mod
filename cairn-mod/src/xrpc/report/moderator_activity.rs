//! `tools.ozone.report.queryModeratorActivity` (as
//! Ozone's): one moderator's events and report
//! activities in one newest-first history, on the origin's labeler.
//!
//! - **Who.** A team member holding `stats.moderators` (Ozone's admin):
//!   another member is `403 Forbidden` "Unauthorized", a non-member `401`.
//! - **What.** `moderator` (a DID), `createdAfter` (inclusive) and
//!   `createdBefore` (exclusive), both datetimes with the start before the
//!   end (`400` "Activity start must precede end"); `types`, at most 40,
//!   matched against an event's stored action and an activity's stored
//!   type; `limit` 1 to 100, default 50; `cursor`.
//! - **Rows.** The moderator's events whose `modTool.meta.isAutomated` is
//!   not `true`, and its report activities that are not automated, by
//!   `(createdAt, source, id)` descending, `event` before `activity` at one
//!   time. An event row carries its `modEventView` (`privacy.view` as the
//!   caller holds it) and its subject (the URI, else the DID); an activity
//!   row its `reportActivityView` (no moderator or report hydrated, as
//!   Ozone's), its report id, its report's subject and a positive integer
//!   `meta.actionEventId`. An activity whose report is gone is left out.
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
use crate::xrpc::compat::time;
use crate::xrpc::moderation::{Params, event_rows_by_ids, event_views};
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
    labeler_id: i64,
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
             WHERE labeler_id = $1 AND created_by = $2
               AND created_at >= $3 AND created_at < $4
               AND (cardinality($5::text[]) = 0 OR action = ANY($5))
               AND ($6::timestamptz IS NULL OR (created_at, 'event'::text, id) < ($6, $7::text, $8))
             ORDER BY created_at DESC, id DESC LIMIT $9",
        )
        .bind(q.labeler_id)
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
         WHERE labeler_id = $1 AND created_by = $2
           AND created_at >= $3 AND created_at < $4
           AND (cardinality($5::text[]) = 0 OR activity_type = ANY($5))
           AND ($6::timestamptz IS NULL OR (created_at, 'activity'::text, id) < ($6, $7::text, $8))
           AND NOT is_automated
         ORDER BY created_at DESC, id DESC LIMIT $9",
    )
    .bind(q.labeler_id)
    .bind(q.moderator)
    .bind(q.after)
    .bind(q.before)
    .bind(q.types)
    .bind(seek.map(|s| s.0))
    .bind(seek.map(|s| s.1))
    .bind(seek.map(|s| s.2))
    .bind(q.limit + 1)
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

/// The answer (module docs) for `reader`, of `privacy`.
///
/// # Errors
///
/// A bad parameter or cursor (`400`), or a database error.
pub async fn body(
    st: &AppState,
    reader: Reader<'_>,
    p: &Params,
    privacy: Privacy,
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
    let limit = p.limit(50, 100)?;
    let previous = p.one("cursor").map(unpack_cursor).transpose()?;
    let q = Query {
        labeler_id: st.origin.labeler_id,
        moderator,
        after,
        before,
        types: &types,
        previous: previous.as_ref(),
        limit,
    };
    let mut keys = event_keys(&st.pool, &q).await?;
    keys.extend(activity_keys(&st.pool, &q).await?);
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
    let events = event_rows_by_ids(&st.pool, &event_ids).await?;
    let views = event_views(&st.pool, reader, &events, privacy).await?;
    let subjects: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, coalesce(subject_uri, subject_did) FROM moderation_event WHERE id = ANY($1)",
    )
    .bind(&event_ids)
    .fetch_all(&st.pool)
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
    .fetch_all(&st.pool)
    .await?;

    let mut rows = Vec::with_capacity(keys.len());
    for k in &keys {
        if k.source == "event" {
            let Some((e, view)) = events.iter().zip(&views).find(|(e, _)| e.id == k.id) else {
                continue;
            };
            let subject = subjects
                .iter()
                .find(|(id, _)| *id == k.id)
                .map(|(_, s)| s.clone())
                .unwrap_or_default();
            rows.push(json!({
                "source": "event",
                "id": e.id,
                "type": e.action,
                "createdAt": time(e.created_at),
                "createdBy": e.created_by,
                "subject": subject,
                "event": view,
            }));
        } else {
            let Some(a) = activities.iter().find(|a| a.row.id == k.id) else {
                continue;
            };
            let r = &a.row;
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
                "subject": a.report_subject,
                "reportId": r.report_id,
                "activity": view,
            });
            if let Some(id) = r
                .meta
                .as_ref()
                .and_then(|m| m.get("actionEventId"))
                .and_then(Value::as_i64)
                .filter(|i| *i > 0)
            {
                row["actionEventId"] = id.into();
            }
            rows.push(row);
        }
    }
    let mut out = json!({"rows": rows});
    if more && let Some(last) = keys.last() {
        out["cursor"] = pack_cursor(last).into();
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
        body(
            &st,
            Reader::Member(&c.did),
            &Params::parse(q.as_deref()),
            Privacy::of(Some(role)),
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
