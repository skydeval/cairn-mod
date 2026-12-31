//! Work for a push worker (Ozone's `inbox_push_outbox`).
//!
//! cairn sends no push and holds no device. With `[inbox] push_enabled` each
//! new inbox notification also leaves a row in `inbox_push_outbox`
//! ([`super::store::insert_notifications`]), and an outside worker claims the
//! rows, sends the pushes and acknowledges them. `cairn serve` copies the
//! switch into `service_state` at every start ([`publish`]), because the
//! writer runs in SQL; with it off it empties the queue.
//!
//! **What is never queued** ([`pushable`]): a notification that names a
//! kryphocron or Umbrae post. A push passes through the worker and a phone
//! company's servers, further than the member's own inbox, where it stays.
//!
//! **Delivery is at least once.** A claim leases a row for a minute under a
//! new random token; a worker that dies after sending is given it again. Only
//! the token of the last claim acknowledges.
//!
//! Claiming and acknowledging lock `inbox_push_outbox` rows alone.

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use sqlx::PgPool;

use super::start;
use crate::model::labels::LabelerKind;
use crate::model::labels::identity::kind_for_uri;

/// The `service_state` key that is there while push is on.
pub const ENABLED_KEY: &str = "inbox_push_enabled";

/// Push is on, as SQL.
pub const ENABLED_SQL: &str =
    "EXISTS (SELECT 1 FROM service_state WHERE key = 'inbox_push_enabled')";

/// The most rows one claim deletes for their age.
const SWEEP: i64 = 500;

/// The preference a notification falls under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// The recipient's own reports.
    Reports,
    /// Their account and posts.
    Account,
    /// Labels on them.
    Labels,
}

impl Category {
    /// `reports`, `account` or `labels`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reports => "reports",
            Self::Account => "account",
            Self::Labels => "labels",
        }
    }

    /// The category named `s`.
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Reports, Self::Account, Self::Labels]
            .into_iter()
            .find(|c| c.as_str() == s)
    }

    /// The category of a notification (Ozone's `pushCategory`).
    pub fn of(reason: &str, target: &Value) -> Self {
        match reason {
            "reportResolved" | "reportReopened" => Self::Reports,
            "actionTaken" | "actionReversed"
                if matches!(
                    target["actionType"].as_str(),
                    Some("labelApplied" | "labelRemoved")
                ) =>
            {
                Self::Labels
            }
            _ => Self::Account,
        }
    }
}

/// Whether a notification with `target` may leave cairn (module docs).
pub fn pushable(target: &Value) -> bool {
    match target["subject"].get("uri") {
        None => true,
        Some(uri) => uri
            .as_str()
            .is_some_and(|u| matches!(kind_for_uri(u), Ok(LabelerKind::Public))),
    }
}

/// The preference row `<p>` (left-joined) allows category `<category>`, both
/// SQL; on when never set.
pub fn preference_sql(p: &str, category: &str) -> String {
    format!(
        "coalesce(CASE {category} WHEN 'reports' THEN {p}.reports
                                  WHEN 'labels' THEN {p}.labels
                                  ELSE {p}.account END, true)"
    )
}

/// Copy the switch into `service_state`; off, remove it and empty the queue:
/// once at `cairn serve`'s start.
///
/// # Errors
///
/// A database error.
pub async fn publish(pool: &PgPool, on: bool) -> Result<(), sqlx::Error> {
    if on {
        sqlx::query(
            "INSERT INTO service_state (key, value, updated_at)
             VALUES ($1, 'true', clock_timestamp())
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(ENABLED_KEY)
        .execute(pool)
        .await?;
        return Ok(());
    }
    let mut tx = crate::db::begin(pool).await?;
    sqlx::query("DELETE FROM service_state WHERE key = $1")
        .bind(ENABLED_KEY)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM inbox_push_outbox")
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// One claimed notification.
#[derive(Debug, Clone, PartialEq)]
pub struct Claimed {
    /// The notification's id.
    pub id: i64,
    /// This claim's token.
    pub token: String,
    /// The recipient.
    pub recipient: String,
    /// The reason.
    pub reason: String,
    /// The target, as the recipient's inbox shows it.
    pub target: Value,
    /// The notification's time.
    pub created_at: DateTime<Utc>,
    /// Its category.
    pub category: Category,
    /// The hours of the suspension it tells the recipient of.
    pub suspension_hours: Option<i32>,
}

/// What a claim did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Claims {
    /// The rows leased, oldest first.
    pub items: Vec<Claimed>,
    /// Rows looked at.
    pub processed: usize,
    /// Rows over an hour old.
    pub expired: usize,
    /// Rows whose recipient no longer wants them, or that the inbox no
    /// longer shows.
    pub suppressed: usize,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    recipient_did: String,
    reason: String,
    target: Value,
    created_at: DateTime<Utc>,
    reports: bool,
    account: bool,
    labels: bool,
    visible: bool,
}

impl Row {
    fn wanted(&self, c: Category) -> bool {
        match c {
            Category::Reports => self.reports,
            Category::Account => self.account,
            Category::Labels => self.labels,
        }
    }
}

/// Lease up to `limit` waiting rows of labeler `labeler_id`, oldest first.
///
/// # Errors
///
/// A database error.
pub async fn claim(pool: &PgPool, labeler_id: i64, limit: i64) -> Result<Claims, sqlx::Error> {
    let mut tx = crate::db::begin(pool).await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    // Every labeler's: one with no worker does not pile up.
    sqlx::query(
        "DELETE FROM inbox_push_outbox WHERE notification_id IN (
             SELECT notification_id FROM inbox_push_outbox WHERE created_at < $1
             ORDER BY created_at, notification_id LIMIT $2 FOR UPDATE SKIP LOCKED)",
    )
    .bind(now - TimeDelta::days(7))
    .bind(SWEEP)
    .execute(&mut *tx)
    .await?;
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT n.id, n.recipient_did, n.reason, n.target, n.created_at,
                coalesce(p.reports, true) AS reports, coalesce(p.account, true) AS account,
                coalesce(p.labels, true) AS labels, {} AS visible
         FROM inbox_push_outbox o
         JOIN inbox_notification n ON n.id = o.notification_id
         LEFT JOIN inbox_notification_preference p ON p.did = n.recipient_did
         WHERE o.labeler_id = $1 AND o.state = 'pending'
           AND (o.lease_until IS NULL OR o.lease_until <= $2)
         ORDER BY o.created_at, o.notification_id LIMIT $3
         FOR UPDATE OF o SKIP LOCKED",
        start::notification_filter_sql("n")
    ))
    .bind(labeler_id)
    .bind(now)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let mut out = Claims {
        processed: rows.len(),
        ..Claims::default()
    };
    let (mut expired, mut suppressed, mut live) = (Vec::new(), Vec::new(), Vec::new());
    for r in rows {
        let category = Category::of(&r.reason, &r.target);
        if r.created_at + TimeDelta::hours(1) <= now {
            expired.push(r.id);
        } else if !r.wanted(category) || !r.visible || !pushable(&r.target) {
            suppressed.push(r.id);
        } else {
            live.push((r, category));
        }
    }
    out.expired = expired.len();
    out.suppressed = suppressed.len();
    for (state, ids) in [("expired", expired), ("suppressed", suppressed)] {
        if ids.is_empty() {
            continue;
        }
        sqlx::query(
            "UPDATE inbox_push_outbox
             SET state = $2, finished_at = clock_timestamp(), lease_token = NULL,
                 lease_until = NULL
             WHERE notification_id = ANY($1)",
        )
        .bind(ids)
        .bind(state)
        .execute(&mut *tx)
        .await?;
    }
    if !live.is_empty() {
        let tokens: Vec<(i64, String)> = sqlx::query_as(
            "UPDATE inbox_push_outbox
             SET lease_token = gen_random_uuid()::text, attempts = attempts + 1,
                 lease_until = clock_timestamp() + interval '60 seconds'
             WHERE notification_id = ANY($1)
             RETURNING notification_id, lease_token",
        )
        .bind(live.iter().map(|(r, _)| r.id).collect::<Vec<_>>())
        .fetch_all(&mut *tx)
        .await?;
        let mut tokens: std::collections::HashMap<i64, String> = tokens.into_iter().collect();
        let hours = suspensions(&mut tx, labeler_id, &live).await?;
        for (r, category) in live {
            // Locked above, so the update reached every row.
            let Some(token) = tokens.remove(&r.id) else {
                continue;
            };
            let suspension_hours = suspension_event(&r)
                .and_then(|id| hours.iter().find(|h| h.0 == id && h.1 == r.recipient_did))
                .map(|h| h.2);
            out.items.push(Claimed {
                id: r.id,
                token,
                recipient: r.recipient_did,
                reason: r.reason,
                target: r.target,
                created_at: r.created_at,
                category,
                suspension_hours,
            });
        }
    }
    tx.commit().await?;
    Ok(out)
}

/// The takedown event `r` tells its recipient suspended their own account.
fn suspension_event(r: &Row) -> Option<i64> {
    let t = &r.target;
    let own = r.reason == "actionTaken"
        && t["actionType"] == "accountSuspended"
        && t["subject"]["did"] == r.recipient_did.as_str();
    t["actionId"].as_i64().filter(|_| own)
}

/// `(event id, account, hours)` of the suspensions `rows` tell of.
async fn suspensions(
    conn: &mut sqlx::PgConnection,
    labeler_id: i64,
    rows: &[(Row, Category)],
) -> Result<Vec<(i64, String, i32)>, sqlx::Error> {
    let ids: Vec<i64> = rows
        .iter()
        .filter_map(|(r, _)| suspension_event(r))
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT id, subject_did, duration_in_hours FROM moderation_event
         WHERE id = ANY($1) AND labeler_id = $2 AND action = 'modEventTakedown'
           AND subject_type = 'account' AND duration_in_hours > 0",
    )
    .bind(ids)
    .bind(labeler_id)
    .fetch_all(conn)
    .await
}

/// Mark `items` (id and claim token) of labeler `labeler_id` handed off.
/// Returns the ids that count: the token is the last claim's, and the lease
/// still runs or that token already handed the row off.
///
/// # Errors
///
/// A database error.
pub async fn acknowledge(
    pool: &PgPool,
    labeler_id: i64,
    items: &[(i64, String)],
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH held AS (
             SELECT o.notification_id, o.state FROM inbox_push_outbox o
             WHERE o.labeler_id = $3
               AND EXISTS (SELECT 1 FROM unnest($1::bigint[], $2::text[]) AS i(id, token)
                           WHERE i.id = o.notification_id AND i.token = o.lease_token)
               AND o.notification_id = ANY($1)
               AND (o.state = 'handed_off'
                    OR (o.state = 'pending' AND o.lease_until > clock_timestamp()))
             ORDER BY o.notification_id FOR UPDATE OF o
         ), done AS (
             UPDATE inbox_push_outbox o
             SET state = 'handed_off', finished_at = clock_timestamp(), lease_until = NULL
             FROM held WHERE o.notification_id = held.notification_id AND held.state = 'pending'
         )
         SELECT notification_id FROM held ORDER BY notification_id",
    )
    .bind(items.iter().map(|i| i.0).collect::<Vec<_>>())
    .bind(items.iter().map(|i| i.1.as_str()).collect::<Vec<_>>())
    .bind(labeler_id)
    .fetch_all(pool)
    .await
}

/// Whether `did` wants notifications of `category`; on when never set.
///
/// # Errors
///
/// A database error.
pub async fn wants(pool: &PgPool, did: &str, category: Category) -> Result<bool, sqlx::Error> {
    let on: Option<bool> = sqlx::query_scalar(&format!(
        "SELECT {} FROM inbox_notification_preference p WHERE p.did = $1",
        preference_sql("p", "$2::text")
    ))
    .bind(did)
    .bind(category.as_str())
    .fetch_optional(pool)
    .await?;
    Ok(on.unwrap_or(true))
}
