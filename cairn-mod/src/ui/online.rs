//! Who is online: the members of the selected labeler's team who did
//! something in cairn in the last few minutes.
//!
//! `GET /ui/team/online`, read when it is opened, for a member with
//! `cases.view` on the labeler: each sees its own team.
//!
//! **From what cairn keeps already.** A member is listed for a moderation
//! event (not one a schedule or an automated tool made for them) or their own work on a report within `[team] online_window_secs`, a
//! report they have open now (the viewers a report's page shows), or a
//! sign-in as this labeler within that time. Nothing is recorded for this page.
//! The openings log is not read: what a member opened is never told here.
//!
//! **Coarse.** The page says who, never when, where or on what: one sentence
//! gives the minutes for the whole list, which is in no order of time. The
//! service, the labelers' own accounts and `[team] online_excluded_dids` are
//! left out, as `listOnlineMembers` leaves them out.

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use super::session::Session;
use super::status::StatusView;
use super::{UiState, no_store, page, render};
use crate::auth::roles::Permission;
use crate::error::Error;

#[cfg(test)]
mod tests;

/// Where the page is served.
pub const ONLINE_PATH: &str = "/ui/team/online";
/// The most members listed.
const SHOWN: i64 = 200;

/// A member who is online.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    /// Shown by handle.
    did: String,
    /// Their events on the Activity screen.
    href: String,
    /// The member who asks.
    me: bool,
}

/// The members online for session `s`: itself, and the rest of the labeler's
/// team by the module docs.
async fn members(
    pool: &PgPool,
    s: &Session,
    service: &str,
    excluded: &[String],
    window_secs: u32,
) -> Result<Vec<String>, sqlx::Error> {
    // What a schedule of theirs did when it ran is not them acting now.
    let fired = crate::model::scheduled::fired_sql("e");
    sqlx::query_scalar(&format!(
        "WITH now AS (SELECT t.at, t.at - make_interval(secs => $5) AS since
                      FROM (SELECT clock_timestamp() AS at) t)
         SELECT m.did FROM member_effective m CROSS JOIN now
         WHERE m.labeler_id = $1 AND m.did <> $3 AND m.did <> ALL($4)
           AND NOT EXISTS (SELECT 1 FROM labeler_identity i JOIN labeler l ON l.id = i.labeler_id
                           WHERE i.did = m.did AND i.side = 'public' AND l.kind = 'moderation')
           AND (m.did = $6
             OR EXISTS (SELECT 1 FROM moderation_event e
                        WHERE e.created_by = m.did AND e.created_at >= now.since
                          AND e.labeler_id = ANY($2)
                          AND coalesce(e.mod_tool_json #>> '{{meta,isAutomated}}', '') <> 'true'
                          AND NOT {fired})
             OR EXISTS (SELECT 1 FROM report_activity a
                        WHERE a.created_by = m.did AND NOT a.is_automated
                          AND a.created_at >= now.since AND a.labeler_id = ANY($2))
             OR EXISTS (SELECT 1 FROM moderator_assignment v
                        WHERE v.did = m.did AND v.report_id IS NOT NULL
                          AND v.end_at > now.at AND v.labeler_id = ANY($2))
             OR EXISTS (SELECT 1 FROM ui_session u
                        WHERE u.did = m.did AND u.created_at >= now.since
                          AND u.expires_at > now.at AND u.labeler_id = ANY($2)))
         ORDER BY m.did LIMIT $7"
    ))
    .bind(s.labeler_id)
    .bind(s.row_ids())
    .bind(service)
    .bind(excluded)
    .bind(f64::from(window_secs))
    .bind(&s.did)
    .bind(SHOWN)
    .fetch_all(pool)
    .await
}

#[derive(Template)]
#[template(path = "online.html")]
struct OnlineTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    /// The window, in whole minutes.
    minutes: u32,
    members: Vec<Member>,
}

/// `GET /ui/team/online`.
pub async fn online(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match super::layer::signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !s.role.has(Permission::CasesView) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Who is online needs the cases.view permission on this labeler.",
        ));
    }
    let r = async {
        let p = &st.panel;
        let dids = members(
            &st.pool,
            &s,
            &st.service_did,
            &p.online_excluded,
            p.online_window_secs,
        )
        .await?;
        let status = StatusView::gather(&st.pool, &st.status).await?;
        Ok::<_, sqlx::Error>(no_store(render(
            StatusCode::OK,
            &OnlineTemplate {
                status: &status,
                did: &s.did,
                role: s.role.as_str(),
                csrf: &s.csrf,
                minutes: p.online_window_secs.div_ceil(60),
                members: dids
                    .into_iter()
                    .map(|did| Member {
                        href: super::nav::href(super::activity::ACTIVITY_PATH, "by", &did),
                        me: did == s.did,
                        did,
                    })
                    .collect(),
            },
        )))
    }
    .await;
    r.unwrap_or_else(|e| Error::from(e).into_response())
}
