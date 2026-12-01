//! Configure → Import: the report of each committed import from Ozone (the
//! `import_run` row and its `import_item` rows), so the operator can come
//! back to the notes after setup.

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::status::StatusView;
use super::{UiState, no_store, render, signed_in};
use crate::error::Error;

/// `GET` the screen.
pub const PATH: &str = "/ui/configure/import";
/// The items listed per run; the rest are counted.
const ITEMS_SHOWN: i64 = 500;

/// One committed run.
struct RunView {
    id: i64,
    source_version: String,
    snapshot_at: String,
    finished_at: String,
    report_sha256: String,
    /// Per table: read, written, skipped.
    counts: Vec<(String, i64, i64, i64)>,
    /// Per action and reason: how many items.
    reasons: Vec<(String, String, i64)>,
    /// The first items: table, source key, action, reason.
    items: Vec<(String, String, String, String)>,
    /// Items not listed.
    more: i64,
}

/// Configure → Import.
#[derive(Template)]
#[template(path = "import_configure.html")]
struct ImportTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    runs: Vec<RunView>,
}

type RunRow = (
    i64,
    String,
    chrono::DateTime<chrono::Utc>,
    chrono::DateTime<chrono::Utc>,
    serde_json::Value,
    Option<Vec<u8>>,
);

async fn runs(pool: &sqlx::PgPool) -> Result<Vec<RunView>, sqlx::Error> {
    let rows: Vec<RunRow> = sqlx::query_as(
        "SELECT id, source_version, snapshot_at, finished_at, counts, report_sha256
         FROM import_run WHERE report_sha256 IS NOT NULL ORDER BY id DESC",
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for (id, source_version, snapshot_at, finished_at, counts, sha) in rows {
        let n = |v: &serde_json::Value, k: &str| {
            v.get(k).and_then(serde_json::Value::as_i64).unwrap_or(0)
        };
        let counts = counts
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(t, c)| (t.clone(), n(c, "read"), n(c, "written"), n(c, "skipped")))
                    .filter(|(_, r, w, s)| *r != 0 || *w != 0 || *s != 0)
                    .collect()
            })
            .unwrap_or_default();
        let reasons: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT action, reason, count(*) FROM import_item WHERE run_id = $1
             GROUP BY action, reason ORDER BY action, reason",
        )
        .bind(id)
        .fetch_all(pool)
        .await?;
        let items: Vec<(String, String, String, String)> = sqlx::query_as(
            "SELECT source_table, source_id, action, reason FROM import_item
             WHERE run_id = $1 ORDER BY id LIMIT $2",
        )
        .bind(id)
        .bind(ITEMS_SHOWN)
        .fetch_all(pool)
        .await?;
        let total: i64 = reasons.iter().map(|r| r.2).sum();
        out.push(RunView {
            id,
            source_version,
            snapshot_at: snapshot_at.to_rfc3339(),
            finished_at: finished_at.to_rfc3339(),
            report_sha256: sha.map(hex::encode).unwrap_or_default(),
            counts,
            reasons,
            more: total - i64::try_from(items.len()).unwrap_or(0),
            items,
        });
    }
    Ok(out)
}

/// `GET /ui/configure/import`.
pub async fn configure(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let view = async {
        let runs = runs(&st.pool).await?;
        let status = StatusView::gather(&st.pool, &st.status).await?;
        Ok::<_, Error>((runs, status))
    };
    let (runs, status) = match view.await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    no_store(render(
        StatusCode::OK,
        &ImportTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            runs,
        },
    ))
}
