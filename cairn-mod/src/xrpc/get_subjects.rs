//! `tools.ozone.moderation.getSubjects`, triage and up.
//!
//! Up to 100 subjects, each a DID or an AT-URI that round-trips (anything
//! else is `400 InvalidRequest`), each answered in request order with the
//! `subjectView` cairn builds for `reportView.subject`
//! ([`crate::xrpc::report::views::subject_view`]): gated fields redacted,
//! `blobs: []`, from stored rows only, with no PDS, E5, prism or appview
//! call. A subject cairn holds nothing for is still answered, with whatever
//! status row it has. The stock UI's inbox preview hydrates through it.

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::compat::{STATUS_COLUMNS, STATUS_FROM, StatusRow};
use super::moderation::Params;
use super::report::views::subject_view_with;
use super::{AppState, caller};
use crate::auth::roles::{Permission, require};
use crate::error::{Error, XrpcError};
use crate::model::opened::Reader;
use crate::model::subject::{Subject, sql};

/// The method's NSID.
pub const GET_SUBJECTS: &str = "tools.ozone.moderation.getSubjects";

/// The most subjects one call answers.
pub const MAX_SUBJECTS: usize = 100;

/// A subject string read leniently: a DID, a record AT-URI or a synthetic
/// chat URI that round-trips.
///
/// # Errors
///
/// `400 InvalidRequest` ("Invalid subject: …").
pub fn parse(s: &str) -> Result<Subject, XrpcError> {
    let bad = || XrpcError::invalid_request(format!("Invalid subject: {s}"));
    let subject = Subject::parse_stored(s).map_err(|_| bad())?;
    if subject.to_param() != s {
        return Err(bad());
    }
    Ok(subject)
}

/// The status a subject string names, as `queryStatuses` matches it: a
/// message URI by its path alone, under any convo id. A key that matches
/// more than one row (a message reported in two conversations) names none.
async fn status_of(st: &AppState, subject: &Subject) -> Result<Option<StatusRow>, sqlx::Error> {
    let p = sql::statuses_by_param_sql("s", subject);
    let mut rows: Vec<StatusRow> = p
        .bind(
            sqlx::query_as(&format!(
                "SELECT {STATUS_COLUMNS} FROM {STATUS_FROM} WHERE s.labeler_id = $1 AND {} LIMIT 2",
                p.render(2)
            ))
            .bind(st.origin.labeler_id),
        )
        .fetch_all(&st.pool)
        .await?;
    Ok(if rows.len() == 1 { rows.pop() } else { None })
}

/// The answer for `subjects`, for `reader`.
///
/// # Errors
///
/// `400 InvalidRequest`; a database error.
pub async fn answer(
    st: &AppState,
    reader: Reader<'_>,
    subjects: &[String],
) -> Result<serde_json::Value, Error> {
    if subjects.is_empty() {
        return Err(XrpcError::invalid_request("subjects is required").into());
    }
    if subjects.len() > MAX_SUBJECTS {
        return Err(XrpcError::invalid_request("At most 100 subjects").into());
    }
    let parsed = subjects
        .iter()
        .map(|s| parse(s))
        .collect::<Result<Vec<_>, _>>()?;
    let mut out = Vec::with_capacity(parsed.len());
    for subject in &parsed {
        let status = status_of(st, subject).await?;
        out.push(subject_view_with(st, reader, subject, status.as_ref()).await?);
    }
    Ok(json!({"subjects": out}))
}

/// `GET /xrpc/tools.ozone.moderation.getSubjects`.
pub async fn get_subjects(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let c = match caller(&st, &headers, GET_SUBJECTS).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = require(c.role, Permission::CasesView) {
        return e.into_response();
    }
    let p = Params::parse(q.as_deref());
    match answer(&st, Reader::Member(&c.did), &p.all("subjects")).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_parse_or_are_refused() {
        assert_eq!(
            parse("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
                .unwrap()
                .status_key(),
            crate::model::subject::StatusKey::new("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "", "")
        );
        assert_eq!(
            parse("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1")
                .unwrap()
                .status_key(),
            crate::model::subject::StatusKey::new(
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                "app.bsky.feed.post/1",
                ""
            )
        );
        assert_eq!(
            parse("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/chat.bsky.convo/c1")
                .unwrap()
                .status_key(),
            crate::model::subject::StatusKey::new("did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "", "c1")
        );
        for bad in [
            "at://alice.example/app.bsky.feed.post/1",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post",
            "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1/x",
            "did:",
            "https://example.com",
            "",
        ] {
            let e = parse(bad).unwrap_err();
            assert_eq!(e.body().error, "InvalidRequest", "{bad}");
        }
    }
}
