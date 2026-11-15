//! `tools.ozone.moderation.getSubjects`
//! (`ozone/api/moderation/getSubjects.ts`), triage and up.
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

use super::compat::split_uri;
use super::moderation::Params;
use super::report::views::subject_view;
use super::{AppState, caller};
use crate::auth::roles::{Permission, require};
use crate::config::Did;
use crate::error::{Error, XrpcError};

/// The method's NSID.
pub const GET_SUBJECTS: &str = "tools.ozone.moderation.getSubjects";

/// The most subjects one call answers.
pub const MAX_SUBJECTS: usize = 100;

/// A subject's `(did, record_path)`.
///
/// # Errors
///
/// `400 InvalidRequest` ("Invalid subject: …").
pub fn parse(s: &str) -> Result<(String, String), XrpcError> {
    let bad = || XrpcError::invalid_request(format!("Invalid subject: {s}"));
    if s.starts_with("did:") {
        let d = Did::parse(s).ok_or_else(bad)?;
        return Ok((d.as_str().to_owned(), String::new()));
    }
    let (did, c, r) = split_uri(s).ok_or_else(bad)?;
    if Did::parse(did).is_none() || format!("at://{did}/{c}/{r}") != s {
        return Err(bad());
    }
    Ok((did.to_owned(), format!("{c}/{r}")))
}

/// The answer for `subjects`.
///
/// # Errors
///
/// `400 InvalidRequest`; a database error.
pub async fn answer(st: &AppState, subjects: &[String]) -> Result<serde_json::Value, Error> {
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
    for (did, path) in &parsed {
        out.push(subject_view(st, did, path).await?);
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
    match answer(&st, &p.all("subjects")).await {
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
            parse("did:plc:azaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            ("did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(), String::new())
        );
        assert_eq!(
            parse("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1").unwrap(),
            (
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa".into(),
                "app.bsky.feed.post/1".into()
            )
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
