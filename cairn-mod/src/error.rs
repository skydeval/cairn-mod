//! Error types: the XRPC error body, the internal error enum and the process
//! exit codes.
//!
//! **Hygiene.** No error built
//! here carries decode output, a record value or an upstream URL. Upstream
//! client errors pass through [`crate::telemetry::hygiene`] first; database
//! errors are reported by SQLSTATE and a fixed message. The message an XRPC
//! caller sees for an internal failure is fixed text.

use std::borrow::Cow;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

/// Process exit codes.
pub mod exit {
    /// A configuration error that does not depend on prism's live state
    /// (`EX_CONFIG`).
    pub const CONFIG: u8 = 78;
    /// The instance-lock connection or the database failed (`EX_SOFTWARE`).
    pub const DATABASE: u8 = 70;
    /// `publish-service-record` has no scope to publish, neither live nor
    /// persisted (`EX_UNAVAILABLE`).
    pub const NO_SCOPE: u8 = 69;
    /// `cairn admin restore-done` refused while labels are still held
    /// (`EX_DATAERR`).
    pub const RESTORE_DONE_REFUSED: u8 = 65;
    /// The crash-signal handler's `_exit` code (128 + SIGABRT).
    pub const SIGNAL: u8 = 134;
}

/// An XRPC error answer: an HTTP status and the atproto error body
/// `{"error": <name>, "message": <text>}` (`message` omitted when absent).
///
/// An internal failure that is worth retrying (a serialization failure or a
/// deadlock, [`retryable_sqlstate`]) carries that reason beside the body,
/// never on the wire, so a background caller such as the scheduler can
/// leave its work pending instead of failing it. So does one the database
/// could not be reached for ([`unavailable_sqlstate`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrpcError {
    status: StatusCode,
    body: XrpcErrorBody,
    retry: Option<&'static str>,
    unavailable: Option<&'static str>,
}

/// The JSON body of an [`XrpcError`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XrpcErrorBody {
    /// The error name, e.g. `InvalidRequest`.
    pub error: Cow<'static, str>,
    /// Human-readable text. Never carries record content or decode output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<Cow<'static, str>>,
}

impl XrpcError {
    /// An error with a status, a name and an optional message.
    pub fn new(
        status: StatusCode,
        error: impl Into<Cow<'static, str>>,
        message: Option<impl Into<Cow<'static, str>>>,
    ) -> Self {
        Self {
            status,
            body: XrpcErrorBody {
                error: error.into(),
                message: message.map(Into::into),
            },
            retry: None,
            unavailable: None,
        }
    }

    /// `400 InvalidRequest` with a message.
    pub fn invalid_request(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "InvalidRequest", Some(message))
    }

    /// A `400` with a specific error name (e.g. `SubjectOutOfScope`).
    pub fn bad_request(
        error: impl Into<Cow<'static, str>>,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(StatusCode::BAD_REQUEST, error, Some(message))
    }

    /// `401 AuthenticationRequired`.
    pub fn authentication_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "AuthenticationRequired",
            Some("authentication required"),
        )
    }

    /// `401 AuthenticationRequired` with Ozone's own message (the settings'
    /// gates).
    pub fn authentication_required_msg(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "AuthenticationRequired",
            Some(message),
        )
    }

    /// `401 AuthenticationRequired` with "service auth required": the one
    /// answer of the kryphocron label endpoints to every refusal.
    pub fn service_auth_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "AuthenticationRequired",
            Some("service auth required"),
        )
    }

    /// `501 MethodNotImplemented`, the answer for every method cairn does not
    /// serve.
    pub fn method_not_implemented() -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            "MethodNotImplemented",
            Some("method not implemented"),
        )
    }

    /// `503` with a specific error name (e.g. `MembershipUnavailable`).
    pub fn unavailable(
        error: impl Into<Cow<'static, str>>,
        message: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, error, Some(message))
    }

    /// `500 InternalServerError` with fixed text: no internal detail reaches
    /// the caller.
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            Some("internal error"),
        )
    }

    /// The HTTP status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The JSON body.
    pub fn body(&self) -> &XrpcErrorBody {
        &self.body
    }

    /// Why this internal failure is worth retrying, when it is (never sent
    /// to the caller).
    pub fn retryable(&self) -> Option<&'static str> {
        self.retry
    }

    /// Why the database could not be reached or served the call, when that
    /// is this internal failure's cause (never sent to the caller).
    pub fn unavailable_reason(&self) -> Option<&'static str> {
        self.unavailable
    }
}

/// Whether a database error is one a retry of the whole transaction can
/// clear: a serialization failure (SQLSTATE `40001`), a deadlock (`40P01`),
/// or a row a `NOWAIT` lock found held (`55P03`, an account takedown's
/// `subject_record_state` rows). Returns the reason, with its code.
pub fn retryable_sqlstate(e: &sqlx::Error) -> Option<&'static str> {
    match e.as_database_error().and_then(|d| d.code()).as_deref() {
        Some("40001") => Some("serialization failure (40001)"),
        Some("40P01") => Some("deadlock detected (40P01)"),
        Some("55P03") => Some("lock not available (55P03)"),
        _ => None,
    }
}

/// Whether a database error means the database could not be reached or
/// served the call (an I/O or TLS failure, a pool timeout or a closed pool,
/// SQLSTATE class `08`, `57P01`–`57P03`, `57P05`, class `53`), rather than a
/// refusal of the statement. Returns the reason.
pub fn unavailable_sqlstate(e: &sqlx::Error) -> Option<&'static str> {
    match e {
        sqlx::Error::Io(_) => return Some("i/o error"),
        sqlx::Error::Tls(_) => return Some("tls error"),
        sqlx::Error::PoolTimedOut => return Some("pool timed out"),
        sqlx::Error::PoolClosed => return Some("pool closed"),
        _ => {}
    }
    let code = e.as_database_error().and_then(|d| d.code())?;
    match code.as_ref() {
        c if c.starts_with("08") => Some("connection exception (08)"),
        "57P01" | "57P02" | "57P03" | "57P05" => Some("server shutting down (57P0x)"),
        c if c.starts_with("53") => Some("insufficient resources (53)"),
        _ => None,
    }
}

impl std::fmt::Display for XrpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.status.as_u16(), self.body.error)
    }
}

impl std::error::Error for XrpcError {}

impl IntoResponse for XrpcError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

/// cairn's internal error. Every variant's `Display` is fixed text plus, at
/// most, a code or a cairn-written detail; none prints a record value, decode
/// output or an upstream URL.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A configuration error (exit 78). The detail names the key,
    /// never a secret's value.
    #[error("configuration error: {0}")]
    Config(String),

    /// A database error.
    #[error("database error (sqlstate {})", sqlstate(.0))]
    Database(#[source] sqlx::Error),

    /// A migration failed.
    #[error("migration failed")]
    Migrate(#[source] sqlx::migrate::MigrateError),

    /// An upstream HTTP call failed. The error has had its URL removed.
    #[error("upstream request failed: {}", crate::telemetry::hygiene::describe(.0))]
    Upstream(#[source] reqwest::Error),

    /// A local I/O failure.
    #[error("i/o error: {}", .0.kind())]
    Io(#[source] std::io::Error),

    /// An error already shaped for an XRPC caller.
    #[error("{0}")]
    Xrpc(XrpcError),
}

fn sqlstate(e: &sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|d| d.code())
        .map_or_else(|| "none".to_owned(), |c| c.into_owned())
}

impl From<sqlx::Error> for Error {
    fn from(e: sqlx::Error) -> Self {
        Self::Database(e)
    }
}

impl From<sqlx::migrate::MigrateError> for Error {
    fn from(e: sqlx::migrate::MigrateError) -> Self {
        Self::Migrate(e)
    }
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Self::Upstream(crate::telemetry::hygiene::scrub(e))
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<XrpcError> for Error {
    fn from(e: XrpcError) -> Self {
        Self::Xrpc(e)
    }
}

impl Error {
    /// The XRPC answer for this error: an [`XrpcError`] as is, anything else
    /// `500` with fixed text (a retryable database error keeps its reason,
    /// [`XrpcError::retryable`]).
    pub fn to_xrpc(&self) -> XrpcError {
        match self {
            Self::Xrpc(e) => e.clone(),
            _ => XrpcError {
                retry: self.retryable(),
                unavailable: self.unavailable_reason(),
                ..XrpcError::internal()
            },
        }
    }

    /// Why this error is worth retrying, when it is: a serialization
    /// failure or a deadlock ([`retryable_sqlstate`]).
    pub fn retryable(&self) -> Option<&'static str> {
        match self {
            Self::Database(e) => retryable_sqlstate(e),
            Self::Xrpc(e) => e.retryable(),
            _ => None,
        }
    }

    /// Why the database could not be reached or served the call, when that
    /// is this error's cause ([`unavailable_sqlstate`]).
    pub fn unavailable_reason(&self) -> Option<&'static str> {
        match self {
            Self::Database(e) => unavailable_sqlstate(e),
            Self::Xrpc(e) => e.unavailable_reason(),
            _ => None,
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        if !matches!(self, Self::Xrpc(_)) {
            // `Display` is hygienic by construction (see the type's docs).
            tracing::error!(event = "internal_error", error = %self);
        }
        self.to_xrpc().into_response()
    }
}

/// `Result` with [`enum@Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    async fn body_json(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    #[tokio::test]
    async fn wire_shape_with_message() {
        let resp = XrpcError::invalid_request("bad cursor").into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()["content-type"],
            "application/json",
            "XRPC errors are JSON"
        );
        assert_eq!(
            body_json(resp).await,
            serde_json::json!({"error": "InvalidRequest", "message": "bad cursor"})
        );
    }

    #[tokio::test]
    async fn wire_shape_without_message_omits_the_key() {
        let resp =
            XrpcError::new(StatusCode::NOT_FOUND, "RecordNotFound", None::<&str>).into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body = body_json(resp).await;
        assert_eq!(body, serde_json::json!({"error": "RecordNotFound"}));
        assert!(body.get("message").is_none());
    }

    #[tokio::test]
    async fn named_constructors_have_their_status_and_name() {
        for (e, status, name) in [
            (
                XrpcError::authentication_required(),
                401,
                "AuthenticationRequired",
            ),
            (
                XrpcError::method_not_implemented(),
                501,
                "MethodNotImplemented",
            ),
            (
                XrpcError::bad_request("SubjectOutOfScope", "x"),
                400,
                "SubjectOutOfScope",
            ),
            (
                XrpcError::unavailable("ScopeUnavailable", "x"),
                503,
                "ScopeUnavailable",
            ),
            (XrpcError::internal(), 500, "InternalServerError"),
        ] {
            let resp = e.into_response();
            assert_eq!(resp.status().as_u16(), status);
            assert_eq!(body_json(resp).await["error"], name);
        }
    }

    #[tokio::test]
    async fn internal_errors_reach_the_caller_as_fixed_text() {
        let secret = "at://did:plc:secretmarkerzaaaaaaaaaaa/app.bsky.feed.post/1";
        let err = Error::Config(format!("detail {secret}"));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = body_json(resp).await;
        assert_eq!(
            body,
            serde_json::json!({"error": "InternalServerError", "message": "internal error"})
        );
        assert!(!body.to_string().contains("secretmarker"));
    }

    #[tokio::test]
    async fn xrpc_variant_passes_through() {
        let err = Error::from(XrpcError::bad_request("UnsupportedEvent", "unsupported"));
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(resp).await["error"], "UnsupportedEvent");
    }

    #[test]
    fn database_error_display_is_the_sqlstate_only() {
        let e = Error::from(sqlx::Error::RowNotFound);
        assert_eq!(e.to_string(), "database error (sqlstate none)");
    }

    #[test]
    fn exit_codes() {
        assert_eq!(
            [
                exit::CONFIG,
                exit::DATABASE,
                exit::NO_SCOPE,
                exit::RESTORE_DONE_REFUSED,
                exit::SIGNAL
            ],
            [78, 70, 69, 65, 134]
        );
    }
}
