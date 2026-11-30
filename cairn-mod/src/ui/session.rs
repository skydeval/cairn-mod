//! UI sessions and CSRF.
//!
//! - A session is a `ui_session` row keyed by the SHA-256 of a random
//!   32-byte token; the browser holds the token in the `cairn_session`
//!   cookie (`HttpOnly; Secure; SameSite=Strict; Path=/ui`). It lasts 12 h
//!   from sign-in, absolute (`expires_at`, database clock), never extended.
//! - Every request re-checks that the DID may still sign in (an effective
//!   assignment on some labeler): a removed or disabled
//!   member's session is refused (and deleted). Its grants are those on the
//!   session's labeler; a member with none there is refused the page.
//! - **CSRF:** the token is derived from the session token
//!   (`base64url(SHA-256("cairn-csrf" || session token))`), rendered into
//!   every form and required on every state-changing request, as the
//!   `csrf` form field or the `X-CSRF-Token` header; the row keeps its hash
//!   (`csrf_token_hash`). Compared in constant time.
//!
//! The `ui_session` columns are the schema's own (`token_hash`, `did`,
//! `csrf_token_hash`, `created_at`, `expires_at`); nothing else is kept.

use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::auth::roles::{self, Grants};

/// The session cookie's name.
pub const COOKIE: &str = "cairn_session";
/// A session's absolute lifetime.
pub const LIFETIME_SECS: i64 = 12 * 3600;
/// The CSRF header.
pub const CSRF_HEADER: &str = "x-csrf-token";

fn hash(s: &str) -> Vec<u8> {
    Sha256::digest(s.as_bytes()).to_vec()
}

/// The row key of a session token.
pub fn token_hash(token: &str) -> Vec<u8> {
    hash(token)
}

/// Whether `submitted` equals `expected` (constant time).
pub fn same_token(submitted: &str, expected: &str) -> bool {
    let (a, b) = (submitted.as_bytes(), expected.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The CSRF token of a session token.
pub fn csrf_of(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"cairn-csrf");
    h.update(token.as_bytes());
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// The `Set-Cookie` value for a new session.
pub fn set_cookie(token: &str) -> String {
    format!(
        "{COOKIE}={token}; HttpOnly; Secure; SameSite=Strict; Path=/ui; Max-Age={LIFETIME_SECS}"
    )
}

/// The `Set-Cookie` value that clears the session cookie.
pub fn clear_cookie() -> String {
    format!("{COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/ui; Max-Age=0")
}

/// The session token from the request's cookies.
pub fn token_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_owned())
        .filter(|v| !v.is_empty())
}

/// A signed-in moderator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The member's DID.
    pub did: String,
    /// Its current grants on the session's labeler.
    pub role: Grants,
    /// The CSRF token to render into forms.
    pub csrf: String,
    /// The selected labeler (`ui_session.labeler_id`): the
    /// moderation screens read and write its case space.
    pub labeler_id: i64,
    token: String,
}

impl Session {
    /// Whether `submitted` is this session's CSRF token (constant time).
    pub fn csrf_ok(&self, submitted: Option<&str>) -> bool {
        let Some(s) = submitted else {
            return false;
        };
        let (a, b) = (s.as_bytes(), self.csrf.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }

    /// This session acting on labeler `labeler_id` for one request (another
    /// layer of its labeler, [`super::layer`]); the stored selection is not
    /// changed.
    #[must_use]
    pub fn seated_on(&self, labeler_id: i64) -> Self {
        Self {
            labeler_id,
            ..self.clone()
        }
    }

    /// The session token's hash (the row key).
    pub fn key(&self) -> Vec<u8> {
        hash(&self.token)
    }
}

/// Create a session for `did`; returns the cookie token.
///
/// # Errors
///
/// A database error.
pub async fn create(pool: &PgPool, did: &str) -> Result<String, sqlx::Error> {
    let token = URL_SAFE_NO_PAD.encode(proto_blue::crypto::random_bytes(32));
    sqlx::query(
        // One read of the database clock for both times.
        "INSERT INTO ui_session (token_hash, did, csrf_token_hash, created_at, expires_at)
         SELECT $1, $2, $3, t.now, t.now + make_interval(secs => $4)
         FROM (SELECT clock_timestamp() AS now) t",
    )
    .bind(hash(&token))
    .bind(did)
    .bind(hash(&csrf_of(&token)))
    .bind(LIFETIME_SECS as f64)
    .execute(pool)
    .await?;
    Ok(token)
}

/// What the request's session cookie stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// No unexpired session (or it just ended).
    None,
    /// A member who may sign in but holds no effective assignment on the
    /// session's labeler.
    NoRoleHere,
    /// A member with grants on the session's labeler.
    Member(Session),
}

/// The session the request carries: unexpired, of a member who may still
/// sign in (a session whose member has lost every
/// effective assignment ends at its next request), with its grants on the
/// session's labeler.
///
/// # Errors
///
/// A database error.
pub async fn standing(pool: &PgPool, headers: &HeaderMap) -> Result<Standing, sqlx::Error> {
    let Some(token) = token_of(headers) else {
        return Ok(Standing::None);
    };
    // A session on a disabled or deleted labeler falls back to the primary:
    // nobody acts as such a labeler.
    let row: Option<(String, i64)> = sqlx::query_as(
        "SELECT s.did,
                CASE WHEN l.state IN ('retired', 'deleted') THEN 1 ELSE s.labeler_id END
         FROM ui_session s LEFT JOIN labeler l ON l.id = s.labeler_id
         WHERE s.token_hash = $1 AND s.expires_at > clock_timestamp()",
    )
    .bind(hash(&token))
    .fetch_optional(pool)
    .await?;
    let Some((did, labeler)) = row else {
        return Ok(Standing::None);
    };
    if !roles::can_sign_in(pool, &did).await? {
        // No effective assignment anywhere: the session ends.
        sqlx::query("DELETE FROM ui_session WHERE did = $1")
            .bind(&did)
            .execute(pool)
            .await?;
        return Ok(Standing::None);
    }
    let mut conn = pool.acquire().await?;
    Ok(match roles::grants_on(&mut conn, &did, labeler).await? {
        Some(role) => Standing::Member(Session {
            did,
            role,
            labeler_id: labeler,
            csrf: csrf_of(&token),
            token,
        }),
        None => Standing::NoRoleHere,
    })
}

/// The session the request carries, when its member holds grants on the
/// session's labeler ([`standing`]).
///
/// # Errors
///
/// A database error.
pub async fn current(pool: &PgPool, headers: &HeaderMap) -> Result<Option<Session>, sqlx::Error> {
    Ok(match standing(pool, headers).await? {
        Standing::Member(s) => Some(s),
        _ => None,
    })
}

/// End a session.
///
/// # Errors
///
/// A database error.
pub async fn end(pool: &PgPool, s: &Session) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ui_session WHERE token_hash = $1")
        .bind(s.key())
        .execute(pool)
        .await?;
    Ok(())
}
