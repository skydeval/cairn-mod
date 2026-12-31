//! The reads a moderation service passes to its AppView, for members
//! holding `cases.view`:
//!
//! - `app.bsky.feed.getPostVersions?uri=`: a post's version history;
//! - `app.bsky.unspecced.getAtmosphereRecordView?uri=&cid=`: the hydrated
//!   view of one record of any app, at one version when `cid` is given,
//!   with the caller's `atproto-accept-labelers`;
//!
//! and `post_version`, one earlier version of a post for `getRecord`.
//!
//! The subject screen's network pages also read a profile, an account's
//! followers and follows and a post's likes ([`profile`], [`people`]), as
//! anyone signed out may, with no token at all.
//!
//! The post search screen asks its own AppView, `search_appview_url`, and no
//! other ([`search_posts`]). A search that names a kryphocron or Umbrae post
//! is asked of nobody, and one the AppView does not take from cairn says so.
//!
//! **Where.** The rest ask only the two `[hydration]` AppViews, `appview_url` then
//! `fallback_appview_url`, the second when the first gives no usable
//! answer: a caller chooses the record, never the host. Each call is
//! signed as the service, for the method and for the DID of the AppView it
//! goes to (`appview_did`), so a token is of no use anywhere else. The
//! caller's own token is never sent on. One AppView has at most 10 s in all
//! and 2 MiB an answer.
//!
//! **Asked again unsigned.** An AppView answers a signed call as that
//! account sees the network, so an author who blocks the service hides
//! their posts from it. A signed `getPostVersions` refused with `NotFound`
//! or `401` is asked once more of the same AppView with no token, as anyone
//! signed out may ask it. `getAtmosphereRecordView` takes no unsigned call.
//!
//! **Which records.** Public ones. A kryphocron post, anything in the
//! Umbrae family and a collection cairn does not take as public is answered
//! from its address alone, as a record nobody has: nothing is asked of an
//! AppView or of the database, so the answer is the same whether it exists.
//! In an AppView's answer such a post, embedded in a view, is replaced by
//! the "not found" view, and left out of the associated records.
//!
//! **Answers.** A usable one is a `200` about the record asked. An AppView's
//! refusal (`400` or `404` with an XRPC error) is passed on when no other
//! AppView answers and none failed; an AppView without the method is passed
//! over; anything else is `502 UpstreamFailure`. Nothing is stored, and no
//! answer is logged.

#![deny(clippy::wildcard_enum_match_arm)]

use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use super::moderation::Params;
use super::{AppState, caller, compat};
use crate::auth::roles::{Permission, require};
use crate::clients::appview::{
    AppviewClient, GET_FOLLOWERS, GET_FOLLOWS, GET_LIKES, GET_PROFILE, SEARCH_POSTS, SIGNED_LIMITS,
};
use crate::clients::did::Freshness;
use crate::clients::http::Answer;
use crate::config::{NormalizedUrl, normalize_url};
use crate::error::XrpcError;
use crate::model::cid::canonical_text;
use crate::model::labeler::umbrae_gate;
use crate::model::opened;
use crate::model::record::{check_version, value_to_json};
use crate::model::subject::{CollectionTier, Subject, SubjectKind, umbrae_uri};

/// `app.bsky.feed.getPostVersions`.
pub const GET_POST_VERSIONS: &str = "app.bsky.feed.getPostVersions";
/// `app.bsky.unspecced.getAtmosphereRecordView`.
pub const GET_ATMOSPHERE_RECORD_VIEW: &str = "app.bsky.unspecced.getAtmosphereRecordView";
/// The caller's labelers, sent on with `getAtmosphereRecordView`.
pub const ACCEPT_LABELERS: &str = "atproto-accept-labelers";

/// The longest `atproto-accept-labelers` sent on, in bytes.
const MAX_LABELERS_BYTES: usize = 4096;
/// The longest error name passed on, in characters.
const NAME_MAX: usize = 100;
/// The longest refusal message passed on, in characters.
const MESSAGE_MAX: usize = 300;
/// The longest page cursor sent on, in bytes.
const MAX_CURSOR: usize = 1024;
/// The accounts one page of [`people`] asks for.
pub const PEOPLE_PAGE: usize = 50;
/// The error of a search whose AppView takes none from this cairn.
pub const SEARCH_NOT_ALLOWED: &str = "SearchNotAllowed";
/// The post collection.
const POST: &str = "app.bsky.feed.post";

/// What a `uri` parameter names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    /// A public record, by its collection.
    Public(String),
    /// Something never asked for: a kryphocron post, anything of Umbrae, a
    /// chat subject or a collection cairn refuses.
    Closed,
    /// Not the address of one record under a DID.
    NotARecord,
}

fn asked(uri: &str) -> Asked {
    if opened::is_guarded(uri) {
        return Asked::Closed;
    }
    match Subject::parse_live(uri, None) {
        Ok(s) if s.to_param() != uri => Asked::NotARecord,
        Ok(s) => match s.kind() {
            SubjectKind::Record(r) if r.tier() == CollectionTier::Public => {
                Asked::Public(r.collection().to_owned())
            }
            SubjectKind::Account => Asked::NotARecord,
            SubjectKind::Record(_)
            | SubjectKind::Message { .. }
            | SubjectKind::Convo { .. }
            | SubjectKind::Umbrae(_) => Asked::Closed,
        },
        Err(_) => match Subject::parse_stored(uri) {
            Ok(s) if matches!(s.kind(), SubjectKind::Account) => Asked::NotARecord,
            Ok(_) => Asked::Closed,
            Err(_) => Asked::NotARecord,
        },
    }
}

/// The DID a token for the AppView at `url` is addressed to: the
/// `[[enforcement.appview]]` target's with that URL; `[prism]`'s, when its
/// DID document names that URL; else the `did:web` of the URL's own host.
/// Each is the DID of the host the token is sent to.
async fn appview_did(st: &AppState, url: &NormalizedUrl) -> String {
    if let Some(t) = st
        .config
        .enforcement
        .appview
        .iter()
        .find(|t| t.current.url == *url)
    {
        return t.current.did.as_str().to_owned();
    }
    let prism = &st.config.prism;
    if prism.is_set()
        && prism.url.as_ref().is_none_or(|u| u == url)
        && let Ok(doc) = st
            .auth
            .resolver()
            .resolve(prism.did.as_str(), Freshness::Cached)
            .await
        && doc
            .appview_endpoint()
            .and_then(|e| normalize_url(e.as_str()).ok())
            .is_some_and(|e| e == *url)
    {
        return prism.did.as_str().to_owned();
    }
    format!("did:web:{}", url.authority().replace(':', "%3A"))
}

/// One AppView's answer.
#[derive(Debug)]
enum Sorted {
    /// The body of a `200`.
    Answer(Value),
    /// Its refusal, to pass on.
    Refused(XrpcError),
    /// It does not serve the method.
    Unserved,
    /// It does not take the call from cairn: `401` or `403`.
    Barred,
    /// Anything else.
    Failed,
}

/// Whether `name` is an XRPC error's name: a short identifier.
fn is_error_name(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn sort(a: &Answer) -> Sorted {
    let body: Option<Value> = serde_json::from_slice(&a.body).ok();
    let name = body
        .as_ref()
        .and_then(|b| b.get("error"))
        .and_then(Value::as_str);
    match (a.status, &body, name) {
        (200, Some(b), _) if b.is_object() => Sorted::Answer(b.clone()),
        (501, ..) | (_, _, Some("MethodNotImplemented")) => Sorted::Unserved,
        (401 | 403, ..) => Sorted::Barred,
        (400 | 404, Some(b), Some(name)) if is_error_name(name) => {
            let message = b
                .get("message")
                .and_then(Value::as_str)
                .map(|m| m.chars().take(MESSAGE_MAX).collect::<String>());
            Sorted::Refused(XrpcError::new(
                StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_REQUEST),
                name.to_owned(),
                message,
            ))
        }
        _ => Sorted::Failed,
    }
}

/// One call's answer, sorted, with its status (0 for none).
fn sorted(nsid: &str, host: &url::Url, r: Result<Answer, String>) -> (u16, Sorted) {
    match r {
        Ok(a) => {
            let sorted = sort(&a);
            if !matches!(sorted, Sorted::Answer(_)) {
                tracing::debug!(
                    event = "appview_read_unanswered",
                    method = nsid,
                    host = host.as_str(),
                    status = a.status
                );
            }
            (a.status, sorted)
        }
        Err(e) => {
            tracing::debug!(event = "appview_read_failed", method = nsid,
                            host = host.as_str(), error = %e);
            (0, Sorted::Failed)
        }
    }
}

/// How a read is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    /// Signed only.
    Signed,
    /// Signed, then unsigned when the answer is hidden (module docs).
    SignedThenNone,
    /// Unsigned only.
    None,
}

/// One read to pass to the AppViews.
#[derive(Debug, Clone, Copy)]
struct Read<'a> {
    nsid: &'static str,
    params: &'a [(&'a str, &'a str)],
    labelers: Option<&'a HeaderValue>,
    token: Token,
}

/// `r` at the AppView `host`, whose DID is `did`, asked again unsigned as
/// the module docs say. An AppView that takes no unsigned call leaves its
/// signed answer standing.
async fn ask_one(client: &AppviewClient, host: &url::Url, did: &str, r: Read<'_>) -> Sorted {
    if r.token == Token::None {
        let open = client.unsigned_read(host, r.nsid, r.params).await;
        return sorted(r.nsid, host, open).1;
    }
    let signed = client
        .signed_read(host, did, r.nsid, r.params, r.labelers)
        .await;
    let (status, first) = sorted(r.nsid, host, signed);
    let hidden = match &first {
        Sorted::Refused(e) => e.body().error == "NotFound",
        Sorted::Barred => status == 401,
        Sorted::Answer(_) | Sorted::Unserved | Sorted::Failed => false,
    };
    if !(r.token == Token::SignedThenNone && hidden) {
        return first;
    }
    let unsigned = client.unsigned_read(host, r.nsid, r.params).await;
    match sorted(r.nsid, host, unsigned) {
        (401, _) | (_, Sorted::Unserved) => first,
        (_, second) => second,
    }
}

/// `r` at the `[hydration]` AppViews in order (module docs): the first
/// answer `usable` accepts.
async fn ask(
    st: &AppState,
    r: Read<'_>,
    usable: impl Fn(&Value) -> bool,
) -> Result<Value, XrpcError> {
    let h = &st.config.hydration;
    let fallback = Some(&h.fallback_appview_url).filter(|f| h.appview_url.as_ref() != Some(*f));
    ask_of(st, h.appview_url.iter().chain(fallback), r, usable).await
}

/// [`ask`], of the AppViews `urls`.
async fn ask_of(
    st: &AppState,
    urls: impl Iterator<Item = &NormalizedUrl>,
    r: Read<'_>,
    usable: impl Fn(&Value) -> bool,
) -> Result<Value, XrpcError> {
    let (mut refused, mut failed) = (None, false);
    for url in urls {
        match ask_host(st, url, r).await? {
            Sorted::Answer(v) if usable(&v) => return Ok(v),
            Sorted::Refused(e) => refused = Some(e),
            Sorted::Unserved => {}
            Sorted::Answer(_) | Sorted::Barred | Sorted::Failed => failed = true,
        }
    }
    match refused {
        Some(e) if !failed => Err(e),
        Some(_) | None => Err(no_answer()),
    }
}

/// `502 UpstreamFailure`.
fn no_answer() -> XrpcError {
    XrpcError::new(
        StatusCode::BAD_GATEWAY,
        "UpstreamFailure",
        Some("the AppView did not answer"),
    )
}

/// `r` at the one AppView `url`, in the time it has.
async fn ask_host(st: &AppState, url: &NormalizedUrl, r: Read<'_>) -> Result<Sorted, XrpcError> {
    let client = st.appview.as_ref().ok_or_else(|| {
        tracing::error!(event = "appview_client_missing");
        XrpcError::internal()
    })?;
    let host = url::Url::parse(url.as_str()).map_err(|_| XrpcError::internal())?;
    let did = match r.token {
        Token::None => String::new(),
        Token::Signed | Token::SignedThenNone => appview_did(st, url).await,
    };
    let one = ask_one(client, &host, &did, r);
    Ok(tokio::time::timeout(SIGNED_LIMITS.timeout, one)
        .await
        .unwrap_or(Sorted::Failed))
}

/// `v`, a view an AppView made, with every kryphocron post and everything
/// of Umbrae in it replaced by the "not found" view. A bare reference
/// (`uri` and `cid`) stays: it is the public record's own.
fn close_guarded(v: &mut Value) {
    match v {
        Value::Object(m) => {
            let guarded = m
                .get("uri")
                .and_then(Value::as_str)
                .filter(|u| opened::is_guarded(u))
                .map(str::to_owned);
            match guarded {
                Some(uri)
                    if m.keys()
                        .any(|k| !matches!(k.as_str(), "uri" | "cid" | "$type")) =>
                {
                    *v = json!({
                        "$type": "app.bsky.embed.record#viewNotFound",
                        "uri": uri,
                        "notFound": true,
                    });
                }
                Some(_) | None => m.values_mut().for_each(close_guarded),
            }
        }
        Value::Array(a) => a.iter_mut().for_each(close_guarded),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Whether `v` is a `getPostVersions` answer about `uri` alone.
fn versions_of(uri: &str, v: &Value) -> bool {
    v["uri"].as_str() == Some(uri)
        && v["versions"].as_array().is_some_and(|a| {
            a.iter().all(|p| {
                p["uri"].as_str() == Some(uri) && p["cid"].is_string() && p["record"].is_object()
            })
        })
}

/// `400 NotFound` "Post not found", as an AppView answers for no such post.
fn post_not_found() -> XrpcError {
    XrpcError::bad_request("NotFound", "Post not found")
}

/// The `getPostVersions` answer for `uri`.
///
/// # Errors
///
/// `400 InvalidRequest` for what is not an AT-URI; `400 NotFound` for
/// anything but a public post, and as an AppView answers; `502
/// UpstreamFailure`.
pub async fn post_versions(st: &AppState, uri: &str) -> Result<Value, XrpcError> {
    match asked(uri) {
        Asked::Public(c) if c == POST => {}
        Asked::NotARecord if proto_blue::syntax::AtUri::new(uri).is_err() => {
            return Err(XrpcError::invalid_request("uri must be an AT-URI"));
        }
        Asked::Public(_) | Asked::Closed | Asked::NotARecord => return Err(post_not_found()),
    }
    let read = Read {
        nsid: GET_POST_VERSIONS,
        params: &[("uri", uri)],
        labelers: None,
        token: Token::SignedThenNone,
    };
    let mut v = ask(st, read, |v| versions_of(uri, v)).await?;
    for post in v["versions"].as_array_mut().into_iter().flatten() {
        let record = compat::compat_value(POST, post["record"].take());
        close_guarded(post);
        post["record"] = record;
    }
    Ok(v)
}

/// The version `cid` of the public post `uri` from its history, with the
/// CID recomputed from the value: its canonical CID and its value as a
/// compat answer carries it. `None` for anything else, whatever the reason.
pub(crate) async fn post_version(st: &AppState, uri: &str, cid: &str) -> Option<(String, Value)> {
    let cid = crate::model::cid::RecordCid::parse(cid).ok()?.canonical();
    let v = post_versions(st, uri).await.ok()?;
    let post = v["versions"]
        .as_array()?
        .iter()
        .find(|p| p["cid"].as_str().and_then(canonical_text).as_deref() == Some(&cid))?;
    let checked = check_version(&post["record"], Some(&cid))
        .inspect_err(|_| {
            tracing::warn!(event = "post_version_cid_unverified", uri);
        })
        .ok()?;
    let value = compat::compat_value(POST, value_to_json(&checked.value));
    Some((cid, value))
}

/// Whether `v` is a `getAtmosphereRecordView` answer that can be about
/// `uri` (at `cid`): the record comes first in `associatedRefs`, which a
/// view never comes without, and the two associated lists match.
fn view_of(uri: &str, cid: Option<&str>, v: &Value) -> bool {
    if v.get("view").is_some_and(|w| !w.is_object()) {
        return false;
    }
    let none = Vec::new();
    let list = |k: &str| match v.get(k) {
        None => Some(&none),
        Some(l) => l.as_array(),
    };
    let (Some(refs), Some(records)) = (list("associatedRefs"), list("associatedRecords")) else {
        return false;
    };
    refs.len() == records.len()
        && refs.iter().all(|r| r["uri"].is_string())
        && match refs.first() {
            None => v.get("view").is_none(),
            Some(r) => {
                r["uri"].as_str() == Some(uri)
                    && cid.is_none_or(|c| {
                        r["cid"].as_str().and_then(canonical_text).as_deref() == Some(c)
                    })
            }
        }
}

/// The `getAtmosphereRecordView` answer for `uri` (at `cid`), `{}` for a
/// record that is missing or closed.
///
/// # Errors
///
/// `400 InvalidRequest` for what is not the address of one record under a
/// DID, or a `cid` that is not a CID; an AppView's refusal; `502
/// UpstreamFailure`.
pub async fn atmosphere_record_view(
    st: &AppState,
    uri: &str,
    cid: Option<&str>,
    labelers: Option<&HeaderValue>,
) -> Result<Value, XrpcError> {
    let cid = cid
        .map(|c| canonical_text(c).ok_or_else(|| XrpcError::invalid_request("cid must be a CID")))
        .transpose()?;
    match asked(uri) {
        Asked::Public(_) => {}
        Asked::Closed => return Ok(json!({})),
        Asked::NotARecord => {
            return Err(XrpcError::invalid_request(
                "uri must be a complete DID-based record URI",
            ));
        }
    }
    let mut params = vec![("uri", uri)];
    params.extend(cid.as_deref().map(|c| ("cid", c)));
    let read = Read {
        nsid: GET_ATMOSPHERE_RECORD_VIEW,
        params: &params,
        labelers,
        token: Token::Signed,
    };
    let mut v = ask(st, read, |v| view_of(uri, cid.as_deref(), v)).await?;
    if let Some(view) = v.get_mut("view") {
        close_guarded(view);
    }
    let taken = |v: &mut Value, k: &str| {
        v.get_mut(k)
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default()
    };
    if v.get("associatedRefs").is_some() {
        let (refs, records) = (
            taken(&mut v, "associatedRefs"),
            taken(&mut v, "associatedRecords"),
        );
        let (refs, records): (Vec<Value>, Vec<Value>) = refs
            .into_iter()
            .zip(records)
            .filter_map(|(r, record)| match asked(r["uri"].as_str()?) {
                Asked::Public(c) => Some((r, compat::compat_value(&c, record))),
                Asked::Closed | Asked::NotARecord => None,
            })
            .unzip();
        v["associatedRefs"] = refs.into();
        v["associatedRecords"] = records.into();
    }
    Ok(v)
}

/// The AppView's profile of the account `did`.
///
/// # Errors
///
/// `400 InvalidRequest` for what is not a DID; an AppView's refusal; `502
/// UpstreamFailure`.
pub async fn profile(st: &AppState, did: &str) -> Result<Value, XrpcError> {
    account(did)?;
    let read = Read {
        nsid: GET_PROFILE,
        params: &[("actor", did)],
        labelers: None,
        token: Token::None,
    };
    ask(st, read, |v| v["did"].as_str() == Some(did)).await
}

/// `400 InvalidRequest` unless `did` names an account.
fn account(did: &str) -> Result<(), XrpcError> {
    match Subject::parse_live(did, None) {
        Ok(s) if matches!(s.kind(), SubjectKind::Account) && s.to_param() == did => Ok(()),
        Ok(_) | Err(_) => Err(XrpcError::invalid_request("actor must be a DID")),
    }
}

/// A list of accounts an AppView keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum List {
    /// Who follows an account.
    Followers,
    /// Whom an account follows.
    Follows,
    /// Who liked a public post.
    Likes,
}

/// One account in a [`People`] page, in the AppView's words.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Person {
    /// The account.
    pub did: String,
    /// Its handle, or empty.
    pub handle: String,
    /// Its display name, or empty.
    pub name: String,
}

/// One page of a [`List`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct People {
    /// The accounts, at most [`PEOPLE_PAGE`].
    pub people: Vec<Person>,
    /// The next page's cursor.
    pub cursor: Option<String>,
}

/// `v[key]` cut to `max` characters, or empty.
fn cut(v: &Value, key: &str, max: usize) -> String {
    v[key]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(max)
        .collect()
}

/// One page of `list` of `subject`: a DID, or a public post's address for
/// [`List::Likes`].
///
/// # Errors
///
/// `400 InvalidRequest` for a subject or a cursor of another shape; `400
/// NotFound` for a post that is not public, asked of nobody; an AppView's
/// refusal; `502 UpstreamFailure`.
pub async fn people(
    st: &AppState,
    list: List,
    subject: &str,
    cursor: Option<&str>,
) -> Result<People, XrpcError> {
    let (nsid, param, key) = match list {
        List::Followers => (GET_FOLLOWERS, "actor", "followers"),
        List::Follows => (GET_FOLLOWS, "actor", "follows"),
        List::Likes => (GET_LIKES, "uri", "likes"),
    };
    match list {
        List::Followers | List::Follows => account(subject)?,
        List::Likes if asked(subject) != Asked::Public(POST.to_owned()) => {
            return Err(post_not_found());
        }
        List::Likes => {}
    }
    if cursor.is_some_and(|c| c.len() > MAX_CURSOR || c.chars().any(char::is_control)) {
        return Err(XrpcError::invalid_request("cursor is not usable"));
    }
    let limit = PEOPLE_PAGE.to_string();
    let mut params = vec![(param, subject), ("limit", limit.as_str())];
    params.extend(cursor.map(|c| ("cursor", c)));
    let read = Read {
        nsid,
        params: &params,
        labelers: None,
        token: Token::None,
    };
    let v = ask(st, read, |v| {
        let about = match list {
            List::Followers | List::Follows => &v["subject"]["did"],
            List::Likes => &v["uri"],
        };
        about.as_str() == Some(subject) && v[key].is_array()
    })
    .await?;
    let people = v[key]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| match list {
            List::Followers | List::Follows => p,
            List::Likes => &p["actor"],
        })
        .filter(|p| p["did"].as_str().is_some_and(|d| account(d).is_ok()))
        .take(PEOPLE_PAGE)
        .map(person)
        .collect();
    let cursor = next_cursor(&v);
    Ok(People { people, cursor })
}

/// The account in the profile view `p`.
fn person(p: &Value) -> Person {
    Person {
        did: cut(p, "did", usize::MAX),
        handle: Some(cut(p, "handle", 253))
            .filter(|h| h != "handle.invalid")
            .unwrap_or_default(),
        name: cut(p, "displayName", 200),
    }
}

/// The next page's cursor in the answer `v`.
fn next_cursor(v: &Value) -> Option<String> {
    v["cursor"]
        .as_str()
        .filter(|c| !c.is_empty() && c.len() <= MAX_CURSOR)
        .map(str::to_owned)
}

/// The posts one page of [`search_posts`] asks for.
pub const SEARCH_PAGE: usize = 50;
/// The longest search, in characters.
pub const MAX_SEARCH: usize = 300;
/// The longest text of a found post kept, in characters.
const FOUND_TEXT: usize = 5000;

/// The order of a search's posts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// The AppView's best first.
    Top,
    /// The newest first.
    Latest,
}

impl Order {
    /// Its `sort` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Top => "top",
            Self::Latest => "latest",
        }
    }
}

/// A public post a search found, in the AppView's words.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FoundPost {
    /// Its address.
    pub uri: String,
    /// Who wrote it.
    pub author: Person,
    /// Its text, or empty.
    pub text: String,
    /// When it was written, in words, or empty.
    pub when: String,
    /// What is attached, in words, or empty.
    pub media: String,
    /// The alt texts of its media.
    pub alts: Vec<String>,
}

impl FoundPost {
    /// Its first words, to tell it from the author's others.
    #[must_use]
    pub fn first_words(&self) -> String {
        let words: Vec<&str> = self.text.split_whitespace().take(8).collect();
        words.join(" ").chars().take(80).collect()
    }
}

/// One page of a search.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// The posts, at most [`SEARCH_PAGE`].
    pub posts: Vec<FoundPost>,
    /// The next page's cursor.
    pub cursor: Option<String>,
}

/// Whether `uri` is the address of a public post.
#[must_use]
pub fn is_public_post(uri: &str) -> bool {
    asked(uri) == Asked::Public(POST.to_owned())
}

/// What is attached to the post `record`, in words.
fn media_words(record: &Value) -> String {
    let embed = &record["embed"];
    let mut out: Vec<String> = Vec::new();
    for e in [embed, &embed["media"]] {
        let pictures = ["images", "items"]
            .iter()
            .filter_map(|k| e[*k].as_array())
            .map(Vec::len)
            .sum::<usize>();
        match pictures {
            0 => {}
            1 => out.push("1 picture".to_owned()),
            n => out.push(format!("{n} pictures")),
        }
        if e["video"].is_object() {
            out.push("a video".to_owned());
        }
        if e["external"].is_object() {
            out.push("a link card".to_owned());
        }
    }
    if embed["record"].is_object() {
        out.push("a quote".to_owned());
    }
    out.join(", ")
}

/// One page of the public posts matching `q`, from `[hydration]
/// search_appview_url`. What the AppView answers beside public posts is left
/// out.
///
/// # Errors
///
/// `400 InvalidRequest` for a search or a cursor of another shape, or one
/// that names a kryphocron or Umbrae post, asked of nobody; `501
/// MethodNotImplemented` without a source; the AppView's refusal; `502`
/// [`SEARCH_NOT_ALLOWED`] from one that takes no search from cairn; `502
/// UpstreamFailure`.
pub async fn search_posts(
    st: &AppState,
    q: &str,
    order: Order,
    cursor: Option<&str>,
) -> Result<Found, XrpcError> {
    let Some(source) = &st.config.hydration.search_appview_url else {
        return Err(XrpcError::new(
            StatusCode::NOT_IMPLEMENTED,
            "MethodNotImplemented",
            Some("no post search is set up"),
        ));
    };
    if q.is_empty() || q.chars().count() > MAX_SEARCH || q.chars().any(char::is_control) {
        return Err(XrpcError::invalid_request("the search is not usable"));
    }
    if guarded_words(q) {
        return Err(XrpcError::invalid_request(
            "a search can't name a kryphocron or Umbrae post",
        ));
    }
    if cursor.is_some_and(|c| {
        c.len() > MAX_CURSOR || c.chars().any(char::is_control) || guarded_words(c)
    }) {
        return Err(XrpcError::invalid_request("cursor is not usable"));
    }
    let limit = SEARCH_PAGE.to_string();
    let mut params = vec![
        ("q", q),
        ("sort", order.as_str()),
        ("limit", limit.as_str()),
    ];
    params.extend(cursor.map(|c| ("cursor", c)));
    let read = Read {
        nsid: SEARCH_POSTS,
        params: &params,
        labelers: None,
        token: Token::SignedThenNone,
    };
    let v = match ask_host(st, source, read).await? {
        Sorted::Answer(v) if v["posts"].is_array() => v,
        Sorted::Refused(e) if e.body().error != "XRPCNotSupported" => return Err(e),
        Sorted::Barred | Sorted::Unserved | Sorted::Refused(_) => {
            return Err(search_barred(source));
        }
        Sorted::Answer(_) | Sorted::Failed => return Err(no_answer()),
    };
    SEARCH_BARRED.store(false, Ordering::Relaxed);
    let posts = v["posts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| {
            // A public post, by the author the AppView names.
            p["uri"].as_str().is_some_and(|u| {
                is_public_post(u)
                    && p["author"]["did"]
                        .as_str()
                        .is_some_and(|d| u.starts_with(&format!("at://{d}/")))
            })
        })
        .take(SEARCH_PAGE)
        .map(|p| FoundPost {
            uri: cut(p, "uri", usize::MAX),
            author: person(&p["author"]),
            text: cut(&p["record"], "text", FOUND_TEXT),
            when: crate::ui::preview::long_time(
                p["record"]["createdAt"].as_str().unwrap_or_default(),
            ),
            media: media_words(&p["record"]),
            alts: crate::ui::network::alts_of(&p["record"]),
        })
        .collect();
    Ok(Found {
        posts,
        cursor: next_cursor(&v),
    })
}

/// The search's AppView refused the last search: logged once, until one is
/// answered.
static SEARCH_BARRED: AtomicBool = AtomicBool::new(false);

/// `502` [`SEARCH_NOT_ALLOWED`], said once in the log, without the search.
fn search_barred(source: &NormalizedUrl) -> XrpcError {
    if !SEARCH_BARRED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            event = "search_appview_refuses",
            appview = source.as_str(),
            "the AppView in [hydration] search_appview_url takes no post search from this cairn; \
             name another"
        );
    }
    XrpcError::new(
        StatusCode::BAD_GATEWAY,
        SEARCH_NOT_ALLOWED,
        Some("the AppView named for the search does not let this cairn search"),
    )
}

/// Whether `q` names a kryphocron or Umbrae post anywhere in it, in any case
/// and however often it is percent-encoded: by an Umbrae address
/// ([`umbrae_gate::contains_umbrae_uri`], the check notes have), by a
/// collection of either family as part of a path, with or without its
/// `at://`, or by a client's link to one. Errs towards yes.
fn guarded_words(q: &str) -> bool {
    let mut text = q.to_ascii_lowercase();
    loop {
        if names_guarded(&text) {
            return true;
        }
        // Each decoding uses up escapes, so this ends.
        let next = percent_encoding_off(&text).to_ascii_lowercase();
        if next == text {
            return false;
        }
        text = next;
    }
}

/// The kryphocron and Umbrae collections begin with these.
const GUARDED_FAMILIES: [&str; 2] = ["tools.kryphocron.", "tools.umbrae."];
/// A client's links to a kryphocron and an Umbrae post have one of these
/// after the author ([`crate::ui::manual`]).
const GUARDED_LINKS: [&str; 2] = ["/ppost/", "/hpost/"];

/// [`guarded_words`] of the lower-case `text` as it stands.
fn names_guarded(text: &str) -> bool {
    let in_a_path = |family: &str| {
        text.match_indices(family).any(|(i, _)| {
            let rest = text[i..]
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'));
            text[..i].ends_with('/') || rest.starts_with('/')
        })
    };
    umbrae_uri::contains_umbrae_uri(text)
        || umbrae_gate::contains_umbrae_uri(text)
        || GUARDED_FAMILIES.into_iter().any(in_a_path)
        || GUARDED_LINKS.iter().any(|l| text.contains(l))
}

/// `text` with its `%XX` escapes decoded once, an invalid one kept.
fn percent_encoding_off(text: &str) -> String {
    let b = text.as_bytes();
    let digit = |i: usize| b.get(i).and_then(|c| char::from(*c).to_digit(16));
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], digit(i + 1), digit(i + 2)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push(u8::try_from(hi * 16 + lo).unwrap_or(b'%'));
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The caller's `atproto-accept-labelers`, joined as one header.
fn accept_labelers(headers: &HeaderMap) -> Result<Option<HeaderValue>, XrpcError> {
    let all: Vec<&[u8]> = headers
        .get_all(ACCEPT_LABELERS)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect();
    if all.is_empty() {
        return Ok(None);
    }
    let bad = || XrpcError::invalid_request("the atproto-accept-labelers header is not usable");
    let joined = all.join(&b", "[..]);
    if joined.len() > MAX_LABELERS_BYTES {
        return Err(bad());
    }
    HeaderValue::from_bytes(&joined)
        .map(Some)
        .map_err(|_| bad())
}

/// The `uri` and `cid` parameters, neither given empty.
fn record_params(p: &Params) -> Result<(&str, Option<&str>), XrpcError> {
    if p.has_empty("cid") {
        return Err(XrpcError::invalid_request("cid must be a CID"));
    }
    let uri = p
        .one("uri")
        .ok_or_else(|| XrpcError::invalid_request("uri is required"))?;
    Ok((uri, p.one("cid")))
}

fn answer(r: Result<Value, XrpcError>) -> Response {
    match r {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}

/// `GET /xrpc/app.bsky.feed.getPostVersions`.
async fn get_post_versions(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    answer(
        async {
            let c = caller(&st, &headers, GET_POST_VERSIONS).await?;
            require(c.role, Permission::CasesView)?;
            let p = Params::parse(q.as_deref());
            post_versions(&st, record_params(&p)?.0).await
        }
        .await,
    )
}

/// `GET /xrpc/app.bsky.unspecced.getAtmosphereRecordView`.
async fn get_atmosphere_record_view(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    answer(
        async {
            let c = caller(&st, &headers, GET_ATMOSPHERE_RECORD_VIEW).await?;
            require(c.role, Permission::CasesView)?;
            let p = Params::parse(q.as_deref());
            let (uri, cid) = record_params(&p)?;
            let labelers = accept_labelers(&headers)?;
            atmosphere_record_view(&st, uri, cid, labelers.as_ref()).await
        }
        .await,
    )
}

/// The two methods' routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            &format!("/xrpc/{GET_POST_VERSIONS}"),
            get(get_post_versions),
        )
        .route(
            &format!("/xrpc/{GET_ATMOSPHERE_RECORD_VIEW}"),
            get(get_atmosphere_record_view),
        )
}

#[cfg(test)]
mod tests;
