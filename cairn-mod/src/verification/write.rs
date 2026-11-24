//! Grants and revocations at the verifier's repo, through either path, and
//! the rows they leave.
//!
//! **Choosing the path.** The Locus trust link is tried first
//! (`putLabelerRecord` / `deleteLabelerRecord` at the record's TID rkey),
//! unless it was found closed within the last 24 hours. An answer that says
//! the path is not open here writes nothing: `403 NotManagedByThisCairn`,
//! `KeyNotPinned` or `NotRegisteredLabeler`, `400 AccountManaged`, `400
//! CollectionNotAllowed` (or another `400` naming the rkey: a Locus that does
//! not write verification records yet), `404` and `501`. Then the OAuth
//! session signed in as the verifier, while one is held (an expired one is
//! not open: nothing is written through it); then the app password, when
//! the file's `password_file` is set. The Locus answer is remembered
//! (`verification_write_route`): a path that worked is kept, one that did
//! not is tried again after 24 hours, and `KeyNotPinned` is never
//! remembered. With no path open, the call answers `503
//! VerifierUnavailable` before anything is written.
//!
//! **A grant item** (Ozone's): skipped when cairn's table already holds a
//! valid verification of the subject by the verifier (unrevoked, naming the
//! subject's current handle and display name); refused for
//! `handle.invalid`; else written at a TID chosen before the write and kept
//! for its one retry, so a retried write names the same record: a record
//! already at that key whose value is the one cairn wrote is the grant done,
//! any other is "verification record already exists". Then its row. A
//! failed write leaves no row.
//!
//! **A badge** other than the default one ([`Verifier::award`]) goes the same
//! way, as an `app.nearhorizon.verification.badge` record naming the
//! subject's current handle and display name, through the same two paths;
//! it is skipped only when the same badge is already held validly.
//!
//! **A revoke item** (Ozone's messages): a URI outside the collection (both
//! collections for [`Verifier::remove`]) or the verifier's repo fails; else
//! the record is deleted from its collection (a missing record is done),
//! then the row is marked revoked by the member.

use axum::http::HeaderMap;
use chrono::Utc;
use serde_json::{Value, json};

use super::record::{self, COLLECTION, COLLECTIONS, DEFAULT_BADGE, Fields, HANDLE_INVALID};
use super::session::{self, LoginError, Session};
use super::store::{self, Row};
use super::{UNAVAILABLE, Verifier};
use crate::error::{Error, XrpcError};
use crate::model::labeler::locus::error as locus_error;
use crate::model::labeler::managed::{Managed, WriteError};

/// How long a closed Locus path is remembered.
pub const ROUTE_HOURS: i64 = 24;

/// A grant whose record key already holds another record.
pub const ALREADY_EXISTS: &str = "verification record already exists";

/// One grant asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantInput {
    /// The account.
    pub subject: String,
    /// Its handle, as the record will name it.
    pub handle: String,
    /// Its display name, as the record will name it.
    pub display_name: String,
    /// The record's `createdAt`, when the caller gives one.
    pub created_at: Option<String>,
}

/// What a grant call did.
#[derive(Debug, Clone, Default)]
pub struct Grants {
    /// The rows written.
    pub granted: Vec<Row>,
    /// `(subject, why)` per failed item.
    pub failed: Vec<(String, String)>,
    /// The subjects skipped as already verified.
    pub skipped: Vec<String>,
}

/// What a revoke call did.
#[derive(Debug, Clone, Default)]
pub struct Revocations {
    /// The URIs revoked.
    pub revoked: Vec<String>,
    /// `(uri, why)` per failed item.
    pub failed: Vec<(String, String)>,
}

/// Why a call wrote nothing at all.
#[derive(Debug)]
pub enum CallError {
    /// Neither path works (`503 VerifierUnavailable`).
    Unavailable(String),
    /// A database error.
    Internal(Error),
}

impl CallError {
    /// The XRPC answer.
    pub fn to_xrpc(&self) -> XrpcError {
        match self {
            Self::Unavailable(why) => XrpcError::unavailable(UNAVAILABLE, why.clone()),
            Self::Internal(e) => e.to_xrpc(),
        }
    }
}

impl From<sqlx::Error> for CallError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal(Error::from(e))
    }
}

impl From<Error> for CallError {
    fn from(e: Error) -> Self {
        Self::Internal(e)
    }
}

/// Why one write did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fail {
    /// No path works.
    Unavailable(String),
    /// The OAuth session is not open (nothing written): the next path is
    /// tried.
    Closed(String),
    /// This item failed (the PDS's or Locus's words).
    Item(String),
}

/// What the Locus path answered.
enum Locus {
    /// Written (a create's CID; empty for a delete).
    Done(String),
    /// The path is not open here (nothing written).
    Closed(String),
    /// The path could not be reached now (nothing written; not
    /// remembered).
    Unreachable(String),
    /// The item failed.
    Failed(String),
}

/// One record operation.
#[derive(Clone, Copy)]
enum Op<'a> {
    Create { rkey: &'a str, fields: &'a Fields },
    Delete { collection: &'a str, rkey: &'a str },
}

/// Whether a Locus refusal means the path does not take this collection
/// (yet): `CollectionNotAllowed`, or a `400` naming the rkey. An
/// `InvalidRecord` is the record's own fault: a real error, never a reason
/// to fall back.
fn unsupported(words: &str) -> bool {
    !words.contains(locus_error::INVALID_RECORD)
        && (words.contains(locus_error::COLLECTION_NOT_ALLOWED)
            || (words.starts_with("400") && words.contains("rkey")))
}

/// The remembered route: `Some(true)` the Locus path worked, `Some(false)`
/// it was closed within [`ROUTE_HOURS`], `None` unknown.
async fn remembered(v: &Verifier) -> Option<bool> {
    let value = store::state(v.pool(), store::ROUTE_KEY).await.ok()??;
    let route = value["route"].as_str()?;
    if route == "locus" {
        return Some(true);
    }
    let at = chrono::DateTime::parse_from_rfc3339(value["at"].as_str()?).ok()?;
    (Utc::now() - at.with_timezone(&Utc) < chrono::TimeDelta::hours(ROUTE_HOURS)).then_some(false)
}

async fn remember(v: &Verifier, locus: bool, why: &str) {
    let value = json!({"route": if locus { "locus" } else { "password" }, "why": why,
                       "at": record::time_string(Utc::now())});
    if let Err(e) = store::set_state(v.pool(), store::ROUTE_KEY, &value).await {
        tracing::warn!(event = "verification_route_store_failed", error = %Error::from(e));
    }
}

/// The words of a write the PDS did not answer (sent once more).
const UNANSWERED: &str = "the PDS did not answer";

/// Which session a repo write goes through.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Via {
    /// The OAuth session signed in as the verifier.
    OAuth,
    /// The app password's session.
    Password,
}

/// One call's writer: the path it is on, and the session it logged in once.
struct Writer<'a> {
    v: &'a Verifier,
    /// The Locus path is closed for this call (or was remembered closed).
    locus_closed: bool,
    /// The OAuth session turned out closed during this call.
    oauth_closed: bool,
    /// Why the Locus path is closed, for the `503`.
    closed_why: Option<String>,
    /// Why the OAuth session is closed, for the `503`.
    oauth_why: Option<String>,
    /// A login this call already saw refused.
    login_refused: Option<String>,
}

impl<'a> Writer<'a> {
    async fn new(v: &'a Verifier) -> Writer<'a> {
        // A remembered closed path is skipped only while another path can be
        // used instead.
        let fallback = v.has_password() || v.has_oauth();
        let locus_closed = fallback && remembered(v).await == Some(false);
        Writer {
            v,
            locus_closed,
            oauth_closed: false,
            closed_why: None,
            oauth_why: None,
            login_refused: None,
        }
    }

    async fn write(&mut self, op: Op<'_>) -> Result<String, Fail> {
        if !self.locus_closed {
            match self.locus(op).await {
                Locus::Done(cid) => return Ok(cid),
                Locus::Failed(why) => return Err(Fail::Item(why)),
                Locus::Closed(why) => {
                    if !why.contains(locus_error::KEY_NOT_PINNED) {
                        remember(self.v, false, &why).await;
                    }
                    tracing::info!(event = "verification_locus_closed", why = %why);
                    self.locus_closed = true;
                    self.closed_why = Some(why);
                }
                Locus::Unreachable(why) => {
                    tracing::info!(event = "verification_locus_unreachable", why = %why);
                    self.locus_closed = true;
                    self.closed_why = Some(why);
                }
            }
        }
        if !self.oauth_closed && self.v.has_oauth() {
            match self.repo(Via::OAuth, op).await {
                Err(Fail::Closed(why)) => {
                    tracing::info!(event = "verification_oauth_closed", why = %why);
                    self.oauth_closed = true;
                    self.oauth_why = Some(why);
                }
                other => return other,
            }
        }
        if !self.v.has_password() {
            return Err(Fail::Unavailable(format!(
                "the verifier cannot be written: the Locus trust link is not open for it ({}), \
                 {}, and no app password is set in the configuration file",
                self.closed_why.as_deref().unwrap_or("not tried"),
                self.oauth_why
                    .as_deref()
                    .unwrap_or("nobody is signed in as the verifier")
            )));
        }
        self.repo(Via::Password, op).await
    }

    /// The Locus path, with one retry of an unanswered write.
    async fn locus(&mut self, op: Op<'_>) -> Locus {
        let v = self.v;
        let Some(trust) = v.trust.as_ref() else {
            return Locus::Unreachable("this cairn has no Locus trust link".into());
        };
        let pds = match session::repo_host(v.resolver(), v.did()).await {
            Ok(p) => p,
            Err(LoginError::Unavailable(why) | LoginError::Refused(why)) => {
                return Locus::Unreachable(why);
            }
        };
        let m = match Managed::connect(v.pool(), v.http(), trust, pds.as_str(), v.did()).await {
            Ok(m) => m,
            Err(WriteError::Fallback(w)) => return Locus::Closed(w),
            Err(e) => return Locus::Unreachable(e.to_string()),
        };
        let mut last = String::new();
        for _ in 0..2 {
            let out = match op {
                Op::Create { rkey, fields } => m
                    .put_at(
                        fields.collection(),
                        rkey,
                        &record::value(v.did(), fields),
                        None,
                    )
                    .await
                    .map(Some),
                Op::Delete { collection, rkey } => {
                    m.delete_at(collection, rkey, None).await.map(|()| None)
                }
            };
            match out {
                Ok(cid) => {
                    remember(v, true, "").await;
                    v.note(|h| h.last_managed_write = Some(Utc::now()));
                    return Locus::Done(cid.unwrap_or_default());
                }
                Err(WriteError::Fallback(w)) => return Locus::Closed(w),
                Err(WriteError::Refused(w)) if unsupported(&w) => return Locus::Closed(w),
                Err(WriteError::Refused(w))
                    if matches!(op, Op::Delete { .. }) && w.contains("RecordNotFound") =>
                {
                    return Locus::Done(String::new());
                }
                Err(WriteError::Swap) => {
                    // A record already at this key: done when it is ours.
                    return match op {
                        Op::Create { rkey, fields } => {
                            match self.existing(&pds, rkey, fields).await {
                                Ok(cid) => Locus::Done(cid),
                                Err(why) => Locus::Failed(why),
                            }
                        }
                        Op::Delete { .. } => Locus::Failed("the record changed at the PDS".into()),
                    };
                }
                Err(WriteError::Retry(w)) => last = w,
                Err(WriteError::Refused(w)) => return Locus::Failed(w),
            }
        }
        Locus::Failed(last)
    }

    /// A record already at `rkey`: its CID when it is the one cairn wrote
    /// for `fields`, else why the grant failed.
    async fn existing(
        &self,
        pds: &url::Url,
        rkey: &str,
        fields: &Fields,
    ) -> Result<String, String> {
        let mut url = session::xrpc(pds.as_str(), "com.atproto.repo.getRecord")
            .ok_or("the PDS URL is not usable")?;
        url.query_pairs_mut()
            .append_pair("repo", self.v.did())
            .append_pair("collection", fields.collection())
            .append_pair("rkey", rkey);
        let a = self
            .v
            .http()
            .get(&url, HeaderMap::new(), session::LIMITS)
            .await
            .map_err(|e| format!("the record could not be read back: {e}"))?;
        let body: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
        if a.status != 200 {
            return Err(format!("no record at {rkey} ({})", session::words(&a)));
        }
        if record::same(&body["value"], self.v.did(), fields) {
            return Ok(body["cid"].as_str().unwrap_or_default().to_owned());
        }
        Err(ALREADY_EXISTS.into())
    }

    /// The session (logging in when there is none).
    async fn session<'s>(
        &mut self,
        slot: &'s mut Option<Session>,
    ) -> Result<&'s mut Session, Fail> {
        if let Some(why) = &self.login_refused {
            return Err(Fail::Item(why.clone()));
        }
        if slot.is_none() {
            let v = self.v;
            let password = v
                .password
                .as_deref()
                .map(String::as_str)
                .unwrap_or_default();
            let r = session::login(
                v.http(),
                v.resolver(),
                v.did(),
                v.config().login_url.as_str(),
                password,
            )
            .await;
            v.note(|h| {
                h.last_login = Some((
                    Utc::now(),
                    r.as_ref().map(|_| ()).map_err(|e| match e {
                        LoginError::Unavailable(w) | LoginError::Refused(w) => w.clone(),
                    }),
                ));
                if let Ok(s) = &r {
                    h.pds = Some(Ok(s.pds.as_str().to_owned()));
                } else if let Err(LoginError::Unavailable(w)) = &r {
                    h.pds = Some(Err(w.clone()));
                }
            });
            match r {
                Ok(s) => *slot = Some(s),
                Err(LoginError::Unavailable(why)) => return Err(Fail::Unavailable(why)),
                Err(LoginError::Refused(why)) => {
                    tracing::warn!(event = "verifier_login_refused", why = %why);
                    self.login_refused = Some(why.clone());
                    return Err(Fail::Item(why));
                }
            }
        }
        Ok(slot.as_mut().expect("set above"))
    }

    /// One POST through `via`: the answer and the PDS it came from.
    async fn send(
        &mut self,
        via: Via,
        nsid: &str,
        body: &Value,
    ) -> Result<(crate::clients::http::Answer, url::Url), Fail> {
        match via {
            Via::Password => self.post(nsid, body).await,
            Via::OAuth => {
                let Some(o) = self.v.oauth() else {
                    return Err(Fail::Closed("nobody is signed in as the verifier".into()));
                };
                o.post(self.v.did(), nsid, body).await.map_err(|f| match f {
                    super::OAuthFail::Closed(why) => Fail::Closed(why),
                    super::OAuthFail::Unanswered(why) => Fail::Item(format!("{UNANSWERED}: {why}")),
                })
            }
        }
    }

    /// One POST at the password session's PDS: refreshed once on an expired
    /// token, and logged in again once when the refresh fails.
    async fn post(
        &mut self,
        nsid: &str,
        body: &Value,
    ) -> Result<(crate::clients::http::Answer, url::Url), Fail> {
        let v = self.v;
        let mut slot = v.session.lock().await;
        let mut relogged = false;
        let mut refreshed = false;
        loop {
            let s = self.session(&mut slot).await?;
            let url = session::xrpc(s.pds.as_str(), nsid)
                .ok_or_else(|| Fail::Item("the PDS URL is not usable".into()))?;
            let a = v
                .http()
                .post_json(&url, s.auth(), body, session::LIMITS)
                .await
                .map_err(|e| Fail::Item(format!("{UNANSWERED}: {e}")))?;
            if !session::expired(&a) {
                return Ok((a, s.pds.clone()));
            }
            if !refreshed {
                refreshed = true;
                let login_url = v.config().login_url.as_str().to_owned();
                if s.refresh(v.http(), &login_url).await.is_ok() {
                    continue;
                }
            }
            if relogged {
                return Ok((a, s.pds.clone()));
            }
            // The refresh failed: drop the session, log in again.
            relogged = true;
            refreshed = true;
            *slot = None;
        }
    }

    /// A repo write through `via` (the OAuth session or the app password),
    /// with one retry of an unanswered write.
    async fn repo(&mut self, via: Via, op: Op<'_>) -> Result<String, Fail> {
        let did = self.v.did().to_owned();
        let mut last = String::new();
        for _ in 0..2 {
            let (nsid, body) = match op {
                Op::Create { rkey, fields } => (
                    "com.atproto.repo.createRecord",
                    json!({"repo": did, "collection": fields.collection(), "rkey": rkey,
                           "record": record::value(&did, fields)}),
                ),
                Op::Delete { collection, rkey } => (
                    "com.atproto.repo.deleteRecord",
                    json!({"repo": did, "collection": collection, "rkey": rkey}),
                ),
            };
            let (a, pds) = match self.send(via, nsid, &body).await {
                Ok(x) => x,
                Err(Fail::Item(w)) if w.starts_with(UNANSWERED) => {
                    last = w;
                    continue;
                }
                Err(f) => return Err(f),
            };
            if (200..300).contains(&a.status) {
                let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
                return Ok(v["cid"].as_str().unwrap_or_default().to_owned());
            }
            let words = session::words(&a);
            match op {
                Op::Delete { .. } if session::error_name(&a) == "RecordNotFound" => {
                    return Ok(String::new());
                }
                Op::Create { rkey, fields } if a.status == 400 => {
                    // Already there: done when it is the record cairn wrote.
                    match self.existing(&pds, rkey, fields).await {
                        Ok(cid) => return Ok(cid),
                        Err(m) if m == ALREADY_EXISTS => return Err(Fail::Item(m)),
                        Err(_) => {}
                    }
                    return Err(Fail::Item(words));
                }
                _ if a.status == 429 || a.status >= 500 => last = words,
                _ => return Err(Fail::Item(words)),
            }
        }
        Err(Fail::Item(last))
    }
}

impl Verifier {
    /// Grant the stock verification (the default badge) of `items` as
    /// `actor`, acting on labeler `acted_via`.
    ///
    /// # Errors
    ///
    /// [`CallError::Unavailable`] when no path works and nothing was
    /// written; a database error.
    pub async fn grant(
        &self,
        actor: &str,
        acted_via: i64,
        items: &[GrantInput],
    ) -> Result<Grants, CallError> {
        self.award(actor, acted_via, DEFAULT_BADGE, items).await
    }

    /// Award `badge` to each of `items` as `actor`, acting on labeler
    /// `acted_via`.
    ///
    /// The default badge is the stock verification, as Ozone grants it.
    /// Any other must be one prism lists ([`super::badges`]); its record
    /// names the subject's handle and display name as its profile shows them
    /// now (the item's are not used, since prism counts the award only while
    /// they match), so an item whose profile cannot be read, or names no
    /// handle, fails. An item is skipped only when the verifier already
    /// validly holds the same badge of it.
    ///
    /// # Errors
    ///
    /// [`CallError::Unavailable`] when no path works and nothing was
    /// written; a database error.
    pub async fn award(
        &self,
        actor: &str,
        acted_via: i64,
        badge: &str,
        items: &[GrantInput],
    ) -> Result<Grants, CallError> {
        let mut out = Grants::default();
        let stock = badge == DEFAULT_BADGE;
        if !stock {
            let refused = if !record::badge_id_ok(badge) {
                Some(format!(
                    "a badge id is 1 to {} bytes, with no whitespace, |, , or =",
                    record::BADGE_ID_MAX
                ))
            } else if self.badges().find(badge).await.is_none() {
                Some(format!("prism does not list the badge {badge}"))
            } else {
                None
            };
            if let Some(why) = refused {
                out.failed = items
                    .iter()
                    .map(|i| (i.subject.clone(), why.clone()))
                    .collect();
                return Ok(out);
            }
        }
        let badge_field = record::badge_field(badge);
        let now = record::time_string(Utc::now());
        let mut w = Writer::new(self).await;
        for item in items {
            let current = self.profiles().current(&item.subject).await;
            let (handle, display_name) = if stock {
                match &current {
                    Some(p) => (
                        p.handle.clone().unwrap_or_else(|| item.handle.clone()),
                        p.display_name.clone(),
                    ),
                    None => (item.handle.clone(), item.display_name.clone()),
                }
            } else {
                match current {
                    Some(super::Profile {
                        handle: Some(h),
                        display_name,
                    }) => (h, display_name),
                    Some(_) => {
                        out.failed.push((
                            item.subject.clone(),
                            "Its profile names no handle, so the badge cannot name one.".into(),
                        ));
                        continue;
                    }
                    None => {
                        out.failed.push((
                            item.subject.clone(),
                            "Its profile could not be read, so its current handle and display \
                             name are not known."
                                .into(),
                        ));
                        continue;
                    }
                }
            };
            if store::already_verified(
                self.pool(),
                self.did(),
                &item.subject,
                &handle,
                &display_name,
                badge_field.as_deref(),
            )
            .await?
            {
                out.skipped.push(item.subject.clone());
                continue;
            }
            // The stock record names what the caller gave (Ozone's wire); a
            // badge record, the current profile.
            let (handle, display_name) = if stock {
                (item.handle.clone(), item.display_name.clone())
            } else {
                (handle, display_name)
            };
            if handle.eq_ignore_ascii_case(HANDLE_INVALID) {
                out.failed.push((
                    item.subject.clone(),
                    "Cannot verify with invalid handle".into(),
                ));
                continue;
            }
            let fields = Fields {
                subject: item.subject.clone(),
                handle,
                display_name,
                created_at: item.created_at.clone().unwrap_or_else(|| now.clone()),
                badge: badge_field.clone(),
            };
            let rkey = record::next_tid();
            match w
                .write(Op::Create {
                    rkey: &rkey,
                    fields: &fields,
                })
                .await
            {
                Ok(cid) => {
                    let uri = record::uri_in(self.did(), fields.collection(), &rkey);
                    let row = store::record_grant(
                        self.pool(),
                        &store::Granted {
                            uri: &uri,
                            cid: &cid,
                            issuer: self.did(),
                            fields: &fields,
                            by: actor,
                            acted_via,
                        },
                    )
                    .await?;
                    tracing::info!(event = "verification_granted", uri = %uri, badge = %badge, by = %actor);
                    out.granted.push(row);
                }
                Err(Fail::Unavailable(why)) if out.granted.is_empty() => {
                    return Err(CallError::Unavailable(why));
                }
                Err(Fail::Unavailable(why) | Fail::Closed(why) | Fail::Item(why)) => {
                    out.failed.push((item.subject.clone(), why));
                }
            }
        }
        Ok(out)
    }

    /// Revoke the stock verifications `uris` (Ozone's wire) as `actor`,
    /// acting on labeler `acted_via`, with `reason`.
    ///
    /// # Errors
    ///
    /// [`CallError::Unavailable`] when no path works and nothing was
    /// written; a database error.
    pub async fn revoke(
        &self,
        actor: &str,
        acted_via: i64,
        uris: &[String],
        reason: Option<&str>,
    ) -> Result<Revocations, CallError> {
        self.revoke_in(actor, acted_via, uris, reason, &[COLLECTION])
            .await
    }

    /// Remove the awards `uris`, of any badge, as `actor`, acting on
    /// labeler `acted_via`, with `reason`: each record deleted from its own
    /// collection.
    ///
    /// # Errors
    ///
    /// [`CallError::Unavailable`] when no path works and nothing was
    /// written; a database error.
    pub async fn remove(
        &self,
        actor: &str,
        acted_via: i64,
        uris: &[String],
        reason: Option<&str>,
    ) -> Result<Revocations, CallError> {
        self.revoke_in(actor, acted_via, uris, reason, &COLLECTIONS)
            .await
    }

    async fn revoke_in(
        &self,
        actor: &str,
        acted_via: i64,
        uris: &[String],
        reason: Option<&str>,
        collections: &[&str],
    ) -> Result<Revocations, CallError> {
        let mut out = Revocations::default();
        let mut w = Writer::new(self).await;
        for uri in uris {
            let parsed = proto_blue::syntax::AtUri::new(uri).ok();
            let Some(u) = parsed else {
                out.failed
                    .push((uri.clone(), format!("Invalid AT-URI: {uri}")));
                continue;
            };
            let Some(collection) = u.collection().filter(|c| collections.contains(c)) else {
                out.failed.push((
                    uri.clone(),
                    "Only verification records can be revoked".into(),
                ));
                continue;
            };
            if u.authority() != self.did() {
                out.failed.push((
                    uri.clone(),
                    format!(
                        "Cannot revoke verification record {uri} not issued by {}",
                        self.did()
                    ),
                ));
                continue;
            }
            let Some(rkey) = u.rkey().map(str::to_owned) else {
                out.failed
                    .push((uri.clone(), format!("Invalid AT-URI: {uri}")));
                continue;
            };
            match w
                .write(Op::Delete {
                    collection,
                    rkey: &rkey,
                })
                .await
            {
                Ok(_) => {
                    store::record_revocation(self.pool(), uri, actor, reason, acted_via).await?;
                    tracing::info!(event = "verification_revoked", uri = %uri, by = %actor);
                    out.revoked.push(uri.clone());
                }
                Err(Fail::Unavailable(why)) if out.revoked.is_empty() => {
                    return Err(CallError::Unavailable(why));
                }
                Err(Fail::Unavailable(why) | Fail::Closed(why) | Fail::Item(why)) => {
                    out.failed.push((uri.clone(), why));
                }
            }
        }
        Ok(out)
    }

    /// Grant one item at a given record key (a test's retry of a write
    /// whose answer was lost names the same key).
    #[cfg(test)]
    pub(crate) async fn grant_at(
        &self,
        actor: &str,
        acted_via: i64,
        rkey: &str,
        fields: &Fields,
    ) -> Result<Row, String> {
        let mut w = Writer::new(self).await;
        let cid = w
            .write(Op::Create { rkey, fields })
            .await
            .map_err(|f| format!("{f:?}"))?;
        let uri = record::uri_in(self.did(), fields.collection(), rkey);
        store::record_grant(
            self.pool(),
            &store::Granted {
                uri: &uri,
                cid: &cid,
                issuer: self.did(),
                fields,
                by: actor,
                acted_via,
            },
        )
        .await
        .map_err(|e| e.to_string())
    }
}
