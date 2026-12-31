//! The Ozone-compatible moderation reads, all triage+:
//! `getRecord`, `getRecords`, `getRepo`, `getRepos`, `queryStatuses`,
//! `queryEvents`, `getEvent`, and the `app.bsky.actor.getProfile` stub.
//!
//! **Read endpoints admit nothing.** Every answer comes from stored rows: no
//! status, snapshot or event row is written, and no record source (E5, PDS,
//! record cache, appview) is called. A URI cairn has never stored a version
//! of is `RecordNotFound` (left out of `getRecords`). Two network reads are
//! made: `getRepo` / `getRepos` on a DID cairn keeps no DID document for
//! resolve it (the 5-minute cache first), fetching no repo records; and
//! `getRecord` with the `cid` of a public post's version cairn does not
//! answer from its rows looks it up in the post's history at the AppView
//! ([`super::appview_reads`]).
//!
//! **Redaction.** Record values pass through [`compat::compat_value`];
//! `blobs`, `blobCids` and `subjectBlobs` are always `[]`.
//!
//! **Filters.** `queryStatuses` supports what
//! the stock UI sends: `subject` (+ `includeAllUserRecords`),
//! `subjectType`, `collections`, `reviewState`, `takendown` (true only),
//! `appealed` (true = pending, false = never appealed, Ozone's mapping),
//! `includeMuted`, `onlyMuted`, `tags` (`&&` = and), `excludeTags`,
//! `lastReviewedBy`, `reportedAfter`/`Before`, `reviewedAfter`/`Before`,
//! `comment`, `ignoreSubjects`, `queueCount`/`queueIndex`/`queueSeed`,
//! `sortField` (`lastReportedAt`, `lastReviewedAt`, `priorityScore`; the
//! count sorts fall back to `lastReportedAt`), `sortDirection`, `limit`,
//! `cursor`, `minPriorityScore`, `minStrikeCount`, `ageAssuranceState`,
//! `hostingStatuses` (any of them), `hostingUpdatedAfter`/`Before` and
//! `hostingDeletedAfter`/`Before`; `onlyMuted` takes a muted reporter too.
//! The hosting filters and each status's `hosting` read the columns the
//! hosting events fold into ([`crate::model::hosting`]): a subject with no
//! such event is `unknown`, with no times, so no time filter matches it. The
//! stats minimums are accepted and ignored.
//! `queryEvents` supports `subject` (+ `includeAllUserRecords`), `subjectType`,
//! `collections`, `types`, `createdBy`, `createdAfter`/`Before`,
//! `sortDirection`, `hasComment`, `comment` (`||` = or), `addedLabels`,
//! `removedLabels`, `addedTags`, `removedTags`, `reportTypes`, `limit`,
//! `cursor`, `withStrike`, `policies`, `modTool`, `batchId` and
//! `ageAssuranceState`
//! (an attempt's `status` in its detail row, an override's in `meta`, so a
//! purged attempt never matches).
//!
//! **Purged age-assurance attempts** are left out of `queryEvents` and
//! `getEvent` (`400 InvalidRequest` "Moderation event not found"), as
//! Ozone's purge leaves no row; cairn's own screens list them as purged
//! ([`UiEventFilters::include_purged`]).
//!
//! **Read-time "now"** (mute hiding) is one read of the database clock per
//! request.

#![deny(clippy::wildcard_enum_match_arm)]

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder};

use super::compat::{
    self, DEFS, INVALID_HANDLE, RecordForm, STATUS_COLUMNS, STATUS_FROM, StatusRow, time,
};
use super::{AppState, caller};
use crate::auth::privacy::{self, Privacy};
use crate::auth::roles::{Grants, Permission, require};
use crate::clients::did::Freshness;
use crate::error::{Error, XrpcError};
use crate::model::opened::{self, Reader};
use crate::model::subject::{Subject, SubjectKind, sql};

/// `tools.ozone.moderation.getRecord`.
pub const GET_RECORD: &str = "tools.ozone.moderation.getRecord";
/// `tools.ozone.moderation.getRecords`.
pub const GET_RECORDS: &str = "tools.ozone.moderation.getRecords";
/// `tools.ozone.moderation.getRepo`.
pub const GET_REPO: &str = "tools.ozone.moderation.getRepo";
/// `tools.ozone.moderation.getRepos`.
pub const GET_REPOS: &str = "tools.ozone.moderation.getRepos";
/// `tools.ozone.moderation.searchRepos`.
pub const SEARCH_REPOS: &str = "tools.ozone.moderation.searchRepos";
/// `tools.ozone.moderation.queryStatuses`.
pub const QUERY_STATUSES: &str = "tools.ozone.moderation.queryStatuses";
/// `tools.ozone.moderation.queryEvents`.
pub const QUERY_EVENTS: &str = "tools.ozone.moderation.queryEvents";
/// `tools.ozone.moderation.getEvent`.
pub const GET_EVENT: &str = "tools.ozone.moderation.getEvent";
/// `app.bsky.actor.getProfile` (the stub).
pub const GET_PROFILE: &str = "app.bsky.actor.getProfile";

/// The event types cairn writes.
pub const EVENT_TYPES: [&str; 20] = [
    "modEventReport",
    "modEventAcknowledge",
    "modEventEscalate",
    "modEventTakedown",
    "modEventReverseTakedown",
    "modEventResolveAppeal",
    "modEventMute",
    "modEventUnmute",
    "modEventComment",
    "modEventTag",
    "modEventLabel",
    "modEventPriorityScore",
    "modEventMuteReporter",
    "modEventUnmuteReporter",
    "scheduleTakedownEvent",
    "cancelScheduledTakedownEvent",
    "modEventEmail",
    "ageAssuranceEvent",
    "ageAssuranceOverrideEvent",
    "ageAssurancePurgeEvent",
];

/// A query string's parameters, repeated keys kept.
#[derive(Debug, Clone, Default)]
pub struct Params(Vec<(String, String)>);

impl Params {
    /// Parameters from `(name, value)` pairs (the UI builds its own).
    pub fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        Self(pairs)
    }

    /// Parse a raw query.
    pub fn parse(q: Option<&str>) -> Self {
        Self(
            url::form_urlencoded::parse(q.unwrap_or("").as_bytes())
                .into_owned()
                .collect(),
        )
    }

    /// The first value of `k`, if non-empty.
    pub fn one(&self, k: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, v)| n == k && !v.is_empty())
            .map(|(_, v)| v.as_str())
    }

    /// Whether `k` (or `k[]`) was given with an empty value, which
    /// [`Self::one`] and [`Self::all`] pass over.
    pub fn has_empty(&self, k: &str) -> bool {
        self.0
            .iter()
            .any(|(n, v)| v.is_empty() && n.strip_suffix("[]").unwrap_or(n) == k)
    }

    /// Every non-empty value of `k` (also `k[]`).
    pub fn all(&self, k: &str) -> Vec<String> {
        let alt = format!("{k}[]");
        self.0
            .iter()
            .filter(|(n, v)| (n == k || *n == alt) && !v.is_empty())
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// A boolean.
    ///
    /// # Errors
    ///
    /// Not `true` or `false`.
    pub fn bool(&self, k: &str) -> Result<Option<bool>, XrpcError> {
        match self.one(k) {
            None => Ok(None),
            Some("true") => Ok(Some(true)),
            Some("false") => Ok(Some(false)),
            Some(_) => Err(XrpcError::invalid_request(format!("{k} must be a boolean"))),
        }
    }

    /// An integer.
    ///
    /// # Errors
    ///
    /// Not an integer.
    pub fn int(&self, k: &str) -> Result<Option<i64>, XrpcError> {
        self.one(k)
            .map(|v| {
                v.parse()
                    .map_err(|_| XrpcError::invalid_request(format!("{k} must be an integer")))
            })
            .transpose()
    }

    /// A datetime.
    ///
    /// # Errors
    ///
    /// Not an RFC 3339 datetime.
    pub fn time(&self, k: &str) -> Result<Option<DateTime<Utc>>, XrpcError> {
        self.one(k)
            .map(|v| {
                DateTime::parse_from_rfc3339(v)
                    .map(|t| t.with_timezone(&Utc))
                    .map_err(|_| XrpcError::invalid_request(format!("{k} must be a datetime")))
            })
            .transpose()
    }

    /// `limit`, 1..=`max`, default `default`.
    ///
    /// # Errors
    ///
    /// Out of range.
    pub fn limit(&self, default: i64, max: i64) -> Result<i64, XrpcError> {
        match self.int("limit")? {
            None => Ok(default),
            Some(n) if (1..=max).contains(&n) => Ok(n),
            Some(_) => Err(XrpcError::invalid_request(format!(
                "limit must be 1 to {max}"
            ))),
        }
    }
}

/// A keyset cursor `<microseconds>::<id>`; an empty first part is a null
/// sort value.
///
/// # Errors
///
/// A malformed cursor.
pub fn parse_cursor(c: &str) -> Result<(Option<DateTime<Utc>>, i64), XrpcError> {
    let bad = || XrpcError::invalid_request("Malformed cursor");
    let (t, id) = c.split_once("::").ok_or_else(bad)?;
    let id: i64 = id.parse().map_err(|_| bad())?;
    if t.is_empty() {
        return Ok((None, id));
    }
    let micros: i64 = t.parse().map_err(|_| bad())?;
    Ok((
        Some(DateTime::from_timestamp_micros(micros).ok_or_else(bad)?),
        id,
    ))
}

/// The cursor for a row whose sort value is `t` and id `id`.
pub fn cursor(t: Option<DateTime<Utc>>, id: i64) -> String {
    format!(
        "{}::{id}",
        t.map(|t| t.timestamp_micros().to_string())
            .unwrap_or_default()
    )
}

fn internal(e: impl Into<Error>) -> Response {
    let e: Error = e.into();
    e.into_response()
}

/// The caller's DID and grants, when it may read (`cases.view`).
async fn viewer(
    st: &AppState,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<(String, Grants), Response> {
    let c = caller(st, headers, nsid)
        .await
        .map_err(IntoResponse::into_response)?;
    let grants = require(c.role, Permission::CasesView).map_err(IntoResponse::into_response)?;
    Ok((c.did, grants))
}

fn record_not_found(uri: &str) -> Response {
    XrpcError::bad_request("RecordNotFound", format!("Could not locate record: {uri}"))
        .into_response()
}

/// `GET /xrpc/tools.ozone.moderation.getRecord`.
pub async fn get_record(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let did = match viewer(&st, &headers, GET_RECORD).await {
        Ok((did, _)) => did,
        Err(r) => return r,
    };
    let p = Params::parse(q.as_deref());
    let Some(uri) = p.one("uri") else {
        return XrpcError::invalid_request("uri is required").into_response();
    };
    let cid = p.one("cid");
    let found = match record_detail(&st, Reader::Member(&did), uri, cid).await {
        Ok(None) => match cid {
            Some(cid) => earlier_version(&st, uri, cid).await,
            None => Ok(None),
        },
        r => r,
    };
    match found {
        Ok(Some(v)) => axum::Json(v).into_response(),
        Ok(None) => record_not_found(uri),
        Err(e) => internal(e),
    }
}

/// `recordViewDetail` of the version `cid` of the public post `uri` from its
/// history at the AppView; nothing is stored. The same whether cairn holds
/// that version for another labeler or not at all.
async fn earlier_version(st: &AppState, uri: &str, cid: &str) -> Result<Option<Value>, Error> {
    let Some((cid, value)) = super::appview_reads::post_version(st, uri, cid).await else {
        return Ok(None);
    };
    let Some(mut v) =
        compat::fetched_record_view(&st.pool, st.origin.labeler_id, uri, &cid, value).await?
    else {
        return Ok(None);
    };
    v["labels"] = json!(compat::subject_labels(&st.pool, &st.origin, uri).await?);
    Ok(Some(v))
}

/// `recordViewDetail` with its `labels`, for `reader`.
pub(crate) async fn record_detail(
    st: &AppState,
    reader: Reader<'_>,
    uri: &str,
    cid: Option<&str>,
) -> Result<Option<Value>, Error> {
    let Some(mut v) = compat::record_view(
        &st.pool,
        reader,
        st.origin.labeler_id,
        uri,
        cid,
        RecordForm::Detail,
    )
    .await?
    else {
        return Ok(None);
    };
    v["labels"] = json!(compat::subject_labels(&st.pool, &st.origin, uri).await?);
    Ok(Some(v))
}

/// `GET /xrpc/tools.ozone.moderation.getRecords`.
pub async fn get_records(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let did = match viewer(&st, &headers, GET_RECORDS).await {
        Ok((did, _)) => did,
        Err(r) => return r,
    };
    let uris = Params::parse(q.as_deref()).all("uris");
    if uris.len() > 100 {
        return XrpcError::invalid_request("at most 100 uris").into_response();
    }
    let mut records = Vec::new();
    for uri in &uris {
        match record_detail(&st, Reader::Member(&did), uri, None).await {
            Ok(Some(mut v)) => {
                v["$type"] = format!("{DEFS}#recordViewDetail").into();
                records.push(v);
            }
            Ok(None) => {
                records.push(json!({"$type": format!("{DEFS}#recordViewNotFound"), "uri": uri}))
            }
            Err(e) => return internal(e),
        }
    }
    axum::Json(json!({"records": records})).into_response()
}

/// `repoViewDetail` for `did`: from the stored identity, else from a DID
/// resolution (no repo records fetched, no rows written). `None` when
/// neither knows the DID.
pub(crate) async fn repo_detail(st: &AppState, did: &str) -> Result<Option<Value>, Error> {
    if !did.starts_with("did:") {
        return Ok(None);
    }
    let (handle, indexed_at) =
        match compat::stored_identity(&st.pool, st.origin.labeler_id, did).await? {
            Some((handle, at)) => (handle, at),
            None => match st.auth.resolver().resolve(did, Freshness::Cached).await {
                Ok(doc) => (
                    doc.handle().map(str::to_owned),
                    compat::db_now(&st.pool).await?,
                ),
                Err(_) => return Ok(None),
            },
        };
    let mut v = compat::repo_view(
        &st.pool,
        st.origin.labeler_id,
        did,
        handle.as_deref(),
        indexed_at,
    )
    .await?;
    v["labels"] = json!(compat::subject_labels(&st.pool, &st.origin, did).await?);
    Ok(Some(v))
}

/// `GET /xrpc/tools.ozone.moderation.getRepo`.
pub async fn get_repo(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = viewer(&st, &headers, GET_REPO).await {
        return r;
    }
    let p = Params::parse(q.as_deref());
    let Some(did) = p.one("did") else {
        return XrpcError::invalid_request("did is required").into_response();
    };
    match repo_detail(&st, did).await {
        Ok(Some(v)) => axum::Json(v).into_response(),
        Ok(None) => XrpcError::bad_request("RepoNotFound", "Repo not found").into_response(),
        Err(e) => internal(e),
    }
}

/// `GET /xrpc/tools.ozone.moderation.getRepos`.
pub async fn get_repos(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = viewer(&st, &headers, GET_REPOS).await {
        return r;
    }
    let dids = Params::parse(q.as_deref()).all("dids");
    if dids.len() > 100 {
        return XrpcError::invalid_request("at most 100 dids").into_response();
    }
    let mut repos = Vec::new();
    for did in &dids {
        match repo_detail(&st, did).await {
            Ok(Some(mut v)) => {
                v["$type"] = format!("{DEFS}#repoViewDetail").into();
                repos.push(v);
            }
            Ok(None) => {
                repos.push(json!({"$type": format!("{DEFS}#repoViewNotFound"), "did": did}))
            }
            Err(e) => return internal(e),
        }
    }
    axum::Json(json!({"repos": repos})).into_response()
}

/// `repoView` for `did`, from the stored identity, else from a DID
/// resolution; `None` when neither knows it.
async fn repo_view_of(st: &AppState, did: &str) -> Result<Option<Value>, Error> {
    let (handle, indexed_at) =
        match compat::stored_identity(&st.pool, st.origin.labeler_id, did).await? {
            Some((handle, at)) => (handle, at),
            None => match st.auth.resolver().resolve(did, Freshness::Cached).await {
                Ok(doc) => (
                    doc.handle().map(str::to_owned),
                    compat::db_now(&st.pool).await?,
                ),
                Err(_) => return Ok(None),
            },
        };
    Ok(Some(
        compat::repo_view(
            &st.pool,
            st.origin.labeler_id,
            did,
            handle.as_deref(),
            indexed_at,
        )
        .await?,
    ))
}

/// The `searchRepos` answer (as Ozone's): `q`, else the
/// deprecated `term`. A `did:` query is an exact lookup (a malformed DID,
/// or one nothing knows, is no repo); any other query is
/// `app.bsky.actor.searchActors` at the `[hydration]` AppView with the
/// caller's parameters, its actors mapped to repo views in order (an
/// unknown one left out) with its cursor. No query is no repo.
///
/// # Errors
///
/// The AppView's failure (`502`), or a database error.
pub async fn search_repos_body(st: &AppState, p: &Params) -> Result<Value, Error> {
    let Some(query) = p.one("q").or_else(|| p.one("term")) else {
        return Ok(json!({"repos": []}));
    };
    if query.starts_with("did:") {
        if crate::config::Did::parse(query).is_none() {
            return Ok(json!({"repos": []}));
        }
        let found = repo_view_of(st, query).await?;
        return Ok(json!({"repos": found.into_iter().collect::<Vec<_>>()}));
    }
    let limit = p.limit(50, 100)?.to_string();
    let mut params: Vec<(&str, &str)> = vec![("q", query), ("limit", &limit)];
    if let Some(c) = p.one("cursor") {
        params.push(("cursor", c));
    }
    // A deliberate divergence: Ozone signs this search with a service token
    // for its AppView; cairn's AppView client is unauthenticated, so the
    // search reads as the public does.
    let client = st.appview.as_ref().ok_or_else(|| {
        tracing::error!(event = "appview_client_missing");
        XrpcError::internal()
    })?;
    let h = &st.config.hydration;
    let host = url::Url::parse(
        h.appview_url
            .as_ref()
            .unwrap_or(&h.fallback_appview_url)
            .as_str(),
    )
    .map_err(|_| XrpcError::internal())?;
    let (dids, cursor) = client.search_actors(&host, &params).await.map_err(|e| {
        XrpcError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "UpstreamFailure",
            Some(e),
        )
    })?;
    let mut repos = Vec::with_capacity(dids.len());
    for did in &dids {
        if let Some(v) = repo_view_of(st, did).await? {
            repos.push(v);
        }
    }
    let mut body = json!({"repos": repos});
    if let Some(c) = cursor {
        body["cursor"] = c.into();
    }
    Ok(body)
}

/// `GET /xrpc/tools.ozone.moderation.searchRepos` (`cases.view`).
pub async fn search_repos(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = viewer(&st, &headers, SEARCH_REPOS).await {
        return r;
    }
    match search_repos_body(&st, &Params::parse(q.as_deref())).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// `GET /xrpc/app.bsky.actor.getProfile`: `{did, handle}` from the identity
/// kept with the account's snapshots, or `400 InvalidRequest`. Never
/// `AccountTakedown`.
pub async fn get_profile(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    if let Err(r) = viewer(&st, &headers, GET_PROFILE).await {
        return r;
    }
    let p = Params::parse(q.as_deref());
    let Some(actor) = p.one("actor") else {
        return XrpcError::invalid_request("actor is required").into_response();
    };
    // Only an identity this origin's labeler has acted on, as
    // `compat::stored_identity` reads it.
    let row: Result<Option<(String, Option<String>)>, _> = sqlx::query_as(
        "SELECT d.did, d.handle FROM stored_did_document d
         WHERE (d.did = $1 OR lower(d.handle) = lower($1))
           AND (EXISTS (SELECT 1 FROM moderation_event e
                        WHERE e.labeler_id = $2
                          AND (e.subject_did = d.did OR e.created_by = d.did))
                OR EXISTS (SELECT 1 FROM moderation_subject_status s
                           WHERE s.labeler_id = $2 AND s.did = d.did))
         ORDER BY (d.did = $1) DESC LIMIT 1",
    )
    .bind(actor)
    .bind(st.origin.labeler_id)
    .fetch_optional(&st.pool)
    .await;
    match row {
        Ok(Some((did, handle))) => axum::Json(json!({
            "did": did,
            "handle": handle.as_deref().unwrap_or(INVALID_HANDLE),
        }))
        .into_response(),
        Ok(None) => XrpcError::invalid_request("Profile not found").into_response(),
        Err(e) => internal(e),
    }
}

/// A `subject` parameter, read leniently (no live bound, so a stored
/// subject a bound would refuse is still found by its own string): a DID,
/// a record at-URI, or a synthetic chat URI.
fn subject_param(s: &str) -> Result<Subject, XrpcError> {
    Subject::parse_stored(s)
        .map_err(|_| XrpcError::invalid_request("subject must be a DID or an at-uri"))
}

/// Status filters the web UI's queue adds to the `queryStatuses`
/// parameters; the XRPC method uses none (`Default`).
#[derive(Debug, Clone, Default)]
pub struct QueueFilter {
    /// Only these review states (stored names, e.g. `open`); empty = any.
    pub review_states: Vec<&'static str>,
    /// Only subjects with a `modEventReport` of one of these reason tokens
    /// (the status row carries no reason, so this joins the report events;
    /// index `moderation_event_report_reason_idx`); empty = any.
    pub reasons: Vec<String>,
}

/// The `queryStatuses` answer to `reader` for `p` in labeler `labeler_id`'s
/// case space, judged at `now` (the request's one database clock read).
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn query_statuses_page(
    pool: &sqlx::PgPool,
    reader: Reader<'_>,
    labeler_id: i64,
    p: &Params,
    now: DateTime<Utc>,
) -> Result<Value, Error> {
    let (rows, next) = query_status_rows(pool, labeler_id, p, now, &QueueFilter::default()).await?;
    let statuses = compat::status_views(pool, reader, &rows).await?;
    let mut body = json!({"subjectStatuses": statuses});
    if let Some(c) = next {
        body["cursor"] = c.into();
    }
    Ok(body)
}

/// The status rows `queryStatuses` answers for `p` (plus `extra`) in `rows`
/// (one labeler's case space, or the layers a list reads), judged at `now`,
/// and the next page's cursor when the page is full.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn query_status_rows(
    pool: &sqlx::PgPool,
    rows: impl Into<sql::Rows>,
    p: &Params,
    now: DateTime<Utc>,
    extra: &QueueFilter,
) -> Result<(Vec<StatusRow>, Option<String>), Error> {
    let scope: sql::Rows = rows.into();
    let limit = p.limit(50, 100)?;
    let mut qb: QueryBuilder<Postgres> =
        QueryBuilder::new(format!("SELECT {STATUS_COLUMNS} FROM {STATUS_FROM} WHERE "));
    scope.push_where(&mut qb, "s");
    if !extra.review_states.is_empty() {
        qb.push(" AND s.review_state = ANY(")
            .push_bind(extra.review_states.clone())
            .push(")");
    }
    if !extra.reasons.is_empty() {
        qb.push(
            " AND EXISTS (SELECT 1 FROM moderation_event r WHERE r.labeler_id = s.labeler_id AND ",
        );
        sql::report_types_sql(&mut qb, "r", &extra.reasons);
        qb.push(format!(" AND {})", sql::status_event_join("s", "r")));
    }
    let subject = p.one("subject").map(subject_param).transpose()?;
    let all_records = p.bool("includeAllUserRecords")?.unwrap_or(false);
    match &subject {
        // With `includeAllUserRecords`, every status of the DID.
        Some(sub) if all_records => {
            qb.push(" AND s.did = ").push_bind(sub.did().to_owned());
        }
        Some(sub) => {
            qb.push(" AND ");
            sql::statuses_by_param_sql("s", sub).push(&mut qb);
        }
        None => {
            let wanted = p.one("subjectType");
            match wanted {
                Some("account") => {
                    qb.push(format!(" AND {}", sql::account_status_sql("s")));
                }
                Some("record") => {
                    qb.push(format!(" AND {}", sql::record_status_sql("s")));
                }
                // Ozone's `conversation` takes message statuses too.
                Some("conversation") => {
                    qb.push(format!(" AND {}", sql::chat_status_sql("s")));
                }
                _ => {}
            }
            if let (Some(count), Some(index)) = (p.int("queueCount")?, p.int("queueIndex")?)
                && count > 0
            {
                qb.push(" AND abs(hashtext(")
                    .push_bind(p.one("queueSeed").unwrap_or("").to_owned())
                    .push(" || s.did)) % ")
                    .push_bind(count)
                    .push(" = ")
                    .push_bind(index);
            }
        }
    }
    if p.one("subjectType") != Some("account") {
        let collections = p.all("collections");
        if !collections.is_empty() {
            sql::status_collections_sql(&mut qb, "s", &collections);
        }
    }
    sql::status_ignore_subjects_sql(&mut qb, "s", &p.all("ignoreSubjects"));
    if let Some(token) = p.one("reviewState") {
        let state = compat::review_state_of(token)
            .ok_or_else(|| XrpcError::invalid_request("Invalid review state"))?;
        qb.push(" AND s.review_state = ").push_bind(state);
    }
    for (key, op, col) in [
        ("reportedAfter", ">", "s.last_reported_at"),
        ("reportedBefore", "<", "s.last_reported_at"),
        ("reviewedAfter", ">", "s.last_reviewed_at"),
        ("reviewedBefore", "<", "s.last_reviewed_at"),
        ("hostingUpdatedAfter", ">", "s.hosting_updated_at"),
        ("hostingUpdatedBefore", "<", "s.hosting_updated_at"),
        ("hostingDeletedAfter", ">", "s.hosting_deleted_at"),
        ("hostingDeletedBefore", "<", "s.hosting_deleted_at"),
    ] {
        if let Some(t) = p.time(key)? {
            qb.push(format!(" AND {col} {op} ")).push_bind(t);
        }
    }
    let hosting = p.all("hostingStatuses");
    if !hosting.is_empty() {
        qb.push(" AND s.hosting_status = ANY(")
            .push_bind(hosting)
            .push(")");
    }
    if p.bool("takendown")? == Some(true) {
        qb.push(" AND s.takendown");
    }
    match p.bool("appealed")? {
        Some(true) => {
            qb.push(" AND s.appealed = true");
        }
        Some(false) => {
            qb.push(" AND s.appealed IS NULL");
        }
        None => {}
    }
    if !p.bool("includeMuted")?.unwrap_or(false) {
        qb.push(" AND (s.mute_until IS NULL OR s.mute_until <= ")
            .push_bind(now)
            .push(")");
    }
    if p.bool("onlyMuted")?.unwrap_or(false) {
        // A subject mute or a reporter mute.
        qb.push(" AND (s.mute_until > ")
            .push_bind(now)
            .push(" OR s.mute_reporting_until > ")
            .push_bind(now)
            .push(")");
    }
    // Priority score and strike count minimums.
    if let Some(n) = p.int("minPriorityScore")? {
        if !(0..=100).contains(&n) {
            return Err(XrpcError::invalid_request("minPriorityScore must be 0 to 100").into());
        }
        qb.push(" AND s.priority_score >= ").push_bind(n);
    }
    if let Some(n) = p.int("minStrikeCount")? {
        qb.push(" AND ast.active_strike_count >= ").push_bind(n);
    }
    if let Some(state) = p.one("ageAssuranceState") {
        qb.push(" AND s.age_assurance_state = ")
            .push_bind(state.to_owned());
    }
    if let Some(by) = p.one("lastReviewedBy") {
        qb.push(" AND s.last_reviewed_by = ")
            .push_bind(by.to_owned());
    }
    if let Some(c) = p.one("comment") {
        qb.push(" AND s.comment ILIKE ")
            .push_bind(format!("%{}%", like_escape(c)));
    }
    // Each item split on `&&`, parts trimmed and empty
    // ones dropped, an item with no parts dropped; OR across items, AND
    // within one.
    let groups: Vec<Vec<String>> = p
        .all("tags")
        .iter()
        .map(|t| {
            t.split("&&")
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|g| !g.is_empty())
        .collect();
    if !groups.is_empty() {
        qb.push(" AND (false");
        for all in groups {
            qb.push(" OR s.tags @> ").push_bind(all);
        }
        qb.push(")");
    }
    let exclude = p.all("excludeTags");
    if !exclude.is_empty() {
        qb.push(" AND NOT (s.tags && ").push_bind(exclude).push(")");
    }
    let asc = p.one("sortDirection") == Some("asc");
    let (cmp, dir) = if asc { (">", "ASC") } else { ("<", "DESC") };
    // `priorityScore` sorts on `(priority_score, id)`, a
    // keyset cursor `<score>::<id>`.
    if p.one("sortField") == Some("priorityScore") {
        if let Some(c) = p.one("cursor") {
            let bad = || XrpcError::invalid_request("Malformed cursor");
            let (score, id) = c.split_once("::").ok_or_else(bad)?;
            let score: i32 = score.parse().map_err(|_| bad())?;
            let id: i64 = id.parse().map_err(|_| bad())?;
            qb.push(format!(" AND (s.priority_score, s.id) {cmp} ("))
                .push_bind(score)
                .push(", ")
                .push_bind(id)
                .push(")");
        }
        qb.push(format!(
            " ORDER BY s.priority_score {dir}, s.id {dir} LIMIT "
        ))
        .push_bind(limit);
        let rows: Vec<StatusRow> = qb.build_query_as().fetch_all(pool).await?;
        let next = (rows.len() as i64 == limit)
            .then(|| {
                rows.last()
                    .map(|r| format!("{}::{}", r.priority_score, r.id))
            })
            .flatten();
        return Ok((rows, next));
    }
    let col = match p.one("sortField") {
        Some("lastReviewedAt") => "s.last_reviewed_at",
        _ => "s.last_reported_at",
    };
    if let Some(c) = p.one("cursor") {
        match parse_cursor(c)? {
            (Some(t), id) => {
                qb.push(format!(" AND (({col}, s.id) {cmp} ("))
                    .push_bind(t)
                    .push(", ")
                    .push_bind(id)
                    .push(format!(") OR {col} IS NULL)"));
            }
            (None, id) => {
                qb.push(format!(" AND {col} IS NULL AND s.id {cmp} "))
                    .push_bind(id);
            }
        }
    }
    qb.push(format!(
        " ORDER BY {col} {dir} NULLS LAST, s.id {dir} LIMIT "
    ))
    .push_bind(limit);
    let rows: Vec<StatusRow> = qb.build_query_as().fetch_all(pool).await?;
    let next = (rows.len() as i64 == limit)
        .then(|| {
            rows.last().map(|r| {
                let t = if col == "s.last_reviewed_at" {
                    r.last_reviewed_at
                } else {
                    r.last_reported_at
                };
                cursor(t, r.id)
            })
        })
        .flatten();
    Ok((rows, next))
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// `GET /xrpc/tools.ozone.moderation.queryStatuses`.
pub async fn query_statuses(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let did = match viewer(&st, &headers, QUERY_STATUSES).await {
        Ok((did, _)) => did,
        Err(r) => return r,
    };
    let p = Params::parse(q.as_deref());
    let now = match compat::db_now(&st.pool).await {
        Ok(n) => n,
        Err(e) => return internal(e),
    };
    let reader = Reader::Member(&did);
    match query_statuses_page(&st.pool, reader, st.origin.labeler_id, &p, now).await {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// One `moderation_event` row with the handles cairn keeps.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EventRow {
    /// The event id.
    pub id: i64,
    /// The short action name (`modEventReport`, …).
    pub action: String,
    /// The subject CID (or the status row's first CID).
    pub subject_cid: Option<String>,
    /// The blob CIDs the event named.
    pub subject_blob_cids: Vec<String>,
    /// Created labels.
    pub create_label_vals: Vec<String>,
    /// Negated labels.
    pub negate_label_vals: Vec<String>,
    /// Added tags.
    pub added_tags: Vec<String>,
    /// Removed tags.
    pub removed_tags: Vec<String>,
    /// The comment.
    pub comment: Option<String>,
    /// The report reason.
    pub report_type: Option<String>,
    /// The duration.
    pub duration_in_hours: Option<i32>,
    /// Type-specific fields.
    pub meta: Value,
    /// The creator.
    pub created_by: String,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// The creator's member handle.
    pub creator_handle: Option<String>,
    /// The subject's stored handle.
    pub subject_handle: Option<String>,
    /// `modTool`, canonical DAG-CBOR.
    pub mod_tool: Option<Vec<u8>>,
    /// An inbox appeal's action reference `$type`.
    pub appeal_action_type: Option<String>,
    /// An inbox appeal's `actionRef.id`.
    pub appeal_action_id: Option<i64>,
    /// An inbox appeal's `labelRef.val`.
    pub appeal_label: Option<String>,
    /// The member who filed an inbox appeal on the author's behalf.
    pub appeal_submitted_by: Option<String>,
    /// A takedown's `target_services`.
    pub target_services: Option<String>,
    /// A takedown's or reversal's severity level.
    pub severity_level: Option<String>,
    /// The strike count.
    pub strike_count: Option<i32>,
    /// When the strikes expire.
    pub strike_expires_at: Option<DateTime<Utc>>,
    /// A takedown's policies, stored comma-joined.
    pub policies: Option<String>,
    /// A priority score event's `score`.
    pub priority_score: Option<i32>,
    /// A muted reporter's report.
    pub reporter_muted: Option<bool>,
    /// A `scheduleTakedownEvent`'s `executeAt`.
    pub execute_at: Option<DateTime<Utc>>,
    /// Its `executeAfter`.
    pub execute_after: Option<DateTime<Utc>>,
    /// Its `executeUntil`.
    pub execute_until: Option<DateTime<Utc>>,
    /// An email's subject line.
    pub email_subject_line: Option<String>,
    /// An email's content, when stored.
    pub email_content: Option<String>,
    /// Whether an email was delivered.
    pub email_is_delivered: Option<bool>,
    /// A `modTool` kept as sent, when the data model refused it.
    pub mod_tool_json: Option<Value>,
    /// An `ageAssuranceEvent`'s detail payload, while it exists.
    pub age_detail: Option<Value>,
    /// The purge event that removed an `ageAssuranceEvent`'s detail.
    pub detail_purged_by: Option<i64>,
    /// Written from a client, through the direct moderation methods
    /// (`moderation_event.from_client`); `None` for every other route.
    pub from_client: Option<bool>,
    /// The event's subject columns.
    #[sqlx(flatten)]
    pub key: crate::model::subject::EventKey,
}

const EVENT_COLUMNS: &str = "e.id, e.action, e.subject_did, e.subject_record_path, \
     coalesce(e.subject_cid, s.record_cid) AS subject_cid, e.subject_blob_cids, \
     e.create_label_vals, e.negate_label_vals, e.added_tags, e.removed_tags, e.comment, \
     e.report_type, e.duration_in_hours, e.meta, e.created_by, e.created_at, \
     m.handle AS creator_handle, d.handle AS subject_handle, e.mod_tool, \
     e.appeal_action_type, e.appeal_action_id, e.appeal_label, e.appeal_submitted_by, \
     e.target_services, e.severity_level, e.strike_count, e.strike_expires_at, e.policies, \
     e.priority_score, e.reporter_muted, e.execute_at, e.execute_after, e.execute_until, \
     e.email_subject_line, e.email_content, e.email_is_delivered, e.mod_tool_json, \
     aa.payload AS age_detail, e.detail_purged_by, e.from_client, \
     e.subject_type, e.subject_uri, e.subject_message_id, e.subject_convo_id";

/// A stored comma-joined policies string as served: split on `,` when
/// it is non-empty, else none.
pub fn split_policies(j: Option<&str>) -> Vec<String> {
    match j {
        Some(j) if !j.is_empty() => j.split(',').map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

/// The strike fields of a takedown or reversal object, each when stored.
fn strike_fields(ev: &mut Value, r: &EventRow) {
    if let Some(s) = &r.severity_level {
        ev["severityLevel"] = s.clone().into();
    }
    if let Some(n) = r.strike_count {
        ev["strikeCount"] = n.into();
    }
    if let Some(t) = r.strike_expires_at {
        ev["strikeExpiresAt"] = time(t).into();
    }
}

/// The event table with the status row its subject folds into, in the
/// event's own labeler.
fn event_from() -> String {
    format!(
        "moderation_event e \
         LEFT JOIN moderation_subject_status s \
           ON {} AND s.labeler_id = e.labeler_id \
         LEFT JOIN member m ON m.did = e.created_by \
         LEFT JOIN stored_did_document d ON d.did = e.subject_did \
         LEFT JOIN age_assurance_detail aa ON aa.event_id = e.id",
        sql::event_status_join("s", "e")
    )
}

/// The `event` object of a `modEventView`, without the fields `privacy`
/// hides ([`crate::auth::privacy`]).
pub fn event_object(r: &EventRow, privacy: Privacy) -> Value {
    let mut ev = event_object_whole(r);
    privacy::redact_event_object(privacy, &r.action, &mut ev);
    ev
}

/// The `event` object as stored, every field.
fn event_object_whole(r: &EventRow) -> Value {
    let mut ev = json!({"$type": format!("{DEFS}#{}", r.action)});
    if let Some(c) = &r.comment {
        ev["comment"] = c.clone().into();
    }
    let meta_true = |k: &str| r.meta.get(k).and_then(Value::as_bool) == Some(true);
    match r.action.as_str() {
        "modEventReport" => {
            ev["reportType"] = r.report_type.clone().unwrap_or_default().into();
            ev["isReporterMuted"] = (r.reporter_muted == Some(true)).into();
            // An inbox appeal's columns, each when set.
            if let Some(v) = &r.appeal_submitted_by {
                ev["appealSubmittedBy"] = v.clone().into();
            }
            if let Some(v) = &r.appeal_action_type {
                ev["appealActionType"] = v.clone().into();
            }
            if let Some(v) = r.appeal_action_id {
                ev["appealActionId"] = v.into();
            }
            if let Some(v) = &r.appeal_label {
                ev["appealLabel"] = v.clone().into();
            }
        }
        "modEventTakedown" => {
            if let Some(d) = r.duration_in_hours {
                ev["durationInHours"] = d.into();
            }
            if meta_true("acknowledgeAccountSubjects") {
                ev["acknowledgeAccountSubjects"] = true.into();
            }
            // The stored policies string, split; an older row keeps its
            // `meta.policies` array, served as written.
            let policies = split_policies(r.policies.as_deref());
            if !policies.is_empty() {
                ev["policies"] = json!(policies);
            } else if let Some(p) = r.meta.get("policies").filter(|p| p.is_array()) {
                ev["policies"] = p.clone();
            }
            strike_fields(&mut ev, r);
            // The caller's `targetServices` as sent (stored joined, as
            // Ozone stores it), else where the takedown was enforced, when
            // set.
            if let Some(m) = r.meta.get("targetServices").and_then(Value::as_str) {
                ev["targetServices"] = json!(m.split(',').collect::<Vec<_>>());
            } else if let Some(t) = &r.target_services {
                ev["targetServices"] = json!([t]);
            }
        }
        "modEventReverseTakedown" => strike_fields(&mut ev, r),
        // As Ozone's views: `subjectLine`
        // (`""` included), `content` when stored, `isDelivered`, the
        // policies from the stored string and the strike fields.
        "modEventEmail" => {
            ev["subjectLine"] = r.email_subject_line.clone().unwrap_or_default().into();
            if let Some(c) = &r.email_content {
                ev["content"] = c.clone().into();
            }
            ev["isDelivered"] = r.email_is_delivered.unwrap_or(false).into();
            let policies = split_policies(r.policies.as_deref());
            if !policies.is_empty() {
                ev["policies"] = json!(policies);
            }
            strike_fields(&mut ev, r);
        }
        "modEventPriorityScore" => {
            ev["score"] = r.priority_score.unwrap_or(0).into();
        }
        "modEventMuteReporter" => {
            if let Some(d) = r.duration_in_hours {
                ev["durationInHours"] = d.into();
            }
        }
        "modEventAcknowledge" => {
            if meta_true("acknowledgeAccountSubjects") {
                ev["acknowledgeAccountSubjects"] = true.into();
            }
        }
        "modEventLabel" => {
            ev["createLabelVals"] = json!(r.create_label_vals);
            ev["negateLabelVals"] = json!(r.negate_label_vals);
            if let Some(d) = r.duration_in_hours {
                ev["durationInHours"] = d.into();
            }
        }
        "modEventComment" => {
            if meta_true("sticky") {
                ev["sticky"] = true.into();
            }
        }
        "modEventTag" => {
            ev["add"] = json!(r.added_tags);
            ev["remove"] = json!(r.removed_tags);
            if let Some(d) = r.duration_in_hours {
                ev["durationInHours"] = d.into();
            }
        }
        "modEventMute" => {
            ev["durationInHours"] = r.duration_in_hours.unwrap_or(0).into();
        }
        // As Ozone's views: an attempt's fields from its detail row (Ozone's
        // `meta`), each when stored; a purged attempt has none, and is not
        // served on the wire at all. An override's `status` and `access`
        // from `meta`.
        "ageAssuranceEvent" => {
            if let Some(Value::Object(d)) = &r.age_detail {
                for (k, v) in d {
                    if v.is_string() {
                        ev[k.as_str()] = v.clone();
                    }
                }
            }
        }
        "ageAssuranceOverrideEvent" => {
            for k in ["status", "access"] {
                if let Some(v) = r.meta.get(k).filter(|v| v.is_string()) {
                    ev[k] = v.clone();
                }
            }
        }
        // As Ozone's views: the three times, each when
        // stored, at millisecond precision in UTC.
        "scheduleTakedownEvent" => {
            for (k, t) in [
                ("executeAt", r.execute_at),
                ("executeAfter", r.execute_after),
                ("executeUntil", r.execute_until),
            ] {
                if let Some(t) = t {
                    ev[k] = time(t).into();
                }
            }
        }
        // The hosting events' fields, from `meta` under Ozone's keys.
        "accountEvent" | "identityEvent" | "recordEvent" => {
            for k in [
                "timestamp",
                "active",
                "status",
                "handle",
                "pdsHost",
                "tombstone",
                "op",
                "cid",
            ] {
                if let Some(v) = r.meta.get(k) {
                    ev[k] = v.clone();
                }
            }
        }
        _ => {}
    }
    ev
}

/// The `modEventView` of each of `rows`, for `reader`, of `privacy`.
///
/// # Errors
///
/// A database error.
pub async fn event_views(
    pool: &sqlx::PgPool,
    reader: Reader<'_>,
    rows: &[EventRow],
    privacy: Privacy,
) -> Result<Vec<Value>, sqlx::Error> {
    let subjects: Vec<Subject> = rows.iter().map(|r| r.key.view_subject(&r.meta)).collect();
    let mut c = pool.acquire().await?;
    let open = opened::may_read_subjects(&mut c, reader, &subjects).await?;
    Ok(rows
        .iter()
        .zip(&subjects)
        .map(|(r, s)| event_view(r, privacy, open.has_subject(s)))
        .collect())
}

/// `modEventView`, for a reader of `privacy` who may (`open`) or may not read
/// its subject ([`opened::may_read`]): a closed post's `subjectBlobCids` is
/// empty, as a takedown's list is read from the post cairn holds.
fn event_view(r: &EventRow, privacy: Privacy, open: bool) -> Value {
    let mut v = json!({
        "id": r.id,
        "event": event_object(r, privacy),
        "subject": compat::subject_lex(&r.key.view_subject(&r.meta), r.subject_cid.as_deref()),
        "subjectBlobCids": if open { r.subject_blob_cids.as_slice() } else { &[] },
        "createdBy": r.created_by,
        "createdAt": time(r.created_at),
    });
    if let Some(h) = &r.creator_handle {
        v["creatorHandle"] = h.clone().into();
    }
    if let Some(h) = &r.subject_handle {
        v["subjectHandle"] = h.clone().into();
    }
    if let Some(t) =
        crate::model::events::mod_tool::view(r.mod_tool.as_deref(), r.mod_tool_json.as_ref())
    {
        v["modTool"] = t;
    }
    v
}

/// The event rows `ids`, in the order of `ids` (missing ids left out).
///
/// # Errors
///
/// A database error.
pub(crate) async fn event_rows_by_ids(
    pool: &sqlx::PgPool,
    ids: &[i64],
) -> Result<Vec<EventRow>, sqlx::Error> {
    let rows: Vec<EventRow> = sqlx::query_as(&format!(
        "SELECT {EVENT_COLUMNS} FROM {} WHERE e.id = ANY($1)",
        event_from()
    ))
    .bind(ids)
    .fetch_all(pool)
    .await?;
    Ok(ids
        .iter()
        .filter_map(|id| rows.iter().find(|r| r.id == *id).cloned())
        .collect())
}

/// The hosting event types: what the account's host reports about it.
pub const HOSTING_TYPES: [&str; 3] = ["accountEvent", "identityEvent", "recordEvent"];

/// What the Activity screen lists beside the team's actions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActivityShow {
    /// The reports (`modEventReport`).
    pub reports: bool,
    /// The hosting changes ([`HOSTING_TYPES`]).
    pub hosting: bool,
}

impl ActivityShow {
    /// The actions left out.
    fn left_out(self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.reports {
            out.push("modEventReport".to_owned());
        }
        if !self.hosting {
            out.extend(HOSTING_TYPES.map(str::to_owned));
        }
        out
    }
}

/// The Activity screen's filters (`activity_rows`).
#[derive(Debug, Clone, Default)]
pub struct ActivityFilters {
    /// The reports and hosting changes listed beside the team's actions.
    pub show: ActivityShow,
    /// `queryEvents`' filters (no `cursor`, `limit` or `sortDirection`:
    /// the screen pages by event id).
    pub params: Params,
    /// The screen-only filters.
    pub ui: UiEventFilters,
}

/// The events the Activity screen lists ([`crate::ui::activity`]): those on
/// labeler rows `rows` (a labeler's own and its Umbrae layer's, or the one
/// layer it is narrowed to), each on a row the member `did` sees
/// ([`crate::model::labeler::umbrae_gate::sees_sql`]); the team's actions,
/// and the reports and hosting changes `f.show` adds (a `types` filter lists
/// the types it names whatever `f.show` says); filtered by `f`; newest
/// first, older than event `before` when given, at most `limit`.
///
/// # Errors
///
/// A bad filter (`400`) or a database error.
pub(crate) async fn activity_rows(
    pool: &sqlx::PgPool,
    rows: &sql::Rows,
    did: &str,
    f: &ActivityFilters,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<EventRow>, Error> {
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {EVENT_COLUMNS} FROM {} JOIN labeler al ON al.id = e.labeler_id \
         WHERE e.labeler_id = ANY(",
        event_from()
    ));
    qb.push_bind(rows.labelers.clone()).push(") AND ");
    crate::model::labeler::umbrae_gate::push_sees(&mut qb, "al", did);
    if let Some(only) = rows.kryphocron {
        qb.push(" AND (e.subject_type = 'record' AND starts_with(e.subject_record_path, ")
            .push_bind(crate::model::labels::identity::KRYPHOCRON_COLLECTION_PREFIX)
            .push(")) = ")
            .push_bind(only);
    }
    if f.params.all("types").is_empty() {
        let left_out = f.show.left_out();
        if !left_out.is_empty() {
            qb.push(" AND e.action <> ALL(")
                .push_bind(left_out)
                .push(")");
        }
    }
    if !push_event_filters(&mut qb, &f.params, f.ui)? {
        return Ok(Vec::new());
    }
    if let Some(b) = before {
        qb.push(" AND e.id < ").push_bind(b);
    }
    qb.push(" ORDER BY e.id DESC LIMIT ").push_bind(limit);
    let out: Vec<EventRow> = qb.build_query_as().fetch_all(pool).await?;
    Ok(out)
}

/// The `queryEvents` answer for `p` in labeler `labeler_id`'s case space,
/// for `reader`, of `privacy`.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn query_events_page(
    pool: &sqlx::PgPool,
    reader: Reader<'_>,
    labeler_id: i64,
    p: &Params,
    privacy: Privacy,
) -> Result<Value, Error> {
    let (rows, next) = query_event_rows(pool, labeler_id, p).await?;
    let events = event_views(pool, reader, &rows, privacy).await?;
    let mut body = json!({"events": events});
    if let Some(c) = next {
        body["cursor"] = c.into();
    }
    Ok(body)
}

/// The event rows `queryEvents` answers for `p` in labeler `labeler_id`'s
/// case space, and the next page's cursor when the page
/// is full.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn query_event_rows(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    p: &Params,
) -> Result<(Vec<EventRow>, Option<String>), Error> {
    query_event_rows_with(pool, labeler_id, p, UiEventFilters::default()).await
}

/// Filters cairn's own screens add to [`query_event_rows`]; no wire
/// parameter reaches them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UiEventFilters {
    /// "Email not delivered": `modEventEmail` events with
    /// content stored and `email_is_delivered = false` (the partial index).
    pub email_not_delivered: bool,
    /// The age-assurance attempts whose details a purge removed, which the
    /// wire leaves out, listed too (cairn's own screens show them as
    /// purged).
    pub include_purged: bool,
    /// The hosting event types ([`HOSTING_TYPES`]) taken as `types` too.
    pub hosting_types: bool,
}

/// [`query_event_rows`] with cairn's screen-only filters.
///
/// # Errors
///
/// A bad parameter (`400`) or a database error.
pub async fn query_event_rows_with(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    p: &Params,
    ui: UiEventFilters,
) -> Result<(Vec<EventRow>, Option<String>), Error> {
    let limit = p.limit(50, 100)?;
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {EVENT_COLUMNS} FROM {} WHERE e.labeler_id = ",
        event_from()
    ));
    qb.push_bind(labeler_id);
    if !push_event_filters(&mut qb, p, ui)? {
        return Ok((Vec::new(), None));
    }
    let asc = p.one("sortDirection") == Some("asc");
    let (cmp, dir) = if asc { (">", "ASC") } else { ("<", "DESC") };
    if let Some(c) = p.one("cursor") {
        let (t, id) = parse_cursor(c)?;
        let t = t.ok_or_else(|| XrpcError::invalid_request("Malformed cursor"))?;
        qb.push(format!(" AND (e.created_at, e.id) {cmp} ("))
            .push_bind(t)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    qb.push(format!(" ORDER BY e.created_at {dir}, e.id {dir} LIMIT "))
        .push_bind(limit);
    let rows: Vec<EventRow> = qb.build_query_as().fetch_all(pool).await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|r| cursor(Some(r.created_at), r.id)))
        .flatten();
    Ok((rows, next))
}

/// `queryEvents`' filters of `p` and the screen-only filters `ui`, pushed
/// onto `qb` (each after ` AND `); `false` when no event can match (a
/// subject that is neither a DID nor an at-URI, as Ozone answers it).
///
/// # Errors
///
/// A bad parameter (`400`).
fn push_event_filters(
    qb: &mut QueryBuilder<'_, Postgres>,
    p: &Params,
    ui: UiEventFilters,
) -> Result<bool, Error> {
    if ui.email_not_delivered {
        qb.push(
            " AND e.email_is_delivered = false AND e.action = 'modEventEmail' \
             AND e.email_content IS NOT NULL",
        );
    }
    if !ui.include_purged {
        qb.push(" AND e.detail_purged_by IS NULL");
    }
    let all_records = p.bool("includeAllUserRecords")?.unwrap_or(false);
    match p.one("subject").map(subject_param) {
        // With `includeAllUserRecords`, every event of the DID.
        Some(Ok(sub)) if all_records => {
            qb.push(" AND e.subject_did = ")
                .push_bind(sub.did().to_owned());
        }
        // The account's own events, a record's, or a chat URI's as Ozone
        // matches it.
        Some(Ok(sub)) => {
            qb.push(" AND ");
            sql::events_by_param_sql("e", &sub).push(qb);
        }
        // As Ozone: a subject that is neither answers no events.
        Some(Err(_)) => return Ok(false),
        None => match p.one("subjectType") {
            Some("account") => {
                qb.push(" AND e.subject_type = 'account'");
            }
            Some("record") => {
                qb.push(format!(" AND {}", sql::record_event_sql("e")));
            }
            Some("conversation") => {
                qb.push(" AND e.subject_type = 'convo'");
            }
            _ => {}
        },
    }
    if p.one("subjectType") != Some("account") {
        let collections = p.all("collections");
        if !collections.is_empty() {
            // Record events only, as Ozone adds `subjectUri IS NOT NULL`.
            let patterns: Vec<String> = collections.iter().map(|c| format!("{c}/%")).collect();
            qb.push(format!(
                " AND {} AND e.subject_record_path LIKE ANY(",
                sql::record_event_sql("e")
            ))
            .push_bind(patterns)
            .push(")");
        }
    }
    let types = p.all("types");
    if !types.is_empty() {
        let mut short = Vec::new();
        for t in &types {
            let name = t
                .strip_prefix(DEFS)
                .and_then(|n| n.strip_prefix('#'))
                .unwrap_or(t);
            let known =
                EVENT_TYPES.contains(&name) || (ui.hosting_types && HOSTING_TYPES.contains(&name));
            if !known {
                return Err(XrpcError::invalid_request("Invalid event type").into());
            }
            short.push(name.to_owned());
        }
        qb.push(" AND e.action = ANY(").push_bind(short).push(")");
    }
    if let Some(by) = p.one("createdBy") {
        qb.push(" AND e.created_by = ").push_bind(by.to_owned());
    }
    if let Some(t) = p.time("createdAfter")? {
        qb.push(" AND e.created_at >= ").push_bind(t);
    }
    if let Some(t) = p.time("createdBefore")? {
        qb.push(" AND e.created_at <= ").push_bind(t);
    }
    if p.bool("hasComment")? == Some(true) {
        qb.push(" AND e.comment IS NOT NULL");
    }
    if let Some(c) = p.one("comment") {
        let patterns: Vec<String> = c
            .split("||")
            .map(|k| format!("%{}%", like_escape(k.trim())))
            .collect();
        qb.push(" AND e.comment ILIKE ANY(")
            .push_bind(patterns)
            .push(")");
    }
    for (key, col) in [
        ("addedLabels", "e.create_label_vals"),
        ("removedLabels", "e.negate_label_vals"),
        ("addedTags", "e.added_tags"),
        ("removedTags", "e.removed_tags"),
    ] {
        let vals = p.all(key);
        if !vals.is_empty() {
            qb.push(format!(" AND {col} @> ")).push_bind(vals);
        }
    }
    let reasons = p.all("reportTypes");
    if !reasons.is_empty() {
        qb.push(" AND ");
        sql::report_types_sql(qb, "e", &reasons);
    }
    // `withStrike` present, whatever its value (Ozone's
    // `false` behaves as `true`), keeps strike events; `policies` keeps
    // events whose stored policies string contains one of them,
    // case-insensitively.
    if p.one("withStrike").is_some() {
        qb.push(" AND e.strike_count IS NOT NULL");
    }
    let policies = p.all("policies");
    if !policies.is_empty() {
        let patterns: Vec<String> = policies
            .iter()
            .map(|x| format!("%{}%", like_escape(x)))
            .collect();
        qb.push(" AND e.policies ILIKE ANY(")
            .push_bind(patterns)
            .push(")");
    }
    // `modTool` names and `batchId`, on the columns derived
    // from the stored `modTool` (`->>`, as Ozone's); an empty `batchId`
    // applies no filter (`Params::one` drops it).
    // A name kept beside a lossless `modTool` is cut in its derived column,
    // so the full name is compared there too.
    let tools = p.all("modTool");
    if !tools.is_empty() {
        let cut: Vec<String> = tools
            .iter()
            .map(|t| crate::model::events::mod_tool::index_name(t).to_owned())
            .collect();
        qb.push(" AND e.mod_tool_name = ANY(")
            .push_bind(cut)
            .push(") AND (e.mod_tool_json IS NULL OR e.mod_tool_json ->> 'name' = ANY(")
            .push_bind(tools)
            .push("))");
    }
    if let Some(b) = p.one("batchId") {
        qb.push(" AND ");
        sql::batch_id_sql("e", b).push(qb);
    }
    // Ozone's: both age-assurance types, an attempt by the `status` of its
    // detail row (so a purged one never matches), an override by its
    // `meta`'s.
    if let Some(state) = p.one("ageAssuranceState") {
        qb.push(
            " AND e.action IN ('ageAssuranceEvent', 'ageAssuranceOverrideEvent') \
             AND ((e.action = 'ageAssuranceEvent' AND aa.payload ->> 'status' = ",
        )
        .push_bind(state.to_owned())
        .push(") OR (e.action = 'ageAssuranceOverrideEvent' AND e.meta ->> 'status' = ")
        .push_bind(state.to_owned())
        .push("))");
    }
    Ok(true)
}

/// `GET /xrpc/tools.ozone.moderation.queryEvents`.
pub async fn query_events(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let (did, g) = match viewer(&st, &headers, QUERY_EVENTS).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match query_events_page(
        &st.pool,
        Reader::Member(&did),
        st.origin.labeler_id,
        &Params::parse(q.as_deref()),
        Privacy::of(Some(g)),
    )
    .await
    {
        Ok(v) => axum::Json(v).into_response(),
        Err(e) => internal(e),
    }
}

/// `GET /xrpc/tools.ozone.moderation.getEvent`: `modEventViewDetail`, its
/// subject from stored rows (value redacted), `subjectBlobs: []`.
pub async fn get_event(
    State(st): State<AppState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let (did, g) = match viewer(&st, &headers, GET_EVENT).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let id = match Params::parse(q.as_deref()).int("id") {
        Ok(Some(id)) => id,
        Ok(None) => return XrpcError::invalid_request("id is required").into_response(),
        Err(e) => return e.into_response(),
    };
    let row: Result<Option<EventRow>, _> = sqlx::query_as(&format!(
        "SELECT {EVENT_COLUMNS} FROM {} WHERE e.id = $1 AND e.labeler_id = $2 \
         AND e.detail_purged_by IS NULL",
        event_from()
    ))
    .bind(id)
    .bind(st.origin.labeler_id)
    .fetch_optional(&st.pool)
    .await;
    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return XrpcError::invalid_request("Moderation event not found").into_response();
        }
        Err(e) => return internal(e),
    };
    let subject = match event_subject(&st, Reader::Member(&did), &row).await {
        Ok(s) => s,
        Err(e) => return internal(e),
    };
    let rows = std::slice::from_ref(&row);
    let views = event_views(&st.pool, Reader::Member(&did), rows, Privacy::of(Some(g))).await;
    let mut v = match views {
        Ok(v) => v.into_iter().next().unwrap_or_default(),
        Err(e) => return internal(e),
    };
    v["subject"] = subject;
    v["subjectBlobs"] = json!([]);
    axum::Json(v).into_response()
}

/// `getEvent`'s detail subject, Ozone's `views.subject` over the event's
/// rendered subject: a conversation's `#convoView`, a message's
/// `#repoViewNotFound` (no message branch), an account's `#repoView` or
/// `#repoViewNotFound`, a record's `#recordView`, else
/// `#recordViewNotFound`, or `#repoViewNotFound` when its status says it is
/// gone. A post `reader` may not read is `#recordViewNotFound`, whatever
/// cairn knows of it.
pub(crate) async fn event_subject(
    st: &AppState,
    reader: Reader<'_>,
    r: &EventRow,
) -> Result<Value, Error> {
    let subject = r.key.view_subject(&r.meta);
    let did = subject.did();
    let path = match subject.kind() {
        SubjectKind::Convo { convo_id } => {
            return Ok(json!({
                "$type": format!("{DEFS}#convoView"),
                "did": did,
                "convoId": convo_id,
            }));
        }
        // An Umbrae post is never shown on this surface.
        SubjectKind::Message { .. } | SubjectKind::Umbrae(_) => {
            return Ok(json!({"$type": format!("{DEFS}#repoViewNotFound"), "did": did}));
        }
        SubjectKind::Account => {
            return Ok(
                match compat::stored_identity(&st.pool, st.origin.labeler_id, did).await? {
                    Some((handle, at)) => {
                        let mut v = compat::repo_view(
                            &st.pool,
                            st.origin.labeler_id,
                            did,
                            handle.as_deref(),
                            at,
                        )
                        .await?;
                        v["$type"] = format!("{DEFS}#repoView").into();
                        v
                    }
                    None => json!({"$type": format!("{DEFS}#repoViewNotFound"), "did": did}),
                },
            );
        }
        SubjectKind::Record(rp) => rp.path(),
    };
    let uri = format!("at://{did}/{path}");
    if !compat::may_read(&st.pool, reader, &uri).await? {
        return Ok(json!({"$type": format!("{DEFS}#recordViewNotFound"), "uri": uri}));
    }
    let labeler_id = st.origin.labeler_id;
    Ok(
        match compat::record_view(
            &st.pool,
            reader,
            labeler_id,
            &uri,
            r.subject_cid.as_deref(),
            RecordForm::Plain,
        )
        .await?
        {
            Some(mut v) => {
                v["$type"] = format!("{DEFS}#recordView").into();
                v
            }
            // The event's own version is not held: the current one, else
            // not found.
            None => match compat::record_view(
                &st.pool,
                reader,
                labeler_id,
                &uri,
                None,
                RecordForm::Plain,
            )
            .await?
            {
                Some(mut v) => {
                    v["$type"] = format!("{DEFS}#recordView").into();
                    v
                }
                None if record_gone(&st.pool, labeler_id, &subject, &uri).await? => {
                    json!({"$type": format!("{DEFS}#repoViewNotFound"), "did": did})
                }
                None => json!({"$type": format!("{DEFS}#recordViewNotFound"), "uri": uri}),
            },
        },
    )
}

/// Whether labeler `labeler_id` knows the record is gone: its status's
/// `hosting_status` is `deleted`, and nothing newer than the latest
/// `recordEvent` delete says it is back (a `recordEvent` create or update
/// from any source, or a relay-log create or update row for its URI).
async fn record_gone(
    pool: &sqlx::PgPool,
    labeler_id: i64,
    subject: &Subject,
    uri: &str,
) -> Result<bool, sqlx::Error> {
    let status = subject.status_key();
    let events = subject.event_key();
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "WITH d AS (SELECT max(e.created_at) AS at FROM moderation_event e \
         WHERE e.action = 'recordEvent' AND e.meta ->> 'op' = 'delete' AND e.labeler_id = ",
    );
    qb.push_bind(labeler_id).push(" AND ");
    events.push_where(&mut qb, "e");
    qb.push(
        ") SELECT EXISTS (SELECT 1 FROM moderation_subject_status s \
         WHERE s.hosting_status = 'deleted' AND s.labeler_id = ",
    )
    .push_bind(labeler_id)
    .push(" AND ");
    status.push_where(&mut qb, "s");
    qb.push(
        ") AND NOT EXISTS (SELECT 1 FROM moderation_event c, d \
         WHERE c.action = 'recordEvent' AND c.meta ->> 'op' IN ('create', 'update') \
           AND c.created_at > coalesce(d.at, '-infinity') AND c.labeler_id = ",
    )
    .push_bind(labeler_id)
    .push(" AND ");
    events.push_where(&mut qb, "c");
    qb.push(
        ") AND NOT EXISTS (SELECT 1 FROM hosting_event h, d \
         WHERE h.kind = 'record' AND h.op IN ('create', 'update') \
           AND h.received_at > coalesce(d.at, '-infinity') AND h.did = ",
    )
    .push_bind(subject.did().to_owned())
    .push(" AND h.uri = ")
    .push_bind(uri.to_owned())
    .push(")");
    qb.build_query_scalar().fetch_one(pool).await
}
