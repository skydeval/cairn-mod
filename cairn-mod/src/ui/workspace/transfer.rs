//! Moving a workspace's list in and out.
//!
//! **Import** ([`import_post`], CSRF): what was typed, and a CSV or JSON
//! file. It takes DIDs and addresses alone (`at://` with a DID, `at:space/`,
//! and a profile or post link with a DID) and looks nothing up: a handle is
//! refused, and so is an Umbrae post's link, which does not name its Umbrae.
//! Each item is judged by its spelling, so a kryphocron or Umbrae post is
//! added alike whether it is open, closed or nobody's. At most
//! [`MAX_IMPORT_BYTES`] and [`MAX_IMPORT`] items; past either nothing is
//! added. Otherwise the good items are added, and the screen lists each one
//! refused with the reason.
//!
//! A CSV file names its columns in its first line; `uri` is read, else
//! `did` (cairn's own export gives every subject in `uri`). A file of one
//! column needs no such line. A JSON file is an object or a list of them,
//! with the same two keys, or a list of strings.
//!
//! **Export** ([`export`], a plain `GET` that changes nothing): the whole
//! list as CSV with the columns picked ([`COLUMNS`]), at most [`EXPORT_MAX`]
//! subjects. It holds no post's content. The tags and labels of a post the
//! member may not read are left empty, and so are an Umbrae post's. A
//! message's line has its tags in every conversation: its address names none.

#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::{HashMap, HashSet};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;

use super::{MAX_ITEM_BYTES, show};
use crate::error::Error;
use crate::model::opened::{self, Reader};
use crate::model::subject::{Subject, SubjectKind};
use crate::ui::manual::{self, Typed};
use crate::ui::profile::multipart;
use crate::ui::session::Session;
use crate::ui::subject::parse_subject;
use crate::ui::{UiState, csrf_refusal, csv, no_store, page, signed_in};
use crate::xrpc::compat::time;

/// Import (CSRF, a multipart form): `items` and `file`.
pub const IMPORT_PATH: &str = "/ui/workspace/import";
/// Export: `column` repeated, `filename`.
pub const EXPORT_PATH: &str = "/ui/workspace/export";
/// The largest import, its form included.
pub const MAX_IMPORT_BYTES: usize = 2 * 1024 * 1024;
/// The most items one import takes.
pub const MAX_IMPORT: usize = 1000;
/// The refused items the screen lists; the rest are counted.
pub const REFUSED_SHOWN: usize = 50;
/// The longest part of a refused item shown, in characters.
const REFUSED_CHARS: usize = 120;
/// The most subjects one export holds.
pub const EXPORT_MAX: i64 = 10_000;
/// The export's name when none is given.
pub const EXPORT_NAME: &str = "workspace-export";
/// The export's columns, in order.
pub const COLUMNS: [&str; 7] = ["did", "uri", "handle", "labels", "tags", "bskyUrl", "added"];

/// A refused handle.
pub const NO_HANDLES: &str = "A handle has to be looked up, and an import looks nothing up. Use \
     its DID, or add it under Add a subject.";
/// A refused Umbrae post's link.
pub const NO_UMBRAE_LINKS: &str =
    "An Umbrae post's link doesn't name its Umbrae. Use the post's at:space/ address.";
/// Anything else refused.
pub const NOT_AN_ADDRESS: &str = "Not a DID or an address cairn can act on.";
/// A refused item past [`MAX_ITEM_BYTES`].
pub const TOO_LONG: &str = "Too long for the workspace.";

/// What an import did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Imported {
    /// Subjects added.
    pub added: u64,
    /// Subjects that were there already.
    pub already: u64,
    /// The refused items, each cut to a readable length, with the reason:
    /// the first [`REFUSED_SHOWN`].
    pub refused: Vec<(String, &'static str)>,
    /// Refused items not listed.
    pub more_refused: usize,
    /// File entries with neither a `did` nor a `uri`.
    pub empty: usize,
}

/// The items of a file, and how many of its entries named none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Items {
    items: Vec<String>,
    empty: usize,
}

impl Items {
    fn push(&mut self, item: Option<&str>) {
        match item.map(str::trim).filter(|i| !i.is_empty()) {
            Some(i) => self.items.push(i.to_owned()),
            None => self.empty += 1,
        }
    }
}

/// What was typed: apart by commas or spaces, or one a line.
fn typed(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// The items of a JSON or CSV file, by what it holds rather than its name.
fn file_items(data: &[u8]) -> Result<Items, &'static str> {
    let text = std::str::from_utf8(data).map_err(|_| "That is not a CSV or JSON file.")?;
    let text = text.trim_start_matches('\u{feff}').trim_start();
    if text.starts_with(['[', '{']) {
        json_items(text)
    } else {
        csv_items(text)
    }
}

fn json_items(text: &str) -> Result<Items, &'static str> {
    let v: Value = serde_json::from_str(text).map_err(|_| "The JSON file does not parse.")?;
    let entries = if let Value::Array(a) = v { a } else { vec![v] };
    let mut out = Items::default();
    for e in &entries {
        let key = |k: &str| {
            e.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        };
        out.push(e.as_str().or_else(|| key("uri")).or_else(|| key("did")));
    }
    Ok(out)
}

fn csv_items(text: &str) -> Result<Items, &'static str> {
    let rows = csv::rows(text);
    let column = |name: &str| {
        rows.first()
            .and_then(|r| r.iter().position(|c| c.trim() == name))
    };
    let (uri, did) = (column("uri"), column("did"));
    let mut out = Items::default();
    if uri.is_none() && did.is_none() {
        if rows.iter().any(|r| r.len() > 1) {
            return Err("The CSV file's first line names no \"did\" or \"uri\" column.");
        }
        rows.iter()
            .for_each(|r| out.push(r.first().map(String::as_str)));
        return Ok(out);
    }
    for r in rows.iter().skip(1) {
        let at = |i: Option<usize>| {
            i.and_then(|i| r.get(i))
                .map(String::as_str)
                .filter(|c| !c.trim().is_empty())
        };
        out.push(at(uri).or_else(|| at(did)));
    }
    Ok(out)
}

/// `item` as the workspace holds it, by its spelling alone.
fn subject_of(item: &str) -> Result<String, &'static str> {
    let address = match manual::read(item).map_err(|_| NOT_AN_ADDRESS)? {
        Typed::Address(a) => a,
        Typed::Record {
            actor,
            collection,
            rkey,
        } if actor.starts_with("did:") => format!("at://{actor}/{collection}/{rkey}"),
        Typed::Handle(_) | Typed::Record { .. } => return Err(NO_HANDLES),
        Typed::UmbraeLink { .. } => return Err(NO_UMBRAE_LINKS),
    };
    let subject = parse_subject(&address).ok_or(NOT_AN_ADDRESS)?.to_param();
    if subject.len() > MAX_ITEM_BYTES {
        return Err(TOO_LONG);
    }
    Ok(subject)
}

/// Add `items` to `member`'s list.
async fn add_all(pool: &PgPool, member: &str, items: &Items) -> Result<Imported, sqlx::Error> {
    let mut out = Imported {
        empty: items.empty,
        ..Imported::default()
    };
    let mut seen = HashSet::new();
    let mut subjects = Vec::new();
    for item in &items.items {
        match subject_of(item) {
            Ok(s) => {
                if seen.insert(s.clone()) {
                    subjects.push(s);
                }
            }
            Err(_) if out.refused.len() == REFUSED_SHOWN => out.more_refused += 1,
            Err(why) => {
                let mut shown: String = item.chars().take(REFUSED_CHARS).collect();
                if shown.len() < item.len() {
                    shown.push('…');
                }
                out.refused.push((shown, why));
            }
        }
    }
    out.added = sqlx::query(
        "INSERT INTO ui_workspace_item (member_did, subject, added_at)
         SELECT $1, u.subject, clock_timestamp()
         FROM unnest($2::text[]) WITH ORDINALITY AS u(subject, n) ORDER BY u.n
         ON CONFLICT (member_did, subject) DO NOTHING",
    )
    .bind(member)
    .bind(&subjects)
    .execute(pool)
    .await?
    .rows_affected();
    out.already = (subjects.len() as u64).saturating_sub(out.added);
    Ok(out)
}

/// `POST /ui/workspace/import` (CSRF): the screen, with what was added and
/// refused at its top.
pub async fn import_post(
    State(st): State<UiState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let refused = |code, why: &str| no_store(page(code, "refused", why));
    let Ok(body) = body else {
        return refused(
            StatusCode::PAYLOAD_TOO_LARGE,
            "One import is at most 2 MB. Nothing was added.",
        );
    };
    let Some(parts) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(multipart::boundary)
        .and_then(|b| multipart::parts(&body, &b))
    else {
        return refused(StatusCode::BAD_REQUEST, "The import form did not parse.");
    };
    let part = |k: &str| {
        parts
            .iter()
            .find(|p| p.name == k)
            .map(|p| p.data.as_slice())
    };
    let text = |k: &str| part(k).map(|d| String::from_utf8_lossy(d).into_owned());
    if let Some(r) = csrf_refusal(&s, &headers, text("csrf").as_deref()) {
        return r;
    }
    let mut items = match part("file").filter(|d| !d.is_empty()).map(file_items) {
        Some(Ok(i)) => i,
        Some(Err(why)) => {
            return refused(
                StatusCode::BAD_REQUEST,
                &format!("{why} Nothing was added."),
            );
        }
        None => Items::default(),
    };
    items
        .items
        .extend(typed(&text("items").unwrap_or_default()));
    if items.items.is_empty() {
        return refused(
            StatusCode::BAD_REQUEST,
            "No DID or address was given. Type some, or choose a CSV or JSON file.",
        );
    }
    if items.items.len() > MAX_IMPORT {
        return refused(
            StatusCode::BAD_REQUEST,
            &format!(
                "That holds {} items, and one import takes at most {MAX_IMPORT}. Nothing was added.",
                items.items.len()
            ),
        );
    }
    match add_all(&st.pool, &s.did, &items).await {
        Ok(done) => {
            tracing::info!(
                event = "ui_workspace_import",
                by = %s.did,
                added = done.added,
                already = done.already,
                refused = done.refused.len() + done.more_refused
            );
            show(&st, &headers, &s, 0, Some(done)).await
        }
        Err(e) => Error::from(e).into_response(),
    }
}

/// `name` as a file name: letters, digits, `.`, `_`, `-` and spaces, at
/// most 80, with no leading dot.
fn file_name(name: &str) -> String {
    let kept: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
        .take(80)
        .collect();
    let kept = kept.trim().trim_start_matches('.');
    let kept = kept.strip_suffix(".csv").unwrap_or(kept);
    format!("{}.csv", if kept.is_empty() { EXPORT_NAME } else { kept })
}

/// The tags of `subjects` on labeler `labeler_id`, one list a subject, in
/// order. A message that names no conversation has its tags in every one, as
/// [`crate::model::no_action::marked`] reads them.
async fn tags_of(
    pool: &PgPool,
    labeler_id: i64,
    subjects: &[&Subject],
) -> Result<Vec<Vec<String>>, sqlx::Error> {
    let (mut dids, mut paths, mut convos) = (Vec::new(), Vec::new(), Vec::new());
    let mut any_convo = Vec::new();
    for s in subjects {
        let k = s.status_key();
        any_convo.push(k.in_any_convo());
        let [d, p, c] = k.columns().map(str::to_owned);
        dids.push(d);
        paths.push(p);
        convos.push(c);
    }
    let rows: Vec<(i64, Vec<String>)> = sqlx::query_as(
        "SELECT k.n, s.tags
         FROM unnest($2::text[], $3::text[], $4::text[], $5::bool[])
              WITH ORDINALITY AS k(did, record_path, convo_id, any_convo, n)
         JOIN moderation_subject_status s
           ON s.did = k.did
              AND left(s.record_path, 64) = left(k.record_path, 64)
              AND cairn_key_digest(s.record_path) = cairn_key_digest(k.record_path)
              AND s.record_path = k.record_path
              AND (k.any_convo
                   OR (left(s.convo_id, 64) = left(k.convo_id, 64)
                       AND cairn_key_digest(s.convo_id) = cairn_key_digest(k.convo_id)
                       AND s.convo_id = k.convo_id))
         WHERE s.labeler_id = $1
         ORDER BY k.n, s.convo_id",
    )
    .bind(labeler_id)
    .bind(dids)
    .bind(paths)
    .bind(convos)
    .bind(any_convo)
    .fetch_all(pool)
    .await?;
    let mut out = vec![Vec::new(); subjects.len()];
    for (n, tags) in rows {
        let Some(of) = usize::try_from(n - 1).ok().and_then(|i| out.get_mut(i)) else {
            continue;
        };
        for t in tags {
            if !of.contains(&t) {
                of.push(t);
            }
        }
    }
    Ok(out)
}

/// Labeler `labeler_id`'s labels in force on `uris`, by URI.
async fn labels_of(
    pool: &PgPool,
    labeler_id: i64,
    uris: &[String],
) -> Result<HashMap<String, Vec<String>>, sqlx::Error> {
    let rows: Vec<(String, Vec<String>)> = sqlx::query_as(&format!(
        "SELECT latest.uri, array_agg(DISTINCT latest.val ORDER BY latest.val)
         FROM (
             SELECT DISTINCT ON (l.uri, l.src, l.cid, l.val) l.uri, l.val, l.neg, l.exp
             FROM labeler_identity i
             CROSS JOIN unnest($2::text[]) AS k(uri)
             JOIN label l ON l.src = i.did
                  AND left(l.uri, 256) = left(k.uri, 256)
                  AND cairn_key_digest(l.uri) = cairn_key_digest(k.uri)
                  AND l.uri = k.uri
             WHERE i.labeler_id = $1
             ORDER BY l.uri, l.src, l.cid, l.val, l.id DESC
         ) latest
         WHERE NOT latest.neg AND (latest.exp IS NULL OR {} > clock_timestamp())
         GROUP BY latest.uri",
        crate::model::labels::store::exp_time_sql("latest.exp")
    ))
    .bind(labeler_id)
    .bind(uris)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The page of an account or a public post on bsky.app, or empty.
fn bsky_url(s: &Subject) -> String {
    match s.kind() {
        SubjectKind::Account => format!("https://bsky.app/profile/{}", s.did()),
        SubjectKind::Record(r) if r.collection() == "app.bsky.feed.post" => {
            format!("https://bsky.app/profile/{}/post/{}", s.did(), r.rkey())
        }
        SubjectKind::Record(_)
        | SubjectKind::Message { .. }
        | SubjectKind::Convo { .. }
        | SubjectKind::Umbrae(_) => String::new(),
    }
}

/// `items` as CSV with `columns` (indexes into [`COLUMNS`]), as session `s`
/// may read them.
async fn csv_of(
    pool: &PgPool,
    s: &Session,
    items: &[(String, DateTime<Utc>)],
    columns: &[usize],
) -> Result<String, sqlx::Error> {
    let parsed: Vec<Option<Subject>> = items.iter().map(|(i, _)| parse_subject(i)).collect();
    let known: Vec<&Subject> = parsed.iter().flatten().collect();
    let open = {
        let mut conn = pool.acquire().await?;
        opened::may_read_subjects(&mut conn, Reader::Member(&s.did), known.iter().copied()).await?
    };
    // Whose tags and labels are told.
    let told = |x: &Subject| x.umbrae_uri().is_none() && open.has_subject(x);
    let told_of: Vec<&Subject> = known.iter().copied().filter(|x| told(x)).collect();
    let dids: Vec<&str> = known.iter().map(|x| x.did()).collect();
    let handles: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT did, handle FROM stored_did_document
         WHERE did = ANY($1) AND handle IS NOT NULL",
    )
    .bind(&dids)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let tags: HashMap<String, Vec<String>> = told_of
        .iter()
        .map(|x| x.to_param())
        .zip(tags_of(pool, s.labeler_id, &told_of).await?)
        .collect();
    let uris: Vec<String> = told_of.iter().filter_map(|x| x.label_target()).collect();
    let labels = labels_of(pool, s.labeler_id, &uris).await?;
    let mut out = csv::line(columns.iter().map(|c| COLUMNS[*c]));
    for ((item, added), subject) in items.iter().zip(&parsed) {
        let x = subject.as_ref();
        let shown = x.filter(|x| told(x));
        let all: [String; COLUMNS.len()] = [
            x.map(|x| x.did().to_owned()).unwrap_or_default(),
            item.clone(),
            x.and_then(|x| handles.get(x.did()).cloned())
                .unwrap_or_default(),
            shown
                .and_then(Subject::label_target)
                .and_then(|u| labels.get(&u))
                .map(|l| l.join("|"))
                .unwrap_or_default(),
            shown
                .and_then(|x| tags.get(&x.to_param()))
                .map(|t| t.join("|"))
                .unwrap_or_default(),
            x.map(bsky_url).unwrap_or_default(),
            time(*added),
        ];
        out.push_str(&csv::line(columns.iter().map(|c| &all[*c])));
    }
    Ok(out)
}

/// `GET /ui/workspace/export?column=…&filename=…`: the member's whole list.
pub async fn export(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let refused = |why: &str| no_store(page(StatusCode::BAD_REQUEST, "refused", why));
    let (mut picked, mut name) = (HashSet::new(), String::new());
    for (k, v) in url::form_urlencoded::parse(q.as_deref().unwrap_or("").as_bytes()) {
        match k.as_ref() {
            "column" => match COLUMNS.iter().position(|c| *c == v) {
                Some(i) => {
                    picked.insert(i);
                }
                None => return refused("Unknown column."),
            },
            "filename" => name = v.into_owned(),
            _ => {}
        }
    }
    if picked.is_empty() {
        return refused("Choose at least one column.");
    }
    let mut columns: Vec<usize> = picked.into_iter().collect();
    columns.sort_unstable();
    let r = async {
        let items = super::page_of(&st.pool, &s.did, 0, EXPORT_MAX + 1).await?;
        if items.len() as i64 > EXPORT_MAX {
            return Ok(None);
        }
        Ok::<_, sqlx::Error>(Some((
            items.len(),
            csv_of(&st.pool, &s, &items, &columns).await?,
        )))
    };
    match r.await {
        Ok(Some((n, body))) => {
            tracing::info!(event = "ui_workspace_export", by = %s.did, subjects = n);
            let mut r = body.into_response();
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            );
            // Only the characters `file_name` keeps.
            if let Ok(v) =
                HeaderValue::from_str(&format!("attachment; filename=\"{}\"", file_name(&name)))
            {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
            no_store(r)
        }
        Ok(None) => refused("One export holds at most 10000 subjects. Remove some first."),
        Err(e) => Error::from(e).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:plc:workspaceazaaaaaaaaaaaaa";

    #[test]
    fn an_item_is_judged_by_its_spelling() {
        for (item, want) in [
            (DID.to_owned(), Ok(DID.to_owned())),
            (
                format!("at://{DID}/app.bsky.feed.post/1"),
                Ok(format!("at://{DID}/app.bsky.feed.post/1")),
            ),
            (
                format!("https://bsky.app/profile/{DID}/post/1"),
                Ok(format!("at://{DID}/app.bsky.feed.post/1")),
            ),
            (
                format!("https://client.example/profile/{DID}/ppost/1"),
                Ok(format!("at://{DID}/tools.kryphocron.feed.postPrivate/1")),
            ),
            (
                format!("https://client.example/profile/{DID}/hpost/1"),
                Err(NO_UMBRAE_LINKS),
            ),
            ("alice.example".to_owned(), Err(NO_HANDLES)),
            (
                "at://alice.example/app.bsky.feed.post/1".to_owned(),
                Err(NO_HANDLES),
            ),
            ("nonsense".to_owned(), Err(NOT_AN_ADDRESS)),
            ("https://example.com/x".to_owned(), Err(NOT_AN_ADDRESS)),
            (format!("{DID}\0"), Err(NOT_AN_ADDRESS)),
        ] {
            assert_eq!(subject_of(&item), want, "{item}");
        }
    }

    #[test]
    fn files_are_read_by_their_columns_or_keys() {
        let items = |t: &str| file_items(t.as_bytes()).map(|i| (i.items, i.empty));
        let of = |v: &[&str], n: usize| Ok((v.iter().map(|s| (*s).to_owned()).collect(), n));
        // The record, not its author, when a file gives both.
        assert_eq!(
            items("\u{feff}did,\"uri\",tags\r\nd1,\"u,1\",x\r\nd2,,\r\n,,y\r\n"),
            of(&["u,1", "d2"], 1)
        );
        assert_eq!(items("d1\nd2\n"), of(&["d1", "d2"], 0));
        assert_eq!(
            items(r#"[{"did":"d1","uri":"u1"},{"did":"d2"},"s",{"x":1}]"#),
            of(&["u1", "d2", "s"], 1)
        );
        assert_eq!(items(r#"{"uri":"u1"}"#), of(&["u1"], 0));
        assert!(items("name,text\na,b\n").is_err());
        assert!(items("[1,").is_err());
        assert!(file_items(b"\x89PNG\xff").is_err());
        assert_eq!(
            typed("a, b\nc,,d").collect::<Vec<_>>(),
            ["a", "b", "c", "d"]
        );
    }

    #[test]
    fn a_file_name_holds_nothing_a_header_or_a_path_could_misread() {
        assert_eq!(file_name(""), "workspace-export.csv");
        assert_eq!(file_name("spam wave.csv"), "spam wave.csv");
        assert_eq!(file_name("../a\"\r\nb"), "ab.csv");
    }
}
