//! Blob answers shared by the PDS stub's `getBlob` and the media stub (#308;
//! the media cases of,,).
//!
//! A blob is found by its key (the PDS stub: the CID; the media stub:
//! `<did>/<cid>`) in the state's `blobFiles` (a file path on the stub's
//! host, read per request, so a large blob is never held in the JSON state)
//! or `blobs` (base64). `blobCtl[key]` scripts how it is answered:
//!
//! ```json
//! {"ignoreRange": false, "contentLength": true,
//!  "chunkBytes": 65536, "delayMs": 0, "firstByteDelayMs": 0,
//!  "pace": [{"until": 4096, "chunkBytes": 4096, "delayMs": 0}],
//!  "stalls": [{"at": 2097152, "ms": 35000}],
//!  "closeAfterBytes": 2097152,
//!  "answers": [{"when": "bytes=0-", "status": 206, "start": 0, "end": 1048575,
//!               "total": "*", "contentRange": "…", "corrupt": true,
//!               "contentLength": 500000, "location": "http://…"}]}
//! ```
//!
//! - **Range** is honoured: one `bytes=a-b`, `bytes=a-` or `bytes=-n` is
//!   answered `206` with `Content-Range: bytes a-b/<size>`; a span past the
//!   end `416` with `bytes */<size>`; no `Range`, several ranges or a
//!   malformed one `200` with the whole blob. `ignoreRange` answers every
//!   request `200` whole.
//! - **`contentLength`**: `true` sends the span's true `Content-Length`; a
//!   number declares that length (the server sends at most that many bytes,
//!   and a body that ends short of it closes the connection); unset, the
//!   body is chunked.
//! - **`answers`**: each request takes (and removes) the first entry whose
//!   `when` equals its `Range` header (`"none"`: no `Range`; no `when`: any
//!   request). `status` `200` sends the whole blob (or `start`..=`end`) with
//!   no `Content-Range`; `206` sends `start`..=`end` (default the asked span)
//!   with `Content-Range: bytes start-end/total` (`total` default the size,
//!   or a literal such as `"*"`) unless `contentRange` gives the header
//!   whole; any other status sends no body, with `location` and
//!   `contentRange` when given (a `302` is a redirect). `corrupt` flips every
//!   byte (bytes that do not hash to the CID); `contentLength` overrides the
//!   blob's.
//! - **Pacing**: `chunkBytes` and `delayMs` (before each chunk; default the
//!   stub's global pacing), `pace` segments (each applies while fewer than
//!   `until` bytes are sent), `firstByteDelayMs` before the first byte,
//!   `stalls` (stop for `ms` once `at` bytes are sent), `closeAfterBytes`
//!   (the connection is cut once that many bytes are sent).
//!
//! The request's log entry carries its `range`, the answer's `status`, the
//! body bytes handed to the server so far (`sent`, updated per chunk), and,
//! once the body is over, `done` (sent to its end) or `closed` (the client
//! or cairn went away first, or `closeAfterBytes` cut it).

use std::path::PathBuf;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::Ctl;

/// Where a blob's bytes come from.
#[derive(Clone)]
enum Src {
    Mem(Bytes),
    File(PathBuf),
}

/// The blob `key` in `st` and its size.
async fn find(st: &Value, key: &str) -> Option<(Src, u64)> {
    if let Some(p) = st["blobFiles"][key].as_str() {
        let len = tokio::fs::metadata(p).await.ok()?.len();
        return Some((Src::File(PathBuf::from(p)), len));
    }
    let b = STANDARD.decode(st["blobs"][key].as_str()?).ok()?;
    let len = u64::try_from(b.len()).ok()?;
    Some((Src::Mem(Bytes::from(b)), len))
}

/// What a `Range` header asks of a blob of `len` bytes.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    Whole,
    /// Inclusive span.
    Span(u64, u64),
    Unsatisfiable,
}

fn parse_range(h: Option<&str>, len: u64) -> Asked {
    let Some(spec) = h.and_then(|h| h.trim().strip_prefix("bytes=")) else {
        return Asked::Whole;
    };
    if spec.contains(',') {
        return Asked::Whole;
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return Asked::Whole;
    };
    let (a, b) = (a.trim(), b.trim());
    match (a.parse::<u64>().ok(), b.parse::<u64>().ok()) {
        (None, Some(n)) if a.is_empty() => {
            if n == 0 || len == 0 {
                Asked::Unsatisfiable
            } else {
                Asked::Span(len.saturating_sub(n), len - 1)
            }
        }
        (Some(s), None) if b.is_empty() => {
            if s >= len {
                Asked::Unsatisfiable
            } else {
                Asked::Span(s, len - 1)
            }
        }
        (Some(s), Some(e)) if s <= e => {
            if s >= len {
                Asked::Unsatisfiable
            } else {
                Asked::Span(s, e.min(len - 1))
            }
        }
        _ => Asked::Whole,
    }
}

/// The answer to send.
#[derive(Debug)]
struct Plan {
    status: u16,
    start: u64,
    /// Exclusive.
    end: u64,
    content_range: Option<String>,
    location: Option<String>,
    content_length: Option<u64>,
    corrupt: bool,
    body: bool,
}

/// `true`: the span's length; a number: that; else none.
fn length_of(v: &Value, span: u64) -> Option<Option<u64>> {
    match v {
        Value::Bool(true) => Some(Some(span)),
        Value::Bool(false) => Some(None),
        Value::Number(n) => Some(n.as_u64()),
        _ => None,
    }
}

fn plan(ctl: &Value, answer: Option<&Value>, range: Option<&str>, len: u64) -> Plan {
    let asked = if ctl["ignoreRange"].as_bool() == Some(true) {
        Asked::Whole
    } else {
        parse_range(range, len)
    };
    let mut p = Plan {
        status: 200,
        start: 0,
        end: len,
        content_range: None,
        location: None,
        content_length: None,
        corrupt: false,
        body: true,
    };
    match asked {
        Asked::Whole => {}
        Asked::Span(s, e) => {
            p.status = 206;
            p.start = s;
            p.end = e + 1;
            p.content_range = Some(format!("bytes {s}-{e}/{len}"));
        }
        Asked::Unsatisfiable => {
            p.status = 416;
            p.end = 0;
            p.body = false;
            p.content_range = Some(format!("bytes */{len}"));
        }
    }
    if let Some(a) = answer {
        let status = a["status"]
            .as_u64()
            .and_then(|s| u16::try_from(s).ok())
            .unwrap_or(p.status);
        let literal = a["contentRange"].as_str().map(str::to_owned);
        p.corrupt = a["corrupt"].as_bool() == Some(true);
        match status {
            200 => {
                p.start = a["start"].as_u64().unwrap_or(0);
                p.end = a["end"].as_u64().map_or(len, |e| e + 1);
                p.content_range = literal;
                p.body = true;
            }
            206 => {
                let (s0, e0) = if p.status == 206 {
                    (p.start, p.end)
                } else {
                    (0, len)
                };
                p.start = a["start"].as_u64().unwrap_or(s0);
                p.end = a["end"].as_u64().map_or(e0, |e| e + 1);
                let total = match &a["total"] {
                    Value::String(t) => t.clone(),
                    Value::Number(n) => n.to_string(),
                    _ => len.to_string(),
                };
                p.content_range = literal.or_else(|| {
                    Some(format!(
                        "bytes {}-{}/{total}",
                        p.start,
                        p.end.saturating_sub(1)
                    ))
                });
                p.body = true;
            }
            _ => {
                p.start = 0;
                p.end = 0;
                p.body = false;
                p.content_range = literal;
                p.location = a["location"].as_str().map(str::to_owned);
            }
        }
        p.status = status;
    }
    p.end = p.end.min(len);
    p.start = p.start.min(p.end);
    let span = p.end - p.start;
    p.content_length = answer
        .and_then(|a| length_of(&a["contentLength"], span))
        .or_else(|| length_of(&ctl["contentLength"], span))
        .flatten();
    p
}

/// Take the first scripted answer for `key` that matches `range`.
fn take_answer(c: &Ctl, key: &str, range: Option<&str>) -> Option<Value> {
    let mut out = None;
    c.update(|s| {
        let Some(q) = s
            .get_mut("blobCtl")
            .and_then(|b| b.get_mut(key))
            .and_then(|b| b.get_mut("answers"))
            .and_then(Value::as_array_mut)
        else {
            return;
        };
        let hit = q.iter().position(|a| match a["when"].as_str() {
            None => true,
            Some("none") => range.is_none(),
            Some(w) => range == Some(w),
        });
        if let Some(i) = hit {
            out = Some(q.remove(i));
        }
    });
    out
}

/// Chunk size and delay for the byte at `sent`.
struct Pace {
    chunk: u64,
    delay: u64,
    /// `(until, chunk, delay)`.
    segments: Vec<(u64, u64, u64)>,
}

impl Pace {
    fn at(&self, sent: u64) -> (u64, u64, Option<u64>) {
        for &(until, chunk, delay) in &self.segments {
            if sent < until {
                return (chunk.max(1), delay, Some(until));
            }
        }
        (self.chunk.max(1), self.delay, None)
    }
}

/// Writes the body's progress into its log entry, and its end on drop.
struct Progress {
    ctl: Ctl,
    idx: usize,
    sent: u64,
    done: bool,
}

impl Drop for Progress {
    fn drop(&mut self) {
        let (sent, done) = (self.sent, self.done);
        self.ctl.amend(self.idx, |e| {
            e["sent"] = json!(sent);
            e["done"] = json!(done);
            e["closed"] = json!(!done);
        });
    }
}

struct Feed {
    src: Src,
    file: Option<tokio::fs::File>,
    pos: u64,
    end: u64,
    pace: Pace,
    first_delay: u64,
    stalls: Vec<(u64, u64)>,
    close_after: Option<u64>,
    corrupt: bool,
    started: bool,
    failed: bool,
    progress: Progress,
}

async fn sleep_ms(ms: u64) {
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

async fn next_chunk(mut f: Feed) -> Option<(std::io::Result<Bytes>, Feed)> {
    if f.failed {
        return None;
    }
    if f.pos >= f.end {
        f.progress.done = true;
        return None;
    }
    let sent = f.progress.sent;
    if !f.started {
        f.started = true;
        sleep_ms(f.first_delay).await;
    }
    while let Some(i) = f.stalls.iter().position(|&(at, _)| at <= sent) {
        let (_, ms) = f.stalls.remove(i);
        sleep_ms(ms).await;
    }
    if f.close_after.is_some_and(|c| sent >= c) {
        f.failed = true;
        return Some((Err(std::io::Error::other("stub: closeAfterBytes")), f));
    }
    let (chunk, delay, boundary) = f.pace.at(sent);
    sleep_ms(delay).await;
    let mut n = chunk.min(f.end - f.pos);
    for &(at, _) in &f.stalls {
        if at > sent {
            n = n.min(at - sent);
        }
    }
    if let Some(c) = f.close_after.filter(|&c| c > sent) {
        n = n.min(c - sent);
    }
    if let Some(b) = boundary.filter(|&b| b > sent) {
        n = n.min(b - sent);
    }
    let bytes = match &f.src {
        Src::Mem(b) => {
            let (a, z) = (
                usize::try_from(f.pos).unwrap_or(usize::MAX),
                usize::try_from(f.pos + n).unwrap_or(usize::MAX),
            );
            b.slice(a..z)
        }
        Src::File(path) => {
            if f.file.is_none() {
                let opened = async {
                    let mut file = tokio::fs::File::open(path).await?;
                    file.seek(std::io::SeekFrom::Start(f.pos)).await?;
                    Ok::<_, std::io::Error>(file)
                };
                match opened.await {
                    Ok(file) => f.file = Some(file),
                    Err(e) => {
                        f.failed = true;
                        return Some((Err(e), f));
                    }
                }
            }
            let mut buf = vec![0u8; usize::try_from(n).unwrap_or(65536)];
            let read = match f.file.as_mut() {
                Some(file) => file.read_exact(&mut buf).await,
                None => Err(std::io::Error::other("no file")),
            };
            if let Err(e) = read {
                f.failed = true;
                return Some((Err(e), f));
            }
            Bytes::from(buf)
        }
    };
    let bytes = if f.corrupt {
        Bytes::from(bytes.iter().map(|b| b ^ 0x5a).collect::<Vec<u8>>())
    } else {
        bytes
    };
    f.pos += n;
    f.progress.sent = sent + n;
    let now = f.progress.sent;
    f.progress
        .ctl
        .amend(f.progress.idx, |e| e["sent"] = json!(now));
    Some((Ok(bytes), f))
}

fn num(v: &Value, k: &str, default: u64) -> u64 {
    v[k].as_u64().unwrap_or(default)
}

/// Answer the blob `key` (see the module doc) for the request logged at
/// `idx`, `st` being the stub's state and `global` its default pacing
/// (`chunkBytes`, `delayMs`). `None` when the blob is not held and no
/// scripted answer applies.
pub async fn answer(
    c: &Ctl,
    idx: usize,
    st: &Value,
    key: &str,
    headers: &HeaderMap,
    global: &Value,
) -> Option<Response> {
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let ctl = &st["blobCtl"][key];
    let scripted = take_answer(c, key, range.as_deref());
    let found = find(st, key).await;
    let len = match (&found, &scripted) {
        (Some((_, len)), _) => *len,
        (None, Some(_)) => 0,
        (None, None) => return None,
    };
    let p = plan(ctl, scripted.as_ref(), range.as_deref(), len);
    c.amend(idx, |e| e["status"] = json!(p.status));
    let streaming = p.body && found.is_some() && p.end > p.start;
    let mut r = if let (true, Some((src, _))) = (streaming, found) {
        let feed = Feed {
            src,
            file: None,
            pos: p.start,
            end: p.end,
            pace: Pace {
                chunk: num(ctl, "chunkBytes", num(global, "chunkBytes", 65536)),
                delay: num(ctl, "delayMs", num(global, "delayMs", 0)),
                segments: ctl["pace"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|s| {
                                (
                                    num(s, "until", 0),
                                    num(s, "chunkBytes", 65536),
                                    num(s, "delayMs", 0),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            },
            first_delay: num(ctl, "firstByteDelayMs", 0),
            stalls: ctl["stalls"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|s| (num(s, "at", 0), num(s, "ms", 0)))
                        .collect()
                })
                .unwrap_or_default(),
            close_after: ctl["closeAfterBytes"].as_u64(),
            corrupt: p.corrupt,
            started: false,
            failed: false,
            progress: Progress {
                ctl: c.clone(),
                idx,
                sent: 0,
                done: false,
            },
        };
        let mut r = Response::new(Body::from_stream(futures_util::stream::unfold(
            feed, next_chunk,
        )));
        if let Some(n) = p.content_length {
            r.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from(n));
        }
        r
    } else {
        c.amend(idx, |e| {
            e["sent"] = json!(0);
            e["done"] = json!(true);
        });
        Response::new(Body::empty())
    };
    *r.status_mut() = StatusCode::from_u16(p.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = r.headers_mut();
    if streaming {
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    if ctl["ignoreRange"].as_bool() != Some(true) {
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    if let Some(v) = p.content_range.and_then(|v| HeaderValue::from_str(&v).ok()) {
        h.insert(header::CONTENT_RANGE, v);
    }
    if let Some(v) = p.location.and_then(|v| HeaderValue::from_str(&v).ok()) {
        h.insert(header::LOCATION, v);
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_parse_as_a_server_reads_them() {
        assert_eq!(parse_range(None, 10), Asked::Whole);
        assert_eq!(parse_range(Some("bytes=0-1"), 10), Asked::Span(0, 1));
        assert_eq!(parse_range(Some("bytes=4-"), 10), Asked::Span(4, 9));
        assert_eq!(parse_range(Some("bytes=-3"), 10), Asked::Span(7, 9));
        assert_eq!(parse_range(Some("bytes=5-99"), 10), Asked::Span(5, 9));
        assert_eq!(parse_range(Some("bytes=10-"), 10), Asked::Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=0-1,4-5"), 10), Asked::Whole);
        assert_eq!(parse_range(Some("items=0-1"), 10), Asked::Whole);
        assert_eq!(parse_range(Some("bytes=5-2"), 10), Asked::Whole);
    }

    #[test]
    fn a_scripted_answer_shapes_the_plan() {
        let ctl = json!({"contentLength": true});
        let a = json!({"status": 206, "start": 0, "end": 3, "total": "*"});
        let p = plan(&ctl, Some(&a), Some("bytes=0-4095"), 100);
        assert_eq!((p.status, p.start, p.end), (206, 0, 4));
        assert_eq!(p.content_range.as_deref(), Some("bytes 0-3/*"));
        assert_eq!(p.content_length, Some(4));
        let whole = plan(&ctl, Some(&json!({"status": 200})), Some("bytes=0-"), 100);
        assert_eq!(
            (whole.status, whole.end, whole.content_range),
            (200, 100, None)
        );
        let lying = plan(
            &json!({}),
            Some(&json!({"status": 200, "contentLength": 50})),
            None,
            100,
        );
        assert_eq!(lying.content_length, Some(50));
        let moved = plan(
            &json!({}),
            Some(&json!({"status": 302, "location": "http://x/"})),
            None,
            100,
        );
        assert!(!moved.body);
        assert_eq!(moved.location.as_deref(), Some("http://x/"));
    }
}
