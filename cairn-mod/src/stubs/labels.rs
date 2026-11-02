//! The label-consumer stub: what prism does with cairn's labels (design
//! E2), so verification can watch enforcement without prism.
//!
//! It subscribes to `cairn` (cairn's `subscribeLabels` WebSocket URL) from
//! cursor 0 and keeps, per subject, `{"hidden", "removed", "restore"}` in
//! its state's `subjects`:
//!
//! - `!takedown`: hidden, and removed when `removeOnTakedown` (prism's
//!    onwards); `!suspend` and `!hide`: hidden only;
//! - a negation: no longer hidden; a removed subject is restored by reading
//!   the author's PDS (`pds`, the PDS stub or a real one) per prism's retry
//!   table: the record or an active account → `restored`; a takedown answer
//!   (`RepoTakendown`, `AccountTakedown`, status `takendown`/`suspended`) →
//!   retried every `restoreRetryMs` until `restoreWaitMs`, then `gave_up`;
//!   `RecordNotFound` → retried until `notFoundWaitMs`, then `deleted`;
//!   deactivated or repo not found → `stopped`.
//!
//! State: `{"cairn": "ws://…", "pds": "http://…", "removeOnTakedown":
//! false, "restoreRetryMs": 1000, "restoreWaitMs": 86400000,
//! "notFoundWaitMs": 3600000, "subjects": {}, "received": 0}`.

use std::time::Duration;

use axum::Router;
use futures_util::StreamExt;
use proto_blue::lex_data::LexValue;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use super::{Ctl, control};
use crate::relay::frame::decode_parts;

/// A starting state.
pub fn initial() -> Value {
    json!({"cairn": null, "pds": null, "removeOnTakedown": false, "restoreRetryMs": 1000,
           "restoreWaitMs": 86_400_000u64, "notFoundWaitMs": 3_600_000u64,
           "subjects": {}, "received": 0})
}

/// The stub's control routes (the consumer itself is [`run`]).
pub fn router(ctl: Ctl) -> Router {
    control().with_state(ctl)
}

fn set(c: &Ctl, uri: &str, f: impl FnOnce(&mut Value)) {
    c.update(|s| {
        let e = &mut s["subjects"][uri];
        if e.is_null() {
            *e = json!({"hidden": false, "removed": false, "restore": "none"});
        }
        f(e);
    });
}

/// One label (`uri`, `val`, `neg`).
pub fn apply(c: &Ctl, uri: &str, val: &str, neg: bool) -> Option<JoinHandle<()>> {
    let remove = c.state()["removeOnTakedown"].as_bool().unwrap_or(false);
    match (val, neg) {
        ("!takedown", false) => set(c, uri, |e| {
            e["hidden"] = json!(true);
            if remove {
                e["removed"] = json!(true);
                e["restore"] = json!("none");
            }
        }),
        ("!suspend" | "!hide", false) => set(c, uri, |e| e["hidden"] = json!(true)),
        ("!takedown" | "!suspend" | "!hide", true) => {
            let mut removed = false;
            set(c, uri, |e| {
                e["hidden"] = json!(false);
                removed = val == "!takedown" && e["removed"].as_bool().unwrap_or(false);
                if removed {
                    e["restore"] = json!("pending");
                }
            });
            if removed {
                return Some(tokio::spawn(restore(c.clone(), uri.to_owned())));
            }
        }
        _ => {}
    }
    None
}

/// What one PDS read says about a subject being restored.
async fn read_pds(pds: &str, uri: &str) -> &'static str {
    let client = reqwest::Client::new();
    let (url, account) = match uri.strip_prefix("at://") {
        Some(rest) => {
            let mut p = rest.splitn(3, '/');
            let (Some(d), Some(c), Some(r)) = (p.next(), p.next(), p.next()) else {
                return "stopped";
            };
            (
                format!("{pds}/xrpc/com.atproto.repo.getRecord?repo={d}&collection={c}&rkey={r}"),
                false,
            )
        }
        None => (
            format!("{pds}/xrpc/com.atproto.sync.getRepoStatus?did={uri}"),
            true,
        ),
    };
    let Ok(resp) = client.get(url).send().await else {
        return "retry";
    };
    let status = resp.status().as_u16();
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    if status == 200 {
        if !account {
            return "restored";
        }
        return match (body["active"].as_bool(), body["status"].as_str()) {
            (Some(true), _) => "restored",
            (_, Some("takendown" | "suspended")) => "takedown",
            _ => "stopped",
        };
    }
    match body["error"].as_str() {
        Some("RepoTakendown" | "AccountTakedown") => "takedown",
        Some("RecordNotFound") => "not_found",
        Some("RepoDeactivated" | "RepoNotFound") => "stopped",
        _ => "retry",
    }
}

async fn restore(c: Ctl, uri: String) {
    let started = Instant::now();
    loop {
        let st = c.state();
        let pds = st["pds"].as_str().unwrap_or_default().to_owned();
        let retry = Duration::from_millis(st["restoreRetryMs"].as_u64().unwrap_or(1000));
        let wait = Duration::from_millis(st["restoreWaitMs"].as_u64().unwrap_or(86_400_000));
        let not_found = Duration::from_millis(st["notFoundWaitMs"].as_u64().unwrap_or(3_600_000));
        let outcome = match read_pds(&pds, &uri).await {
            "restored" => Some("restored"),
            "stopped" => Some("stopped"),
            "takedown" if started.elapsed() >= wait => Some("gave_up"),
            "not_found" if started.elapsed() >= not_found => Some("deleted"),
            _ => None,
        };
        if let Some(o) = outcome {
            set(&c, &uri, |e| {
                e["restore"] = json!(o);
                if o == "restored" {
                    e["removed"] = json!(false);
                }
            });
            return;
        }
        tokio::time::sleep(retry).await;
    }
}

/// The `(uri, val, neg)` of each label in a `#labels` frame.
pub fn labels_of(bytes: &[u8]) -> Vec<(String, String, bool)> {
    let Some((header, body)) = decode_parts(bytes) else {
        return Vec::new();
    };
    let t = header
        .as_map()
        .and_then(|m| m.get("t"))
        .and_then(LexValue::as_str);
    if t != Some("#labels") {
        return Vec::new();
    }
    body.as_map()
        .and_then(|m| m.get("labels"))
        .and_then(LexValue::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(|l| {
            let m = l.as_map()?;
            Some((
                m.get("uri")?.as_str()?.to_owned(),
                m.get("val")?.as_str()?.to_owned(),
                m.get("neg").and_then(LexValue::as_bool).unwrap_or(false),
            ))
        })
        .collect()
}

/// Consume cairn's labels for the life of the task: reconnects every
/// second, resuming after the last `seq` received.
pub async fn run(c: Ctl) {
    let mut cursor = 0i64;
    loop {
        let Some(base) = c.state()["cairn"].as_str().map(str::to_owned) else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        if let Ok((mut ws, _)) =
            tokio_tungstenite::connect_async(format!("{base}?cursor={cursor}")).await
        {
            while let Some(Ok(msg)) = ws.next().await {
                let Message::Binary(b) = msg else {
                    continue;
                };
                if let Some((_, body)) = decode_parts(&b)
                    && let Some(seq) = body
                        .as_map()
                        .and_then(|m| m.get("seq"))
                        .and_then(LexValue::as_integer)
                {
                    cursor = cursor.max(seq);
                }
                for (uri, val, neg) in labels_of(&b) {
                    c.update(|s| s["received"] = json!(s["received"].as_u64().unwrap_or(0) + 1));
                    apply(&c, &uri, &val, neg);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
