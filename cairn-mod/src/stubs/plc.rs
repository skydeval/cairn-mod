//! The PLC stub: DID documents from the state `{"docs": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa":
//! {…}}}` at `GET /<did>` (a missing DID is `404`), and audit logs from
//! `{"audit": {"did:plc:azaaaaaaaaaaaaaaaaaaaaaa": [<entry>, …]}}` at `GET /<did>/log/audit` (a
//! missing DID is `404`), each answered after `auditDelayMs` (default 0; set
//! it above 5000 to exercise the timeline's 5 s bound). Documents are
//! answered after `resolveDelayMs` (default 0), to stall DID resolution.
//!
//! **Operations.**
//!
//! - `GET /<did>/data`: the DID's current PLC data (`rotationKeys`,
//!   `verificationMethods`, `alsoKnownAs`, `services`): `data[did]` when
//!   set, else read from its document (no rotation keys).
//! - `GET /<did>/log`: the operations of its un-nullified audit entries.
//! - `POST /<did>`: an operation, applied as the directory would (no
//!   signature check): `data` and the document follow it, and the audit log
//!   gains an entry with its CID (DAG-CBOR, SHA-256 of the signed
//!   operation, [`op_cid`]). The PDS stub forwards `submitPlcOperation`
//!   here ([`apply_operation`]).
//! - `logFail: <status>`: `GET /<did>/log/audit` and `GET /<did>/log`
//!   answer that status for as long as it is set (a log that keeps failing).
//! - `POST /_stub/label-key {"did", "key"}`: the document (and `data`) made
//!   to name `key` (`did:key:z…` or `z…`) as `#atproto_label` by hand, as an
//!   admin changing it with other tools would.
//! - `POST /_stub/nullify {"did", "cid"}`: that entry is marked
//!   `nullified`, and the document returns to the last un-nullified
//!   operation (or to what it was before the nullified one was applied).

use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::{Ctl, control};
use crate::model::record::check_version;

/// A starting state.
pub fn initial() -> Value {
    json!({"docs": {}, "audit": {}, "auditDelayMs": 0, "resolveDelayMs": 0,
           "data": {}, "logFail": null, "priorData": {}})
}

/// A DID document naming `pds` as the `#atproto_pds` endpoint (and, when
/// given, `appview` as `#bsky_appview`).
pub fn doc(did: &str, pds: &str, appview: Option<&str>) -> Value {
    let mut services = vec![
        json!({"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds}),
    ];
    if let Some(a) = appview {
        services.push(json!({"id": "#bsky_appview", "type": "BskyAppView", "serviceEndpoint": a}));
    }
    json!({"id": did, "alsoKnownAs": [], "service": services})
}

/// One audit-log entry, as the PLC directory writes it.
pub fn audit_entry(did: &str, kind: &str, created_at: &str) -> Value {
    json!({
        "did": did, "cid": "bafyreistub", "nullified": false, "createdAt": created_at,
        "operation": {"type": kind}
    })
}

/// The CID of a (signed) operation: DAG-CBOR, SHA-256.
pub fn op_cid(op: &Value) -> Option<String> {
    check_version(op, None).ok().map(|v| v.cid.canonical())
}

fn fragment(id: &str) -> &str {
    id.rsplit_once('#').map_or(id, |(_, f)| f)
}

/// PLC data read from a DID document (no rotation keys).
pub fn data_from_doc(doc: &Value) -> Value {
    let mut methods = serde_json::Map::new();
    for m in doc["verificationMethod"].as_array().into_iter().flatten() {
        if let (Some(id), Some(mb)) = (m["id"].as_str(), m["publicKeyMultibase"].as_str()) {
            methods.insert(fragment(id).to_owned(), json!(format!("did:key:{mb}")));
        }
    }
    let mut services = serde_json::Map::new();
    for s in doc["service"].as_array().into_iter().flatten() {
        if let Some(id) = s["id"].as_str() {
            services.insert(
                fragment(id).to_owned(),
                json!({"type": s["type"], "endpoint": s["serviceEndpoint"]}),
            );
        }
    }
    json!({"rotationKeys": [], "verificationMethods": methods,
           "alsoKnownAs": doc["alsoKnownAs"].as_array().cloned().unwrap_or_default(),
           "services": services})
}

/// The DID document PLC data makes.
pub fn doc_from_data(did: &str, data: &Value) -> Value {
    let empty = serde_json::Map::new();
    let methods: Vec<Value> = data["verificationMethods"]
        .as_object()
        .unwrap_or(&empty)
        .iter()
        .map(|(name, key)| {
            let k = key.as_str().unwrap_or_default();
            json!({"id": format!("{did}#{name}"), "type": "Multikey", "controller": did,
                   "publicKeyMultibase": k.strip_prefix("did:key:").unwrap_or(k)})
        })
        .collect();
    let services: Vec<Value> = data["services"]
        .as_object()
        .unwrap_or(&empty)
        .iter()
        .map(|(name, s)| {
            json!({"id": format!("#{name}"), "type": s["type"], "serviceEndpoint": s["endpoint"]})
        })
        .collect();
    json!({"@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
           "id": did, "alsoKnownAs": data["alsoKnownAs"], "verificationMethod": methods,
           "service": services})
}

/// The DID's current PLC data, if the stub knows the DID.
pub fn current_data(st: &Value, did: &str) -> Option<Value> {
    if let Some(d) = st["data"].get(did).filter(|d| d.is_object()) {
        return Some(d.clone());
    }
    st["docs"].get(did).map(data_from_doc)
}

/// The CID of the DID's last un-nullified audit entry (an operation's
/// `prev`).
pub fn last_cid(st: &Value, did: &str) -> Option<String> {
    st["audit"][did]
        .as_array()?
        .iter()
        .rev()
        .find(|e| !e["nullified"].as_bool().unwrap_or(false))
        .and_then(|e| e["cid"].as_str().map(str::to_owned))
}

fn op_data(op: &Value) -> Value {
    json!({"rotationKeys": op["rotationKeys"], "verificationMethods": op["verificationMethods"],
           "alsoKnownAs": op["alsoKnownAs"], "services": op["services"]})
}

/// Apply `op` (CID `cid`) to `did`, as the directory does on a valid
/// submission: its data, document and a new audit entry.
pub fn apply_operation(plc: &Ctl, did: &str, op: &Value, cid: &str) {
    plc.update(|s| {
        let before = current_data(s, did);
        if let Some(b) = before {
            s["priorData"][cid] = b;
        }
        let data = op_data(op);
        s["docs"][did] = doc_from_data(did, &data);
        s["data"][did] = data;
        if !s["audit"][did].is_array() {
            s["audit"][did] = json!([]);
        }
        if let Some(log) = s["audit"][did].as_array_mut() {
            log.push(
                json!({"did": did, "operation": op, "cid": cid, "nullified": false,
                            "createdAt": chrono::Utc::now().to_rfc3339()}),
            );
        }
    });
}

async fn resolve(State(c): State<Ctl>, Path(did): Path<String>, headers: HeaderMap) -> Response {
    c.record("GET", &format!("/{did}"), None, &headers);
    let delay = c.state()["resolveDelayMs"].as_u64().unwrap_or(0);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    match c.state()["docs"].get(&did) {
        Some(d) => axum::Json(d.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `auditDelayMs` and `logFail` for the log reads.
async fn log_gate(c: &Ctl) -> Option<Response> {
    let state = c.state();
    let delay = state["auditDelayMs"].as_u64().unwrap_or(0);
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    state["logFail"].as_u64().map(|s| {
        StatusCode::from_u16(u16::try_from(s).unwrap_or(503))
            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
            .into_response()
    })
}

async fn audit_log(State(c): State<Ctl>, Path(did): Path<String>, headers: HeaderMap) -> Response {
    c.record("GET", &format!("/{did}/log/audit"), None, &headers);
    if let Some(r) = log_gate(&c).await {
        return r;
    }
    match c.state()["audit"].get(&did) {
        Some(log) => axum::Json(log.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn op_log(State(c): State<Ctl>, Path(did): Path<String>, headers: HeaderMap) -> Response {
    c.record("GET", &format!("/{did}/log"), None, &headers);
    if let Some(r) = log_gate(&c).await {
        return r;
    }
    match c.state()["audit"][&did].as_array() {
        Some(log) => axum::Json(Value::Array(
            log.iter()
                .filter(|e| !e["nullified"].as_bool().unwrap_or(false))
                .map(|e| e["operation"].clone())
                .collect(),
        ))
        .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn plc_data(State(c): State<Ctl>, Path(did): Path<String>, headers: HeaderMap) -> Response {
    c.record("GET", &format!("/{did}/data"), None, &headers);
    match current_data(&c.state(), &did) {
        Some(mut d) => {
            d["did"] = json!(did);
            axum::Json(d).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn submit(
    State(c): State<Ctl>,
    Path(did): Path<String>,
    headers: HeaderMap,
    axum::Json(op): axum::Json<Value>,
) -> Response {
    c.record("POST", &format!("/{did}"), None, &headers);
    if !matches!(op["type"].as_str(), Some("plc_operation" | "plc_tombstone")) {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"message": "bad operation"})),
        )
            .into_response();
    }
    let Some(cid) = op_cid(&op) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"message": "not DAG-CBOR"})),
        )
            .into_response();
    };
    apply_operation(&c, &did, &op, &cid);
    StatusCode::OK.into_response()
}

async fn set_label_key(State(c): State<Ctl>, axum::Json(v): axum::Json<Value>) -> Response {
    let (Some(did), Some(key)) = (v["did"].as_str(), v["key"].as_str()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let did_key = if key.starts_with("did:key:") {
        key.to_owned()
    } else {
        format!("did:key:{key}")
    };
    let mut found = false;
    c.update(|s| {
        if let Some(mut data) = current_data(s, did) {
            data["verificationMethods"]["atproto_label"] = json!(did_key);
            s["docs"][did] = doc_from_data(did, &data);
            s["data"][did] = data;
            found = true;
        }
    });
    if found {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn nullify(State(c): State<Ctl>, axum::Json(v): axum::Json<Value>) -> Response {
    let (Some(did), Some(cid)) = (v["did"].as_str(), v["cid"].as_str()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut found = false;
    c.update(|s| {
        if let Some(log) = s["audit"][did].as_array_mut() {
            for e in log.iter_mut() {
                if e["cid"].as_str() == Some(cid) {
                    e["nullified"] = json!(true);
                    found = true;
                }
            }
        }
        if !found {
            return;
        }
        let last_op = s["audit"][did].as_array().and_then(|log| {
            log.iter()
                .rev()
                .find(|e| {
                    !e["nullified"].as_bool().unwrap_or(false)
                        && e["operation"]["verificationMethods"].is_object()
                })
                .map(|e| op_data(&e["operation"]))
        });
        if let Some(data) = last_op.or_else(|| s["priorData"].get(cid).cloned()) {
            s["docs"][did] = doc_from_data(did, &data);
            s["data"][did] = data;
        }
    });
    if found {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

/// The PLC stub's routes.
pub fn router(ctl: Ctl) -> Router {
    Router::new()
        .route("/{did}", get(resolve).post(submit))
        .route("/{did}/log/audit", get(audit_log))
        .route("/{did}/log", get(op_log))
        .route("/{did}/data", get(plc_data))
        .route("/_stub/label-key", post(set_label_key))
        .route("/_stub/nullify", post(nullify))
        .merge(control())
        .with_state(ctl)
}
