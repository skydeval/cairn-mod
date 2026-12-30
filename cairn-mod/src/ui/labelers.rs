//! Configure → Labelers, a labeler's pages and the new-labeler wizard, over
//! [`crate::model::labeler::setup`].
//!
//! - **The list** (`GET /ui/configure/labelers`, the first Configure tab):
//!   every labeler, to every member, as a card ([`LabelerCard`],
//!   `templates/labeler_card.html`, shared with the switcher): name, type,
//!   layers and state as pills, public DID and handle, and the document
//!   state per identity, the record status and unable-to-sign flags as
//!   pills. "New labeler" for `instance.labelers`.
//! - **A labeler's pages** (`GET /ui/labelers/{id}` and
//!   `/ui/labelers/{id}/{tab}`), readable by every member, edited with the
//!   tab's permission: Overview (per identity: DID, handle, origin and, on
//!   request, its reachability, the DID-document mode, the document check
//!   in Ozone's terms, the proxy blocks, the document cairn serves, and a
//!   warning while prism has not confirmed the identity), Definitions (the
//!   editor, with live validation), Reasons (moderation), Kryphocron twin
//!   (moderation), Keys, Publish ([`super::publish`]), Team, and Requests
//!   and rules (labels-only; the tab only says they are not available).
//! - **The wizard** (`/ui/labelers/new`, `/ui/labelers/{id}/setup/{step}`),
//!   in the spirit of Ozone's `ConfigurationFlow`: one step per screen,
//!   each saved as a draft and resumable at its first step not done
//!   (`/ui/labelers/{id}/setup`). Step 8 adds the twin in one step: a
//!   cairn-hosted `did:web` of `<host>` with `-kryphocron` before its first
//!   dot, its key, no account; steps 2–6 take `?side=kryphocron` to set it up
//!   by hand instead. Each POST checks the step's permission first and
//!   writes nothing without it.
//!
//! **Permissions** ([`may`]): `instance.labelers` (instance role),
//! `labeler.setup`, `labeler.definitions` and `labeler.publish` (effective
//! on the labeler).

use std::collections::BTreeSet;

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sqlx::PgPool;

use super::actions::Fields;
use super::publish::{Publisher, may_publish};
use super::session::Session;
use super::status::StatusView;
use super::{UiState, csrf_field, csrf_refusal, no_store, page, render, see_other, signed_in};
use crate::db::TxError;
use crate::error::Error;
use crate::model::label_values::{Blurs, DefaultSetting, LabelDefinition, LabelValues, Severity};
use crate::model::labeler::account::{self, AccountError};
use crate::model::labeler::keys::{self, KeyError};
use crate::model::labeler::registry::{DocMode, Identity, Kind, Labeler, Side};
use crate::model::labeler::reporting::{self, Reporting};
use crate::model::labeler::setup::{
    self, CONTRACT_NEEDED, DocCheck, IdentityInput, List, ListSource, SetupError,
};
use crate::model::labeler::umbrae_gate;
use crate::model::labeler::{PRIMARY, publish as model_publish};
use crate::model::reasons::{Locale, Reason};
use crate::xrpc::proxy::{HostKind, blocks};

/// The Configure tab.
pub const LIST_PATH: &str = "/ui/configure/labelers";
/// Wizard step 1.
pub const NEW_PATH: &str = "/ui/labelers/new";

/// A permission a labeler screen checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Perm {
    /// `instance.labelers`: create labelers.
    InstanceLabelers,
    /// `labeler.setup`: identities, keys, proxy, twin.
    Setup,
    /// `labeler.definitions`: definitions and reasons.
    Definitions,
    /// `labeler.publish`: publish.
    Publish,
}

impl Perm {
    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Self::InstanceLabelers => "instance.labelers",
            Self::Setup => "labeler.setup",
            Self::Definitions => "labeler.definitions",
            Self::Publish => "labeler.publish",
        }
    }
}

/// Whether `did` holds `perm`: `instance.labelers` from its instance role,
/// a labeler permission effective on labeler `labeler_id`.
///
/// # Errors
///
/// A database error.
pub async fn may(
    pool: &PgPool,
    did: &str,
    perm: Perm,
    labeler_id: i64,
) -> Result<bool, sqlx::Error> {
    use crate::auth::roles::{self, Permission};
    let mut conn = pool.acquire().await?;
    Ok(match perm {
        Perm::InstanceLabelers => roles::instance_grants(&mut conn, did)
            .await?
            .is_some_and(|g| g.has(Permission::InstanceLabelers)),
        Perm::Setup => roles::grants_on(&mut conn, did, labeler_id)
            .await?
            .is_some_and(|g| g.has(Permission::LabelerSetup)),
        Perm::Definitions => roles::grants_on(&mut conn, did, labeler_id)
            .await?
            .is_some_and(|g| g.has(Permission::LabelerDefinitions)),
        Perm::Publish => {
            drop(conn);
            may_publish(pool, did, labeler_id).await?
        }
    })
}

fn unavailable() -> Response {
    no_store(page(
        StatusCode::SERVICE_UNAVAILABLE,
        "labelers",
        "Labeler setup is not available on this instance.",
    ))
}

fn not_found() -> Response {
    no_store(page(StatusCode::NOT_FOUND, "labelers", "No such labeler."))
}

/// An Umbrae labeler's wizard has steps 1, 7 and 10 only.
const UMBRAE_NO_STEP: &str =
    "An Umbrae labeler has no identity, account, key, proxy, twin or publish step.";

fn forbidden(perm: Perm) -> Response {
    no_store(page(
        StatusCode::FORBIDDEN,
        "refused",
        &format!("This needs the {} permission.", perm.name()),
    ))
}

fn setup_refusal(e: SetupError) -> Response {
    match e {
        SetupError::Refused(m) => no_store(page(StatusCode::BAD_REQUEST, "refused", &m)),
        SetupError::Key(KeyError::Refused(m) | KeyError::DirUnusable(m)) => {
            no_store(page(StatusCode::BAD_REQUEST, "refused", &m))
        }
        SetupError::Tx(TxError::Db(e)) | SetupError::Key(KeyError::Tx(TxError::Db(e))) => {
            Error::from(e).into_response()
        }
        other => {
            tracing::error!(event = "labeler_setup_failed", error = %other);
            no_store(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "labelers",
                "The change could not be saved.",
            ))
        }
    }
}

fn kind_words(k: Kind) -> &'static str {
    match k {
        Kind::Moderation => "moderation",
        Kind::LabelsOnly => "labels-only",
    }
}

fn doc_mode_words(m: DocMode) -> &'static str {
    match m {
        DocMode::CairnWeb => "did:web, cairn hosts the document",
        DocMode::ExternalWeb => "did:web hosted elsewhere",
        DocMode::Plc => "did:plc",
    }
}

/// One status pill on a labeler card: its words, and its tone (`on` when
/// all is well, `amber` when it needs a look, `off` when it is broken).
#[derive(Debug, Clone)]
pub struct StatusPill {
    /// What it says.
    pub text: String,
    /// `on`, `amber` or `off`.
    pub tone: &'static str,
}

impl StatusPill {
    pub(crate) fn new(text: impl Into<String>, tone: &'static str) -> Self {
        Self {
            text: text.into(),
            tone,
        }
    }
}

/// One labeler card (`templates/labeler_card.html`), shared by
/// Configure → Labelers and the labeler switcher: its name, its type and
/// layers and state as pills, and (on the list) its status as pills.
#[derive(Debug, Clone)]
pub struct LabelerCard {
    /// `labeler.id`.
    pub id: i64,
    /// Its name.
    pub name: String,
    /// Where its name links (setup for a draft).
    pub href: String,
    /// `moderation` or `labels-only`.
    pub kind: &'static str,
    /// Its layers: `Public`, `Kryphocron`, `Umbrae`.
    pub layers: Vec<&'static str>,
    /// Its state, in words.
    pub state: String,
    /// The state pill's tone.
    pub state_tone: &'static str,
    /// Its public DID, or empty.
    pub did: String,
    /// Its public handle, or empty.
    pub handle: String,
    /// Its documents, records and signing, as pills (the list only).
    pub status: Vec<StatusPill>,
    /// The session's labeler (the one the member is working on).
    pub current: bool,
    /// On the switcher: where to go after choosing it. Empty on the list.
    pub switch_to: String,
}

impl LabelerCard {
    /// A card with no status pills, DID or handle: the switcher's.
    pub fn brief(
        id: i64,
        name: String,
        kind: &str,
        state: &str,
        layers: Vec<&'static str>,
        current: bool,
    ) -> Self {
        Self {
            id,
            name,
            href: if state == "draft" {
                format!("/ui/labelers/{id}/setup")
            } else {
                format!("/ui/labelers/{id}")
            },
            kind: if kind == "moderation" {
                "moderation"
            } else {
                "labels-only"
            },
            layers,
            state: state_words(state),
            state_tone: state_tone(state),
            did: String::new(),
            handle: String::new(),
            status: Vec::new(),
            current,
            switch_to: String::new(),
        }
    }
}

/// A labeler's layers: an Umbrae labeler has only its Umbrae one; any other
/// has its public one, then its Kryphocron twin and its Umbrae layer when
/// it has them.
pub fn layers_of(umbrae_labeler: bool, kryphocron: bool, umbrae_layer: bool) -> Vec<&'static str> {
    if umbrae_labeler {
        return vec!["Umbrae"];
    }
    let mut v = vec!["Public"];
    if kryphocron {
        v.push("Kryphocron");
    }
    if umbrae_layer {
        v.push("Umbrae");
    }
    v
}

/// The state pill's tone: active is well, a draft needs finishing.
fn state_tone(state: &str) -> &'static str {
    match state {
        "active" => "on",
        "draft" => "amber",
        _ => "",
    }
}

#[derive(Template)]
#[template(path = "labelers.html")]
struct ListTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    rows: Vec<LabelerCard>,
    can_create: bool,
    /// The Locus trust link's key, or empty when none is loaded.
    locus_key: String,
    /// The line the Locus admin runs to pin it.
    set_key: String,
    /// The linked Locus's URL (set, or the default), or empty.
    linked_locus: String,
    /// It is the setting, not the default.
    linked_set: bool,
}

/// The identity facts the registry does not hold.
#[derive(Debug, Clone, Default)]
struct IdentityExtra {
    handle: Option<String>,
    doc_state: Option<String>,
    can_sign: bool,
    prism_confirmed: bool,
}

async fn extras(
    pool: &PgPool,
) -> Result<std::collections::HashMap<i64, IdentityExtra>, sqlx::Error> {
    type Row = (i64, Option<String>, Option<String>, bool, bool);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, handle, doc_state, can_sign, prism_confirmed_at IS NOT NULL
         FROM labeler_identity",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, handle, doc_state, can_sign, prism_confirmed)| {
            (
                id,
                IdentityExtra {
                    handle,
                    doc_state,
                    can_sign,
                    prism_confirmed,
                },
            )
        })
        .collect())
}

pub(crate) fn setup_ctx(st: &UiState) -> Option<&std::sync::Arc<Publisher>> {
    st.flows.publisher()
}

/// `GET /ui/configure/labelers`.
pub async fn list(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(p) = setup_ctx(&st) else {
        return unavailable();
    };
    let gathered = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let extra = extras(&st.pool).await?;
        let drift = model_publish::drift(&st.pool, p.registry()).await?;
        let can = may(&st.pool, &s.did, Perm::InstanceLabelers, PRIMARY).await?;
        let linked = crate::model::labeler::linked_locus::url(&st.pool).await?;
        let mut conn = st.pool.acquire().await?;
        let seen = umbrae_gate::seen_ids(&mut conn, &s.did).await?;
        Ok::<_, sqlx::Error>((status, extra, drift, can, linked, seen))
    };
    let (status, extra, drift, can_create, linked, seen) = match gathered.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    // A deleted labeler is left out (a deleted draft is not in the
    // registry at all), and so is one the member does not see. A labeler's
    // Umbrae layer is not a row: it is that labeler's Umbrae tab.
    let all = p.registry().labelers();
    let layers: std::collections::HashMap<i64, i64> = all
        .iter()
        .filter(|l| l.state == "active")
        .filter_map(|l| l.umbrae_twin_of.map(|parent| (parent, l.id)))
        .collect();
    let rows = all
        .iter()
        .filter(|l| !l.hidden && seen.contains(&l.id) && l.umbrae_twin_of.is_none())
        .map(|l| {
            let public = l.identity(Side::Public);
            let ex = |i: &Identity| extra.get(&i.id).cloned().unwrap_or_default();
            let drifting: Vec<String> = drift
                .iter()
                .filter(|d| l.identities.iter().any(|i| i.did == d.did))
                .map(|d| format!("{} {}", d.record, d.state))
                .collect();
            // Its status as pills: each identity's document, its records,
            // and its signing. An Umbrae labeler has no identity, so none.
            let mut status: Vec<StatusPill> = l
                .identities
                .iter()
                .map(|i| match ex(i).doc_state {
                    Some(d) if d == "match" => {
                        StatusPill::new(format!("{} document matches", i.side.slug()), "on")
                    }
                    Some(d) => StatusPill::new(format!("{} document: {d}", i.side.slug()), "amber"),
                    None => StatusPill::new(format!("{} document not checked", i.side.slug()), ""),
                })
                .collect();
            if !l.identities.is_empty() {
                if public.is_some_and(model_publish::no_account) {
                    status.push(StatusPill::new("records not published (no account)", ""));
                } else if drifting.is_empty() {
                    status.push(StatusPill::new("records in sync", "on"));
                } else {
                    status.extend(drifting.into_iter().map(|d| StatusPill::new(d, "amber")));
                }
                let unable: Vec<StatusPill> = l
                    .identities
                    .iter()
                    .filter(|i| !ex(i).can_sign)
                    .map(|i| StatusPill::new(format!("{} unable to sign", i.side.slug()), "off"))
                    .collect();
                if unable.is_empty() {
                    status.push(StatusPill::new("signing ok", "on"));
                } else {
                    status.extend(unable);
                }
            }
            let layers_on = layers_of(
                umbrae_gate::is_umbrae(l),
                l.identity(Side::Kryphocron).is_some(),
                layers.contains_key(&l.id),
            );
            let current = l.id == s.labeler_id || layers.get(&l.id) == Some(&s.labeler_id);
            let mut card = LabelerCard::brief(
                l.id,
                l.display_name.clone(),
                kind_words(l.kind),
                &l.state,
                layers_on,
                current,
            );
            card.did = public.map(|i| i.did.clone()).unwrap_or_default();
            card.handle = public.and_then(|i| ex(i).handle).unwrap_or_default();
            card.status = status;
            card
        })
        .collect();
    let locus_key = p
        .signer()
        .and_then(crate::model::labeler::locus::TrustLink::pinned_did_key)
        .unwrap_or_default();
    let set_key = if locus_key.is_empty() {
        String::new()
    } else {
        crate::model::labeler::locus::set_key_line(&st.service_did, &locus_key)
    };
    no_store(render(
        StatusCode::OK,
        &ListTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            rows,
            can_create,
            locus_key,
            set_key,
            linked_locus: linked.as_ref().map(|(u, _)| u.clone()).unwrap_or_default(),
            linked_set: linked.is_some_and(|(_, set)| set),
        },
    ))
}

/// `POST /ui/configure/labelers/locus` (CSRF, `instance.labelers`): set the
/// linked Locus (`url`; empty for the default,
/// [`crate::model::labeler::linked_locus`]).
pub async fn locus_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    match may(&st.pool, &s.did, Perm::InstanceLabelers, PRIMARY).await {
        Ok(true) => {}
        Ok(false) => return forbidden(Perm::InstanceLabelers),
        Err(e) => return Error::from(e).into_response(),
    }
    let f = Fields::parse(&body);
    match crate::model::labeler::linked_locus::set(&st.pool, &s.did, f.get("url")).await {
        Ok(()) => {
            tracing::info!(event = "ui_linked_locus_set", did = %s.did);
            no_store(see_other(&format!("{LIST_PATH}#linked-locus")))
        }
        Err(e) => setup_refusal(e),
    }
}

// ---------------------------------------------------------------------------
// A labeler's pages
// ---------------------------------------------------------------------------

/// One sub-tab link.
#[derive(Debug, Clone)]
pub struct SubTab {
    /// Its path.
    pub href: String,
    /// Its label.
    pub label: &'static str,
    /// The current one.
    pub current: bool,
}

/// A labeler's state as its pages say it (`retired` is "disabled").
pub(crate) fn state_words(state: &str) -> String {
    match state {
        "retired" => "disabled".into(),
        other => other.to_owned(),
    }
}

/// The Kryphocron tab's path segment (`twin` opens the tab
/// too).
pub const KRYPHOCRON_TAB: &str = "kryphocron";
/// The Umbrae tab's path segment.
pub const UMBRAE_TAB: &str = "umbrae";

/// Labeler `id`'s Umbrae tab.
pub fn umbrae_tab_path(id: i64) -> String {
    format!("/ui/labelers/{id}/{UMBRAE_TAB}")
}

pub(crate) fn sub_tabs(l: &Labeler, current: &str) -> Vec<SubTab> {
    // A moderation labeler's Umbrae layer is not a labeler of its own on the
    // screens: its pages show its labeler's tabs, on the Umbrae tab.
    let (id, current, layer) = match l.umbrae_twin_of {
        Some(parent) => (parent, UMBRAE_TAB, true),
        None => (l.id, current, false),
    };
    // An Umbrae labeler has no identity: no twin, keys or publish, and its
    // audiences instead.
    let umbrae = crate::model::labeler::umbrae_gate::is_umbrae(l) && !layer;
    let mut tabs = vec![("", "Overview"), ("definitions", "Definitions")];
    if l.kind == Kind::Moderation {
        tabs.push(("reasons", "Reasons"));
        tabs.push(("reporting", "Who can report"));
        if !umbrae {
            // The labeler's other two layers, beside its public one.
            tabs.push((KRYPHOCRON_TAB, "Kryphocron"));
            if crate::model::labeler::umbrae_gate::SUPPORTED {
                tabs.push((UMBRAE_TAB, "Umbrae"));
            }
        }
    } else {
        tabs.push(("requests", "Requests and rules"));
        // Served by its own page (`super::labels`).
        tabs.push(("labels", "Labels"));
    }
    if umbrae {
        tabs.extend([
            ("profile", "Profile"),
            // Served by its own page (the Umbrae audiences page).
            ("audiences", "Audiences"),
            ("team", "Team"),
            ("disable", "Disable or delete"),
        ]);
    } else {
        tabs.extend([
            ("profile", "Profile"),
            ("keys", "Keys"),
            ("publish", "Publish"),
            ("team", "Team"),
            ("disable", "Disable or delete"),
        ]);
    }
    tabs.into_iter()
        .map(|(seg, label)| SubTab {
            href: if seg.is_empty() {
                format!("/ui/labelers/{id}")
            } else {
                format!("/ui/labelers/{id}/{seg}")
            },
            label,
            current: seg == current,
        })
        .collect()
}

/// One check line in Ozone's terms.
#[derive(Debug, Clone)]
pub struct CheckLine {
    /// Ozone's name (`needs.identity`, …).
    pub term: &'static str,
    /// What it means.
    pub what: &'static str,
    /// It holds.
    pub ok: bool,
}

fn check_lines(c: &DocCheck, record: bool) -> Vec<CheckLine> {
    vec![
        CheckLine {
            term: "needs.identity",
            what: "the DID resolves",
            ok: c.identity,
        },
        CheckLine {
            term: "needs.service",
            what: "#atproto_labeler is present",
            ok: c.service,
        },
        CheckLine {
            term: "matching.service",
            what: "#atproto_labeler is the origin",
            ok: c.service_matches,
        },
        CheckLine {
            term: "needs.key",
            what: "#atproto_label is present",
            ok: c.key,
        },
        CheckLine {
            term: "matching.key",
            what: "#atproto_label is the active key",
            ok: c.key_matches,
        },
        CheckLine {
            term: "needs.pds",
            what: "#atproto_pds is present",
            ok: c.pds,
        },
        CheckLine {
            term: "needs.record",
            what: "a service record is published",
            ok: record,
        },
    ]
}

/// One identity's Overview section.
#[derive(Debug, Clone, Default)]
pub struct IdentityView {
    /// `public` or `kryphocron`.
    pub side: &'static str,
    /// The DID.
    pub did: String,
    /// The handle, or empty.
    pub handle: String,
    /// The origin.
    pub origin: String,
    /// The document mode, in words.
    pub doc_mode: &'static str,
    /// The document check.
    pub checks: Vec<CheckLine>,
    /// Why the document could not be read, or empty.
    pub unreadable: String,
    /// The document cairn serves, or empty.
    pub served: String,
    /// The prism warning, or empty.
    pub prism: String,
    /// The unable-to-sign line, or empty.
    pub unable: String,
    /// The Caddy block, or empty (the primary's are the shipped templates).
    pub caddy: String,
    /// The nginx blocks.
    pub nginx: String,
    /// The reachability check's result, or empty when not asked.
    pub reach: String,
    /// The active key, or empty.
    pub active_key: String,
}

async fn reach(st: &UiState, i: &Identity) -> String {
    let path = if i.doc_mode == DocMode::CairnWeb {
        "/.well-known/did.json"
    } else {
        "/xrpc/com.atproto.label.queryLabels?uriPatterns=at%3A%2F%2Fnone"
    };
    let Ok(url) = url::Url::parse(&format!("{}{path}", i.origin.trim_end_matches('/'))) else {
        return "the origin is not a URL".into();
    };
    match st
        .flows
        .http()
        .get(&url, Default::default(), model_publish::READ_LIMITS)
        .await
    {
        Ok(a) => format!("reachable: {url} answered {}", a.status),
        Err(e) => format!("not reachable: {e}"),
    }
}

async fn identity_view(
    st: &UiState,
    l: &Labeler,
    i: &Identity,
    extra: &IdentityExtra,
    check_reach: bool,
) -> Result<IdentityView, sqlx::Error> {
    let c = setup::doc_check(st.flows.resolver(), i).await;
    let record: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM labeler_publish
                        WHERE identity_id = $1 AND record_kind = 'service' AND read_state = 'ok')",
    )
    .bind(i.id)
    .fetch_one(&st.pool)
    .await?;
    let (caddy, nginx) = if l.is_primary {
        (String::new(), String::new())
    } else {
        let b = blocks(HostKind::of(l.kind, i.side), &i.host);
        (b.caddy, b.nginx)
    };
    Ok(IdentityView {
        side: i.side.slug(),
        did: i.did.clone(),
        handle: extra.handle.clone().unwrap_or_default(),
        origin: i.origin.clone(),
        doc_mode: doc_mode_words(i.doc_mode),
        // A twin with no account publishes no record: its PDS and record
        // lines do not apply.
        checks: if model_publish::kinds_of(l, i).is_empty() {
            check_lines(&c, record)
                .into_iter()
                .filter(|c| !matches!(c.term, "needs.record" | "needs.pds"))
                .collect()
        } else {
            check_lines(&c, record)
        },
        unreadable: c.unreadable.clone().unwrap_or_default(),
        served: c.served.clone().unwrap_or_default(),
        prism: if extra.prism_confirmed {
            String::new()
        } else {
            format!(
                "Not yet confirmed at prism: until it is, a takedown that needs prism waits. The operator checks it with cairn admin labeler probe {}.",
                i.did
            )
        },
        unable: if extra.can_sign {
            String::new()
        } else {
            "This identity is unable to sign; see the status header and cairn admin key list."
                .into()
        },
        caddy,
        nginx,
        reach: if check_reach {
            reach(st, i).await
        } else {
            String::new()
        },
        active_key: i.active_key.clone().unwrap_or_default(),
    })
}

/// One definition row.
#[derive(Debug, Clone)]
pub struct DefinitionRow {
    /// The identifier.
    pub identifier: String,
    /// Severity.
    pub severity: String,
    /// Blurs.
    pub blurs: String,
    /// Default setting.
    pub default_setting: String,
    /// Adult only.
    pub adult_only: bool,
    /// Locales, one per line.
    pub locales: String,
    /// Its locales.
    pub locale_list: Vec<Locale>,
    /// Its name (English, else its first language).
    pub name: String,
    /// Its description in that language, or empty.
    pub description: String,
    /// `active` or `removed`.
    pub state: String,
    /// Labels in force.
    pub in_force: i64,
}

/// One reason row.
#[derive(Debug, Clone)]
pub struct ReasonRow {
    /// The token.
    pub token: String,
    /// The group id.
    pub group: String,
    /// Locales, one per line.
    pub locales: String,
    /// Its locales.
    pub locale_list: Vec<Locale>,
    /// Its name (English, else its first language).
    pub name: String,
    /// Its description in that language, or empty.
    pub description: String,
    /// `active` or `removed`.
    pub state: String,
    /// Its Edit link.
    pub edit_href: String,
    /// Its group's place, or `None` when it names no group of the list.
    pub group_position: Option<i32>,
    /// Its group's name (English, else its first language), or empty.
    pub group_name: String,
}

/// One group of the Reasons tab, in its place, with its reasons in order
/// (the active ones, then the removed); last, the reasons in no group.
#[derive(Debug, Clone)]
pub struct ReasonGroupView {
    /// The group id (empty for the reasons in no group).
    pub id: String,
    /// Its name, or its id when it has none.
    pub name: String,
    /// The reasons that name no group of the list.
    pub ungrouped: bool,
    /// Its reasons.
    pub reasons: Vec<ReasonRow>,
}

/// `reasons`, in their order, by group (see [`ReasonGroupView`]).
fn reason_groups(reasons: &[ReasonRow]) -> Vec<ReasonGroupView> {
    let mut grouped: std::collections::BTreeMap<i32, ReasonGroupView> =
        std::collections::BTreeMap::new();
    let mut ungrouped = Vec::new();
    for r in reasons {
        match r.group_position {
            Some(p) => grouped
                .entry(p)
                .or_insert_with(|| ReasonGroupView {
                    id: r.group.clone(),
                    name: if r.group_name.is_empty() {
                        r.group.clone()
                    } else {
                        r.group_name.clone()
                    },
                    ungrouped: false,
                    reasons: Vec::new(),
                })
                .reasons
                .push(r.clone()),
            None => ungrouped.push(r.clone()),
        }
    }
    let mut out: Vec<ReasonGroupView> = grouped.into_values().collect();
    if !ungrouped.is_empty() {
        out.push(ReasonGroupView {
            id: String::new(),
            name: "Not in any group".into(),
            ungrouped: true,
            reasons: ungrouped,
        });
    }
    out
}

/// The name and description to show for `l`: English, else the first.
fn shown_locale(l: &[Locale]) -> (String, String) {
    l.iter()
        .find(|x| x.lang == "en")
        .or_else(|| l.first())
        .map(|x| (x.name.clone(), x.description.clone().unwrap_or_default()))
        .unwrap_or_default()
}

/// A form's locales: the `locales` text (`lang | name | description` per
/// line) when given, else the per-language blocks (`locale_lang`,
/// `locale_name`, `locale_description`, in order; an empty block is
/// skipped).
fn locales_of(f: &Fields) -> Result<Vec<Locale>, String> {
    let text = f.get("locales");
    if !text.trim().is_empty() {
        return setup::parse_locales(text);
    }
    let all = |k: &str| -> Vec<String> {
        f.pairs()
            .iter()
            .filter(|(n, _)| n == k)
            .map(|(_, v)| v.trim().to_owned())
            .collect()
    };
    let (langs, names, descs) = (
        all("locale_lang"),
        all("locale_name"),
        all("locale_description"),
    );
    let mut out = Vec::new();
    for (i, lang) in langs.into_iter().enumerate() {
        let name = names.get(i).cloned().unwrap_or_default();
        let desc = descs.get(i).cloned().unwrap_or_default();
        if lang.is_empty() && name.is_empty() && desc.is_empty() {
            continue;
        }
        if lang.is_empty() || name.is_empty() {
            return Err("Each language needs a language tag and a name.".into());
        }
        out.push(Locale {
            lang,
            name,
            description: (!desc.is_empty()).then_some(desc),
        });
    }
    Ok(out)
}

/// A tab's query: `q` filters the Definitions or Reasons list; `edit`
/// opens one entry's form (`new` for an empty one).
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct TabQuery {
    /// The filter.
    pub q: String,
    /// The entry being edited.
    pub edit: String,
}

/// The form of one definition or reason: its fields, and one block per
/// language plus an empty one to add a language.
#[derive(Debug, Clone, Default)]
pub struct EntryForm {
    /// Editing an existing entry (its key is fixed).
    pub existing: bool,
    /// The identifier or token.
    pub key: String,
    /// Severity (definitions).
    pub severity: String,
    /// Blurs (definitions).
    pub blurs: String,
    /// Default setting (definitions).
    pub default_setting: String,
    /// Adult only (definitions).
    pub adult_only: bool,
    /// The group id (reasons).
    pub group: String,
    /// The language blocks.
    pub locales: Vec<Locale>,
}

fn blank_locale(lang: &str) -> Locale {
    Locale {
        lang: lang.to_owned(),
        name: String::new(),
        description: None,
    }
}

fn matches_q(q: &str, fields: &[&str]) -> bool {
    let q = q.trim().to_lowercase();
    q.is_empty() || fields.iter().any(|f| f.to_lowercase().contains(&q))
}

/// One key row.
#[derive(Debug, Clone)]
pub struct KeyView {
    /// `labeler_key.id`.
    pub id: i64,
    /// Its number.
    pub n: i32,
    /// Its file.
    pub file: String,
    /// Its `did:key`, or empty.
    pub public_key: String,
    /// Its state.
    pub state: String,
}

/// One identity's keys.
#[derive(Debug, Clone)]
pub struct KeysView {
    /// `public` or `kryphocron`.
    pub side: &'static str,
    /// The DID.
    pub did: String,
    /// Its key rows.
    pub keys: Vec<KeyView>,
    /// It has an active key.
    pub active: bool,
}

#[derive(Template)]
#[template(path = "labeler.html")]
struct LabelerTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    id: i64,
    name: String,
    kind: &'static str,
    moderation: bool,
    state: String,
    draft: bool,
    tab: &'a str,
    tabs: Vec<SubTab>,
    notice: String,
    can_setup: bool,
    can_definitions: bool,
    identities: Vec<IdentityView>,
    definitions: Vec<DefinitionRow>,
    reasons: Vec<ReasonRow>,
    /// The reasons shown, by group.
    reason_groups: Vec<ReasonGroupView>,
    keys: Vec<KeysView>,
    /// The Team tab's member cards.
    team: Vec<super::team::TeamLine>,
    has_kryphocron_twin: bool,
    /// What apps can report to it (the Overview of a moderation labeler).
    reportable: Option<super::reportable::Reportable>,
    /// The Definitions or Reasons filter.
    q: String,
    /// The list's summary line.
    summary: String,
    /// The entry form (Definitions or Reasons).
    form: EntryForm,
    /// The "Who can report" form.
    reporting: ReportingView,
    /// A community labeler's community, in words (empty for any other).
    community: String,
    /// A community labeler's "Labels in community posts" card.
    writer: WriterView,
    /// A moderation labeler's Umbrae tab: its Umbrae layer.
    umbrae_layer: Option<UmbraeLayerView>,
}

/// A moderation labeler's Umbrae tab: its Umbrae layer (its Umbrae twin),
/// on or off, its serving apps, communities and audiences, and its
/// account's session for in-space writes.
#[derive(Debug, Clone, Default)]
pub struct UmbraeLayerView {
    /// The moderation labeler (the card's form acts on it).
    pub parent: i64,
    /// The twin's labeler id, or 0 before one exists.
    pub twin: i64,
    /// It is on.
    pub on: bool,
    /// Its Umbrae id: the labeler's public DID.
    pub did: String,
    /// The serving apps' client IDs, one per line.
    pub apps: String,
    /// The communities, one per line as `app key`.
    pub communities: String,
    /// Why the account can't sign in for in-space writes, or empty.
    pub locus: String,
    /// The twin's session for in-space writes.
    pub writer: WriterView,
    /// Its audiences' names, each with how many members it has, in words.
    pub audiences: Vec<(String, String)>,
}

/// A community labeler's "Labels in community posts" card on its Overview:
/// the labeler account's kept session and the in-space outbox.
#[derive(Debug, Clone, Default)]
pub struct WriterView {
    /// Signed in as (its DID), or empty.
    pub did: String,
    /// Since when, in words.
    pub since: String,
    /// The last write through it, in words, or empty.
    pub last_write: String,
    /// Why the last session ended, when it expired.
    pub expired: String,
    /// Labels written into community posts now.
    pub written: i64,
    /// Labels waiting to be written or removed.
    pub waiting: i64,
    /// The latest failure, or empty.
    pub problem: String,
}

/// The "Who can report" form's values (the tab and wizard step 7).
#[derive(Debug, Clone, Default)]
pub struct ReportingView {
    /// Community only.
    pub community_only: bool,
    /// Also hide reporting from other apps.
    pub hide_other_apps: bool,
    /// The accepted apps, one per line, when not the default; else empty.
    pub clients: String,
    /// The default accepted apps.
    pub defaults: Vec<&'static str>,
}

impl ReportingView {
    fn of(r: &Reporting) -> Self {
        Self {
            community_only: r.community_only,
            hide_other_apps: r.hide_other_apps,
            clients: r.clients.as_deref().unwrap_or_default().join("\n"),
            defaults: reporting::DEFAULT_CLIENTS.to_vec(),
        }
    }
}

/// The "Who can report" form's fields: `community_only`, `hide_other_apps`
/// and `clients` (one OAuth `client_id` per line; empty for the default).
fn reporting_of(f: &Fields) -> Result<Reporting, String> {
    let community_only = f.on("community_only");
    Ok(Reporting {
        community_only,
        clients: reporting::parse_clients(f.get("clients"))?,
        hide_other_apps: community_only && f.on("hide_other_apps"),
    })
}

const LABELER_TABS: [&str; 9] = [
    "definitions",
    "reasons",
    "reporting",
    KRYPHOCRON_TAB,
    UMBRAE_TAB,
    "requests",
    "keys",
    "team",
    "",
];

/// `?check=1` asks the Overview for each origin's reachability.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CheckQuery {
    /// Any value asks.
    pub check: String,
}

async fn labeler_page(
    st: &UiState,
    s: &Session,
    id: i64,
    tab: &str,
    check_reach: bool,
    status_code: StatusCode,
    notice: &str,
) -> Response {
    labeler_page_with(
        st,
        s,
        id,
        tab,
        check_reach,
        status_code,
        notice,
        &TabQuery::default(),
    )
    .await
}

/// The summary line of a list of `n` entries, `removed` of them removed,
/// `shown` of them matching filter `q`.
fn summary_of(what: &str, n: usize, removed: usize, shown: usize, q: &str) -> String {
    let mut s = format!("{n} {what}");
    if removed > 0 {
        s.push_str(&format!(": {} active, {removed} removed", n - removed));
    }
    if !q.trim().is_empty() {
        s.push_str(&format!(". {shown} match “{}”", q.trim()));
    }
    s.push('.');
    s
}

#[allow(clippy::too_many_arguments)]
async fn labeler_page_with(
    st: &UiState,
    s: &Session,
    id: i64,
    tab: &str,
    check_reach: bool,
    status_code: StatusCode,
    notice: &str,
    query: &TabQuery,
) -> Response {
    let Some(p) = setup_ctx(st) else {
        return unavailable();
    };
    if let Err(e) = p.registry().reload(id).await {
        return Error::from(e).into_response();
    }
    let Some(entry) = p.registry().entry(id) else {
        return not_found();
    };
    let l = entry.labeler.get();
    // An Umbrae layer's row is its labeler's Umbrae tab; a notice the
    // request carried (the label writer's sign-in) goes with it.
    if let Some(parent) = l.umbrae_twin_of {
        return no_store(see_other(&super::nav::keeping_outcome(&umbrae_tab_path(
            parent,
        ))));
    }
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let extra = extras(&st.pool).await?;
        let can_setup = may(&st.pool, &s.did, Perm::Setup, id).await?;
        let can_definitions = may(&st.pool, &s.did, Perm::Definitions, id).await?;
        let mut identities = Vec::new();
        if tab.is_empty() || tab == KRYPHOCRON_TAB {
            for i in &l.identities {
                if tab == KRYPHOCRON_TAB && i.side != Side::Kryphocron {
                    continue;
                }
                let ex = extra.get(&i.id).cloned().unwrap_or_default();
                identities.push(identity_view(st, &l, i, &ex, check_reach).await?);
            }
        }
        let mut definitions = Vec::new();
        if tab == "definitions" {
            type Row = (
                String,
                String,
                String,
                String,
                bool,
                serde_json::Value,
                String,
            );
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT identifier, severity, blurs, default_setting, adult_only, locales, state
                 FROM label_definition WHERE labeler_id = $1
                 ORDER BY state = 'removed', position, id",
            )
            .bind(id)
            .fetch_all(&st.pool)
            .await?;
            for (identifier, severity, blurs, default_setting, adult_only, loc, state) in rows {
                let locales: Vec<crate::model::reasons::Locale> =
                    serde_json::from_value(loc).unwrap_or_default();
                let in_force = setup::in_force(&st.pool, id, &identifier).await?;
                let (name, description) = shown_locale(&locales);
                definitions.push(DefinitionRow {
                    identifier,
                    severity,
                    blurs,
                    default_setting,
                    adult_only,
                    locales: setup::locales_text(&locales),
                    locale_list: locales,
                    name,
                    description,
                    state,
                    in_force,
                });
            }
        }
        let mut reasons = Vec::new();
        if tab == "reasons" {
            type Row = (
                String,
                String,
                serde_json::Value,
                String,
                Option<i32>,
                Option<serde_json::Value>,
            );
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT token, group_id, locales, state, group_position, group_locales
                 FROM report_reason WHERE labeler_id = $1
                 ORDER BY state = 'removed', position, id",
            )
            .bind(id)
            .fetch_all(&st.pool)
            .await?;
            for (token, group, loc, state, group_position, group_loc) in rows {
                let locales: Vec<crate::model::reasons::Locale> =
                    serde_json::from_value(loc).unwrap_or_default();
                let (name, description) = shown_locale(&locales);
                let group_locales: Vec<crate::model::reasons::Locale> = group_loc
                    .and_then(|l| serde_json::from_value(l).ok())
                    .unwrap_or_default();
                let (group_name, _) = shown_locale(&group_locales);
                let edit_href = format!(
                    "/ui/labelers/{id}/reasons?edit={}#entry-form",
                    url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>()
                );
                reasons.push(ReasonRow {
                    edit_href,
                    token,
                    group,
                    locales: setup::locales_text(&locales),
                    locale_list: locales,
                    name,
                    description,
                    state,
                    group_position,
                    group_name,
                });
            }
        }
        let mut keys_view = Vec::new();
        if tab == "keys" {
            let mut conn = st.pool.acquire().await?;
            for i in &l.identities {
                let rows = keys::key_rows(&mut conn, i.id).await?;
                keys_view.push(KeysView {
                    side: i.side.slug(),
                    did: i.did.clone(),
                    active: rows.iter().any(|r| r.state == "active"),
                    keys: rows
                        .into_iter()
                        .map(|r| KeyView {
                            id: r.id,
                            n: r.n,
                            file: r.file,
                            public_key: r.public_key.unwrap_or_default(),
                            state: r.state,
                        })
                        .collect(),
                });
            }
        }
        let mut team = Vec::new();
        if tab == "team" {
            team = super::team::labeler_lines(&st.pool, id).await?;
        }
        Ok::<_, sqlx::Error>((
            status,
            can_setup,
            can_definitions,
            identities,
            definitions,
            reasons,
            keys_view,
            team,
        ))
    };
    let (status, can_setup, can_definitions, identities, definitions, reasons, keys, team) =
        match r.await {
            Ok(v) => v,
            Err(e) => return Error::from(e).into_response(),
        };
    // The entry form: the one `edit` names, else an empty one.
    let mut form = EntryForm {
        severity: "alert".into(),
        blurs: "content".into(),
        default_setting: "warn".into(),
        ..EntryForm::default()
    };
    if let Some(d) = definitions
        .iter()
        .find(|d| tab == "definitions" && d.identifier == query.edit)
    {
        form = EntryForm {
            existing: true,
            key: d.identifier.clone(),
            severity: d.severity.clone(),
            blurs: d.blurs.clone(),
            default_setting: d.default_setting.clone(),
            adult_only: d.adult_only,
            group: String::new(),
            locales: d.locale_list.clone(),
        };
    }
    if let Some(r) = reasons
        .iter()
        .find(|r| tab == "reasons" && r.token == query.edit)
    {
        form.existing = true;
        form.key.clone_from(&r.token);
        form.group.clone_from(&r.group);
        form.locales.clone_from(&r.locale_list);
    }
    form.locales.push(blank_locale(if form.locales.is_empty() {
        "en"
    } else {
        ""
    }));
    let q = query.q.clone();
    let (n_def, removed_def) = (
        definitions.len(),
        definitions.iter().filter(|d| d.state == "removed").count(),
    );
    let definitions: Vec<DefinitionRow> = definitions
        .into_iter()
        .filter(|d| matches_q(&q, &[&d.identifier, &d.name, &d.description]))
        .collect();
    let (n_rea, removed_rea) = (
        reasons.len(),
        reasons.iter().filter(|r| r.state == "removed").count(),
    );
    let reasons: Vec<ReasonRow> = reasons
        .into_iter()
        .filter(|r| matches_q(&q, &[&r.token, &r.group, &r.name, &r.description]))
        .collect();
    let summary = match tab {
        "definitions" => summary_of("definitions", n_def, removed_def, definitions.len(), &q),
        "reasons" => summary_of("reasons", n_rea, removed_rea, reasons.len(), &q),
        _ => String::new(),
    };
    // Not reportable in apps until its service record is published.
    let published = match model_publish::service_published(&st.pool, &l).await {
        Ok(p) => p,
        Err(e) => return Error::from(e).into_response(),
    };
    let community = if umbrae_gate::is_umbrae(&l) && tab.is_empty() {
        let found = match st.pool.acquire().await {
            Ok(mut c) => umbrae_gate::community_of(&mut c, id).await,
            Err(e) => Err(e),
        };
        match found {
            Ok(Some((app, key))) => format!("the community {key} at {app}"),
            Ok(None) => String::new(),
            Err(e) => return Error::from(e).into_response(),
        }
    } else {
        String::new()
    };
    // A community labeler's in-space labels: its account's session and
    // what waits.
    #[cfg(feature = "umbrae")]
    let writer = if community.is_empty() {
        WriterView::default()
    } else {
        match super::label_writer::view(&st.pool, id).await {
            Ok(w) => w,
            Err(e) => return Error::from(e).into_response(),
        }
    };
    #[cfg(not(feature = "umbrae"))]
    let writer = WriterView::default();
    // A moderation labeler's Umbrae layer (its Umbrae tab), with Umbrae
    // labelers on.
    #[cfg(feature = "umbrae")]
    let umbrae_layer = if tab == UMBRAE_TAB && p.umbrae_host().is_some() {
        match super::umbrae_twin::view(&st.pool, id).await {
            Ok(v) => v,
            Err(e) => return Error::from(e).into_response(),
        }
    } else {
        None
    };
    #[cfg(not(feature = "umbrae"))]
    let umbrae_layer: Option<UmbraeLayerView> = None;
    no_store(render(
        status_code,
        &LabelerTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            id,
            name: l.display_name.clone(),
            kind: kind_words(l.kind),
            moderation: l.kind == Kind::Moderation,
            state: state_words(&l.state),
            draft: l.state == "draft",
            tab,
            tabs: sub_tabs(&l, tab),
            notice: notice.to_owned(),
            can_setup,
            can_definitions,
            identities,
            definitions,
            reason_groups: reason_groups(&reasons),
            reasons,
            keys,
            team,
            has_kryphocron_twin: l.identity(Side::Kryphocron).is_some(),
            // The Who can report tab shows it too: saving there changes it
            // (live editing updates it beside the form).
            reportable: if tab.is_empty() || tab == "reporting" {
                super::reportable::of_labeler(&entry).map(|r| r.unless_published(published))
            } else {
                None
            },
            q,
            summary,
            form,
            reporting: ReportingView::of(&l.reporting),
            community,
            writer,
            umbrae_layer,
        },
    ))
}

/// `GET /ui/labelers/{id}`: the Overview.
pub async fn overview(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    Query(q): Query<CheckQuery>,
    headers: HeaderMap,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    labeler_page(&st, &s, id, "", !q.check.is_empty(), StatusCode::OK, "").await
}

fn tab_of(seg: &str) -> Option<&'static str> {
    // The Kryphocron tab's earlier address.
    let seg = if seg == "twin" { KRYPHOCRON_TAB } else { seg };
    LABELER_TABS
        .iter()
        .copied()
        .find(|t| *t == seg && !t.is_empty())
}

/// `GET /ui/labelers/{id}/{tab}`.
pub async fn tab_page(
    State(st): State<UiState>,
    Path((id, seg)): Path<(i64, String)>,
    Query(q): Query<TabQuery>,
    headers: HeaderMap,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(tab) = tab_of(&seg) else {
        return no_store(page(StatusCode::NOT_FOUND, "labelers", "No such tab."));
    };
    labeler_page_with(&st, &s, id, tab, false, StatusCode::OK, "", &q).await
}

fn definition_of(f: &Fields) -> Result<LabelDefinition, String> {
    let parse = |field: &str, v: &str| -> Result<serde_json::Value, String> {
        if v.is_empty() {
            return Err(format!("Choose a {field}."));
        }
        Ok(serde_json::Value::String(v.to_owned()))
    };
    let severity: Severity = serde_json::from_value(parse("severity", f.get("severity"))?)
        .map_err(|_| "Unknown severity.".to_owned())?;
    let blurs: Blurs = serde_json::from_value(parse("blurs value", f.get("blurs"))?)
        .map_err(|_| "Unknown blurs value.".to_owned())?;
    let default_setting: DefaultSetting =
        serde_json::from_value(parse("default setting", f.get("default_setting"))?)
            .map_err(|_| "Unknown default setting.".to_owned())?;
    Ok(LabelDefinition {
        identifier: f.get("identifier").trim().to_owned(),
        severity,
        blurs,
        default_setting,
        adult_only: f.on("adult_only"),
        locales: locales_of(f)?,
    })
}

#[derive(Template)]
#[template(
    source = "<ul class=\"problems\" id=\"definition-problems\">{% for p in problems %}<li>{{ p }}</li>{% endfor %}</ul>",
    ext = "html"
)]
struct ProblemsTemplate {
    problems: Vec<String>,
}

/// `POST /ui/labelers/{id}/definitions/check` (CSRF): the Definitions
/// form's live validation, as the member types; writes nothing.
pub async fn definitions_check(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let _ = id;
    let f = Fields::parse(&body);
    let problems = match definition_of(&f) {
        Ok(d) => LabelValues { values: vec![d] }.problems(),
        Err(m) => vec![m],
    };
    no_store(render(StatusCode::OK, &ProblemsTemplate { problems }))
}

/// `POST /ui/labelers/{id}/{tab}` (CSRF): one edit of the tab, by its `op`.
pub async fn tab_post(
    State(st): State<UiState>,
    Path((id, seg)): Path<(i64, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let Some(p) = setup_ctx(&st) else {
        return unavailable();
    };
    let Some(tab) = tab_of(&seg) else {
        return no_store(page(StatusCode::NOT_FOUND, "labelers", "No such tab."));
    };
    let Some(entry) = p.registry().entry(id) else {
        return not_found();
    };
    let l = entry.labeler.get();
    let perm = match tab {
        "definitions" | "reasons" | "reporting" => Perm::Definitions,
        "keys" => Perm::Setup,
        _ => return no_store(page(StatusCode::NOT_FOUND, "labelers", "Nothing to do.")),
    };
    match may(&st.pool, &s.did, perm, id).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(event = "ui_labeler_refused", did = %s.did, labeler = id, tab);
            return forbidden(perm);
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let f = Fields::parse(&body);
    let key = f.get("key").to_owned();
    let r: Result<String, SetupError> = match (tab, f.get("op")) {
        ("definitions", "save") => match definition_of(&f) {
            Ok(d) => setup::save_definition(&st.pool, &s.did, id, &d)
                .await
                .map(|()| String::new()),
            Err(m) => Err(SetupError::Refused(m)),
        },
        ("definitions", "remove") => setup::remove_definition(&st.pool, &s.did, id, &key)
            .await
            .map(|n| {
                if n > 0 {
                    format!(
                        "{n} labels in force use {key}; clients will lose its name and blur settings once you publish."
                    )
                } else {
                    String::new()
                }
            }),
        ("definitions", op @ ("up" | "down")) => {
            setup::reorder(&st.pool, &s.did, id, List::Definitions, &key, op == "up")
                .await
                .map(|()| String::new())
        }
        ("reasons", "save") if l.kind == Kind::Moderation => {
            match locales_of(&f) {
                Ok(locales) => setup::save_reason(
                    &st.pool,
                    &s.did,
                    id,
                    &Reason {
                        token: f.get("token").trim().to_owned(),
                        group: f.get("group").trim().to_owned(),
                        locales,
                    },
                    f.get("group_name"),
                )
                .await
                .map(|()| String::new()),
                Err(m) => Err(SetupError::Refused(m)),
            }
        }
        ("reasons", "remove") => setup::remove_reason(&st.pool, &s.did, id, &key)
            .await
            .map(|()| String::new()),
        ("reasons", op @ ("up" | "down")) => {
            setup::reorder(&st.pool, &s.did, id, List::Reasons, &key, op == "up")
                .await
                .map(|()| String::new())
        }
        ("reasons", "default") => setup::default_reasons(&st.pool, &s.did, id)
            .await
            .map(|()| String::new()),
        ("reporting", "save") => match reporting_of(&f) {
            Ok(r) => {
                let republish = r.hides_from_other_apps() != l.reporting.hides_from_other_apps();
                reporting::save(&st.pool, &s.did, id, &r).await.map(|()| {
                    if republish {
                        "Saved. Publish this labeler so other apps see the change.".to_owned()
                    } else {
                        String::new()
                    }
                })
            }
            Err(m) => Err(SetupError::Refused(m)),
        },
        ("keys", "delete_orphan") => match key.parse::<i64>() {
            Ok(key_id) => {
                let owned: Result<bool, sqlx::Error> = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM labeler_key k JOIN labeler_identity i
                                    ON i.id = k.identity_id WHERE k.id = $1 AND i.labeler_id = $2)",
                )
                .bind(key_id)
                .bind(id)
                .fetch_one(&st.pool)
                .await;
                match owned {
                    Ok(true) => keys::delete_orphan(&st.pool, &p.key_dir(), key_id)
                        .await
                        .map(|()| String::new())
                        .map_err(SetupError::from),
                    Ok(false) => Err(SetupError::Refused("No such key of this labeler.".into())),
                    Err(e) => Err(SetupError::from(e)),
                }
            }
            Err(_) => Err(SetupError::Refused("No such key.".into())),
        },
        ("keys", "generate") => {
            let side = Side::of_param(f.get("side"));
            setup::generate_key(&st.pool, &p.key_dir(), &s.did, id, side)
                .await
                .map(|_| String::new())
        }
        _ => Err(SetupError::Refused("Nothing to do.".into())),
    };
    match r {
        Ok(notice) => {
            if let Err(e) = p.registry().reload(id).await {
                return Error::from(e).into_response();
            }
            tracing::info!(event = "ui_labeler_saved", did = %s.did, labeler = id, tab, op = f.get("op"));
            if notice.is_empty() {
                no_store(see_other(&format!("/ui/labelers/{id}/{tab}")))
            } else {
                labeler_page(&st, &s, id, tab, false, StatusCode::OK, &notice).await
            }
        }
        Err(e) => setup_refusal(e),
    }
}

/// `POST /ui/labelers/{id}/definitions/order` (CSRF): the Definitions
/// list's whole new order, from a drag and drop: `item` per definition,
/// in order; the arrows' permission, then [`setup::set_order`].
pub async fn definitions_order(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    order_post(&st, id, List::Definitions, &headers, &body).await
}

/// `POST /ui/labelers/{id}/reasons/order` (CSRF): the Reasons list's whole
/// new order, groups and all, from a drag and drop: `group` per group and
/// `item` with `item_group` per reason, in order; the arrows' permission,
/// then [`setup::set_order`].
pub async fn reasons_order(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    order_post(&st, id, List::Reasons, &headers, &body).await
}

/// A list's new order (`static/sort-2.js` sends it): `item` for each
/// active entry's key in order and, for reasons, `group` for each group's
/// id in order and `item_group` beside each `item` (empty: in no group).
/// The arrows' permission (`labeler.definitions`), then
/// [`setup::set_order`]: anything but exactly the list's entries is refused
/// and changes nothing. Answered as the arrows are: back to the tab.
async fn order_post(
    st: &UiState,
    id: i64,
    list: List,
    headers: &HeaderMap,
    body: &[u8],
) -> Response {
    let s = match signed_in(&st.pool, headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, headers, csrf_field(body).as_deref()) {
        return r;
    }
    let Some(p) = setup_ctx(st) else {
        return unavailable();
    };
    if p.registry().entry(id).is_none() {
        return not_found();
    }
    let tab = match list {
        List::Definitions => "definitions",
        List::Reasons => "reasons",
    };
    match may(&st.pool, &s.did, Perm::Definitions, id).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(event = "ui_labeler_refused", did = %s.did, labeler = id, tab);
            return forbidden(Perm::Definitions);
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let f = Fields::parse(body);
    let all = |name: &str| -> Vec<String> {
        f.pairs()
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect()
    };
    let (items, item_groups) = (all("item"), all("item_group"));
    let order = match list {
        List::Definitions if item_groups.is_empty() => Some(setup::Order {
            groups: all("group"),
            items: items.into_iter().map(|k| (k, None)).collect(),
        }),
        List::Reasons if item_groups.len() == items.len() => Some(setup::Order {
            groups: all("group"),
            items: items
                .into_iter()
                .zip(item_groups)
                .map(|(k, g)| (k, (!g.is_empty()).then_some(g)))
                .collect(),
        }),
        _ => None,
    };
    let r = match order {
        Some(order) => setup::set_order(&st.pool, &s.did, id, list, &order).await,
        None => Err(SetupError::Refused("Nothing to reorder.".into())),
    };
    match r {
        Ok(()) => {
            if let Err(e) = p.registry().reload(id).await {
                return Error::from(e).into_response();
            }
            tracing::info!(event = "ui_labeler_saved", did = %s.did, labeler = id, tab, op = "order");
            no_store(see_other(&format!("/ui/labelers/{id}/{tab}")))
        }
        Err(e) => setup_refusal(e),
    }
}

// ---------------------------------------------------------------------------
// The wizard
// ---------------------------------------------------------------------------

const STEP_TITLES: [&str; 10] = [
    "Type and name",
    "Identity",
    "Account",
    "Key",
    "Proxy",
    "DID document",
    "Definitions and reasons",
    "Kryphocron twin",
    "Publish",
    "Activate",
];

/// One step in the wizard's step list.
#[derive(Debug, Clone)]
pub struct StepView {
    /// Its number.
    pub n: u8,
    /// Its title.
    pub title: &'static str,
    /// Done.
    pub done: bool,
    /// The step shown.
    pub current: bool,
    /// Its link.
    pub href: String,
}

/// Which wizard steps are done: index `n - 1` for step `n`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress(pub [bool; 10]);

impl Progress {
    /// The first step not done (11 when every step is).
    pub fn current(&self) -> u8 {
        self.0
            .iter()
            .position(|d| !d)
            .map_or(11, |i| u8::try_from(i + 1).unwrap_or(11))
    }
}

/// Steps 2–6 of `side`: identity, account (optional for a twin), key,
/// proxy, document.
fn side_steps(l: &Labeler, side: Side, marked: &BTreeSet<(u8, String)>) -> [bool; 5] {
    let Some(i) = l.identity(side) else {
        return [false; 5];
    };
    let m = |n: u8| marked.contains(&(n, side.as_str().to_owned()));
    [
        true,
        // A twin needs no account (it publishes no record without one).
        side == Side::Kryphocron
            || (i.pds_url.is_some() && (i.doc_mode != DocMode::CairnWeb || i.repo_key.is_some())),
        i.active_key.is_some(),
        m(5),
        m(6),
    ]
}

/// A labeler's wizard progress.
///
/// # Errors
///
/// A database error.
pub async fn progress(pool: &PgPool, l: &Labeler) -> Result<Progress, sqlx::Error> {
    let marked = setup::marked(pool, l.id).await?;
    let lists = setup::lists_started(pool, l.id).await?;
    let public = side_steps(l, Side::Public, &marked);
    let m = |n: u8| marked.contains(&(n, "public".to_owned()));
    // An Umbrae labeler has no identity, twin or publish step.
    let umbrae = umbrae_gate::is_umbrae(l);
    let mut done = [false; 10];
    done[0] = true;
    if umbrae {
        done[1..6].copy_from_slice(&[true; 5]);
    } else {
        done[1..6].copy_from_slice(&public);
    }
    done[6] = lists;
    done[7] = umbrae || l.kind == Kind::LabelsOnly || m(8);
    done[8] = umbrae || m(9);
    done[9] = l.state != "draft";
    Ok(Progress(done))
}

/// `?side=kryphocron`: steps 2–6 for the twin.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SideQuery {
    /// `kryphocron` for the twin.
    pub side: String,
    /// Step 3: the PDS to check for the trusted path.
    pub pds: String,
}

impl SideQuery {
    fn side(&self) -> Side {
        Side::of_param(&self.side)
    }
}

/// The step page's facts.
#[derive(Debug, Clone, Default)]
pub struct StepFacts {
    /// The identity's DID, or empty.
    pub did: String,
    /// Its host, or empty.
    pub host: String,
    /// Its document mode (`cairn_web`, …), or empty.
    pub doc_mode: String,
    /// Its PDS URL, or empty.
    pub pds_url: String,
    /// Its repo key, or empty.
    pub repo_key: String,
    /// Its active key, or empty.
    pub active_key: String,
    /// The proxy blocks.
    pub caddy: String,
    /// The nginx blocks.
    pub nginx: String,
    /// The reachability result, or empty.
    pub reach: String,
    /// The document check.
    pub checks: Vec<CheckLine>,
    /// Why the document could not be read, or empty.
    pub unreadable: String,
    /// The document cairn serves, or empty.
    pub served: String,
    /// The twin's steps 2–6, done.
    pub twin_steps: Vec<StepView>,
    /// It has a twin.
    pub has_kryphocron_twin: bool,
    /// Other labelers to copy lists from: `(id, name)`.
    pub others: Vec<(i64, String)>,
    /// Its stored handle, or empty.
    pub handle: String,
    /// Step 3: the handle the create form offers (the stored one, or the
    /// host).
    pub handle_default: String,
    /// Step 3: the PDS the create form offers.
    pub create_pds: String,
    /// Step 3: that PDS has registered this cairn (no invite code needed).
    pub trusted: bool,
    /// Step 3: that PDS was checked.
    pub checked: bool,
    /// Step 3: a trusted PDS's cap on this cairn's accounts, in words, or
    /// empty.
    pub cap: String,
    /// Step 3: a trusted PDS's handle domains (suggestions).
    pub handle_domains: Vec<String>,
    /// Step 3: why the PDS was not treated as trusted, or empty.
    pub pds_why: String,
    /// Step 8: the host a new twin is offered (`<host>` with `-kryphocron`
    /// before its first dot).
    pub kryphocron_twin_host_default: String,
    /// Steps 8 and 9: what apps could report to it, when no post is.
    pub reportable: Option<super::reportable::Reportable>,
}

/// The host step 8 offers a new twin: the public host with `-kryphocron`
/// before its first dot (`mod2.example.com` → `mod2-kryphocron.example.com`),
/// or before its port when it has no dot.
pub fn kryphocron_twin_host(public_host: &str) -> String {
    let (name, port) = match public_host.rsplit_once(':') {
        Some((n, p)) if !n.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (n, Some(p)),
        _ => (public_host, None),
    };
    let named = match name.split_once('.') {
        Some((first, rest)) => format!("{first}-kryphocron.{rest}"),
        None => format!("{name}-kryphocron"),
    };
    match port {
        Some(p) => format!("{named}:{p}"),
        None => named,
    }
}

#[derive(Template)]
#[template(path = "labeler_setup.html")]
struct SetupTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    id: i64,
    name: String,
    moderation: bool,
    steps: Vec<StepView>,
    step: u8,
    side: &'static str,
    action: String,
    notice: String,
    missing: Vec<&'static str>,
    contract_needed: String,
    facts: StepFacts,
    /// Step 7's optional "Who can report".
    reporting: ReportingView,
    /// Step 1 offers an Umbrae labeler.
    umbrae_offered: bool,
}

fn action_of(id: i64, step: u8, side: Side) -> String {
    match (step, side) {
        (1, _) => NEW_PATH.to_owned(),
        (_, Side::Kryphocron) => format!("/ui/labelers/{id}/setup/{step}?side=kryphocron"),
        (_, Side::Public) => format!("/ui/labelers/{id}/setup/{step}"),
    }
}

/// `GET /ui/labelers/new`: step 1. A member whose role lacks a permission
/// the wizard needs is told so here, before anything is saved.
pub async fn new_page(State(st): State<UiState>, headers: HeaderMap) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    new_response(&st, &s, StatusCode::OK, "").await
}

async fn new_response(st: &UiState, s: &Session, code: StatusCode, notice: &str) -> Response {
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let mut missing = Vec::new();
        for perm in [
            Perm::InstanceLabelers,
            Perm::Setup,
            Perm::Definitions,
            Perm::Publish,
        ] {
            if !may(&st.pool, &s.did, perm, PRIMARY).await? {
                missing.push(perm.name());
            }
        }
        let mut conn = st.pool.acquire().await?;
        let contracted = setup::contracted(&mut conn).await?;
        Ok::<_, sqlx::Error>((status, missing, contracted))
    };
    let (status, missing, contracted) = match r.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    // Only with `[umbrae] enabled`, to an `instance.labelers` holder.
    let umbrae_offered = setup_ctx(st).is_some_and(|p| p.umbrae_host().is_some())
        && !missing.contains(&Perm::InstanceLabelers.name());
    no_store(render(
        code,
        &SetupTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            id: 0,
            name: String::new(),
            moderation: true,
            steps: step_views(0, Progress::default(), 1),
            step: 1,
            side: "public",
            action: action_of(0, 1, Side::Public),
            notice: notice.to_owned(),
            missing,
            contract_needed: if contracted {
                String::new()
            } else {
                CONTRACT_NEEDED.to_owned()
            },
            facts: StepFacts::default(),
            reporting: ReportingView::default(),
            umbrae_offered,
        },
    ))
}

fn step_views(id: i64, p: Progress, current: u8) -> Vec<StepView> {
    STEP_TITLES
        .iter()
        .enumerate()
        .map(|(i, title)| {
            let n = u8::try_from(i + 1).unwrap_or(0);
            StepView {
                n,
                title,
                done: p.0[i],
                current: n == current,
                href: if id == 0 {
                    String::new()
                } else {
                    format!("/ui/labelers/{id}/setup/{n}")
                },
            }
        })
        .collect()
}

/// `POST /ui/labelers/new` (CSRF): step 1, the draft (form: `kind`
/// `moderation` or `labels_only`, `name`, `slug`; for an Umbrae labeler
/// `umbrae`, and `umbrae_for` `community` with `community_app` and
/// `community_key` for a community labeler).
pub async fn new_post(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let Some(p) = setup_ctx(&st) else {
        return unavailable();
    };
    match may(&st.pool, &s.did, Perm::InstanceLabelers, PRIMARY).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(event = "ui_labeler_refused", did = %s.did, step = 1);
            return forbidden(Perm::InstanceLabelers);
        }
        Err(e) => return Error::from(e).into_response(),
    }
    let f = Fields::parse(&body);
    let kind = match f.get("kind") {
        "moderation" => Kind::Moderation,
        "labels_only" => Kind::LabelsOnly,
        _ => {
            return no_store(page(
                StatusCode::BAD_REQUEST,
                "refused",
                "Choose the labeler's type: moderation or labels-only.",
            ));
        }
    };
    // An Umbrae labeler only with `[umbrae] enabled`; it skips every
    // identity, account, key, publish and proxy step.
    let umbrae = f.on("umbrae");
    // A community labeler: its labels are for one Umbrae community's
    // members, as the community's managing app answers.
    let community = (f.get("umbrae_for") == "community")
        .then(|| (f.get("community_app"), f.get("community_key")));
    let created = match (umbrae, p.umbrae_host()) {
        (false, _) => setup::create(&st.pool, &s.did, kind, f.get("slug"), f.get("name")).await,
        (true, Some(host)) => {
            setup::create_umbrae(
                &st.pool,
                &s.did,
                kind,
                f.get("slug"),
                f.get("name"),
                host,
                community,
            )
            .await
        }
        (true, None) => Err(SetupError::Refused(
            "Umbrae labelers are not enabled on this instance.".into(),
        )),
    };
    match created {
        Ok(id) => {
            if let Err(e) = p.registry().reload(id).await {
                return Error::from(e).into_response();
            }
            crate::labeler_log!(umbrae, INFO, event = "ui_labeler_created", did = %s.did, labeler = id);
            let next = if umbrae { 7 } else { 2 };
            no_store(see_other(&format!("/ui/labelers/{id}/setup/{next}")))
        }
        Err(SetupError::Refused(m)) => new_response(&st, &s, StatusCode::BAD_REQUEST, &m).await,
        Err(e) => setup_refusal(e),
    }
}

/// `GET /ui/labelers/{id}/setup`: resume at the first step not done.
pub async fn resume(
    State(st): State<UiState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = signed_in(&st.pool, &headers).await {
        return r;
    }
    let Some(p) = setup_ctx(&st) else {
        return unavailable();
    };
    if let Err(e) = p.registry().reload(id).await {
        return Error::from(e).into_response();
    }
    let Some(entry) = p.registry().entry(id) else {
        return not_found();
    };
    let l = entry.labeler.get();
    match progress(&st.pool, &l).await {
        Ok(pr) if pr.current() > 10 => no_store(see_other(&format!("/ui/labelers/{id}"))),
        Ok(pr) => no_store(see_other(&format!(
            "/ui/labelers/{id}/setup/{}",
            pr.current()
        ))),
        Err(e) => Error::from(e).into_response(),
    }
}

/// The permissions step `step` needs: 2–6 and 8 `labeler.setup`
/// (6 for a `did:plc` also `labeler.publish`), 7 `labeler.definitions`,
/// 9 `labeler.publish`, 10 `labeler.setup`.
pub fn step_perms(step: u8, plc: bool) -> Vec<Perm> {
    match step {
        1 => vec![Perm::InstanceLabelers],
        6 if plc => vec![Perm::Setup, Perm::Publish],
        7 => vec![Perm::Definitions],
        9 => vec![Perm::Publish],
        _ => vec![Perm::Setup],
    }
}

#[allow(clippy::too_many_arguments)]
async fn step_response(
    st: &UiState,
    s: &Session,
    id: i64,
    step: u8,
    side: Side,
    code: StatusCode,
    notice: &str,
    pds: &str,
) -> Response {
    let Some(p) = setup_ctx(st) else {
        return unavailable();
    };
    if let Err(e) = p.registry().reload(id).await {
        return Error::from(e).into_response();
    }
    let Some(entry) = p.registry().entry(id) else {
        return not_found();
    };
    let l = entry.labeler.get();
    if !(2..=10).contains(&step) {
        return no_store(page(StatusCode::NOT_FOUND, "labelers", "No such step."));
    }
    if umbrae_gate::is_umbrae(&l) && !matches!(step, 7 | 10) {
        return no_store(page(StatusCode::NOT_FOUND, "labelers", UMBRAE_NO_STEP));
    }
    let r = async {
        let status = StatusView::gather(&st.pool, &st.status).await?;
        let pr = progress(&st.pool, &l).await?;
        let plc = l.identity(side).is_some_and(|i| i.doc_mode == DocMode::Plc);
        let mut missing = Vec::new();
        for perm in step_perms(step, plc) {
            if !may(&st.pool, &s.did, perm, id).await? {
                missing.push(perm.name());
            }
        }
        let mut facts = StepFacts {
            has_kryphocron_twin: l.identity(Side::Kryphocron).is_some(),
            ..StepFacts::default()
        };
        if let Some(i) = l.identity(side) {
            facts.did.clone_from(&i.did);
            facts.host.clone_from(&i.host);
            facts.doc_mode = i.doc_mode.as_str().to_owned();
            facts.pds_url = i.pds_url.clone().unwrap_or_default();
            facts.repo_key = i.repo_key.clone().unwrap_or_default();
            facts.active_key = i.active_key.clone().unwrap_or_default();
            facts.handle = i.handle.clone().unwrap_or_default();
            if step == 3 && i.doc_mode == DocMode::CairnWeb {
                facts.handle_default = i.handle.clone().unwrap_or_else(|| {
                    crate::config::NormalizedUrl::parse(&i.origin)
                        .map(|o| o.host().to_owned())
                        .unwrap_or_default()
                });
                facts.create_pds = if pds.trim().is_empty() {
                    facts.pds_url.clone()
                } else {
                    pds.trim().to_owned()
                };
                // The page names the PDS to call, so only a member who may
                // do the step has cairn call it.
                if missing.is_empty() && !facts.create_pds.is_empty() {
                    let access =
                        account::access_for(st.flows.http(), p.signer(), &facts.create_pds).await;
                    facts.checked = access.is_some();
                    if let Some(a) = access {
                        facts.trusted = a.route == account::Route::Trusted;
                        if let Some((cap, used)) = a.cap {
                            facts.cap = format!(
                                "This PDS allows this cairn {cap} labeler accounts; {used} used."
                            );
                        }
                        facts.handle_domains = a.handle_domains;
                        facts.pds_why = a.why;
                    }
                }
            }
            if step == 5 {
                let b = blocks(HostKind::of(l.kind, side), &i.host);
                facts.caddy = b.caddy;
                facts.nginx = b.nginx;
                facts.reach = reach(st, i).await;
            }
            if step == 6 {
                let c = setup::doc_check(st.flows.resolver(), i).await;
                facts.checks = check_lines(&c, true)
                    .into_iter()
                    .filter(|c| c.term != "needs.record")
                    .collect();
                facts.unreadable = c.unreadable.clone().unwrap_or_default();
                facts.served = c.served.clone().unwrap_or_default();
            }
        }
        if step == 7 {
            let mut conn = st.pool.acquire().await?;
            let seen = umbrae_gate::seen_ids(&mut conn, &s.did).await?;
            facts.others = p
                .registry()
                .labelers()
                .iter()
                .filter(|o| o.id != id && seen.contains(&o.id))
                .map(|o| (o.id, o.display_name.clone()))
                .collect();
        }
        if step == 8 {
            facts.kryphocron_twin_host_default = l
                .identity(Side::Public)
                .map(|i| kryphocron_twin_host(&i.host))
                .unwrap_or_default();
            if let Some(t) = l.identity(Side::Kryphocron) {
                facts.did.clone_from(&t.did);
                facts.host.clone_from(&t.host);
                facts.doc_mode = t.doc_mode.as_str().to_owned();
                facts.active_key = t.active_key.clone().unwrap_or_default();
                facts.pds_url = t.pds_url.clone().unwrap_or_default();
                let b = blocks(HostKind::of(l.kind, Side::Kryphocron), &t.host);
                facts.caddy = b.caddy;
                facts.nginx = b.nginx;
                facts.reach = reach(st, t).await;
                let c = setup::doc_check(st.flows.resolver(), t).await;
                facts.checks = check_lines(&c, true)
                    .into_iter()
                    .filter(|c| !matches!(c.term, "needs.record" | "needs.pds"))
                    .collect();
                facts.unreadable = c.unreadable.clone().unwrap_or_default();
                facts.served = c.served.clone().unwrap_or_default();
            }
            let marked = setup::marked(&st.pool, id).await?;
            let twin = side_steps(&l, Side::Kryphocron, &marked);
            facts.twin_steps = (2..=6)
                .map(|n| StepView {
                    n,
                    title: STEP_TITLES[usize::from(n - 1)],
                    done: twin[usize::from(n - 2)],
                    current: false,
                    href: format!("/ui/labelers/{id}/setup/{n}?side=kryphocron"),
                })
                .collect();
        }
        if matches!(step, 8 | 9) {
            // A warning before publishing when apps could report no post.
            facts.reportable = super::reportable::of_labeler(&entry).filter(|r| r.no_posts);
        }
        Ok::<_, sqlx::Error>((status, pr, missing, facts))
    };
    let (status, pr, missing, facts) = match r.await {
        Ok(v) => v,
        Err(e) => return Error::from(e).into_response(),
    };
    no_store(render(
        code,
        &SetupTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            id,
            name: l.display_name.clone(),
            moderation: l.kind == Kind::Moderation,
            steps: step_views(id, pr, step),
            step,
            side: side.slug(),
            action: action_of(id, step, side),
            notice: notice.to_owned(),
            missing,
            contract_needed: String::new(),
            facts,
            reporting: ReportingView::of(&l.reporting),
            umbrae_offered: false,
        },
    ))
}

/// `GET /ui/labelers/{id}/setup/{step}`.
pub async fn step_page(
    State(st): State<UiState>,
    Path((id, step)): Path<(i64, u8)>,
    Query(q): Query<SideQuery>,
    headers: HeaderMap,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    step_response(&st, &s, id, step, q.side(), StatusCode::OK, "", &q.pds).await
}

fn doc_mode_of(s: &str) -> Option<DocMode> {
    match s {
        "cairn_web" => Some(DocMode::CairnWeb),
        "external_web" => Some(DocMode::ExternalWeb),
        "plc" => Some(DocMode::Plc),
        _ => None,
    }
}

/// `POST /ui/labelers/{id}/setup/{step}` (CSRF): do the step, then the
/// next one.
pub async fn step_post(
    State(st): State<UiState>,
    Path((id, step)): Path<(i64, u8)>,
    Query(q): Query<SideQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Some(r) = csrf_refusal(&s, &headers, csrf_field(&body).as_deref()) {
        return r;
    }
    let Some(p) = setup_ctx(&st) else {
        return unavailable();
    };
    if let Err(e) = p.registry().reload(id).await {
        return Error::from(e).into_response();
    }
    let Some(entry) = p.registry().entry(id) else {
        return not_found();
    };
    let l = entry.labeler.get();
    let side = q.side();
    let mut f = Fields::parse(&body);
    // The password leaves the fields at once, zeroed when dropped.
    let password = f.take_secret("password");
    // The permission first: nothing is written without it.
    let plc = if step == 2 {
        f.get("doc_mode") == "plc"
    } else {
        l.identity(side).is_some_and(|i| i.doc_mode == DocMode::Plc)
    };
    for perm in step_perms(step, plc) {
        match may(&st.pool, &s.did, perm, id).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(event = "ui_labeler_refused", did = %s.did, labeler = id, step);
                return forbidden(perm);
            }
            Err(e) => return Error::from(e).into_response(),
        }
    }
    if l.state != "draft" {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "This labeler is set up; edit it on its own pages.",
        ));
    }
    if side == Side::Kryphocron && (l.kind != Kind::Moderation || !(2..=6).contains(&step)) {
        return no_store(page(
            StatusCode::BAD_REQUEST,
            "refused",
            "Only a moderation labeler's steps 2 to 6 have a twin form.",
        ));
    }
    let umbrae = umbrae_gate::is_umbrae(&l);
    if umbrae && !matches!(step, 7 | 10) {
        return no_store(page(StatusCode::BAD_REQUEST, "refused", UMBRAE_NO_STEP));
    }
    if step == 3 && matches!(f.get("op"), "create" | "finish") {
        return account_post(&st, &s, p, id, side, &f, password).await;
    }
    drop(password);
    let dir = p.key_dir();
    let r: Result<Option<String>, SetupError> = match step {
        2 => match doc_mode_of(f.get("doc_mode")) {
            Some(doc_mode) => setup::set_identity(
                &st.pool,
                &dir,
                &s.did,
                id,
                &IdentityInput {
                    side,
                    doc_mode,
                    did: f.get("did").to_owned(),
                    host: f.get("host").to_owned(),
                },
            )
            .await
            .map(|_| None),
            None => Err(SetupError::Refused("Choose the DID method.".into())),
        },
        3 => setup::set_account(
            &st.pool,
            &s.did,
            id,
            side,
            f.get("pds_url"),
            f.get("repo_key"),
        )
        .await
        .map(|()| None),
        4 => setup::generate_key(&st.pool, &dir, &s.did, id, side)
            .await
            .map(|_| None),
        5 => {
            if l.identity(side).is_none() {
                Err(SetupError::Refused("Set the identity first.".into()))
            } else {
                setup::mark_step(&st.pool, &s.did, id, 5, side)
                    .await
                    .map(|()| None)
            }
        }
        6 => match l.identity(side) {
            None => Err(SetupError::Refused("Set the identity first.".into())),
            Some(i) => {
                let c = setup::doc_check(st.flows.resolver(), i).await;
                if c.matches() {
                    setup::mark_step(&st.pool, &s.did, id, 6, side)
                        .await
                        .map(|()| None)
                } else {
                    Ok(Some(
                        "The document check does not match yet: the document must name the origin as #atproto_labeler and the active key as #atproto_label."
                            .to_owned(),
                    ))
                }
            }
        },
        7 => {
            let source = match f.get("source") {
                "default" => Ok(ListSource::Default),
                "empty" => Ok(ListSource::Empty),
                "copy" => match f.get("from").parse::<i64>() {
                    // A labeler the member does not see is copied as an
                    // unknown one would be.
                    Ok(from) => match super::visibility::as_seen(&st.pool, &s.did, from).await {
                        Ok(from) => Ok(ListSource::Copy(from)),
                        Err(e) => return Error::from(e).into_response(),
                    },
                    Err(_) => Err(SetupError::Refused("Choose a labeler to copy.".into())),
                },
                _ => Err(SetupError::Refused(
                    "Choose default, a copy, or empty.".into(),
                )),
            };
            // The optional "Who can report", checked before anything is
            // written; saved only for a moderation labeler, when changed.
            let reporting = if l.kind == Kind::Moderation {
                reporting_of(&f)
                    .map(|r| (r != l.reporting).then_some(r))
                    .map_err(SetupError::Refused)
            } else {
                Ok(None)
            };
            match (source, reporting) {
                (Ok(src), Ok(rep)) => match setup::start_lists(&st.pool, &s.did, id, src).await {
                    Ok(()) => match rep {
                        Some(r) => reporting::save(&st.pool, &s.did, id, &r)
                            .await
                            .map(|()| None),
                        None => Ok(None),
                    },
                    Err(e) => Err(e),
                },
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        8 => {
            if l.kind != Kind::Moderation {
                Err(SetupError::Refused(
                    "A labels-only labeler has no twin.".into(),
                ))
            } else if f.get("op") == "skip" && l.identity(Side::Kryphocron).is_none() {
                setup::mark_step(&st.pool, &s.did, id, 8, Side::Public)
                    .await
                    .map(|()| None)
            } else if f.get("op") == "add" {
                // The twin in one step: a cairn-hosted did:web of its host,
                // its key; no account. The page then shows
                // its proxy block and document.
                let host = match f.get("host").trim() {
                    "" => l
                        .identity(Side::Public)
                        .map(|i| kryphocron_twin_host(&i.host))
                        .unwrap_or_default(),
                    h => h.to_owned(),
                };
                let added = setup::set_identity(
                    &st.pool,
                    &dir,
                    &s.did,
                    id,
                    &IdentityInput {
                        side: Side::Kryphocron,
                        doc_mode: DocMode::CairnWeb,
                        did: String::new(),
                        host,
                    },
                )
                .await;
                let keyed = match added {
                    Ok(_) => setup::generate_key(&st.pool, &dir, &s.did, id, Side::Kryphocron)
                        .await
                        .map(|_| ()),
                    Err(e) => Err(e),
                };
                match keyed {
                    Ok(()) => {
                        if let Err(e) = p.registry().reload(id).await {
                            return Error::from(e).into_response();
                        }
                        tracing::info!(event = "ui_labeler_twin_added", did = %s.did, labeler = id);
                        return no_store(see_other(&format!("/ui/labelers/{id}/setup/8")));
                    }
                    Err(e) => Err(e),
                }
            } else {
                match l.identity(Side::Kryphocron) {
                    None => Err(SetupError::Refused(
                        "Add a kryphocron twin, or choose no twin.".into(),
                    )),
                    Some(t) => {
                        if setup::doc_check(st.flows.resolver(), t).await.matches() {
                            setup::mark_step(&st.pool, &s.did, id, 8, Side::Public)
                                .await
                                .map(|()| None)
                        } else {
                            Ok(Some(
                                "The twin's document check does not match yet: it must name the twin's origin as #atproto_labeler and its active key as #atproto_label.".to_owned(),
                            ))
                        }
                    }
                }
            }
        }
        9 => setup::mark_step(&st.pool, &s.did, id, 9, Side::Public)
            .await
            .map(|()| None),
        10 => setup::activate(&st.pool, st.flows.resolver(), p.registry(), &s.did, id)
            .await
            .map(|()| None),
        _ => return no_store(page(StatusCode::NOT_FOUND, "labelers", "No such step.")),
    };
    match r {
        Ok(None) => {
            if let Err(e) = p.registry().reload(id).await {
                return Error::from(e).into_response();
            }
            crate::labeler_log!(umbrae, INFO, event = "ui_labeler_step", did = %s.did, labeler = id, step, side = side.as_str());
            let next = match (side, step) {
                (_, 10) => format!("/ui/labelers/{id}"),
                // An Umbrae labeler goes from its lists to activation.
                (_, 7) if umbrae => format!("/ui/labelers/{id}/setup/10"),
                (Side::Kryphocron, 6) => format!("/ui/labelers/{id}/setup/8"),
                (Side::Kryphocron, n) => {
                    format!("/ui/labelers/{id}/setup/{}?side=kryphocron", n + 1)
                }
                // A labels-only labeler has no twin step.
                (Side::Public, 7) if l.kind == Kind::LabelsOnly => {
                    format!("/ui/labelers/{id}/setup/9")
                }
                (Side::Public, n) => format!("/ui/labelers/{id}/setup/{}", n + 1),
            };
            no_store(see_other(&next))
        }
        Ok(Some(notice)) => {
            step_response(&st, &s, id, step, side, StatusCode::CONFLICT, &notice, "").await
        }
        Err(SetupError::Refused(m)) => {
            step_response(&st, &s, id, step, side, StatusCode::BAD_REQUEST, &m, "").await
        }
        Err(e) => setup_refusal(e),
    }
}

/// Step 3's "create the account for me" (`op=create`) and its finish
/// (`op=finish`), as [`account`] says. Never logs the form.
async fn account_post(
    st: &UiState,
    s: &Session,
    p: &Publisher,
    id: i64,
    side: Side,
    f: &Fields,
    password: zeroize::Zeroizing<String>,
) -> Response {
    let ctx = account::Ctx {
        pool: &st.pool,
        http: st.flows.http(),
        registry: p.registry(),
        signer: p.signer(),
        actor: &s.did,
        labeler_id: id,
        side,
    };
    let op = f.get("op");
    let r = if op == "create" {
        account::create(
            &ctx,
            account::Form {
                pds_url: f.get("pds_url").to_owned(),
                handle: f.get("handle").to_owned(),
                email: f.get("email").to_owned(),
                password,
                invite_code: f.get("invite_code").to_owned(),
            },
        )
        .await
        .map(|_| ())
    } else {
        account::finish(&ctx, password).await
    };
    if let Err(e) = p.registry().reload(id).await {
        return Error::from(e).into_response();
    }
    let pds = f.get("pds_url");
    match r {
        Ok(()) => {
            tracing::info!(event = "ui_labeler_step", did = %s.did, labeler = id, step = 3, side = side.as_str(), op);
            no_store(see_other(&match side {
                Side::Kryphocron => format!("/ui/labelers/{id}/setup/4?side=kryphocron"),
                Side::Public => format!("/ui/labelers/{id}/setup/4"),
            }))
        }
        Err(AccountError::Refused(m)) => {
            step_response(st, s, id, 3, side, StatusCode::BAD_REQUEST, &m, pds).await
        }
        Err(AccountError::Partial(m)) => {
            step_response(st, s, id, 3, side, StatusCode::CONFLICT, &m, pds).await
        }
        Err(AccountError::Setup(e)) => setup_refusal(e),
    }
}

#[cfg(test)]
#[path = "labelers_tests.rs"]
mod tests;
