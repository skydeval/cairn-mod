//! The Media wall layout: many cases' media at once, acted on together.
//!
//! - **`GET /ui/work/wall?queue=&similar=<case>&by=&case=`** ([`PATH`],
//!   [`wall`]): the list's reports cases that carry media, at most [`WALL`]
//!   of them, as a grid of tiles in one form. Each tile shows the case's
//!   media, every item veiled (`media_veil.html`), and is revealed one item
//!   at a time by its own "Show media" control only: a tap on the image
//!   does nothing, and ticking the case is a checkbox of its own. A video
//!   never autoplays and loads nothing until played. Restricted media is a
//!   placeholder that sends no bytes (`media_restricted.html`). Appeals and
//!   cases with no media are left to the other layouts.
//! - **The batch bar** offers the actions every ticked case offers (all the
//!   tiles while none is ticked): the intersection of the registry's
//!   offers on each ([`registry::offers`], from [`ActionPanel::offer`]),
//!   limited to the one-press reversible ones that go through the report's
//!   Resolve: a suggested label and Dismiss ([`batch_of`], [`bar`]).
//!   Escalate and Assign are one-press too, but they are not a Resolve, so
//!   they stay on each case. "Show the actions for the ticked cases"
//!   comes back with the bar for the ticks.
//! - **`POST /ui/work/wall/act`** ([`ACT_PATH`], [`act`], CSRF): the chosen
//!   action on each ticked case, at most [`workspace::CHUNK`] per post,
//!   each case through the per-case Resolve's own function
//!   (`resolve::resolve_report`) with the offer's own fields. Each case
//!   is checked again first: it must still be open to the member and still
//!   offer the action. One line per case says what happened; a case
//!   refused is listed with why, and the rest go on.
//! - **Select similar** ([`similar`], `similar=<case>`, `⇧A` on the marked
//!   tile): ticks, on the server, the cases that share an image, a link or
//!   a young account's age with the chosen one (`by=` narrows to one key),
//!   each with a chip saying what it shares.
//!
//! What a member may do on a case is the registry's; nothing here decides a
//! permission, and the server checks each case's Resolve.

use askama::Template;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use sqlx::PgPool;

use super::focus::{self, CaseQuery};
use super::similar::{self, Key};
use super::{Frame, KeyHelp, Progress, chips};
use crate::error::Error;
use crate::model::subject::Subject;
use crate::ui::actions::{ActionPanel, Fields};
use crate::ui::case::{
    Case, CaseFilter, CaseKey, CaseKind, CaseQueue, CaseSummary, CaseTab, MediaRef, Viewer, drawn,
    log_rows,
};
use crate::ui::layer::signed_in;
use crate::ui::registry::{self, ActionId, CaseCtx, Form, Method, Offer, ReportCase};
use crate::ui::report::{self, Offers};
use crate::ui::reports::{queue_label, queue_names};
use crate::ui::screens::failed;
use crate::ui::session::Session;
use crate::ui::status::StatusView;
use crate::ui::subject::parse_shown;
use crate::ui::{UiState, live, no_store, page, render, resolve, see_other, workspace};

#[cfg(test)]
mod tests;

/// Whether its screens exist. Only a built layout is offered; a member's
/// choice of one that is not built opens Classic.
pub const BUILT: bool = true;

/// The Media wall.
pub const PATH: &str = "/ui/work/wall";
/// The batch's post.
pub const ACT_PATH: &str = "/ui/work/wall/act";

/// The tiles the wall shows at most.
pub const WALL: usize = 24;
/// The cases of the list one wall reads, to find those with media.
pub const SCAN: usize = 60;

/// Its routes, chained onto `r`.
pub fn routes(r: Router<UiState>) -> Router<UiState> {
    r.route(PATH, get(wall)).route(ACT_PATH, post(act))
}

/// The wall's query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WallQuery {
    /// The queue (`-1`: unmatched), or empty for every queue.
    pub queue: String,
    /// The case to select the similar ones of ([`CaseKey::to_param`]).
    pub similar: String,
    /// The one key to select by ([`Key::as_str`]), or empty for any.
    pub by: String,
    /// The cases ticked ([`CaseKey::to_param`]), each once.
    pub case: Vec<String>,
}

impl WallQuery {
    /// The query of a wall link; other fields are ignored.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        let mut q = Self::default();
        for (k, v) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
            let v = v.trim().to_owned();
            match k.as_ref() {
                "queue" => q.queue = v,
                "similar" => q.similar = v,
                "by" => q.by = v,
                "case" if !v.is_empty() && !q.case.contains(&v) && q.case.len() < SCAN => {
                    q.case.push(v);
                }
                _ => {}
            }
        }
        q
    }

    /// The queue chosen: `None` for every queue (or a value that is not
    /// one).
    #[must_use]
    pub fn queue_id(&self) -> Option<i32> {
        self.queue.trim().parse().ok()
    }

    /// This wall's link.
    #[must_use]
    pub fn link(&self) -> String {
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        if let Some(q) = self.queue_id() {
            s.append_pair("queue", &q.to_string());
        }
        if !self.similar.is_empty() {
            s.append_pair("similar", &self.similar);
            if let Some(k) = Key::parse(&self.by) {
                s.append_pair("by", k.as_str());
            }
        }
        for c in &self.case {
            s.append_pair("case", c);
        }
        let q = s.finish();
        if q.is_empty() {
            PATH.to_owned()
        } else {
            format!("{PATH}?{q}")
        }
    }

    /// The same wall with nothing ticked or chosen.
    #[must_use]
    pub fn bare(&self) -> Self {
        Self {
            queue: self.queue.clone(),
            ..Self::default()
        }
    }
}

/// One action of the batch bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchAct {
    /// Its value in the form: `dismiss`, or `label:<value>`.
    pub key: String,
    /// The action.
    pub id: ActionId,
    /// Its button's words.
    pub label: String,
}

/// The value a label offer applies.
fn created(o: &Offer) -> Option<&str> {
    o.fields
        .iter()
        .find(|(k, _)| k == "create")
        .map(|(_, v)| v.as_str())
}

/// The batch action offer `o` is, or `None`: only a one-press, reversible
/// post through the report's Resolve (a suggested label, Dismiss) goes in
/// a batch.
#[must_use]
pub fn batch_of(o: &Offer) -> Option<BatchAct> {
    let one_press = o.method == Method::Post
        && o.def.form == Form::Direct
        && (o.def.reversible.is_some() || o.id == ActionId::Dismiss)
        && o.path.ends_with("/resolve");
    if !one_press {
        return None;
    }
    let key = match o.id {
        ActionId::Dismiss => "dismiss".to_owned(),
        ActionId::Label(_) => format!("label:{}", created(o)?),
        _ => return None,
    };
    Some(BatchAct {
        key,
        id: o.id,
        label: o.label.clone(),
    })
}

/// The batch bar over the cases whose offers are `per_case`: each batch
/// action ([`batch_of`]) every one of them offers, once, in the first
/// case's order; none for no case.
#[must_use]
pub fn bar(per_case: &[Vec<Offer>]) -> Vec<BatchAct> {
    let Some((first, rest)) = per_case.split_first() else {
        return Vec::new();
    };
    let mut out: Vec<BatchAct> = Vec::new();
    for b in first.iter().filter_map(batch_of) {
        let everywhere = rest
            .iter()
            .all(|offers| offers.iter().filter_map(batch_of).any(|x| x.key == b.key));
        if everywhere && !out.iter().any(|x| x.key == b.key) {
            out.push(b);
        }
    }
    out
}

/// The registry's offers on case `c` (its subject `subject`, its anchor
/// report's status `status`, its subject's panel `panel`) for `s`, with no
/// `return_to`.
async fn offers_on(
    pool: &PgPool,
    s: &Session,
    c: &CaseSummary,
    subject: &Subject,
    status: &str,
    panel: &ActionPanel,
) -> Result<Vec<Offer>, Error> {
    let suggested = focus::suggested_labels(pool, s.labeler_id, c.anchor_report).await?;
    let ctx = CaseCtx {
        subject,
        me: &s.did,
        csrf: &s.csrf,
        report: Some(ReportCase {
            id: c.anchor_report,
            offers: Offers::of_status(status),
            appeal: c.key.kind == CaseKind::Appeal,
            claimed_by: c.claimed_by.as_deref(),
        }),
        suggested: &suggested,
        reporter: None,
        return_to: None,
    };
    let card = registry::resolve_card(&ctx, panel, s.role);
    Ok(registry::offers(&ctx, panel, s.role, card.as_ref()))
}

/// One tile of the wall.
#[derive(Debug, Clone)]
pub struct Tile {
    /// The case's key (its checkbox's value).
    pub key: String,
    /// The account's DID (shown as its handle).
    pub did: String,
    /// The post's text.
    pub text: String,
    /// The main reason, short.
    pub reason: String,
    /// How long it has waited.
    pub age: String,
    /// A report is past its priority target.
    pub overdue: bool,
    /// Its media, each veiled.
    pub media: Vec<MediaRef>,
    /// Restricted: placeholders only, no media URL.
    pub restricted: bool,
    /// Ticked.
    pub ticked: bool,
    /// The marked tile (the one similar cases were chosen by, else the
    /// first): `⇧A` acts on it.
    pub current: bool,
    /// What it shares with the chosen case.
    pub why: Vec<&'static str>,
    /// Select the cases similar to it.
    pub similar: String,
    /// The case on its own.
    pub open: String,
}

/// A link narrowing Select similar to one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByLink {
    /// Its words.
    pub name: &'static str,
    /// Where.
    pub href: String,
    /// The one in force.
    pub current: bool,
}

/// The Media wall screen.
#[derive(Template)]
#[template(path = "work/wall.html")]
pub struct WallTemplate<'a> {
    /// The status banners.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Their role's name.
    pub role: &'a str,
    /// Their CSRF token.
    pub csrf: &'a str,
    /// The frame.
    pub frame: Frame,
    /// The tiles.
    pub tiles: Vec<Tile>,
    /// The batch bar.
    pub bar: Vec<BatchAct>,
    /// What the bar acts on ("The 3 ticked cases").
    pub bar_for: String,
    /// Select similar's summary, or empty.
    pub similar_line: String,
    /// Select similar's narrowing links.
    pub by_links: Vec<ByLink>,
    /// The wall with nothing ticked.
    pub clear: String,
    /// The queue's id, or empty.
    pub queue: String,
    /// The chosen queue's name, or empty.
    pub queue_name: String,
    /// The same wall over every queue.
    pub all_queues: String,
    /// The other cases of the list (no media, appeals, past these).
    pub others: u32,
    /// What an empty wall says.
    pub empty: &'static str,
    /// The batch's post.
    pub act_path: &'static str,
}

/// The wall's own key in the shortcuts help.
fn extra_keys() -> [KeyHelp; 1] {
    [KeyHelp {
        key: "shift+a",
        what: "Select the cases similar to the marked one".to_owned(),
    }]
}

/// The statuses of reports `ids` on labeler `labeler_id` (its own row or
/// its Umbrae layer's).
async fn statuses(
    pool: &PgPool,
    labeler_id: i64,
    ids: &[i64],
) -> Result<Vec<(i64, String)>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT id, status FROM report WHERE id = ANY($1) AND {}",
        crate::ui::layer::own_rows_sql("labeler_id", "$2")
    ))
    .bind(ids)
    .bind(labeler_id)
    .fetch_all(pool)
    .await
}

/// The words of what Select similar ticked.
fn similar_words(n: usize, by: Option<Key>) -> String {
    let what = match by {
        None => "an image, a link or a young account's age",
        Some(Key::Image) => "an image",
        Some(Key::Link) => "a link",
        Some(Key::Age) => "a young account's age",
    };
    match n {
        0 => format!("No other case on the wall shares {what} with the marked one."),
        1 => format!("Ticked 1 case that shares {what} with the marked one."),
        n => format!("Ticked {n} cases that share {what} with the marked one."),
    }
}

/// `GET /ui/work/wall`: the wall (see the module docs).
pub async fn wall(
    State(st): State<UiState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let q = WallQuery::parse(raw.as_deref());
    match screen(&st, &s, &q).await {
        Ok(r) => r,
        Err(e) => failed(e),
    }
}

async fn screen(st: &UiState, s: &Session, q: &WallQuery) -> Result<Response, Error> {
    let pool = &st.pool;
    let queue = q.queue_id();
    let list = CaseQueue::gather(
        pool,
        Viewer::from(s),
        CaseFilter {
            queue,
            tab: CaseTab::All,
            limit: SCAN,
            ..CaseFilter::default()
        },
    )
    .await?;
    let cases: Vec<CaseSummary> = list
        .cases
        .iter()
        .filter(|c| c.key.kind == CaseKind::Reports && !c.media.is_empty())
        .take(WALL)
        .cloned()
        .collect();
    let ids: Vec<i64> = cases.iter().map(|c| c.anchor_report).collect();
    let status = statuses(pool, s.labeler_id, &ids).await?;
    let mut per_case: Vec<Vec<Offer>> = Vec::with_capacity(cases.len());
    {
        let mut conn = pool.acquire().await?;
        for c in &cases {
            let st_of = status
                .iter()
                .find(|(id, _)| *id == c.anchor_report)
                .map_or("open", |(_, v)| v.as_str());
            let offers = match parse_shown(&c.key.subject, c.key.convo.as_deref()) {
                Some(subject) => {
                    let mut panel = ActionPanel::offer(&mut conn, s, &subject).await?;
                    panel
                        .add_divert(&mut conn, &st.panel, s.role, &subject)
                        .await?;
                    panel.add_revoke(&st.panel, s.role, &subject);
                    offers_on(pool, s, c, &subject, st_of, &panel).await?
                }
                None => Vec::new(),
            };
            per_case.push(offers);
        }
    }

    // What is ticked: the chosen case and those similar to it, else the
    // ticks the link carries.
    let chosen = (!q.similar.is_empty())
        .then(|| cases.iter().position(|c| c.key.to_param() == q.similar))
        .flatten();
    let by = Key::parse(&q.by);
    let mut why: Vec<Vec<&'static str>> = vec![Vec::new(); cases.len()];
    let ticked: Vec<bool> = match chosen {
        Some(i) => {
            let now = crate::xrpc::compat::db_now(pool).await?;
            let keys = similar::gather(pool, s.labeler_id, &s.did, &cases, by, now).await?;
            (0..cases.len())
                .map(|j| {
                    if j == i {
                        why[j].push("The marked case");
                        return true;
                    }
                    let shared = similar::shared(&keys[i], &keys[j], by);
                    why[j] = shared
                        .iter()
                        .map(|k| similar::why(*k, &keys[j]))
                        .filter(|w| !w.is_empty())
                        .collect();
                    !shared.is_empty()
                })
                .collect()
        }
        None => cases
            .iter()
            .map(|c| q.case.contains(&c.key.to_param()))
            .collect(),
    };
    let n_ticked = ticked.iter().filter(|t| **t).count();
    let picked: Vec<Vec<Offer>> = if n_ticked == 0 {
        per_case.clone()
    } else {
        per_case
            .iter()
            .zip(&ticked)
            .filter(|(_, t)| **t)
            .map(|(o, _)| o.clone())
            .collect()
    };
    let bar = bar(&picked);
    let bar_for = match n_ticked {
        0 => format!("Every case on the wall ({}):", cases.len()),
        1 => "The ticked case:".to_owned(),
        n => format!("The {n} ticked cases:"),
    };
    let (similar_line, by_links) = if let Some(i) = chosen {
        let others = n_ticked.saturating_sub(1);
        let key = cases[i].key.to_param();
        let mut links = vec![ByLink {
            name: "any of them",
            href: WallQuery {
                similar: key.clone(),
                ..q.bare()
            }
            .link(),
            current: by.is_none(),
        }];
        links.extend(Key::ALL.into_iter().map(|k| {
            ByLink {
                name: k.only(),
                href: WallQuery {
                    similar: key.clone(),
                    by: k.as_str().to_owned(),
                    ..q.bare()
                }
                .link(),
                current: by == Some(k),
            }
        }));
        (similar_words(others, by), links)
    } else if !q.similar.is_empty() {
        ("That case is no longer on the wall.".to_owned(), Vec::new())
    } else {
        (String::new(), Vec::new())
    };
    let marked = chosen.unwrap_or(0);
    let tiles: Vec<Tile> = cases
        .iter()
        .zip(ticked)
        .zip(why)
        .enumerate()
        .map(|(i, ((c, ticked), why))| Tile {
            key: c.key.to_param(),
            did: c.account_did.clone(),
            text: c.excerpt.clone(),
            reason: c.top_reason.clone(),
            age: chips(c, &[])
                .into_iter()
                .find(|x| x.class == "age")
                .map(|x| x.text)
                .unwrap_or_default(),
            overdue: c.overdue,
            media: c.media.clone(),
            restricted: c.restricted,
            ticked,
            current: i == marked,
            why,
            similar: WallQuery {
                similar: c.key.to_param(),
                ..q.bare()
            }
            .link(),
            open: CaseQuery {
                report: c.anchor_report.to_string(),
                ..CaseQuery::default()
            }
            .link(),
        })
        .collect();
    let posts = cases
        .iter()
        .filter_map(|c| drawn(c.post.as_deref(), &c.excerpt, &c.media))
        .collect();
    log_rows(pool, s, posts).await?;
    let shown = u32::try_from(tiles.len()).unwrap_or(u32::MAX);
    let queue_name = match queue {
        Some(n) => queue_label(&queue_names(pool, &[n]).await?, n),
        None => String::new(),
    };
    let status_view = StatusView::gather(pool, &st.status).await?;
    Ok(no_store(render(
        StatusCode::OK,
        &WallTemplate {
            status: &status_view,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            frame: Frame::new("wall", false, Some(Progress::of(&list)), &extra_keys()),
            tiles,
            bar,
            bar_for,
            similar_line,
            by_links,
            clear: q.bare().link(),
            queue: queue.map(|n| n.to_string()).unwrap_or_default(),
            queue_name,
            all_queues: PATH.to_owned(),
            others: list.remaining.saturating_sub(shown),
            empty: "No case with media is waiting here.",
            act_path: ACT_PATH,
        },
    )))
}

/// One case's line of a batch's results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WallLine {
    /// The account's DID (shown as its handle), or the key as given.
    pub who: String,
    /// The case on its own, or empty.
    pub open: String,
    /// Done.
    pub ok: bool,
    /// What was done, or why not.
    pub text: String,
}

/// A batch's results.
#[derive(Template)]
#[template(path = "work/wall_results.html")]
pub struct ResultsTemplate<'a> {
    /// The status banners.
    pub status: &'a StatusView,
    /// The member.
    pub did: &'a str,
    /// Their role's name.
    pub role: &'a str,
    /// Their CSRF token.
    pub csrf: &'a str,
    /// The frame.
    pub frame: Frame,
    /// The lines, one per case of this chunk.
    pub lines: Vec<WallLine>,
    /// How many were done.
    pub succeeded: usize,
    /// The next chunk's fields, when any remain.
    pub next: Vec<(String, String)>,
    /// How many remain.
    pub remaining: usize,
    /// The batch's post.
    pub act_path: &'static str,
    /// Back to the wall.
    pub back: String,
}

fn refused(m: &str) -> Response {
    no_store(page(StatusCode::BAD_REQUEST, "refused", m))
}

/// Whether a Resolve's answer `r` is a success: a redirect on, or a page
/// that is not a refusal (the strike follow-ups).
fn passed(r: &Response) -> bool {
    let failed_note = r.extensions().get::<live::Message>().is_some_and(|m| !m.ok);
    r.status().is_redirection() || (r.status().is_success() && !failed_note)
}

/// Why a Resolve refused: its message page's words, an error's message, or
/// its status.
async fn refusal_of(r: Response) -> String {
    if let Some(m) = r.extensions().get::<live::Message>() {
        return m.text.clone();
    }
    let status = r.status();
    if let Ok(bytes) = axum::body::to_bytes(r.into_body(), 64 * 1024).await
        && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes)
    {
        let msg = v
            .get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| v.get("error").and_then(serde_json::Value::as_str));
        if let Some(m) = msg {
            return m.to_owned();
        }
    }
    format!("Refused ({}).", status.as_u16())
}

/// What a done batch action says.
fn done_words(b: &BatchAct) -> String {
    match b.key.strip_prefix("label:") {
        Some(v) => format!("Labeled {v}"),
        None => "Dismissed".to_owned(),
    }
}

/// Batch action `chosen` on the case `key` names: checked again, then
/// through the per-case Resolve with the offer's own fields.
async fn act_on(st: &UiState, s: &Session, key: &str, chosen: &str) -> Result<WallLine, Error> {
    let mut line = WallLine {
        who: key.to_owned(),
        open: String::new(),
        ok: false,
        text: String::new(),
    };
    let Some(k) = CaseKey::parse(s.labeler_id, key) else {
        "Not a case.".clone_into(&mut line.text);
        return Ok(line);
    };
    let Some(c) = Case::load(&st.pool, &st.panel, s, &k).await? else {
        "This case is no longer open to you.".clone_into(&mut line.text);
        return Ok(line);
    };
    line.who.clone_from(&c.summary.account_did);
    line.open = CaseQuery {
        report: c.summary.anchor_report.to_string(),
        ..CaseQuery::default()
    }
    .link();
    let Some(subject) = parse_shown(&k.subject, k.convo.as_deref()) else {
        "Not a case.".clone_into(&mut line.text);
        return Ok(line);
    };
    let status = c
        .reports
        .iter()
        .find(|r| r.id == c.summary.anchor_report)
        .map_or("open", |r| r.status.as_str());
    let offers = offers_on(&st.pool, s, &c.summary, &subject, status, &c.panel).await?;
    let Some((offer, b)) = offers
        .iter()
        .find_map(|o| batch_of(o).filter(|b| b.key == chosen).map(|b| (o, b)))
    else {
        "Not offered on this case now. Open it to act on it alone.".clone_into(&mut line.text);
        return Ok(line);
    };
    // The offer's own fields, as its form would post them (the encoder is
    // dropped before anything is awaited).
    let fields = {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &offer.fields {
            body.append_pair(k, v);
        }
        Fields::parse(body.finish().as_bytes())
    };
    let r = resolve::resolve_report(st, s, c.summary.anchor_report, &fields).await;
    if passed(&r) {
        line.ok = true;
        line.text = done_words(&b);
    } else {
        line.text = refusal_of(r).await;
    }
    Ok(line)
}

/// `POST /ui/work/wall/act` (CSRF): the chosen batch action (`act`) on the
/// ticked cases (`case`), one chunk at a time; `show` instead comes back to
/// the wall with the bar for the ticks.
pub async fn act(State(st): State<UiState>, headers: HeaderMap, body: Bytes) -> Response {
    let (s, f) = match report::posted(&st, &headers, &body).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let selected = f.all("case");
    let back = WallQuery {
        queue: f.get("queue").to_owned(),
        ..WallQuery::default()
    };
    if !f.get("show").is_empty() {
        let to = WallQuery {
            case: selected.into_iter().take(SCAN).collect(),
            ..back
        };
        return no_store(see_other(&to.link()));
    }
    let chosen = f.get("act").trim().to_owned();
    if chosen.is_empty() {
        return refused("Pick an action for the ticked cases.");
    }
    if selected.is_empty() {
        return refused("Tick at least one case first.");
    }
    let total = f
        .get("total")
        .parse::<usize>()
        .unwrap_or(selected.len())
        .max(selected.len());
    let (chunk, rest) = selected.split_at(selected.len().min(workspace::CHUNK));
    let mut lines = Vec::with_capacity(chunk.len());
    for key in chunk {
        let line = match act_on(&st, &s, key, &chosen).await {
            Ok(l) => l,
            // One case's failure is its own line; the rest go on.
            Err(e) => {
                tracing::warn!(event = "ui_wall_case_failed", case = %key, error = %e);
                WallLine {
                    who: key.clone(),
                    open: String::new(),
                    ok: false,
                    text: "Something went wrong with this case; nothing was changed by it here."
                        .to_owned(),
                }
            }
        };
        lines.push(line);
    }
    let succeeded = lines.iter().filter(|l| l.ok).count();
    tracing::info!(
        event = "ui_wall_act",
        by = %s.did,
        act = %chosen,
        cases = chunk.len(),
        succeeded,
        remaining = rest.len(),
        total
    );
    let mut next: Vec<(String, String)> = Vec::new();
    if !rest.is_empty() {
        for (k, v) in f.pairs() {
            if k != "case" && k != "total" {
                next.push((k.clone(), v.clone()));
            }
        }
        next.push(("total".to_owned(), total.to_string()));
        for x in rest {
            next.push(("case".to_owned(), x.clone()));
        }
    }
    let status = match StatusView::gather(&st.pool, &st.status).await {
        Ok(v) => v,
        Err(e) => return failed(e.into()),
    };
    no_store(render(
        StatusCode::OK,
        &ResultsTemplate {
            status: &status,
            did: &s.did,
            role: s.role.as_str(),
            csrf: &s.csrf,
            frame: Frame::new("wall", false, None, &extra_keys()),
            lines,
            succeeded,
            next,
            remaining: rest.len(),
            act_path: ACT_PATH,
            back: back.link(),
        },
    ))
}
