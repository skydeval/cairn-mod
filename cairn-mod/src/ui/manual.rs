//! Manual labeling: pull a subject up by its address, to label or moderate
//! it.
//!
//! `GET /ui/manual` shows one input. `GET /ui/manual?q=<address>` resolves
//! what was typed to a subject and shows it on the same page: its preview,
//! its current labels and the label and moderation panels, exactly as the
//! subject screen does (the same code renders both), on the layer the
//! subject belongs to ([`super::layer`]): Public, Kryphocron or Umbrae.
//! The member picks no layer and switches no labeler.
//!
//! What may be typed ([`read`]):
//!
//! - a handle (`alice.example`, `@alice.example`), resolved both ways;
//! - a DID;
//! - a post link, from any host, of the shape `…/profile/<handle or
//!   DID>/post/<rkey>` (a public post), `…/ppost/<rkey>` (a kryphocron
//!   post) or `…/hpost/<rkey>` (an Umbrae post), and a profile link
//!   `…/profile/<handle or DID>`;
//! - an `at://` URI, its authority a DID or a handle;
//! - an `at:space/` address (an Umbrae post or repost).
//!
//! An Umbrae post's link names its author and record key but not its Umbrae,
//! so it is found among the Umbrae posts open to the member
//! ([`crate::model::opened`]); when there is none, or more than one, the page
//! asks for the `at:space/` address instead. A closed post answers as one
//! cairn never heard of. Anything else is refused with what is
//! wrong ([`Unreadable`]), and nothing is guessed.
//!
//! The page is offered to members who can label or act (`labels.apply`,
//! `mutes`, or a takedown permission); anyone else is refused it.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::status::StatusView;
use super::{UiState, no_store, page, render, signed_in};
use crate::auth::roles::{Grants, Permission};
use crate::error::Error;
use crate::model::opened::{self, Reader};
use crate::model::subject::{POST_PRIVATE, Subject, is_umbrae_uri, umbrae_uri_sql};

/// The page.
pub const MANUAL_PATH: &str = "/ui/manual";

/// The collection of a public post, which a `…/post/<rkey>` link names.
const POST: &str = "app.bsky.feed.post";

/// Whether `path` (a path, with or without a query) is the Manual labeling
/// page: an action posted from it goes back to it.
pub fn is_manual(path: &str) -> bool {
    path.split(['?', '#']).next() == Some(MANUAL_PATH)
}

/// Whether a member with `role` is offered the page: one who can label or
/// act on a subject.
pub fn offered(role: Grants) -> bool {
    role.has(Permission::LabelsApply)
        || role.has(Permission::Mutes)
        || role.has(Permission::Takedowns)
}

/// What was typed, read without any lookup ([`read`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Typed {
    /// A DID, an `at://` URI whose authority is a DID, or an `at:space/`
    /// address: a subject as it stands.
    Address(String),
    /// A handle: its account.
    Handle(String),
    /// A record named by its author (a handle or a DID), collection and
    /// record key: an `at://` URI with a handle, or a post link.
    Record {
        /// The author: a handle or a DID.
        actor: String,
        /// The collection.
        collection: String,
        /// The record key.
        rkey: String,
    },
    /// An Umbrae post's link: its author and record key, without its Umbrae.
    UmbraeLink {
        /// The author: a handle or a DID.
        actor: String,
        /// The record key.
        rkey: String,
    },
}

/// Why what was typed is not an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// Nothing was typed.
    Empty,
    /// A link that is not a profile or post link.
    Link,
    /// An `at://` URI that names neither an account nor one record.
    AtUri,
    /// Not a handle, DID, link or address at all.
    Other,
}

impl Unreadable {
    /// What to tell the member.
    pub fn words(self) -> &'static str {
        match self {
            Self::Empty => "Type a handle, a DID, a post link or a post's address.",
            Self::Link => {
                "That link is not a profile or post link. A post link looks like \
                 https://bsky.app/profile/<handle>/post/<key>; paste that, or the post's at:// \
                 or at:space/ address."
            }
            Self::AtUri => {
                "That at:// address names neither an account nor one record. A record's \
                 address is at://<handle or DID>/<collection>/<key>."
            }
            Self::Other => {
                "That is not a handle, a DID, a post link, an at:// address or an at:space/ \
                 address."
            }
        }
    }
}

fn is_handle(s: &str) -> bool {
    s.contains('.') && !s.contains(|c: char| c == ':' || c == '/' || c.is_whitespace())
}

/// One path segment of a link, percent-decoded (`did%3Aplc%3A…`).
fn decoded(seg: &str) -> String {
    url::form_urlencoded::parse(format!("k={}", seg.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn actor_of(actor: &str) -> Result<Typed, Unreadable> {
    let actor = actor.trim_start_matches('@');
    if actor.starts_with("did:") {
        Ok(Typed::Address(actor.to_owned()))
    } else if is_handle(actor) {
        Ok(Typed::Handle(actor.to_owned()))
    } else {
        Err(Unreadable::Other)
    }
}

/// Read what was typed: its shape only, with no lookup.
///
/// # Errors
///
/// [`Unreadable`], when it is none of the shapes the module lists.
pub fn read(input: &str) -> Result<Typed, Unreadable> {
    let t = input.trim();
    if t.is_empty() {
        return Err(Unreadable::Empty);
    }
    if is_umbrae_uri(t) || t.starts_with("did:") {
        return Ok(Typed::Address(t.to_owned()));
    }
    if let Some(rest) = t.strip_prefix("at://") {
        let rest = rest.split(['?', '#']).next().unwrap_or_default();
        let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
        return match parts.as_slice() {
            [authority, ..] if authority.starts_with("did:") => Ok(Typed::Address(t.to_owned())),
            [authority] if is_handle(authority) => Ok(Typed::Handle((*authority).to_owned())),
            [authority, collection, rkey] if is_handle(authority) => Ok(Typed::Record {
                actor: (*authority).to_owned(),
                collection: (*collection).to_owned(),
                rkey: (*rkey).to_owned(),
            }),
            _ => Err(Unreadable::AtUri),
        };
    }
    if t.starts_with("https://") || t.starts_with("http://") {
        let u = url::Url::parse(t).map_err(|_| Unreadable::Link)?;
        let segs: Vec<String> = u
            .path_segments()
            .map(|s| s.filter(|x| !x.is_empty()).map(decoded).collect())
            .unwrap_or_default();
        let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
        return match segs.as_slice() {
            ["profile", actor] => actor_of(actor).map_err(|_| Unreadable::Link),
            ["profile", actor, kind, rkey] => {
                let actor = actor.trim_start_matches('@').to_owned();
                if !actor.starts_with("did:") && !is_handle(&actor) {
                    return Err(Unreadable::Link);
                }
                let rkey = (*rkey).to_owned();
                match *kind {
                    "post" => Ok(Typed::Record {
                        actor,
                        collection: POST.to_owned(),
                        rkey,
                    }),
                    "ppost" => Ok(Typed::Record {
                        actor,
                        collection: POST_PRIVATE.to_owned(),
                        rkey,
                    }),
                    "hpost" => Ok(Typed::UmbraeLink { actor, rkey }),
                    _ => Err(Unreadable::Link),
                }
            }
            _ => Err(Unreadable::Link),
        };
    }
    actor_of(t)
}

/// What an Umbrae post's link is told when no such post is open.
pub const UMBRAE_NOT_HELD: &str = "No Umbrae post of that account with that key is open here \
     (a report opens the post it is about). Paste the post's at:space/ address instead.";

/// What an Umbrae post's link is told when more than one such post is open.
pub const UMBRAE_AMBIGUOUS: &str = "That account has more than one Umbrae post with that key \
     (one per Umbrae). Paste the post's at:space/ address instead.";

/// What an address cairn cannot moderate is told.
pub const NOT_MODERABLE: &str = "cairn can't moderate that address: it takes an account's DID, \
     a record's at:// address, and an Umbrae post's or repost's at:space/ address.";

/// The Umbrae posts and reposts of `did` with record key `rkey` that cairn
/// holds a version or a report's evidence of and `member` may read, as
/// subjects.
async fn held_umbrae(
    pool: &sqlx::PgPool,
    member: &str,
    did: &str,
    rkey: &str,
) -> Result<Vec<Subject>, sqlx::Error> {
    let tail = format!("/{rkey}");
    let mut conn = pool.acquire().await?;
    let uris: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT DISTINCT u.uri FROM (
             SELECT uri FROM subject_record_state
             UNION ALL SELECT uri FROM subject_snapshot
             UNION ALL SELECT uri FROM umbrae_evidence
         ) u
         WHERE right(u.uri, $1) = $2 AND {}
         LIMIT 50",
        umbrae_uri_sql("u.uri")
    ))
    .bind(i32::try_from(tail.chars().count()).unwrap_or(i32::MAX))
    .bind(&tail)
    .fetch_all(&mut *conn)
    .await?;
    let open = opened::may_read_among(&mut conn, Reader::Member(member), &uris).await?;
    let mut out: Vec<Subject> = Vec::new();
    for uri in uris.into_iter().filter(|u| open.has(u)) {
        if let Ok(s) = Subject::umbrae(&uri)
            && s.did() == did
            && !out.iter().any(|o| o.to_param() == s.to_param())
        {
            out.push(s);
        }
    }
    Ok(out)
}

/// The DID of `actor` (a DID, or a handle resolved both ways).
async fn did_of(st: &UiState, actor: &str) -> Result<String, String> {
    if actor.starts_with("did:") {
        return Ok(actor.to_owned());
    }
    match st.flows.account(actor).await {
        Ok(a) => Ok(a.did),
        Err(e) => Err(format!("No account was found for the handle {actor}: {e}.")),
    }
}

/// The subject `typed` names, for the member `member`.
///
/// # Errors
///
/// `Ok(Err(why))` when it names none cairn can pull up; a database error.
pub async fn resolve(
    st: &UiState,
    member: &str,
    typed: Typed,
) -> Result<Result<Subject, String>, sqlx::Error> {
    let shown = |address: &str| {
        super::subject::parse_shown(address, None).ok_or_else(|| NOT_MODERABLE.to_owned())
    };
    Ok(match typed {
        Typed::Address(a) => shown(&a),
        Typed::Handle(h) => match did_of(st, &h).await {
            Ok(did) => shown(&did),
            Err(why) => Err(why),
        },
        Typed::Record {
            actor,
            collection,
            rkey,
        } => match did_of(st, &actor).await {
            Ok(did) => shown(&format!("at://{did}/{collection}/{rkey}")),
            Err(why) => Err(why),
        },
        Typed::UmbraeLink { actor, rkey } => match did_of(st, &actor).await {
            Ok(did) => {
                let mut held = held_umbrae(&st.pool, member, &did, &rkey).await?;
                match held.len() {
                    0 => Err(UMBRAE_NOT_HELD.to_owned()),
                    1 => Ok(held.remove(0)),
                    _ => Err(UMBRAE_AMBIGUOUS.to_owned()),
                }
            }
            Err(why) => Err(why),
        },
    })
}

/// The page's input, also shown above a subject pulled up on it.
#[derive(Template)]
#[template(path = "manual_bar.html")]
pub struct ManualBar<'a> {
    /// What was typed.
    pub q: &'a str,
    /// Why it could not be pulled up, or empty.
    pub problem: &'a str,
}

#[derive(Template)]
#[template(path = "manual.html")]
struct ManualTemplate<'a> {
    status: &'a StatusView,
    did: &'a str,
    role: &'a str,
    csrf: &'a str,
    bar: &'a str,
}

/// The page's query.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ManualQuery {
    /// The address typed.
    pub q: String,
}

/// `GET /ui/manual`.
pub async fn manual(
    State(st): State<UiState>,
    ext: super::verification::Ext,
    headers: HeaderMap,
    Query(q): Query<ManualQuery>,
) -> Response {
    let s = match signed_in(&st.pool, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if !offered(s.role) {
        return no_store(page(
            StatusCode::FORBIDDEN,
            "refused",
            "Manual labeling is for members who can label or act on a subject.",
        ));
    }
    let typed = q.q.trim();
    let outcome: Result<Subject, String> = if typed.is_empty() {
        Err(String::new())
    } else {
        match read(typed) {
            Ok(t) => match resolve(&st, &s.did, t).await {
                Ok(r) => r,
                Err(e) => return Error::from(e).into_response(),
            },
            Err(why) => Err(why.words().to_owned()),
        }
    };
    let bar = |problem: &str| ManualBar { q: typed, problem }.render().unwrap_or_default();
    match outcome {
        Ok(subject) => {
            tracing::info!(
                event = "ui_manual_lookup",
                by = %s.did,
                labeler = s.labeler_id,
                subject_kind = super::layer::subject_kind(&subject),
            );
            super::subject::screen_of(st, ext, s, subject, bar("")).await
        }
        Err(problem) => {
            let status = match StatusView::gather(&st.pool, &st.status).await {
                Ok(v) => v,
                Err(e) => return Error::from(e).into_response(),
            };
            let code = if problem.is_empty() {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            no_store(render(
                code,
                &ManualTemplate {
                    status: &status,
                    did: &s.did,
                    role: s.role.as_str(),
                    csrf: &s.csrf,
                    bar: &bar(&problem),
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:plc:authorzaaaaaaaaaaaaaaaaa";

    fn record(actor: &str, collection: &str, rkey: &str) -> Typed {
        Typed::Record {
            actor: actor.into(),
            collection: collection.into(),
            rkey: rkey.into(),
        }
    }

    /// Each kind of input is read as what it is; nothing else is guessed.
    #[test]
    fn each_kind_of_address_is_read() {
        // A handle, with or without `@`, and a DID.
        assert_eq!(
            read(" alice.example "),
            Ok(Typed::Handle("alice.example".into()))
        );
        assert_eq!(
            read("@alice.example"),
            Ok(Typed::Handle("alice.example".into()))
        );
        assert_eq!(read(DID), Ok(Typed::Address(DID.into())));
        // An at:// URI: by DID as it stands, by handle to be resolved.
        let uri = format!("at://{DID}/app.bsky.feed.post/3kabcdefghij2");
        assert_eq!(read(&uri), Ok(Typed::Address(uri.clone())));
        assert_eq!(
            read("at://alice.example/app.bsky.feed.post/3kabcdefghij2"),
            Ok(record("alice.example", POST, "3kabcdefghij2"))
        );
        assert_eq!(
            read("at://alice.example"),
            Ok(Typed::Handle("alice.example".into()))
        );
        // Post links: a public post, a kryphocron post, an Umbrae
        // post; a profile link; a DID percent-encoded in the path.
        assert_eq!(
            read("https://bsky.app/profile/alice.example/post/3kabcdefghij2"),
            Ok(record("alice.example", POST, "3kabcdefghij2"))
        );
        assert_eq!(
            read(&format!(
                "https://horizon.example/profile/{DID}/ppost/3kabcdefghij2?x=1"
            )),
            Ok(record(DID, POST_PRIVATE, "3kabcdefghij2"))
        );
        assert_eq!(
            read(
                "https://horizon.example/profile/did%3Aplc%3Aauthorzaaaaaaaaaaaaaaaaa/hpost/3kabcdefghij2"
            ),
            Ok(Typed::UmbraeLink {
                actor: DID.into(),
                rkey: "3kabcdefghij2".into()
            })
        );
        assert_eq!(
            read("https://bsky.app/profile/alice.example"),
            Ok(Typed::Handle("alice.example".into()))
        );
        assert_eq!(
            read(&format!("https://bsky.app/profile/{DID}")),
            Ok(Typed::Address(DID.into()))
        );
        // An at:space/ address stands as it is (the subject parser reads it).
        assert!(matches!(
            read("at:space/did:plc:x/tools.umbrae.space/followers/did:plc:x/tools.umbrae.post/3k"),
            Ok(Typed::Address(_))
        ));
        // What is wrong is said.
        assert_eq!(read("  "), Err(Unreadable::Empty));
        assert_eq!(read("https://example.com/about"), Err(Unreadable::Link));
        assert_eq!(
            read("https://bsky.app/profile/alice.example/feed/abc"),
            Err(Unreadable::Link)
        );
        assert_eq!(
            read("at://alice.example/app.bsky.feed.post"),
            Err(Unreadable::AtUri)
        );
        assert_eq!(read("just words"), Err(Unreadable::Other));
        assert_eq!(read("nodots"), Err(Unreadable::Other));
        for u in [
            Unreadable::Empty,
            Unreadable::Link,
            Unreadable::AtUri,
            Unreadable::Other,
        ] {
            assert!(!u.words().is_empty());
        }
        assert!(is_manual("/ui/manual?q=x"));
        assert!(is_manual("/ui/manual"));
        assert!(!is_manual("/ui/manually"));
    }
}
