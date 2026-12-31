//! Public appviews: the
//! `appview:<url>` snapshot source and the appview steps of the hydration
//! chain ([`crate::clients::hydration`]).
//!
//! **As a snapshot source** ([`AppviewSource`]): an appview serves a raw
//! record value with its CID only for `app.bsky.feed.post`
//! (`app.bsky.feed.getPosts`) and `app.bsky.graph.starterpack`
//! (`app.bsky.graph.getStarterPack`). A parsed `200` that lists no record for
//! the URI is "does not have the record"; a record about another URI or with
//! another `$type` is discarded whole as a failed read; anything else (a
//! `400` included, whatever its error) is a failed read.
//!
//! **Views** ([`AppviewClient::view`]): the stock read that hydrates a
//! subject: `app.bsky.actor.getProfile` for an account, `getPosts`,
//! `getStarterPack`, `app.bsky.graph.getList` or
//! `app.bsky.feed.getFeedGenerator` for a record. Only a `200` whose view is
//! about the subject asked is used; every other answer (`501`, not found, a
//! blocked or taken-down answer) is [`ViewAnswer::NoAnswer`], and the chain
//! moves on.
//!
//! **The Thread lens** ([`AppviewClient::thread`],
//! [`AppviewClient::author_replies`]): a public post's conversation
//! (`app.bsky.feed.getPostThread`) and an author's replies
//! (`getAuthorFeed` with `filter=posts_with_replies`), display data only,
//! read live when a moderator opens the lens.
//!
//! Those calls are unauthenticated, through the hardened client (https only,
//! no redirects), 2 MiB and 30 s each. Answer bodies are never logged.
//!
//! **A moderator's read passed on** ([`AppviewClient::signed_read`]) is the
//! one signed call: a service token for that AppView's DID and the method,
//! 2 MiB and 10 s. One refused because of who asks may be asked again
//! without the token ([`AppviewClient::unsigned_read`]).

use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde_json::Value;
use url::Url;

use super::http::{Answer, HttpClient, Limits};
use super::pds::xrpc_error_name;
use crate::auth::outbound::ServiceSigner;
use crate::model::snapshot::chain::{AppviewAnswer, AppviewSource};
use crate::telemetry::Redacted;

/// One appview call's limits.
pub const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
    max_bytes: 2 * 1024 * 1024,
};

/// One [`AppviewClient::signed_read`]'s limits.
pub const SIGNED_LIMITS: Limits = Limits {
    timeout: Duration::from_secs(10),
    max_bytes: 2 * 1024 * 1024,
};

/// `app.bsky.feed.getPosts`.
pub const GET_POSTS: &str = "app.bsky.feed.getPosts";
/// `app.bsky.graph.getStarterPack`.
pub const GET_STARTER_PACK: &str = "app.bsky.graph.getStarterPack";
/// `app.bsky.graph.getList`.
pub const GET_LIST: &str = "app.bsky.graph.getList";
/// `app.bsky.feed.getFeedGenerator`.
pub const GET_FEED_GENERATOR: &str = "app.bsky.feed.getFeedGenerator";
/// `app.bsky.actor.getProfile`.
pub const GET_PROFILE: &str = "app.bsky.actor.getProfile";
/// `app.bsky.graph.getFollowers`.
pub const GET_FOLLOWERS: &str = "app.bsky.graph.getFollowers";
/// `app.bsky.graph.getFollows`.
pub const GET_FOLLOWS: &str = "app.bsky.graph.getFollows";
/// `app.bsky.feed.getLikes`.
pub const GET_LIKES: &str = "app.bsky.feed.getLikes";
/// `app.bsky.feed.getAuthorFeed` (the account `lang:` tag, and the Thread
/// lens's author replies).
pub const GET_AUTHOR_FEED: &str = "app.bsky.feed.getAuthorFeed";
/// `app.bsky.feed.getPostThread` (the Thread lens).
pub const GET_POST_THREAD: &str = "app.bsky.feed.getPostThread";
/// `app.bsky.feed.searchPosts` (the post search screen).
pub const SEARCH_POSTS: &str = "app.bsky.feed.searchPosts";
/// `app.bsky.actor.searchActors` (a moderation service's repo search).
pub const SEARCH_ACTORS: &str = "app.bsky.actor.searchActors";
/// The posts above the asked one a thread read asks for.
pub const THREAD_PARENT_HEIGHT: u8 = 6;
/// The reply levels below it a thread read asks for.
pub const THREAD_DEPTH: u8 = 2;
/// The posts of one author-feed page the Thread lens asks for.
pub const AUTHOR_REPLIES_PAGE: u8 = 30;
/// The most posts one thread answer gives (the rest are dropped).
pub const THREAD_MAX: usize = 80;

/// A public appview client. Cheap to clone.
#[derive(Debug, Clone)]
pub struct AppviewClient {
    http: HttpClient,
    signer: Option<ServiceSigner>,
}

/// A view answer.
#[derive(Debug, Clone, PartialEq)]
pub enum ViewAnswer {
    /// The view, about the subject asked (never logged).
    View(Redacted<Value>),
    /// Anything else: the chain moves on. The reason names the answer
    /// class, never its content.
    NoAnswer(String),
}

fn collection_of(uri: &str) -> Option<String> {
    proto_blue::syntax::AtUri::new(uri)
        .ok()?
        .collection()
        .map(str::to_owned)
}

/// The item for `uri` in a `getPosts` / `getStarterPack` / `getList` /
/// `getFeedGenerator` answer: `None` when the answer lists no item for it.
fn locate<'a>(nsid: &str, body: &'a Value, uri: &str) -> Result<Option<&'a Value>, &'static str> {
    let one = |key: &str| -> Result<Option<&'a Value>, &'static str> {
        let item = body.get(key).ok_or("the answer does not parse")?;
        match item.get("uri").and_then(Value::as_str) {
            Some(u) if u == uri => Ok(Some(item)),
            Some(_) => Err("the answer is about another record"),
            None => Err("the answer does not parse"),
        }
    };
    match nsid {
        GET_POSTS => {
            let posts = body
                .get("posts")
                .and_then(Value::as_array)
                .ok_or("the answer does not parse")?;
            // One URI was asked: any other item is an answer about another
            // record, discarded whole.
            if posts
                .iter()
                .any(|p| p.get("uri").and_then(Value::as_str) != Some(uri))
            {
                return Err("the answer is about another record");
            }
            Ok(posts.first())
        }
        GET_STARTER_PACK => one("starterPack"),
        GET_LIST => one("list"),
        GET_FEED_GENERATOR => one("view"),
        _ => Err("no appview read for this collection"),
    }
}

/// The view read and its parameter for a record collection.
pub fn view_method(collection: &str) -> Option<(&'static str, &'static str)> {
    match collection {
        "app.bsky.feed.post" => Some((GET_POSTS, "uris")),
        "app.bsky.graph.starterpack" => Some((GET_STARTER_PACK, "starterPack")),
        "app.bsky.graph.list" => Some((GET_LIST, "list")),
        "app.bsky.feed.generator" => Some((GET_FEED_GENERATOR, "feed")),
        _ => None,
    }
}

fn json_200(answer: &Answer) -> Result<Value, String> {
    if answer.status != 200 {
        return Err(match xrpc_error_name(answer) {
            Some(e) => format!("status {} {e}", answer.status),
            None => format!("status {}", answer.status),
        });
    }
    serde_json::from_slice(&answer.body).map_err(|_| "the answer is not JSON".to_owned())
}

/// Parse a raw-record answer (`getPosts`, `getStarterPack`) for `uri` of
/// `collection`.
pub fn parse_record(nsid: &str, collection: &str, uri: &str, answer: &Answer) -> AppviewAnswer {
    let body = match json_200(answer) {
        Ok(b) => b,
        Err(e) => return AppviewAnswer::Failed(e),
    };
    let item = match locate(nsid, &body, uri) {
        Ok(Some(i)) => i,
        Ok(None) => return AppviewAnswer::NotFound,
        Err(e) => return AppviewAnswer::Failed(e.to_owned()),
    };
    let (Some(cid), Some(record)) = (item.get("cid").and_then(Value::as_str), item.get("record"))
    else {
        return AppviewAnswer::Failed("the answer does not parse".to_owned());
    };
    if record.get("$type").and_then(Value::as_str) != Some(collection) {
        return AppviewAnswer::Failed("the answer is about another record".to_owned());
    }
    AppviewAnswer::Version {
        cid: cid.to_owned(),
        value: Redacted(record.clone()),
    }
}

/// Parse a `getAuthorFeed` answer: each item's
/// `post.record.langs` (its string entries; none when absent), reposts of
/// other accounts' posts included. `None` for anything but a parsed `200`
/// with a `feed` array.
pub fn parse_author_feed(answer: &Answer) -> Option<Vec<Vec<String>>> {
    let body = json_200(answer).ok()?;
    let feed = body.get("feed")?.as_array()?;
    Some(
        feed.iter()
            .map(|item| {
                item.pointer("/post/record/langs")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .collect(),
    )
}

/// One post of a thread or of an author's replies, as an appview gave it:
/// display data only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreadItem {
    /// The post's URI.
    pub uri: String,
    /// Its author's DID, or empty when the appview did not say.
    pub author: String,
    /// Its text.
    pub text: String,
    /// Its `createdAt`, or empty.
    pub created_at: String,
    /// The post it replies to, or `None`.
    pub parent: Option<String>,
    /// Where it sits: below 0 above the asked post (-1 its parent), 0 the
    /// asked post, above 0 a reply's level.
    pub depth: i32,
    /// Shown in its place: `"not found"` or `"blocked"`, or empty.
    pub gone: &'static str,
}

/// One page of an author's replies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorPage {
    /// The replies, as the feed lists them (newest first).
    pub posts: Vec<ThreadItem>,
    /// The next page's cursor.
    pub cursor: Option<String>,
}

/// A post view's item at `depth` (`None` when it is not one).
fn post_item(post: &Value, depth: i32) -> Option<ThreadItem> {
    let uri = post.get("uri").and_then(Value::as_str)?;
    let record = post.get("record");
    let s = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_owned();
    Some(ThreadItem {
        uri: uri.to_owned(),
        author: s(post.pointer("/author/did")),
        text: s(record.and_then(|r| r.get("text"))),
        created_at: s(record.and_then(|r| r.get("createdAt"))),
        parent: record
            .and_then(|r| r.pointer("/reply/parent/uri"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        depth,
        gone: "",
    })
}

/// A thread node (a `threadViewPost`, a `notFoundPost` or a `blockedPost`)
/// at `depth`.
fn node_item(node: &Value, depth: i32) -> Option<ThreadItem> {
    if let Some(post) = node.get("post") {
        return post_item(post, depth);
    }
    let uri = node.get("uri").and_then(Value::as_str)?;
    let gone = if node.get("blocked").and_then(Value::as_bool) == Some(true) {
        "blocked"
    } else {
        "not found"
    };
    Some(ThreadItem {
        uri: uri.to_owned(),
        author: node
            .pointer("/author/did")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        depth,
        gone,
        ..ThreadItem::default()
    })
}

/// The replies under `node`, depth first, at `depth` and below.
fn replies_of(node: &Value, depth: i32, out: &mut Vec<ThreadItem>) {
    let Some(replies) = node.get("replies").and_then(Value::as_array) else {
        return;
    };
    for r in replies {
        if out.len() >= THREAD_MAX {
            return;
        }
        if let Some(item) = node_item(r, depth) {
            out.push(item);
            replies_of(r, depth + 1, out);
        }
    }
}

/// Parse a `getPostThread` answer for `uri`: the posts above it, oldest
/// first, then the post, then its replies depth first. `None` for anything
/// but a parsed `200` whose thread is about `uri`.
pub fn parse_thread(uri: &str, answer: &Answer) -> Option<Vec<ThreadItem>> {
    let body = json_200(answer).ok()?;
    let thread = body.get("thread")?;
    if thread.pointer("/post/uri").and_then(Value::as_str) != Some(uri) {
        return None;
    }
    let mut above = Vec::new();
    let mut depth = -1;
    let mut next = thread.get("parent");
    while let Some(p) = next {
        if above.len() >= usize::from(THREAD_PARENT_HEIGHT) {
            break;
        }
        let Some(item) = node_item(p, depth) else {
            break;
        };
        above.push(item);
        depth -= 1;
        next = p.get("parent");
    }
    above.reverse();
    above.push(post_item(thread.get("post")?, 0)?);
    replies_of(thread, 1, &mut above);
    Some(above)
}

/// Parse a `getAuthorFeed` page of `did` for the Thread lens: its own
/// replies only (no repost, no post that replies to nothing, no other
/// author's post). `None` for anything but a parsed `200` with a `feed`
/// array.
pub fn parse_author_replies(did: &str, answer: &Answer) -> Option<AuthorPage> {
    let body = json_200(answer).ok()?;
    let feed = body.get("feed")?.as_array()?;
    let posts = feed
        .iter()
        .filter(|item| item.get("reason").is_none())
        .filter_map(|item| post_item(item.get("post")?, 1))
        .filter(|p| p.author == did && p.parent.is_some())
        .collect();
    Some(AuthorPage {
        posts,
        cursor: body
            .get("cursor")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .map(str::to_owned),
    })
}

/// Parse a view answer for `subject` (a DID for `getProfile`, else a URI).
pub fn parse_view(nsid: &str, subject: &str, answer: &Answer) -> ViewAnswer {
    let body = match json_200(answer) {
        Ok(b) => b,
        Err(e) => return ViewAnswer::NoAnswer(e),
    };
    if nsid == GET_PROFILE {
        return if body.get("did").and_then(Value::as_str) == Some(subject) {
            ViewAnswer::View(Redacted(body))
        } else {
            ViewAnswer::NoAnswer("the answer is about another account".to_owned())
        };
    }
    match locate(nsid, &body, subject) {
        Ok(Some(item)) => ViewAnswer::View(Redacted(item.clone())),
        Ok(None) => ViewAnswer::NoAnswer("not found".to_owned()),
        Err(e) => ViewAnswer::NoAnswer(e.to_owned()),
    }
}

impl AppviewClient {
    /// A client over the hardened HTTP client.
    pub fn new(http: HttpClient) -> Self {
        Self { http, signer: None }
    }

    /// This client, signing its [`Self::signed_read`]s with `signer`.
    #[must_use]
    pub fn signing_as(mut self, signer: ServiceSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    async fn call(
        &self,
        host: &Url,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Result<Answer, String> {
        self.get(host, nsid, params, HeaderMap::new(), LIMITS).await
    }

    async fn get(
        &self,
        host: &Url,
        nsid: &str,
        params: &[(&str, &str)],
        headers: HeaderMap,
        limits: Limits,
    ) -> Result<Answer, String> {
        let mut url = host
            .join(&format!("/xrpc/{nsid}"))
            .map_err(|_| "the appview URL is not usable".to_owned())?;
        url.query_pairs_mut().extend_pairs(params);
        self.http
            .get(&url, headers, limits)
            .await
            .map_err(|e| e.to_string())
    }

    /// The read `nsid` with `params` at `host`, whose DID is `did`, with a
    /// service token for that DID and method, and `labelers` as
    /// `atproto-accept-labelers` when given: the raw answer.
    ///
    /// # Errors
    ///
    /// The call failed, or this client has no signer
    /// ([`Self::signing_as`]): the reason as fixed text.
    pub async fn signed_read(
        &self,
        host: &Url,
        did: &str,
        nsid: &str,
        params: &[(&str, &str)],
        labelers: Option<&HeaderValue>,
    ) -> Result<Answer, String> {
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| "no signing key for the appview".to_owned())?;
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&signer.bearer(did, nsid))
                .map_err(|_| "the token is not a header value".to_owned())?,
        );
        if let Some(l) = labelers {
            headers.insert("atproto-accept-labelers", l.clone());
        }
        self.get(host, nsid, params, headers, SIGNED_LIMITS).await
    }

    /// The read `nsid` with `params` at `host` with no token, under the
    /// limits of [`Self::signed_read`]: the raw answer.
    ///
    /// # Errors
    ///
    /// The call failed: the reason as fixed text.
    pub async fn unsigned_read(
        &self,
        host: &Url,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Result<Answer, String> {
        self.get(host, nsid, params, HeaderMap::new(), SIGNED_LIMITS)
            .await
    }

    /// `app.bsky.actor.searchActors` at `host` with the caller's `params`
    /// (`q`, `term`, `limit`, `cursor`): the actors' DIDs in order and the
    /// next cursor.
    ///
    /// # Errors
    ///
    /// The call failed, answered other than `200`, or did not parse: the
    /// reason as fixed text.
    pub async fn search_actors(
        &self,
        host: &Url,
        params: &[(&str, &str)],
    ) -> Result<(Vec<String>, Option<String>), String> {
        #[derive(serde::Deserialize)]
        struct Actor {
            did: String,
        }
        #[derive(serde::Deserialize)]
        struct Body {
            actors: Vec<Actor>,
            #[serde(default)]
            cursor: Option<String>,
        }
        let a = self.call(host, SEARCH_ACTORS, params).await?;
        if a.status != 200 {
            return Err(format!("the appview answered {}", a.status));
        }
        let b: Body = serde_json::from_slice(&a.body)
            .map_err(|_| "the appview's answer does not parse".to_owned())?;
        Ok((b.actors.into_iter().map(|a| a.did).collect(), b.cursor))
    }

    /// The view of `subject` at `host`: a profile for a DID, else the
    /// record collection's view read.
    pub async fn view(&self, host: &Url, subject: &str) -> ViewAnswer {
        let (nsid, param) = if subject.starts_with("did:") {
            (GET_PROFILE, "actor")
        } else {
            match collection_of(subject).as_deref().and_then(view_method) {
                Some(m) => m,
                None => return ViewAnswer::NoAnswer("no appview read for this collection".into()),
            }
        };
        match self.call(host, nsid, &[(param, subject)]).await {
            Ok(a) => parse_view(nsid, subject, &a),
            Err(e) => ViewAnswer::NoAnswer(e),
        }
    }

    /// The thread around the post `uri` at `host` (`getPostThread`,
    /// [`THREAD_PARENT_HEIGHT`] above and [`THREAD_DEPTH`] below,
    /// [`parse_thread`]), or `None` when it did not answer.
    pub async fn thread(&self, host: &Url, uri: &str) -> Option<Vec<ThreadItem>> {
        let height = THREAD_PARENT_HEIGHT.to_string();
        let depth = THREAD_DEPTH.to_string();
        let params = [
            ("uri", uri),
            ("parentHeight", height.as_str()),
            ("depth", depth.as_str()),
        ];
        match self.call(host, GET_POST_THREAD, &params).await {
            Ok(a) => {
                let t = parse_thread(uri, &a);
                if t.is_none() {
                    tracing::debug!(
                        event = "post_thread_no_answer",
                        status = a.status,
                        host = host.as_str()
                    );
                }
                t
            }
            Err(e) => {
                tracing::debug!(event = "post_thread_no_answer", error = %e, host = host.as_str());
                None
            }
        }
    }

    /// One page of `did`'s replies at `host` (`getAuthorFeed` with
    /// `filter=posts_with_replies`, replies kept, [`parse_author_replies`]),
    /// from `cursor`; `None` when it did not answer.
    pub async fn author_replies(
        &self,
        host: &Url,
        did: &str,
        cursor: Option<&str>,
    ) -> Option<AuthorPage> {
        let limit = AUTHOR_REPLIES_PAGE.to_string();
        let mut params = vec![
            ("actor", did),
            ("filter", "posts_with_replies"),
            ("limit", limit.as_str()),
        ];
        if let Some(c) = cursor {
            params.push(("cursor", c));
        }
        match self.call(host, GET_AUTHOR_FEED, &params).await {
            Ok(a) => {
                let page = parse_author_replies(did, &a);
                if page.is_none() {
                    tracing::debug!(
                        event = "author_replies_no_answer",
                        status = a.status,
                        host = host.as_str()
                    );
                }
                page
            }
            Err(e) => {
                tracing::debug!(event = "author_replies_no_answer", error = %e, host = host.as_str());
                None
            }
        }
    }
}

impl AppviewSource for AppviewClient {
    async fn get_record(&self, host: &Url, uri: &str) -> AppviewAnswer {
        let Some(collection) = collection_of(uri) else {
            return AppviewAnswer::Failed("not a record URI".to_owned());
        };
        let (nsid, param) = match collection.as_str() {
            "app.bsky.feed.post" => (GET_POSTS, "uris"),
            "app.bsky.graph.starterpack" => (GET_STARTER_PACK, "starterPack"),
            _ => {
                return AppviewAnswer::Failed(
                    "an appview serves no raw record for this collection".to_owned(),
                );
            }
        };
        match self.call(host, nsid, &[(param, uri)]).await {
            Ok(a) => parse_record(nsid, &collection, uri, &a),
            Err(e) => AppviewAnswer::Failed(e),
        }
    }

    async fn author_feed_langs(&self, host: &Url, did: &str) -> Option<Vec<Vec<String>>> {
        match self.call(host, GET_AUTHOR_FEED, &[("actor", did)]).await {
            Ok(a) => {
                let feed = parse_author_feed(&a);
                if feed.is_none() {
                    tracing::debug!(
                        event = "author_feed_no_answer",
                        status = a.status,
                        host = host.as_str()
                    );
                }
                feed
            }
            Err(e) => {
                tracing::debug!(event = "author_feed_no_answer", error = %e, host = host.as_str());
                None
            }
        }
    }

    async fn post_thread(&self, host: &Url, uri: &str) -> Option<Vec<ThreadItem>> {
        self.thread(host, uri).await
    }

    async fn author_reply_feed(
        &self,
        host: &Url,
        did: &str,
        cursor: Option<&str>,
    ) -> Option<AuthorPage> {
        self.author_replies(host, did, cursor).await
    }
}

#[cfg(test)]
mod tests {
    use reqwest::header::HeaderMap;
    use serde_json::json;

    use super::*;
    use crate::clients::http::FetchPolicy;
    use crate::testing::{Reply, StubServer};

    const POST: &str = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3kp";
    const PACK: &str = "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.graph.starterpack/3ks";
    const CID: &str = "bafyreic2r5sxsrvookhn3tduwrsrzc7ymhq2e3mulvm45lurw5k7iwtkey";

    fn answer(status: u16, body: &Value) -> Answer {
        Answer {
            status,
            headers: HeaderMap::new(),
            body: serde_json::to_vec(body).unwrap(),
        }
    }

    fn post_view(uri: &str, ty: &str) -> Value {
        json!({"uri": uri, "cid": CID, "author": {"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa"},
               "record": {"$type": ty, "text": "hi", "createdAt": "2026-11-01T00:00:00Z"}})
    }

    #[test]
    fn raw_record_answer_classes() {
        let found = parse_record(
            GET_POSTS,
            "app.bsky.feed.post",
            POST,
            &answer(
                200,
                &json!({"posts": [post_view(POST, "app.bsky.feed.post")]}),
            ),
        );
        let AppviewAnswer::Version { cid, value } = found else {
            panic!("a version");
        };
        assert_eq!(cid, CID);
        assert_eq!(value.0["$type"], "app.bsky.feed.post");

        // A parsed 200 with no record for the URI: does not have it.
        assert_eq!(
            parse_record(
                GET_POSTS,
                "app.bsky.feed.post",
                POST,
                &answer(200, &json!({"posts": []}))
            ),
            AppviewAnswer::NotFound
        );
        let failed = [
            // Another URI: an answer about another record, discarded whole.
            (
                GET_POSTS,
                "app.bsky.feed.post",
                POST,
                answer(
                    200,
                    &json!({"posts": [post_view("at://did:plc:bzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1", "app.bsky.feed.post")]}),
                ),
            ),
            // Another $type for the asked URI: discarded whole.
            (
                GET_POSTS,
                "app.bsky.feed.post",
                POST,
                answer(
                    200,
                    &json!({"posts": [post_view(POST, "app.bsky.feed.like")]}),
                ),
            ),
            // A starter pack about another URI.
            (
                GET_STARTER_PACK,
                "app.bsky.graph.starterpack",
                PACK,
                answer(
                    200,
                    &json!({"starterPack": post_view("at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.graph.starterpack/x", "app.bsky.graph.starterpack")}),
                ),
            ),
            // A 400 NotFound is not a parsed 200: a failed read.
            (
                GET_STARTER_PACK,
                "app.bsky.graph.starterpack",
                PACK,
                answer(400, &json!({"error": "NotFound"})),
            ),
            (
                GET_POSTS,
                "app.bsky.feed.post",
                POST,
                answer(501, &json!({"error": "MethodNotImplemented"})),
            ),
            (
                GET_POSTS,
                "app.bsky.feed.post",
                POST,
                answer(200, &json!({"feed": []})),
            ),
        ];
        for (i, (nsid, coll, uri, a)) in failed.iter().enumerate() {
            assert!(
                matches!(parse_record(nsid, coll, uri, a), AppviewAnswer::Failed(_)),
                "case {i}"
            );
        }
        let ok = parse_record(
            GET_STARTER_PACK,
            "app.bsky.graph.starterpack",
            PACK,
            &answer(
                200,
                &json!({"starterPack": post_view(PACK, "app.bsky.graph.starterpack")}),
            ),
        );
        assert!(matches!(ok, AppviewAnswer::Version { .. }));
    }

    #[tokio::test]
    async fn get_record_calls_the_collection_read_and_skips_others() {
        let stub = StubServer::start().await;
        stub.script(
            "GET",
            &format!("/xrpc/{GET_POSTS}"),
            [Reply::json(
                200,
                &json!({"posts": [post_view(POST, "app.bsky.feed.post")]}),
            )],
        );
        let client = AppviewClient::new(HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }));
        let host = Url::parse(&stub.url()).unwrap();
        assert!(matches!(
            client.get_record(&host, POST).await,
            AppviewAnswer::Version { .. }
        ));
        let calls = stub.requests_to(&format!("/xrpc/{GET_POSTS}"));
        assert_eq!(calls[0].query_param("uris").as_deref(), Some(POST));
        assert!(
            !calls[0].headers.contains_key("authorization"),
            "unauthenticated"
        );
        assert!(matches!(
            client
                .get_record(
                    &host,
                    "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.graph.list/3kl"
                )
                .await,
            AppviewAnswer::Failed(_)
        ));
        assert_eq!(stub.requests().len(), 1, "no call for a list");
    }

    /// One unauthenticated `getAuthorFeed` call with `actor` alone
    /// (Ozone's default first page); each item's post `langs`, a repost's
    /// included; a `501` or a body without `feed` is no answer.
    #[tokio::test]
    async fn the_author_feed() {
        let stub = StubServer::start().await;
        let path = format!("/xrpc/{GET_AUTHOR_FEED}");
        stub.script(
            "GET",
            &path,
            [
                Reply::json(
                    200,
                    &json!({"feed": [
                        {"post": {"record": {"langs": ["en-US", "ja"]}}},
                        {"post": {"record": {"text": "no langs"}},
                         "reason": {"$type": "app.bsky.feed.defs#reasonRepost"}},
                        {"post": {"record": {"langs": ["pt"]}}}
                    ]}),
                ),
                Reply::json(501, &json!({"error": "MethodNotImplemented"})),
                Reply::json(200, &json!({"posts": []})),
            ],
        );
        let client = AppviewClient::new(HttpClient::with_policy(FetchPolicy {
            allow_http: true,
            allow_private: true,
        }));
        let host = Url::parse(&stub.url()).unwrap();
        let feed = client
            .author_feed_langs(&host, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap();
        assert_eq!(
            feed,
            vec![
                vec!["en-US".to_owned(), "ja".to_owned()],
                Vec::new(),
                vec!["pt".to_owned()]
            ]
        );
        let calls = stub.requests_to(&path);
        assert_eq!(
            calls[0].query_param("actor").as_deref(),
            Some("did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(calls[0].query_param("limit"), None, "the default page");
        assert!(!calls[0].headers.contains_key("authorization"));
        assert_eq!(
            client
                .author_feed_langs(&host, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
                .await,
            None
        );
        assert_eq!(
            client
                .author_feed_langs(&host, "did:plc:azaaaaaaaaaaaaaaaaaaaaaa")
                .await,
            None
        );
    }

    #[test]
    fn view_answers() {
        let profile = json!({"did": "did:plc:azaaaaaaaaaaaaaaaaaaaaaa", "handle": "a.example",
                             "avatar": "https://cdn.example/img/avatar/plain/did:plc:azaaaaaaaaaaaaaaaaaaaaaa/bafkrei@jpeg"});
        assert!(matches!(
            parse_view(
                GET_PROFILE,
                "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                &answer(200, &profile)
            ),
            ViewAnswer::View(_)
        ));
        for (status, body) in [
            (200, json!({"did": "did:plc:otherzaaaaaaaaaaaaaaaaaa"})),
            (400, json!({"error": "AccountTakedown"})),
            (
                400,
                json!({"error": "InvalidRequest", "message": "Profile not found"}),
            ),
            (501, json!({"error": "MethodNotImplemented"})),
        ] {
            assert!(
                matches!(
                    parse_view(
                        GET_PROFILE,
                        "did:plc:azaaaaaaaaaaaaaaaaaaaaaa",
                        &answer(status, &body)
                    ),
                    ViewAnswer::NoAnswer(_)
                ),
                "{status}"
            );
        }
        // getPosts drops a taken-down or blocked post: not found.
        assert!(matches!(
            parse_view(GET_POSTS, POST, &answer(200, &json!({"posts": []}))),
            ViewAnswer::NoAnswer(_)
        ));
        assert!(matches!(
            parse_view(
                GET_LIST,
                "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.graph.list/3kl",
                &answer(
                    200,
                    &json!({"list": {"uri": "at://did:plc:azaaaaaaaaaaaaaaaaaaaaaa/app.bsky.graph.list/3kl"}, "items": []})
                )
            ),
            ViewAnswer::View(_)
        ));
    }
}
