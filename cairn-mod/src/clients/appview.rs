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
//! Calls are unauthenticated, through the hardened client (https only, no
//! redirects), 2 MiB and 30 s each. Answer bodies are never logged.

use std::time::Duration;

use serde_json::Value;
use url::Url;

use super::http::{Answer, HttpClient, Limits};
use super::pds::xrpc_error_name;
use crate::model::snapshot::chain::{AppviewAnswer, AppviewSource};
use crate::telemetry::Redacted;

/// One appview call's limits.
pub const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(30),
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
/// `app.bsky.feed.getAuthorFeed` (the account `lang:` tag).
pub const GET_AUTHOR_FEED: &str = "app.bsky.feed.getAuthorFeed";

/// A public appview client. Cheap to clone.
#[derive(Debug, Clone)]
pub struct AppviewClient {
    http: HttpClient,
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
        Self { http }
    }

    async fn call(
        &self,
        host: &Url,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Result<Answer, String> {
        let mut url = host
            .join(&format!("/xrpc/{nsid}"))
            .map_err(|_| "the appview URL is not usable".to_owned())?;
        url.query_pairs_mut().extend_pairs(params);
        self.http
            .get(&url, reqwest::header::HeaderMap::new(), LIMITS)
            .await
            .map_err(|e| e.to_string())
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
    const CID: &str = "bafyreicnt42y6vo6pfpvyro234ac4o6ijug6adwwrh7awflgrqlt4zibxq";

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
