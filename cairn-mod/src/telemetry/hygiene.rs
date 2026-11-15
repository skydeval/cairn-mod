//! Log hygiene helpers.

use std::fmt;

/// Remove the URL from an HTTP client error before it is kept, logged or
/// wrapped. A fetch URL can name a CID known only from decode output,
/// and `reqwest::Error`'s `Display` prints its URL.
pub fn scrub(err: reqwest::Error) -> reqwest::Error {
    err.without_url()
}

/// A fixed description of an HTTP client error's class, for log lines that
/// must not print the error at all.
pub fn describe(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timeout"
    } else if err.is_connect() {
        "connect failed"
    } else if err.is_redirect() {
        "redirect refused"
    } else if err.is_status() {
        "error status"
    } else if err.is_body() {
        "body read failed"
    } else if err.is_decode() {
        "answer did not parse"
    } else if err.is_builder() {
        "request could not be built"
    } else if err.is_request() {
        "request failed"
    } else {
        "failed"
    }
}

/// A value that must never be printed: its `Debug` and `Display` both write
/// `<redacted>`. Use it for record values, payloads and anything else that
/// sits in a struct a log line might `Debug`-format.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Redacted<T>(pub T);

impl<T> Redacted<T> {
    /// The wrapped value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARKER: &str = "bafkreimarkermarkermarker";

    /// A real client error whose URL names a marker CID: a connection to a
    /// port nothing listens on.
    async fn client_error() -> reqwest::Error {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        reqwest::Client::new()
            .get(format!(
                "http://127.0.0.1:{port}/xrpc/com.atproto.sync.getBlob?did=did:plc:xzaaaaaaaaaaaaaaaaaaaaaa&cid={MARKER}"
            ))
            .send()
            .await
            .expect_err("nothing listens")
    }

    #[tokio::test]
    async fn scrub_strips_the_url() {
        let err = client_error().await;
        // The mechanism this guards against: the raw error prints its URL.
        assert!(format!("{err}").contains(MARKER), "precondition: {err}");
        assert!(format!("{err:?}").contains(MARKER));

        let scrubbed = scrub(err);
        assert!(scrubbed.url().is_none());
        assert!(!format!("{scrubbed}").contains(MARKER), "{scrubbed}");
        assert!(!format!("{scrubbed:?}").contains(MARKER), "{scrubbed:?}");
    }

    #[tokio::test]
    async fn crate_error_from_client_error_is_scrubbed() {
        let err = crate::error::Error::from(client_error().await);
        assert!(!err.to_string().contains(MARKER), "{err}");
        assert!(!format!("{err:?}").contains(MARKER), "{err:?}");
    }

    #[tokio::test]
    async fn describe_is_fixed_text() {
        let err = client_error().await;
        assert_eq!(describe(&err), "connect failed");
    }

    #[test]
    fn redacted_never_prints_its_value() {
        let r = Redacted(format!("text {MARKER}"));
        assert_eq!(format!("{r}"), "<redacted>");
        assert_eq!(format!("{r:?}"), "<redacted>");
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Row {
            uri: &'static str,
            value: Redacted<String>,
        }
        let row = Row {
            uri: "at://did:plc:xzaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/1",
            value: Redacted(MARKER.to_owned()),
        };
        assert!(!format!("{row:?}").contains(MARKER));
    }
}
