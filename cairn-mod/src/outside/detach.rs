//! Requests that change something run to their end.
//!
//! The server drops a request's future when its client leaves. Work with
//! more than one step (a write at a PDS and then its row, an OAuth refresh
//! and then keeping the new token, creating a labeler's account and then
//! recording it) would then stop between two of them. So every request that
//! may change something runs in a task of its own on the [`Stop`]'s tracker:
//! a client that leaves no longer cancels it, and a server stop waits for it.

use axum::Router;
use axum::extract::Request;
use axum::http::Method;
use axum::middleware::{Next, from_fn};
use axum::response::IntoResponse;
use tracing::Instrument as _;

use super::Stop;
use crate::error::XrpcError;

/// Whether a request may change something: any method but the reading ones,
/// and the OAuth callbacks, which are `GET` and exchange a code.
fn changes(method: &Method, path: &str) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        || (path.starts_with("/ui/oauth/") && path.ends_with("callback"))
}

/// `app` with each such request in its own tracked task.
pub fn layer(app: Router, stop: Stop) -> Router {
    app.layer(from_fn(move |req: Request, next: Next| {
        let stop = stop.clone();
        async move {
            if !changes(req.method(), req.uri().path()) {
                return next.run(req).await;
            }
            match stop.spawn(next.run(req).in_current_span()).await {
                Ok(r) => r,
                Err(_) => XrpcError::internal().into_response(),
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::routing::get;

    use super::*;

    /// A client that leaves cancels a read, never a write or a callback.
    #[tokio::test]
    async fn a_client_that_leaves_does_not_cut_a_change_short() {
        let done = Arc::new(AtomicUsize::new(0));
        let stop = Stop::new("test");
        let slow = {
            let done = done.clone();
            move || {
                let done = done.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    done.fetch_add(1, Ordering::SeqCst);
                }
            }
        };
        let app = layer(
            Router::new()
                .route("/x", get(slow.clone()).post(slow.clone()))
                .route("/ui/oauth/callback", get(slow)),
            stop.clone(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::new();
        let leave = |r: reqwest::RequestBuilder| async move {
            assert!(r.timeout(Duration::from_millis(200)).send().await.is_err());
        };
        leave(http.get(format!("{base}/x"))).await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(done.load(Ordering::SeqCst), 0, "a read is dropped");
        leave(http.post(format!("{base}/x"))).await;
        leave(http.get(format!("{base}/ui/oauth/callback"))).await;
        stop.begin();
        assert!(stop.drain(Duration::from_secs(10)).await);
        assert_eq!(done.load(Ordering::SeqCst), 2);
    }
}
