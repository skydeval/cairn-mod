//! The Prometheus registry and `/metrics`.
//!
//! Metrics are recorded with the `metrics` crate's macros (`counter!`,
//! `gauge!`, `histogram!`) and rendered in the Prometheus text format. Metric
//! names start with `cairn_`; label values are cairn's own words (modes,
//! kinds, target DIDs), never a record value or decode output.

use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle, PrometheusRecorder};

/// The process's metrics registry: a handle that renders everything recorded.
#[derive(Clone)]
pub struct Metrics {
    handle: PrometheusHandle,
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Metrics").finish_non_exhaustive()
    }
}

/// The content type of the Prometheus text exposition format.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4";

impl Metrics {
    /// Install the process-wide recorder. Call once, at startup.
    ///
    /// # Errors
    ///
    /// Fails if a global recorder is already installed.
    pub fn install() -> Result<Self, metrics_exporter_prometheus::BuildError> {
        let handle = PrometheusBuilder::new().install_recorder()?;
        Ok(Self { handle })
    }

    /// A recorder that is not installed globally, with its registry. Record
    /// into it with [`metrics::with_local_recorder`]; used by tests.
    pub fn unregistered() -> (PrometheusRecorder, Self) {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        (recorder, Self { handle })
    }

    /// Everything recorded so far, in the Prometheus text format.
    pub fn render(&self) -> String {
        self.handle.render()
    }

    /// A router serving `GET /metrics`.
    pub fn router(&self) -> Router {
        let this = self.clone();
        Router::new().route(
            "/metrics",
            get(move || {
                let body = this.render();
                async move { ([(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response() }
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_registered_metric_is_served_on_metrics() {
        let (recorder, metrics) = Metrics::unregistered();
        metrics::with_local_recorder(&recorder, || {
            metrics::counter!("cairn_test_events_total", "kind" => "probe").increment(3);
            metrics::gauge!("cairn_test_gauge").set(1.0);
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            axum::serve(listener, metrics.router())
                .await
                .expect("serve")
        });

        let resp = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .expect("scrape");
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-type"], CONTENT_TYPE);
        let body = resp.text().await.expect("body");
        assert!(
            body.contains("cairn_test_events_total{kind=\"probe\"} 3"),
            "{body}"
        );
        assert!(body.contains("cairn_test_gauge 1"), "{body}");
        server.abort();
    }

    #[tokio::test]
    async fn nothing_recorded_elsewhere_leaks_in() {
        let (_recorder, metrics) = Metrics::unregistered();
        let (other, _) = Metrics::unregistered();
        metrics::with_local_recorder(&other, || {
            metrics::counter!("cairn_other_total").increment(1);
        });
        assert!(!metrics.render().contains("cairn_other_total"));
    }
}
