use std::sync::Arc;

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct PhaseLabel {
    pub phase: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FindingLabels {
    pub source: String,
    pub kind: String,
    pub severity: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReconcileLabels {
    pub controller: String,
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TransitionLabels {
    pub phase: String,
    pub action: String,
}

pub struct Metrics {
    registry: Registry,
    pub remediations: Family<PhaseLabel, Gauge>,
    pub findings: Family<FindingLabels, Gauge>,
    pub open_pull_requests: Gauge,
    pub reconciles: Family<ReconcileLabels, Counter>,
    pub transitions: Family<TransitionLabels, Counter>,
}

impl Metrics {
    pub fn new() -> Metrics {
        let mut registry = Registry::with_prefix("remediator");
        let remediations = Family::<PhaseLabel, Gauge>::default();
        let findings = Family::<FindingLabels, Gauge>::default();
        let open_pull_requests = Gauge::default();
        let reconciles = Family::<ReconcileLabels, Counter>::default();
        let transitions = Family::<TransitionLabels, Counter>::default();
        registry.register("remediations", "Remediations by phase", remediations.clone());
        registry.register("findings", "Findings by source, type and severity", findings.clone());
        registry.register("open_pull_requests", "Pull requests opened by the operator and still open", open_pull_requests.clone());
        registry.register("reconciles", "Reconciliations by controller and result", reconciles.clone());
        registry.register("transitions", "Remediation phase changes by phase and action", transitions.clone());
        Metrics { registry, remediations, findings, open_pull_requests, reconciles, transitions }
    }

    pub fn reconciled(&self, controller: &str, ok: bool) {
        let result = if ok { "success" } else { "error" };
        self.reconciles.get_or_create(&ReconcileLabels { controller: controller.into(), result: result.into() }).inc();
    }

    pub fn render(&self) -> String {
        let mut text = String::new();
        if encode(&mut text, &self.registry).is_err() {
            text.clear();
        }
        text
    }
}

pub async fn serve(metrics: Arc<Metrics>, port: u16) -> anyhow::Result<()> {
    let app = Router::new().route("/healthz", get(|| async { "ok" })).route(
        "/metrics",
        get(move || {
            let metrics = metrics.clone();
            async move { ([(CONTENT_TYPE, "application/openmetrics-text; version=1.0.0; charset=utf-8")], metrics.render()) }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
