mod api;
mod context;
mod controllers;
mod metrics;
mod modules;
mod research;
mod tools;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => run().await,
        Some("crds") => {
            for crd in api::crds() {
                print!("---\n{}", serde_saphyr::to_string(&crd)?);
            }
            Ok(())
        }
        Some("plan") => plan(&args[1..]).await,
        _ => bail!("usage: remediator <run | crds | plan --image REF --repo DIR [--prefix k8s/] [--patched-prefix PREFIX]>"),
    }
}

async fn run() -> Result<()> {
    let settings = context::Settings::from_env();
    let client = kube::Client::try_default().await?;
    let metrics = Arc::new(metrics::Metrics::new());
    let port = settings.metrics_port;
    let ctx = Arc::new(context::Context::new(client, settings, metrics.clone()));
    ctx.prepare().await;
    tokio::select! {
        result = metrics::serve(metrics, port) => result,
        result = controllers::run(ctx) => result,
        _ = shutdown() => Ok(()),
    }
}

async fn shutdown() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = terminate => {},
    }
}

async fn plan(args: &[String]) -> Result<()> {
    let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
    let reference = option("--image").context("--image is required")?;
    let root = PathBuf::from(option("--repo").context("--repo is required")?);
    let prefix = option("--prefix").unwrap_or_else(|| "k8s/".into());
    let patched_prefix = option("--patched-prefix").unwrap_or_default();
    let settings = context::Settings::from_env();
    let image = tools::image::ImageRef::parse(&reference).context("invalid image reference")?;
    let files = tools::repo::from_directory(&root, &prefix)?;
    let database = tools::scan::Database { binary: settings.grype.clone(), cache: settings.grype_cache.clone(), timeout: Duration::from_secs(1800) };
    if let Err(error) = database.update().await {
        eprintln!("the vulnerability database could not be updated: {error:#}");
    }
    let engine = tools::engine::Engine {
        registry: tools::registry::Registry::new(),
        scanner: tools::scan::Scanner { binary: settings.grype.clone(), timeout: Duration::from_secs(900), scratch: settings.workdir.join("scans") },
        patching: !patched_prefix.is_empty(),
        patched_prefix,
    };
    let Some(evaluation) = engine.evaluate(&files, &image, &[]).await? else {
        println!("unmanaged {reference}");
        return Ok(());
    };
    let baseline = &evaluation.baseline;
    println!(
        "current   {} serious={} os_fixable={}",
        tools::engine::Engine::reference(&evaluation.current),
        baseline.serious().len(),
        baseline.serious_os_fixable()
    );
    for occurrence in &evaluation.occurrences {
        println!("location  {}", occurrence.path);
    }
    for candidate in &evaluation.candidates {
        println!(
            "candidate {}@{} serious={} os_fixable={}",
            candidate.tag,
            candidate.digest,
            candidate.report.serious().len(),
            candidate.report.serious_os_fixable()
        );
    }
    println!("decision  {:?}", evaluation.decision);
    Ok(())
}
