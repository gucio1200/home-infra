use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;
use tracing::{debug, warn};

use super::image_bump::{disabled, running_images};
use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, ChartRef, Decision, Location, RemediationOption, ValueChange};
use crate::tools::engine;
use crate::tools::image::ImageRef;
use crate::tools::plan;
use crate::tools::registry::Registry;
use crate::tools::render;
use crate::tools::repo::Files;
use crate::tools::scan::Report;
use crate::tools::version::{self, Jump};

pub struct ChartBump;

#[async_trait]
impl ActionModule for ChartBump {
    fn kind(&self) -> ActionKind {
        ActionKind::ChartBump
    }

    async fn options(&self, input: &Input<'_>) -> Result<Vec<RemediationOption>> {
        if disabled(input.policy, self.kind()) {
            return Ok(Vec::new());
        }
        let Some(site) = chart_site(input.locations, &input.snapshot.files) else {
            return Ok(Vec::new());
        };
        let Some(current) = running_images(input.target, input.findings, None).into_iter().next() else {
            return Ok(Vec::new());
        };
        let baseline = input.ctx.scan(input.policy, &engine::reference(&current)).await?;
        let available = chart_versions(&site.chart).await?;
        let mut candidates = Vec::new();
        for version in version::candidates(&site.chart.version, &available) {
            if input.rejected.contains(&chart_id(&version)) {
                continue;
            }
            let Some(images) = rendered_images(&site, &version, &current).await else {
                continue;
            };
            let Some(scanned) = scan_all(input, images).await else {
                continue;
            };
            candidates.extend(assess(&baseline, &site.chart.version, &version, scanned));
        }
        Ok(chart_options(&site, &current, candidates))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, _decision: Option<&Decision>) -> Result<Rendered> {
        let version = option.chart_version.as_deref().context("the option names no chart version")?;
        let change = option.changes.first().context("the option carries no chart change")?;
        let chart = input
            .locations
            .iter()
            .filter_map(|location| location.chart.as_ref())
            .find(|chart| chart.source_path.as_deref() == Some(change.file.as_str()))
            .with_context(|| format!("no researched chart is pinned in {}", change.file))?;
        let short = option.base.as_ref().and_then(|base| ImageRef::parse(&base.name)).map_or_else(|| chart.name.clone(), |image| image.short());
        let (title, body) = chart_text(chart, version, &short);
        Ok(Rendered { title, body, changes: option.changes.clone(), ..Rendered::default() })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VersionSource {
    file: String,
    document: String,
    key: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Release {
    name: String,
    namespace: String,
    values: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChartSite {
    chart: ChartRef,
    source: VersionSource,
    release: Release,
}

#[derive(Clone, Debug)]
struct ChartCandidate {
    version: String,
    jump: Jump,
    image: ImageRef,
    report: Arc<Report>,
}

#[derive(Deserialize)]
struct Index {
    #[serde(default)]
    entries: BTreeMap<String, Vec<IndexEntry>>,
}

#[derive(Deserialize)]
struct IndexEntry {
    #[serde(default)]
    version: Value,
}

fn chart_id(version: &str) -> String {
    format!("chart:{version}")
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn documents(files: &Files, path: &str) -> Vec<Value> {
    files.get(path).and_then(|text| serde_saphyr::from_multiple(text).ok()).unwrap_or_default()
}

fn chart_site(locations: &[Location], files: &Files) -> Option<ChartSite> {
    locations.iter().find_map(|location| {
        let chart = location.chart.clone()?;
        let source = version_source(files, &chart)?;
        let release = release_of(files, location)?;
        Some(ChartSite { chart, source, release })
    })
}

fn version_source(files: &Files, chart: &ChartRef) -> Option<VersionSource> {
    let file = chart.source_path.as_ref()?;
    let wanted = Some(chart.version.as_str());
    documents(files, file).iter().find_map(|document| {
        let name = scalar(&document["metadata"]["name"])?;
        let spec = &document["spec"];
        let (kind, key) = match scalar(&document["kind"])?.as_str() {
            "OCIRepository"
                if scalar(&spec["ref"]["tag"]).as_deref() == wanted
                    && scalar(&spec["url"]).is_some_and(|url| url.trim_end_matches('/').ends_with(&format!("/{}", chart.name))) =>
            {
                ("OCIRepository", "spec.ref.tag")
            }
            "HelmRelease"
                if scalar(&spec["chart"]["spec"]["version"]).as_deref() == wanted
                    && scalar(&spec["chart"]["spec"]["chart"]).as_deref() == Some(chart.name.as_str()) =>
            {
                ("HelmRelease", "spec.chart.spec.version")
            }
            _ => return None,
        };
        Some(VersionSource { file: file.clone(), document: format!("{kind}/{name}"), key })
    })
}

fn release_of(files: &Files, location: &Location) -> Option<Release> {
    let owner = location.owner.as_ref();
    if owner.is_some_and(|owner| owner.kind != "HelmRelease") {
        return None;
    }
    let documents = documents(files, &location.path);
    let document = documents.iter().find(|document| {
        scalar(&document["kind"]).as_deref() == Some("HelmRelease")
            && owner.is_none_or(|owner| scalar(&document["metadata"]["name"]).as_deref() == Some(owner.name.as_str()))
    })?;
    let spec = &document["spec"];
    let resource = scalar(&document["metadata"]["name"])?;
    let name = match (scalar(&spec["releaseName"]), scalar(&spec["targetNamespace"])) {
        (Some(release), _) => release,
        (None, Some(target)) => format!("{target}-{resource}"),
        (None, None) => resource,
    };
    let namespace = scalar(&spec["targetNamespace"])
        .or_else(|| scalar(&document["metadata"]["namespace"]))
        .or_else(|| owner.and_then(|owner| owner.namespace.clone()))
        .unwrap_or_else(|| "default".into());
    let values = match &spec["values"] {
        Value::Null => "{}\n".to_string(),
        values => serde_saphyr::to_string(values).ok()?,
    };
    Some(Release { name, namespace, values })
}

fn oci_path(repository: &str, name: &str) -> String {
    let path = repository.trim_start_matches("oci://").trim_end_matches('/');
    if path.ends_with(&format!("/{name}")) { path.to_string() } else { format!("{path}/{name}") }
}

async fn chart_versions(chart: &ChartRef) -> Result<Vec<String>> {
    if chart.repository.starts_with("oci://") {
        let path = oci_path(&chart.repository, &chart.name);
        let image = ImageRef::parse(&path).with_context(|| format!("{path} is not a valid OCI chart reference"))?;
        return Registry::new().tags(&image).await;
    }
    let url = format!("{}/index.yaml", chart.repository.trim_end_matches('/'));
    let client = reqwest::Client::builder().timeout(Duration::from_secs(120)).build().context("build an HTTP client")?;
    let response = client.get(&url).send().await.and_then(reqwest::Response::error_for_status).with_context(|| format!("fetch {url}"))?;
    let text = response.text().await.with_context(|| format!("read {url}"))?;
    index_versions(&text, &chart.name).with_context(|| format!("read the chart index {url}"))
}

fn index_versions(text: &str, name: &str) -> Result<Vec<String>> {
    let mut budget = serde_saphyr::Budget::default();
    budget.max_events = 50_000_000;
    budget.max_nodes = 20_000_000;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);
    let index: Index = serde_saphyr::from_str_with_options(text, options).map_err(|error| anyhow!("{error}"))?;
    Ok(index.entries.get(name).into_iter().flatten().filter_map(|entry| scalar(&entry.version)).collect())
}

fn unchanged(image: &ImageRef, current: &ImageRef) -> bool {
    image.tag == current.tag && image.digest.as_ref().is_none_or(|digest| current.digest.as_ref() == Some(digest))
}

fn matching_images(references: &[String], current: &ImageRef) -> Vec<ImageRef> {
    let mut images: Vec<ImageRef> =
        references.iter().filter_map(|reference| ImageRef::parse(reference)).filter(|image| image.name() == current.name()).collect();
    images.sort_by_key(ToString::to_string);
    images.dedup();
    images
}

async fn rendered_images(site: &ChartSite, version: &str, current: &ImageRef) -> Option<Vec<ImageRef>> {
    let chart = ChartRef { version: version.to_string(), ..site.chart.clone() };
    let manifests = match render::helm_template(&chart, &site.release.values, &site.release.name, &site.release.namespace).await {
        Ok(manifests) => manifests,
        Err(error) => {
            debug!(chart = %chart.name, version, error = %format!("{error:#}"), "chart version could not be rendered");
            return None;
        }
    };
    let images = matching_images(&render::images(&manifests), current);
    (!images.is_empty() && !images.iter().any(|image| unchanged(image, current))).then_some(images)
}

async fn scan_all(input: &Input<'_>, images: Vec<ImageRef>) -> Option<Vec<(ImageRef, Arc<Report>)>> {
    let mut scanned = Vec::new();
    for image in images {
        match input.ctx.scan(input.policy, &engine::reference(&image)).await {
            Ok(report) => scanned.push((image, report)),
            Err(error) => {
                warn!(image = %image, error = %format!("{error:#}"), "skipping a chart version whose image could not be scanned");
                return None;
            }
        }
    }
    Some(scanned)
}

fn assess(baseline: &Report, chart_version: &str, version: &str, scanned: Vec<(ImageRef, Arc<Report>)>) -> Option<ChartCandidate> {
    if scanned.is_empty() || !scanned.iter().all(|(_, report)| plan::acceptable(baseline, report, false)) {
        return None;
    }
    let (image, report) = scanned.into_iter().max_by_key(|(_, report)| report.serious().len())?;
    Some(ChartCandidate { version: version.to_string(), jump: version::jump(chart_version, version), image, report })
}

fn chart_options(site: &ChartSite, current: &ImageRef, mut candidates: Vec<ChartCandidate>) -> Vec<RemediationOption> {
    plan::sort_by_preference(&mut candidates, |candidate| (candidate.report.as_ref(), candidate.jump, candidate.version.as_str()));
    candidates
        .into_iter()
        .enumerate()
        .map(|(position, candidate)| RemediationOption {
            id: chart_id(&candidate.version),
            action: ActionKind::ChartBump,
            base: Some(engine::image_target(current)),
            target: Some(engine::image_target(&candidate.image)),
            requires_analyst: candidate.jump == Jump::Major,
            chart_version: Some(candidate.version.clone()),
            changes: vec![ValueChange {
                file: site.source.file.clone(),
                document: Some(site.source.document.clone()),
                key: site.source.key.to_string(),
                value: candidate.version.clone(),
                reason: String::new(),
            }],
            scan: Some(candidate.report.summary()),
            notes: vec![format!("chart {}", candidate.jump.describe()), format!("renders {}", candidate.image)],
            rank: plan::rank(ActionKind::ChartBump, position),
        })
        .collect()
}

fn chart_text(chart: &ChartRef, version: &str, short: &str) -> (String, String) {
    let title = format!("Update {} chart to {version}", chart.name);
    let body = format!(
        "Issue:\n- {short} from the {} {} chart has a newer upstream build with fixes\n\nSolution:\n- Move the {} chart from {} to {version}",
        chart.name, chart.version, chart.name, chart.version
    );
    (title, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{LocationForm, ObjectRef};
    use crate::modules::actions::image_bump::tests::{NEW, OLD, assert_public, files};
    use crate::tools::plan::tests::report;

    const OCI_REPOSITORY: &str = "---\n# yaml-language-server: $schema=https://example.invalid/ocirepository_v1.json\napiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata:\n  name: prowlarr\nspec:\n  interval: 15m\n  ref:\n    tag: 5.3.0\n  url: oci://ghcr.io/bjw-s-labs/helm/app-template\n";
    const OCI_RELEASE: &str = "---\napiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: &app prowlarr\nspec:\n  chartRef:\n    kind: OCIRepository\n    name: *app\n  values:\n    controllers:\n      prowlarr:\n        containers:\n          app:\n            env:\n              TZ: Europe/Warsaw\n";
    const HTTP_RELEASE: &str = "---\napiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: emqx\nspec:\n  url: https://repos.emqx.io/charts\n---\napiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: emqx-operator\nspec:\n  targetNamespace: database\n  chart:\n    spec:\n      chart: emqx-operator\n      version: 2.2.29\n      sourceRef:\n        kind: HelmRepository\n        name: emqx\n";

    fn location(path: &str, owner: &str, chart: ChartRef) -> Location {
        Location {
            platform: "flux".into(),
            form: LocationForm::ChartDefault,
            path: path.into(),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("downloads".into()), name: owner.into() }),
            values_path: Some("image".into()),
            chart: Some(chart),
        }
    }

    fn app_template() -> ChartRef {
        ChartRef {
            name: "app-template".into(),
            version: "5.3.0".into(),
            repository: "oci://ghcr.io/bjw-s-labs/helm/app-template".into(),
            source_path: Some("k8s/apps/downloads/prowlarr/app/ocirepository.yaml".into()),
        }
    }

    fn repo() -> Files {
        files(&[
            ("k8s/apps/downloads/prowlarr/app/ocirepository.yaml", OCI_REPOSITORY),
            ("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", OCI_RELEASE),
            ("k8s/apps/database/emqx/operator/helmrelease.yaml", HTTP_RELEASE),
        ])
    }

    fn image(text: &str) -> ImageRef {
        ImageRef::parse(text).unwrap()
    }

    #[test]
    fn oci_chart_version_lives_in_the_ocirepository() {
        let site = chart_site(&[location("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", "prowlarr", app_template())], &repo()).unwrap();
        assert_eq!(
            site.source,
            VersionSource { file: "k8s/apps/downloads/prowlarr/app/ocirepository.yaml".into(), document: "OCIRepository/prowlarr".into(), key: "spec.ref.tag" }
        );
        assert_eq!(site.release.name, "prowlarr");
        assert_eq!(site.release.namespace, "downloads");
        assert!(site.release.values.contains("TZ: Europe/Warsaw"));
    }

    #[test]
    fn helm_repository_chart_version_lives_in_the_helm_release() {
        let chart = ChartRef {
            name: "emqx-operator".into(),
            version: "2.2.29".into(),
            repository: "https://repos.emqx.io/charts".into(),
            source_path: Some("k8s/apps/database/emqx/operator/helmrelease.yaml".into()),
        };
        let site = chart_site(&[location("k8s/apps/database/emqx/operator/helmrelease.yaml", "emqx-operator", chart)], &repo()).unwrap();
        assert_eq!(site.source.document, "HelmRelease/emqx-operator");
        assert_eq!(site.source.key, "spec.chart.spec.version");
        assert_eq!(site.release.name, "database-emqx-operator");
        assert_eq!(site.release.namespace, "database");
        assert_eq!(site.release.values, "{}\n");
    }

    #[test]
    fn charts_pinned_elsewhere_are_skipped() {
        let moved = ChartRef { version: "5.2.0".into(), ..app_template() };
        assert!(chart_site(&[location("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", "prowlarr", moved)], &repo()).is_none());
        let mut argo = location("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", "prowlarr", app_template());
        argo.owner = Some(ObjectRef { kind: "Application".into(), ..argo.owner.clone().unwrap() });
        assert!(chart_site(&[argo], &repo()).is_none());
    }

    #[test]
    fn chart_versions_come_from_oci_paths_or_the_index() {
        assert_eq!(oci_path("oci://ghcr.io/bjw-s-labs/helm/app-template", "app-template"), "ghcr.io/bjw-s-labs/helm/app-template");
        assert_eq!(oci_path("oci://ghcr.io/home-operations/charts-mirror/", "external-dns"), "ghcr.io/home-operations/charts-mirror/external-dns");
        let index = "apiVersion: v1\nentries:\n  emqx-operator:\n    - name: emqx-operator\n      version: 2.2.30\n      urls: [https://repos.emqx.io/charts/emqx-operator-2.2.30.tgz]\n    - name: emqx-operator\n      version: 2.2.29\n  emqx:\n    - version: 5.8.0\ngenerated: \"2026-12-01T00:00:00Z\"\n";
        assert_eq!(index_versions(index, "emqx-operator").unwrap(), vec!["2.2.30", "2.2.29"]);
        assert!(index_versions(index, "missing").unwrap().is_empty());
        assert!(index_versions("entries: [", "emqx").is_err());
    }

    #[test]
    fn rendered_images_must_change_and_improve() {
        let current = image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}"));
        let references = vec![
            "ghcr.io/home-operations/prowlarr:3.2.0.5840".to_string(),
            "ghcr.io/home-operations/prowlarr:3.2.0.5840".to_string(),
            "docker.io/library/busybox:1.37".to_string(),
        ];
        assert_eq!(matching_images(&references, &current), vec![image("ghcr.io/home-operations/prowlarr:3.2.0.5840")]);
        assert!(unchanged(&image("ghcr.io/home-operations/prowlarr:3.1.0.5799"), &current));
        assert!(!unchanged(&image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{NEW}")), &current));
        let baseline = report(&[("A", "apk", true), ("B", "go-module", true)]);
        let better = vec![(image("ghcr.io/home-operations/prowlarr:3.2.0.5840"), Arc::new(report(&[("B", "go-module", true)])))];
        let candidate = assess(&baseline, "5.3.0", "5.4.0", better).unwrap();
        assert_eq!(candidate.jump, Jump::Minor);
        let worse = vec![(image("ghcr.io/home-operations/prowlarr:3.2.0.5840"), Arc::new(report(&[("Z", "apk", true)])))];
        assert!(assess(&baseline, "5.3.0", "5.4.0", worse).is_none());
        assert!(assess(&baseline, "5.3.0", "5.4.0", Vec::new()).is_none());
    }

    #[test]
    fn chart_options_change_the_version_source() {
        let site = chart_site(&[location("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", "prowlarr", app_template())], &repo()).unwrap();
        let current = image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}"));
        let candidate = |version: &str, jump: Jump, findings: Report| ChartCandidate {
            version: version.into(),
            jump,
            image: image("ghcr.io/home-operations/prowlarr:3.2.0.5840"),
            report: Arc::new(findings),
        };
        let options = chart_options(
            &site,
            &current,
            vec![candidate("6.0.0", Jump::Major, report(&[])), candidate("5.3.1", Jump::Patch, report(&[("B", "go-module", true)])), candidate("5.4.0", Jump::Minor, report(&[]))],
        );
        let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
        assert_eq!(ids, vec!["chart:5.4.0", "chart:6.0.0", "chart:5.3.1"]);
        assert_eq!(options.iter().map(|option| option.requires_analyst).collect::<Vec<_>>(), vec![false, true, false]);
        assert_eq!(options[0].rank, plan::rank(ActionKind::ChartBump, 0));
        assert_eq!(
            options[0].changes,
            vec![ValueChange {
                file: "k8s/apps/downloads/prowlarr/app/ocirepository.yaml".into(),
                document: Some("OCIRepository/prowlarr".into()),
                key: "spec.ref.tag".into(),
                value: "5.4.0".into(),
                reason: String::new(),
            }]
        );
        assert_eq!(options[0].chart_version.as_deref(), Some("5.4.0"));
        assert_eq!(options[0].notes[0], "chart minor update");
    }

    #[test]
    fn pull_request_text_is_public() {
        let (title, body) = chart_text(&app_template(), "5.4.0", "prowlarr");
        assert_eq!(title, "Update app-template chart to 5.4.0");
        assert_eq!(
            body,
            "Issue:\n- prowlarr from the app-template 5.3.0 chart has a newer upstream build with fixes\n\nSolution:\n- Move the app-template chart from 5.3.0 to 5.4.0"
        );
        assert_public(&title);
        assert_public(&body);
    }
}
