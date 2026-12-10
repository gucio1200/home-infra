use anyhow::{Context as _, Result};
use async_trait::async_trait;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde_json::Value;
use tracing::warn;

use super::flux::{self, Defaults, Key, Labels, Release, Source, Wanted, text};
use super::{Platform, Rollout};
use crate::api::{ChartRef, Location, ObjectRef, RepositorySpec, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::Snapshot;
use crate::tools::repo::Files;

const PLATFORM: &str = "argocd";
const APPLICATION_API: &str = "argoproj.io/v1alpha1";
const TRACKING_ANNOTATION: &str = "argocd.argoproj.io/tracking-id";
const INSTANCE_LABEL: &str = "app.kubernetes.io/instance";
const FLUX_LABELS: [&str; 2] = ["helm.toolkit.fluxcd.io/name", "kustomize.toolkit.fluxcd.io/name"];
const MESSAGE_LIMIT: usize = 300;

pub struct ArgoCd;

#[async_trait]
impl Platform for ArgoCd {
    fn name(&self) -> &'static str {
        PLATFORM
    }

    async fn detect(&self, ctx: &Context) -> bool {
        let served = match kube::discovery::group(&ctx.client, "argoproj.io").await {
            Ok(group) => group.recommended_kind("Application").is_some(),
            Err(_) => false,
        };
        if !served {
            return false;
        }
        let api: Api<DynamicObject> = Api::all_with(ctx.client.clone(), &applications_resource());
        match api.list_metadata(&ListParams::default().limit(1)).await {
            Ok(list) => !list.items.is_empty(),
            Err(error) => {
                warn!(error = %error, "Argo CD is installed but its applications cannot be listed");
                false
            }
        }
    }

    async fn locate(&self, ctx: &Context, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> Result<Vec<Location>> {
        let applications = list_applications(ctx).await?;
        if applications.is_empty() {
            return Ok(Vec::new());
        }
        let repository = ctx.policy().await?.spec.repository;
        let image = flux::target_image(target);
        let mut defaults = Defaults::new();
        let mut locations = Vec::new();
        for workload in flux::unique(workloads) {
            let Some(meta) = flux::workload_meta(ctx, workload).await? else {
                continue;
            };
            let labels = meta.labels.unwrap_or_default();
            let annotations = meta.annotations.unwrap_or_default();
            for application in managing(&applications, &labels, &annotations) {
                for deployment in deployments(application, &snapshot.files, &repository) {
                    let found = match deployment {
                        Deployment::Manifests { owner, directory } => {
                            flux::manifest_locations(PLATFORM, &owner, &snapshot.files, Some(&directory), workload, image.as_ref())
                        }
                        Deployment::Helm(release) => flux::release_locations(&release, workload, &labels, image.as_ref(), &mut defaults).await,
                    };
                    flux::extend_unique(&mut locations, found);
                }
            }
        }
        Ok(locations)
    }

    async fn rollout(&self, ctx: &Context, merged_sha: &str, workloads: &[WorkloadRef]) -> Result<Rollout> {
        let applications = list_applications(ctx).await?;
        let mut managed: Vec<&Value> = Vec::new();
        if !applications.is_empty() {
            for workload in flux::unique(workloads) {
                let Some(meta) = flux::workload_meta(ctx, workload).await? else {
                    continue;
                };
                for application in managing(&applications, &meta.labels.unwrap_or_default(), &meta.annotations.unwrap_or_default()) {
                    if !managed.iter().any(|known| std::ptr::eq(*known, application)) {
                        managed.push(application);
                    }
                }
            }
        }
        if managed.is_empty() {
            return Ok(Rollout::Applied);
        }
        let wanted = Wanted::fetch(ctx, merged_sha).await;
        Ok(flux::combine(managed.into_iter().map(|application| application_state(application, &wanted)).collect()))
    }
}

fn applications_resource() -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("argoproj.io", "v1alpha1", "Application"), "applications")
}

async fn list_applications(ctx: &Context) -> Result<Vec<Value>> {
    let api: Api<DynamicObject> = Api::all_with(ctx.client.clone(), &applications_resource());
    let list = api.list(&ListParams::default()).await.context("could not list Argo CD applications")?;
    list.items.into_iter().map(|item| serde_json::to_value(item).context("could not read an Argo CD application")).collect()
}

fn application_ref(labels: &Labels, annotations: &Labels) -> Option<(Option<String>, String)> {
    if let Some(tracking) = annotations.get(TRACKING_ANNOTATION) {
        let application = tracking.split(':').next().unwrap_or_default().trim();
        if application.is_empty() {
            return None;
        }
        return Some(match application.split_once('_') {
            Some((namespace, name)) => (Some(namespace.to_string()), name.to_string()),
            None => (None, application.to_string()),
        });
    }
    if FLUX_LABELS.iter().any(|label| labels.contains_key(*label)) {
        return None;
    }
    labels.get(INSTANCE_LABEL).filter(|name| !name.is_empty()).map(|name| (None, name.clone()))
}

fn managing<'a>(applications: &'a [Value], labels: &Labels, annotations: &Labels) -> Vec<&'a Value> {
    let Some((namespace, name)) = application_ref(labels, annotations) else {
        return Vec::new();
    };
    applications
        .iter()
        .filter(|application| {
            text(application, "/metadata/name") == Some(name.as_str())
                && namespace.as_deref().is_none_or(|wanted| text(application, "/metadata/namespace") == Some(wanted))
        })
        .collect()
}

fn repository_id(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let parts: Vec<&str> = trimmed.split(['/', ':']).filter(|part| !part.is_empty()).collect();
    let [.., owner, name] = parts.as_slice() else {
        return None;
    };
    Some(format!("{owner}/{name}").to_ascii_lowercase())
}

fn same_repository(url: &str, repository: &RepositorySpec) -> bool {
    url.contains('/') && repository_id(url) == Some(format!("{}/{}", repository.owner, repository.name).to_ascii_lowercase())
}

enum Deployment {
    Manifests { owner: ObjectRef, directory: String },
    Helm(Release),
}

struct Application<'a> {
    owner: ObjectRef,
    definition: Option<String>,
    sources: Vec<&'a Value>,
}

impl Application<'_> {
    fn release_name(&self, source: &Value) -> String {
        text(source, "/helm/releaseName").filter(|name| !name.is_empty()).unwrap_or(&self.owner.name).to_string()
    }

    fn values_file(&self, files: &Files, repository: &RepositorySpec, directory: Option<&str>, entry: &str) -> Option<String> {
        let path = match entry.strip_prefix('$') {
            Some(reference) => {
                let (name, rest) = reference.split_once('/')?;
                let source = self.sources.iter().find(|source| text(source, "/ref") == Some(name))?;
                if !text(source, "/repoURL").is_some_and(|url| same_repository(url, repository)) {
                    return None;
                }
                flux::normalize(rest)?
            }
            None => flux::normalize(&format!("{}/{entry}", directory?))?,
        };
        files.contains_key(&path).then_some(path)
    }

    fn values_sources(&self, files: &Files, repository: &RepositorySpec, source: &Value, directory: Option<&str>) -> Vec<Source> {
        let mut paths = Vec::new();
        if let Some(directory) = directory {
            paths.push(format!("{directory}/values.yaml"));
        }
        let entries = source.pointer("/helm/valueFiles").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
        paths.extend(entries.filter_map(|entry| self.values_file(files, repository, directory, entry)));
        let mut sources: Vec<Source> = Vec::new();
        for path in paths {
            if sources.iter().any(|known| known.path == path) {
                continue;
            }
            let Some(values) = files.get(&path).and_then(|content| serde_saphyr::from_str::<Value>(content).ok()).filter(Value::is_object) else {
                continue;
            };
            sources.push(Source { path, values });
        }
        sources
    }

    fn release(&self, source: &Value, chart: Option<ChartRef>, sources: Vec<Source>, fallback: Option<String>) -> Option<Release> {
        let fallback = sources.last().map(|source| source.path.clone()).or(fallback)?;
        Some(Release { platform: PLATFORM, name: self.release_name(source), owner: self.owner.clone(), chart, sources, overrides: fallback.clone(), fallback })
    }
}

fn chart_repository(url: &str) -> String {
    let url = url.trim().trim_end_matches('/');
    if url.contains("://") { url.to_string() } else { format!("oci://{url}") }
}

fn deployments(object: &Value, files: &Files, repository: &RepositorySpec) -> Vec<Deployment> {
    let name = text(object, "/metadata/name").unwrap_or_default();
    let namespace = text(object, "/metadata/namespace").unwrap_or_default();
    let sources: Vec<&Value> = match object.pointer("/spec/sources").and_then(Value::as_array) {
        Some(sources) if !sources.is_empty() => sources.iter().collect(),
        _ => object.pointer("/spec/source").into_iter().collect(),
    };
    let application = Application {
        owner: Key::new(namespace, name).reference(APPLICATION_API, "Application"),
        definition: flux::find_document(files, None, "Application", name, Some(namespace)).map(|(path, _)| path),
        sources,
    };
    application.sources.iter().filter_map(|source| deployment(&application, source, files, repository)).collect()
}

fn deployment(application: &Application, source: &Value, files: &Files, repository: &RepositorySpec) -> Option<Deployment> {
    if let Some(chart) = text(source, "/chart").filter(|chart| !chart.is_empty()) {
        let reference = ChartRef {
            name: chart.to_string(),
            version: text(source, "/targetRevision").unwrap_or_default().to_string(),
            repository: chart_repository(text(source, "/repoURL")?),
            source_path: application.definition.clone(),
        };
        let sources = application.values_sources(files, repository, source, None);
        return application.release(source, Some(reference), sources, application.definition.clone()).map(Deployment::Helm);
    }
    if !text(source, "/repoURL").is_some_and(|url| same_repository(url, repository)) {
        return None;
    }
    let directory = flux::normalize(text(source, "/path")?)?;
    if !files.contains_key(&format!("{directory}/Chart.yaml")) {
        return Some(Deployment::Manifests { owner: application.owner.clone(), directory });
    }
    let sources = application.values_sources(files, repository, source, Some(&directory));
    application.release(source, None, sources, Some(format!("{directory}/values.yaml"))).map(Deployment::Helm)
}

fn revisions<'a>(object: &'a Value, pointers: &[&str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    for pointer in pointers {
        if let Some(base) = object.pointer(pointer) {
            found.extend(text(base, "/revision"));
            found.extend(base.get("revisions").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str));
        }
    }
    found
}

fn application_state(application: &Value, wanted: &Wanted) -> Rollout {
    let name = format!("Application {}/{}", text(application, "/metadata/namespace").unwrap_or_default(), text(application, "/metadata/name").unwrap_or_default());
    let includes = |found: Vec<&str>| found.into_iter().filter_map(flux::revision_sha).any(|sha| wanted.includes(&sha));
    if let Some(operation) = application.pointer("/status/operationState") {
        let phase = text(operation, "/phase").unwrap_or_default();
        if matches!(phase, "Failed" | "Error") && includes(revisions(operation, &["/operation/sync", "/syncResult"])) {
            let message = text(operation, "/message").unwrap_or(phase);
            return Rollout::Failed(format!("{name} sync failed: {}", flux::clip(message, MESSAGE_LIMIT)));
        }
    }
    if !includes(revisions(application, &["/status/sync"])) {
        return Rollout::Pending(format!("{name} has not picked up {} yet", wanted.merged()));
    }
    let sync = text(application, "/status/sync/status").unwrap_or("Unknown");
    let health = text(application, "/status/health/status").unwrap_or("Unknown");
    match (sync, health) {
        ("Synced", "Healthy") => Rollout::Applied,
        ("Synced", "Degraded") => {
            let message = text(application, "/status/health/message").unwrap_or("the application is unhealthy");
            Rollout::Failed(format!("{name} is Degraded: {}", flux::clip(message, MESSAGE_LIMIT)))
        }
        _ => Rollout::Pending(format!("{name} is {sync} and {health}")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::LocationForm;
    use crate::tools::image::ImageRef;

    const MERGED: &str = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const OLDER: &str = "1111111f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const OURS: &str = "https://github.com/gucio1200/home-infra.git";

    fn repository() -> RepositorySpec {
        RepositorySpec { owner: "gucio1200".into(), name: "home-infra".into(), ..RepositorySpec::default() }
    }

    fn labels(entries: &[(&str, &str)]) -> Labels {
        entries.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    fn application(name: &str, spec: Value, status: Value) -> Value {
        json!({"apiVersion": APPLICATION_API, "kind": "Application", "metadata": {"name": name, "namespace": "argocd"}, "spec": spec, "status": status})
    }

    fn workload(name: &str, container: Option<&str>) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "web".into(), name: name.into(), container: container.map(String::from) }
    }

    #[test]
    fn workloads_name_their_application() {
        let tracking = labels(&[(TRACKING_ANNOTATION, "web:apps/Deployment:web/web")]);
        assert_eq!(application_ref(&Labels::new(), &tracking), Some((None, "web".into())));
        let namespaced = labels(&[(TRACKING_ANNOTATION, "team_web:apps/Deployment:web/web")]);
        assert_eq!(application_ref(&Labels::new(), &namespaced), Some((Some("team".into()), "web".into())));
        assert_eq!(application_ref(&labels(&[(INSTANCE_LABEL, "web")]), &Labels::new()), Some((None, "web".into())));
        let flux_managed = labels(&[(INSTANCE_LABEL, "web"), ("helm.toolkit.fluxcd.io/name", "web")]);
        assert_eq!(application_ref(&flux_managed, &Labels::new()), None);
        assert_eq!(application_ref(&Labels::new(), &Labels::new()), None);
        let applications = [application("web", json!({}), json!({})), application("api", json!({}), json!({}))];
        assert_eq!(managing(&applications, &labels(&[(INSTANCE_LABEL, "web")]), &Labels::new()).len(), 1);
        assert!(managing(&applications, &Labels::new(), &labels(&[(TRACKING_ANNOTATION, "other_web:apps/Deployment:web/web")])).is_empty());
    }

    #[test]
    fn repository_urls_match_the_policy() {
        let ours = repository();
        for url in [OURS, "https://github.com/gucio1200/home-infra", "git@github.com:gucio1200/home-infra.git", "ssh://git@github.com/Gucio1200/home-infra/"] {
            assert!(same_repository(url, &ours), "{url}");
        }
        assert!(!same_repository("https://github.com/someone/home-infra.git", &ours));
        assert!(!same_repository("home-infra", &ours));
        assert_eq!(chart_repository("ghcr.io/bjw-s-labs/helm"), "oci://ghcr.io/bjw-s-labs/helm");
        assert_eq!(chart_repository("https://charts.example.com/"), "https://charts.example.com");
    }

    #[test]
    fn sources_become_manifest_and_helm_deployments() {
        let repo = files(&[
            ("k8s/argo/apps.yaml", "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: web\n  namespace: argocd\n"),
            ("k8s/apps/web/values.yaml", "controllers:\n  web:\n    containers:\n      app:\n        image:\n          repository: ghcr.io/example/web\n          tag: 1.0.0\n"),
            ("k8s/apps/manifests/deployment.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: plain\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: ghcr.io/example/plain:1\n"),
            ("k8s/charts/local/Chart.yaml", "apiVersion: v2\nname: local\nversion: 0.1.0\n"),
            ("k8s/charts/local/values.yaml", "image:\n  repository: ghcr.io/example/local\n"),
            ("k8s/charts/local/values-prod.yaml", "image:\n  tag: 2.0.0\n"),
        ]);
        let multi = application(
            "web",
            json!({"sources": [
                {"repoURL": "ghcr.io/bjw-s-labs/helm", "chart": "app-template", "targetRevision": "5.3.0", "helm": {"valueFiles": ["$values/k8s/apps/web/values.yaml", "$values/missing.yaml"]}},
                {"repoURL": OURS, "targetRevision": "main", "ref": "values"},
                {"repoURL": OURS, "path": "./k8s/apps/manifests"},
                {"repoURL": "https://github.com/someone/else.git", "path": "deploy"}
            ]}),
            json!({}),
        );
        let found = deployments(&multi, &repo, &repository());
        assert_eq!(found.len(), 2);
        let Deployment::Helm(release) = &found[0] else { panic!("expected a Helm deployment") };
        assert_eq!(release.name, "web");
        assert_eq!(release.fallback, "k8s/apps/web/values.yaml");
        assert_eq!(release.sources.len(), 1);
        assert_eq!(
            release.chart,
            Some(ChartRef { name: "app-template".into(), version: "5.3.0".into(), repository: "oci://ghcr.io/bjw-s-labs/helm".into(), source_path: Some("k8s/argo/apps.yaml".into()) })
        );
        assert_eq!(release.owner, Key::new("argocd", "web").reference(APPLICATION_API, "Application"));
        let Deployment::Manifests { directory, .. } = &found[1] else { panic!("expected manifests") };
        assert_eq!(directory, "k8s/apps/manifests");
        let local = application("local", json!({"source": {"repoURL": OURS, "path": "k8s/charts/local", "helm": {"releaseName": "edge", "valueFiles": ["values-prod.yaml"]}}}), json!({}));
        let found = deployments(&local, &repo, &repository());
        let [Deployment::Helm(release)] = found.as_slice() else { panic!("expected one Helm deployment") };
        assert_eq!(release.name, "edge");
        assert_eq!(release.chart, None);
        assert_eq!(release.sources.iter().map(|source| source.path.as_str()).collect::<Vec<_>>(), ["k8s/charts/local/values.yaml", "k8s/charts/local/values-prod.yaml"]);
        assert_eq!(release.fallback, "k8s/charts/local/values-prod.yaml");
        let remote = application("remote", json!({"source": {"repoURL": "https://charts.example.com", "chart": "remote", "targetRevision": "1.0.0"}}), json!({}));
        assert!(deployments(&remote, &repo, &repository()).is_empty());
    }

    #[tokio::test]
    async fn helm_deployments_locate_app_template_containers() {
        let repo = files(&[("k8s/apps/web/values.yaml", "controllers:\n  web:\n    containers:\n      app:\n        image:\n          repository: ghcr.io/example/web\n")]);
        let multi = application(
            "web",
            json!({"sources": [
                {"repoURL": "ghcr.io/bjw-s-labs/helm", "chart": "app-template", "targetRevision": "5.3.0", "helm": {"valueFiles": ["$values/k8s/apps/web/values.yaml"]}},
                {"repoURL": OURS, "ref": "values"}
            ]}),
            json!({}),
        );
        let mut found = deployments(&multi, &repo, &repository());
        assert_eq!(found.len(), 1);
        let Some(Deployment::Helm(release)) = found.pop() else { panic!("expected one Helm deployment") };
        let image = ImageRef::parse("ghcr.io/example/web").unwrap();
        let found = flux::release_locations(&release, &workload("web", None), &Labels::new(), Some(&image), &mut Defaults::new()).await;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].platform, PLATFORM);
        assert_eq!(found[0].form, LocationForm::HelmValues);
        assert_eq!(found[0].path, "k8s/apps/web/values.yaml");
        assert_eq!(found[0].values_path.as_deref(), Some("controllers.web.containers.app"));
    }

    fn status(revision: &str, sync: &str, health: &str) -> Value {
        json!({"sync": {"status": sync, "revision": revision}, "health": {"status": health, "message": "Deployment web exceeded its progress deadline"}})
    }

    #[test]
    fn applications_report_the_merged_revision() {
        let wanted = Wanted::new(MERGED, None);
        let state = |status: Value| application_state(&application("web", json!({}), status), &wanted);
        assert_eq!(state(status(MERGED, "Synced", "Healthy")), Rollout::Applied);
        assert_eq!(state(status(OLDER, "Synced", "Healthy")), Rollout::Pending("Application argocd/web has not picked up 4c4a620 yet".into()));
        assert_eq!(state(status(MERGED, "OutOfSync", "Healthy")), Rollout::Pending("Application argocd/web is OutOfSync and Healthy".into()));
        assert_eq!(state(status(MERGED, "Synced", "Progressing")), Rollout::Pending("Application argocd/web is Synced and Progressing".into()));
        assert_eq!(
            state(status(MERGED, "Synced", "Degraded")),
            Rollout::Failed("Application argocd/web is Degraded: Deployment web exceeded its progress deadline".into())
        );
        let multi = json!({"sync": {"status": "Synced", "revisions": ["5.3.0", MERGED]}, "health": {"status": "Healthy"}});
        assert_eq!(state(multi), Rollout::Applied);
        let mut failed = status(MERGED, "OutOfSync", "Healthy");
        failed["operationState"] = json!({"phase": "Failed", "message": "one or more objects failed to apply", "operation": {"sync": {"revision": MERGED}}});
        assert_eq!(state(failed), Rollout::Failed("Application argocd/web sync failed: one or more objects failed to apply".into()));
        let mut old_failure = status(MERGED, "Synced", "Healthy");
        old_failure["operationState"] = json!({"phase": "Error", "message": "old", "syncResult": {"revision": OLDER}});
        assert_eq!(state(old_failure), Rollout::Applied);
        let head = Wanted::new(OLDER, Some(MERGED));
        assert_eq!(application_state(&application("web", json!({}), status(MERGED, "Synced", "Healthy")), &head), Rollout::Applied);
    }
}
