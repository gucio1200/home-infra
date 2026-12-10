use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use chrono::{DateTime, FixedOffset};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind};
use kube::core::GroupVersion;
use serde_json::Value;
use tracing::warn;

use super::{Platform, Rollout};
use crate::api::{ChartRef, Location, LocationForm, ObjectRef, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::Snapshot;
use crate::tools::image::ImageRef;
use crate::tools::render;
use crate::tools::repo::Files;
use crate::tools::yamledit;

const PLATFORM: &str = "flux";
const KUSTOMIZE_LABELS: (&str, &str) = ("kustomize.toolkit.fluxcd.io/name", "kustomize.toolkit.fluxcd.io/namespace");
const HELM_LABELS: (&str, &str) = ("helm.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/namespace");
const CONTROLLER_LABEL: &str = "app.kubernetes.io/controller";
const CHART_LABEL: &str = "helm.sh/chart";
const APP_TEMPLATE: &str = "app-template";
const HELM_RELEASE_API: &str = "helm.toolkit.fluxcd.io/v2";
const KUSTOMIZATION_API: &str = "kustomize.toolkit.fluxcd.io/v1";
const ORIGIN_REVISION: &str = "/status/artifact/metadata/org.opencontainers.image.revision";
const KUSTOMIZATION_FILES: [&str; 2] = ["kustomization.yaml", "kustomization.yml"];
const WAITING_REASONS: [&str; 3] = ["Progressing", "ProgressingWithRetry", "DependencyNotReady"];
const MESSAGE_LIMIT: usize = 300;
const NAME_LIMIT: usize = 63;

pub type Labels = BTreeMap<String, String>;
pub type Defaults = HashMap<ChartRef, Option<Value>>;

pub struct Flux;

#[async_trait]
impl Platform for Flux {
    fn name(&self) -> &'static str {
        PLATFORM
    }

    async fn detect(&self, ctx: &Context) -> bool {
        kube::discovery::group(&ctx.client, "kustomize.toolkit.fluxcd.io").await.is_ok()
    }

    async fn locate(&self, ctx: &Context, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> Result<Vec<Location>> {
        let image = target_image(target);
        let mut defaults = Defaults::new();
        let mut locations = Vec::new();
        for workload in unique(workloads) {
            let Some(meta) = workload_meta(ctx, workload).await? else {
                continue;
            };
            let labels = meta.labels.unwrap_or_default();
            let found = if let Some(release) = owner_key(&labels, HELM_LABELS) {
                helm_locations(ctx, snapshot, &release, workload, &labels, image.as_ref(), &mut defaults).await?
            } else if let Some(kustomization) = owner_key(&labels, KUSTOMIZE_LABELS) {
                let directory = kustomization_directory(ctx, &kustomization).await?;
                let owner = kustomization.reference(KUSTOMIZATION_API, "Kustomization");
                manifest_locations(PLATFORM, &owner, &snapshot.files, directory.as_deref(), workload, image.as_ref())
            } else {
                Vec::new()
            };
            extend_unique(&mut locations, found);
        }
        Ok(locations)
    }

    async fn rollout(&self, ctx: &Context, merged_sha: &str, workloads: &[WorkloadRef]) -> Result<Rollout> {
        let owners = owners(ctx, workloads).await?;
        if owners.kustomizations.is_empty() && owners.releases.is_empty() {
            return Ok(Rollout::Applied);
        }
        let wanted = Wanted::fetch(ctx, merged_sha).await;
        let mut applied = Vec::new();
        for key in &owners.kustomizations {
            applied.push(kustomization_rollout(ctx, key, &wanted).await?);
        }
        let applied = combine(applied);
        if applied != Rollout::Applied {
            return Ok(applied);
        }
        let mut upgraded = Vec::new();
        for key in &owners.releases {
            upgraded.push(helm_release_rollout(ctx, key).await?);
        }
        Ok(combine(upgraded))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub namespace: String,
    pub name: String,
}

impl Key {
    pub fn new(namespace: &str, name: &str) -> Key {
        Key { namespace: namespace.into(), name: name.into() }
    }

    pub fn reference(&self, api_version: &str, kind: &str) -> ObjectRef {
        ObjectRef { api_version: api_version.into(), kind: kind.into(), namespace: Some(self.namespace.clone()), name: self.name.clone() }
    }
}

fn owner_key(labels: &Labels, (name, namespace): (&str, &str)) -> Option<Key> {
    Some(Key::new(labels.get(namespace)?, labels.get(name)?))
}

pub fn target_image(target: &Target) -> Option<ImageRef> {
    target.image.as_ref().and_then(|image| ImageRef::parse(&image.name))
}

pub fn unique(workloads: &[WorkloadRef]) -> Vec<&WorkloadRef> {
    let mut seen = BTreeSet::new();
    workloads.iter().filter(|workload| seen.insert((workload.kind.to_ascii_lowercase(), &workload.namespace, &workload.name, &workload.container))).collect()
}

pub fn extend_unique(locations: &mut Vec<Location>, found: Vec<Location>) {
    for location in found {
        if !locations.contains(&location) {
            locations.push(location);
        }
    }
}

pub fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

fn scalar(value: &Value, pointer: &str) -> Option<String> {
    match value.pointer(pointer)? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

pub fn labels_of(object: &Value) -> Labels {
    object
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
        .map(|labels| labels.iter().filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_string()))).collect())
        .unwrap_or_default()
}

fn resource(group: &str, version: &str, kind: &str, plural: &str) -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, version, kind), plural)
}

fn kustomizations() -> ApiResource {
    resource("kustomize.toolkit.fluxcd.io", "v1", "Kustomization", "kustomizations")
}

fn helm_releases() -> ApiResource {
    resource("helm.toolkit.fluxcd.io", "v2", "HelmRelease", "helmreleases")
}

fn source_resource(kind: &str) -> Option<ApiResource> {
    let plural = match kind {
        "GitRepository" => "gitrepositories",
        "OCIRepository" => "ocirepositories",
        "Bucket" => "buckets",
        "HelmRepository" => "helmrepositories",
        "HelmChart" => "helmcharts",
        "ExternalArtifact" => "externalartifacts",
        "ArtifactGenerator" => return Some(resource("source.extensions.fluxcd.io", "v1beta1", kind, "artifactgenerators")),
        _ => return None,
    };
    Some(resource("source.toolkit.fluxcd.io", "v1", kind, plural))
}

pub async fn workload_meta(ctx: &Context, workload: &WorkloadRef) -> Result<Option<ObjectMeta>> {
    let Some(version) = workload.api_version.parse::<GroupVersion>().ok() else {
        warn!(workload = %workload.name, api_version = %workload.api_version, "workload has no valid apiVersion");
        return Ok(None);
    };
    let resource = ApiResource::from_gvk(&version.with_kind(&workload.kind));
    let api: Api<DynamicObject> = Api::namespaced_with(ctx.client.clone(), &workload.namespace, &resource);
    let found = api
        .get_metadata_opt(&workload.name)
        .await
        .with_context(|| format!("could not read {} {}/{}", workload.kind, workload.namespace, workload.name))?;
    Ok(found.map(|partial| partial.metadata))
}

pub async fn fetch(ctx: &Context, resource: &ApiResource, key: &Key) -> Result<Option<Value>> {
    let api: Api<DynamicObject> = Api::namespaced_with(ctx.client.clone(), &key.namespace, resource);
    let found = api.get_opt(&key.name).await.with_context(|| format!("could not read {} {}/{}", resource.kind, key.namespace, key.name))?;
    found.map(|object| serde_json::to_value(object).with_context(|| format!("could not read {} {}/{}", resource.kind, key.namespace, key.name))).transpose()
}

async fn kustomization_directory(ctx: &Context, key: &Key) -> Result<Option<String>> {
    Ok(fetch(ctx, &kustomizations(), key).await?.and_then(|kustomization| normalize(text(&kustomization, "/spec/path").unwrap_or_default())))
}

pub fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

pub fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn join(directory: &str, relative: &str) -> Option<String> {
    if relative.starts_with('/') {
        return None;
    }
    normalize(&format!("{directory}/{relative}"))
}

pub fn documents(text: &str) -> Vec<Value> {
    serde_saphyr::from_multiple::<Value>(text)
        .unwrap_or_else(|_| yamledit::documents(text).into_iter().filter_map(|document| serde_saphyr::from_str(document).ok()).collect())
        .into_iter()
        .filter(Value::is_object)
        .collect()
}

pub fn find_document(files: &Files, directory: Option<&str>, kind: &str, name: &str, namespace: Option<&str>) -> Option<(String, Value)> {
    let matching = |path: &String, content: &String| -> Vec<(String, Value)> {
        if !content.contains(name) {
            return Vec::new();
        }
        documents(content)
            .into_iter()
            .filter(|document| {
                text(document, "/kind").is_some_and(|found| found.eq_ignore_ascii_case(kind))
                    && text(document, "/metadata/name") == Some(name)
                    && text(document, "/metadata/namespace").is_none_or(|found| namespace.is_none_or(|wanted| found == wanted))
            })
            .map(|document| (path.clone(), document))
            .collect()
    };
    if let Some(directory) = directory {
        let prefix = if directory.is_empty() { String::new() } else { format!("{directory}/") };
        let inside = files.iter().filter(|(path, _)| path.starts_with(&prefix)).flat_map(|(path, content)| matching(path, content)).next();
        if inside.is_some() {
            return inside;
        }
    }
    let mut everywhere = files.iter().flat_map(|(path, content)| matching(path, content));
    let first = everywhere.next()?;
    everywhere.next().is_none().then_some(first)
}

pub fn pointer<S: AsRef<str>>(steps: &[S]) -> String {
    steps.iter().map(|step| format!("/{}", step.as_ref().replace('~', "~0").replace('/', "~1"))).collect()
}

pub fn dotted<S: AsRef<str>>(steps: &[S]) -> String {
    let plain = |step: &str| !step.is_empty() && step.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'));
    steps.iter().map(|step| if plain(step.as_ref()) { step.as_ref().to_string() } else { format!("\"{}\"", step.as_ref()) }).collect::<Vec<_>>().join(".")
}

pub struct Source {
    pub path: String,
    pub values: Value,
}

pub struct Release {
    pub platform: &'static str,
    pub name: String,
    pub owner: ObjectRef,
    pub chart: Option<ChartRef>,
    pub sources: Vec<Source>,
    pub fallback: String,
    pub overrides: String,
}

impl Release {
    fn merged(&self) -> Value {
        let mut merged = Value::Object(serde_json::Map::new());
        for source in &self.sources {
            merge(&mut merged, &source.values);
        }
        merged
    }

    fn defining(&self, pointer: &str) -> Option<&str> {
        self.sources.iter().rev().find(|source| source.values.pointer(pointer).is_some_and(|value| !value.is_null())).map(|source| source.path.as_str())
    }

    fn location(&self, form: LocationForm, path: &str, values_path: Option<String>) -> Location {
        Location { platform: self.platform.into(), form, path: path.into(), owner: Some(self.owner.clone()), values_path, chart: self.chart.clone() }
    }

    fn app_template(&self, labels: &Labels) -> bool {
        self.chart.as_ref().is_some_and(|chart| chart.name == APP_TEMPLATE)
            || labels.get(CHART_LABEL).is_some_and(|chart| chart.starts_with(&format!("{APP_TEMPLATE}-")))
    }
}

fn merge(base: &mut Value, overlay: &Value) {
    if let (Value::Object(target), Value::Object(source)) = (&mut *base, overlay) {
        for (key, value) in source {
            merge(target.entry(key.clone()).or_insert(Value::Null), value);
        }
        return;
    }
    *base = overlay.clone();
}

pub async fn release_locations(release: &Release, workload: &WorkloadRef, labels: &Labels, image: Option<&ImageRef>, defaults: &mut Defaults) -> Vec<Location> {
    if release.app_template(labels) {
        return app_template_locations(release, workload, labels, image);
    }
    let Some(image) = image else {
        return vec![release.location(LocationForm::HelmValues, &release.fallback, None)];
    };
    let configured = configured_locations(release, image);
    if !configured.is_empty() {
        return configured;
    }
    let Some(chart) = &release.chart else {
        return Vec::new();
    };
    if !defaults.contains_key(chart) {
        let loaded = match render::helm_default_values(chart).await {
            Ok(text) => serde_saphyr::from_str::<Value>(&text).ok(),
            Err(error) => {
                warn!(chart = %chart.name, version = %chart.version, error = %format!("{error:#}"), "chart default values are not available");
                None
            }
        };
        defaults.insert(chart.clone(), loaded);
    }
    defaults.get(chart).and_then(Option::as_ref).map(|values| default_locations(release, values, image)).unwrap_or_default()
}

fn configured_locations(release: &Release, image: &ImageRef) -> Vec<Location> {
    release
        .sources
        .iter()
        .rev()
        .map(|source| {
            render::image_paths(&source.values, image)
                .into_iter()
                .map(|path| release.location(LocationForm::HelmValues, &source.path, Some(path.key)))
                .collect::<Vec<_>>()
        })
        .find(|found| !found.is_empty())
        .unwrap_or_default()
}

fn default_locations(release: &Release, defaults: &Value, image: &ImageRef) -> Vec<Location> {
    render::image_paths(defaults, image).into_iter().map(|path| release.location(LocationForm::ChartDefault, &release.overrides, Some(path.key))).collect()
}

struct Container {
    section: &'static str,
    key: String,
    name: String,
    image: Option<ImageRef>,
}

fn app_template_locations(release: &Release, workload: &WorkloadRef, labels: &Labels, image: Option<&ImageRef>) -> Vec<Location> {
    let merged = release.merged();
    let Some(controller) = controller_of(&merged, &release.name, workload, labels) else {
        return Vec::new();
    };
    let base = vec!["controllers".to_string(), controller.clone()];
    let wanted = |container: &Container| match (&workload.container, image) {
        (Some(name), _) => container.name == *name,
        (None, Some(image)) => container.image.as_ref().is_some_and(|found| found.name() == image.name()),
        (None, None) => false,
    };
    if workload.container.is_none() && image.is_none() {
        let path = release.defining(&pointer(&base)).unwrap_or(&release.fallback);
        return vec![release.location(LocationForm::HelmValues, path, Some(dotted(&base)))];
    }
    containers_of(&merged, &controller)
        .into_iter()
        .filter(wanted)
        .map(|container| {
            let steps = [base.clone(), vec![container.section.to_string(), container.key.clone()]].concat();
            let image_steps = [steps.clone(), vec!["image".to_string()]].concat();
            let path = release.defining(&pointer(&image_steps)).or_else(|| release.defining(&pointer(&steps))).unwrap_or(&release.fallback);
            release.location(LocationForm::HelmValues, path, Some(dotted(&steps)))
        })
        .collect()
}

fn containers_of(merged: &Value, controller: &str) -> Vec<Container> {
    let mut found = Vec::new();
    for section in ["containers", "initContainers"] {
        let Some(map) = merged.pointer(&pointer(&["controllers", controller, section])).and_then(Value::as_object) else {
            continue;
        };
        for (key, values) in map {
            if !values.is_object() || !enabled(values) {
                continue;
            }
            let name = text(values, "/nameOverride").filter(|name| !name.is_empty()).unwrap_or(key).to_string();
            found.push(Container { section, key: key.clone(), name, image: values.get("image").and_then(image_of) });
        }
    }
    found
}

fn image_of(image: &Value) -> Option<ImageRef> {
    if let Some(reference) = image.as_str() {
        return ImageRef::parse(reference);
    }
    let repository = text(image, "/repository")?;
    let registry = text(image, "/registry").unwrap_or_default().trim_end_matches('/');
    if registry.is_empty() || repository.starts_with(&format!("{registry}/")) {
        ImageRef::parse(repository)
    } else {
        ImageRef::parse(&format!("{registry}/{repository}"))
    }
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|number| number != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::Object(map)) => !map.is_empty(),
    }
}

fn enabled(values: &Value) -> bool {
    values.get("enabled").is_none_or(|flag| truthy(Some(flag)))
}

fn controller_kind(values: &Value) -> &'static str {
    match text(values, "/type").unwrap_or("deployment") {
        "statefulset" => "StatefulSet",
        "daemonset" => "DaemonSet",
        "cronjob" => "CronJob",
        "job" => "Job",
        _ => "Deployment",
    }
}

fn shorten_name(name: &str) -> String {
    let truncated: String = name.chars().take(NAME_LIMIT).collect();
    truncated.strip_suffix('-').map(String::from).unwrap_or(truncated)
}

fn fullname(merged: &Value, release: &str) -> String {
    let setting = |pointer: &str| text(merged, pointer).filter(|value| !value.is_empty());
    let name = shorten_name(setting("/global/nameOverride").unwrap_or(release));
    let full = match setting("/global/fullnameOverride").or_else(|| setting("/fullnameOverride")) {
        Some(full) => full.to_string(),
        None if release.contains(&name) => release.to_string(),
        None => format!("{release}-{name}"),
    };
    shorten_name(&full)
}

fn resource_name(fullname: &str, key: &str, values: &Value, count: usize, always: bool) -> Option<String> {
    let setting = |name: &str| text(values, &format!("/{name}")).filter(|value| !value.is_empty());
    let templated = |value: &str| value.contains("{{");
    if let Some(forced) = setting("forceRename") {
        return (!templated(forced)).then(|| forced.to_lowercase());
    }
    let mut name = fullname.to_string();
    if let Some(prefix) = setting("prefix") {
        if templated(prefix) {
            return None;
        }
        if prefix != name {
            name = format!("{prefix}-{name}");
        }
    }
    if (count > 1 || always) && !name.ends_with(&format!("-{key}")) && key != name {
        name = format!("{name}-{key}");
    }
    if let Some(suffix) = setting("suffix") {
        if templated(suffix) {
            return None;
        }
        if !name.ends_with(&format!("-{suffix}")) {
            name = format!("{name}-{suffix}");
        }
    }
    Some(name.to_lowercase())
}

fn controller_of(merged: &Value, release: &str, workload: &WorkloadRef, labels: &Labels) -> Option<String> {
    let controllers: Vec<(&String, &Value)> = merged
        .get("controllers")
        .and_then(Value::as_object)
        .map(|map| map.iter().filter(|(_, values)| values.is_object() && enabled(values)).collect())
        .unwrap_or_default();
    if let Some(key) = labels.get(CONTROLLER_LABEL)
        && controllers.iter().any(|(name, _)| *name == key)
    {
        return Some(key.clone());
    }
    let fullname = fullname(merged, release);
    let always = truthy(merged.pointer("/global/alwaysAppendIdentifierToResourceName"));
    controllers
        .iter()
        .find(|(key, values)| {
            controller_kind(values).eq_ignore_ascii_case(&workload.kind)
                && resource_name(&fullname, key, values, controllers.len(), always).as_deref() == Some(workload.name.as_str())
        })
        .map(|(key, _)| (*key).clone())
}

fn pod_spec(kind: &str) -> &'static [&'static str] {
    if kind.eq_ignore_ascii_case("CronJob") {
        &["spec", "jobTemplate", "spec", "template", "spec"]
    } else if kind.eq_ignore_ascii_case("Pod") {
        &["spec"]
    } else {
        &["spec", "template", "spec"]
    }
}

pub fn manifest_locations(
    platform: &'static str,
    owner: &ObjectRef,
    files: &Files,
    directory: Option<&str>,
    workload: &WorkloadRef,
    image: Option<&ImageRef>,
) -> Vec<Location> {
    let Some((path, document)) = find_document(files, directory, &workload.kind, &workload.name, Some(&workload.namespace)) else {
        return Vec::new();
    };
    let pod = pod_spec(&workload.kind);
    let location = |values_path: String| Location {
        platform: platform.into(),
        form: LocationForm::Manifest,
        path: path.clone(),
        owner: Some(owner.clone()),
        values_path: Some(values_path),
        chart: None,
    };
    if workload.container.is_none() && image.is_none() {
        return vec![location(dotted(pod))];
    }
    let containers = document.pointer(&pointer(pod)).and_then(|spec| spec.get("containers")).and_then(Value::as_array).cloned().unwrap_or_default();
    containers
        .iter()
        .filter(|container| match (&workload.container, image) {
            (Some(name), _) => text(container, "/name") == Some(name.as_str()),
            (None, Some(image)) => text(container, "/image").and_then(ImageRef::parse).is_some_and(|found| found.name() == image.name()),
            (None, None) => false,
        })
        .filter_map(|container| text(container, "/name"))
        .map(|name| location(format!("{}.containers[name={name}]", dotted(pod))))
        .collect()
}

pub struct FluxRelease {
    pub release: Release,
    pub chart_source: Option<ChartSource>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChartSource {
    pub kind: String,
    pub key: Key,
    pub chart: Option<String>,
    pub version: String,
    pub path: String,
}

fn chart_source(document: &Value, path: &str, namespace: &str) -> Option<ChartSource> {
    let (reference, chart, version) = match document.pointer("/spec/chartRef") {
        Some(reference) => (reference, None, String::new()),
        None => {
            let spec = document.pointer("/spec/chart/spec")?;
            (spec.get("sourceRef")?, text(spec, "/chart").map(String::from), scalar(spec, "/version").unwrap_or_default())
        }
    };
    let key = Key::new(text(reference, "/namespace").unwrap_or(namespace), text(reference, "/name")?);
    Some(ChartSource { kind: text(reference, "/kind")?.to_string(), key, chart, version, path: path.to_string() })
}

fn chart_from(source: &ChartSource, source_document: &Value, source_path: Option<String>) -> Option<ChartRef> {
    match source.kind.as_str() {
        "OCIRepository" => {
            let url = text(source_document, "/spec/url")?.trim_end_matches('/');
            let name = url.rsplit('/').next().filter(|name| !name.is_empty() && !name.contains(':'))?.to_string();
            let version = ["/spec/ref/tag", "/spec/ref/semver", "/spec/ref/digest"].iter().find_map(|pointer| scalar(source_document, pointer)).unwrap_or_default();
            Some(ChartRef { name, version, repository: url.to_string(), source_path })
        }
        "HelmRepository" => Some(ChartRef {
            name: source.chart.clone()?,
            version: source.version.clone(),
            repository: text(source_document, "/spec/url")?.to_string(),
            source_path: Some(source.path.clone()),
        }),
        _ => None,
    }
}

fn generator_file(content: &str, directory: &str, name: &str, key: &str) -> Option<String> {
    let kustomization: Value = serde_saphyr::from_str(content).ok()?;
    kustomization
        .get("configMapGenerator")?
        .as_array()?
        .iter()
        .filter(|generator| text(generator, "/name") == Some(name))
        .flat_map(|generator| generator.get("files").and_then(Value::as_array).into_iter().flatten())
        .filter_map(Value::as_str)
        .find_map(|entry| {
            let (file_key, file_path) = match entry.split_once('=') {
                Some((file_key, file_path)) => (file_key.trim(), file_path.trim()),
                None => (entry.trim().rsplit('/').next().unwrap_or_default(), entry.trim()),
            };
            (file_key == key).then(|| join(directory, file_path)).flatten()
        })
}

fn generated_values(files: &Files, directory: &str, name: &str, key: &str) -> Option<String> {
    let mut current = Some(directory.to_string());
    while let Some(directory) = current {
        for file in KUSTOMIZATION_FILES {
            let path = if directory.is_empty() { file.to_string() } else { format!("{directory}/{file}") };
            if let Some(found) = files.get(&path).and_then(|content| generator_file(content, &directory, name, key)) {
                return Some(found);
            }
        }
        current = (!directory.is_empty()).then(|| parent(&directory).to_string());
    }
    None
}

fn values_from(files: &Files, path: &str, document: &Value) -> Vec<Source> {
    let Some(entries) = document.pointer("/spec/valuesFrom").and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter(|entry| text(entry, "/kind") == Some("ConfigMap") && entry.get("targetPath").is_none())
        .filter_map(|entry| {
            let key = text(entry, "/valuesKey").unwrap_or("values.yaml");
            let values_path = generated_values(files, parent(path), text(entry, "/name")?, key)?;
            let values = serde_saphyr::from_str::<Value>(files.get(&values_path)?).ok().filter(Value::is_object)?;
            Some(Source { path: values_path, values })
        })
        .collect()
}

pub fn flux_release(files: &Files, directory: Option<&str>, live: &Value) -> Option<FluxRelease> {
    let name = text(live, "/metadata/name")?;
    let namespace = text(live, "/metadata/namespace").unwrap_or_default();
    let (path, document) = find_document(files, directory, "HelmRelease", name, Some(namespace))?;
    let release_name = text(live, "/status/history/0/name").or_else(|| text(&document, "/spec/releaseName")).map(String::from).unwrap_or_else(|| {
        match text(&document, "/spec/targetNamespace") {
            Some(target) => format!("{target}-{name}"),
            None => name.to_string(),
        }
    });
    let chart_source = chart_source(&document, &path, namespace);
    let chart = chart_source.as_ref().and_then(|source| {
        let (source_path, source_document) = find_document(files, Some(parent(&path)), &source.kind, &source.key.name, Some(&source.key.namespace))?;
        chart_from(source, &source_document, Some(source_path))
    });
    let mut sources = values_from(files, &path, &document);
    if let Some(values) = document.pointer("/spec/values").filter(|values| values.is_object()) {
        sources.push(Source { path: path.clone(), values: values.clone() });
    }
    let fallback = sources.last().map_or_else(|| path.clone(), |source| source.path.clone());
    let owner = Key::new(namespace, name).reference(HELM_RELEASE_API, "HelmRelease");
    Some(FluxRelease { release: Release { platform: PLATFORM, name: release_name, owner, chart, sources, fallback, overrides: path }, chart_source })
}

async fn live_chart(ctx: &Context, source: &ChartSource) -> Option<ChartRef> {
    let resource = source_resource(&source.kind)?;
    match fetch(ctx, &resource, &source.key).await {
        Ok(found) => found.and_then(|document| chart_from(source, &document, None)),
        Err(error) => {
            warn!(source = %source.key.name, error = %format!("{error:#}"), "chart source could not be read");
            None
        }
    }
}

async fn helm_locations(
    ctx: &Context,
    snapshot: &Snapshot,
    key: &Key,
    workload: &WorkloadRef,
    labels: &Labels,
    image: Option<&ImageRef>,
    defaults: &mut Defaults,
) -> Result<Vec<Location>> {
    let Some(live) = fetch(ctx, &helm_releases(), key).await? else {
        return Ok(Vec::new());
    };
    let directory = match owner_key(&labels_of(&live), KUSTOMIZE_LABELS) {
        Some(kustomization) => kustomization_directory(ctx, &kustomization).await?,
        None => None,
    };
    let Some(found) = flux_release(&snapshot.files, directory.as_deref(), &live) else {
        return Ok(Vec::new());
    };
    let mut release = found.release;
    if release.chart.is_none()
        && let Some(source) = &found.chart_source
    {
        release.chart = live_chart(ctx, source).await;
    }
    Ok(release_locations(&release, workload, labels, image, defaults).await)
}

pub struct Wanted {
    merged: String,
    head: Option<String>,
}

impl Wanted {
    pub fn new(merged: &str, head: Option<&str>) -> Wanted {
        Wanted { merged: merged.trim().to_ascii_lowercase(), head: head.map(|head| head.trim().to_ascii_lowercase()) }
    }

    pub async fn fetch(ctx: &Context, merged: &str) -> Wanted {
        let head = match base_head(ctx).await {
            Ok(head) => Some(head),
            Err(error) => {
                warn!(error = %format!("{error:#}"), "the base branch head is not available");
                None
            }
        };
        Wanted::new(merged, head.as_deref())
    }

    pub fn includes(&self, sha: &str) -> bool {
        same_sha(sha, &self.merged) || self.head.as_deref().is_some_and(|head| same_sha(sha, head))
    }

    pub fn merged(&self) -> &str {
        short(&self.merged)
    }
}

async fn base_head(ctx: &Context) -> Result<String> {
    let policy = ctx.policy().await?;
    ctx.forge(&policy).await?.head().await
}

pub fn revision_sha(revision: &str) -> Option<String> {
    let revision = revision.trim();
    let candidate = match (revision.rsplit_once("sha1:"), revision.rsplit_once('/')) {
        (Some((_, sha)), _) => sha,
        (None, Some((_, last))) => last,
        (None, None) => revision,
    };
    (candidate.len() >= 7 && candidate.len() <= 64 && candidate.bytes().all(|byte| byte.is_ascii_hexdigit())).then(|| candidate.to_ascii_lowercase())
}

pub fn same_sha(left: &str, right: &str) -> bool {
    let (left, right) = (left.trim().to_ascii_lowercase(), right.trim().to_ascii_lowercase());
    left.len() >= 7 && right.len() >= 7 && (left.starts_with(&right) || right.starts_with(&left))
}

pub fn short(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

pub fn clip(text: &str, limit: usize) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= limit {
        return text;
    }
    format!("{}...", text.chars().take(limit.saturating_sub(3)).collect::<String>())
}

pub fn combine(states: Vec<Rollout>) -> Rollout {
    let failed = states.iter().find(|state| matches!(state, Rollout::Failed(_)));
    let pending = states.iter().find(|state| matches!(state, Rollout::Pending(_)));
    failed.or(pending).cloned().unwrap_or(Rollout::Applied)
}

fn label(kind: &str, object: &Value) -> String {
    format!("{kind} {}/{}", text(object, "/metadata/namespace").unwrap_or_default(), text(object, "/metadata/name").unwrap_or_default())
}

fn number(object: &Value, pointer: &str) -> Option<i64> {
    object.pointer(pointer).and_then(Value::as_i64)
}

fn condition<'a>(object: &'a Value, kind: &str) -> Option<&'a Value> {
    object.pointer("/status/conditions")?.as_array()?.iter().find(|condition| text(condition, "/type") == Some(kind))
}

fn condition_status<'a>(object: &'a Value, kind: &str) -> Option<&'a str> {
    condition(object, kind).and_then(|condition| text(condition, "/status"))
}

fn describe_condition(condition: &Value) -> String {
    let reason = text(condition, "/reason").unwrap_or("Failed");
    let message = text(condition, "/message").unwrap_or_default();
    clip(&format!("{reason}: {message}"), MESSAGE_LIMIT)
}

fn failure(object: &Value) -> Option<String> {
    if let Some(stalled) = condition(object, "Stalled")
        && text(stalled, "/status") == Some("True")
    {
        return Some(describe_condition(stalled));
    }
    let ready = condition(object, "Ready")?;
    let waiting = text(ready, "/reason").is_some_and(|reason| WAITING_REASONS.contains(&reason));
    (text(ready, "/status") == Some("False") && !waiting).then(|| describe_condition(ready))
}

#[derive(Debug, Default)]
struct Owners {
    kustomizations: BTreeSet<Key>,
    releases: BTreeSet<Key>,
}

async fn owners(ctx: &Context, workloads: &[WorkloadRef]) -> Result<Owners> {
    let mut owners = Owners::default();
    for workload in unique(workloads) {
        let Some(meta) = workload_meta(ctx, workload).await? else {
            continue;
        };
        let labels = meta.labels.unwrap_or_default();
        if let Some(release) = owner_key(&labels, HELM_LABELS) {
            if !owners.releases.contains(&release)
                && let Some(live) = fetch(ctx, &helm_releases(), &release).await?
                && let Some(kustomization) = owner_key(&labels_of(&live), KUSTOMIZE_LABELS)
            {
                owners.kustomizations.insert(kustomization);
            }
            owners.releases.insert(release);
        }
        if let Some(kustomization) = owner_key(&labels, KUSTOMIZE_LABELS) {
            owners.kustomizations.insert(kustomization);
        }
    }
    Ok(owners)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceState {
    label: String,
    revision: Option<String>,
    sha: Option<String>,
}

fn source_state(label: String, source: &Value) -> SourceState {
    let revision = text(source, "/status/artifact/revision").map(String::from);
    let sha = revision.as_deref().and_then(revision_sha).or_else(|| text(source, ORIGIN_REVISION).and_then(revision_sha));
    SourceState { label, revision, sha }
}

fn timestamp(object: &Value, pointer: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(text(object, pointer)?).ok()
}

fn generated_after(artifact: &Value, repository: &Value) -> bool {
    let updated = "/status/artifact/lastUpdateTime";
    matches!((timestamp(artifact, updated), timestamp(repository, updated)), (Some(artifact), Some(repository)) if artifact >= repository)
}

async fn generator_sha(ctx: &Context, artifact: &Value) -> Result<Option<String>> {
    let namespace = text(artifact, "/metadata/namespace").unwrap_or_default();
    let (Some("ArtifactGenerator"), Some(name), Some(generators)) =
        (text(artifact, "/spec/sourceRef/kind"), text(artifact, "/spec/sourceRef/name"), source_resource("ArtifactGenerator"))
    else {
        return Ok(None);
    };
    let key = Key::new(text(artifact, "/spec/sourceRef/namespace").unwrap_or(namespace), name);
    let Some(generator) = fetch(ctx, &generators, &key).await? else {
        return Ok(None);
    };
    let git = generator.pointer("/spec/sources").and_then(Value::as_array).and_then(|sources| {
        sources.iter().find(|source| text(source, "/kind") == Some("GitRepository")).and_then(|source| {
            Some(Key::new(text(source, "/namespace").unwrap_or(text(&generator, "/metadata/namespace").unwrap_or(namespace)), text(source, "/name")?))
        })
    });
    let (Some(git), Some(repositories)) = (git, source_resource("GitRepository")) else {
        return Ok(None);
    };
    let Some(repository) = fetch(ctx, &repositories, &git).await? else {
        return Ok(None);
    };
    Ok(generated_after(artifact, &repository).then(|| text(&repository, "/status/artifact/revision").and_then(revision_sha)).flatten())
}

async fn kustomization_source(ctx: &Context, kustomization: &Value) -> Result<SourceState> {
    let namespace = text(kustomization, "/metadata/namespace").unwrap_or_default();
    let kind = text(kustomization, "/spec/sourceRef/kind").unwrap_or("GitRepository");
    let key = Key::new(text(kustomization, "/spec/sourceRef/namespace").unwrap_or(namespace), text(kustomization, "/spec/sourceRef/name").unwrap_or_default());
    let label = format!("{kind} {}/{}", key.namespace, key.name);
    let unknown = SourceState { label: label.clone(), revision: None, sha: None };
    let Some(resource) = source_resource(kind) else {
        return Ok(unknown);
    };
    let Some(source) = fetch(ctx, &resource, &key).await? else {
        return Ok(unknown);
    };
    let mut state = source_state(label, &source);
    if state.sha.is_none() && kind == "ExternalArtifact" {
        state.sha = generator_sha(ctx, &source).await?;
    }
    Ok(state)
}

fn kustomization_state(kustomization: &Value, source: &SourceState, wanted: &Wanted) -> Rollout {
    let name = label("Kustomization", kustomization);
    let Some(sha) = source.sha.as_deref() else {
        return Rollout::Pending(format!("{} reports no Git revision yet", source.label));
    };
    if !wanted.includes(sha) {
        return Rollout::Pending(format!("{} is at {}, waiting for {}", source.label, short(sha), wanted.merged()));
    }
    let revision = source.revision.as_deref().unwrap_or_default();
    if text(kustomization, "/status/lastAttemptedRevision") != Some(revision) {
        return Rollout::Pending(format!("{name} has not reconciled {} yet", short(sha)));
    }
    if let Some(failure) = failure(kustomization) {
        return Rollout::Failed(format!("{name}: {failure}"));
    }
    let origin = text(kustomization, "/status/lastAppliedOriginRevision").and_then(revision_sha);
    let applied = text(kustomization, "/status/lastAppliedRevision") == Some(revision) && origin.is_none_or(|origin| same_sha(&origin, sha));
    if applied && condition_status(kustomization, "Ready") == Some("True") {
        return Rollout::Applied;
    }
    Rollout::Pending(format!("{name} is applying {}", short(sha)))
}

async fn kustomization_rollout(ctx: &Context, key: &Key, wanted: &Wanted) -> Result<Rollout> {
    let Some(kustomization) = fetch(ctx, &kustomizations(), key).await? else {
        return Ok(Rollout::Pending(format!("Kustomization {}/{} was not found", key.namespace, key.name)));
    };
    let source = kustomization_source(ctx, &kustomization).await?;
    Ok(kustomization_state(&kustomization, &source, wanted))
}

fn release_chart_source(release: &Value) -> Option<(String, Key)> {
    let namespace = text(release, "/metadata/namespace").unwrap_or_default();
    if let Some(reference) = release.pointer("/spec/chartRef") {
        return Some((text(reference, "/kind")?.to_string(), Key::new(text(reference, "/namespace").unwrap_or(namespace), text(reference, "/name")?)));
    }
    let (chart_namespace, name) = text(release, "/status/helmChart")?.split_once('/')?;
    Some(("HelmChart".into(), Key::new(chart_namespace, name)))
}

fn installed(release: &Value, revision: &str) -> bool {
    let attempted = text(release, "/status/lastAttemptedRevision");
    match revision.split_once("@sha256:") {
        Some((version, digest)) => match text(release, "/status/lastAttemptedRevisionDigest") {
            Some(found) => found == format!("sha256:{digest}"),
            None => attempted == Some(format!("{version}+{}", digest.get(..12).unwrap_or(digest)).as_str()),
        },
        None => attempted == Some(revision),
    }
}

fn helm_release_state(release: &Value, chart: Option<&Value>) -> Rollout {
    let name = label("HelmRelease", release);
    let generation = number(release, "/metadata/generation").unwrap_or_default();
    if number(release, "/status/observedGeneration").unwrap_or(-1) < generation {
        return Rollout::Pending(format!("{name} has not reconciled its latest change yet"));
    }
    let ready_generation = condition(release, "Ready").and_then(|ready| ready.get("observedGeneration")).and_then(Value::as_i64).unwrap_or(generation);
    if let Some(failure) = failure(release)
        && ready_generation >= generation
    {
        return Rollout::Failed(format!("{name}: {failure}"));
    }
    if let Some(chart) = chart {
        let source = label(text(chart, "/kind").unwrap_or("chart source"), chart);
        let current = number(chart, "/status/observedGeneration").unwrap_or(-1) >= number(chart, "/metadata/generation").unwrap_or_default();
        if !current || condition_status(chart, "Ready") != Some("True") {
            return Rollout::Pending(format!("{source} is fetching the chart"));
        }
        if let Some(revision) = text(chart, "/status/artifact/revision")
            && !installed(release, revision)
        {
            let version = revision.split_once('@').map_or(revision, |(version, _)| version);
            return Rollout::Pending(format!("{name} has not installed chart {version} yet"));
        }
    }
    if condition_status(release, "Ready") == Some("True") {
        return Rollout::Applied;
    }
    let reason = condition(release, "Ready").and_then(|ready| text(ready, "/reason")).unwrap_or("Progressing");
    Rollout::Pending(format!("{name} is {reason}"))
}

async fn helm_release_rollout(ctx: &Context, key: &Key) -> Result<Rollout> {
    let Some(release) = fetch(ctx, &helm_releases(), key).await? else {
        return Ok(Rollout::Pending(format!("HelmRelease {}/{} was not found", key.namespace, key.name)));
    };
    let chart = match release_chart_source(&release) {
        Some((kind, source)) => match source_resource(&kind) {
            Some(resource) => fetch(ctx, &resource, &source).await?,
            None => None,
        },
        None => None,
    };
    Ok(helm_release_state(&release, chart.as_ref()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const APP: &str = "k8s/apps/ai/kodi-mcp/app";

    const KODI_RELEASE: &str = "---
# yaml-language-server: $schema=https://example.invalid/helmrelease.json
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: kodi-mcp
spec:
  chartRef:
    kind: OCIRepository
    name: kodi-mcp
  interval: 1h
  values:
    controllers:
      kodi-mcp:
        initContainers:
          download:
            image:
              repository: docker.io/library/alpine
              tag: 3.23
            securityContext: &securityContext
              allowPrivilegeEscalation: false
        containers:
          app:
            image:
              repository: mcr.microsoft.com/dotnet/runtime-deps
              tag: 10.0-noble-chiseled-extra
            securityContext: *securityContext
          metrics:
            nameOverride: exporter
            image:
              repository: ghcr.io/example/exporter
              tag: 1.0.0
          disabled:
            enabled: false
            image:
              repository: ghcr.io/example/unused
    service:
      app:
        ports:
          http:
            port: &port 5720
";

    const KODI_SOURCE: &str = "---
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: kodi-mcp
spec:
  interval: 15m
  layerSelector:
    mediaType: application/vnd.cncf.helm.chart.content.v1.tar+gzip
    operation: copy
  ref:
    tag: 5.3.0
  url: oci://ghcr.io/bjw-s-labs/helm/app-template
";

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    fn kodi_files() -> Files {
        files(&[
            (&format!("{APP}/helmrelease.yaml"), KODI_RELEASE),
            (&format!("{APP}/ocirepository.yaml"), KODI_SOURCE),
            (&format!("{APP}/kustomization.yaml"), "resources:\n  - ./helmrelease.yaml\n  - ./ocirepository.yaml\n"),
            ("k8s/apps/other/app/helmrelease.yaml", "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: kodi-mcp\n"),
        ])
    }

    fn live_release(namespace: &str, name: &str) -> Value {
        json!({
            "apiVersion": "helm.toolkit.fluxcd.io/v2",
            "kind": "HelmRelease",
            "metadata": {"name": name, "namespace": namespace, "labels": {"kustomize.toolkit.fluxcd.io/name": name, "kustomize.toolkit.fluxcd.io/namespace": "flux-system"}},
            "status": {"history": [{"name": name, "namespace": namespace}]}
        })
    }

    fn workload(kind: &str, namespace: &str, name: &str, container: Option<&str>) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: kind.into(), namespace: namespace.into(), name: name.into(), container: container.map(String::from) }
    }

    fn labels(entries: &[(&str, &str)]) -> Labels {
        entries.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    fn image(name: &str) -> ImageRef {
        ImageRef::parse(name).unwrap()
    }

    fn kodi() -> Release {
        flux_release(&kodi_files(), Some(APP), &live_release("ai", "kodi-mcp")).unwrap().release
    }

    fn values_paths(locations: &[Location]) -> Vec<(&str, &str)> {
        locations.iter().map(|location| (location.path.as_str(), location.values_path.as_deref().unwrap_or_default())).collect()
    }

    #[test]
    fn reads_the_helm_release_and_its_chart_from_the_snapshot() {
        let found = flux_release(&kodi_files(), Some(APP), &live_release("ai", "kodi-mcp")).unwrap();
        let release = found.release;
        assert_eq!(release.name, "kodi-mcp");
        assert_eq!(release.owner, Key::new("ai", "kodi-mcp").reference(HELM_RELEASE_API, "HelmRelease"));
        assert_eq!(
            release.chart,
            Some(ChartRef {
                name: "app-template".into(),
                version: "5.3.0".into(),
                repository: "oci://ghcr.io/bjw-s-labs/helm/app-template".into(),
                source_path: Some(format!("{APP}/ocirepository.yaml")),
            })
        );
        assert_eq!(release.sources.len(), 1);
        assert_eq!(release.fallback, format!("{APP}/helmrelease.yaml"));
        assert_eq!(found.chart_source.unwrap().kind, "OCIRepository");
        assert!(flux_release(&kodi_files(), Some("k8s/apps/media"), &live_release("ai", "missing")).is_none());
        let elsewhere = flux_release(&kodi_files(), Some("k8s/apps/other/app"), &live_release("other", "kodi-mcp")).unwrap();
        assert_eq!(elsewhere.release.fallback, "k8s/apps/other/app/helmrelease.yaml");
        assert!(elsewhere.release.chart.is_none() && elsewhere.chart_source.is_none());
    }

    #[test]
    fn app_template_containers_resolve_to_their_values() {
        let release = kodi();
        let workload_labels = labels(&[(CONTROLLER_LABEL, "kodi-mcp"), (CHART_LABEL, "app-template-5.3.0_0e13b1456564")]);
        let target = image("mcr.microsoft.com/dotnet/runtime-deps");
        let found = app_template_locations(&release, &workload("Deployment", "ai", "kodi-mcp", None), &workload_labels, Some(&target));
        let helmrelease = format!("{APP}/helmrelease.yaml");
        assert_eq!(values_paths(&found), [(helmrelease.as_str(), "controllers.kodi-mcp.containers.app")]);
        assert_eq!(found[0].form, LocationForm::HelmValues);
        assert_eq!(found[0].chart.as_ref().map(|chart| chart.name.as_str()), Some("app-template"));
        let init = app_template_locations(&release, &workload("Deployment", "ai", "kodi-mcp", None), &Labels::new(), Some(&image("alpine")));
        assert_eq!(values_paths(&init), [(helmrelease.as_str(), "controllers.kodi-mcp.initContainers.download")]);
        let renamed = app_template_locations(&release, &workload("Deployment", "ai", "kodi-mcp", Some("exporter")), &Labels::new(), Some(&target));
        assert_eq!(values_paths(&renamed), [(helmrelease.as_str(), "controllers.kodi-mcp.containers.metrics")]);
        let posture = app_template_locations(&release, &workload("Deployment", "ai", "kodi-mcp", None), &Labels::new(), None);
        assert_eq!(values_paths(&posture), [(helmrelease.as_str(), "controllers.kodi-mcp")]);
        assert!(app_template_locations(&release, &workload("Deployment", "ai", "kodi-mcp", None), &Labels::new(), Some(&image("ghcr.io/example/unused"))).is_empty());
        assert!(app_template_locations(&release, &workload("StatefulSet", "ai", "kodi-mcp-dragonfly", None), &Labels::new(), Some(&target)).is_empty());
        assert!(app_template_locations(&release, &workload("StatefulSet", "ai", "kodi-mcp", None), &Labels::new(), Some(&target)).is_empty());
    }

    #[test]
    fn app_template_names_follow_the_chart_rules() {
        let values = json!({"controllers": {
            "immich": {"containers": {}},
            "machine-learning": {"containers": {}},
            "redis": {"type": "statefulset"},
            "backup": {"type": "cronjob", "suffix": "nightly"},
            "renamed": {"forceRename": "Custom-Name"},
            "prefixed": {"prefix": "edge"},
            "off": {"enabled": false},
            "templated": {"forceRename": "{{ .Release.Name }}-x"}
        }});
        let find = |kind: &str, name: &str| controller_of(&values, "immich", &workload(kind, "media", name, None), &Labels::new());
        assert_eq!(find("Deployment", "immich").as_deref(), Some("immich"));
        assert_eq!(find("Deployment", "immich-machine-learning").as_deref(), Some("machine-learning"));
        assert_eq!(find("StatefulSet", "immich-redis").as_deref(), Some("redis"));
        assert_eq!(find("Deployment", "immich-redis"), None);
        assert_eq!(find("CronJob", "immich-backup-nightly").as_deref(), Some("backup"));
        assert_eq!(find("Deployment", "custom-name").as_deref(), Some("renamed"));
        assert_eq!(find("Deployment", "edge-immich-prefixed").as_deref(), Some("prefixed"));
        assert_eq!(find("Deployment", "immich-off"), None);
        assert_eq!(find("Deployment", "immich-templated-x"), None);
        let single = json!({"controllers": {"main": {}}, "global": {"fullnameOverride": "web"}});
        assert_eq!(controller_of(&single, "demo", &workload("Deployment", "default", "web", None), &Labels::new()).as_deref(), Some("main"));
        let appended = json!({"controllers": {"main": {}}, "global": {"alwaysAppendIdentifierToResourceName": true}});
        assert_eq!(controller_of(&appended, "demo", &workload("Deployment", "default", "demo-main", None), &Labels::new()).as_deref(), Some("main"));
        let named = json!({"controllers": {"main": {}}, "global": {"nameOverride": "api"}});
        assert_eq!(controller_of(&named, "demo", &workload("Deployment", "default", "demo-api", None), &Labels::new()).as_deref(), Some("main"));
        assert_eq!(controller_of(&named, "my-api", &workload("Deployment", "default", "my-api", None), &Labels::new()).as_deref(), Some("main"));
        let labelled = labels(&[(CONTROLLER_LABEL, "redis")]);
        assert_eq!(controller_of(&values, "immich", &workload("StatefulSet", "media", "anything", None), &labelled).as_deref(), Some("redis"));
        assert_eq!(fullname(&json!({}), &"x".repeat(70)).len(), NAME_LIMIT);
    }

    #[test]
    fn values_from_generated_config_maps_take_part() {
        let directory = "k8s/apps/kube-system/cilium/app";
        let repo = files(&[
            (
                &format!("{directory}/helmrelease.yaml"),
                "apiVersion: source.toolkit.fluxcd.io/v1\nkind: HelmRepository\nmetadata:\n  name: cilium\nspec:\n  url: https://helm.cilium.io\n---\napiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: cilium\nspec:\n  chart:\n    spec:\n      chart: cilium\n      version: 1.20.5\n      sourceRef:\n        kind: HelmRepository\n        name: cilium\n  valuesFrom:\n    - kind: ConfigMap\n      name: cilium-values\n    - kind: Secret\n      name: cilium-secret\n  values:\n    hubble:\n      relay:\n        image:\n          repository: quay.io/cilium/hubble-relay\n",
            ),
            (&format!("{directory}/values.yaml"), "image:\n  repository: quay.io/cilium/cilium\n  tag: v1.20.5\noperator:\n  image:\n    repository: quay.io/cilium/operator\nhubble:\n  relay:\n    image:\n      repository: quay.io/cilium/hubble-relay\n"),
            ("k8s/apps/kube-system/cilium/kustomization.yaml", "configMapGenerator:\n  - name: cilium-values\n    files:\n      - values.yaml=./app/values.yaml\n"),
        ]);
        let found = flux_release(&repo, Some(directory), &live_release("kube-system", "cilium")).unwrap();
        let release = found.release;
        assert_eq!(release.sources.iter().map(|source| source.path.as_str()).collect::<Vec<_>>(), [format!("{directory}/values.yaml"), format!("{directory}/helmrelease.yaml")]);
        assert_eq!(
            release.chart,
            Some(ChartRef {
                name: "cilium".into(),
                version: "1.20.5".into(),
                repository: "https://helm.cilium.io".into(),
                source_path: Some(format!("{directory}/helmrelease.yaml")),
            })
        );
        let agent = configured_locations(&release, &image("quay.io/cilium/cilium"));
        assert_eq!(values_paths(&agent), [(format!("{directory}/values.yaml").as_str(), "image")]);
        let relay = configured_locations(&release, &image("quay.io/cilium/hubble-relay"));
        assert_eq!(values_paths(&relay), [(format!("{directory}/helmrelease.yaml").as_str(), "hubble.relay.image")]);
        assert!(configured_locations(&release, &image("quay.io/cilium/certgen")).is_empty());
        let defaults = json!({"certgen": {"image": {"repository": "quay.io/cilium/certgen"}}});
        let fallback = default_locations(&release, &defaults, &image("quay.io/cilium/certgen"));
        assert_eq!(values_paths(&fallback), [(format!("{directory}/helmrelease.yaml").as_str(), "certgen.image")]);
        assert_eq!(fallback[0].form, LocationForm::ChartDefault);
        let release_file = format!("{directory}/helmrelease.yaml");
        let mut values_only = repo.clone();
        let without_values = repo[&release_file].split("  values:\n").next().unwrap_or_default().to_string();
        values_only.insert(release_file.clone(), without_values);
        let release = flux_release(&values_only, Some(directory), &live_release("kube-system", "cilium")).unwrap().release;
        assert_eq!(release.fallback, format!("{directory}/values.yaml"));
        let overridden = default_locations(&release, &defaults, &image("quay.io/cilium/certgen"));
        assert_eq!(values_paths(&overridden), [(release_file.as_str(), "certgen.image")]);
        assert_eq!(generated_values(&repo, directory, "cilium-values", "other.yaml"), None);
        let plain = files(&[("k8s/a/kustomization.yaml", "configMapGenerator:\n  - name: v\n    files:\n      - values.yaml\n      - extra=../b/extra.yaml\n")]);
        assert_eq!(generated_values(&plain, "k8s/a", "v", "values.yaml").as_deref(), Some("k8s/a/values.yaml"));
        assert_eq!(generated_values(&plain, "k8s/a/deeper", "v", "extra").as_deref(), Some("k8s/b/extra.yaml"));
    }

    #[test]
    fn manifests_count_only_pod_template_containers() {
        let directory = "k8s/apps/default/web";
        let repo = files(&[
            (
                &format!("{directory}/deployment.yaml"),
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      initContainers:\n        - name: init\n          image: docker.io/library/nginx:1.29\n      containers:\n        - name: app\n          image: nginx:1.29\n        - name: sidecar\n          image: busybox:1.37\n",
            ),
            (&format!("{directory}/cronjob.yaml"), "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: report\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: job\n              image: ghcr.io/example/report:1\n"),
        ]);
        let owner = Key::new("flux-system", "web").reference(KUSTOMIZATION_API, "Kustomization");
        let deployment = format!("{directory}/deployment.yaml");
        let locate = |workload: &WorkloadRef, target: Option<&ImageRef>| manifest_locations(PLATFORM, &owner, &repo, Some(directory), workload, target);
        let nginx = image("nginx");
        let found = locate(&workload("Deployment", "default", "web", None), Some(&nginx));
        assert_eq!(values_paths(&found), [(deployment.as_str(), "spec.template.spec.containers[name=app]")]);
        assert_eq!(found[0].form, LocationForm::Manifest);
        assert_eq!(found[0].owner, Some(owner.clone()));
        let sidecar = locate(&workload("Deployment", "default", "web", Some("sidecar")), Some(&nginx));
        assert_eq!(values_paths(&sidecar), [(deployment.as_str(), "spec.template.spec.containers[name=sidecar]")]);
        assert!(locate(&workload("Deployment", "default", "web", Some("init")), None).is_empty());
        assert!(locate(&workload("Deployment", "default", "web", None), Some(&image("ghcr.io/example/other"))).is_empty());
        let posture = locate(&workload("Deployment", "default", "web", None), None);
        assert_eq!(values_paths(&posture), [(deployment.as_str(), "spec.template.spec")]);
        let cronjob = locate(&workload("CronJob", "default", "report", None), Some(&image("ghcr.io/example/report")));
        assert_eq!(values_paths(&cronjob), [(format!("{directory}/cronjob.yaml").as_str(), "spec.jobTemplate.spec.template.spec.containers[name=job]")]);
        assert!(locate(&workload("Deployment", "default", "missing", None), None).is_empty());
    }

    #[test]
    fn documents_are_found_in_the_directory_first() {
        let repo = files(&[
            ("k8s/a/app.yaml", "kind: ConfigMap\nmetadata:\n  name: shared\n  namespace: one\n"),
            ("k8s/b/app.yaml", "kind: ConfigMap\nmetadata:\n  name: shared\n"),
            ("k8s/c/app.yaml", "kind: ConfigMap\nmetadata:\n  name: lonely\n"),
        ]);
        assert_eq!(find_document(&repo, Some("k8s/b"), "ConfigMap", "shared", Some("two")).map(|(path, _)| path).as_deref(), Some("k8s/b/app.yaml"));
        assert_eq!(find_document(&repo, Some("k8s/c"), "ConfigMap", "shared", Some("one")), None);
        assert_eq!(find_document(&repo, None, "configmap", "lonely", None).map(|(path, _)| path).as_deref(), Some("k8s/c/app.yaml"));
        assert_eq!(find_document(&repo, Some("k8s/a"), "ConfigMap", "shared", Some("two")).map(|(path, _)| path).as_deref(), Some("k8s/b/app.yaml"));
        assert_eq!(normalize("./k8s/apps/ai/kodi-mcp/app/").as_deref(), Some("k8s/apps/ai/kodi-mcp/app"));
        assert_eq!(normalize("k8s/../.."), None);
        assert_eq!(dotted(&["controllers", "app.kubernetes.io/name", "image"]), "controllers.\"app.kubernetes.io/name\".image");
        assert_eq!(pointer(&["a/b", "c~d"]), "/a~1b/c~0d");
    }

    #[test]
    fn revisions_name_git_commits() {
        let sha = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
        assert_eq!(revision_sha(&format!("main@sha1:{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(&format!("refs/heads/main@sha1:{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(&format!("main/{sha}")).as_deref(), Some(sha));
        assert_eq!(revision_sha(sha).as_deref(), Some(sha));
        assert_eq!(revision_sha("latest@sha256:095ead0123456789abcdef0123456789abcdef0123456789abcdef0123456789"), None);
        assert_eq!(revision_sha("5.3.0"), None);
        let wanted = Wanted::new(sha, Some("ffffffffffffffffffffffffffffffffffffffff"));
        assert!(wanted.includes(&sha.to_uppercase()) && wanted.includes(&sha[..10]) && wanted.includes("fffffff"));
        assert!(!wanted.includes("4c4a62") && !wanted.includes("0123456789"));
        assert_eq!(wanted.merged(), "4c4a620");
        assert_eq!(combine(vec![Rollout::Applied, Rollout::Pending("a".into()), Rollout::Failed("b".into())]), Rollout::Failed("b".into()));
        assert_eq!(combine(vec![Rollout::Applied, Rollout::Pending("a".into())]), Rollout::Pending("a".into()));
        assert_eq!(combine(Vec::new()), Rollout::Applied);
    }

    const MERGED: &str = "4c4a620f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const OLDER: &str = "1111111f2b1e9d8f6a3c5b7d9e0f1a2b3c4d5e6f";
    const ARTIFACT: &str = "latest@sha256:095ead0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn artifact(origin: &str) -> Value {
        json!({
            "kind": "ExternalArtifact",
            "metadata": {"name": "ai-kodi-mcp", "namespace": "flux-system"},
            "status": {"artifact": {"revision": ARTIFACT, "metadata": {"org.opencontainers.image.revision": format!("refs/heads/main@sha1:{origin}")}}}
        })
    }

    fn kustomization(attempted: &str, applied: &str, origin: &str, ready: (&str, &str, &str)) -> Value {
        json!({
            "kind": "Kustomization",
            "metadata": {"name": "kodi-mcp", "namespace": "flux-system", "generation": 3},
            "spec": {"path": "./k8s/apps/ai/kodi-mcp/app", "sourceRef": {"kind": "ExternalArtifact", "name": "ai-kodi-mcp"}},
            "status": {
                "observedGeneration": 3,
                "lastAttemptedRevision": attempted,
                "lastAppliedRevision": applied,
                "lastAppliedOriginRevision": format!("refs/heads/main@sha1:{origin}"),
                "conditions": [{"type": "Ready", "status": ready.0, "reason": ready.1, "message": ready.2, "observedGeneration": 3}]
            }
        })
    }

    #[test]
    fn kustomizations_follow_the_merged_commit() {
        let wanted = Wanted::new(MERGED, None);
        let current = source_state("ExternalArtifact flux-system/ai-kodi-mcp".into(), &artifact(MERGED));
        assert_eq!(current.sha.as_deref(), Some(MERGED));
        let behind = source_state("ExternalArtifact flux-system/ai-kodi-mcp".into(), &artifact(OLDER));
        let ready = ("True", "ReconciliationSucceeded", "Applied revision");
        let done = kustomization(ARTIFACT, ARTIFACT, MERGED, ready);
        assert_eq!(kustomization_state(&done, &current, &wanted), Rollout::Applied);
        assert_eq!(
            kustomization_state(&done, &behind, &wanted),
            Rollout::Pending("ExternalArtifact flux-system/ai-kodi-mcp is at 1111111, waiting for 4c4a620".into())
        );
        assert_eq!(kustomization_state(&done, &behind, &Wanted::new(MERGED, Some(OLDER))), Rollout::Pending("Kustomization flux-system/kodi-mcp is applying 1111111".into()));
        let stale = kustomization("latest@sha256:old", "latest@sha256:old", OLDER, ready);
        assert_eq!(kustomization_state(&stale, &current, &wanted), Rollout::Pending("Kustomization flux-system/kodi-mcp has not reconciled 4c4a620 yet".into()));
        let origin_behind = kustomization(ARTIFACT, ARTIFACT, OLDER, ready);
        assert_eq!(kustomization_state(&origin_behind, &current, &wanted), Rollout::Pending("Kustomization flux-system/kodi-mcp is applying 4c4a620".into()));
        let failed = kustomization(ARTIFACT, "latest@sha256:old", OLDER, ("False", "HealthCheckFailed", "Deployment/ai/kodi-mcp\n  status: 'InProgress'"));
        assert_eq!(
            kustomization_state(&failed, &current, &wanted),
            Rollout::Failed("Kustomization flux-system/kodi-mcp: HealthCheckFailed: Deployment/ai/kodi-mcp status: 'InProgress'".into())
        );
        let waiting = kustomization(ARTIFACT, "latest@sha256:old", OLDER, ("False", "DependencyNotReady", "dependency not ready"));
        assert!(matches!(kustomization_state(&waiting, &current, &wanted), Rollout::Pending(_)));
        let git = json!({"status": {"artifact": {"revision": format!("main@sha1:{MERGED}")}}});
        let git_state = source_state("GitRepository flux-system/flux-system".into(), &git);
        let plain = json!({
            "metadata": {"name": "apps", "namespace": "flux-system"},
            "status": {"lastAttemptedRevision": format!("main@sha1:{MERGED}"), "lastAppliedRevision": format!("main@sha1:{MERGED}"), "conditions": [{"type": "Ready", "status": "True"}]}
        });
        assert_eq!(kustomization_state(&plain, &git_state, &wanted), Rollout::Applied);
        let unknown = SourceState { label: "Bucket flux-system/b".into(), revision: None, sha: None };
        assert_eq!(kustomization_state(&plain, &unknown, &wanted), Rollout::Pending("Bucket flux-system/b reports no Git revision yet".into()));
        let regenerated = json!({"status": {"artifact": {"lastUpdateTime": "2026-12-10T10:00:05Z"}}});
        let fetched = json!({"status": {"artifact": {"lastUpdateTime": "2026-12-10T10:00:00Z"}}});
        assert!(generated_after(&regenerated, &fetched) && !generated_after(&fetched, &regenerated) && !generated_after(&json!({}), &fetched));
    }

    fn helm_release(generation: i64, observed: i64, attempted: &str, ready: (&str, &str, i64)) -> Value {
        json!({
            "kind": "HelmRelease",
            "metadata": {"name": "kodi-mcp", "namespace": "ai", "generation": generation},
            "spec": {"chartRef": {"kind": "OCIRepository", "name": "kodi-mcp"}},
            "status": {
                "observedGeneration": observed,
                "lastAttemptedRevision": attempted,
                "conditions": [{"type": "Ready", "status": ready.0, "reason": ready.1, "message": "Helm upgrade failed: timed out waiting for the condition", "observedGeneration": ready.2}]
            }
        })
    }

    fn oci_source(revision: &str, generation: i64, observed: i64) -> Value {
        json!({
            "kind": "OCIRepository",
            "metadata": {"name": "kodi-mcp", "namespace": "ai", "generation": generation},
            "status": {"observedGeneration": observed, "artifact": {"revision": revision}, "conditions": [{"type": "Ready", "status": "True"}]}
        })
    }

    #[test]
    fn helm_releases_report_their_upgrade() {
        let revision = "5.3.0@sha256:0e13b145656490310ada364d8eb708e5f4f6384c7deb60d3f5f0fa56950ff63a";
        let chart = oci_source(revision, 2, 2);
        let done = helm_release(5, 5, "5.3.0+0e13b1456564", ("True", "UpgradeSucceeded", 5));
        assert_eq!(helm_release_state(&done, Some(&chart)), Rollout::Applied);
        assert_eq!(helm_release_state(&done, None), Rollout::Applied);
        let lagging = helm_release(6, 5, "5.3.0+0e13b1456564", ("True", "UpgradeSucceeded", 5));
        assert_eq!(helm_release_state(&lagging, Some(&chart)), Rollout::Pending("HelmRelease ai/kodi-mcp has not reconciled its latest change yet".into()));
        let failed = helm_release(6, 6, "5.3.0+0e13b1456564", ("False", "UpgradeFailed", 6));
        assert_eq!(
            helm_release_state(&failed, Some(&chart)),
            Rollout::Failed("HelmRelease ai/kodi-mcp: UpgradeFailed: Helm upgrade failed: timed out waiting for the condition".into())
        );
        let old_failure = helm_release(6, 6, "5.3.0+0e13b1456564", ("False", "UpgradeFailed", 5));
        assert!(matches!(helm_release_state(&old_failure, Some(&chart)), Rollout::Pending(_)));
        let new_chart = oci_source("5.4.0@sha256:1111111111111111111111111111111111111111111111111111111111111111", 3, 3);
        assert_eq!(helm_release_state(&done, Some(&new_chart)), Rollout::Pending("HelmRelease ai/kodi-mcp has not installed chart 5.4.0 yet".into()));
        assert_eq!(helm_release_state(&done, Some(&oci_source(revision, 3, 2))), Rollout::Pending("OCIRepository ai/kodi-mcp is fetching the chart".into()));
        let progressing = helm_release(5, 5, "5.3.0+0e13b1456564", ("Unknown", "Progressing", 5));
        assert_eq!(helm_release_state(&progressing, Some(&chart)), Rollout::Pending("HelmRelease ai/kodi-mcp is Progressing".into()));
        let mut digest = done.clone();
        digest["status"]["lastAttemptedRevisionDigest"] = json!("sha256:0e13b145656490310ada364d8eb708e5f4f6384c7deb60d3f5f0fa56950ff63a");
        assert!(installed(&digest, revision) && !installed(&digest, "5.3.0@sha256:2222"));
        assert!(installed(&json!({"status": {"lastAttemptedRevision": "1.2.3"}}), "1.2.3"));
        assert_eq!(release_chart_source(&done), Some(("OCIRepository".into(), Key::new("ai", "kodi-mcp"))));
        assert_eq!(release_chart_source(&json!({"status": {"helmChart": "flux-system/kube-system-cilium"}})), Some(("HelmChart".into(), Key::new("flux-system", "kube-system-cilium"))));
    }

    #[test]
    fn owners_come_from_flux_labels() {
        let workload_labels = labels(&[
            ("helm.toolkit.fluxcd.io/name", "kodi-mcp"),
            ("helm.toolkit.fluxcd.io/namespace", "ai"),
            ("kustomize.toolkit.fluxcd.io/name", "apps"),
        ]);
        assert_eq!(owner_key(&workload_labels, HELM_LABELS), Some(Key::new("ai", "kodi-mcp")));
        assert_eq!(owner_key(&workload_labels, KUSTOMIZE_LABELS), None);
        assert_eq!(labels_of(&live_release("ai", "kodi-mcp")).get(KUSTOMIZE_LABELS.0).map(String::as_str), Some("kodi-mcp"));
        let workloads = [workload("Deployment", "ai", "a", None), workload("deployment", "ai", "a", None), workload("Deployment", "ai", "a", Some("x"))];
        assert_eq!(unique(&workloads).len(), 2);
        assert_eq!(source_resource("ExternalArtifact").map(|resource| resource.plural), Some("externalartifacts".into()));
        assert_eq!(source_resource("ArtifactGenerator").map(|resource| resource.api_version), Some("source.extensions.fluxcd.io/v1beta1".into()));
        assert!(source_resource("Unknown").is_none());
    }
}
