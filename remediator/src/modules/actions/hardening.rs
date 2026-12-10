use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, anyhow, ensure};
use async_trait::async_trait;
use k8s_openapi::api::core::v1::Service;
use k8s_openapi::api::discovery::v1::EndpointSlice;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde_json::Value;
use serde_saphyr::granit_parser::{Event, Parser};

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, Evidence, FailedControl, Finding, FindingType, FixPath, Location, LocationForm, RemediationOption, RuntimeFacts, ValueChange, WorkloadRef};
use crate::context::Context;
use crate::tools::repo::Files;

const APP_TEMPLATE: &str = "app-template";
const PLACEHOLDER: &str = "YOUR_VALUE";
const RUNTIME_DEFAULT: &str = "RuntimeDefault";
const CONTAINER_LISTS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];
const POD_SPEC_PREFIXES: [&str; 3] = ["spec.jobTemplate.spec.template.spec.", "spec.template.spec.", "spec."];
const SYSTEM_PATHS: [&str; 3] = ["/dev", "/proc", "/sys"];
const DEFAULT_CAPABILITIES: [&str; 14] = [
    "AUDIT_WRITE",
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "MKNOD",
    "NET_BIND_SERVICE",
    "NET_RAW",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_CHROOT",
];
const SETUID_TOOLS: [&str; 6] = ["sudo", "su", "doas", "s6-overlay-suexec", "fusermount", "fusermount3"];
const API_MARKERS: [&str; 5] = ["kubernetes.default", "default/kubernetes", "kube-apiserver", ":6443", "tcp-6443"];
const API_ENTITIES: [&str; 2] = ["host", "remote-node"];
const EVIDENCE_LIMIT: usize = 30;

pub struct Hardening;

#[async_trait]
impl ActionModule for Hardening {
    fn kind(&self) -> ActionKind {
        ActionKind::Hardening
    }

    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        let Some(workload) = input.target.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let controls = relevant_controls(input.findings);
        if controls.is_empty() {
            return Ok(Vec::new());
        }
        let mut live = None;
        if needs_container_names(&controls) {
            live = live_workload(input.ctx, workload).await.ok().flatten().map(|object| object.data);
        }
        let mut api_addresses = None;
        if touches_service_account(&controls) {
            api_addresses = api_server_addresses(input.ctx).await.ok();
        }
        let facts = Facts {
            workload,
            locations: input.locations,
            files: &input.snapshot.files,
            evidence: input.evidence,
            live: live.as_ref(),
            api_addresses: api_addresses.as_deref(),
        };
        Ok(plan(&controls, &facts))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        let workload = input.target.workload.as_ref().map_or("the workload", |workload| workload.name.as_str());
        rendered(workload, option, decision)
    }
}

pub(super) async fn live_workload(ctx: &Context, workload: &WorkloadRef) -> anyhow::Result<Option<DynamicObject>> {
    let (group, version) = workload.api_version.split_once('/').unwrap_or(("", workload.api_version.as_str()));
    let resource = ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, &workload.kind));
    let api: Api<DynamicObject> = Api::namespaced_with(ctx.client.clone(), &workload.namespace, &resource);
    api.get_opt(&workload.name)
        .await
        .with_context(|| format!("reading {} {}/{}", workload.kind, workload.namespace, workload.name))
}

async fn api_server_addresses(ctx: &Context) -> anyhow::Result<Vec<String>> {
    let services: Api<Service> = Api::namespaced(ctx.client.clone(), "default");
    let service = services.get("kubernetes").await.context("reading the kubernetes service")?;
    let mut addresses: Vec<String> = service.spec.and_then(|spec| spec.cluster_ips).unwrap_or_default();
    let slices: Api<EndpointSlice> = Api::namespaced(ctx.client.clone(), "default");
    let params = ListParams::default().labels("kubernetes.io/service-name=kubernetes");
    for slice in slices.list(&params).await.context("listing the kubernetes endpoints")? {
        addresses.extend(slice.endpoints.into_iter().flatten().flat_map(|endpoint| endpoint.addresses));
    }
    Ok(addresses)
}

fn rendered(workload: &str, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered> {
    let changes = if option.requires_analyst {
        decision.ok_or_else(|| anyhow!("option {} needs an analyst decision", option.id))?.changes.clone()
    } else {
        option.changes.clone()
    };
    ensure!(!changes.is_empty(), "option {} has no changes to propose", option.id);
    if let Some(change) = changes.iter().find(|change| change.value.contains(PLACEHOLDER)) {
        anyhow::bail!("the value for {} is a placeholder", change.key);
    }
    Ok(Rendered {
        title: format!("Harden {workload} security context"),
        body: body(workload, &changes),
        changes,
        ..Rendered::default()
    })
}

fn body(workload: &str, changes: &[ValueChange]) -> String {
    let mut lines = vec!["Issue:".to_string(), format!("- {workload} runs with more privileges than it needs"), String::new(), "Solution:".to_string()];
    for change in changes {
        let value = change.value.split_whitespace().collect::<Vec<_>>().join(" ");
        let line = format!("- set {} to {value}", short_key(&change.key));
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines.join("\n")
}

fn short_key(key: &str) -> &str {
    if let Some((_, rest)) = key.rsplit_once("securityContext.") {
        return rest;
    }
    if let Some(at) = key.find("persistence.") {
        return &key[at..];
    }
    key.rsplit('.').next().unwrap_or(key)
}

struct Facts<'a> {
    workload: &'a WorkloadRef,
    locations: &'a [Location],
    files: &'a Files,
    evidence: &'a Evidence,
    live: Option<&'a Value>,
    api_addresses: Option<&'a [String]>,
}

#[derive(Clone, Debug, PartialEq)]
enum Setting {
    NoPrivilegeEscalation,
    ReadOnlyRootFilesystem,
    DropCapabilities(Vec<String>),
    SeccompRuntimeDefault,
    NoServiceAccountToken,
    Review(String),
}

#[derive(Clone, Debug, PartialEq)]
struct Fix {
    container: Option<String>,
    setting: Setting,
    placeholder: bool,
}

struct Control<'a> {
    control: &'a FailedControl,
    fixes: Vec<Fix>,
}

fn relevant_controls(findings: &[Finding]) -> Vec<Control<'_>> {
    let mut controls: BTreeMap<&str, Control> = BTreeMap::new();
    for control in findings.iter().filter(|finding| finding.spec.kind == FindingType::Posture).flat_map(|finding| &finding.spec.controls) {
        let fixes: Vec<Fix> = control.fixes.iter().filter_map(classify).collect();
        if !fixes.is_empty() {
            controls.entry(control.id.as_str()).or_insert(Control { control, fixes });
        }
    }
    controls.into_values().collect()
}

fn needs_container_names(controls: &[Control]) -> bool {
    controls.iter().any(|entry| entry.control.container.is_none() && entry.fixes.iter().any(|fix| fix.container.is_some()))
}

fn touches_service_account(controls: &[Control]) -> bool {
    controls.iter().flat_map(|entry| &entry.fixes).any(|fix| fix.setting == Setting::NoServiceAccountToken)
}

fn classify(fix: &FixPath) -> Option<Fix> {
    let placeholder = fix.value.trim() == PLACEHOLDER;
    match split_container(&fix.path) {
        Some((container, rest)) => container_setting(rest, &fix.value).map(|setting| Fix { container: Some(container.to_string()), setting, placeholder }),
        None => {
            let rest = POD_SPEC_PREFIXES.iter().find_map(|prefix| fix.path.strip_prefix(prefix))?;
            pod_setting(rest).map(|setting| Fix { container: None, setting, placeholder })
        }
    }
}

fn split_container(path: &str) -> Option<(&str, &str)> {
    let mut offset = 0;
    for segment in path.split('.') {
        let end = offset + segment.len();
        if segment.split_once('[').is_some_and(|(list, _)| CONTAINER_LISTS.contains(&list)) {
            return Some((&path[..end], path.get(end + 1..).unwrap_or_default()));
        }
        offset = end + 1;
    }
    None
}

fn container_setting(rest: &str, value: &str) -> Option<Setting> {
    if rest.starts_with("ports[") && rest.ends_with(".hostPort") {
        return Some(needs_analyst("a host port"));
    }
    let security = rest.strip_prefix("securityContext")?.trim_start_matches('.');
    Some(match first_segment(security) {
        "allowPrivilegeEscalation" => Setting::NoPrivilegeEscalation,
        "privileged" if value == "false" => return None,
        "privileged" => needs_analyst("privileged mode"),
        "readOnlyRootFilesystem" => Setting::ReadOnlyRootFilesystem,
        "capabilities" if security.starts_with("capabilities.drop") => Setting::DropCapabilities(concrete_capability(value).into_iter().collect()),
        "capabilities" => needs_analyst("added capabilities"),
        "seccompProfile" => Setting::SeccompRuntimeDefault,
        "runAsNonRoot" | "runAsUser" | "runAsGroup" => non_root(),
        "" => needs_analyst("the securityContext"),
        other => needs_analyst(other),
    })
}

fn pod_setting(rest: &str) -> Option<Setting> {
    if rest == "automountServiceAccountToken" {
        return Some(Setting::NoServiceAccountToken);
    }
    if let Some(security) = rest.strip_prefix("securityContext") {
        return Some(match first_segment(security.trim_start_matches('.')) {
            "seccompProfile" => Setting::SeccompRuntimeDefault,
            "runAsNonRoot" | "runAsUser" | "runAsGroup" => non_root(),
            "" => needs_analyst("the pod securityContext"),
            other => needs_analyst(other),
        });
    }
    match first_segment(rest) {
        field @ ("hostPID" | "hostIPC" | "hostNetwork") => Some(needs_analyst(field)),
        "volumes" if rest.contains("hostPath") => Some(needs_analyst("a hostPath volume")),
        _ => None,
    }
}

fn needs_analyst(subject: &str) -> Setting {
    Setting::Review(format!("{subject} needs an analyst"))
}

fn non_root() -> Setting {
    Setting::Review("running as non-root needs an analyst because the image user is unknown".into())
}

fn first_segment(path: &str) -> &str {
    path.split(['.', '[']).next().unwrap_or_default()
}

fn concrete_capability(value: &str) -> Option<String> {
    let capability = normalize_capability(value);
    (!capability.is_empty() && value.trim() != PLACEHOLDER).then_some(capability)
}

fn normalize_capability(value: &str) -> String {
    let upper = value.trim().to_ascii_uppercase();
    upper.strip_prefix("CAP_").unwrap_or(&upper).to_string()
}

#[derive(Debug)]
struct Review {
    id: String,
    name: String,
    fixes: Vec<FixPath>,
    changes: Vec<ValueChange>,
    concerns: Vec<String>,
}

impl Review {
    fn new(control: &FailedControl) -> Review {
        Review { id: control.id.clone(), name: control.name.clone(), fixes: control.fixes.clone(), changes: Vec::new(), concerns: Vec::new() }
    }

    fn label(&self) -> String {
        format!("{} {}", self.id, self.name)
    }

    fn deterministic(&self) -> bool {
        self.concerns.is_empty() && !self.changes.is_empty()
    }

    fn concern(&mut self, concern: String) {
        if !self.concerns.contains(&concern) {
            self.concerns.push(concern);
        }
    }
}

fn plan(controls: &[Control], facts: &Facts) -> Vec<RemediationOption> {
    if controls.is_empty() {
        return Vec::new();
    }
    let Some(location) = choose_location(facts.locations) else {
        return Vec::new();
    };
    let Some(text) = facts.files.get(&location.path) else {
        return Vec::new();
    };
    if let Some(chart) = foreign_chart(location) {
        let note = format!("{chart} is not app-template, so an analyst must map the Kubescape paths to its values in {}", location.path);
        return vec![analyst_only(controls, note)];
    }
    let documents = match parse_documents(text) {
        Ok(documents) => documents,
        Err(error) => return vec![analyst_only(controls, format!("{} could not be read: {error:#}", location.path))],
    };
    let Some(site) = Site::new(location, &documents, facts.workload) else {
        return vec![analyst_only(controls, format!("The settings of {} were not found in {}", facts.workload.name, location.path))];
    };
    let reviewer = Reviewer {
        site,
        runtime: facts.evidence.runtime.as_ref().filter(|runtime| runtime.profile_complete),
        privileged: facts.evidence.workload.as_ref().is_some_and(|workload| workload.privileged),
        live: facts.live,
        api_addresses: facts.api_addresses,
    };
    let reviews: Vec<Review> = controls.iter().map(|entry| reviewer.review(entry)).collect();
    options(&facts.workload.name, &reviews, reviewer.site.guidance())
}

fn choose_location(locations: &[Location]) -> Option<&Location> {
    locations
        .iter()
        .find(|location| app_template(location))
        .or_else(|| locations.iter().find(|location| location.chart.is_none() && location.form != LocationForm::ChartDefault))
        .or_else(|| locations.first())
}

fn app_template(location: &Location) -> bool {
    match &location.chart {
        Some(chart) => chart.name == APP_TEMPLATE,
        None => location.values_path.as_deref().is_some_and(|path| controller_of(path).is_some()),
    }
}

fn foreign_chart(location: &Location) -> Option<String> {
    if app_template(location) {
        return None;
    }
    match (&location.chart, location.form) {
        (Some(chart), _) => Some(format!("The {} chart", chart.name)),
        (None, LocationForm::ChartDefault | LocationForm::HelmValues) => Some("The chart".into()),
        (None, _) => None,
    }
}

fn analyst_only(controls: &[Control], note: String) -> RemediationOption {
    let mut notes = vec![note];
    notes.extend(controls.iter().map(|entry| fix_note(&entry.control.id, &entry.control.fixes)));
    RemediationOption {
        id: option_id(controls.iter().map(|entry| entry.control.id.as_str())),
        action: ActionKind::Hardening,
        requires_analyst: true,
        notes,
        rank: 15,
        ..RemediationOption::default()
    }
}

fn options(workload: &str, reviews: &[Review], guidance: String) -> Vec<RemediationOption> {
    let deterministic: Vec<&Review> = reviews.iter().filter(|review| review.deterministic()).collect();
    let analyst: Vec<&Review> = reviews.iter().filter(|review| !review.concerns.is_empty()).collect();
    let mut options = Vec::new();
    if !deterministic.is_empty() {
        let labels: Vec<String> = deterministic.iter().map(|review| review.label()).collect();
        options.push(RemediationOption {
            id: option_id(deterministic.iter().map(|review| review.id.as_str())),
            action: ActionKind::Hardening,
            changes: merged_changes(&deterministic),
            notes: vec![format!("Fixes {} for {workload} without an analyst", labels.join(", "))],
            rank: 10,
            ..RemediationOption::default()
        });
    }
    if !analyst.is_empty() {
        let all: Vec<&Review> = deterministic.iter().chain(&analyst).copied().collect();
        let mut notes = vec![guidance];
        for review in &analyst {
            notes.push(format!("{}: {}", review.label(), review.concerns.join("; ")));
            notes.push(fix_note(&review.id, &review.fixes));
        }
        options.push(RemediationOption {
            id: option_id(all.iter().map(|review| review.id.as_str())),
            action: ActionKind::Hardening,
            requires_analyst: true,
            changes: merged_changes(&all),
            notes,
            rank: 15,
            ..RemediationOption::default()
        });
    }
    options
}

fn option_id<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    let ids: BTreeSet<&str> = ids.collect();
    format!("harden:{}", ids.into_iter().collect::<Vec<_>>().join("+"))
}

fn merged_changes(reviews: &[&Review]) -> Vec<ValueChange> {
    let mut merged: Vec<ValueChange> = Vec::new();
    for change in reviews.iter().flat_map(|review| &review.changes) {
        if !merged.iter().any(|known| known.file == change.file && known.document == change.document && known.key == change.key) {
            merged.push(change.clone());
        }
    }
    merged
}

fn fix_note(id: &str, fixes: &[FixPath]) -> String {
    let paths: Vec<String> = fixes
        .iter()
        .map(|fix| match fix.value.as_str() {
            "" => format!("{} is flagged", fix.path),
            PLACEHOLDER => format!("{} needs a value", fix.path),
            value => format!("{} = {value}", fix.path),
        })
        .collect();
    format!("{id} Kubescape paths: {}", paths.join(", "))
}

enum Shape {
    AppTemplate { values: String, controller: String },
    Manifest { pod: String },
}

struct Site<'a> {
    file: &'a str,
    document: Option<String>,
    root: &'a Node,
    shape: Shape,
}

impl<'a> Site<'a> {
    fn new(location: &'a Location, documents: &'a [Node], workload: &WorkloadRef) -> Option<Site<'a>> {
        if app_template(location) { Site::app_template(location, documents) } else { Site::manifest(location, documents, workload) }
    }

    fn app_template(location: &'a Location, documents: &'a [Node]) -> Option<Site<'a>> {
        let owner = location.owner.as_ref().filter(|owner| owner.kind == "HelmRelease").map(|owner| owner.name.as_str());
        let release = documents.iter().find(|document| {
            document.at("kind").and_then(Node::text) == Some("HelmRelease")
                && owner.is_none_or(|owner| document.at("metadata.name").and_then(Node::text) == Some(owner))
        });
        let (root, document, values) = match release {
            Some(release) => {
                let name = release.at("metadata.name").and_then(Node::text)?;
                (release, Some(format!("HelmRelease/{name}")), "spec.values".to_string())
            }
            None if documents.len() == 1 => (&documents[0], None, String::new()),
            None => return None,
        };
        let values_node = if values.is_empty() { Some(root) } else { root.at(&values) };
        let controllers = values_node?.get("controllers")?.entries();
        let controller = match location.values_path.as_deref().and_then(controller_of) {
            Some(controller) => controllers.iter().find(|(name, _)| name == controller)?.0.clone(),
            None => match controllers {
                [(only, _)] => only.clone(),
                _ => return None,
            },
        };
        Some(Site { file: &location.path, document, root, shape: Shape::AppTemplate { values, controller } })
    }

    fn manifest(location: &'a Location, documents: &'a [Node], workload: &WorkloadRef) -> Option<Site<'a>> {
        let root = documents.iter().find(|document| {
            document.at("kind").and_then(Node::text) == Some(workload.kind.as_str())
                && document.at("metadata.name").and_then(Node::text) == Some(workload.name.as_str())
        })?;
        let pod = match workload.kind.as_str() {
            "CronJob" => "spec.jobTemplate.spec.template.spec",
            "Pod" => "spec",
            _ => "spec.template.spec",
        };
        Some(Site {
            file: &location.path,
            document: Some(format!("{}/{}", workload.kind, workload.name)),
            root,
            shape: Shape::Manifest { pod: pod.to_string() },
        })
    }

    fn guidance(&self) -> String {
        let document = self.document.as_deref().map_or(String::new(), |document| format!(" in document {document}"));
        match &self.shape {
            Shape::AppTemplate { values, controller } => {
                format!("Edit {}{document}; the app-template controller is {}", self.file, join(values, &format!("controllers.{controller}")))
            }
            Shape::Manifest { pod } => format!("Edit {}{document}; the pod spec is {pod}", self.file),
        }
    }

    fn values_node(&self) -> Option<&'a Node> {
        match &self.shape {
            Shape::AppTemplate { values, .. } if values.is_empty() => Some(self.root),
            Shape::AppTemplate { values, .. } => self.root.at(values),
            Shape::Manifest { .. } => None,
        }
    }

    fn get(&self, key: &str) -> Option<&'a Node> {
        self.root.at(key)
    }

    fn shared(&self, key: &str) -> bool {
        self.root.shared_along(key)
    }

    fn change(&self, key: String, value: &str, reason: &str) -> ValueChange {
        ValueChange { file: self.file.to_string(), document: self.document.clone(), key, value: value.to_string(), reason: reason.to_string() }
    }

    fn container(&self, name: &str) -> Option<String> {
        match &self.shape {
            Shape::AppTemplate { values, controller } => ["containers", "initContainers"].into_iter().find_map(|list| {
                let key = join(values, &format!("controllers.{controller}.{list}"));
                let entries = self.root.at(&key)?.entries();
                entries.iter().find(|(id, node)| container_name(id, node) == name).map(|(id, _)| format!("{key}.{id}"))
            }),
            Shape::Manifest { pod } => ["containers", "initContainers"].into_iter().find_map(|list| {
                let key = format!("{pod}.{list}");
                let found = self.root.at(&key)?.items().iter().any(|item| item.get("name").and_then(Node::text) == Some(name));
                found.then(|| format!("{key}[name={name}]"))
            }),
        }
    }

    fn only_container(&self, list: &str) -> Option<String> {
        let names: Vec<String> = match &self.shape {
            Shape::AppTemplate { values, controller } => {
                let entries = self.root.at(&join(values, &format!("controllers.{controller}.{list}")))?.entries();
                entries.iter().map(|(id, node)| container_name(id, node).to_string()).collect()
            }
            Shape::Manifest { pod } => {
                let items = self.root.at(&format!("{pod}.{list}"))?.items();
                items.iter().filter_map(|item| item.get("name").and_then(Node::text)).map(str::to_string).collect()
            }
        };
        match names.as_slice() {
            [name] => Some(name.clone()),
            _ => None,
        }
    }

    fn mounts(&self, container_key: &str) -> Vec<String> {
        match &self.shape {
            Shape::AppTemplate { controller, .. } => {
                let container = container_key.rsplit('.').next().unwrap_or_default();
                self.values_node().map(|values| app_template_mounts(values, Some((controller.as_str(), container)))).unwrap_or_default()
            }
            Shape::Manifest { .. } => self
                .get(&format!("{container_key}.volumeMounts"))
                .map(|mounts| mounts.items().iter().filter_map(|mount| mount.get("mountPath").and_then(Node::text)).map(str::to_string).collect())
                .unwrap_or_default(),
        }
    }

    fn tmp_volume(&self, container: &str, reason: &str) -> Result<ValueChange, String> {
        let Shape::AppTemplate { values, .. } = &self.shape else {
            return Err(format!("{container} writes to /tmp, which needs an emptyDir volume in the manifest"));
        };
        let Some(node) = self.values_node() else {
            return Err(format!("{container} writes to /tmp and the values have no persistence section to extend"));
        };
        if node.at("persistence.tmp").is_some() || app_template_mounts(node, None).iter().any(|path| path.trim_end_matches('/') == "/tmp") {
            return Err(format!("{container} writes to /tmp, but a volume named tmp or mounted at /tmp exists without reaching it"));
        }
        Ok(self.change(join(values, "persistence.tmp"), "{type: emptyDir}", reason))
    }

    fn seccomp_key(&self, container_key: Option<&str>) -> String {
        match &self.shape {
            Shape::AppTemplate { values, controller } => {
                let pod = join(values, &format!("controllers.{controller}.pod.securityContext"));
                if self.get(&pod).is_some() { format!("{pod}.seccompProfile.type") } else { join(values, "defaultPodOptions.securityContext.seccompProfile.type") }
            }
            Shape::Manifest { pod } => match container_key {
                Some(key) => format!("{key}.securityContext.seccompProfile.type"),
                None => format!("{pod}.securityContext.seccompProfile.type"),
            },
        }
    }

    fn pod_seccomp(&self) -> Option<&'a str> {
        let key = match &self.shape {
            Shape::AppTemplate { values, controller } => {
                let pod = join(values, &format!("controllers.{controller}.pod.securityContext"));
                if self.get(&pod).is_some() { pod } else { join(values, "defaultPodOptions.securityContext") }
            }
            Shape::Manifest { pod } => format!("{pod}.securityContext"),
        };
        self.get(&format!("{key}.seccompProfile.type")).and_then(Node::text).filter(|text| !text.is_empty())
    }

    fn automount(&self) -> (String, Option<bool>) {
        match &self.shape {
            Shape::AppTemplate { values, controller } => {
                let key = join(values, &format!("controllers.{controller}.pod.automountServiceAccountToken"));
                let current = flag(self.get(&key)).or_else(|| flag(self.get(&join(values, "defaultPodOptions.automountServiceAccountToken"))));
                (key, current)
            }
            Shape::Manifest { pod } => {
                let key = format!("{pod}.automountServiceAccountToken");
                let current = flag(self.get(&key));
                (key, current)
            }
        }
    }
}

fn controller_of(values_path: &str) -> Option<&str> {
    let mut parts = values_path.split('.');
    match (parts.next(), parts.next()) {
        (Some("controllers"), Some(controller)) if !controller.is_empty() => Some(controller),
        _ => None,
    }
}

fn container_name<'n>(id: &'n str, node: &'n Node) -> &'n str {
    node.get("nameOverride").and_then(Node::text).filter(|name| !name.is_empty()).unwrap_or(id)
}

fn join(prefix: &str, path: &str) -> String {
    if prefix.is_empty() { path.to_string() } else { format!("{prefix}.{path}") }
}

fn app_template_mounts(values: &Node, only: Option<(&str, &str)>) -> Vec<String> {
    let mut mounts = Vec::new();
    for (identifier, item) in values.get("persistence").map(Node::entries).unwrap_or_default() {
        if flag(item.get("enabled")) == Some(false) {
            continue;
        }
        let default = match item.get("type").and_then(Node::text) {
            Some("hostPath") => item.get("hostPath").and_then(Node::text).unwrap_or_default().to_string(),
            _ => format!("/{identifier}"),
        };
        let global = item.get("globalMounts").map(Node::items).unwrap_or_default();
        let advanced = item.get("advancedMounts").map(Node::entries).unwrap_or_default();
        if global.is_empty() && advanced.is_empty() {
            mounts.push(default);
            continue;
        }
        let selected: Vec<&Node> = advanced
            .iter()
            .filter(|(controller, _)| only.is_none_or(|(wanted, _)| wanted == controller))
            .flat_map(|(_, containers)| containers.entries())
            .filter(|(container, _)| only.is_none_or(|(_, wanted)| wanted == container))
            .flat_map(|(_, list)| list.items())
            .collect();
        for mount in global.iter().chain(selected) {
            mounts.push(mount.get("path").and_then(Node::text).map_or_else(|| default.clone(), str::to_string));
        }
    }
    mounts
}

struct ContainerSite {
    name: String,
    key: String,
}

impl ContainerSite {
    fn field(&self, path: &str) -> String {
        format!("{}.securityContext.{path}", self.key)
    }
}

enum Outcome {
    Changes(Vec<ValueChange>),
    Done,
    Analyst(String),
}

struct Reviewer<'a> {
    site: Site<'a>,
    runtime: Option<&'a RuntimeFacts>,
    privileged: bool,
    live: Option<&'a Value>,
    api_addresses: Option<&'a [String]>,
}

impl Reviewer<'_> {
    fn review(&self, entry: &Control) -> Review {
        let mut review = Review::new(entry.control);
        let reason = format!("Kubescape {} {}", entry.control.id, entry.control.name);
        for fix in &entry.fixes {
            match self.outcome(entry.control, fix, &reason) {
                Outcome::Changes(changes) => {
                    if fix.placeholder {
                        review.concern(format!("Kubescape gives no value, so {} is only a suggestion", suggestion(&changes)));
                    }
                    review.changes.extend(changes);
                }
                Outcome::Done => {}
                Outcome::Analyst(concern) => review.concern(concern),
            }
        }
        if let Some(change) = review.changes.iter().find(|change| self.site.shared(&change.key)) {
            let concern = format!("{} is shared through a YAML anchor, alias or merge key", short_key(&change.key));
            review.concern(concern);
        }
        review
    }

    fn outcome(&self, control: &FailedControl, fix: &Fix, reason: &str) -> Outcome {
        match (&fix.container, &fix.setting) {
            (_, Setting::Review(concern)) => Outcome::Analyst(concern.clone()),
            (Some(path), setting) => self.container_outcome(control, path, setting, reason),
            (None, Setting::SeccompRuntimeDefault) => self.seccomp(None, reason),
            (None, Setting::NoServiceAccountToken) => self.service_account_token(reason),
            (None, _) => Outcome::Analyst("Kubescape named no container for a container setting".into()),
        }
    }

    fn container_outcome(&self, control: &FailedControl, path: &str, setting: &Setting, reason: &str) -> Outcome {
        let Some(name) = self.container_name(control, path) else {
            return Outcome::Analyst(format!("the container at {path} is unknown"));
        };
        let Some(key) = self.site.container(&name) else {
            return Outcome::Analyst(format!("container {name} is not in {}", self.site.file));
        };
        let container = ContainerSite { name, key };
        if self.site.shared(&format!("{}.securityContext", container.key)) {
            return Outcome::Analyst(format!("the settings of {} are shared through a YAML anchor, alias or merge key", container.name));
        }
        if self.privileged || flag(self.site.get(&container.field("privileged"))) == Some(true) {
            return Outcome::Analyst(format!("{} runs privileged", container.name));
        }
        match setting {
            Setting::NoPrivilegeEscalation => self.no_privilege_escalation(&container, reason),
            Setting::ReadOnlyRootFilesystem => self.read_only_root(&container, reason),
            Setting::DropCapabilities(suggested) => self.drop_capabilities(&container, suggested, reason),
            Setting::SeccompRuntimeDefault => self.seccomp(Some(&container), reason),
            Setting::NoServiceAccountToken => self.service_account_token(reason),
            Setting::Review(concern) => Outcome::Analyst(concern.clone()),
        }
    }

    fn container_name(&self, control: &FailedControl, path: &str) -> Option<String> {
        control
            .container
            .clone()
            .or_else(|| self.live.and_then(|live| live_container_name(live, path)))
            .or_else(|| self.site.only_container(path.rsplit('.').next()?.split('[').next()?))
    }

    fn capabilities(&self, container: &ContainerSite, list: &str) -> Vec<String> {
        texts(self.site.get(&container.field(&format!("capabilities.{list}")))).iter().map(|value| normalize_capability(value)).collect()
    }

    fn no_privilege_escalation(&self, container: &ContainerSite, reason: &str) -> Outcome {
        let key = container.field("allowPrivilegeEscalation");
        match flag(self.site.get(&key)) {
            Some(false) => return Outcome::Done,
            Some(true) => return Outcome::Analyst(format!("{} sets allowPrivilegeEscalation to true", container.name)),
            None => {}
        }
        if self.capabilities(container, "add").iter().any(|capability| capability == "SYS_ADMIN") {
            return Outcome::Analyst(format!("{} adds SYS_ADMIN, which needs privilege escalation", container.name));
        }
        if let Some(tool) = self.runtime.and_then(setuid_tool) {
            return Outcome::Analyst(format!("{} runs {tool}, which needs privilege escalation", container.name));
        }
        Outcome::Changes(vec![self.site.change(key, "false", reason)])
    }

    fn read_only_root(&self, container: &ContainerSite, reason: &str) -> Outcome {
        let key = container.field("readOnlyRootFilesystem");
        match flag(self.site.get(&key)) {
            Some(true) => return Outcome::Done,
            Some(false) => return Outcome::Analyst(format!("{} sets readOnlyRootFilesystem to false", container.name)),
            None => {}
        }
        let Some(runtime) = self.runtime.filter(|runtime| runtime.writes.len() < EVIDENCE_LIMIT) else {
            return Outcome::Analyst(format!("no complete list of runtime writes shows where {} writes", container.name));
        };
        let mounts = self.site.mounts(&container.key);
        let unmounted: Vec<&str> = runtime
            .writes
            .iter()
            .map(String::as_str)
            .filter(|path| !SYSTEM_PATHS.iter().copied().chain(mounts.iter().map(String::as_str)).any(|directory| under(path, directory)))
            .collect();
        if let Some(path) = unmounted.iter().find(|path| !under(path, "/tmp")) {
            return Outcome::Analyst(format!("{} writes to {path}, which is not on a volume", container.name));
        }
        let mut changes = vec![self.site.change(key, "true", reason)];
        if !unmounted.is_empty() {
            match self.site.tmp_volume(&container.name, reason) {
                Ok(change) => changes.push(change),
                Err(concern) => return Outcome::Analyst(concern),
            }
        }
        Outcome::Changes(changes)
    }

    fn drop_capabilities(&self, container: &ContainerSite, suggested: &[String], reason: &str) -> Outcome {
        let dropped = self.capabilities(container, "drop");
        if dropped.iter().any(|capability| capability == "ALL") {
            return Outcome::Done;
        }
        let drop_key = container.field("capabilities.drop");
        if let Some(runtime) = self.runtime.filter(|runtime| runtime.capabilities.len() < EVIDENCE_LIMIT) {
            let added = self.capabilities(container, "add");
            let mut changes = vec![self.site.change(drop_key, "[ALL]", reason)];
            let needed = add_back(runtime, &added, &dropped);
            if needed.len() > added.len() {
                changes.push(self.site.change(container.field("capabilities.add"), &flow(&needed), reason));
            }
            return Outcome::Changes(changes);
        }
        if suggested.is_empty() {
            return Outcome::Analyst(format!("no complete runtime profile shows which capabilities {} needs", container.name));
        }
        if suggested.iter().any(|capability| capability == "ALL") {
            return Outcome::Changes(vec![self.site.change(drop_key, "[ALL]", reason)]);
        }
        let mut merged = dropped.clone();
        merged.extend(suggested.iter().filter(|capability| !dropped.contains(capability)).cloned());
        if merged.len() > dropped.len() { Outcome::Changes(vec![self.site.change(drop_key, &flow(&merged), reason)]) } else { Outcome::Done }
    }

    fn seccomp(&self, container: Option<&ContainerSite>, reason: &str) -> Outcome {
        let own = container.and_then(|container| self.site.get(&container.field("seccompProfile.type"))).and_then(Node::text).filter(|text| !text.is_empty());
        let pod = self.site.pod_seccomp();
        if let Some(other) = [own, pod].into_iter().flatten().find(|kind| *kind != RUNTIME_DEFAULT) {
            return Outcome::Analyst(format!("seccompProfile is set to {other}"));
        }
        if own.is_some() || pod.is_some() {
            return Outcome::Done;
        }
        let key = self.site.seccomp_key(container.map(|container| container.key.as_str()));
        Outcome::Changes(vec![self.site.change(key, RUNTIME_DEFAULT, reason)])
    }

    fn service_account_token(&self, reason: &str) -> Outcome {
        let (key, current) = self.site.automount();
        match current {
            Some(false) => return Outcome::Done,
            Some(true) => return Outcome::Analyst("automountServiceAccountToken is set to true".into()),
            None => {}
        }
        let Some(runtime) = self.runtime.filter(|runtime| runtime.egress.len() < EVIDENCE_LIMIT) else {
            return Outcome::Analyst("no complete list of runtime connections shows whether the workload calls the Kubernetes API".into());
        };
        let Some(addresses) = self.api_addresses else {
            return Outcome::Analyst("the Kubernetes API addresses could not be read".into());
        };
        if reaches_api(&runtime.egress, addresses) {
            return Outcome::Analyst("the workload talks to the Kubernetes API".into());
        }
        Outcome::Changes(vec![self.site.change(key, "false", reason)])
    }
}

fn suggestion(changes: &[ValueChange]) -> String {
    changes.iter().map(|change| format!("{} = {}", short_key(&change.key), change.value)).collect::<Vec<_>>().join(", ")
}

fn add_back(runtime: &RuntimeFacts, added: &[String], dropped: &[String]) -> Vec<String> {
    let used: BTreeSet<String> = runtime
        .capabilities
        .iter()
        .map(|capability| normalize_capability(capability))
        .filter(|capability| DEFAULT_CAPABILITIES.contains(&capability.as_str()) && !dropped.contains(capability) && !added.contains(capability))
        .collect();
    added.iter().cloned().chain(used).collect()
}

fn setuid_tool(runtime: &RuntimeFacts) -> Option<&str> {
    runtime.execs.iter().find_map(|exec| {
        let program = exec.split_whitespace().next()?;
        let name = program.rsplit('/').next()?;
        SETUID_TOOLS.contains(&name).then_some(name)
    })
}

fn reaches_api(egress: &[String], addresses: &[String]) -> bool {
    egress.iter().map(|entry| entry.to_ascii_lowercase()).any(|entry| {
        let target = entry.split_whitespace().next().unwrap_or_default();
        API_ENTITIES.contains(&target)
            || API_MARKERS.iter().any(|marker| entry.contains(marker))
            || addresses.iter().any(|address| !address.is_empty() && entry.contains(&address.to_ascii_lowercase()))
    })
}

fn under(path: &str, directory: &str) -> bool {
    let directory = directory.trim_end_matches('/');
    directory.is_empty() || path == directory || path.strip_prefix(directory).is_some_and(|rest| rest.starts_with('/'))
}

fn flow(items: &[String]) -> String {
    format!("[{}]", items.join(", "))
}

fn flag(node: Option<&Node>) -> Option<bool> {
    match node?.text()?.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn texts(node: Option<&Node>) -> Vec<String> {
    node.map(|node| node.items().iter().filter_map(Node::text).map(str::to_string).collect()).unwrap_or_default()
}

fn live_container_name(live: &Value, container_path: &str) -> Option<String> {
    let container = container_path.split('.').try_fold(live, |node, segment| match segment.split_once('[') {
        Some((key, index)) => node.get(key)?.get(index.strip_suffix(']')?.parse::<usize>().ok()?),
        None => node.get(segment),
    })?;
    container.get("name")?.as_str().map(str::to_string)
}

#[derive(Clone, Debug, PartialEq)]
enum Content {
    Scalar(String),
    Map(Vec<(String, Node)>),
    Seq(Vec<Node>),
    Alias,
}

#[derive(Clone, Debug, PartialEq)]
struct Node {
    shared: bool,
    content: Content,
}

#[derive(Clone, Debug, PartialEq)]
enum Segment {
    Key(String),
    Index(usize),
    Match(String, String),
    Append,
}

impl Node {
    fn empty() -> Node {
        Node { shared: false, content: Content::Scalar(String::new()) }
    }

    fn get(&self, key: &str) -> Option<&Node> {
        self.entries().iter().find(|(name, _)| name == key).map(|(_, node)| node)
    }

    fn entries(&self) -> &[(String, Node)] {
        match &self.content {
            Content::Map(entries) => entries,
            _ => &[],
        }
    }

    fn items(&self) -> &[Node] {
        match &self.content {
            Content::Seq(items) => items,
            _ => &[],
        }
    }

    fn text(&self) -> Option<&str> {
        match &self.content {
            Content::Scalar(text) => Some(text),
            _ => None,
        }
    }

    fn child(&self, segment: &Segment) -> Option<&Node> {
        match segment {
            Segment::Key(key) => self.get(key),
            Segment::Index(index) => self.items().get(*index),
            Segment::Match(field, value) => self.items().iter().find(|item| item.get(field).and_then(Node::text) == Some(value.as_str())),
            Segment::Append => None,
        }
    }

    fn at(&self, key: &str) -> Option<&Node> {
        segments(key).iter().try_fold(self, |node, segment| node.child(segment))
    }

    fn shared_along(&self, key: &str) -> bool {
        let mut node = self;
        for segment in segments(key) {
            if node.shared {
                return true;
            }
            match node.child(&segment) {
                Some(child) => node = child,
                None => return false,
            }
        }
        node.shared
    }
}

fn segments(key: &str) -> Vec<Segment> {
    let mut found = Vec::new();
    for part in key.split('.').filter(|part| !part.is_empty()) {
        let mut pieces = part.split('[');
        if let Some(name) = pieces.next().filter(|name| !name.is_empty()) {
            found.push(Segment::Key(name.to_string()));
        }
        for piece in pieces {
            let inner = piece.trim_end_matches(']');
            found.push(match inner.split_once('=') {
                Some((field, value)) => Segment::Match(field.to_string(), value.to_string()),
                None if inner == "+" => Segment::Append,
                None => inner.parse::<usize>().map_or_else(|_| Segment::Key(inner.to_string()), Segment::Index),
            });
        }
    }
    found
}

fn parse_documents(text: &str) -> anyhow::Result<Vec<Node>> {
    let events: Vec<Event> = Parser::new_from_str(text)
        .map(|item| item.map(|(event, _)| event))
        .collect::<Result<_, _>>()
        .map_err(|error| anyhow!("invalid YAML: {error}"))?;
    let mut cursor = 0;
    let mut documents = Vec::new();
    while let Some(event) = events.get(cursor) {
        cursor += 1;
        if matches!(event, Event::DocumentStart { .. }) {
            documents.push(read_node(&events, &mut cursor));
        }
    }
    Ok(documents)
}

fn starts_node(event: &Event) -> bool {
    matches!(event, Event::Scalar { .. } | Event::Alias { .. } | Event::SequenceStart { .. } | Event::MappingStart { .. })
}

fn structural(event: &Event) -> bool {
    starts_node(event)
        || matches!(
            event,
            Event::SequenceEnd { .. }
                | Event::MappingEnd { .. }
                | Event::DocumentStart { .. }
                | Event::DocumentEnd { .. }
                | Event::StreamStart { .. }
                | Event::StreamEnd { .. }
        )
}

fn peek<'e, 'i>(events: &'e [Event<'i>], cursor: &mut usize) -> Option<&'e Event<'i>> {
    while events.get(*cursor).is_some_and(|event| !structural(event)) {
        *cursor += 1;
    }
    events.get(*cursor)
}

fn read_node(events: &[Event], cursor: &mut usize) -> Node {
    let Some(event) = peek(events, cursor).filter(|event| starts_node(event)) else {
        return Node::empty();
    };
    *cursor += 1;
    match event {
        Event::Scalar { value, anchor_id, .. } => Node { shared: *anchor_id != 0, content: Content::Scalar(value.to_string()) },
        Event::SequenceStart { anchor_id, .. } => read_sequence(events, cursor, *anchor_id != 0),
        Event::MappingStart { anchor_id, .. } => read_mapping(events, cursor, *anchor_id != 0),
        _ => Node { shared: true, content: Content::Alias },
    }
}

fn read_sequence(events: &[Event], cursor: &mut usize, shared: bool) -> Node {
    let mut items = Vec::new();
    while let Some(event) = peek(events, cursor) {
        if !starts_node(event) {
            if matches!(event, Event::SequenceEnd { .. }) {
                *cursor += 1;
            }
            break;
        }
        items.push(read_node(events, cursor));
    }
    Node { shared, content: Content::Seq(items) }
}

fn read_mapping(events: &[Event], cursor: &mut usize, anchored: bool) -> Node {
    let mut entries = Vec::new();
    let mut shared = anchored;
    while let Some(event) = peek(events, cursor) {
        if !starts_node(event) {
            if matches!(event, Event::MappingEnd { .. }) {
                *cursor += 1;
            }
            break;
        }
        let key = read_node(events, cursor);
        let value = read_node(events, cursor);
        let name = key.text().unwrap_or_default().to_string();
        shared |= name == "<<";
        entries.push((name, value));
    }
    Node { shared, content: Content::Map(entries) }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::{ChartRef, FindingSpec, ObjectRef, WorkloadFacts};

    const RELEASE_PATH: &str = "k8s/apps/default/web/app/helmrelease.yaml";
    const MANIFEST_PATH: &str = "k8s/apps/default/web/app/deployment.yaml";
    const PREFIX: &str = "spec.values.controllers.web";
    const RELEASE: &str = r#"---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: &app web
spec:
  chartRef:
    kind: OCIRepository
    name: *app
  values:
    controllers:
      web:
        pod:
          securityContext:
            runAsUser: 568
        containers:
          app:
            image:
              repository: ghcr.io/example/web
              tag: 1.0.0
          sidecar:
            nameOverride: helper
            image:
              repository: ghcr.io/example/helper
              tag: 1.0.0
            securityContext:
              allowPrivilegeEscalation: true
    persistence:
      config:
        existingClaim: web
      cache:
        type: emptyDir
        advancedMounts:
          web:
            app:
              - path: /cache
"#;
    const SHARED: &str = r#"---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: web
spec:
  values:
    controllers:
      web:
        containers:
          app: &container
            image:
              repository: ghcr.io/example/web
          worker: *container
          merged:
            <<: *container
            args: [run]
"#;
    const MANIFEST: &str = r#"---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      containers:
        - name: web
          image: ghcr.io/example/web:1.0.0
        - name: sidecar
          image: ghcr.io/example/helper:1.0.0
          volumeMounts:
            - name: data
              mountPath: /data
"#;

    fn workload() -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "default".into(), name: "web".into(), container: None }
    }

    fn release_location() -> Location {
        Location {
            platform: "flux".into(),
            form: LocationForm::HelmValues,
            path: RELEASE_PATH.into(),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("default".into()), name: "web".into() }),
            values_path: Some("controllers.web.containers.app".into()),
            chart: Some(ChartRef { name: APP_TEMPLATE.into(), version: "5.3.0".into(), repository: "oci://ghcr.io/bjw-s-labs/helm".into(), source_path: None }),
        }
    }

    fn manifest_location() -> Location {
        Location { platform: "flux".into(), form: LocationForm::Manifest, path: MANIFEST_PATH.into(), ..Location::default() }
    }

    fn fix(path: &str, value: &str) -> FixPath {
        FixPath { path: format!("spec.template.spec.{path}"), value: value.into() }
    }

    fn control(id: &str, container: Option<&str>, fixes: Vec<FixPath>) -> FailedControl {
        FailedControl { id: id.into(), name: format!("Control {id}"), severity: "High".into(), container: container.map(Into::into), fixes }
    }

    fn escalation(container: &str, index: usize) -> FailedControl {
        let fixes = vec![
            fix(&format!("containers[{index}].securityContext.allowPrivilegeEscalation"), "false"),
            fix(&format!("containers[{index}].securityContext.privileged"), "false"),
        ];
        control("C-0016", Some(container), fixes)
    }

    fn immutable(container: &str, index: usize) -> FailedControl {
        control("C-0017", Some(container), vec![fix(&format!("containers[{index}].securityContext.readOnlyRootFilesystem"), "true")])
    }

    fn seccomp_control() -> FailedControl {
        control("C-0210", Some("app"), vec![fix("containers[0].securityContext.seccompProfile.type", RUNTIME_DEFAULT)])
    }

    fn linux_hardening() -> FailedControl {
        control("C-0055", Some("app"), vec![fix("containers[0].securityContext.seccompProfile", PLACEHOLDER)])
    }

    fn net_raw(value: &str) -> FailedControl {
        control("C-0211", Some("app"), vec![fix("containers[0].securityContext.capabilities.drop[0]", value)])
    }

    fn non_root_control() -> FailedControl {
        control("C-0013", Some("app"), vec![fix("containers[0].securityContext.runAsNonRoot", "true")])
    }

    fn token() -> FailedControl {
        control("C-0034", None, vec![fix("automountServiceAccountToken", "false")])
    }

    fn runtime(writes: &[&str], capabilities: &[&str], egress: &[&str]) -> Evidence {
        let strings = |items: &[&str]| items.iter().map(|item| item.to_string()).collect();
        Evidence {
            runtime: Some(RuntimeFacts {
                profile_complete: true,
                writes: strings(writes),
                capabilities: strings(capabilities),
                egress: strings(egress),
                ..RuntimeFacts::default()
            }),
            ..Evidence::default()
        }
    }

    fn findings(controls: Vec<FailedControl>) -> Vec<Finding> {
        vec![Finding::new("posture", FindingSpec { source: "kubescape".into(), kind: FindingType::Posture, controls, ..FindingSpec::default() })]
    }

    struct Case {
        files: Files,
        locations: Vec<Location>,
        evidence: Evidence,
        live: Option<Value>,
        addresses: Option<Vec<String>>,
    }

    impl Case {
        fn release(text: &str, evidence: Evidence) -> Case {
            Case { files: Files::from([(RELEASE_PATH.to_string(), text.to_string())]), locations: vec![release_location()], evidence, live: None, addresses: None }
        }

        fn manifest(text: &str, evidence: Evidence) -> Case {
            Case { files: Files::from([(MANIFEST_PATH.to_string(), text.to_string())]), locations: vec![manifest_location()], evidence, live: None, addresses: None }
        }

        fn options(&self, controls: Vec<FailedControl>) -> Vec<RemediationOption> {
            let findings = findings(controls);
            let workload = workload();
            let facts = Facts {
                workload: &workload,
                locations: &self.locations,
                files: &self.files,
                evidence: &self.evidence,
                live: self.live.as_ref(),
                api_addresses: self.addresses.as_deref(),
            };
            plan(&relevant_controls(&findings), &facts)
        }
    }

    fn values(option: &RemediationOption) -> BTreeMap<String, String> {
        option.changes.iter().map(|change| (change.key.clone(), change.value.clone())).collect()
    }

    fn container_key(container: &str, field: &str) -> String {
        format!("{PREFIX}.containers.{container}.securityContext.{field}")
    }

    fn pod_seccomp_key() -> String {
        format!("{PREFIX}.pod.securityContext.seccompProfile.type")
    }

    #[test]
    fn classifies_kubescape_paths() {
        let setting = |path: &str, value: &str| classify(&fix(path, value)).map(|fix| fix.setting);
        let review = |path: &str, value: &str| matches!(setting(path, value), Some(Setting::Review(_)));
        assert_eq!(setting("containers[0].securityContext.allowPrivilegeEscalation", "false"), Some(Setting::NoPrivilegeEscalation));
        assert_eq!(setting("containers[0].securityContext.privileged", "false"), None);
        assert!(review("containers[1].securityContext.privileged", ""));
        assert_eq!(setting("containers[0].securityContext.readOnlyRootFilesystem", "true"), Some(Setting::ReadOnlyRootFilesystem));
        assert_eq!(setting("containers[0].securityContext.capabilities.drop[0]", "NET_RAW"), Some(Setting::DropCapabilities(vec!["NET_RAW".into()])));
        assert_eq!(setting("containers[0].securityContext.capabilities.drop[0]", PLACEHOLDER), Some(Setting::DropCapabilities(Vec::new())));
        assert!(review("containers[0].securityContext.capabilities.add[0]", ""));
        assert_eq!(setting("containers[0].securityContext.seccompProfile", PLACEHOLDER), Some(Setting::SeccompRuntimeDefault));
        assert_eq!(setting("securityContext.seccompProfile.type", RUNTIME_DEFAULT), Some(Setting::SeccompRuntimeDefault));
        assert!(review("containers[0].securityContext.runAsNonRoot", "true"));
        assert!(review("containers[0].securityContext.seLinuxOptions", PLACEHOLDER));
        assert!(review("securityContext.fsGroup", PLACEHOLDER));
        assert_eq!(setting("automountServiceAccountToken", "false"), Some(Setting::NoServiceAccountToken));
        assert!(review("hostNetwork", ""));
        assert!(review("volumes[0].hostPath.path", ""));
        assert!(review("containers[0].ports[0].hostPort", ""));
        assert_eq!(setting("containers[0].resources.limits.cpu", PLACEHOLDER), None);
        assert_eq!(setting("containers[0].env[0].value", ""), None);
        assert!(classify(&fix("containers[0].securityContext.seccompProfile", PLACEHOLDER)).is_some_and(|fix| fix.placeholder));
        assert!(classify(&fix("containers[0].securityContext.readOnlyRootFilesystem", "true")).is_some_and(|fix| !fix.placeholder));
        let cron = classify(&FixPath { path: "spec.jobTemplate.spec.template.spec.initContainers[0].securityContext.readOnlyRootFilesystem".into(), value: "true".into() });
        assert_eq!(cron.and_then(|fix| fix.container).as_deref(), Some("spec.jobTemplate.spec.template.spec.initContainers[0]"));
    }

    #[test]
    fn maps_controls_to_app_template_values() {
        let evidence = runtime(&["/config/web.db", "/cache/x", "/tmp/upload", "/proc/self/oom_score_adj"], &["CHOWN", "NET_ADMIN", "CAP_SETUID"], &[]);
        let options = Case::release(RELEASE, evidence).options(vec![escalation("app", 0), immutable("app", 0), seccomp_control(), net_raw("NET_RAW")]);
        assert_eq!(options.len(), 1);
        let option = &options[0];
        assert_eq!(option.id, "harden:C-0016+C-0017+C-0210+C-0211");
        assert_eq!(option.action, ActionKind::Hardening);
        assert!(!option.requires_analyst);
        assert!(option.changes.iter().all(|change| change.file == RELEASE_PATH && change.document.as_deref() == Some("HelmRelease/web")));
        let expected = BTreeMap::from([
            (container_key("app", "allowPrivilegeEscalation"), "false".to_string()),
            (container_key("app", "readOnlyRootFilesystem"), "true".to_string()),
            ("spec.values.persistence.tmp".to_string(), "{type: emptyDir}".to_string()),
            (pod_seccomp_key(), RUNTIME_DEFAULT.to_string()),
            (container_key("app", "capabilities.drop"), "[ALL]".to_string()),
            (container_key("app", "capabilities.add"), "[CHOWN, SETUID]".to_string()),
        ]);
        assert_eq!(values(option), expected);
    }

    #[test]
    fn placeholder_values_need_an_analyst() {
        let options = Case::release(RELEASE, Evidence::default()).options(vec![linux_hardening()]);
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].id, "harden:C-0055");
        assert!(options[0].requires_analyst);
        assert_eq!(values(&options[0]), BTreeMap::from([(pod_seccomp_key(), RUNTIME_DEFAULT.to_string())]));
        assert!(options[0].notes.iter().any(|note| note.contains("Kubescape gives no value")));
        assert!(options[0].notes.iter().any(|note| note.contains("needs a value")));
        let complete = runtime(&[], &["CHOWN"], &[]);
        let drops = Case::release(RELEASE, complete).options(vec![net_raw(PLACEHOLDER)]);
        assert!(drops.iter().all(|option| option.requires_analyst));
        assert_eq!(values(&drops[0]).get(&container_key("app", "capabilities.drop")).map(String::as_str), Some("[ALL]"));
    }

    #[test]
    fn seccomp_goes_to_the_default_pod_options_without_a_controller_override() {
        let release = RELEASE.replace("        pod:\n          securityContext:\n            runAsUser: 568\n", "");
        let options = Case::release(&release, Evidence::default()).options(vec![seccomp_control()]);
        assert_eq!(values(&options[0]), BTreeMap::from([("spec.values.defaultPodOptions.securityContext.seccompProfile.type".to_string(), RUNTIME_DEFAULT.to_string())]));
        let unconfined = RELEASE.replace("runAsUser: 568", "seccompProfile:\n              type: Unconfined");
        let options = Case::release(&unconfined, Evidence::default()).options(vec![seccomp_control()]);
        assert_eq!(options.len(), 1);
        assert!(options[0].requires_analyst);
        assert!(options[0].notes.iter().any(|note| note.contains("Unconfined")));
        let already = RELEASE.replace("runAsUser: 568", "seccompProfile:\n              type: RuntimeDefault");
        assert!(Case::release(&already, Evidence::default()).options(vec![seccomp_control()]).is_empty());
    }

    #[test]
    fn analyst_controls_get_their_own_option() {
        let options = Case::release(RELEASE, Evidence::default()).options(vec![escalation("app", 0), non_root_control()]);
        assert_eq!(options.len(), 2);
        assert_eq!(options[0].id, "harden:C-0016");
        assert!(!options[0].requires_analyst);
        assert_eq!(options[1].id, "harden:C-0013+C-0016");
        assert!(options[1].requires_analyst);
        assert_eq!(options[1].changes, options[0].changes);
        assert!(options[1].notes.iter().any(|note| note.contains("non-root")));
        assert!(options[1].notes.iter().any(|note| note.contains("runAsNonRoot = true")));
        assert!(options[1].notes[0].contains("HelmRelease/web"));
    }

    #[test]
    fn read_only_root_filesystem_needs_writes_on_volumes() {
        let outside = Case::release(RELEASE, runtime(&["/config/web.db", "/app/data/state"], &[], &[])).options(vec![immutable("app", 0)]);
        assert!(outside[0].requires_analyst);
        assert!(outside[0].notes.iter().any(|note| note.contains("/app/data/state")));
        assert!(Case::release(RELEASE, Evidence::default()).options(vec![immutable("app", 0)])[0].requires_analyst);
        let tmp = "    persistence:\n      tmp:\n        type: emptyDir\n        advancedMounts:\n          other:\n            app:\n              - path: /tmp\n";
        let elsewhere = RELEASE.replace("    persistence:\n", tmp);
        assert!(Case::release(&elsewhere, runtime(&["/tmp/upload"], &[], &[])).options(vec![immutable("app", 0)])[0].requires_analyst);
        let covered = elsewhere.replace("          other:", "          web:");
        let options = Case::release(&covered, runtime(&["/tmp/upload"], &[], &[])).options(vec![immutable("app", 0)]);
        assert_eq!(values(&options[0]), BTreeMap::from([(container_key("app", "readOnlyRootFilesystem"), "true".to_string())]));
        let many: Vec<String> = (0..EVIDENCE_LIMIT).map(|index| format!("/config/{index}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(Case::release(RELEASE, runtime(&many, &[], &[])).options(vec![immutable("app", 0)])[0].requires_analyst);
    }

    #[test]
    fn capability_drops_keep_existing_entries() {
        let existing = "            securityContext:\n              capabilities:\n                drop: [MKNOD]\n            image:\n              repository: ghcr.io/example/web\n";
        let dropped = RELEASE.replace("            image:\n              repository: ghcr.io/example/web\n", existing);
        let union = Case::release(&dropped, Evidence::default()).options(vec![net_raw("NET_RAW")]);
        assert_eq!(values(&union[0]), BTreeMap::from([(container_key("app", "capabilities.drop"), "[MKNOD, NET_RAW]".to_string())]));
        let all = Case::release(&dropped, runtime(&[], &["NET_BIND_SERVICE", "MKNOD"], &[])).options(vec![net_raw("NET_RAW")]);
        assert_eq!(
            values(&all[0]),
            BTreeMap::from([
                (container_key("app", "capabilities.drop"), "[ALL]".to_string()),
                (container_key("app", "capabilities.add"), "[NET_BIND_SERVICE]".to_string()),
            ])
        );
        let suggested_all = Case::release(&dropped, Evidence::default()).options(vec![net_raw("ALL")]);
        assert_eq!(values(&suggested_all[0]), BTreeMap::from([(container_key("app", "capabilities.drop"), "[ALL]".to_string())]));
        assert!(Case::release(&dropped.replace("[MKNOD]", "[ALL]"), Evidence::default()).options(vec![net_raw("NET_RAW")]).is_empty());
        assert!(Case::release(&dropped.replace("[MKNOD]", "[NET_RAW]"), Evidence::default()).options(vec![net_raw("NET_RAW")]).is_empty());
    }

    #[test]
    fn shared_yaml_nodes_need_an_analyst() {
        let anchored = RELEASE.replace("            securityContext:\n              allowPrivilegeEscalation: true\n", "            securityContext: &security\n              allowPrivilegeEscalation: true\n");
        let options = Case::release(&anchored, Evidence::default()).options(vec![escalation("helper", 1)]);
        assert!(options.iter().all(|option| option.requires_analyst));
        assert!(options[0].notes.iter().any(|note| note.contains("YAML anchor")));
        for container in ["app", "worker", "merged"] {
            let options = Case::release(SHARED, Evidence::default()).options(vec![escalation(container, 0)]);
            assert_eq!(options.len(), 1, "{container}");
            assert!(options[0].requires_analyst, "{container}");
            assert!(options[0].changes.is_empty(), "{container}");
        }
        let volumes = RELEASE.replace("    persistence:\n      config:", "    persistence: &volumes\n      config:");
        let options = Case::release(&volumes, runtime(&["/tmp/upload"], &[], &[])).options(vec![immutable("app", 0)]);
        assert_eq!(options.len(), 1);
        assert!(options[0].requires_analyst);
        assert!(options[0].notes.iter().any(|note| note.contains("persistence.tmp is shared")));
    }

    #[test]
    fn explicit_and_privileged_settings_need_an_analyst() {
        let explicit = Case::release(RELEASE, Evidence::default()).options(vec![escalation("helper", 1)]);
        assert!(explicit[0].requires_analyst);
        assert!(explicit[0].notes.iter().any(|note| note.contains("helper sets allowPrivilegeEscalation to true")));
        let mut privileged = runtime(&[], &[], &[]);
        privileged.workload = Some(WorkloadFacts { kind: "Deployment".into(), privileged: true, ..WorkloadFacts::default() });
        assert!(Case::release(RELEASE, privileged).options(vec![escalation("app", 0)])[0].requires_analyst);
        let setuid = Evidence { runtime: Some(RuntimeFacts { profile_complete: true, execs: vec!["/usr/bin/sudo".into()], ..RuntimeFacts::default() }), ..Evidence::default() };
        assert!(Case::release(RELEASE, setuid).options(vec![escalation("app", 0)])[0].requires_analyst);
        let privileged_mode = control("C-0057", Some("helper"), vec![fix("containers[1].securityContext.privileged", "")]);
        assert!(Case::release(RELEASE, Evidence::default()).options(vec![privileged_mode])[0].requires_analyst);
    }

    #[test]
    fn service_account_token_follows_runtime_egress() {
        let mut case = Case::manifest(MANIFEST, runtime(&[], &[], &["updates.example.com TCP-443", "pods app=db in database TCP-5432"]));
        assert!(case.options(vec![token()])[0].requires_analyst);
        case.addresses = Some(vec!["api-address".into()]);
        let options = case.options(vec![token()]);
        assert!(!options[0].requires_analyst);
        assert_eq!(options[0].changes[0].key, "spec.template.spec.automountServiceAccountToken");
        assert_eq!(options[0].changes[0].value, "false");
        assert_eq!(options[0].changes[0].document.as_deref(), Some("Deployment/web"));
        for egress in ["service default/kubernetes TCP-443", "kubernetes.default.svc TCP-443", "api-address TCP-443", "host"] {
            let mut case = Case::manifest(MANIFEST, runtime(&[], &[], &[egress]));
            case.addresses = Some(vec!["api-address".into()]);
            assert!(case.options(vec![token()])[0].requires_analyst, "{egress}");
        }
        let explicit = RELEASE.replace("    controllers:", "    defaultPodOptions:\n      automountServiceAccountToken: true\n    controllers:");
        let mut case = Case::release(&explicit, runtime(&[], &[], &[]));
        case.addresses = Some(Vec::new());
        assert!(case.options(vec![token()])[0].requires_analyst);
        let mut quiet = Case::release(RELEASE, runtime(&[], &[], &[]));
        quiet.addresses = Some(Vec::new());
        assert_eq!(values(&quiet.options(vec![token()])[0]), BTreeMap::from([(format!("{PREFIX}.pod.automountServiceAccountToken"), "false".to_string())]));
    }

    #[test]
    fn manifests_use_container_names_in_keys() {
        let unnamed = control("C-0210", None, vec![fix("containers[1].securityContext.seccompProfile.type", RUNTIME_DEFAULT)]);
        let mut case = Case::manifest(MANIFEST, Evidence::default());
        assert!(case.options(vec![unnamed.clone()])[0].requires_analyst);
        case.live = Some(json!({"spec": {"template": {"spec": {"containers": [{"name": "web"}, {"name": "sidecar"}]}}}}));
        let options = case.options(vec![unnamed]);
        assert!(!options[0].requires_analyst);
        let seccomp = "spec.template.spec.containers[name=sidecar].securityContext.seccompProfile.type".to_string();
        assert_eq!(values(&options[0]), BTreeMap::from([(seccomp, RUNTIME_DEFAULT.to_string())]));
        let mounted = Case::manifest(MANIFEST, runtime(&["/data/cache"], &[], &[])).options(vec![immutable("sidecar", 1)]);
        let read_only = "spec.template.spec.containers[name=sidecar].securityContext.readOnlyRootFilesystem".to_string();
        assert_eq!(values(&mounted[0]), BTreeMap::from([(read_only, "true".to_string())]));
        assert!(Case::manifest(MANIFEST, runtime(&["/tmp/x"], &[], &[])).options(vec![immutable("sidecar", 1)])[0].requires_analyst);
    }

    #[test]
    fn other_charts_get_one_analyst_option() {
        let mut case = Case::release(RELEASE, Evidence::default());
        case.locations[0].chart = Some(ChartRef { name: "grafana".into(), version: "10.0.0".into(), repository: "oci://ghcr.io/grafana/helm-charts".into(), source_path: None });
        let options = case.options(vec![escalation("app", 0), immutable("app", 0)]);
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].id, "harden:C-0016+C-0017");
        assert!(options[0].requires_analyst);
        assert!(options[0].changes.is_empty());
        assert!(options[0].notes[0].contains("grafana"));
        assert!(options[0].notes.iter().any(|note| note.contains("readOnlyRootFilesystem = true")));
    }

    #[test]
    fn nothing_to_fix_gives_no_option() {
        let case = Case::release(RELEASE, Evidence::default());
        assert!(case.options(Vec::new()).is_empty());
        assert!(case.options(vec![control("C-0270", Some("app"), vec![fix("containers[0].resources.limits.cpu", PLACEHOLDER)])]).is_empty());
        let mut missing = Case::release(RELEASE, Evidence::default());
        missing.locations[0].values_path = Some("controllers.other.containers.app".into());
        let options = missing.options(vec![immutable("app", 0)]);
        assert!(options[0].requires_analyst && options[0].changes.is_empty());
        let mut absent = Case::release(RELEASE, Evidence::default());
        absent.files.clear();
        assert!(absent.options(vec![immutable("app", 0)]).is_empty());
    }

    #[test]
    fn renders_options_and_decisions() {
        let options = Case::release(RELEASE, Evidence::default()).options(vec![escalation("app", 0), non_root_control()]);
        let output = rendered("web", &options[0], None).unwrap();
        assert_eq!(output.title, "Harden web security context");
        assert_eq!(output.body, "Issue:\n- web runs with more privileges than it needs\n\nSolution:\n- set allowPrivilegeEscalation to false");
        assert_eq!(output.changes, options[0].changes);
        assert!(rendered("web", &options[1], None).is_err());
        let mut decision = Decision { option: options[1].id.clone(), action: ActionKind::Hardening, ..Decision::default() };
        assert!(rendered("web", &options[1], Some(&decision)).is_err());
        decision.changes = options[1].changes.clone();
        decision.changes.push(ValueChange { key: container_key("app", "runAsUser"), value: "568".into(), ..options[1].changes[0].clone() });
        let analysed = rendered("web", &options[1], Some(&decision)).unwrap();
        assert!(analysed.body.ends_with("- set allowPrivilegeEscalation to false\n- set runAsUser to 568"));
        decision.changes[1].value = PLACEHOLDER.into();
        assert!(rendered("web", &options[1], Some(&decision)).is_err());
    }

    #[test]
    fn short_keys_name_the_setting() {
        assert_eq!(short_key(&container_key("app", "capabilities.drop")), "capabilities.drop");
        assert_eq!(short_key("spec.values.persistence.tmp"), "persistence.tmp");
        assert_eq!(short_key("spec.template.spec.automountServiceAccountToken"), "automountServiceAccountToken");
    }

    #[test]
    fn reads_yaml_with_shared_nodes() {
        let text = "---\na: &base\n  b: 1\n  c: [x, y]\nd:\n  <<: *base\n  e: 2 # note\nf: *base\nlist:\n  - name: one\n    v: 1\n  - name: two\n    v: 2\n---\nsecond: true\n";
        let documents = parse_documents(text).unwrap();
        assert_eq!(documents.len(), 2);
        let root = &documents[0];
        assert!(root.shared_along("a.b"));
        assert!(root.shared_along("d.e"));
        assert!(root.shared_along("f"));
        assert!(!root.shared_along("list[0].v"));
        assert_eq!(root.at("a.c[1]").and_then(Node::text), Some("y"));
        assert_eq!(root.at("list[name=two].v").and_then(Node::text), Some("2"));
        assert_eq!(root.at("d.e").and_then(Node::text), Some("2"));
        assert!(root.at("list[name=three]").is_none());
        assert_eq!(flag(documents[1].get("second")), Some(true));
        assert!(parse_documents("a: [unclosed").is_err());
        let expected = vec![Segment::Key("a".into()), Segment::Index(0), Segment::Key("b".into()), Segment::Match("name".into(), "x".into()), Segment::Append];
        assert_eq!(segments("a[0].b[name=x][+]"), expected);
    }

    #[test]
    fn api_traffic_is_recognised() {
        let addresses = vec!["api-address".to_string()];
        assert!(reaches_api(&["service default/kubernetes TCP-443".into()], &[]));
        assert!(reaches_api(&["kubernetes.default.svc.cluster.local TCP-443".into()], &[]));
        assert!(reaches_api(&["api-address TCP-443".into()], &addresses));
        assert!(reaches_api(&["remote-node TCP-6443".into()], &[]));
        assert!(!reaches_api(&["updates.example.com TCP-443".into(), "service downloads/qbittorrent TCP-8080".into()], &addresses));
    }
}
