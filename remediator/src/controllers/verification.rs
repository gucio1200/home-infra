use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use futures::StreamExt;
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, StatefulSet};
use k8s_openapi::api::core::v1::{Pod, PodSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::ResourceExt;
use kube::api::{Api, ListParams};
use kube::core::Selector;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use tracing::info;

use crate::api::{GateCheck, ImageTarget, RemediationPolicy, Verification, VerificationPhase, VerificationSpec, VerificationStatus, WorkloadRef};
use crate::context::{Context, Error, current};
use crate::modules::platforms::{self, Rollout};
use crate::tools::image::ImageRef;

const POLL: Duration = Duration::from_secs(60);
const PERSISTENT: TimeDelta = TimeDelta::seconds(60);
const STABLE_FOR: TimeDelta = TimeDelta::minutes(2);
const DEFAULT_DEADLINE_MINUTES: u32 = 30;
const STABLE: &str = "stable";
const CONTAINERS: &str = " containers";
const CONTAINER_ERRORS: [&str; 4] = ["CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError"];
const SUPPORTED_KINDS: [&str; 3] = ["Deployment", "StatefulSet", "DaemonSet"];

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Verification>(), watcher::Config::default())
        .run(reconcile, super::error_policy::<Verification>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(verification: Arc<Verification>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = verify(&ctx, &verification).await;
    ctx.metrics.reconciled("verification", result.is_ok());
    Ok(result?)
}

async fn verify(ctx: &Context, verification: &Verification) -> anyhow::Result<Action> {
    let now = Utc::now();
    let Some(previous) = resume(verification, now) else {
        return Ok(Action::await_change());
    };
    let policy = ctx.policy().await?;
    let observation = observe(ctx, &policy, &verification.spec).await;
    let judged = judge(&previous, observation, verification.spec.deadline_minutes, now);
    let status = VerificationStatus { observed_generation: verification.metadata.generation, ..judged };
    if verification.status.as_ref() != Some(&status) {
        let name = verification.name_any();
        ctx.apply_status::<Verification, _>(&name, &status).await?;
        if verification.status.as_ref().map(|status| status.phase) != Some(status.phase) {
            let message = status.message.clone().unwrap_or_default();
            info!(verification = %name, phase = ?status.phase, %message, "verification changed phase");
            ctx.event(verification, status.phase == VerificationPhase::Failed, &format!("{:?}", status.phase), &message).await;
        }
    }
    Ok(if status.phase == VerificationPhase::Running { Action::requeue(POLL) } else { Action::await_change() })
}

fn resume(verification: &Verification, now: DateTime<Utc>) -> Option<VerificationStatus> {
    match verification.status.clone().filter(|status| current(verification, status.observed_generation)) {
        Some(status) if matches!(status.phase, VerificationPhase::Passed | VerificationPhase::Failed) => None,
        Some(status) if status.phase == VerificationPhase::Running && status.started_at.as_deref().and_then(parse_time).is_some() => Some(status),
        _ => Some(VerificationStatus { phase: VerificationPhase::Running, started_at: Some(stamp(now)), ..VerificationStatus::default() }),
    }
}

struct Observation {
    checks: Vec<GateCheck>,
    failure: Option<String>,
}

async fn observe(ctx: &Context, policy: &RemediationPolicy, spec: &VerificationSpec) -> Observation {
    let workloads = unique(&spec.workloads);
    let selected = platforms::select(ctx, policy).await;
    let mut checks = Vec::new();
    if selected.is_empty() {
        checks.push(check("rollout", true, "no GitOps platform detected, only the workloads are checked"));
    }
    let mut waiting = false;
    for platform in &selected {
        let name = format!("{} rollout", platform.name());
        match platform.rollout(ctx, &spec.merged_sha, &workloads).await {
            Ok(Rollout::Applied) => checks.push(check(name, true, "applied")),
            Ok(Rollout::Pending(message)) => {
                waiting = true;
                checks.push(check(name, false, message));
            }
            Ok(Rollout::Failed(message)) => {
                let failure = format!("{name} failed: {message}");
                checks.push(check(name, false, message));
                return Observation { checks, failure: Some(failure) };
            }
            Err(error) => {
                waiting = true;
                checks.push(check(name, false, format!("{error:#}")));
            }
        }
    }
    if !waiting {
        for workload in &workloads {
            checks.extend(inspect(ctx, workload, &spec.expected_images).await);
        }
    }
    Observation { checks, failure: None }
}

async fn inspect(ctx: &Context, workload: &WorkloadRef, expected: &[ImageTarget]) -> Vec<GateCheck> {
    let label = label(workload);
    if !supported(workload) {
        return vec![check(label, true, "not checked: only apps/v1 Deployments, StatefulSets and DaemonSets are verified")];
    }
    match load(ctx, workload).await {
        Ok(Some((state, pods))) => workload_checks(&label, &state, &pods, expected),
        Ok(None) => vec![check(label, false, "not found")],
        Err(error) => vec![check(label, false, format!("could not be read: {error:#}"))],
    }
}

async fn load(ctx: &Context, workload: &WorkloadRef) -> anyhow::Result<Option<(Workload, Vec<Pod>)>> {
    let (namespace, name) = (workload.namespace.as_str(), workload.name.as_str());
    let client = ctx.client.clone();
    let state = match workload.kind.as_str() {
        "Deployment" => Api::<Deployment>::namespaced(client.clone(), namespace).get_opt(name).await?.map(Workload::from),
        "StatefulSet" => Api::<StatefulSet>::namespaced(client.clone(), namespace).get_opt(name).await?.map(Workload::from),
        "DaemonSet" => Api::<DaemonSet>::namespaced(client.clone(), namespace).get_opt(name).await?.map(Workload::from),
        other => bail!("{other} is not a supported kind"),
    };
    let Some(state) = state else {
        return Ok(None);
    };
    let selector = pod_selector(&state.selector)?;
    let pods = Api::<Pod>::namespaced(client, namespace).list(&ListParams::default().labels_from(&selector)).await.context("listing its pods")?;
    Ok(Some((state, pods.items)))
}

struct Workload {
    progress: Progress,
    selector: LabelSelector,
    template: Option<PodSpec>,
}

#[derive(Debug, PartialEq)]
struct Progress {
    generation: i64,
    observed: i64,
    desired: i32,
    updated: i32,
    ready: i32,
    available: i32,
}

impl From<Deployment> for Workload {
    fn from(item: Deployment) -> Workload {
        let spec = item.spec;
        let status = item.status.unwrap_or_default();
        Workload {
            progress: Progress {
                generation: item.metadata.generation.unwrap_or_default(),
                observed: status.observed_generation.unwrap_or_default(),
                desired: spec.replicas.unwrap_or(1),
                updated: status.updated_replicas.unwrap_or_default(),
                ready: status.ready_replicas.unwrap_or_default(),
                available: status.available_replicas.unwrap_or_default(),
            },
            selector: spec.selector,
            template: spec.template.spec,
        }
    }
}

impl From<StatefulSet> for Workload {
    fn from(item: StatefulSet) -> Workload {
        let spec = item.spec;
        let status = item.status.unwrap_or_default();
        Workload {
            progress: Progress {
                generation: item.metadata.generation.unwrap_or_default(),
                observed: status.observed_generation.unwrap_or_default(),
                desired: spec.replicas.unwrap_or(1),
                updated: status.updated_replicas.unwrap_or_default(),
                ready: status.ready_replicas.unwrap_or_default(),
                available: status.available_replicas.unwrap_or_default(),
            },
            selector: spec.selector,
            template: spec.template.spec,
        }
    }
}

impl From<DaemonSet> for Workload {
    fn from(item: DaemonSet) -> Workload {
        let spec = item.spec;
        let status = item.status.unwrap_or_default();
        Workload {
            progress: Progress {
                generation: item.metadata.generation.unwrap_or_default(),
                observed: status.observed_generation.unwrap_or_default(),
                desired: status.desired_number_scheduled,
                updated: status.updated_number_scheduled.unwrap_or_default(),
                ready: status.number_ready,
                available: status.number_available.unwrap_or_default(),
            },
            selector: spec.selector,
            template: spec.template.spec,
        }
    }
}

impl Progress {
    fn verdict(&self) -> (bool, String) {
        if self.observed < self.generation {
            return (false, format!("generation {} is not observed yet", self.generation));
        }
        let rolled_out = [self.updated, self.ready, self.available].iter().all(|count| *count == self.desired);
        (rolled_out, format!("{}/{} updated, {} ready, {} available", self.updated, self.desired, self.ready, self.available))
    }
}

fn workload_checks(label: &str, workload: &Workload, pods: &[Pod], expected: &[ImageTarget]) -> Vec<GateCheck> {
    let (rolled_out, progress) = workload.progress.verdict();
    let errors = container_errors(pods);
    let replicas = check(format!("{label} replicas"), rolled_out, progress);
    let containers = check(format!("{label}{CONTAINERS}"), errors.is_empty(), errors.join("; "));
    let mut checks = vec![replicas, containers];
    if !expected.is_empty() {
        let missing = missing_images(workload.template.as_ref(), expected);
        let message = if missing.is_empty() { "the expected image is deployed".to_string() } else { format!("not deployed: {}", missing.join(", ")) };
        checks.push(check(format!("{label} image"), missing.is_empty(), message));
    }
    checks
}

fn container_errors(pods: &[Pod]) -> Vec<String> {
    let mut errors = Vec::new();
    for pod in pods {
        let Some(status) = &pod.status else { continue };
        for container in status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()) {
            let reason = container.state.as_ref().and_then(|state| state.waiting.as_ref()).and_then(|waiting| waiting.reason.as_deref());
            if let Some(reason) = reason.filter(|reason| CONTAINER_ERRORS.contains(reason)) {
                errors.push(format!("{} {}: {reason}", pod.name_any(), container.name));
            }
        }
    }
    errors
}

fn missing_images(template: Option<&PodSpec>, expected: &[ImageTarget]) -> Vec<String> {
    let deployed: Vec<ImageRef> = template
        .into_iter()
        .flat_map(|spec| spec.init_containers.iter().flatten().chain(spec.containers.iter()))
        .filter_map(|container| container.image.as_deref().and_then(ImageRef::parse))
        .collect();
    expected.iter().filter(|wanted| !deployed.iter().any(|image| deployed_as(wanted, image))).map(ToString::to_string).collect()
}

fn deployed_as(wanted: &ImageTarget, image: &ImageRef) -> bool {
    let same_name = ImageRef::parse(&wanted.name).is_some_and(|name| name.name() == image.name());
    same_name
        && match (&wanted.digest, &wanted.tag) {
            (Some(digest), _) => image.digest.as_ref() == Some(digest),
            (None, Some(tag)) => image.tag.as_ref() == Some(tag),
            (None, None) => true,
        }
}

fn pod_selector(selector: &LabelSelector) -> anyhow::Result<Selector> {
    let selector = Selector::try_from(selector.clone()).context("the pod selector is not valid")?;
    if selector.selects_all() {
        bail!("the pod selector is empty");
    }
    Ok(selector)
}

fn judge(previous: &VerificationStatus, observation: Observation, deadline_minutes: u32, now: DateTime<Utc>) -> VerificationStatus {
    let mut checks = observation.checks;
    for check in checks.iter_mut().filter(|check| !check.passed && check.name.ends_with(CONTAINERS)) {
        let since = previous.checks.iter().find(|old| old.name == check.name && !old.passed).and_then(since_of).unwrap_or(now);
        check.message = stamped(&check.message, since);
    }
    let status = VerificationStatus { checks, ..previous.clone() };
    if let Some(failure) = observation.failure {
        return finish(status, VerificationPhase::Failed, failure, now);
    }
    let persistent = status
        .checks
        .iter()
        .find(|check| !check.passed && check.name.ends_with(CONTAINERS) && since_of(check).is_some_and(|since| now - since >= PERSISTENT))
        .map(|check| format!("{} failed on two polls{}", check.name, detail(check)));
    if let Some(reason) = persistent {
        return finish(status, VerificationPhase::Failed, reason, now);
    }
    let failing = status.checks.iter().find(|check| !check.passed).map(|check| (check.name.clone(), detail(check)));
    match failing {
        None => confirm(status, &previous.checks, now),
        Some((name, detail)) if overdue(previous, deadline_minutes, now) => {
            let minutes = deadline(deadline_minutes);
            finish(status, VerificationPhase::Failed, format!("{name} still failing after {minutes} minutes{detail}"), now)
        }
        Some((name, detail)) => VerificationStatus { phase: VerificationPhase::Running, message: Some(format!("waiting for {name}{detail}")), ..status },
    }
}

fn confirm(mut status: VerificationStatus, previous: &[GateCheck], now: DateTime<Utc>) -> VerificationStatus {
    let since = previous.iter().find(|check| check.name == STABLE).and_then(since_of).unwrap_or(now);
    let stable = now - since >= STABLE_FOR;
    status.checks.push(check(STABLE, stable, stamped("all checks pass", since)));
    if stable {
        return finish(status, VerificationPhase::Passed, "the rollout is healthy".into(), now);
    }
    VerificationStatus { phase: VerificationPhase::Running, message: Some("all checks pass, confirming in two minutes".into()), ..status }
}

fn finish(status: VerificationStatus, phase: VerificationPhase, message: String, now: DateTime<Utc>) -> VerificationStatus {
    VerificationStatus { phase, message: Some(message), completed_at: Some(stamp(now)), ..status }
}

fn overdue(status: &VerificationStatus, deadline_minutes: u32, now: DateTime<Utc>) -> bool {
    let started = status.started_at.as_deref().and_then(parse_time).unwrap_or(now);
    now - started >= TimeDelta::minutes(i64::from(deadline(deadline_minutes)))
}

fn deadline(minutes: u32) -> u32 {
    if minutes == 0 { DEFAULT_DEADLINE_MINUTES } else { minutes }
}

fn detail(check: &GateCheck) -> String {
    if check.message.is_empty() { String::new() } else { format!(": {}", check.message) }
}

fn check(name: impl Into<String>, passed: bool, message: impl Into<String>) -> GateCheck {
    GateCheck { name: name.into(), passed, message: message.into() }
}

fn label(workload: &WorkloadRef) -> String {
    format!("{} {}/{}", workload.kind, workload.namespace, workload.name)
}

fn supported(workload: &WorkloadRef) -> bool {
    workload.api_version == "apps/v1" && SUPPORTED_KINDS.contains(&workload.kind.as_str())
}

fn unique(workloads: &[WorkloadRef]) -> Vec<WorkloadRef> {
    let distinct: BTreeSet<WorkloadRef> = workloads.iter().map(|workload| WorkloadRef { container: None, ..workload.clone() }).collect();
    distinct.into_iter().collect()
}

fn stamped(text: &str, since: DateTime<Utc>) -> String {
    format!("{text} (since {})", stamp(since))
}

fn since_of(check: &GateCheck) -> Option<DateTime<Utc>> {
    let (_, rest) = check.message.rsplit_once(" (since ")?;
    parse_time(rest.strip_suffix(')')?)
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NAME: &str = "ghcr.io/gucio1200/patched/ghcr.io/home-operations/sonarr";
    const DIGEST: &str = "sha256:7d3ac4c5b2a1e0f9d8c7b6a5948372615f4e3d2c1b0a99887766554433221100";
    const OTHER: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    fn deployment(generation: i64, observed: i64, ready: i32) -> Deployment {
        serde_json::from_value(json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "sonarr", "namespace": "media", "generation": generation},
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app.kubernetes.io/name": "sonarr"}},
                "template": {"spec": {
                    "initContainers": [{"name": "init", "image": "busybox:1.37"}],
                    "containers": [{"name": "app", "image": format!("{NAME}:4.0.0-patched@{DIGEST}")}]
                }}
            },
            "status": {"observedGeneration": observed, "replicas": 2, "updatedReplicas": 2, "readyReplicas": ready, "availableReplicas": ready}
        }))
        .unwrap()
    }

    fn pod(name: &str, init: Option<&str>, app: Option<&str>) -> Pod {
        let container = |container: &str, waiting: Option<&str>| {
            let state = match waiting {
                Some(reason) => json!({"waiting": {"reason": reason}}),
                None => json!({"running": {}}),
            };
            json!({"name": container, "image": "app", "imageID": "", "ready": waiting.is_none(), "restartCount": 0, "state": state})
        };
        serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": "media"},
            "status": {"initContainerStatuses": [container("init", init)], "containerStatuses": [container("app", app)]}
        }))
        .unwrap()
    }

    fn expected() -> ImageTarget {
        ImageTarget { name: NAME.into(), tag: Some("4.0.0-patched".into()), digest: Some(DIGEST.into()) }
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        parse_time("2026-12-10T10:00:00Z").unwrap() + TimeDelta::seconds(seconds)
    }

    fn started() -> VerificationStatus {
        VerificationStatus { phase: VerificationPhase::Running, started_at: Some(stamp(at(0))), ..VerificationStatus::default() }
    }

    fn observed(checks: Vec<GateCheck>) -> Observation {
        Observation { checks, failure: None }
    }

    fn passing() -> Vec<GateCheck> {
        vec![check("flux rollout", true, "applied"), check("Deployment media/sonarr replicas", true, "2/2 updated, 2 ready, 2 available")]
    }

    fn verification(generation: i64, status: Option<VerificationStatus>) -> Verification {
        let spec = VerificationSpec { remediation: "sonarr".into(), proposal: "sonarr".into(), merged_sha: "abc123".into(), ..VerificationSpec::default() };
        let mut verification = Verification::new("sonarr", spec);
        verification.metadata.generation = Some(generation);
        verification.status = status;
        verification
    }

    #[test]
    fn healthy_deployment_passes_every_check() {
        let workload = Workload::from(deployment(3, 3, 2));
        let checks = workload_checks("Deployment media/sonarr", &workload, &[pod("sonarr-1", None, None)], &[expected()]);
        let names: Vec<&str> = checks.iter().map(|check| check.name.as_str()).collect();
        assert_eq!(names, ["Deployment media/sonarr replicas", "Deployment media/sonarr containers", "Deployment media/sonarr image"]);
        assert!(checks.iter().all(|check| check.passed), "{checks:?}");
    }

    #[test]
    fn unfinished_rollouts_fail_the_replica_check() {
        let unobserved = workload_checks("Deployment media/sonarr", &Workload::from(deployment(4, 3, 2)), &[], &[]);
        assert!(!unobserved[0].passed);
        assert_eq!(unobserved[0].message, "generation 4 is not observed yet");
        let partial = workload_checks("Deployment media/sonarr", &Workload::from(deployment(3, 3, 1)), &[], &[]);
        assert!(!partial[0].passed);
        assert_eq!(partial[0].message, "2/2 updated, 1 ready, 1 available");
        assert_eq!(partial.len(), 2);
    }

    #[test]
    fn statefulsets_and_daemonsets_compare_with_their_desired_count() {
        let statefulset: StatefulSet = serde_json::from_value(json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "db", "namespace": "database", "generation": 1},
            "spec": {"replicas": 3, "serviceName": "db", "selector": {"matchLabels": {"app": "db"}}, "template": {}},
            "status": {"observedGeneration": 1, "replicas": 3, "updatedReplicas": 3, "readyReplicas": 3, "availableReplicas": 2}
        }))
        .unwrap();
        assert_eq!(Workload::from(statefulset).progress.verdict(), (false, "3/3 updated, 3 ready, 2 available".to_string()));
        let daemonset: DaemonSet = serde_json::from_value(json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "agent", "namespace": "monitoring", "generation": 2},
            "spec": {"selector": {"matchLabels": {"app": "agent"}}, "template": {}},
            "status": {"observedGeneration": 2, "currentNumberScheduled": 4, "desiredNumberScheduled": 4, "numberMisscheduled": 0, "numberReady": 4, "numberAvailable": 4, "updatedNumberScheduled": 4}
        }))
        .unwrap();
        assert_eq!(Workload::from(daemonset).progress.verdict(), (true, "4/4 updated, 4 ready, 4 available".to_string()));
    }

    #[test]
    fn waiting_containers_with_errors_are_reported() {
        let pods = [pod("sonarr-1", None, Some("CrashLoopBackOff")), pod("sonarr-2", Some("ErrImagePull"), Some("PodInitializing")), pod("sonarr-3", None, Some("ContainerCreating"))];
        assert_eq!(container_errors(&pods), ["sonarr-1 app: CrashLoopBackOff", "sonarr-2 init: ErrImagePull"]);
        assert!(container_errors(&[pod("sonarr-4", None, None)]).is_empty());
        let checks = workload_checks("Deployment media/sonarr", &Workload::from(deployment(1, 1, 2)), &pods, &[]);
        assert!(!checks[1].passed);
        assert_eq!(checks[1].message, "sonarr-1 app: CrashLoopBackOff; sonarr-2 init: ErrImagePull");
    }

    #[test]
    fn expected_images_match_by_digest_or_else_by_tag() {
        let deployed = ImageRef::parse(&format!("{NAME}:4.0.0-patched@{DIGEST}")).unwrap();
        let wanted = |tag: Option<&str>, digest: Option<&str>| ImageTarget { name: NAME.into(), tag: tag.map(Into::into), digest: digest.map(Into::into) };
        assert!(deployed_as(&wanted(Some("4.0.0"), Some(DIGEST)), &deployed));
        assert!(!deployed_as(&wanted(Some("4.0.0-patched"), Some(OTHER)), &deployed));
        assert!(deployed_as(&wanted(Some("4.0.0-patched"), None), &deployed));
        assert!(!deployed_as(&wanted(Some("4.0.0"), None), &deployed));
        let upstream = ImageTarget { name: "ghcr.io/home-operations/sonarr".into(), tag: None, digest: Some(DIGEST.into()) };
        assert!(!deployed_as(&upstream, &deployed));
        let python = ImageTarget { name: "docker.io/library/python".into(), tag: Some("3.15-alpine".into()), digest: None };
        assert!(deployed_as(&python, &ImageRef::parse("python:3.15-alpine").unwrap()));
    }

    #[test]
    fn missing_images_are_named() {
        let template = Workload::from(deployment(1, 1, 2)).template;
        assert!(missing_images(template.as_ref(), &[expected()]).is_empty());
        let init = ImageTarget { name: "busybox".into(), tag: Some("1.37".into()), digest: None };
        assert!(missing_images(template.as_ref(), &[init]).is_empty());
        let old = ImageTarget { name: "ghcr.io/home-operations/sonarr".into(), tag: Some("4.0.0".into()), digest: None };
        assert_eq!(missing_images(template.as_ref(), &[old]), ["ghcr.io/home-operations/sonarr:4.0.0"]);
        let checks = workload_checks("Deployment media/sonarr", &Workload::from(deployment(1, 1, 2)), &[], &[expected(), ImageTarget { name: "ghcr.io/x/y".into(), tag: None, digest: None }]);
        assert!(!checks[2].passed);
        assert_eq!(checks[2].message, "not deployed: ghcr.io/x/y");
    }

    #[test]
    fn pod_selectors_combine_labels_and_expressions() {
        let selector: LabelSelector = serde_json::from_value(json!({
            "matchLabels": {"app": "sonarr"},
            "matchExpressions": [{"key": "tier", "operator": "In", "values": ["web"]}]
        }))
        .unwrap();
        assert_eq!(pod_selector(&selector).unwrap().to_string(), "app=sonarr,tier in (web)");
        assert!(pod_selector(&LabelSelector::default()).is_err());
    }

    #[test]
    fn workloads_are_checked_once_and_only_supported_kinds() {
        let workload = |kind: &str, container: Option<&str>| WorkloadRef {
            api_version: "apps/v1".into(),
            kind: kind.into(),
            namespace: "media".into(),
            name: "sonarr".into(),
            container: container.map(Into::into),
        };
        let distinct = unique(&[workload("Deployment", Some("app")), workload("Deployment", Some("sidecar")), workload("Deployment", None)]);
        assert_eq!(distinct, [workload("Deployment", None)]);
        assert!(supported(&workload("StatefulSet", None)));
        assert!(!supported(&workload("CronJob", None)));
        assert!(!supported(&WorkloadRef { api_version: "batch/v1".into(), ..workload("Deployment", None) }));
        assert_eq!(label(&workload("DaemonSet", None)), "DaemonSet media/sonarr");
    }

    #[test]
    fn checks_must_pass_on_two_polls_two_minutes_apart() {
        let first = judge(&started(), observed(passing()), 30, at(0));
        assert_eq!(first.phase, VerificationPhase::Running);
        assert!(first.checks.iter().any(|check| check.name == STABLE && !check.passed));
        assert_eq!(judge(&first, observed(passing()), 30, at(5)), first);
        let later = judge(&first, observed(passing()), 30, at(60));
        assert_eq!(later.phase, VerificationPhase::Running);
        let confirmed = judge(&later, observed(passing()), 30, at(120));
        assert_eq!(confirmed.phase, VerificationPhase::Passed);
        assert_eq!(confirmed.completed_at.as_deref(), Some("2026-12-10T10:02:00Z"));
        assert!(confirmed.checks.iter().all(|check| check.passed));
    }

    #[test]
    fn a_failing_poll_restarts_the_confirmation() {
        let first = judge(&started(), observed(passing()), 30, at(0));
        let mut degraded = passing();
        degraded[1] = check("Deployment media/sonarr replicas", false, "2/2 updated, 1 ready, 1 available");
        let waiting = judge(&first, observed(degraded), 30, at(60));
        assert_eq!(waiting.phase, VerificationPhase::Running);
        assert_eq!(waiting.message.as_deref(), Some("waiting for Deployment media/sonarr replicas: 2/2 updated, 1 ready, 1 available"));
        let healthy = judge(&waiting, observed(passing()), 30, at(120));
        assert_eq!(healthy.phase, VerificationPhase::Running);
        assert_eq!(judge(&healthy, observed(passing()), 30, at(200)).phase, VerificationPhase::Running);
        assert_eq!(judge(&healthy, observed(passing()), 30, at(240)).phase, VerificationPhase::Passed);
    }

    #[test]
    fn container_errors_fail_when_they_persist_over_two_polls() {
        let crashing = || observed(vec![check("Deployment media/sonarr containers", false, "sonarr-1 app: CrashLoopBackOff")]);
        let first = judge(&started(), crashing(), 30, at(0));
        assert_eq!(first.phase, VerificationPhase::Running);
        assert_eq!(first.checks[0].message, "sonarr-1 app: CrashLoopBackOff (since 2026-12-10T10:00:00Z)");
        let retriggered = judge(&first, crashing(), 30, at(2));
        assert_eq!(retriggered.phase, VerificationPhase::Running);
        let failed = judge(&retriggered, crashing(), 30, at(61));
        assert_eq!(failed.phase, VerificationPhase::Failed);
        assert!(failed.message.unwrap().starts_with("Deployment media/sonarr containers failed on two polls: sonarr-1 app: CrashLoopBackOff"));
        assert!(failed.completed_at.is_some());
        let recovered = judge(&first, observed(passing()), 30, at(61));
        assert_eq!(recovered.phase, VerificationPhase::Running);
    }

    #[test]
    fn deadline_fails_naming_the_failing_check() {
        let pending = || observed(vec![check("flux rollout", false, "Kustomization media/sonarr is not ready")]);
        assert_eq!(judge(&started(), pending(), 0, at(29 * 60)).phase, VerificationPhase::Running);
        let late = judge(&started(), pending(), 0, at(30 * 60));
        assert_eq!(late.phase, VerificationPhase::Failed);
        assert_eq!(late.message.as_deref(), Some("flux rollout still failing after 30 minutes: Kustomization media/sonarr is not ready"));
        assert_eq!(late.completed_at.as_deref(), Some("2026-12-10T10:30:00Z"));
        assert_eq!(judge(&started(), pending(), 45, at(30 * 60)).phase, VerificationPhase::Running);
    }

    #[test]
    fn failed_rollout_fails_at_once() {
        let observation = Observation {
            checks: vec![check("flux rollout", false, "health check failed")],
            failure: Some("flux rollout failed: health check failed".into()),
        };
        let status = judge(&started(), observation, 30, at(10));
        assert_eq!(status.phase, VerificationPhase::Failed);
        assert_eq!(status.message.as_deref(), Some("flux rollout failed: health check failed"));
    }

    #[test]
    fn verifications_restart_on_a_new_generation_and_stop_when_finished() {
        let fresh = resume(&verification(1, None), at(0)).unwrap();
        assert_eq!(fresh.phase, VerificationPhase::Running);
        assert_eq!(fresh.started_at.as_deref(), Some("2026-12-10T10:00:00Z"));
        let running = VerificationStatus { observed_generation: Some(1), started_at: Some(stamp(at(-300))), ..started() };
        assert_eq!(resume(&verification(1, Some(running.clone())), at(0)), Some(running.clone()));
        assert_eq!(resume(&verification(2, Some(running)), at(0)), Some(fresh.clone()));
        let passed = VerificationStatus { observed_generation: Some(1), phase: VerificationPhase::Passed, ..started() };
        assert_eq!(resume(&verification(1, Some(passed.clone())), at(0)), None);
        assert_eq!(resume(&verification(2, Some(passed)), at(0)), Some(fresh));
    }
}
