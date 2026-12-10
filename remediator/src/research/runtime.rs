use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde::Deserialize;

use super::{limited, optional};
use crate::api::{RuntimeFacts, WorkloadRef};
use crate::context::Context;

const KIND_LABEL: &str = "kubescape.io/workload-kind";
const NAME_LABEL: &str = "kubescape.io/workload-name";
const CONTAINER_LABEL: &str = "kubescape.io/workload-container-name";
const SERIES_ANNOTATION: &str = "kubescape.io/report-series-id";
const STATUS_ANNOTATION: &str = "kubescape.io/status";
const COMPLETION_ANNOTATION: &str = "kubescape.io/completion";
const WRITE_FLAGS: [&str; 5] = ["O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"];
const NAMESPACE_NAME_LABEL: &str = "kubernetes.io/metadata.name";

pub struct Profile {
    complete: bool,
    spec: ProfileSpec,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ProfileSpec {
    capabilities: Option<Vec<String>>,
    execs: Option<Vec<Exec>>,
    opens: Option<Vec<Open>>,
    ingress: Option<Vec<Neighbor>>,
    egress: Option<Vec<Neighbor>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Exec {
    path: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Open {
    path: String,
    flags: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Neighbor {
    identifier: String,
    dns: String,
    dns_names: Option<Vec<String>>,
    ports: Option<Vec<Port>>,
    pod_selector: Option<Selector>,
    namespace_selector: Option<Selector>,
    ip_address: String,
    ip_addresses: Option<Vec<String>>,
    service_ref_namespace: String,
    service_ref_name: String,
    entity: String,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct Selector {
    match_labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Port {
    name: String,
    protocol: String,
    port: Option<i32>,
}

fn container_profiles() -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk("spdx.softwarecomposition.kubescape.io", "v1beta1", "ContainerProfile"), "containerprofiles")
}

pub async fn profiles(ctx: &Context, workload: &WorkloadRef) -> Result<Vec<DynamicObject>> {
    if workload.name.is_empty() || workload.name.len() > 63 {
        return Ok(Vec::new());
    }
    let api = Api::<DynamicObject>::namespaced_with(ctx.client.clone(), &workload.namespace, &container_profiles());
    let params = ListParams::default().labels(&format!("{NAME_LABEL}={}", workload.name));
    optional(api.list(&params).await.map(|list| list.items)).with_context(|| format!("list container profiles of {}/{}", workload.namespace, workload.name))
}

pub fn chosen(workload: &WorkloadRef, containers: Option<&BTreeSet<String>>, profiles: &[DynamicObject]) -> Vec<Profile> {
    let mut newest: BTreeMap<String, &DynamicObject> = BTreeMap::new();
    for profile in profiles.iter().filter(|profile| belongs(profile, workload) && !series(profile)) {
        let container = label(profile, CONTAINER_LABEL).to_string();
        if containers.is_some_and(|wanted| !wanted.contains(&container)) {
            continue;
        }
        let newer = newest.get(&container).is_none_or(|current| profile.metadata.creation_timestamp > current.metadata.creation_timestamp);
        if newer {
            newest.insert(container, profile);
        }
    }
    newest.into_values().map(|profile| Profile { complete: complete(profile), spec: spec(profile) }).collect()
}

pub fn facts(profiles: &[Profile]) -> Option<RuntimeFacts> {
    if profiles.is_empty() {
        return None;
    }
    let specs = profiles.iter().map(|profile| &profile.spec);
    let opens = || specs.clone().flat_map(|spec| spec.opens.iter().flatten());
    Some(RuntimeFacts {
        profile_complete: profiles.iter().all(|profile| profile.complete),
        capabilities: limited(specs.clone().flat_map(|spec| spec.capabilities.iter().flatten().cloned())),
        execs: limited(specs.clone().flat_map(|spec| spec.execs.iter().flatten().map(|exec| exec.path.clone()))),
        writes: limited(opens().filter(|open| writes(open)).map(|open| open.path.clone())),
        ingress: limited(specs.clone().flat_map(|spec| spec.ingress.iter().flatten().map(peer))),
        egress: limited(specs.clone().flat_map(|spec| spec.egress.iter().flatten().map(peer))),
        loaded_packages: limited(opens().filter_map(|open| library(&open.path))),
    })
}

fn label<'a>(profile: &'a DynamicObject, key: &str) -> &'a str {
    profile.metadata.labels.as_ref().and_then(|labels| labels.get(key)).map(String::as_str).unwrap_or_default()
}

fn annotation<'a>(profile: &'a DynamicObject, key: &str) -> Option<&'a str> {
    profile.metadata.annotations.as_ref().and_then(|annotations| annotations.get(key)).map(String::as_str)
}

fn belongs(profile: &DynamicObject, workload: &WorkloadRef) -> bool {
    label(profile, NAME_LABEL) == workload.name && label(profile, KIND_LABEL).eq_ignore_ascii_case(&workload.kind)
}

fn series(profile: &DynamicObject) -> bool {
    let name = profile.metadata.name.as_deref().unwrap_or_default();
    let suffixed = name.rsplit_once('-').is_some_and(|(_, tail)| tail.len() == 32 && tail.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    suffixed || annotation(profile, SERIES_ANNOTATION).is_some()
}

fn complete(profile: &DynamicObject) -> bool {
    annotation(profile, STATUS_ANNOTATION) == Some("completed") && annotation(profile, COMPLETION_ANNOTATION) == Some("complete")
}

fn spec(profile: &DynamicObject) -> ProfileSpec {
    profile.data.get("spec").cloned().and_then(|spec| serde_json::from_value(spec).ok()).unwrap_or_default()
}

fn writes(open: &Open) -> bool {
    open.flags.iter().flatten().any(|flag| WRITE_FLAGS.contains(&flag.as_str()))
}

fn library(path: &str) -> Option<String> {
    let file = path.rsplit('/').next().unwrap_or(path);
    (file.ends_with(".so") || file.contains(".so.")).then(|| file.to_string())
}

fn selector(selector: Option<&Selector>) -> Option<String> {
    let labels = selector.and_then(|selector| selector.match_labels.as_ref()).filter(|labels| !labels.is_empty())?;
    let parts: Vec<String> = labels
        .iter()
        .map(|(key, value)| if key == NAMESPACE_NAME_LABEL { value.clone() } else { format!("{key}={value}") })
        .collect();
    Some(parts.join(","))
}

fn peer_target(neighbor: &Neighbor) -> String {
    let names = neighbor.dns_names.iter().flatten().chain(std::iter::once(&neighbor.dns));
    if let Some(name) = names.map(|name| name.trim_end_matches('.')).find(|name| !name.is_empty()) {
        return name.to_string();
    }
    if !neighbor.service_ref_name.is_empty() {
        return format!("service {}/{}", neighbor.service_ref_namespace, neighbor.service_ref_name);
    }
    match (selector(neighbor.pod_selector.as_ref()), selector(neighbor.namespace_selector.as_ref())) {
        (Some(pods), Some(namespaces)) => return format!("pods {pods} in {namespaces}"),
        (Some(pods), None) => return format!("pods {pods}"),
        (None, Some(namespaces)) => return format!("namespace {namespaces}"),
        (None, None) => {}
    }
    if !neighbor.entity.is_empty() {
        return neighbor.entity.clone();
    }
    let addresses = neighbor.ip_addresses.iter().flatten().chain(std::iter::once(&neighbor.ip_address));
    addresses.map(String::as_str).find(|address| !address.is_empty()).unwrap_or(&neighbor.identifier).to_string()
}

fn peer(neighbor: &Neighbor) -> String {
    let ports: Vec<String> = neighbor
        .ports
        .iter()
        .flatten()
        .map(|port| match port.port {
            _ if !port.name.is_empty() => port.name.clone(),
            Some(number) => format!("{}-{number}", port.protocol),
            None => port.protocol.clone(),
        })
        .filter(|port| !port.is_empty())
        .collect();
    let target = peer_target(neighbor);
    if ports.is_empty() { target } else { format!("{target} {}", ports.join(",")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERIES_SUFFIX: &str = "0123456789abcdef0123456789abcdef";

    fn workload(kind: &str, name: &str) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: kind.into(), namespace: "media".into(), name: name.into(), container: None }
    }

    fn profile(name: &str, workload: &str, container: &str, created: &str, completion: &str, spec: serde_json::Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "ContainerProfile",
            "metadata": {
                "name": name,
                "namespace": "media",
                "creationTimestamp": created,
                "labels": {KIND_LABEL: "Deployment", NAME_LABEL: workload, CONTAINER_LABEL: container},
                "annotations": {STATUS_ANNOTATION: "completed", COMPLETION_ANNOTATION: completion}
            },
            "spec": spec
        }))
        .unwrap()
    }

    fn app_spec() -> serde_json::Value {
        json!({
            "architectures": ["amd64"],
            "capabilities": ["NET_BIND_SERVICE", "CHOWN"],
            "execs": [{"path": "/app/bin/Sonarr", "args": ["/app/bin/Sonarr", "--nobrowser"]}, {"path": "/bin/sh"}],
            "opens": [
                {"path": "/config/sonarr.db", "flags": ["O_RDWR", "O_CREAT", "O_CLOEXEC"]},
                {"path": "/etc/ssl/certs/ca-certificates.crt", "flags": ["O_RDONLY", "O_CLOEXEC"]},
                {"path": "/usr/lib/libssl.so.3", "flags": ["O_RDONLY", "O_CLOEXEC"]},
                {"path": "/usr/lib/libsqlite3.so", "flags": ["O_RDONLY"]},
                {"path": "/tmp/upload", "flags": null}
            ],
            "syscalls": ["read", "write"],
            "ingress": [{
                "identifier": "a1", "type": "internal", "dns": "", "dnsNames": null, "ipAddress": "",
                "ports": [{"name": "TCP-8989", "protocol": "TCP", "port": 8989}],
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "envoy"}},
                "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: "network"}}
            }],
            "egress": [
                {"identifier": "b1", "type": "external", "dns": "", "dnsNames": ["updates.example.com."], "ipAddress": "",
                 "ports": [{"name": "", "protocol": "TCP", "port": 443}], "podSelector": null, "namespaceSelector": null},
                {"identifier": "b2", "type": "internal", "dns": "", "dnsNames": null, "ipAddress": "", "ports": [],
                 "serviceRefNamespace": "downloads", "serviceRefName": "qbittorrent"},
                {"identifier": "b3", "type": "internal", "dns": "", "ipAddress": "", "entity": "host", "ports": null}
            ]
        })
    }

    #[test]
    fn newest_learned_profile_per_container_wins() {
        let profiles = vec![
            profile("replicaset-sonarr-aaa-app-1111", "sonarr", "app", "2026-11-01T10:00:00Z", "complete", json!({"capabilities": ["SYS_ADMIN"]})),
            profile("replicaset-sonarr-bbb-app-2222", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec()),
            profile(&format!("replicaset-sonarr-bbb-app-2222-{SERIES_SUFFIX}"), "sonarr", "app", "2026-12-05T10:00:00Z", "complete", json!({"capabilities": ["SYS_PTRACE"]})),
            profile("replicaset-sonarr-bbb-exporter-3333", "sonarr", "exporter", "2026-12-01T10:00:00Z", "partial", json!({"capabilities": null, "execs": [{"path": "/exporter"}]})),
            profile("replicaset-sonarr-mcp-ccc-app-4444", "sonarr-mcp", "app", "2026-12-06T10:00:00Z", "complete", json!({"capabilities": ["NET_RAW"]})),
        ];
        let all = chosen(&workload("Deployment", "sonarr"), None, &profiles);
        assert_eq!(all.len(), 2);
        let found = facts(&all).unwrap();
        assert!(!found.profile_complete);
        assert_eq!(found.capabilities, vec!["CHOWN", "NET_BIND_SERVICE"]);
        assert_eq!(found.execs, vec!["/app/bin/Sonarr", "/bin/sh", "/exporter"]);
        assert_eq!(found.writes, vec!["/config/sonarr.db"]);
        assert_eq!(found.loaded_packages, vec!["libsqlite3.so", "libssl.so.3"]);
        assert_eq!(found.ingress, vec!["pods app.kubernetes.io/name=envoy in network TCP-8989"]);
        assert_eq!(found.egress, vec!["host", "service downloads/qbittorrent", "updates.example.com TCP-443"]);
        let wanted = BTreeSet::from(["app".to_string()]);
        let app = facts(&chosen(&workload("Deployment", "sonarr"), Some(&wanted), &profiles)).unwrap();
        assert!(app.profile_complete);
        assert!(app.execs.iter().all(|path| path != "/exporter"));
    }

    #[test]
    fn series_and_foreign_profiles_are_ignored() {
        let mut annotated = profile("replicaset-sonarr-bbb-app-5555", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec());
        annotated.metadata.annotations.get_or_insert_default().insert(SERIES_ANNOTATION.into(), "series".into());
        let suffixed = profile(&format!("replicaset-sonarr-bbb-app-{SERIES_SUFFIX}"), "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec());
        let profiles = vec![annotated, suffixed];
        assert!(chosen(&workload("Deployment", "sonarr"), None, &profiles).is_empty());
        let other = vec![profile("replicaset-sonarr-bbb-app-2222", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", app_spec())];
        assert!(chosen(&workload("StatefulSet", "sonarr"), None, &other).is_empty());
        assert_eq!(chosen(&workload("deployment", "sonarr"), None, &other).len(), 1);
        assert!(facts(&[]).is_none());
    }

    #[test]
    fn broken_specs_count_as_empty() {
        let odd = profile("replicaset-sonarr-bbb-app-2222", "sonarr", "app", "2026-12-01T10:00:00Z", "complete", json!({"capabilities": "all"}));
        let found = facts(&chosen(&workload("Deployment", "sonarr"), None, &[odd])).unwrap();
        assert!(found.profile_complete);
        assert!(found.capabilities.is_empty());
    }
}
