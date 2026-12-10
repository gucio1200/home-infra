use std::collections::BTreeMap;

use anyhow::{Context as _, anyhow, ensure};
use async_trait::async_trait;
use k8s_openapi::api::networking::v1::{NetworkPolicy as KubeNetworkPolicy, NetworkPolicyPeer, NetworkPolicySpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, LabelSelectorRequirement, ObjectMeta};
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde_json::Value;

use super::hardening::live_workload;
use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, FileChange, Location, RemediationOption, ValueChange, WorkloadRef};
use crate::context::Context;
use crate::tools::repo::Files;

const POLICY_FILE: &str = "networkpolicy.yaml";
const KUSTOMIZATION: &str = "kustomization.yaml";
const NAMESPACE_LABEL: &str = "io.kubernetes.pod.namespace";
const CILIUM_POLICY_LABELS: &str = "io.cilium.k8s.policy.";

pub struct NetworkPolicy;

#[async_trait]
impl ActionModule for NetworkPolicy {
    fn kind(&self) -> ActionKind {
        ActionKind::NetworkPolicy
    }

    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        let Some(workload) = input.target.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let files = &input.snapshot.files;
        let Some(directory) = app_directory(input.locations, files) else {
            return Ok(Vec::new());
        };
        if files.contains_key(&policy_path(&directory)) {
            return Ok(Vec::new());
        }
        let Some(spec) = generated_spec(input.ctx, workload).await? else {
            return Ok(Vec::new());
        };
        let Some(object) = live_workload(input.ctx, workload).await? else {
            return Ok(Vec::new());
        };
        if selected(input.ctx, workload, &pod_labels(&object, &workload.kind)).await? {
            return Ok(Vec::new());
        }
        let built = build_policy(&workload.name, None, spec);
        Ok(vec![option(workload, &directory, &built)])
    }

    async fn render(&self, input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        let workload = input.target.workload.as_ref().ok_or_else(|| anyhow!("the remediation has no workload target"))?;
        let files = &input.snapshot.files;
        let directory = app_directory(input.locations, files).ok_or_else(|| anyhow!("no {KUSTOMIZATION} sits next to the files of {}", workload.name))?;
        let spec = generated_spec(input.ctx, workload).await?.ok_or_else(|| anyhow!("Kubescape has no generated network policy for {}", workload.name))?;
        let namespace = declares_namespace(input.locations, files).then(|| workload.namespace.clone());
        rendered(&workload.name, &directory, files, build_policy(&workload.name, namespace, spec))
    }
}

struct Built {
    policy: KubeNetworkPolicy,
    ingress: usize,
    egress: usize,
    opened: usize,
}

fn option(workload: &WorkloadRef, directory: &str, built: &Built) -> RemediationOption {
    let mut notes = vec![format!(
        "Kubescape generated a policy from the observed traffic with {} for ingress and {} for egress",
        rules(built.ingress),
        rules(built.egress)
    )];
    if built.opened > 0 {
        notes.push(format!("IP ranges are left out because the repository is public, which opens the ports of {} to any address", rules(built.opened)));
    }
    notes.push(format!("Creates {} and lists it in {directory}/{KUSTOMIZATION}", policy_path(directory)));
    RemediationOption {
        id: format!("netpol:{}/{}", workload.namespace, workload.name),
        action: ActionKind::NetworkPolicy,
        requires_analyst: true,
        notes,
        rank: 20,
        ..RemediationOption::default()
    }
}

fn rules(count: usize) -> String {
    if count == 1 { "1 rule".to_string() } else { format!("{count} rules") }
}

fn rendered(workload: &str, directory: &str, files: &Files, built: Built) -> anyhow::Result<Rendered> {
    let path = policy_path(directory);
    ensure!(!files.contains_key(&path), "{path} already exists");
    let kustomization_path = format!("{directory}/{KUSTOMIZATION}");
    let kustomization = files.get(&kustomization_path).ok_or_else(|| anyhow!("{kustomization_path} is missing"))?;
    let mut body = vec![
        "Issue:".to_string(),
        format!("- {workload} accepts and opens any network connection"),
        String::new(),
        "Solution:".to_string(),
        "- add a NetworkPolicy built from the traffic Kubescape observed".to_string(),
        format!("- list it in {KUSTOMIZATION}"),
    ];
    if built.opened > 0 {
        body.push("- rules that named IP ranges keep only their ports".to_string());
    }
    Ok(Rendered {
        title: format!("Add a network policy for {workload}"),
        body: body.join("\n"),
        changes: resource_entry(&kustomization_path, kustomization)?.into_iter().collect(),
        files: vec![FileChange { path, content: Some(policy_yaml(&built.policy)?) }],
        ..Rendered::default()
    })
}

fn policy_path(directory: &str) -> String {
    format!("{directory}/{POLICY_FILE}")
}

fn app_directory(locations: &[Location], files: &Files) -> Option<String> {
    locations.iter().find_map(|location| {
        let (directory, _) = location.path.rsplit_once('/')?;
        files.contains_key(&format!("{directory}/{KUSTOMIZATION}")).then(|| directory.to_string())
    })
}

fn declares_namespace(locations: &[Location], files: &Files) -> bool {
    locations
        .iter()
        .filter_map(|location| files.get(&location.path))
        .filter_map(|text| serde_saphyr::from_multiple::<Value>(text).ok())
        .flatten()
        .any(|document| document.pointer("/metadata/namespace").and_then(Value::as_str).is_some_and(|namespace| !namespace.is_empty()))
}

async fn generated_spec(ctx: &Context, workload: &WorkloadRef) -> anyhow::Result<Option<NetworkPolicySpec>> {
    let gvk = GroupVersionKind::gvk("spdx.softwarecomposition.kubescape.io", "v1beta1", "GeneratedNetworkPolicy");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "generatednetworkpolicies");
    let api: Api<DynamicObject> = Api::namespaced_with(ctx.client.clone(), &workload.namespace, &resource);
    let name = format!("{}-{}", workload.kind.to_ascii_lowercase(), workload.name);
    let Some(object) = api.get_opt(&name).await.with_context(|| format!("reading the generated network policy {name}"))? else {
        return Ok(None);
    };
    let spec = object.data.pointer("/spec/spec").cloned().ok_or_else(|| anyhow!("the generated network policy {name} has no spec"))?;
    serde_json::from_value(spec).map(Some).with_context(|| format!("the generated network policy {name} is not a NetworkPolicy"))
}

fn pod_labels(object: &DynamicObject, kind: &str) -> BTreeMap<String, String> {
    let labels = match kind {
        "Pod" => return object.metadata.labels.clone().unwrap_or_default(),
        "CronJob" => object.data.pointer("/spec/jobTemplate/spec/template/metadata/labels"),
        _ => object.data.pointer("/spec/template/metadata/labels"),
    };
    labels.and_then(|labels| serde_json::from_value(labels.clone()).ok()).unwrap_or_default()
}

async fn selected(ctx: &Context, workload: &WorkloadRef, labels: &BTreeMap<String, String>) -> anyhow::Result<bool> {
    let policies: Api<KubeNetworkPolicy> = Api::namespaced(ctx.client.clone(), &workload.namespace);
    let list = policies.list(&ListParams::default()).await.context("listing network policies")?;
    if list.items.iter().any(|policy| policy.spec.as_ref().is_some_and(|spec| selects(spec.pod_selector.as_ref(), labels))) {
        return Ok(true);
    }
    let gvk = GroupVersionKind::gvk("cilium.io", "v2", "CiliumNetworkPolicy");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "ciliumnetworkpolicies");
    let cilium: Api<DynamicObject> = Api::namespaced_with(ctx.client.clone(), &workload.namespace, &resource);
    match cilium.list(&ListParams::default()).await {
        Ok(list) => Ok(list.items.iter().any(|policy| cilium_selects(&policy.data, labels, &workload.namespace))),
        Err(kube::Error::Api(status)) if status.is_not_found() => Ok(false),
        Err(error) => Err(error).context("listing Cilium network policies"),
    }
}

fn selects(selector: Option<&LabelSelector>, labels: &BTreeMap<String, String>) -> bool {
    let Some(selector) = selector else {
        return true;
    };
    let labels_match = selector.match_labels.iter().flatten().all(|(key, value)| labels.get(key) == Some(value));
    let expressions_match = selector.match_expressions.iter().flatten().all(|requirement| {
        let value = labels.get(&requirement.key);
        let values = requirement.values.as_deref().unwrap_or_default();
        match requirement.operator.as_str() {
            "In" => value.is_some_and(|value| values.contains(value)),
            "NotIn" => value.is_none_or(|value| !values.contains(value)),
            "Exists" => value.is_some(),
            "DoesNotExist" => value.is_none(),
            _ => true,
        }
    });
    labels_match && expressions_match
}

fn cilium_selects(data: &Value, labels: &BTreeMap<String, String>, namespace: &str) -> bool {
    let rules = data.get("spec").into_iter().chain(data.get("specs").and_then(Value::as_array).into_iter().flatten());
    rules.filter(|rule| rule.get("nodeSelector").is_none()).any(|rule| match rule.get("endpointSelector") {
        Some(selector) => serde_json::from_value::<LabelSelector>(selector.clone()).ok().is_none_or(|selector| cilium_matches(&selector, labels, namespace)),
        None => false,
    })
}

fn cilium_matches(selector: &LabelSelector, labels: &BTreeMap<String, String>, namespace: &str) -> bool {
    let mut known = labels.clone();
    known.insert(NAMESPACE_LABEL.into(), namespace.into());
    let normalized = LabelSelector {
        match_labels: selector
            .match_labels
            .as_ref()
            .map(|pairs| pairs.iter().filter_map(|(key, value)| cilium_key(key).map(|key| (key, value.clone()))).collect()),
        match_expressions: selector.match_expressions.as_ref().map(|requirements| {
            requirements
                .iter()
                .filter_map(|requirement| cilium_key(&requirement.key).map(|key| LabelSelectorRequirement { key, ..requirement.clone() }))
                .collect()
        }),
    };
    selects(Some(&normalized), &known)
}

fn cilium_key(key: &str) -> Option<String> {
    let key = key.strip_prefix("k8s:").or_else(|| key.strip_prefix("any:")).unwrap_or(key);
    (!key.starts_with(CILIUM_POLICY_LABELS)).then(|| key.to_string())
}

fn build_policy(workload: &str, namespace: Option<String>, mut spec: NetworkPolicySpec) -> Built {
    let mut opened = 0;
    for rule in spec.ingress.iter_mut().flatten() {
        opened += usize::from(drop_ip_blocks(&mut rule.from));
    }
    for rule in spec.egress.iter_mut().flatten() {
        opened += usize::from(drop_ip_blocks(&mut rule.to));
    }
    Built {
        ingress: spec.ingress.as_ref().map_or(0, Vec::len),
        egress: spec.egress.as_ref().map_or(0, Vec::len),
        opened,
        policy: KubeNetworkPolicy {
            metadata: ObjectMeta { name: Some(format!("{workload}-remediator")), namespace, ..ObjectMeta::default() },
            spec: Some(spec),
        },
    }
}

fn drop_ip_blocks(peers: &mut Option<Vec<NetworkPolicyPeer>>) -> bool {
    let named = peers.iter().flatten().any(|peer| peer.ip_block.is_some());
    if named {
        *peers = None;
    }
    named
}

fn policy_yaml(policy: &KubeNetworkPolicy) -> anyhow::Result<String> {
    let text = serde_saphyr::to_string(policy).context("writing the network policy as YAML")?;
    Ok(format!("---\n{}", text.trim_start_matches("---\n")))
}

fn resource_entry(path: &str, text: &str) -> anyhow::Result<Option<ValueChange>> {
    let kustomization: Value = serde_saphyr::from_str(text).with_context(|| format!("reading {path}"))?;
    let resources: Vec<&str> = kustomization.get("resources").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    if resources.iter().any(|entry| entry.trim_start_matches("./") == POLICY_FILE) {
        return Ok(None);
    }
    let entry = if resources.iter().any(|entry| entry.starts_with("./")) { format!("./{POLICY_FILE}") } else { POLICY_FILE.to_string() };
    Ok(Some(ValueChange {
        file: path.to_string(),
        document: None,
        key: "resources[+]".into(),
        value: entry,
        reason: "List the generated network policy".into(),
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::LocationForm;

    const DIRECTORY: &str = "k8s/apps/default/web/app";
    const KUSTOMIZATION_TEXT: &str = "---\napiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ./helmrelease.yaml\n  - ./ocirepository.yaml\n";

    fn workload() -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "default".into(), name: "web".into(), container: None }
    }

    fn location(path: &str) -> Location {
        Location { platform: "flux".into(), form: LocationForm::HelmValues, path: path.into(), ..Location::default() }
    }

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, text)| (format!("{DIRECTORY}/{path}"), text.to_string())).collect()
    }

    fn generated() -> NetworkPolicySpec {
        serde_json::from_value(json!({
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "web"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{
                "from": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "network"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": "envoy"}}
                }],
                "ports": [{"port": 8080, "protocol": "TCP"}]
            }],
            "egress": [
                {"to": [{"ipBlock": {"cidr": "PUBLIC-RANGE"}}], "ports": [{"port": 443, "protocol": "TCP"}]},
                {
                    "to": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                        "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}
                    }],
                    "ports": [{"port": 53, "protocol": "UDP"}]
                }
            ]
        }))
        .unwrap()
    }

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    fn selector(value: Value) -> LabelSelector {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn ip_ranges_are_left_out_and_ports_kept() {
        let built = build_policy("web", None, generated());
        assert_eq!((built.ingress, built.egress, built.opened), (1, 2, 1));
        let yaml = policy_yaml(&built.policy).unwrap();
        assert!(yaml.starts_with("---\n"));
        assert!(!yaml.contains("ipBlock"));
        assert!(!yaml.contains("PUBLIC-RANGE"));
        let parsed: Value = serde_saphyr::from_str(&yaml).unwrap();
        let expected = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "web-remediator"},
            "spec": {
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "web"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{
                    "from": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "network"}},
                        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "envoy"}}
                    }],
                    "ports": [{"port": 8080, "protocol": "TCP"}]
                }],
                "egress": [
                    {"ports": [{"port": 443, "protocol": "TCP"}]},
                    {
                        "to": [{
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}
                        }],
                        "ports": [{"port": 53, "protocol": "UDP"}]
                    }
                ]
            }
        });
        assert_eq!(parsed, expected);
        let namespaced = build_policy("web", Some("default".into()), generated());
        assert_eq!(namespaced.policy.metadata.namespace.as_deref(), Some("default"));
    }

    #[test]
    fn option_needs_an_analyst_and_has_a_stable_id() {
        let built = build_policy("web", None, generated());
        let option = option(&workload(), DIRECTORY, &built);
        assert_eq!(option.id, "netpol:default/web");
        assert_eq!(option.action, ActionKind::NetworkPolicy);
        assert!(option.requires_analyst);
        assert!(option.changes.is_empty());
        assert!(option.notes[0].contains("1 rule for ingress and 2 rules for egress"));
        assert!(option.notes[1].ends_with("opens the ports of 1 rule to any address"));
        assert!(option.notes[2].contains("k8s/apps/default/web/app/networkpolicy.yaml"));
    }

    #[test]
    fn renders_the_policy_file_and_lists_it() {
        let repo = files(&[("kustomization.yaml", KUSTOMIZATION_TEXT), ("helmrelease.yaml", "kind: HelmRelease\n")]);
        let output = rendered("web", DIRECTORY, &repo, build_policy("web", None, generated())).unwrap();
        assert_eq!(output.title, "Add a network policy for web");
        assert!(output.body.starts_with("Issue:\n- web accepts and opens any network connection\n\nSolution:\n"));
        assert!(output.body.ends_with("- rules that named IP ranges keep only their ports"));
        assert_eq!(output.files.len(), 1);
        assert_eq!(output.files[0].path, "k8s/apps/default/web/app/networkpolicy.yaml");
        assert!(output.files[0].content.as_deref().is_some_and(|content| content.contains("name: web-remediator")));
        let entry = ValueChange {
            file: "k8s/apps/default/web/app/kustomization.yaml".into(),
            document: None,
            key: "resources[+]".into(),
            value: "./networkpolicy.yaml".into(),
            reason: "List the generated network policy".into(),
        };
        assert_eq!(output.changes, vec![entry]);
        let existing = files(&[("kustomization.yaml", KUSTOMIZATION_TEXT), ("networkpolicy.yaml", "kind: NetworkPolicy\n")]);
        assert!(rendered("web", DIRECTORY, &existing, build_policy("web", None, generated())).is_err());
        assert!(rendered("web", DIRECTORY, &files(&[]), build_policy("web", None, generated())).is_err());
    }

    #[test]
    fn kustomization_entries_follow_the_existing_style() {
        let path = "k8s/apps/default/web/app/kustomization.yaml";
        assert_eq!(resource_entry(path, KUSTOMIZATION_TEXT).unwrap().map(|change| change.value).as_deref(), Some("./networkpolicy.yaml"));
        let plain = "resources:\n  - helmrelease.yaml\n";
        assert_eq!(resource_entry(path, plain).unwrap().map(|change| change.value).as_deref(), Some("networkpolicy.yaml"));
        assert!(resource_entry(path, "resources:\n  - ./networkpolicy.yaml\n").unwrap().is_none());
        assert!(resource_entry(path, "resources:\n  - networkpolicy.yaml\n").unwrap().is_none());
        assert!(resource_entry(path, "resources: [unclosed").is_err());
    }

    #[test]
    fn finds_the_app_directory_and_namespace() {
        let repo = files(&[("kustomization.yaml", KUSTOMIZATION_TEXT), ("helmrelease.yaml", "---\nkind: HelmRelease\nmetadata:\n  name: web\n")]);
        let release = location(&format!("{DIRECTORY}/helmrelease.yaml"));
        let elsewhere = location("k8s/components/common/values.yaml");
        assert_eq!(app_directory(&[elsewhere.clone(), release.clone()], &repo).as_deref(), Some(DIRECTORY));
        assert_eq!(app_directory(&[elsewhere], &repo), None);
        assert!(!declares_namespace(std::slice::from_ref(&release), &repo));
        let namespaced = files(&[("helmrelease.yaml", "---\nkind: HelmRelease\nmetadata:\n  name: web\n  namespace: default\n---\nkind: ConfigMap\n")]);
        assert!(declares_namespace(&[release], &namespaced));
    }

    #[test]
    fn reads_pod_labels_by_kind() {
        let object = |data: Value| DynamicObject { types: None, metadata: ObjectMeta::default(), data };
        let deployment = object(json!({"spec": {"template": {"metadata": {"labels": {"app": "web"}}}}}));
        assert_eq!(pod_labels(&deployment, "Deployment"), labels(&[("app", "web")]));
        let cron = object(json!({"spec": {"jobTemplate": {"spec": {"template": {"metadata": {"labels": {"app": "job"}}}}}}}));
        assert_eq!(pod_labels(&cron, "CronJob"), labels(&[("app", "job")]));
        let mut pod = object(json!({}));
        pod.metadata.labels = Some(labels(&[("app", "pod")]));
        assert_eq!(pod_labels(&pod, "Pod"), labels(&[("app", "pod")]));
        assert!(pod_labels(&object(json!({})), "Deployment").is_empty());
    }

    #[test]
    fn selectors_match_pod_labels() {
        let pod = labels(&[("app", "web"), ("tier", "front")]);
        assert!(selects(None, &pod));
        assert!(selects(Some(&LabelSelector::default()), &pod));
        assert!(selects(Some(&selector(json!({"matchLabels": {"app": "web"}}))), &pod));
        assert!(!selects(Some(&selector(json!({"matchLabels": {"app": "db"}}))), &pod));
        let expression = |operator: &str, values: Value| selector(json!({"matchExpressions": [{"key": "tier", "operator": operator, "values": values}]}));
        assert!(selects(Some(&expression("In", json!(["front", "back"]))), &pod));
        assert!(!selects(Some(&expression("NotIn", json!(["front"]))), &pod));
        assert!(selects(Some(&expression("Exists", Value::Null)), &pod));
        assert!(!selects(Some(&expression("DoesNotExist", Value::Null)), &pod));
    }

    #[test]
    fn cilium_policies_select_by_endpoint_labels() {
        let pod = labels(&[("app.kubernetes.io/name", "web")]);
        let own = json!({"spec": {"endpointSelector": {"matchLabels": {"k8s:app.kubernetes.io/name": "web", "k8s:io.kubernetes.pod.namespace": "default"}}}});
        assert!(cilium_selects(&own, &pod, "default"));
        assert!(!cilium_selects(&own, &pod, "media"));
        let cluster = json!({"spec": {"endpointSelector": {"matchLabels": {"any:app.kubernetes.io/name": "web", "io.cilium.k8s.policy.cluster": "default"}}}});
        assert!(cilium_selects(&cluster, &pod, "default"));
        let everything = json!({"specs": [{"endpointSelector": {"matchLabels": {"app": "other"}}}, {"endpointSelector": {}}]});
        assert!(cilium_selects(&everything, &pod, "default"));
        let nodes = json!({"spec": {"nodeSelector": {}}});
        assert!(!cilium_selects(&nodes, &pod, "default"));
        let other = json!({"spec": {"endpointSelector": {"matchLabels": {"app.kubernetes.io/name": "db"}}}});
        assert!(!cilium_selects(&other, &pod, "default"));
    }
}
