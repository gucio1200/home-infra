use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use anyhow::{Context as _, Result};
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, StatefulSet};
use k8s_openapi::api::batch::v1::CronJob;
use k8s_openapi::api::core::v1::{PodSpec, PodTemplateSpec, Volume};
use kube::Resource;
use kube::api::Api;
use serde::de::DeserializeOwned;

use super::{limited, optional};
use crate::api::{WorkloadFacts, WorkloadRef};
use crate::context::Context;

pub struct Workload {
    pub facts: WorkloadFacts,
    pub pod_labels: BTreeMap<String, String>,
}

pub async fn fetch(ctx: &Context, reference: &WorkloadRef) -> Result<Option<Workload>> {
    Ok(match reference.kind.as_str() {
        "Deployment" => get::<Deployment>(ctx, reference).await?.map(|object| deployment(&object)),
        "StatefulSet" => get::<StatefulSet>(ctx, reference).await?.map(|object| stateful_set(&object)),
        "DaemonSet" => get::<DaemonSet>(ctx, reference).await?.map(|object| daemon_set(&object)),
        "CronJob" => get::<CronJob>(ctx, reference).await?.map(|object| cron_job(&object)),
        _ => None,
    })
}

async fn get<K>(ctx: &Context, reference: &WorkloadRef) -> Result<Option<K>>
where
    K: Resource<Scope = NamespaceResourceScope> + Clone + DeserializeOwned + Debug,
    <K as Resource>::DynamicType: Default,
{
    let api = Api::<K>::namespaced(ctx.client.clone(), &reference.namespace);
    optional(api.get_opt(&reference.name).await).with_context(|| format!("read {} {}/{}", reference.kind, reference.namespace, reference.name))
}

fn deployment(object: &Deployment) -> Workload {
    describe("Deployment", object.spec.replicas.unwrap_or(1), Some(&object.spec.template), &[])
}

fn stateful_set(object: &StatefulSet) -> Workload {
    let claims: Vec<String> = object.spec.volume_claim_templates.iter().flatten().filter_map(|claim| claim.metadata.name.clone()).collect();
    describe("StatefulSet", object.spec.replicas.unwrap_or(1), Some(&object.spec.template), &claims)
}

fn daemon_set(object: &DaemonSet) -> Workload {
    let scheduled = object.status.as_ref().map(|status| status.desired_number_scheduled).unwrap_or(0);
    describe("DaemonSet", scheduled, Some(&object.spec.template), &[])
}

fn cron_job(object: &CronJob) -> Workload {
    let job = object.spec.job_template.spec.as_ref();
    describe("CronJob", job.and_then(|job| job.parallelism).unwrap_or(1), job.map(|job| &job.template), &[])
}

fn describe(kind: &str, replicas: i32, template: Option<&PodTemplateSpec>, claim_templates: &[String]) -> Workload {
    let pod = template.and_then(|template| template.spec.as_ref());
    let volumes = pod.and_then(|pod| pod.volumes.as_deref()).unwrap_or_default();
    let described = volumes.iter().map(volume).chain(claim_templates.iter().map(|name| format!("{name} (volumeClaimTemplate)")));
    Workload {
        facts: WorkloadFacts {
            kind: kind.into(),
            replicas: u32::try_from(replicas).unwrap_or(0),
            stateful: kind == "StatefulSet" || !claim_templates.is_empty() || volumes.iter().any(|volume| volume.persistent_volume_claim.is_some()),
            volumes: limited(described),
            privileged: pod.is_some_and(privileged),
            host_access: pod.is_some_and(host_access),
        },
        pod_labels: template.and_then(|template| template.metadata.as_ref()).and_then(|metadata| metadata.labels.clone()).unwrap_or_default(),
    }
}

fn volume(volume: &Volume) -> String {
    let source = serde_json::to_value(volume)
        .ok()
        .and_then(|value| value.as_object().and_then(|fields| fields.keys().find(|key| key.as_str() != "name").cloned()))
        .unwrap_or_else(|| "unknown".into());
    format!("{} ({source})", volume.name)
}

fn privileged(pod: &PodSpec) -> bool {
    let init = pod.init_containers.as_deref().unwrap_or_default();
    pod.containers.iter().chain(init).any(|container| container.security_context.as_ref().and_then(|context| context.privileged) == Some(true))
}

fn host_access(pod: &PodSpec) -> bool {
    let namespaces = [pod.host_network, pod.host_pid, pod.host_ipc].contains(&Some(true));
    let paths = pod.volumes.iter().flatten().any(|volume| volume.host_path.is_some());
    let init = pod.init_containers.as_deref().unwrap_or_default();
    let ports = pod
        .containers
        .iter()
        .chain(init)
        .flat_map(|container| container.ports.iter().flatten())
        .any(|port| port.host_port.is_some_and(|number| number > 0));
    namespaces || paths || ports
}

pub fn merge(facts: Vec<WorkloadFacts>) -> Option<WorkloadFacts> {
    if facts.is_empty() {
        return None;
    }
    let kinds: BTreeSet<&str> = facts.iter().map(|item| item.kind.as_str()).collect();
    Some(WorkloadFacts {
        kind: kinds.into_iter().collect::<Vec<_>>().join(", "),
        replicas: facts.iter().map(|item| item.replicas).fold(0, u32::saturating_add),
        stateful: facts.iter().any(|item| item.stateful),
        volumes: limited(facts.iter().flat_map(|item| item.volumes.iter().cloned())),
        privileged: facts.iter().any(|item| item.privileged),
        host_access: facts.iter().any(|item| item.host_access),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse<K: DeserializeOwned>(value: serde_json::Value) -> K {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn deployment_facts() {
        let object: Deployment = parse(json!({
            "metadata": {"name": "sonarr", "namespace": "media"},
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app.kubernetes.io/name": "sonarr"}},
                "template": {
                    "metadata": {"labels": {"app.kubernetes.io/name": "sonarr", "app.kubernetes.io/instance": "sonarr"}},
                    "spec": {
                        "containers": [{"name": "app", "image": "ghcr.io/home-operations/sonarr:4.0.0", "securityContext": {"privileged": true}}],
                        "volumes": [
                            {"name": "config", "persistentVolumeClaim": {"claimName": "sonarr"}},
                            {"name": "tmp", "emptyDir": {}},
                            {"name": "dev", "hostPath": {"path": "/dev/dri"}}
                        ]
                    }
                }
            }
        }));
        let found = deployment(&object);
        assert_eq!(found.facts.kind, "Deployment");
        assert_eq!(found.facts.replicas, 2);
        assert!(found.facts.stateful);
        assert!(found.facts.privileged);
        assert!(found.facts.host_access);
        assert_eq!(found.facts.volumes, vec!["config (persistentVolumeClaim)", "dev (hostPath)", "tmp (emptyDir)"]);
        assert_eq!(found.pod_labels.get("app.kubernetes.io/name").map(String::as_str), Some("sonarr"));
    }

    #[test]
    fn stateful_set_and_cron_job_facts() {
        let object: StatefulSet = parse(json!({
            "metadata": {"name": "postgres", "namespace": "database"},
            "spec": {
                "serviceName": "postgres",
                "selector": {"matchLabels": {"app": "postgres"}},
                "template": {"metadata": {"labels": {"app": "postgres"}}, "spec": {"containers": [{"name": "db", "ports": [{"containerPort": 5432}]}]}},
                "volumeClaimTemplates": [{"metadata": {"name": "data"}}]
            }
        }));
        let found = stateful_set(&object);
        assert_eq!(found.facts.replicas, 1);
        assert!(found.facts.stateful);
        assert!(!found.facts.privileged);
        assert!(!found.facts.host_access);
        assert_eq!(found.facts.volumes, vec!["data (volumeClaimTemplate)"]);
        let object: CronJob = parse(json!({
            "metadata": {"name": "backup", "namespace": "media"},
            "spec": {
                "schedule": "0 3 * * *",
                "jobTemplate": {"spec": {"template": {"spec": {
                    "hostNetwork": true,
                    "containers": [{"name": "backup"}],
                    "volumes": [{"name": "scratch", "emptyDir": {}}]
                }}}}
            }
        }));
        let found = cron_job(&object);
        assert_eq!(found.facts.kind, "CronJob");
        assert_eq!(found.facts.replicas, 1);
        assert!(!found.facts.stateful);
        assert!(found.facts.host_access);
        assert!(found.pod_labels.is_empty());
    }

    #[test]
    fn daemon_set_host_ports() {
        let object: DaemonSet = parse(json!({
            "metadata": {"name": "exporter", "namespace": "observability"},
            "spec": {
                "selector": {"matchLabels": {"app": "exporter"}},
                "template": {"spec": {"containers": [{"name": "exporter", "ports": [{"containerPort": 9100, "hostPort": 9100}]}]}}
            },
            "status": {"currentNumberScheduled": 3, "desiredNumberScheduled": 3, "numberMisscheduled": 0, "numberReady": 3}
        }));
        let found = daemon_set(&object);
        assert_eq!(found.facts.replicas, 3);
        assert!(found.facts.host_access);
        assert!(found.facts.volumes.is_empty());
    }

    #[test]
    fn merged_facts_cover_every_workload() {
        let first = WorkloadFacts { kind: "Deployment".into(), replicas: 2, volumes: vec!["tmp (emptyDir)".into()], ..WorkloadFacts::default() };
        let second = WorkloadFacts { kind: "StatefulSet".into(), replicas: 1, stateful: true, privileged: true, volumes: vec!["tmp (emptyDir)".into(), "data (volumeClaimTemplate)".into()], ..WorkloadFacts::default() };
        let merged = merge(vec![first.clone(), second]).unwrap();
        assert_eq!(merged.kind, "Deployment, StatefulSet");
        assert_eq!(merged.replicas, 3);
        assert!(merged.stateful && merged.privileged && !merged.host_access);
        assert_eq!(merged.volumes, vec!["data (volumeClaimTemplate)", "tmp (emptyDir)"]);
        assert_eq!(merge(vec![first.clone()]), Some(first));
        assert_eq!(merge(Vec::new()), None);
    }
}
