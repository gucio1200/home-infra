use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use kube::api::{DeleteParams, ListParams, Patch, PatchParams};
use kube::{Resource, ResourceExt};
use serde_json::json;
use tracing::{info, warn};

use crate::api::{Finding, FindingStatus, LABEL_SOURCE, LABEL_TARGET, MANAGER, Remediation, RemediationPolicy, Target};
use crate::context::{Context, now};
use crate::metrics::FindingLabels;
use crate::modules::sources::{self, Observed, Source};

pub async fn run(ctx: Arc<Context>) {
    let modules = sources::all();
    loop {
        match ctx.policy().await {
            Ok(policy) => {
                for source in modules.iter().filter(|source| source.enabled(&policy)) {
                    let result = sync(&ctx, &policy, source.as_ref()).await;
                    ctx.metrics.reconciled(&format!("source-{}", source.name()), result.is_ok());
                    if let Err(error) = result {
                        warn!(source = source.name(), error = %format!("{error:#}"), "source sync failed");
                    }
                }
            }
            Err(error) => warn!(error = %format!("{error:#}"), "sources are idle"),
        }
        tokio::time::sleep(ctx.settings.resync).await;
    }
}

pub fn scope(observed: Vec<Observed>, excluded: &[String]) -> Vec<Observed> {
    observed
        .into_iter()
        .filter_map(|mut item| {
            item.spec.workloads.retain(|workload| !excluded.contains(&workload.namespace));
            (!item.spec.workloads.is_empty()).then_some(item)
        })
        .collect()
}

async fn sync(ctx: &Context, policy: &RemediationPolicy, source: &dyn Source) -> anyhow::Result<()> {
    let observed = scope(source.collect(ctx, policy).await?, &policy.spec.sources.exclude_namespaces);
    let stamp = now();
    let findings = ctx.api::<Finding>();
    let remediations = ctx.api::<Remediation>();
    let mut targets: BTreeMap<String, Target> = BTreeMap::new();
    for item in &observed {
        let target = item.target.slug();
        let labels: BTreeMap<&str, &str> = [(LABEL_SOURCE, source.name()), (LABEL_TARGET, target.as_str())].into();
        let body = json!({
            "apiVersion": Finding::api_version(&()),
            "kind": Finding::kind(&()),
            "metadata": {"name": item.name, "labels": labels},
            "spec": item.spec,
        });
        findings.patch(&item.name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
        let status = FindingStatus { failed_controls: item.spec.controls.len() as u32, observed_at: Some(stamp.clone()) };
        ctx.apply_status::<Finding, _>(&item.name, &status).await?;
        targets.insert(target, item.target.clone());
    }
    for (name, target) in &targets {
        let body = json!({
            "apiVersion": Remediation::api_version(&()),
            "kind": Remediation::kind(&()),
            "metadata": {"name": name},
            "spec": {"target": target},
        });
        remediations.patch(name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
    }
    let horizon = Utc::now() - chrono::Duration::from_std(ctx.settings.resync * 3)?;
    let selector = format!("{LABEL_SOURCE}={}", source.name());
    for finding in findings.list(&ListParams::default().labels(&selector)).await? {
        let seen = finding
            .status
            .as_ref()
            .and_then(|status| status.observed_at.as_deref())
            .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            .map(|at| at.with_timezone(&Utc));
        if seen.is_none_or(|at| at < horizon) {
            info!(finding = %finding.name_any(), "finding no longer observed");
            findings.delete(&finding.name_any(), &DeleteParams::default()).await?;
        }
    }
    record(ctx, source.name(), &observed);
    Ok(())
}

fn record(ctx: &Context, source: &str, observed: &[Observed]) {
    let mut counts: BTreeMap<(String, String), i64> = BTreeMap::new();
    for item in observed {
        let kind = format!("{:?}", item.spec.kind);
        let severities = &item.spec.severities;
        for (severity, count) in [("critical", severities.critical), ("high", severities.high), ("medium", severities.medium), ("low", severities.low)] {
            *counts.entry((kind.clone(), severity.into())).or_default() += i64::from(count);
        }
        for control in &item.spec.controls {
            *counts.entry((kind.clone(), control.severity.to_ascii_lowercase())).or_default() += 1;
        }
    }
    for ((kind, severity), count) in counts {
        ctx.metrics.findings.get_or_create(&FindingLabels { source: source.into(), kind, severity }).set(count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{FindingSpec, WorkloadRef};

    fn workload(namespace: &str) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: namespace.into(), name: "app".into(), container: None }
    }

    #[test]
    fn excluded_namespaces_drop_workloads_and_empty_findings() {
        let observed = vec![
            Observed { name: "a".into(), target: Target::image("ghcr.io/x/a"), spec: FindingSpec { workloads: vec![workload("kube-system"), workload("media")], ..FindingSpec::default() } },
            Observed { name: "b".into(), target: Target::image("ghcr.io/x/b"), spec: FindingSpec { workloads: vec![workload("kube-system")], ..FindingSpec::default() } },
        ];
        let kept = scope(observed, &["kube-system".to_string()]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].spec.workloads, vec![workload("media")]);
    }
}
