use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::Secret;
use kube::api::ListParams;
use tracing::warn;

use crate::api::{Phase, Remediation, RemediationPolicy, RemediationPolicyStatus};
use crate::context::{Context, now};
use crate::metrics::PhaseLabel;

pub async fn run(ctx: Arc<Context>) {
    let mut last: Option<RemediationPolicyStatus> = None;
    loop {
        match refresh(&ctx, last.as_ref()).await {
            Ok(status) => last = Some(status),
            Err(error) => warn!(error = %format!("{error:#}"), "policy status was not refreshed"),
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

pub fn summarize(phases: &[Phase]) -> RemediationPolicyStatus {
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for phase in phases {
        *counts.entry(format!("{phase:?}")).or_default() += 1;
    }
    let count = |phase: Phase| counts.get(&format!("{phase:?}")).copied().unwrap_or(0);
    RemediationPolicyStatus {
        remediations: phases.len() as u32,
        open_pull_requests: count(Phase::Proposed),
        waiting: count(Phase::Waiting),
        verified: count(Phase::Verified) + count(Phase::Excepted),
        failed: count(Phase::Failed) + count(Phase::Reverting) + count(Phase::Reverted),
        phases: counts,
        ..RemediationPolicyStatus::default()
    }
}

async fn problems(ctx: &Context, policy: &RemediationPolicy) -> Vec<String> {
    let mut secrets = vec![policy.spec.repository.credentials_secret.clone()];
    secrets.extend(policy.spec.analysts.iter().filter_map(|analyst| analyst.credentials.as_ref().map(|reference| reference.name.clone())));
    secrets.extend(policy.spec.notifications.iter().map(|notification| notification.secret.name.clone()));
    secrets.retain(|name| !name.is_empty());
    secrets.sort();
    secrets.dedup();
    let mut problems = Vec::new();
    if policy.spec.repository.credentials_secret.is_empty() && !policy.spec.dry_run {
        problems.push("repository.credentialsSecret is empty, so the repository is read-only and no pull request can be opened".into());
    }
    for name in secrets {
        if ctx.api::<Secret>().get_opt(&name).await.ok().flatten().is_none() {
            problems.push(format!("secret {name} is missing"));
        }
    }
    for name in [&policy.spec.routing.default_analyst, &policy.spec.routing.deep_analyst].into_iter().flatten() {
        if !policy.spec.analysts.iter().any(|analyst| &analyst.name == name) {
            problems.push(format!("analyst {name} is not defined"));
        }
    }
    problems
}

async fn refresh(ctx: &Context, last: Option<&RemediationPolicyStatus>) -> anyhow::Result<RemediationPolicyStatus> {
    let policy = ctx.policy().await?;
    let remediations = ctx.api::<Remediation>().list(&ListParams::default()).await?;
    let phases: Vec<Phase> = remediations.iter().map(|item| item.status.as_ref().and_then(|status| status.phase).unwrap_or_default()).collect();
    let mut status = summarize(&phases);
    ctx.metrics.remediations.clear();
    for (phase, count) in &status.phases {
        ctx.metrics.remediations.get_or_create(&PhaseLabel { phase: phase.clone() }).set(i64::from(*count));
    }
    ctx.metrics.open_pull_requests.set(i64::from(status.open_pull_requests));
    let problems = problems(ctx, &policy).await;
    status.ready = problems.is_empty();
    status.message = Some(if problems.is_empty() {
        if policy.spec.dry_run { "Ready, dry run: no pull requests are opened".into() } else { "Ready".into() }
    } else {
        problems.join("; ")
    });
    let unchanged = last.is_some_and(|last| RemediationPolicyStatus { updated_at: None, ..last.clone() } == status);
    if !unchanged {
        status.updated_at = Some(now());
        ctx.apply_status::<RemediationPolicy, _>(&ctx.settings.policy, &status).await?;
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_counts_each_phase() {
        let status = summarize(&[Phase::Proposed, Phase::Waiting, Phase::Waiting, Phase::Verified, Phase::Reverted, Phase::Failed]);
        assert_eq!(status.remediations, 6);
        assert_eq!(status.open_pull_requests, 1);
        assert_eq!(status.waiting, 2);
        assert_eq!(status.verified, 1);
        assert_eq!(status.failed, 2);
        assert_eq!(status.phases.get("Waiting"), Some(&2));
    }
}
