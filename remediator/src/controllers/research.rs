use std::sync::Arc;

use anyhow::Context as _;
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{self, Action, Controller};
use kube::runtime::watcher;
use tracing::info;

use crate::api::{Research, ResearchStatus, StepPhase};
use crate::context::{Context, Error, current, now};
use crate::research;

const STARTED: &str = "Collecting evidence";

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Research>(), watcher::Config::default())
        .with_config(controller::Config::default().concurrency(2))
        .run(reconcile, super::error_policy::<Research>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(object: Arc<Research>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = refresh(&ctx, &object).await;
    ctx.metrics.reconciled("research", result.is_ok());
    if let Err(error) = &result {
        ctx.event(object.as_ref(), true, "Retrying", &format!("Research will be retried: {error:#}")).await;
    }
    Ok(result?)
}

fn outdated(research: &Research) -> bool {
    if research.metadata.deletion_timestamp.is_some() {
        return false;
    }
    match &research.status {
        None => true,
        Some(status) => !current(research, status.observed_generation) || matches!(status.phase, StepPhase::Pending | StepPhase::Running),
    }
}

fn started(generation: Option<i64>) -> ResearchStatus {
    ResearchStatus { observed_generation: generation, phase: StepPhase::Running, message: Some(STARTED.into()), ..ResearchStatus::default() }
}

async fn refresh(ctx: &Context, cached: &Research) -> anyhow::Result<Action> {
    if !outdated(cached) {
        return Ok(Action::await_change());
    }
    let name = cached.name_any();
    let latest = ctx.api::<Research>().get_opt(&name).await.with_context(|| format!("read research {name}"))?;
    let Some(object) = latest.filter(outdated) else {
        return Ok(Action::await_change());
    };
    let generation = object.metadata.generation;
    let running = started(generation);
    if object.status.as_ref() != Some(&running) {
        ctx.apply_status::<Research, _>(&name, &running).await?;
    }
    let mut status = research::investigate(ctx, &object).await?;
    status.observed_generation = generation;
    status.completed_at = Some(now());
    ctx.apply_status::<Research, _>(&name, &status).await?;
    info!(research = %name, phase = ?status.phase, options = status.option_count, "research finished");
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ResearchSpec, Target};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

    fn research(generation: Option<i64>, status: Option<ResearchStatus>) -> Research {
        let mut object = Research::new("prowlarr-0a1b2c3d4e", ResearchSpec { remediation: "prowlarr-0a1b2c3d4e".into(), target: Target::image("ghcr.io/home-operations/prowlarr"), seed: "abc".into(), ..ResearchSpec::default() });
        object.metadata.generation = generation;
        object.status = status;
        object
    }

    fn status(generation: i64, phase: StepPhase) -> Option<ResearchStatus> {
        Some(ResearchStatus { observed_generation: Some(generation), phase, ..ResearchStatus::default() })
    }

    #[test]
    fn works_on_new_changed_and_interrupted_research() {
        assert!(outdated(&research(Some(1), None)));
        assert!(outdated(&research(Some(2), status(1, StepPhase::Completed))));
        assert!(outdated(&research(Some(2), status(2, StepPhase::Running))));
        assert!(outdated(&research(Some(2), status(2, StepPhase::Pending))));
        assert!(!outdated(&research(Some(2), status(2, StepPhase::Completed))));
        assert!(!outdated(&research(Some(2), status(2, StepPhase::Failed))));
        let mut deleted = research(Some(1), None);
        deleted.metadata.deletion_timestamp = Some(serde_json::from_value::<Time>(serde_json::json!("2026-12-10T10:00:00Z")).unwrap());
        assert!(!outdated(&deleted));
    }

    #[test]
    fn running_status_resets_results() {
        let running = started(Some(3));
        assert_eq!(running.phase, StepPhase::Running);
        assert_eq!(running.observed_generation, Some(3));
        assert_eq!(running.message.as_deref(), Some(STARTED));
        assert!(running.options.is_empty() && running.locations.is_empty() && running.evidence_hash.is_none());
    }
}
