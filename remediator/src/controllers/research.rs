use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{self, Action, Controller};
use kube::runtime::watcher;
use tracing::info;

use crate::api::{Research, ResearchStatus, StepPhase};
use crate::context::{Context, Error, current, now};
use crate::research;
use crate::tools::scan::Unavailable;

const STARTED: &str = "Collecting evidence";
const ATTEMPTS: u32 = 5;
const DATABASE_WAIT: Duration = Duration::from_secs(60);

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
    let attempts = match object.status.as_ref() {
        Some(status) if status.phase == StepPhase::Running && status.observed_generation == generation => status.attempts,
        _ => {
            ctx.apply_status::<Research, _>(&name, &started(generation)).await?;
            0
        }
    };
    let mut status = match research::investigate(ctx, &object).await {
        Ok(status) => status,
        Err(error) => {
            let paused = error.chain().find_map(|cause| cause.downcast_ref::<Unavailable>()).map(|unavailable| waiting(generation, attempts, unavailable));
            if let Some(status) = paused {
                ctx.apply_status::<Research, _>(&name, &status).await?;
                return Ok(Action::requeue(DATABASE_WAIT));
            }
            let status = retried(generation, attempts + 1, &error);
            ctx.apply_status::<Research, _>(&name, &status).await?;
            if status.phase == StepPhase::Failed {
                info!(research = %name, attempts = status.attempts, "research gave up");
                return Ok(Action::await_change());
            }
            return Err(error);
        }
    };
    status.observed_generation = generation;
    status.completed_at = Some(now());
    ctx.apply_status::<Research, _>(&name, &status).await?;
    info!(research = %name, phase = ?status.phase, options = status.option_count, "research finished");
    Ok(Action::await_change())
}

fn waiting(generation: Option<i64>, attempts: u32, unavailable: &Unavailable) -> ResearchStatus {
    ResearchStatus {
        observed_generation: generation,
        phase: StepPhase::Running,
        message: Some(unavailable.to_string()),
        attempts,
        ..ResearchStatus::default()
    }
}

fn retried(generation: Option<i64>, attempts: u32, error: &anyhow::Error) -> ResearchStatus {
    let failed = attempts >= ATTEMPTS;
    ResearchStatus {
        observed_generation: generation,
        phase: if failed { StepPhase::Failed } else { StepPhase::Running },
        message: Some(format!("Attempt {attempts} of {ATTEMPTS} failed: {error:#}")),
        attempts,
        completed_at: failed.then(now),
        ..ResearchStatus::default()
    }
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

    #[test]
    fn failures_retry_and_then_settle() {
        let error = anyhow::anyhow!("GitHub is unreachable");
        let first = retried(Some(4), 1, &error);
        assert_eq!(first.phase, StepPhase::Running);
        assert_eq!(first.attempts, 1);
        assert!(first.completed_at.is_none());
        assert!(outdated(&research(Some(4), Some(first))));
        let last = retried(Some(4), ATTEMPTS, &error);
        assert_eq!(last.phase, StepPhase::Failed);
        assert_eq!(last.message.as_deref(), Some("Attempt 5 of 5 failed: GitHub is unreachable"));
        assert!(last.completed_at.is_some());
        assert!(!outdated(&research(Some(4), Some(last))));
    }

    #[test]
    fn a_missing_database_waits_without_using_an_attempt() {
        let error = anyhow::Error::new(Unavailable("unable to download db: connection reset by peer".into())).context("scanning ghcr.io/example/app:1");
        let unavailable = error.chain().find_map(|cause| cause.downcast_ref::<Unavailable>()).expect("the database error is found");
        let status = waiting(Some(4), 2, unavailable);
        assert_eq!(status.phase, StepPhase::Running);
        assert_eq!(status.attempts, 2);
        assert_eq!(status.message.as_deref(), Some("Waiting for the vulnerability database: unable to download db: connection reset by peer"));
        assert!(status.completed_at.is_none());
        assert!(outdated(&research(Some(4), Some(status))));
    }
}
