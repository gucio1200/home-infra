mod argocd;
mod flux;

use async_trait::async_trait;

use super::Snapshot;
use crate::api::{Location, Platform as PlatformKind, RemediationPolicy, Target, WorkloadRef};
use crate::context::Context;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rollout {
    Pending(String),
    Applied,
    Failed(String),
}

#[async_trait]
pub trait Platform: Send + Sync {
    fn name(&self) -> &'static str;
    async fn detect(&self, ctx: &Context) -> bool;
    async fn locate(&self, ctx: &Context, snapshot: &Snapshot, target: &Target, workloads: &[WorkloadRef]) -> anyhow::Result<Vec<Location>>;
    async fn rollout(&self, ctx: &Context, merged_sha: &str, workloads: &[WorkloadRef]) -> anyhow::Result<Rollout>;
}

pub fn all() -> Vec<Box<dyn Platform>> {
    vec![Box::new(flux::Flux), Box::new(argocd::ArgoCd)]
}

pub async fn select(ctx: &Context, policy: &RemediationPolicy) -> Vec<Box<dyn Platform>> {
    let wanted = match policy.spec.platform {
        PlatformKind::Flux => Some("flux"),
        PlatformKind::ArgoCD => Some("argocd"),
        PlatformKind::Auto => None,
    };
    let mut selected = Vec::new();
    for platform in all() {
        let keep = match wanted {
            Some(name) => platform.name() == name,
            None => platform.detect(ctx).await,
        };
        if keep {
            selected.push(platform);
        }
    }
    selected
}
