use async_trait::async_trait;

use super::{Platform, Rollout};
use crate::api::{Location, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::Snapshot;

pub struct ArgoCd;

#[async_trait]
impl Platform for ArgoCd {
    fn name(&self) -> &'static str {
        "argocd"
    }

    async fn detect(&self, _ctx: &Context) -> bool {
        false
    }

    async fn locate(&self, _ctx: &Context, _snapshot: &Snapshot, _target: &Target, _workloads: &[WorkloadRef]) -> anyhow::Result<Vec<Location>> {
        Ok(Vec::new())
    }

    async fn rollout(&self, _ctx: &Context, _merged_sha: &str, _workloads: &[WorkloadRef]) -> anyhow::Result<Rollout> {
        Ok(Rollout::Pending("argocd rollout checks are not implemented".into()))
    }
}
