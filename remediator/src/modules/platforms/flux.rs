use async_trait::async_trait;

use super::{Platform, Rollout};
use crate::api::{Location, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::Snapshot;

pub struct Flux;

#[async_trait]
impl Platform for Flux {
    fn name(&self) -> &'static str {
        "flux"
    }

    async fn detect(&self, _ctx: &Context) -> bool {
        false
    }

    async fn locate(&self, _ctx: &Context, _snapshot: &Snapshot, _target: &Target, _workloads: &[WorkloadRef]) -> anyhow::Result<Vec<Location>> {
        Ok(Vec::new())
    }

    async fn rollout(&self, _ctx: &Context, _merged_sha: &str, _workloads: &[WorkloadRef]) -> anyhow::Result<Rollout> {
        Ok(Rollout::Pending("flux rollout checks are not implemented".into()))
    }
}
