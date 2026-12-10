mod copa;

use async_trait::async_trait;

use crate::api::{Patch, PatchStatus, PatcherType, RemediationPolicy};
use crate::context::Context;

#[async_trait]
pub trait Patcher: Send + Sync {
    fn name(&self) -> &'static str;
    async fn advance(&self, ctx: &Context, policy: &RemediationPolicy, patch: &Patch) -> anyhow::Result<PatchStatus>;
}

pub fn select(policy: &RemediationPolicy) -> Option<Box<dyn Patcher>> {
    policy.spec.patching.as_ref().map(|patching| match patching.kind {
        PatcherType::CopaWorkflow => Box::new(copa::CopaWorkflow) as Box<dyn Patcher>,
    })
}
