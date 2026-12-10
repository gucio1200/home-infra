use async_trait::async_trait;

use super::Patcher;
use crate::api::{Patch, PatchStatus, RemediationPolicy};
use crate::context::Context;

pub struct CopaWorkflow;

#[async_trait]
impl Patcher for CopaWorkflow {
    fn name(&self) -> &'static str {
        "copa-workflow"
    }

    async fn advance(&self, _ctx: &Context, _policy: &RemediationPolicy, _patch: &Patch) -> anyhow::Result<PatchStatus> {
        anyhow::bail!("the Copa workflow patcher is not implemented")
    }
}
