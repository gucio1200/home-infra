use async_trait::async_trait;

use super::{Observed, Source};
use crate::api::RemediationPolicy;
use crate::context::Context;

pub struct Kubescape;

#[async_trait]
impl Source for Kubescape {
    fn name(&self) -> &'static str {
        "kubescape"
    }

    fn enabled(&self, policy: &RemediationPolicy) -> bool {
        policy.spec.sources.kubescape.enabled
    }

    async fn collect(&self, _ctx: &Context, _policy: &RemediationPolicy) -> anyhow::Result<Vec<Observed>> {
        Ok(Vec::new())
    }
}
