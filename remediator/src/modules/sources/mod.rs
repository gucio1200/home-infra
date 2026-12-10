mod kubescape;

use async_trait::async_trait;

use crate::api::{FindingSpec, RemediationPolicy, Target};
use crate::context::Context;

pub struct Observed {
    pub name: String,
    pub target: Target,
    pub spec: FindingSpec,
}

#[async_trait]
pub trait Source: Send + Sync {
    fn name(&self) -> &'static str;
    fn enabled(&self, policy: &RemediationPolicy) -> bool;
    async fn collect(&self, ctx: &Context, policy: &RemediationPolicy) -> anyhow::Result<Vec<Observed>>;
}

pub fn all() -> Vec<Box<dyn Source>> {
    vec![Box::new(kubescape::Kubescape)]
}
