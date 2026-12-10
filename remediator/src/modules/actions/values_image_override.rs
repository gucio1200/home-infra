use async_trait::async_trait;

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, RemediationOption};

pub struct ValuesImageOverride;

#[async_trait]
impl ActionModule for ValuesImageOverride {
    fn kind(&self) -> ActionKind {
        ActionKind::ValuesImageOverride
    }

    async fn options(&self, _input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        Ok(Vec::new())
    }

    async fn render(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        anyhow::bail!("values image override rendering is not implemented")
    }
}
