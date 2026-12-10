use async_trait::async_trait;

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, RemediationOption};

pub struct ImagePatch;

#[async_trait]
impl ActionModule for ImagePatch {
    fn kind(&self) -> ActionKind {
        ActionKind::ImagePatch
    }

    async fn options(&self, _input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        Ok(Vec::new())
    }

    async fn render(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        anyhow::bail!("image patch rendering is not implemented")
    }
}
