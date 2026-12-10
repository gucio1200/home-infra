use async_trait::async_trait;

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, RemediationOption};

pub struct Wait;

#[async_trait]
impl ActionModule for Wait {
    fn kind(&self) -> ActionKind {
        ActionKind::Wait
    }

    async fn options(&self, _input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        Ok(vec![RemediationOption {
            id: "wait".into(),
            action: ActionKind::Wait,
            notes: vec!["Keep the current version and evaluate again later".into()],
            rank: u32::MAX,
            ..RemediationOption::default()
        }])
    }

    async fn render(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        anyhow::bail!("waiting needs no change in the repository")
    }
}
