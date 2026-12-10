mod chart_bump;
mod exception;
mod hardening;
mod image_bump;
mod image_patch;
mod network_policy;
mod values_image_override;
mod wait;

use async_trait::async_trait;

pub use exception::withdraw as withdraw_exception;

use super::Snapshot;
use crate::api::{ActionKind, Decision, Evidence, FileChange, Finding, Location, RemediationOption, RemediationPolicy, Replacement, Target, ValueChange};
use crate::context::Context;

pub struct Input<'a> {
    pub ctx: &'a Context,
    pub policy: &'a RemediationPolicy,
    pub name: &'a str,
    pub target: &'a Target,
    pub findings: &'a [Finding],
    pub snapshot: &'a Snapshot,
    pub locations: &'a [Location],
    pub evidence: &'a Evidence,
    pub rejected: &'a [String],
}

#[derive(Clone, Debug, Default)]
pub struct Rendered {
    pub title: String,
    pub body: String,
    pub replacements: Vec<Replacement>,
    pub changes: Vec<ValueChange>,
    pub files: Vec<FileChange>,
}

#[async_trait]
pub trait ActionModule: Send + Sync {
    fn kind(&self) -> ActionKind;
    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>>;
    async fn render(&self, input: &Input<'_>, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered>;

    fn in_cluster(&self) -> bool {
        false
    }

    async fn apply(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<String> {
        anyhow::bail!("{:?} is delivered through a pull request", self.kind())
    }
}

pub fn all() -> Vec<Box<dyn ActionModule>> {
    vec![
        Box::new(image_bump::ImageBump),
        Box::new(image_patch::ImagePatch),
        Box::new(chart_bump::ChartBump),
        Box::new(values_image_override::ValuesImageOverride),
        Box::new(hardening::Hardening),
        Box::new(network_policy::NetworkPolicy),
        Box::new(exception::Exception),
        Box::new(wait::Wait),
    ]
}

pub fn find(kind: ActionKind) -> Option<Box<dyn ActionModule>> {
    all().into_iter().find(|module| module.kind() == kind)
}
