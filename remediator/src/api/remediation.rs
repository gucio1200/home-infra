use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ActionKind, Risk, Target, Transition};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Remediation",
    namespaced,
    shortname = "rem",
    category = "remediator",
    status = "RemediationStatus",
    printcolumn = r#"{"name":"Image","type":"string","jsonPath":".spec.target.image.name"}"#,
    printcolumn = r#"{"name":"Workload","type":"string","jsonPath":".spec.target.workload.name"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Action","type":"string","jsonPath":".status.decision.action"}"#,
    printcolumn = r#"{"name":"PR","type":"integer","jsonPath":".status.pullRequest"}"#,
    printcolumn = r#"{"name":"Message","type":"string","jsonPath":".status.message"}"#,
    printcolumn = r#"{"name":"Risk","type":"string","priority":1,"jsonPath":".status.decision.risk"}"#,
    printcolumn = r#"{"name":"Next","type":"date","priority":1,"jsonPath":".status.nextEvaluation"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct RemediationSpec {
    pub target: Target,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suspend: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Pending,
    Researching,
    Analyzing,
    Patching,
    Proposing,
    Proposed,
    DryRun,
    Verifying,
    Reverting,
    Verified,
    Reverted,
    Rejected,
    Excepted,
    Waiting,
    Clean,
    Unmanaged,
    Failed,
}

impl Phase {
    pub fn active(self) -> bool {
        matches!(self, Phase::Patching | Phase::Proposing | Phase::Proposed | Phase::Verifying | Phase::Reverting)
    }

    pub fn settled(self) -> bool {
        matches!(
            self,
            Phase::DryRun
                | Phase::Verified
                | Phase::Reverted
                | Phase::Rejected
                | Phase::Excepted
                | Phase::Waiting
                | Phase::Clean
                | Phase::Unmanaged
                | Phase::Failed
        )
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DecisionSummary {
    pub action: ActionKind,
    pub option: String,
    pub risk: Risk,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemediationStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<Phase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub research: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revert_pull_request: Option<u64>,
    #[serde(default)]
    pub rejected: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_evaluation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unobserved_since: Option<String>,
    #[serde(default)]
    pub history: Vec<Transition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}
