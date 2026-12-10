use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ActionKind, Risk, StepPhase, ValueChange};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Analysis",
    plural = "analyses",
    namespaced,
    shortname = "anl",
    category = "remediator",
    status = "AnalysisStatus",
    printcolumn = r#"{"name":"Remediation","type":"string","jsonPath":".spec.remediation"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Action","type":"string","jsonPath":".status.decision.action"}"#,
    printcolumn = r#"{"name":"Risk","type":"string","jsonPath":".status.decision.risk"}"#,
    printcolumn = r#"{"name":"Analyst","type":"string","jsonPath":".status.analyst"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisSpec {
    pub remediation: String,
    pub research: String,
    pub evidence_hash: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub phase: StepPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub option: String,
    pub action: ActionKind,
    pub risk: Risk,
    #[serde(default)]
    pub breaking_changes: Vec<String>,
    #[serde(default)]
    pub changes: Vec<ValueChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    pub rationale: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub upgrade_notes: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
}
