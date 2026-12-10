use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::{ImageTarget, ObjectRef, Severities, WorkloadRef};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "Finding",
    namespaced,
    shortname = "fnd",
    category = "remediator",
    status = "FindingStatus",
    printcolumn = r#"{"name":"Type","type":"string","jsonPath":".spec.type"}"#,
    printcolumn = r#"{"name":"Image","type":"string","jsonPath":".spec.image.name"}"#,
    printcolumn = r#"{"name":"Workload","type":"string","jsonPath":".spec.workloads[0].name"}"#,
    printcolumn = r#"{"name":"Critical","type":"integer","jsonPath":".spec.severities.critical"}"#,
    printcolumn = r#"{"name":"High","type":"integer","jsonPath":".spec.severities.high"}"#,
    printcolumn = r#"{"name":"Controls","type":"integer","jsonPath":".status.failedControls"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct FindingSpec {
    pub source: String,
    #[serde(rename = "type")]
    pub kind: FindingType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageTarget>,
    #[serde(default)]
    pub workloads: Vec<WorkloadRef>,
    #[serde(default)]
    pub severities: Severities,
    #[serde(default)]
    pub controls: Vec<FailedControl>,
    #[serde(default)]
    pub source_refs: Vec<ObjectRef>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
pub enum FindingType {
    #[default]
    Vulnerability,
    Posture,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct FailedControl {
    pub id: String,
    pub name: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(default)]
    pub fixes: Vec<FixPath>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct FixPath {
    pub path: String,
    #[serde(default)]
    pub value: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FindingStatus {
    #[serde(default)]
    pub failed_controls: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
}
