use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::common::SecretKeyRef;

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema)]
#[kube(
    group = "remediation.gucio1200.github.io",
    version = "v1alpha1",
    kind = "RemediationPolicy",
    namespaced,
    shortname = "rpol",
    category = "remediator",
    status = "RemediationPolicyStatus",
    printcolumn = r#"{"name":"Ready","type":"boolean","jsonPath":".status.ready"}"#,
    printcolumn = r#"{"name":"DryRun","type":"boolean","jsonPath":".spec.dryRun"}"#,
    printcolumn = r#"{"name":"Targets","type":"integer","jsonPath":".status.remediations"}"#,
    printcolumn = r#"{"name":"PRs","type":"integer","jsonPath":".status.openPullRequests"}"#,
    printcolumn = r#"{"name":"Waiting","type":"integer","jsonPath":".status.waiting"}"#,
    printcolumn = r#"{"name":"Failed","type":"integer","jsonPath":".status.failed"}"#,
    printcolumn = r#"{"name":"Message","type":"string","jsonPath":".status.message"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct RemediationPolicySpec {
    #[serde(default = "yes")]
    pub dry_run: bool,
    pub repository: RepositorySpec,
    #[serde(default)]
    pub platform: Platform,
    #[serde(default)]
    pub sources: SourcesSpec,
    #[serde(default)]
    pub actions: ActionsSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patching: Option<PatchingSpec>,
    #[serde(default)]
    pub analysts: Vec<AnalystSpec>,
    #[serde(default)]
    pub routing: RoutingSpec,
    #[serde(default)]
    pub limits: LimitsSpec,
    #[serde(default)]
    pub notifications: Vec<NotificationSpec>,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySpec {
    #[serde(default = "github")]
    pub provider: String,
    pub owner: String,
    pub name: String,
    #[serde(default = "main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub path_prefix: String,
    #[serde(default = "branch_prefix")]
    pub branch_prefix: String,
    #[serde(default)]
    pub credentials_secret: String,
}

fn github() -> String {
    "github".into()
}

fn main_branch() -> String {
    "main".into()
}

fn branch_prefix() -> String {
    "remediation/".into()
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum Platform {
    #[default]
    Auto,
    Flux,
    ArgoCD,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SourcesSpec {
    #[serde(default)]
    pub kubescape: KubescapeSourceSpec,
    #[serde(default)]
    pub exclude_namespaces: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KubescapeSourceSpec {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "yes")]
    pub vulnerabilities: bool,
    #[serde(default = "yes")]
    pub posture: bool,
    #[serde(default = "medium")]
    pub posture_minimum_severity: String,
}

fn medium() -> String {
    "Medium".into()
}

impl Default for KubescapeSourceSpec {
    fn default() -> Self {
        KubescapeSourceSpec { enabled: true, vulnerabilities: true, posture: true, posture_minimum_severity: medium() }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum Mode {
    Disabled,
    DryRun,
    #[default]
    Propose,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActionsSpec {
    #[serde(default)]
    pub image_bump: Mode,
    #[serde(default)]
    pub image_patch: Mode,
    #[serde(default)]
    pub chart_bump: Mode,
    #[serde(default)]
    pub values_image_override: Mode,
    #[serde(default)]
    pub hardening: Mode,
    #[serde(default)]
    pub network_policy: Mode,
    #[serde(default)]
    pub exception: Mode,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum PatcherType {
    #[default]
    CopaWorkflow,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PatchingSpec {
    #[serde(rename = "type", default)]
    pub kind: PatcherType,
    pub registry_prefix: String,
    pub workflow: String,
    #[serde(default = "main_branch")]
    pub git_ref: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum AnalystType {
    #[default]
    OpenAI,
    Kagent,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnalystSpec {
    pub name: String,
    #[serde(rename = "type", default)]
    pub kind: AnalystType,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<SecretKeyRef>,
    #[serde(default = "analyst_timeout")]
    pub timeout_seconds: u32,
}

fn analyst_timeout() -> u32 {
    300
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoutingSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_analyst: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_analyst: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LimitsSpec {
    #[serde(default = "max_open")]
    pub max_open_pull_requests: u32,
    #[serde(default = "interval")]
    pub evaluation_interval_hours: u32,
    #[serde(default = "scan_timeout")]
    pub scan_timeout_seconds: u32,
    #[serde(default = "verification")]
    pub verification_minutes: u32,
    #[serde(default = "exception_days")]
    pub exception_max_days: u32,
    #[serde(default = "patch_timeout")]
    pub patch_timeout_minutes: u32,
}

fn max_open() -> u32 {
    5
}

fn interval() -> u32 {
    24
}

fn scan_timeout() -> u32 {
    900
}

fn verification() -> u32 {
    30
}

fn exception_days() -> u32 {
    30
}

fn patch_timeout() -> u32 {
    60
}

impl Default for LimitsSpec {
    fn default() -> Self {
        LimitsSpec {
            max_open_pull_requests: max_open(),
            evaluation_interval_hours: interval(),
            scan_timeout_seconds: scan_timeout(),
            verification_minutes: verification(),
            exception_max_days: exception_days(),
            patch_timeout_minutes: patch_timeout(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
pub enum NotificationType {
    #[default]
    Discord,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NotificationSpec {
    #[serde(rename = "type", default)]
    pub kind: NotificationType,
    pub secret: SecretKeyRef,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemediationPolicyStatus {
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub remediations: u32,
    #[serde(default)]
    pub open_pull_requests: u32,
    #[serde(default)]
    pub waiting: u32,
    #[serde(default)]
    pub verified: u32,
    #[serde(default)]
    pub failed: u32,
    #[serde(default)]
    pub phases: std::collections::BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

impl RemediationPolicySpec {
    pub fn mode(&self, action: super::common::ActionKind) -> Mode {
        use super::common::ActionKind::*;
        let mode = match action {
            ImageBump => self.actions.image_bump,
            ImagePatch if self.patching.is_none() => Mode::Disabled,
            ImagePatch => self.actions.image_patch,
            ChartBump => self.actions.chart_bump,
            ValuesImageOverride => self.actions.values_image_override,
            Hardening => self.actions.hardening,
            NetworkPolicy => self.actions.network_policy,
            Exception => self.actions.exception,
            Wait | NoAction => Mode::Propose,
        };
        match mode {
            Mode::Propose if self.dry_run => Mode::DryRun,
            other => other,
        }
    }

    pub fn analyst(&self, deep: bool) -> Option<&AnalystSpec> {
        let wanted = if deep { self.routing.deep_analyst.as_ref().or(self.routing.default_analyst.as_ref()) } else { self.routing.default_analyst.as_ref() };
        match wanted {
            Some(name) => self.analysts.iter().find(|analyst| &analyst.name == name),
            None => self.analysts.first(),
        }
    }

    pub fn fallback_analyst(&self, used: &str) -> Option<&AnalystSpec> {
        self.routing
            .default_analyst
            .as_ref()
            .and_then(|name| self.analysts.iter().find(|analyst| &analyst.name == name))
            .filter(|analyst| analyst.name != used)
            .or_else(|| self.analysts.iter().find(|analyst| analyst.name != used && analyst.kind == AnalystType::OpenAI))
    }
}
