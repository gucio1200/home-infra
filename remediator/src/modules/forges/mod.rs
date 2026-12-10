mod github;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::api::{PullRequestRef, RemediationPolicy};
use crate::context::Context;
use crate::tools::repo::Files;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullState {
    Open,
    Merged,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checks {
    None,
    Pending,
    Success,
    Failure,
}

#[derive(Clone, Debug)]
pub struct PullRequestState {
    pub number: u64,
    pub url: String,
    pub state: PullState,
    pub draft: bool,
    pub head_sha: String,
    pub merged_sha: Option<String>,
    pub checks: Checks,
}

#[derive(Clone, Debug, Default)]
pub struct Draft {
    pub branch: String,
    pub base: String,
    pub title: String,
    pub body: String,
    pub files: BTreeMap<String, Option<String>>,
    pub labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct WorkflowRun {
    pub id: u64,
    pub url: String,
    pub completed: bool,
    pub conclusion: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Release {
    pub tag_name: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub body: Option<String>,
    pub draft: bool,
    pub prerelease: bool,
}

#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

#[async_trait]
pub trait Forge: Send + Sync {
    async fn head(&self) -> anyhow::Result<String>;
    async fn snapshot(&self, sha: &str) -> anyhow::Result<Files>;
    async fn open_pull_requests(&self) -> anyhow::Result<u32>;
    async fn propose(&self, draft: &Draft) -> anyhow::Result<PullRequestRef>;
    async fn pull_request(&self, number: u64) -> anyhow::Result<PullRequestState>;
    async fn ready(&self, number: u64) -> anyhow::Result<()>;
    async fn revert(&self, number: u64, title: &str, body: &str) -> anyhow::Result<PullRequestRef>;
    async fn dispatch(&self, workflow: &str, git_ref: &str, inputs: &BTreeMap<String, String>) -> anyhow::Result<()>;
    async fn workflow_run(&self, workflow: &str, title: &str, since: DateTime<Utc>) -> anyhow::Result<Option<WorkflowRun>>;
    async fn open_pull_request(&self, _branch: &str) -> anyhow::Result<Option<PullRequestRef>> {
        Ok(None)
    }
    async fn open_revert(&self, _number: u64) -> anyhow::Result<Option<PullRequestRef>> {
        Ok(None)
    }
    async fn releases(&self, _repository: &str) -> anyhow::Result<Vec<Release>> {
        anyhow::bail!("this repository provider cannot read release notes")
    }
}

pub async fn build(ctx: &Context, policy: &RemediationPolicy) -> anyhow::Result<Arc<dyn Forge>> {
    let repository = &policy.spec.repository;
    match repository.provider.as_str() {
        "github" => Ok(Arc::new(github::GitHub::connect(ctx, repository).await?)),
        other => anyhow::bail!("repository provider {other} is not supported"),
    }
}
