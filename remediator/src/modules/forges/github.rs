use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use super::{Draft, Forge, PullRequestState, WorkflowRun};
use crate::api::{PullRequestRef, RepositorySpec};
use crate::context::Context;
use crate::tools::repo::Files;

pub struct GitHub;

impl GitHub {
    pub async fn connect(_ctx: &Context, _repository: &RepositorySpec) -> anyhow::Result<GitHub> {
        anyhow::bail!("the GitHub forge is not implemented")
    }
}

#[async_trait]
impl Forge for GitHub {
    async fn head(&self) -> anyhow::Result<String> {
        anyhow::bail!("not implemented")
    }

    async fn snapshot(&self, _sha: &str) -> anyhow::Result<Files> {
        anyhow::bail!("not implemented")
    }

    async fn open_pull_requests(&self) -> anyhow::Result<u32> {
        anyhow::bail!("not implemented")
    }

    async fn propose(&self, _draft: &Draft) -> anyhow::Result<PullRequestRef> {
        anyhow::bail!("not implemented")
    }

    async fn pull_request(&self, _number: u64) -> anyhow::Result<PullRequestState> {
        anyhow::bail!("not implemented")
    }

    async fn ready(&self, _number: u64) -> anyhow::Result<()> {
        anyhow::bail!("not implemented")
    }

    async fn revert(&self, _number: u64, _title: &str, _body: &str) -> anyhow::Result<PullRequestRef> {
        anyhow::bail!("not implemented")
    }

    async fn dispatch(&self, _workflow: &str, _git_ref: &str, _inputs: &BTreeMap<String, String>) -> anyhow::Result<()> {
        anyhow::bail!("not implemented")
    }

    async fn workflow_run(&self, _workflow: &str, _title: &str, _since: DateTime<Utc>) -> anyhow::Result<Option<WorkflowRun>> {
        anyhow::bail!("not implemented")
    }
}
