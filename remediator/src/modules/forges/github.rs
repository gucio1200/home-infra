use std::collections::BTreeMap;
use std::fmt::Display;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use octocrab::models::pulls::PullRequest;
use octocrab::models::repos::Object;
use octocrab::models::{AppId, InstallationId, IssueState};
use octocrab::params::State;
use octocrab::params::repos::Reference;
use octocrab::{EncodingKey, GitHubError, Octocrab};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Checks, Draft, Forge, PullRequestState, PullState, Refused, Release, WorkflowRun};
use crate::api::{PullRequestRef, RepositorySpec};
use crate::context::Context;
use crate::tools::repo::{self, Files};

const MAX_ARCHIVE: usize = 256 * 1024 * 1024;
const READY: &str = "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { isDraft } } }";
const REVERT: &str = "mutation($id: ID!, $title: String!, $body: String!) { revertPullRequest(input: {pullRequestId: $id, title: $title, body: $body}) { revertPullRequest { number url headRefOid } } }";
const REFUSING_GRAPHQL_ERRORS: [&str; 3] = ["FORBIDDEN", "NOT_FOUND", "UNPROCESSABLE"];

pub struct GitHub {
    client: Octocrab,
    owner: String,
    name: String,
    base: String,
    prefix: String,
    branch_prefix: String,
}

impl GitHub {
    pub async fn connect(ctx: &Context, repository: &RepositorySpec) -> Result<GitHub> {
        let credentials = match secret_name(repository) {
            Some(secret) => credentials(ctx, secret).await?,
            None => Credentials::Anonymous,
        };
        Ok(GitHub {
            client: client(credentials)?,
            owner: repository.owner.clone(),
            name: repository.name.clone(),
            base: repository.base_branch.clone(),
            prefix: repository.path_prefix.clone(),
            branch_prefix: repository.branch_prefix.clone(),
        })
    }

    fn route(&self, path: &str) -> String {
        format!("/repos/{}/{}/{path}", self.owner, self.name)
    }

    async fn commit(&self, base: &str, draft: &Draft) -> Result<String> {
        let git = self.client.git(&self.owner, &self.name);
        let parent = git.get_commit(base).await.map_err(explain(format!("read commit {base}")))?;
        let mut entries = Vec::new();
        for (path, content) in &draft.files {
            let sha = match content {
                Some(content) => Value::String(git.create_blob(content.clone()).encoding("utf-8").send().await.map_err(explain(format!("upload {path}")))?.sha),
                None => Value::Null,
            };
            entries.push(json!({"path": path, "mode": "100644", "type": "blob", "sha": sha}));
        }
        let tree: Created = self
            .client
            .post(self.route("git/trees"), Some(&json!({"base_tree": parent.tree.sha, "tree": entries})))
            .await
            .map_err(explain("create the tree"))?;
        let message = format!("{}\n\n{}\n", draft.title.trim(), draft.body.trim());
        let commit = git.create_commit(message, tree.sha).parents(vec![base.to_string()]).send().await.map_err(explain("create the commit"))?;
        Ok(commit.sha)
    }

    async fn point_branch(&self, branch: &str, sha: &str) -> Result<()> {
        let git = self.client.git(&self.owner, &self.name);
        let reference = Reference::Branch(branch.to_string());
        let existing = git.list_matching_refs(format!("heads/{branch}")).await.map_err(explain(format!("look up branch {branch}")))?;
        if existing.iter().any(|found| found.ref_field == format!("refs/heads/{branch}")) {
            git.update_ref(&reference, sha).force(true).send().await.map_err(explain(format!("update branch {branch}")))?;
        } else {
            git.create_ref(&reference, sha).await.map_err(explain(format!("create branch {branch}")))?;
        }
        Ok(())
    }

    async fn find_pull(&self, branch: &str) -> Result<Option<PullRequest>> {
        let page = self
            .client
            .pulls(&self.owner, &self.name)
            .list()
            .state(State::Open)
            .head(format!("{}:{branch}", self.owner))
            .per_page(10)
            .send()
            .await
            .map_err(explain(format!("look up the pull request of {branch}")))?;
        Ok(page.items.into_iter().next())
    }

    async fn open_pulls(&self) -> Result<Vec<PullRequest>> {
        let page = self
            .client
            .pulls(&self.owner, &self.name)
            .list()
            .state(State::Open)
            .per_page(100)
            .send()
            .await
            .map_err(explain("list the open pull requests"))?;
        self.client.all_pages(page).await.map_err(explain("list the open pull requests"))
    }

    async fn upsert_pull(&self, draft: &Draft) -> Result<PullRequest> {
        let pulls = self.client.pulls(&self.owner, &self.name);
        match self.find_pull(&draft.branch).await? {
            Some(pull) => pulls
                .update(pull.number)
                .title(draft.title.clone())
                .body(draft.body.clone())
                .send()
                .await
                .map_err(explain(format!("update PR #{}", pull.number))),
            None => pulls
                .create(&draft.title, &draft.branch, &self.base)
                .body(draft.body.clone())
                .draft(true)
                .send()
                .await
                .map_err(explain("open the pull request")),
        }
    }

    async fn checks(&self, sha: &str) -> Result<Checks> {
        let page = [("per_page", "100")];
        let runs: CheckRuns =
            self.client.get(self.route(&format!("commits/{sha}/check-runs")), Some(&page[..])).await.map_err(explain("read the check runs"))?;
        let statuses: CombinedStatus =
            self.client.get(self.route(&format!("commits/{sha}/status")), Some(&page[..])).await.map_err(explain("read the commit statuses"))?;
        let results: Vec<Checks> = runs
            .check_runs
            .iter()
            .map(|run| run_result(&run.status, run.conclusion.as_deref()))
            .chain(statuses.statuses.iter().map(|status| status_result(&status.state)))
            .collect();
        Ok(combine(&results))
    }

    async fn node_id(&self, number: u64) -> Result<String> {
        let pull = self.client.pulls(&self.owner, &self.name).get(number).await.map_err(explain(format!("read PR #{number}")))?;
        pull.node_id.with_context(|| format!("PR #{number} has no node id"))
    }

    async fn graphql(&self, action: &str, query: &str, variables: Value) -> Result<Value> {
        let response: Value = self.client.post("/graphql", Some(&json!({"query": query, "variables": variables}))).await.map_err(explain(action))?;
        let errors = response.get("errors").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        if !errors.is_empty() {
            return Err(graphql_error(action, errors));
        }
        Ok(response.get("data").cloned().unwrap_or(Value::Null))
    }
}

#[async_trait]
impl Forge for GitHub {
    async fn head(&self) -> Result<String> {
        let reference = self
            .client
            .repos(&self.owner, &self.name)
            .get_ref(&Reference::Branch(self.base.clone()))
            .await
            .map_err(explain(format!("read branch {}", self.base)))?;
        match reference.object {
            Object::Commit { sha, .. } => Ok(sha),
            _ => bail!("branch {} does not point at a commit", self.base),
        }
    }

    async fn snapshot(&self, sha: &str) -> Result<Files> {
        let action = format!("download {}/{} at {sha}", self.owner, self.name);
        let response = self.client.repos(&self.owner, &self.name).download_tarball(sha.to_string()).await.map_err(explain(&action))?;
        let response = octocrab::map_github_error(response).await.map_err(explain(&action))?;
        let bytes = axum::body::to_bytes(axum::body::Body::new(response.into_body()), MAX_ARCHIVE)
            .await
            .map_err(|error| anyhow!("{action}: the archive could not be read: {error}"))?;
        repo::from_tarball(&bytes, &self.prefix)
    }

    async fn open_pull_requests(&self) -> Result<u32> {
        let ours = self
            .open_pulls()
            .await?
            .iter()
            .filter(|pull| operator_branch(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, &self.branch_prefix))
            .count();
        Ok(u32::try_from(ours).unwrap_or(u32::MAX))
    }

    async fn open_pull_request(&self, branch: &str) -> Result<Option<PullRequestRef>> {
        Ok(self.find_pull(branch).await?.as_ref().map(reference))
    }

    async fn open_revert(&self, number: u64) -> Result<Option<PullRequestRef>> {
        let pulls = self.open_pulls().await?;
        Ok(pulls.iter().find(|pull| reverts(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, number)).map(reference))
    }

    async fn propose(&self, draft: &Draft) -> Result<PullRequestRef> {
        if self.branch_prefix.is_empty() || draft.branch == self.base || !draft.branch.starts_with(&self.branch_prefix) {
            bail!("branch {} is not an operator branch under {}", draft.branch, self.branch_prefix);
        }
        if draft.files.is_empty() {
            bail!("the change for {} has no files", draft.branch);
        }
        if draft.base.is_empty() {
            bail!("the change for {} names no base commit", draft.branch);
        }
        let commit = self.commit(&draft.base, draft).await?;
        self.point_branch(&draft.branch, &commit).await?;
        let pull = self.upsert_pull(draft).await?;
        if !draft.labels.is_empty() {
            self.client
                .issues(&self.owner, &self.name)
                .add_labels(pull.number, &draft.labels)
                .await
                .map_err(explain(format!("label PR #{}", pull.number)))?;
        }
        Ok(PullRequestRef { head_sha: commit, ..reference(&pull) })
    }

    async fn pull_request(&self, number: u64) -> Result<PullRequestState> {
        let pull = self.client.pulls(&self.owner, &self.name).get(number).await.map_err(explain(format!("read PR #{number}")))?;
        let state = if pull.merged_at.is_some() {
            PullState::Merged
        } else if matches!(pull.state, Some(IssueState::Closed)) {
            PullState::Closed
        } else {
            PullState::Open
        };
        let checks = if state == PullState::Open { self.checks(&pull.head.sha).await? } else { Checks::None };
        Ok(PullRequestState {
            number,
            url: pull.html_url.as_ref().map(ToString::to_string).unwrap_or_default(),
            state,
            draft: pull.draft.unwrap_or(false),
            head_sha: pull.head.sha.clone(),
            merged_sha: if state == PullState::Merged { pull.merge_commit_sha.clone() } else { None },
            checks,
        })
    }

    async fn ready(&self, number: u64) -> Result<()> {
        let id = self.node_id(number).await?;
        self.graphql(&format!("mark PR #{number} ready for review"), READY, json!({"id": id})).await?;
        Ok(())
    }

    async fn revert(&self, number: u64, title: &str, body: &str) -> Result<PullRequestRef> {
        let id = self.node_id(number).await?;
        let data = self.graphql(&format!("revert PR #{number}"), REVERT, json!({"id": id, "title": title, "body": body})).await?;
        let created = &data["revertPullRequest"]["revertPullRequest"];
        let reverting = created["number"].as_u64().with_context(|| format!("GitHub did not return the revert of PR #{number}"))?;
        Ok(PullRequestRef {
            number: reverting,
            url: created["url"].as_str().unwrap_or_default().to_string(),
            head_sha: created["headRefOid"].as_str().unwrap_or_default().to_string(),
            checks: String::new(),
            merged_sha: None,
        })
    }

    async fn dispatch(&self, workflow: &str, git_ref: &str, inputs: &BTreeMap<String, String>) -> Result<()> {
        let inputs = serde_json::to_value(inputs).context("encode the workflow inputs")?;
        self.client
            .actions()
            .create_workflow_dispatch(&self.owner, &self.name, workflow, git_ref)
            .inputs(inputs)
            .send()
            .await
            .map_err(explain(format!("start workflow {workflow}")))
    }

    async fn releases(&self, repository: &str) -> Result<Vec<Release>> {
        self.client
            .get(format!("/repos/{repository}/releases"), Some(&[("per_page", "30")][..]))
            .await
            .map_err(explain(format!("read the releases of {repository}")))
    }

    async fn workflow_run(&self, workflow: &str, title: &str, since: DateTime<Utc>) -> Result<Option<WorkflowRun>> {
        let created = format!(">={}", since.to_rfc3339_opts(SecondsFormat::Secs, true));
        let query = [("event", "workflow_dispatch"), ("created", created.as_str()), ("per_page", "50")];
        let runs: Value = self
            .client
            .get(self.route(&format!("actions/workflows/{workflow}/runs")), Some(&query[..]))
            .await
            .map_err(explain(format!("list the runs of workflow {workflow}")))?;
        let started = |run: &Value| run["created_at"].as_str().and_then(|text| DateTime::parse_from_rfc3339(text).ok()).map(|at| at.with_timezone(&Utc));
        Ok(runs["workflow_runs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|run| run["display_title"].as_str() == Some(title) && started(run).is_some_and(|at| at >= since))
            .max_by_key(|run| started(run))
            .and_then(|run| {
                Some(WorkflowRun {
                    id: run["id"].as_u64()?,
                    url: run["html_url"].as_str().unwrap_or_default().to_string(),
                    completed: run["status"].as_str() == Some("completed"),
                    conclusion: run["conclusion"].as_str().map(str::to_string),
                })
            }))
    }
}

#[derive(Deserialize)]
struct Created {
    sha: String,
}

#[derive(Deserialize)]
struct CheckRuns {
    #[serde(default)]
    check_runs: Vec<CheckRun>,
}

#[derive(Deserialize)]
struct CheckRun {
    status: String,
    conclusion: Option<String>,
}

#[derive(Deserialize)]
struct CombinedStatus {
    #[serde(default)]
    statuses: Vec<CommitStatus>,
}

#[derive(Deserialize)]
struct CommitStatus {
    state: String,
}

enum Credentials {
    Anonymous,
    Token(String),
    App { app_id: u64, installation_id: u64, key: EncodingKey },
}

fn secret_name(repository: &RepositorySpec) -> Option<&str> {
    Some(repository.credentials_secret.as_str()).filter(|name| !name.is_empty())
}

async fn credentials(ctx: &Context, secret: &str) -> Result<Credentials> {
    if let Some(token) = ctx.secret_value(secret, "token").await.ok().filter(|token| !token.trim().is_empty()) {
        return Ok(Credentials::Token(token.trim().to_string()));
    }
    let missing = || format!("secret {secret} has neither a token nor app-id, installation-id and private-key");
    let app_id = number(&ctx.secret_value(secret, "app-id").await.with_context(missing)?, secret, "app-id")?;
    let installation_id = number(&ctx.secret_value(secret, "installation-id").await.with_context(missing)?, secret, "installation-id")?;
    let pem = ctx.secret_value(secret, "private-key").await.with_context(missing)?;
    let key = EncodingKey::from_rsa_pem(pem.as_bytes()).map_err(|_| anyhow!("secret {secret} key private-key is not an RSA private key in PEM form"))?;
    Ok(Credentials::App { app_id, installation_id, key })
}

fn client(credentials: Credentials) -> Result<Octocrab> {
    let builder = Octocrab::builder().set_connect_timeout(Some(Duration::from_secs(10))).set_read_timeout(Some(Duration::from_secs(60)));
    match credentials {
        Credentials::Anonymous => builder.build().map_err(explain("build the anonymous GitHub client")),
        Credentials::Token(token) => builder.personal_token(token).build().map_err(explain("build the GitHub client")),
        Credentials::App { app_id, installation_id, key } => builder
            .app(AppId(app_id), key)
            .build()
            .map_err(explain("build the GitHub App client"))?
            .installation(InstallationId(installation_id))
            .map_err(explain("use the GitHub App installation")),
    }
}

fn number(value: &str, secret: &str, key: &str) -> Result<u64> {
    value.trim().parse().map_err(|_| anyhow!("secret {secret} key {key} is not a number"))
}

fn explain(action: impl Display) -> impl FnOnce(octocrab::Error) -> anyhow::Error {
    move |error| match &error {
        octocrab::Error::GitHub { source, .. } if refused(source) => Refused(format!("GitHub refused to {action}: {}", answer(source))).into(),
        octocrab::Error::GitHub { source, .. } => anyhow!("{action}: GitHub answered {}", answer(source)),
        other => anyhow!("{action}: {}", other.to_string().lines().next().unwrap_or_default()),
    }
}

fn answer(source: &GitHubError) -> String {
    let details: Vec<String> = source
        .errors
        .iter()
        .flatten()
        .map(|detail| detail.get("message").and_then(Value::as_str).map_or_else(|| detail.to_string(), str::to_string))
        .collect();
    let answer = format!("{} {}", source.status_code.as_u16(), source.message);
    if details.is_empty() { answer } else { format!("{answer} ({})", details.join("; ")) }
}

fn refused(source: &GitHubError) -> bool {
    let retry_after = source.headers.as_ref().is_some_and(|headers| headers.contains_key("retry-after"));
    permanent(source.status_code.as_u16(), &source.message, retry_after)
}

fn permanent(status: u16, message: &str, retry_after: bool) -> bool {
    match status {
        401 | 404 | 422 => true,
        403 => !retry_after && !message.to_ascii_lowercase().contains("rate limit"),
        _ => false,
    }
}

fn graphql_error(action: &str, errors: &[Value]) -> anyhow::Error {
    let messages: Vec<&str> = errors.iter().filter_map(|error| error.get("message").and_then(Value::as_str)).collect();
    let refusal = errors.iter().filter_map(|error| error.get("type").and_then(Value::as_str)).find(|kind| REFUSING_GRAPHQL_ERRORS.contains(kind));
    match refusal {
        Some(kind) => Refused(format!("GitHub refused to {action}: {kind} {}", messages.join("; "))).into(),
        None => anyhow!("{action}: GitHub GraphQL answered {}", messages.join("; ")),
    }
}

fn reference(pull: &PullRequest) -> PullRequestRef {
    PullRequestRef {
        number: pull.number,
        url: pull.html_url.as_ref().map(ToString::to_string).unwrap_or_default(),
        head_sha: pull.head.sha.clone(),
        checks: String::new(),
        merged_sha: None,
    }
}

fn same_owner(label: Option<&str>, owner: &str) -> bool {
    label.and_then(|label| label.split_once(':')).is_some_and(|(login, _)| login.eq_ignore_ascii_case(owner))
}

fn operator_branch(label: Option<&str>, branch: &str, owner: &str, prefix: &str) -> bool {
    same_owner(label, owner) && !prefix.is_empty() && branch.starts_with(prefix)
}

fn reverts(label: Option<&str>, branch: &str, owner: &str, number: u64) -> bool {
    same_owner(label, owner) && branch.starts_with(&format!("revert-{number}-"))
}

fn run_result(status: &str, conclusion: Option<&str>) -> Checks {
    match (status, conclusion) {
        ("completed", Some("success" | "neutral" | "skipped")) => Checks::Success,
        ("completed", Some("action_required")) => Checks::Pending,
        ("completed", _) => Checks::Failure,
        _ => Checks::Pending,
    }
}

fn status_result(state: &str) -> Checks {
    match state {
        "success" => Checks::Success,
        "pending" => Checks::Pending,
        _ => Checks::Failure,
    }
}

fn combine(results: &[Checks]) -> Checks {
    [Checks::Failure, Checks::Pending, Checks::Success].into_iter().find(|wanted| results.contains(wanted)).unwrap_or(Checks::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_runs_map_to_results() {
        assert_eq!(run_result("completed", Some("success")), Checks::Success);
        assert_eq!(run_result("completed", Some("skipped")), Checks::Success);
        assert_eq!(run_result("completed", Some("failure")), Checks::Failure);
        assert_eq!(run_result("completed", Some("cancelled")), Checks::Failure);
        assert_eq!(run_result("completed", Some("action_required")), Checks::Pending);
        assert_eq!(run_result("in_progress", None), Checks::Pending);
        assert_eq!(run_result("queued", None), Checks::Pending);
        assert_eq!(status_result("success"), Checks::Success);
        assert_eq!(status_result("pending"), Checks::Pending);
        assert_eq!(status_result("error"), Checks::Failure);
    }

    #[test]
    fn failure_wins_then_pending_then_success() {
        assert_eq!(combine(&[]), Checks::None);
        assert_eq!(combine(&[Checks::Success, Checks::Success]), Checks::Success);
        assert_eq!(combine(&[Checks::Success, Checks::Pending]), Checks::Pending);
        assert_eq!(combine(&[Checks::Pending, Checks::Failure, Checks::Success]), Checks::Failure);
    }

    #[test]
    fn only_operator_branches_of_the_owner_count() {
        assert!(operator_branch(Some("gucio1200:remediation/sonarr-0a1b"), "remediation/sonarr-0a1b", "Gucio1200", "remediation/"));
        assert!(!operator_branch(Some("someone:remediation/sonarr-0a1b"), "remediation/sonarr-0a1b", "gucio1200", "remediation/"));
        assert!(!operator_branch(Some("gucio1200:renovate/sonarr"), "renovate/sonarr", "gucio1200", "remediation/"));
        assert!(!operator_branch(None, "remediation/sonarr-0a1b", "gucio1200", "remediation/"));
        assert!(!operator_branch(Some("gucio1200:feature"), "feature", "gucio1200", ""));
    }

    #[tokio::test]
    async fn an_empty_secret_name_reads_anonymously() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let repository = |secret: &str| RepositorySpec { credentials_secret: secret.into(), ..RepositorySpec::default() };
        assert_eq!(secret_name(&repository("")), None);
        assert_eq!(secret_name(&repository("github")), Some("github"));
        assert!(client(Credentials::Anonymous).is_ok());
    }

    #[test]
    fn client_errors_are_refusals_and_limits_are_retried() {
        for status in [401, 404, 422] {
            assert!(permanent(status, "Not Found", false), "{status}");
        }
        assert!(permanent(403, "Resource not accessible by integration", false));
        assert!(!permanent(403, "You have exceeded a secondary rate limit. Please wait a few minutes.", false));
        assert!(!permanent(403, "API rate limit exceeded for installation ID 1.", false));
        assert!(!permanent(403, "Forbidden", true));
        for status in [409, 429, 500, 502, 503] {
            assert!(!permanent(status, "Server Error", false), "{status}");
        }
    }

    #[test]
    fn graphql_refusals_name_the_action() {
        let forbidden = [json!({"type": "FORBIDDEN", "message": "Resource not accessible by integration"})];
        let error = graphql_error("revert PR #5", &forbidden);
        assert!(error.downcast_ref::<Refused>().is_some());
        assert_eq!(format!("{error:#}"), "GitHub refused to revert PR #5: FORBIDDEN Resource not accessible by integration");
        let limited = [json!({"type": "RATE_LIMITED", "message": "API rate limit exceeded"}), json!({"message": "Something went wrong"})];
        let error = graphql_error("revert PR #5", &limited);
        assert!(error.downcast_ref::<Refused>().is_none());
        assert_eq!(format!("{error:#}"), "revert PR #5: GitHub GraphQL answered API rate limit exceeded; Something went wrong");
    }

    #[test]
    fn reverts_of_the_owner_are_found_by_branch() {
        assert!(reverts(Some("gucio1200:revert-5-remediation/sonarr-0a1b"), "revert-5-remediation/sonarr-0a1b", "Gucio1200", 5));
        assert!(!reverts(Some("gucio1200:revert-55-remediation/sonarr-0a1b"), "revert-55-remediation/sonarr-0a1b", "gucio1200", 5));
        assert!(!reverts(Some("someone:revert-5-remediation/sonarr-0a1b"), "revert-5-remediation/sonarr-0a1b", "gucio1200", 5));
        assert!(!reverts(Some("gucio1200:remediation/sonarr-0a1b"), "remediation/sonarr-0a1b", "gucio1200", 5));
    }
}
