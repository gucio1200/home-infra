use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::watcher;
use serde_json::Value;

use crate::api::{FileChange, GateCheck, Proposal, ProposalPhase, ProposalSpec, ProposalStatus, PullRequestRef, Replacement, RepositorySpec, ValueChange};
use crate::context::{Context, Error, current, now};
use crate::modules::forges::{Checks, Draft, Forge, PullState, Refused};
use crate::tools::repo::Files;
use crate::tools::{render, sanitize, yamledit};

const POLL: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(300);
const SLOT_WAIT: Duration = Duration::from_secs(1800);
const RECHECK: Duration = Duration::from_secs(15);
const DIFF_LIMIT: usize = 8 * 1024;
const DIFF_NOTE: &str = "... the diff is cut at 8 KB\n";
const DIFF_CELLS: usize = 1_000_000;
const CONTEXT_LINES: usize = 3;
const MESSAGE_LIMIT: usize = 600;
const RENDER_TAIL: usize = 400;
const KUSTOMIZATIONS: [&str; 2] = ["kustomization.yaml", "kustomization.yml"];

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Proposal>(), watcher::Config::default())
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, super::error_policy::<Proposal>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(proposal: Arc<Proposal>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = step(&ctx, &proposal).await;
    ctx.metrics.reconciled("proposal", result.is_ok());
    Ok(result?)
}

async fn step(ctx: &Context, proposal: &Proposal) -> Result<Action> {
    let before = proposal.status.clone().unwrap_or_default();
    let fresh = current(proposal, before.observed_generation);
    let mut status = before.clone();
    let wait = match (before.phase, &before.pull_request) {
        (ProposalPhase::Draft | ProposalPhase::Open, Some(pull)) if fresh => follow(ctx, pull, &mut status).await,
        (ProposalPhase::Blocked | ProposalPhase::DryRun | ProposalPhase::Merged | ProposalPhase::Closed | ProposalPhase::Failed, _) if fresh => None,
        _ => evaluate(ctx, proposal, &mut status).await,
    };
    save(ctx, proposal, &before, status).await?;
    Ok(wait.map_or_else(Action::await_change, Action::requeue))
}

async fn evaluate(ctx: &Context, proposal: &Proposal, status: &mut ProposalStatus) -> Option<Duration> {
    *status = ProposalStatus { observed_generation: proposal.metadata.generation, ..ProposalStatus::default() };
    let wait = match attempt(ctx, &proposal.spec, status).await {
        Ok(wait) => wait,
        Err(error) => setback(status, &error),
    };
    if status.phase == ProposalPhase::Pending {
        status.observed_generation = None;
    }
    wait
}

fn setback(status: &mut ProposalStatus, error: &anyhow::Error) -> Option<Duration> {
    if error.downcast_ref::<Refused>().is_some() {
        settle(status, ProposalPhase::Failed, format!("{error:#}"));
        return None;
    }
    settle(status, ProposalPhase::Pending, format!("Retrying in 5 minutes: {error:#}"));
    Some(RETRY)
}

async fn attempt(ctx: &Context, spec: &ProposalSpec, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    if let Some(number) = spec.revert_of {
        return revert(spec, number, forge.as_ref(), status).await;
    }
    if misconfigured(&spec.branch, &policy.spec.repository, status) {
        return Ok(None);
    }
    let snapshot = ctx.snapshot(&policy).await?;
    let renderer = Kustomize { workdir: ctx.settings.workdir.join("proposals") };
    let gate = gate(spec, &snapshot.files, &policy.spec.repository, &renderer).await?;
    submit(spec, &gate, &snapshot.sha, policy.spec.limits.max_open_pull_requests, forge.as_ref(), status).await
}

fn misconfigured(branch: &str, repository: &RepositorySpec, status: &mut ProposalStatus) -> bool {
    let problems = branch_problems(branch, repository);
    if problems.is_empty() {
        return false;
    }
    settle(status, ProposalPhase::Failed, format!("Configuration error: {}", problems.join("; ")));
    true
}

async fn follow(ctx: &Context, pull: &PullRequestRef, status: &mut ProposalStatus) -> Option<Duration> {
    match track(ctx, pull, status).await {
        Ok(wait) => wait,
        Err(error) => {
            status.message = Some(short(&format!("PR #{} could not be checked, retrying: {error:#}", pull.number)));
            Some(POLL)
        }
    }
}

async fn track(ctx: &Context, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    poll(pull, forge.as_ref(), status).await
}

async fn save(ctx: &Context, proposal: &Proposal, before: &ProposalStatus, mut status: ProposalStatus) -> Result<()> {
    status.updated_at = before.updated_at.clone();
    if status == *before {
        return Ok(());
    }
    status.updated_at = Some(now());
    ctx.apply_status::<Proposal, _>(&proposal.name_any(), &status).await?;
    if status.phase != before.phase {
        let warning = matches!(status.phase, ProposalPhase::Blocked | ProposalPhase::Closed | ProposalPhase::Failed);
        ctx.event(proposal, warning, &format!("{:?}", status.phase), status.message.as_deref().unwrap_or_default()).await;
    }
    Ok(())
}

pub async fn submit(spec: &ProposalSpec, gate: &Gate, base: &str, limit: u32, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    status.gate = gate.checks.clone();
    status.diff = gate.diff.clone();
    if !gate.passed() {
        settle(status, ProposalPhase::Blocked, gate.problems());
        return Ok(None);
    }
    if spec.dry_run {
        settle(status, ProposalPhase::DryRun, "Dry run: the change passed every check, no pull request was opened".into());
        return Ok(None);
    }
    let own = forge.open_pull_request(&spec.branch).await?;
    if own.is_none() && forge.open_pull_requests().await? >= limit {
        settle(status, ProposalPhase::Gated, "Waiting for a free pull request slot".into());
        return Ok(Some(SLOT_WAIT));
    }
    if forge.head().await? != base {
        settle(status, ProposalPhase::Pending, "The base branch moved, checking the change again".into());
        return Ok(Some(RECHECK));
    }
    let pull = forge.propose(&gate.draft(spec, base)).await?;
    let message = format!("PR #{} waits for checks", pull.number);
    status.pull_request = Some(PullRequestRef { checks: label(Checks::Pending).into(), ..pull });
    settle(status, ProposalPhase::Draft, message);
    Ok(Some(POLL))
}

pub async fn revert(spec: &ProposalSpec, number: u64, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let screened = screen(spec);
    status.gate = vec![screened.clone()];
    status.diff = None;
    if !screened.passed {
        settle(status, ProposalPhase::Blocked, format!("{}: {}", screened.name, screened.message));
        return Ok(None);
    }
    if spec.dry_run {
        settle(status, ProposalPhase::DryRun, format!("Dry run: PR #{number} would be reverted"));
        return Ok(None);
    }
    let pull = match forge.open_revert(number).await? {
        Some(pull) => pull,
        None => forge.revert(number, &spec.title, &spec.body).await?,
    };
    let message = format!("PR #{} reverts PR #{number}", pull.number);
    status.pull_request = Some(PullRequestRef { checks: label(Checks::Pending).into(), ..pull });
    settle(status, ProposalPhase::Open, message);
    Ok(Some(POLL))
}

pub async fn poll(pull: &PullRequestRef, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let state = forge.pull_request(pull.number).await?;
    let number = state.number;
    status.pull_request = Some(PullRequestRef {
        number,
        url: if state.url.is_empty() { pull.url.clone() } else { state.url.clone() },
        head_sha: state.head_sha.clone(),
        checks: label(state.checks).into(),
        merged_sha: state.merged_sha.clone(),
    });
    let (phase, message) = match state.state {
        PullState::Merged => (ProposalPhase::Merged, format!("PR #{number} was merged")),
        PullState::Closed => (ProposalPhase::Closed, format!("PR #{number} was closed without merging")),
        PullState::Open => match (status.phase, state.draft, state.checks) {
            (ProposalPhase::Draft, true, Checks::Success) => {
                forge.ready(number).await?;
                (ProposalPhase::Open, format!("PR #{number} passed its checks and is ready for review"))
            }
            (ProposalPhase::Draft, true, Checks::Failure) => (ProposalPhase::Draft, format!("Checks failed on PR #{number}")),
            (ProposalPhase::Draft, true, _) => (ProposalPhase::Draft, format!("PR #{number} waits for checks")),
            (_, _, Checks::Failure) => (ProposalPhase::Open, format!("Checks failed on PR #{number}")),
            _ => (ProposalPhase::Open, format!("PR #{number} is ready for review")),
        },
    };
    let wait = matches!(phase, ProposalPhase::Draft | ProposalPhase::Open).then_some(POLL);
    settle(status, phase, message);
    Ok(wait)
}

fn settle(status: &mut ProposalStatus, phase: ProposalPhase, message: String) {
    status.phase = phase;
    status.message = Some(short(&message));
}

fn label(checks: Checks) -> &'static str {
    match checks {
        Checks::None => "none",
        Checks::Pending => "pending",
        Checks::Success => "success",
        Checks::Failure => "failure",
    }
}

pub struct Gate {
    pub checks: Vec<GateCheck>,
    pub changed: Files,
    pub diff: Option<String>,
}

impl Gate {
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|check| check.passed)
    }

    pub fn problems(&self) -> String {
        self.checks.iter().filter(|check| !check.passed).map(|check| format!("{}: {}", check.name, check.message)).collect::<Vec<_>>().join("; ")
    }

    fn draft(&self, spec: &ProposalSpec, base: &str) -> Draft {
        Draft {
            branch: spec.branch.clone(),
            base: base.to_string(),
            title: spec.title.clone(),
            body: spec.body.clone(),
            files: self.changed.iter().map(|(path, content)| (path.clone(), Some(content.clone()))).collect(),
            labels: spec.labels.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    pub directory: String,
    pub error: String,
}

#[async_trait]
pub trait Render: Send + Sync {
    async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>>;
}

pub async fn gate(spec: &ProposalSpec, base: &Files, repository: &RepositorySpec, renderer: &dyn Render) -> Result<Gate> {
    let mut files = base.clone();
    let mut checks = vec![
        verdict("paths", path_problems(spec, &repository.path_prefix), within(&repository.path_prefix)),
        verdict("replacements", replace(&mut files, &spec.replacements), count(spec.replacements.len(), "replacement matched", "replacements matched")),
        verdict("values", set_values(&mut files, &spec.changes), count(spec.changes.len(), "value set", "values set")),
        verdict("new-files", create(&mut files, &spec.files), count(spec.files.len(), "new file", "new files")),
    ];
    let changed: Files = files.iter().filter(|(path, content)| base.get(*path) != Some(*content)).map(|(path, content)| (path.clone(), content.clone())).collect();
    let added = added_text(base, &changed);
    let secrets = findings(&added, sanitize::secrets);
    let leaks = !secrets.is_empty();
    let empty = if changed.is_empty() { vec!["the change does not modify any file".to_string()] } else { Vec::new() };
    checks.push(verdict("yaml", yaml_problems(base, &changed), "every changed YAML file parses".into()));
    checks.push(verdict("not-empty", empty, count(changed.len(), "file changes", "files change")));
    checks.push(screen(spec));
    checks.push(verdict("public-files", findings(&added, sanitize::public_text), "the added lines are safe to publish".into()));
    checks.push(verdict("secrets", secrets, "no secret-like text is added".into()));
    if checks.iter().all(|check| check.passed) {
        checks.push(render_check(renderer, base, &files, &changed).await?);
    }
    let diff = (!leaks).then(|| diff(base, &changed));
    Ok(Gate { checks, changed, diff })
}

pub fn screen(spec: &ProposalSpec) -> GateCheck {
    let problems = [("title", &spec.title), ("body", &spec.body), ("branch", &spec.branch)]
        .into_iter()
        .filter_map(|(field, text)| {
            let found = sanitize::public_text(text);
            (!found.is_empty()).then(|| format!("the {field} has {}", found.join(", ")))
        })
        .collect();
    verdict("public-text", problems, "the title, body and branch are safe to publish".into())
}

fn verdict(name: &str, problems: Vec<String>, success: String) -> GateCheck {
    let passed = problems.is_empty();
    let message = if passed { success } else { short(&problems.join("; ")) };
    GateCheck { name: name.into(), passed, message }
}

fn count(number: usize, one: &str, many: &str) -> String {
    if number == 1 { format!("1 {one}") } else { format!("{number} {many}") }
}

fn within(prefix: &str) -> String {
    if prefix.is_empty() { "every path is outside .github/".into() } else { format!("every path is under {prefix}") }
}

fn branch_problems(branch: &str, repository: &RepositorySpec) -> Vec<String> {
    let prefix = repository.branch_prefix.as_str();
    let mut problems = Vec::new();
    if prefix.is_empty() {
        problems.push("the policy has no branch prefix".to_string());
    } else if !branch.starts_with(prefix) || branch.len() == prefix.len() {
        problems.push(format!("{branch} is not a branch under {prefix}"));
    }
    if branch == repository.base_branch {
        problems.push(format!("{branch} is the base branch"));
    }
    if !valid_branch(branch) {
        problems.push(format!("\"{branch}\" is not a valid branch name"));
    }
    problems
}

fn valid_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 200
        && branch.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | '/'))
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("/.")
        && !branch.starts_with(['.', '/', '-'])
        && !branch.ends_with(['.', '/'])
        && !branch.ends_with(".lock")
}

fn path_problems(spec: &ProposalSpec, prefix: &str) -> Vec<String> {
    let touched: BTreeSet<&str> = spec
        .replacements
        .iter()
        .map(|replacement| replacement.file.as_str())
        .chain(spec.changes.iter().map(|change| change.file.as_str()))
        .chain(spec.files.iter().map(|file| file.path.as_str()))
        .collect();
    touched.into_iter().filter_map(|path| path_problem(path, prefix)).collect()
}

fn path_problem(path: &str, prefix: &str) -> Option<String> {
    if path.starts_with('/') || path.contains('\\') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        Some(format!("\"{path}\" is not a clean relative path"))
    } else if path.split('/').any(|part| part == ".github") {
        Some(format!("{path} is under .github/"))
    } else if !path.starts_with(prefix) {
        Some(format!("{path} is outside {prefix}"))
    } else {
        None
    }
}

fn replace(files: &mut Files, replacements: &[Replacement]) -> Vec<String> {
    let mut problems = Vec::new();
    for (index, replacement) in replacements.iter().enumerate() {
        let label = format!("replacement {} in {}", index + 1, replacement.file);
        let Some(content) = files.get_mut(&replacement.file) else {
            problems.push(format!("{label}: the file does not exist"));
            continue;
        };
        if replacement.find.is_empty() {
            problems.push(format!("{label}: the search text is empty"));
            continue;
        }
        let found = content.matches(replacement.find.as_str()).count();
        if found != replacement.count as usize {
            problems.push(format!("{label}: found {}, expected {}", count(found, "time", "times"), replacement.count));
            continue;
        }
        *content = content.replace(&replacement.find, &replacement.replace);
    }
    problems
}

fn set_values(files: &mut Files, changes: &[ValueChange]) -> Vec<String> {
    let mut problems = Vec::new();
    for change in changes {
        let label = format!("{} in {}", change.key, change.file);
        let Some(content) = files.get_mut(&change.file) else {
            problems.push(format!("{label}: the file does not exist"));
            continue;
        };
        match yamledit::set(content, change.document.as_deref(), &change.key, &change.value) {
            Ok(updated) => *content = updated,
            Err(error) => problems.push(format!("{label}: {error:#}")),
        }
    }
    problems
}

fn create(files: &mut Files, created: &[FileChange]) -> Vec<String> {
    let mut problems = Vec::new();
    for file in created {
        let Some(content) = &file.content else {
            problems.push(format!("{} has no content", file.path));
            continue;
        };
        if !is_yaml(&file.path) {
            problems.push(format!("{} must be a .yaml or .yml file", file.path));
        } else if files.contains_key(&file.path) {
            problems.push(format!("{} already exists", file.path));
        } else {
            files.insert(file.path.clone(), content.clone());
        }
    }
    problems
}

fn yaml_problems(base: &Files, changed: &Files) -> Vec<String> {
    changed
        .iter()
        .filter(|(path, _)| is_yaml(path))
        .filter(|(path, _)| base.get(*path).is_none_or(|before| parse(before).is_ok()))
        .filter_map(|(path, content)| parse(content).err().map(|error| format!("{path} no longer parses: {error}")))
        .collect()
}

fn parse(text: &str) -> Result<(), String> {
    serde_saphyr::from_multiple::<Value>(text).map(drop).map_err(|error| error.to_string().lines().next().unwrap_or_default().to_string())
}

fn added_text(base: &Files, changed: &Files) -> Vec<(String, String)> {
    changed.iter().map(|(path, content)| (path.clone(), added_lines(base.get(path).map(String::as_str).unwrap_or_default(), content))).collect()
}

fn findings(added: &[(String, String)], scan: fn(&str) -> Vec<String>) -> Vec<String> {
    added
        .iter()
        .filter_map(|(path, lines)| {
            let found = scan(lines);
            (!found.is_empty()).then(|| format!("{path} adds {}", found.join(", ")))
        })
        .collect()
}

fn is_yaml(path: &str) -> bool {
    path.ends_with(".yaml") || path.ends_with(".yml")
}

fn is_kustomization(path: &str) -> bool {
    KUSTOMIZATIONS.iter().any(|name| path == *name || path.ends_with(&format!("/{name}")))
}

async fn render_check(renderer: &dyn Render, base: &Files, files: &Files, changed: &Files) -> Result<GateCheck> {
    let directories = app_directories(files, changed);
    if directories.is_empty() {
        return Ok(GateCheck { name: "render".into(), passed: true, message: "no kustomization covers the changed files".into() });
    }
    let broken = renderer.render(files, &directories).await?;
    if broken.is_empty() {
        return Ok(GateCheck { name: "render".into(), passed: true, message: format!("kustomize build passed for {}", directories.join(", ")) });
    }
    let existing: Vec<String> = broken.iter().map(|item| item.directory.clone()).filter(|directory| has_kustomization(base, directory)).collect();
    let inherited = renderer.render(base, &existing).await?;
    let caused: Vec<Broken> = broken.into_iter().filter(|item| !inherited.iter().any(|old| old.directory == item.directory)).collect();
    if caused.is_empty() {
        bail!("The base does not render: {}", describe(&inherited));
    }
    Ok(GateCheck { name: "render".into(), passed: false, message: describe(&caused) })
}

fn describe(broken: &[Broken]) -> String {
    let text = broken.iter().map(|item| format!("kustomize build {}: {}", item.directory, item.error)).collect::<Vec<_>>().join("; ");
    tail(&text, RENDER_TAIL)
}

fn app_directories(files: &Files, changed: &Files) -> Vec<String> {
    changed.keys().filter_map(|path| nearest_kustomization(files, path)).collect::<BTreeSet<_>>().into_iter().collect()
}

fn nearest_kustomization(files: &Files, path: &str) -> Option<String> {
    let mut current = path;
    while let Some((parent, _)) = current.rsplit_once('/') {
        if has_kustomization(files, parent) {
            return Some(parent.to_string());
        }
        current = parent;
    }
    None
}

fn has_kustomization(files: &Files, directory: &str) -> bool {
    KUSTOMIZATIONS.iter().any(|name| files.contains_key(&format!("{directory}/{name}")))
}

struct Kustomize {
    workdir: PathBuf,
}

#[async_trait]
impl Render for Kustomize {
    async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>> {
        if directories.is_empty() {
            return Ok(Vec::new());
        }
        tokio::fs::create_dir_all(&self.workdir).await.with_context(|| format!("create {}", self.workdir.display()))?;
        let tree = tempfile::Builder::new().prefix("proposal-").tempdir_in(&self.workdir).context("create a directory for rendering")?;
        let mut copy = files.clone();
        for path in placeholders(files) {
            copy.entry(path).or_default();
        }
        let root = tree.path().to_path_buf();
        tokio::task::spawn_blocking(move || write_tree(&root, &copy)).await.context("write the files for rendering")??;
        let mut broken = Vec::new();
        for directory in directories {
            match render::kustomize_build(tree.path(), directory).await {
                Ok(_) => {}
                Err(error) if environmental(&error) => return Err(error.context(format!("kustomize build {directory} could not run"))),
                Err(error) => broken.push(Broken { directory: directory.clone(), error: format!("{error:#}") }),
            }
        }
        Ok(broken)
    }
}

fn environmental(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<std::io::Error>() || cause.is::<tokio::time::error::Elapsed>())
}

fn write_tree(root: &Path, files: &Files) -> Result<()> {
    for (path, content) in files {
        let relative = Path::new(path);
        if !relative.components().all(|part| matches!(part, Component::Normal(_))) {
            bail!("{path} is not a clean relative path");
        }
        let target = root.join(relative);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("create the directory of {path}"))?;
        }
        std::fs::write(&target, content).with_context(|| format!("write {path}"))?;
    }
    Ok(())
}

fn placeholders(files: &Files) -> Vec<String> {
    files
        .iter()
        .filter(|(path, _)| is_kustomization(path))
        .flat_map(|(path, content)| generator_inputs(path, content))
        .filter(|input| !files.contains_key(input))
        .collect()
}

fn generator_inputs(path: &str, content: &str) -> Vec<String> {
    let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
    let Ok(document) = serde_saphyr::from_str::<Value>(content) else {
        return Vec::new();
    };
    let generators = ["configMapGenerator", "secretGenerator"].into_iter().flat_map(|key| document.get(key).and_then(Value::as_array)).flatten();
    let mut inputs = Vec::new();
    for generator in generators {
        let files = strings(generator, "files").map(|entry| entry.split_once('=').map_or(entry, |(_, file)| file));
        let envs = strings(generator, "envs").chain(generator.get("env").and_then(Value::as_str));
        inputs.extend(files.chain(envs).filter_map(|input| resolve(directory, input)));
    }
    inputs
}

fn strings<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> + use<'a> {
    value.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
}

fn resolve(directory: &str, relative: &str) -> Option<String> {
    let mut parts: Vec<&str> = directory.split('/').filter(|part| !part.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit<'a> {
    Same(&'a str),
    Removed(&'a str),
    Added(&'a str),
}

fn edits<'a>(before: &'a str, after: &'a str) -> Vec<Edit<'a>> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let head = old.iter().zip(&new).take_while(|(left, right)| left == right).count();
    let tail = old[head..].iter().rev().zip(new[head..].iter().rev()).take_while(|(left, right)| left == right).count();
    let mut result: Vec<Edit> = old[..head].iter().copied().map(Edit::Same).collect();
    result.extend(middle(&old[head..old.len() - tail], &new[head..new.len() - tail]));
    result.extend(old[old.len() - tail..].iter().copied().map(Edit::Same));
    result
}

fn middle<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Edit<'a>> {
    if old.len().saturating_mul(new.len()) > DIFF_CELLS {
        return old.iter().copied().map(Edit::Removed).chain(new.iter().copied().map(Edit::Added)).collect();
    }
    let width = new.len() + 1;
    let mut common = vec![0u32; (old.len() + 1) * width];
    for row in (0..old.len()).rev() {
        for column in (0..new.len()).rev() {
            common[row * width + column] = if old[row] == new[column] {
                common[(row + 1) * width + column + 1] + 1
            } else {
                common[(row + 1) * width + column].max(common[row * width + column + 1])
            };
        }
    }
    let (mut row, mut column) = (0, 0);
    let mut result = Vec::new();
    while row < old.len() && column < new.len() {
        if old[row] == new[column] {
            result.push(Edit::Same(old[row]));
            row += 1;
            column += 1;
        } else if common[(row + 1) * width + column] >= common[row * width + column + 1] {
            result.push(Edit::Removed(old[row]));
            row += 1;
        } else {
            result.push(Edit::Added(new[column]));
            column += 1;
        }
    }
    result.extend(old[row..].iter().copied().map(Edit::Removed));
    result.extend(new[column..].iter().copied().map(Edit::Added));
    result
}

fn added_lines(before: &str, after: &str) -> String {
    edits(before, after)
        .into_iter()
        .filter_map(|edit| match edit {
            Edit::Added(line) => Some(line),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn diff(base: &Files, changed: &Files) -> String {
    let text: String = changed.iter().map(|(path, content)| unified(path, base.get(path).map(String::as_str), content)).collect();
    cap(text, DIFF_LIMIT)
}

fn unified(path: &str, before: Option<&str>, after: &str) -> String {
    let edits = edits(before.unwrap_or_default(), after);
    let source = if before.is_some() { format!("a/{path}") } else { "/dev/null".to_string() };
    let mut text = format!("--- {source}\n+++ b/{path}\n");
    for (start, end) in hunks(&edits) {
        text.push_str(&hunk(&edits[..start], &edits[start..end]));
    }
    text
}

fn hunks(edits: &[Edit]) -> Vec<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (index, _) in edits.iter().enumerate().filter(|(_, edit)| !matches!(edit, Edit::Same(_))) {
        match groups.last_mut() {
            Some((_, last)) if index - *last <= 2 * CONTEXT_LINES + 1 => *last = index,
            _ => groups.push((index, index)),
        }
    }
    groups.into_iter().map(|(first, last)| (first.saturating_sub(CONTEXT_LINES), (last + CONTEXT_LINES + 1).min(edits.len()))).collect()
}

fn hunk(earlier: &[Edit], lines: &[Edit]) -> String {
    let old = |edits: &[Edit]| edits.iter().filter(|edit| !matches!(edit, Edit::Added(_))).count();
    let new = |edits: &[Edit]| edits.iter().filter(|edit| !matches!(edit, Edit::Removed(_))).count();
    let mut text = format!("@@ -{} +{} @@\n", span(old(earlier), old(lines)), span(new(earlier), new(lines)));
    for edit in lines {
        let (mark, line) = match edit {
            Edit::Same(line) => (' ', line),
            Edit::Removed(line) => ('-', line),
            Edit::Added(line) => ('+', line),
        };
        text.push(mark);
        text.push_str(line);
        text.push('\n');
    }
    text
}

fn span(before: usize, length: usize) -> String {
    match length {
        0 => format!("{before},0"),
        1 => format!("{}", before + 1),
        _ => format!("{},{length}", before + 1),
    }
}

fn cap(text: String, limit: usize) -> String {
    if text.len() <= limit {
        return text;
    }
    let room = limit.saturating_sub(DIFF_NOTE.len());
    let keep = text.as_bytes()[..room].iter().rposition(|byte| *byte == b'\n').map_or(0, |index| index + 1);
    format!("{}{DIFF_NOTE}", &text[..keep])
}

fn short(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= MESSAGE_LIMIT { flat } else { format!("{}...", flat.chars().take(MESSAGE_LIMIT).collect::<String>()) }
}

fn tail(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let length = flat.chars().count();
    if length <= limit { flat } else { format!("...{}", flat.chars().skip(length - limit).collect::<String>()) }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use chrono::{DateTime, Utc};

    use super::*;
    use crate::api::ActionKind;
    use crate::modules::forges::{PullRequestState, WorkflowRun};

    const APP: &str = "k8s/apps/media/sonarr/app";
    const HELMRELEASE: &str = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: sonarr\nspec:\n  values:\n    image:\n      repository: ghcr.io/home-operations/sonarr\n      tag: 4.0.11\n";
    const KUSTOMIZATION: &str = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ./helmrelease.yaml\n";

    #[derive(Default)]
    struct FakeForge {
        open: u32,
        head: String,
        pull: Option<PullRequestState>,
        own: Option<PullRequestRef>,
        reverting: Option<PullRequestRef>,
        proposed: Mutex<Vec<Draft>>,
        readied: Mutex<Vec<u64>>,
        reverted: Mutex<Vec<(u64, String, String)>>,
    }

    #[async_trait::async_trait]
    impl Forge for FakeForge {
        async fn head(&self) -> Result<String> {
            Ok(self.head.clone())
        }

        async fn snapshot(&self, _sha: &str) -> Result<Files> {
            Ok(Files::new())
        }

        async fn open_pull_requests(&self) -> Result<u32> {
            Ok(self.open)
        }

        async fn propose(&self, draft: &Draft) -> Result<PullRequestRef> {
            self.proposed.lock().unwrap().push(draft.clone());
            Ok(PullRequestRef { number: 7, url: "https://github.com/o/r/pull/7".into(), head_sha: "c0ffee".into(), ..PullRequestRef::default() })
        }

        async fn pull_request(&self, _number: u64) -> Result<PullRequestState> {
            self.pull.clone().context("no pull request")
        }

        async fn ready(&self, number: u64) -> Result<()> {
            self.readied.lock().unwrap().push(number);
            Ok(())
        }

        async fn revert(&self, number: u64, title: &str, body: &str) -> Result<PullRequestRef> {
            self.reverted.lock().unwrap().push((number, title.into(), body.into()));
            Ok(PullRequestRef { number: 9, url: "https://github.com/o/r/pull/9".into(), head_sha: "beef".into(), ..PullRequestRef::default() })
        }

        async fn dispatch(&self, _workflow: &str, _git_ref: &str, _inputs: &BTreeMap<String, String>) -> Result<()> {
            Ok(())
        }

        async fn workflow_run(&self, _workflow: &str, _title: &str, _since: DateTime<Utc>) -> Result<Option<WorkflowRun>> {
            Ok(None)
        }

        async fn open_pull_request(&self, _branch: &str) -> Result<Option<PullRequestRef>> {
            Ok(self.own.clone())
        }

        async fn open_revert(&self, _number: u64) -> Result<Option<PullRequestRef>> {
            Ok(self.reverting.clone())
        }
    }

    #[derive(Default)]
    struct FakeRender {
        breaks_on: Option<&'static str>,
        error: String,
        unavailable: bool,
        seen: Mutex<Vec<String>>,
    }

    impl FakeRender {
        fn breaking(text: &'static str, error: &str) -> FakeRender {
            FakeRender { breaks_on: Some(text), error: error.into(), ..FakeRender::default() }
        }
    }

    #[async_trait::async_trait]
    impl Render for FakeRender {
        async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>> {
            self.seen.lock().unwrap().extend(directories.iter().cloned());
            if self.unavailable {
                anyhow::bail!("create /tmp/remediator/proposals: No space left on device");
            }
            let breaks = |directory: &String| {
                self.breaks_on.is_some_and(|text| files.iter().any(|(path, content)| path.starts_with(&format!("{directory}/")) && content.contains(text)))
            };
            Ok(directories.iter().filter(|directory| breaks(directory)).map(|directory| Broken { directory: directory.clone(), error: self.error.clone() }).collect())
        }
    }

    fn repository(prefix: &str) -> RepositorySpec {
        RepositorySpec {
            provider: "github".into(),
            owner: "gucio1200".into(),
            name: "home-infra".into(),
            base_branch: "main".into(),
            path_prefix: prefix.into(),
            branch_prefix: "remediation/".into(),
            credentials_secret: "github".into(),
        }
    }

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    fn base() -> Files {
        files(&[
            (&format!("{APP}/helmrelease.yaml"), HELMRELEASE),
            (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION),
            (".github/workflows/ci.yaml", "on: push\n"),
            ("k8s/apps/media/broken.yaml", "a: [unclosed\n"),
        ])
    }

    fn replacement(file: &str, find: &str, replace: &str, count: u32) -> Replacement {
        Replacement { file: file.into(), find: find.into(), replace: replace.into(), count }
    }

    fn bump() -> ProposalSpec {
        ProposalSpec {
            remediation: "sonarr-0a1b2c3d4e".into(),
            action: ActionKind::ImageBump,
            title: "Bump sonarr to 4.0.12".into(),
            body: "Issue:\n- The image is out of date\n\nSolution:\n- Use the newer release\n".into(),
            branch: "remediation/sonarr-0a1b2c3d4e".into(),
            replacements: vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12", 1)],
            labels: vec!["remediation".into()],
            ..ProposalSpec::default()
        }
    }

    async fn run_gate(spec: &ProposalSpec) -> Gate {
        gate(spec, &base(), &repository("k8s/"), &FakeRender::default()).await.unwrap()
    }

    fn check<'a>(gate: &'a Gate, name: &str) -> &'a GateCheck {
        gate.checks.iter().find(|check| check.name == name).unwrap_or_else(|| panic!("no {name} check in {:?}", gate.checks))
    }

    fn open_pull(draft: bool, checks: Checks) -> PullRequestState {
        PullRequestState { number: 7, url: "https://github.com/o/r/pull/7".into(), state: PullState::Open, draft, head_sha: "c0ffee".into(), merged_sha: None, checks }
    }

    fn with_phase(phase: ProposalPhase) -> ProposalStatus {
        ProposalStatus { phase, ..ProposalStatus::default() }
    }

    fn pull_ref() -> PullRequestRef {
        PullRequestRef { number: 7, url: "https://github.com/o/r/pull/7".into(), ..PullRequestRef::default() }
    }

    #[tokio::test]
    async fn clean_bump_passes_every_check() {
        let renderer = FakeRender::default();
        let gate = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.unwrap();
        assert!(gate.passed(), "{}", gate.problems());
        let names: Vec<&str> = gate.checks.iter().map(|check| check.name.as_str()).collect();
        assert_eq!(names, ["paths", "replacements", "values", "new-files", "yaml", "not-empty", "public-text", "public-files", "secrets", "render"]);
        assert_eq!(*renderer.seen.lock().unwrap(), vec![APP.to_string()]);
        assert_eq!(check(&gate, "render").message, format!("kustomize build passed for {APP}"));
        assert_eq!(gate.changed.len(), 1);
        let diff = gate.diff.expect("diff");
        assert_eq!(
            diff,
            format!(
                "--- a/{APP}/helmrelease.yaml\n+++ b/{APP}/helmrelease.yaml\n@@ -6,4 +6,4 @@\n   values:\n     image:\n       repository: ghcr.io/home-operations/sonarr\n-      tag: 4.0.11\n+      tag: 4.0.12\n"
            )
        );
    }

    #[tokio::test]
    async fn paths_stay_under_the_prefix_and_outside_github() {
        let mut spec = bump();
        spec.replacements.push(replacement(".github/workflows/ci.yaml", "push", "pull_request", 1));
        spec.files.push(FileChange { path: "talos/patch.yaml".into(), content: Some("a: 1\n".into()) });
        spec.files.push(FileChange { path: "k8s/../secret.yaml".into(), content: Some("a: 1\n".into()) });
        let renderer = FakeRender::default();
        let blocked = gate(&spec, &base(), &repository("k8s/"), &renderer).await.unwrap();
        let paths = check(&blocked, "paths");
        assert!(!paths.passed);
        assert!(paths.message.contains(".github/workflows/ci.yaml is under .github/"), "{}", paths.message);
        assert!(paths.message.contains("talos/patch.yaml is outside k8s/"), "{}", paths.message);
        assert!(paths.message.contains("\"k8s/../secret.yaml\" is not a clean relative path"), "{}", paths.message);
        assert!(blocked.checks.iter().all(|check| check.name != "render"));
        assert!(renderer.seen.lock().unwrap().is_empty());

        let mut spec = bump();
        spec.replacements = vec![replacement(".github/workflows/ci.yaml", "push", "pull_request", 1)];
        let unprefixed = gate(&spec, &base(), &repository(""), &FakeRender::default()).await.unwrap();
        assert!(!check(&unprefixed, "paths").passed);
    }

    #[test]
    fn bad_branch_settings_fail_instead_of_blocking() {
        let mut status = ProposalStatus::default();
        assert!(misconfigured("main", &repository("k8s/"), &mut status));
        assert_eq!(status.phase, ProposalPhase::Failed);
        assert_eq!(status.message.as_deref(), Some("Configuration error: main is not a branch under remediation/; main is the base branch"));
        for branch in ["remediation/a..b", "remediation/", "remediation/x y", ""] {
            assert!(misconfigured(branch, &repository("k8s/"), &mut ProposalStatus::default()), "{branch}");
        }
        let unprefixed = RepositorySpec { branch_prefix: String::new(), ..repository("k8s/") };
        let mut status = ProposalStatus::default();
        assert!(misconfigured("remediation/sonarr-0a1b2c3d4e", &unprefixed, &mut status));
        assert_eq!(status.message.as_deref(), Some("Configuration error: the policy has no branch prefix"));
        let mut status = ProposalStatus::default();
        assert!(!misconfigured("remediation/sonarr-0a1b2c3d4e", &repository("k8s/"), &mut status));
        assert_eq!(status, ProposalStatus::default());
    }

    #[tokio::test]
    async fn replacements_match_exactly_their_count() {
        let mut spec = bump();
        spec.replacements = vec![
            replacement(&format!("{APP}/helmrelease.yaml"), "sonarr", "radarr", 1),
            replacement(&format!("{APP}/missing.yaml"), "a", "b", 1),
            replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12", 1),
        ];
        let gate = run_gate(&spec).await;
        let replacements = check(&gate, "replacements");
        assert!(!replacements.passed);
        assert_eq!(
            replacements.message,
            format!("replacement 1 in {APP}/helmrelease.yaml: found 2 times, expected 1; replacement 2 in {APP}/missing.yaml: the file does not exist")
        );
        assert!(!gate.passed());

        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "sonarr", "radarr", 2)];
        let gate = run_gate(&spec).await;
        assert!(gate.passed(), "{}", gate.problems());
        assert_eq!(gate.changed[&format!("{APP}/helmrelease.yaml")].matches("radarr").count(), 2);
    }

    #[tokio::test]
    async fn new_files_may_only_be_created() {
        let mut spec = bump();
        spec.replacements.clear();
        spec.files = vec![
            FileChange { path: format!("{APP}/kustomization.yaml"), content: Some("resources: []\n".into()) },
            FileChange { path: format!("{APP}/README.md"), content: Some("hello\n".into()) },
            FileChange { path: format!("{APP}/empty.yaml"), content: None },
        ];
        let gate = run_gate(&spec).await;
        let created = check(&gate, "new-files");
        assert!(!created.passed);
        assert_eq!(
            created.message,
            format!("{APP}/kustomization.yaml already exists; {APP}/README.md must be a .yaml or .yml file; {APP}/empty.yaml has no content")
        );

        let policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: sonarr\n";
        spec.files = vec![FileChange { path: format!("{APP}/networkpolicy.yaml"), content: Some(policy.into()) }];
        let gate = run_gate(&spec).await;
        assert!(gate.passed(), "{}", gate.problems());
        assert_eq!(gate.diff.expect("diff"), format!("--- /dev/null\n+++ b/{APP}/networkpolicy.yaml\n@@ -0,0 +1,4 @@\n+apiVersion: networking.k8s.io/v1\n+kind: NetworkPolicy\n+metadata:\n+  name: sonarr\n"));
    }

    #[tokio::test]
    async fn value_changes_need_an_existing_file() {
        let mut spec = bump();
        spec.changes = vec![ValueChange { file: format!("{APP}/values.yaml"), key: "image.tag".into(), value: "4.0.12".into(), ..ValueChange::default() }];
        let gate = run_gate(&spec).await;
        let values = check(&gate, "values");
        assert!(!values.passed);
        assert_eq!(values.message, format!("image.tag in {APP}/values.yaml: the file does not exist"));
    }

    #[tokio::test]
    async fn changed_yaml_must_still_parse() {
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: [4.0.12", 1)];
        let gate = run_gate(&spec).await;
        let yaml = check(&gate, "yaml");
        assert!(!yaml.passed);
        assert!(yaml.message.starts_with(&format!("{APP}/helmrelease.yaml no longer parses")), "{}", yaml.message);

        spec.replacements = vec![replacement("k8s/apps/media/broken.yaml", "a:", "b:", 1)];
        let gate = run_gate(&spec).await;
        assert!(check(&gate, "yaml").passed, "{}", gate.problems());
    }

    #[tokio::test]
    async fn empty_changes_are_blocked() {
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.11", 1)];
        let gate = run_gate(&spec).await;
        let empty = check(&gate, "not-empty");
        assert!(!empty.passed);
        assert_eq!(empty.message, "the change does not modify any file");
    }

    #[tokio::test]
    async fn public_text_is_checked_on_title_body_and_branch() {
        let mut spec = bump();
        spec.title = "Fix CVE-2024-12345 in sonarr".into();
        spec.body = "Removes 3 critical findings".into();
        let gate = run_gate(&spec).await;
        let public = check(&gate, "public-text");
        assert!(!public.passed);
        assert_eq!(public.message, "the title has CVE id CVE-2024-12345; the body has the severity count \"3 critical\"");
    }

    #[tokio::test]
    async fn added_secrets_block_and_hide_the_diff() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", &format!("tag: 4.0.12\n      auth: {token}"), 1)];
        let gate = run_gate(&spec).await;
        let secrets = check(&gate, "secrets");
        assert!(!secrets.passed);
        assert_eq!(secrets.message, format!("{APP}/helmrelease.yaml adds a GitHub token"));
        assert!(gate.diff.is_none());
        assert!(!gate.problems().contains(&token));
    }

    #[tokio::test]
    async fn added_lines_must_be_safe_to_publish() {
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12 # drops CVE-2024-12345", 1)];
        let blocked = run_gate(&spec).await;
        let public = check(&blocked, "public-files");
        assert!(!public.passed);
        assert_eq!(public.message, format!("{APP}/helmrelease.yaml adds CVE id CVE-2024-12345"));
        assert!(blocked.checks.iter().all(|check| check.name != "render"));

        let hosted = HELMRELEASE.replace("    image:\n", "    url: http://sonarr.media.svc.cluster.local\n    image:\n");
        let tree = files(&[(&format!("{APP}/helmrelease.yaml"), &hosted), (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION)]);
        let untouched = gate(&bump(), &tree, &repository("k8s/"), &FakeRender::default()).await.unwrap();
        assert!(untouched.passed(), "{}", untouched.problems());
    }

    #[tokio::test]
    async fn render_errors_block_with_their_tail() {
        let renderer = FakeRender::breaking("tag: 4.0.12", &format!("{} accumulating resources: missing.yaml not found", "noise ".repeat(100)));
        let gate = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.unwrap();
        let render = check(&gate, "render");
        assert!(!render.passed);
        assert!(render.message.ends_with("accumulating resources: missing.yaml not found"), "{}", render.message);
        assert!(render.message.chars().count() <= RENDER_TAIL + 3);
        assert!(gate.problems().starts_with("render: ..."));
        assert_eq!(*renderer.seen.lock().unwrap(), vec![APP.to_string(), APP.to_string()]);
    }

    #[tokio::test]
    async fn a_base_that_does_not_render_is_retried() {
        let renderer = FakeRender::breaking("sonarr", "accumulating resources: missing.yaml not found");
        let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
        assert_eq!(format!("{error:#}"), format!("The base does not render: kustomize build {APP}: accumulating resources: missing.yaml not found"));
        let mut status = ProposalStatus::default();
        assert_eq!(setback(&mut status, &error), Some(RETRY));
        assert_eq!(status.phase, ProposalPhase::Pending);
        assert!(status.message.as_deref().unwrap_or_default().starts_with("Retrying in 5 minutes: The base does not render"));
    }

    #[tokio::test]
    async fn render_infrastructure_problems_are_retried() {
        let renderer = FakeRender { unavailable: true, ..FakeRender::default() };
        let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
        assert!(format!("{error:#}").contains("No space left on device"));
    }

    #[tokio::test]
    async fn new_directories_that_do_not_render_are_blocked() {
        let directory = "k8s/apps/media/extra";
        let mut spec = bump();
        spec.replacements.clear();
        spec.files = vec![
            FileChange { path: format!("{directory}/kustomization.yaml"), content: Some("resources:\n  - ./policy.yaml\n".into()) },
            FileChange { path: format!("{directory}/policy.yaml"), content: Some("kind: Broken\n".into()) },
        ];
        let renderer = FakeRender::breaking("kind: Broken", "no matches for kind Broken");
        let gate = gate(&spec, &base(), &repository("k8s/"), &renderer).await.unwrap();
        let render = check(&gate, "render");
        assert!(!render.passed);
        assert_eq!(render.message, format!("kustomize build {directory}: no matches for kind Broken"));
        assert_eq!(*renderer.seen.lock().unwrap(), vec![directory.to_string()]);
    }

    #[tokio::test]
    async fn missing_tools_and_timeouts_are_environmental() {
        let missing = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound)).context("run kustomize");
        assert!(environmental(&missing));
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>()).await.unwrap_err();
        assert!(environmental(&anyhow::Error::new(elapsed).context("kustomize build timed out after 120s")));
        let killed = std::io::Error::new(std::io::ErrorKind::Interrupted, "kustomize build was stopped by signal 9");
        assert!(environmental(&anyhow::Error::new(killed)));
        assert!(!environmental(&anyhow::anyhow!("kustomize build failed: accumulating resources: missing.yaml not found")));
        assert!(!environmental(&anyhow::anyhow!("kustomize build failed: fetching https://example.com: request timed out after 30s")));
    }

    #[test]
    fn refusals_fail_and_other_errors_retry() {
        let refused = anyhow::Error::new(Refused("GitHub refused to open the pull request: 422 Validation Failed".into())).context("propose the change");
        let mut status = ProposalStatus::default();
        assert_eq!(setback(&mut status, &refused), None);
        assert_eq!(status.phase, ProposalPhase::Failed);
        assert_eq!(status.message.as_deref(), Some("propose the change: GitHub refused to open the pull request: 422 Validation Failed"));
        let mut status = ProposalStatus::default();
        assert_eq!(setback(&mut status, &anyhow::anyhow!("read branch main: GitHub answered 502 Bad Gateway")), Some(RETRY));
        assert_eq!(status.phase, ProposalPhase::Pending);
        assert_eq!(status.message.as_deref(), Some("Retrying in 5 minutes: read branch main: GitHub answered 502 Bad Gateway"));
    }

    #[test]
    fn the_nearest_kustomization_is_rendered() {
        let tree = files(&[
            ("k8s/apps/media/kustomization.yaml", "resources: []\n"),
            ("k8s/apps/media/sonarr/ks.yaml", "a: 1\n"),
            (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION),
            (&format!("{APP}/resources/config.yaml"), "a: 1\n"),
            ("k8s/bootstrap/talos/talconfig.yaml", "a: 1\n"),
        ]);
        let changed = files(&[
            ("k8s/apps/media/sonarr/ks.yaml", "a: 2\n"),
            (&format!("{APP}/resources/config.yaml"), "a: 2\n"),
            ("k8s/bootstrap/talos/talconfig.yaml", "a: 2\n"),
        ]);
        assert_eq!(app_directories(&tree, &changed), vec!["k8s/apps/media".to_string(), APP.to_string()]);
    }

    #[test]
    fn generator_inputs_get_placeholders() {
        let kustomization = "configMapGenerator:\n  - name: scripts\n    files:\n      - watchdog.sh\n      - config.json=./resources/config.json\n      - present.yaml\n    envs:\n      - ../shared/app.env\nsecretGenerator:\n  - name: extra\n    env: ./secret.env\n";
        let tree = files(&[(&format!("{APP}/kustomization.yaml"), kustomization), (&format!("{APP}/present.yaml"), "a: 1\n")]);
        assert_eq!(
            placeholders(&tree),
            vec![
                format!("{APP}/watchdog.sh"),
                format!("{APP}/resources/config.json"),
                "k8s/apps/media/sonarr/shared/app.env".to_string(),
                format!("{APP}/secret.env"),
            ]
        );
        assert_eq!(resolve("k8s", "../../escape"), None);
    }

    #[test]
    fn the_tree_is_written_inside_its_root() {
        let root = tempfile::tempdir().unwrap();
        write_tree(root.path(), &files(&[(&format!("{APP}/kustomization.yaml"), KUSTOMIZATION)])).unwrap();
        assert_eq!(std::fs::read_to_string(root.path().join(APP).join("kustomization.yaml")).unwrap(), KUSTOMIZATION);
        assert!(write_tree(root.path(), &files(&[("../outside.yaml", "a: 1\n")])).is_err());
    }

    #[test]
    fn distant_changes_get_separate_hunks() {
        let before: String = (1..=20).map(|line| format!("line {line}\n")).collect();
        let after = before.replace("line 2\n", "line two\n").replace("line 19\n", "line nineteen\n");
        let text = unified("k8s/a.yaml", Some(&before), &after);
        let headers: Vec<&str> = text.lines().filter(|line| line.starts_with("@@")).collect();
        assert_eq!(headers, ["@@ -1,5 +1,5 @@", "@@ -16,5 +16,5 @@"]);
        let close = before.replace("line 5\n", "line five\n");
        let close = close.replace("line 11\n", "line eleven\n");
        let text = unified("k8s/a.yaml", Some(&before), &close);
        assert_eq!(text.lines().filter(|line| line.starts_with("@@")).collect::<Vec<_>>(), ["@@ -2,13 +2,13 @@"]);
        let removed = unified("k8s/a.yaml", Some("a: 1\nb: 2\n"), "a: 1\n");
        assert_eq!(removed, "--- a/k8s/a.yaml\n+++ b/k8s/a.yaml\n@@ -1,2 +1 @@\n a: 1\n-b: 2\n");
    }

    #[test]
    fn long_diffs_are_cut_at_a_line() {
        let text: String = (0..2000).map(|line| format!("line {line}\n")).collect();
        let capped = cap(text, DIFF_LIMIT);
        assert!(capped.len() <= DIFF_LIMIT);
        assert!(capped.ends_with(DIFF_NOTE));
        assert!(capped.trim_end_matches(DIFF_NOTE).ends_with('\n'));
        assert_eq!(cap("short\n".into(), DIFF_LIMIT), "short\n");
    }

    #[tokio::test]
    async fn blocked_gates_do_not_reach_the_forge() {
        let mut spec = bump();
        spec.replacements[0].count = 2;
        let gate = run_gate(&spec).await;
        let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Blocked);
        assert!(status.message.as_deref().unwrap_or_default().starts_with("replacements: replacement 1"));
        assert!(!status.gate.is_empty());
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn dry_runs_stop_after_the_gate() {
        let spec = ProposalSpec { dry_run: true, ..bump() };
        let gate = run_gate(&spec).await;
        let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::DryRun);
        assert!(status.diff.as_deref().unwrap_or_default().contains("+      tag: 4.0.12"));
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn full_slots_wait_for_a_free_one() {
        let gate = run_gate(&bump()).await;
        let forge = FakeForge { open: 5, head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(SLOT_WAIT));
        assert_eq!(status.phase, ProposalPhase::Gated);
        assert_eq!(status.message.as_deref(), Some("Waiting for a free pull request slot"));
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_own_open_pull_request_is_updated_even_when_slots_are_full() {
        let gate = run_gate(&bump()).await;
        let own = PullRequestRef { number: 3, url: "https://github.com/o/r/pull/3".into(), ..PullRequestRef::default() };
        let forge = FakeForge { open: 5, head: "base".into(), own: Some(own), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert!(status.pull_request.is_some());
        assert_eq!(forge.proposed.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_moved_base_is_checked_again() {
        let gate = run_gate(&bump()).await;
        let forge = FakeForge { head: "newer".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(RECHECK));
        assert_eq!(status.phase, ProposalPhase::Pending);
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_passing_gate_opens_a_draft() {
        let gate = run_gate(&bump()).await;
        let forge = FakeForge { open: 4, head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));
        let pull = status.pull_request.expect("pull request");
        assert_eq!((pull.number, pull.checks.as_str(), pull.head_sha.as_str()), (7, "pending", "c0ffee"));
        let proposed = forge.proposed.lock().unwrap();
        assert_eq!(proposed.len(), 1);
        assert_eq!(proposed[0].branch, "remediation/sonarr-0a1b2c3d4e");
        assert_eq!(proposed[0].base, "base");
        assert_eq!(proposed[0].labels, vec!["remediation".to_string()]);
        let content = proposed[0].files[&format!("{APP}/helmrelease.yaml")].as_deref().unwrap_or_default();
        assert!(content.contains("tag: 4.0.12") && !content.contains("tag: 4.0.11"));
    }

    #[tokio::test]
    async fn passing_checks_make_a_draft_ready() {
        let forge = FakeForge { pull: Some(open_pull(true, Checks::Success)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("success"));
        assert_eq!(*forge.readied.lock().unwrap(), vec![7]);
    }

    #[tokio::test]
    async fn failing_or_pending_checks_keep_the_draft() {
        let forge = FakeForge { pull: Some(open_pull(true, Checks::Failure)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        poll(&pull_ref(), &forge, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert_eq!(status.message.as_deref(), Some("Checks failed on PR #7"));
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("failure"));

        let forge = FakeForge { pull: Some(open_pull(true, Checks::Pending)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        poll(&pull_ref(), &forge, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));
        assert!(forge.readied.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_draft_marked_ready_by_hand_is_open() {
        let forge = FakeForge { pull: Some(open_pull(false, Checks::None)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        poll(&pull_ref(), &forge, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("none"));
        assert!(forge.readied.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn merged_and_closed_pull_requests_end_polling() {
        let merged = PullRequestState { state: PullState::Merged, merged_sha: Some("feed".into()), checks: Checks::None, ..open_pull(false, Checks::None) };
        let forge = FakeForge { pull: Some(merged), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Open);
        assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Merged);
        assert_eq!(status.pull_request.as_ref().and_then(|pull| pull.merged_sha.as_deref()), Some("feed"));

        let closed = PullRequestState { state: PullState::Closed, ..open_pull(true, Checks::Failure) };
        let forge = FakeForge { pull: Some(closed), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Closed);
        assert_eq!(status.message.as_deref(), Some("PR #7 was closed without merging"));
    }

    #[tokio::test]
    async fn reverts_skip_the_file_gate() {
        let spec = ProposalSpec {
            title: "Revert \"Bump sonarr to 4.0.12\"".into(),
            body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
            branch: "remediation/sonarr-0a1b2c3d4e-revert".into(),
            revert_of: Some(5),
            ..ProposalSpec::default()
        };
        let forge = FakeForge::default();
        let mut status = ProposalStatus::default();
        assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.message.as_deref(), Some("PR #9 reverts PR #5"));
        assert_eq!(status.gate.len(), 1);
        assert!(status.gate[0].passed);
        assert_eq!(status.pull_request.as_ref().map(|pull| (pull.number, pull.checks.as_str())), Some((9, "pending")));
        assert_eq!(*forge.reverted.lock().unwrap(), vec![(5, spec.title.clone(), spec.body.clone())]);
    }

    #[tokio::test]
    async fn an_open_revert_is_reused() {
        let spec = ProposalSpec {
            title: "Revert \"Bump sonarr to 4.0.12\"".into(),
            body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
            branch: "remediation/sonarr-0a1b2c3d4e-revert".into(),
            revert_of: Some(5),
            ..ProposalSpec::default()
        };
        let open = PullRequestRef { number: 11, url: "https://github.com/o/r/pull/11".into(), head_sha: "d00d".into(), ..PullRequestRef::default() };
        let forge = FakeForge { reverting: Some(open), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.message.as_deref(), Some("PR #11 reverts PR #5"));
        assert_eq!(status.pull_request.as_ref().map(|pull| (pull.number, pull.checks.as_str())), Some((11, "pending")));
        assert!(forge.reverted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn reverts_with_unsafe_text_are_blocked() {
        let spec = ProposalSpec { title: "Revert the change on 192.0.2.10".into(), branch: "remediation/x-revert".into(), revert_of: Some(5), ..ProposalSpec::default() };
        let forge = FakeForge::default();
        let mut status = ProposalStatus::default();
        assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Blocked);
        assert_eq!(status.message.as_deref(), Some("public-text: the title has the IP address 192.0.2.10"));
        assert!(forge.reverted.lock().unwrap().is_empty());
    }
}
