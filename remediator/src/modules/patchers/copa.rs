use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};

use super::Patcher;
use crate::api::{ImageTarget, Patch, PatchPhase, PatchStatus, PatchingSpec, RemediationPolicy, ScanSummary};
use crate::context::Context;
use crate::modules::forges::{Forge, WorkflowRun};
use crate::tools::engine::Engine;
use crate::tools::image::ImageRef;
use crate::tools::plan;
use crate::tools::registry::Registry;
use crate::tools::scan::Report;

const LOOKBACK: TimeDelta = TimeDelta::minutes(2);
const RUN_START_LIMIT: TimeDelta = TimeDelta::minutes(10);

pub struct CopaWorkflow;

#[async_trait]
impl Patcher for CopaWorkflow {
    fn name(&self) -> &'static str {
        "copa-workflow"
    }

    async fn advance(&self, ctx: &Context, policy: &RemediationPolicy, patch: &Patch) -> anyhow::Result<PatchStatus> {
        let patching = policy.spec.patching.as_ref().context("patching is not configured")?;
        let forge = ctx.forge(policy).await?;
        let images = LiveImages { ctx, policy, registry: Registry::new() };
        let workflow = Workflow {
            forge: forge.as_ref(),
            images: &images,
            patching,
            timeout: TimeDelta::minutes(i64::from(policy.spec.limits.patch_timeout_minutes)),
            now: Utc::now(),
        };
        workflow.advance(patch).await
    }
}

#[async_trait]
trait Images: Send + Sync {
    async fn digest(&self, image: &ImageRef, tag: &str) -> anyhow::Result<Option<String>>;
    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>>;
}

struct LiveImages<'a> {
    ctx: &'a Context,
    policy: &'a RemediationPolicy,
    registry: Registry,
}

#[async_trait]
impl Images for LiveImages<'_> {
    async fn digest(&self, image: &ImageRef, tag: &str) -> anyhow::Result<Option<String>> {
        self.registry.digest(image, tag).await
    }

    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>> {
        self.ctx.scan(self.policy, reference).await
    }
}

struct Workflow<'a> {
    forge: &'a dyn Forge,
    images: &'a dyn Images,
    patching: &'a PatchingSpec,
    timeout: TimeDelta,
    now: DateTime<Utc>,
}

impl Workflow<'_> {
    async fn advance(&self, patch: &Patch) -> anyhow::Result<PatchStatus> {
        let status = patch.status.clone().unwrap_or_default();
        let base = match base_image(&patch.spec.base) {
            Ok(base) => base,
            Err(problem) => return Ok(self.finish(status, PatchPhase::Failed, problem)),
        };
        match status.phase {
            PatchPhase::Pending => Ok(self.dispatch(status, &base).await),
            PatchPhase::Dispatched | PatchPhase::Running => self.follow(status, &base, &patch.spec.target).await,
            PatchPhase::Succeeded | PatchPhase::NothingToPatch | PatchPhase::Failed => Ok(status),
        }
    }

    async fn dispatch(&self, status: PatchStatus, base: &ImageRef) -> PatchStatus {
        let inputs = BTreeMap::from([("image".to_string(), base.to_string())]);
        match self.forge.dispatch(&self.patching.workflow, &self.patching.git_ref, &inputs).await {
            Ok(()) => PatchStatus {
                phase: PatchPhase::Dispatched,
                message: Some(format!("Copa workflow dispatched for {base}")),
                dispatched_at: Some(stamp(self.now)),
                run_id: None,
                run_url: None,
                ..status
            },
            Err(error) => self.finish(status, PatchPhase::Failed, format!("the Copa workflow could not be dispatched: {error:#}")),
        }
    }

    async fn follow(&self, status: PatchStatus, base: &ImageRef, target: &str) -> anyhow::Result<PatchStatus> {
        let Some(dispatched) = status.dispatched_at.as_deref().and_then(parse_time) else {
            return Ok(self.dispatch(status, base).await);
        };
        let elapsed = self.now - dispatched;
        let run = self
            .forge
            .workflow_run(&self.patching.workflow, &run_title(base), dispatched - LOOKBACK)
            .await
            .context("looking up the Copa workflow run")?;
        match run {
            Some(run) if run.completed => {
                let status = with_run(status, &run);
                match self.conclude(status.clone(), base, target, &run).await {
                    Err(error) if elapsed > self.timeout => Ok(self.finish(status, PatchPhase::Failed, format!("{error:#}"))),
                    result => result,
                }
            }
            Some(run) if elapsed > self.timeout => Ok(self.finish(with_run(status, &run), PatchPhase::Failed, self.timed_out())),
            None if elapsed > self.timeout => Ok(self.finish(status, PatchPhase::Failed, self.timed_out())),
            None if elapsed > RUN_START_LIMIT => {
                Ok(self.finish(status, PatchPhase::Failed, "workflow run not found 10 minutes after the dispatch".into()))
            }
            None => Ok(status),
            Some(run) => Ok(PatchStatus {
                phase: PatchPhase::Running,
                message: Some(format!("Copa workflow run {} is in progress", run.id)),
                ..with_run(status, &run)
            }),
        }
    }

    async fn conclude(&self, status: PatchStatus, base: &ImageRef, target: &str, run: &WorkflowRun) -> anyhow::Result<PatchStatus> {
        if run.conclusion.as_deref() != Some("success") {
            let conclusion = run.conclusion.as_deref().unwrap_or("no conclusion");
            return Ok(self.finish(status, PatchPhase::Failed, format!("the Copa workflow run ended with {conclusion}: {}", run.url)));
        }
        let Some((image, tag)) = ImageRef::parse(target).and_then(|image| image.tag.clone().map(|tag| (image, tag))) else {
            return Ok(self.finish(status, PatchPhase::Failed, format!("the patch target {target} is not an image with a tag")));
        };
        let Some(digest) = self.images.digest(&image, &tag).await? else {
            return Ok(self.finish(status, PatchPhase::Failed, format!("the Copa workflow succeeded but {image} is not in the registry")));
        };
        let patched = image.with(&tag, &digest);
        let before = self.images.scan(&Engine::reference(base)).await?;
        let after = self.images.scan(&Engine::reference(&patched)).await?;
        let counts = format!("{} serious findings before, {} after", before.serious().len(), after.serious().len());
        let status = PatchStatus { scan: Some(summary(&after)), ..status };
        if !plan::acceptable(&before, &after, false) {
            return Ok(self.finish(status, PatchPhase::NothingToPatch, format!("Copa did not remove serious findings: {counts}")));
        }
        let message = format!("{patched} is ready: {counts}");
        let patched = ImageTarget { name: patched.name(), tag: Some(tag), digest: Some(digest) };
        Ok(self.finish(PatchStatus { patched: Some(patched), ..status }, PatchPhase::Succeeded, message))
    }

    fn finish(&self, status: PatchStatus, phase: PatchPhase, message: String) -> PatchStatus {
        PatchStatus { phase, message: Some(message), completed_at: Some(stamp(self.now)), ..status }
    }

    fn timed_out(&self) -> String {
        format!("the Copa workflow timed out after {} minutes", self.timeout.num_minutes())
    }
}

fn base_image(base: &ImageTarget) -> Result<ImageRef, String> {
    ImageRef::parse(&base.to_string())
        .filter(|image| image.tag.is_some() && image.digest.is_some())
        .ok_or_else(|| format!("the base image {base} needs a tag and a digest"))
}

fn run_title(image: &ImageRef) -> String {
    format!("Copa Patch {image}")
}

fn with_run(status: PatchStatus, run: &WorkflowRun) -> PatchStatus {
    PatchStatus { run_id: Some(run.id), run_url: Some(run.url.clone()), ..status }
}

fn summary(report: &Report) -> ScanSummary {
    ScanSummary {
        serious: report.serious().len() as u32,
        fixable: report.serious_fixable() as u32,
        os_fixable: report.serious_os_fixable() as u32,
        ..ScanSummary::default()
    }
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::api::{PatchSpec, PullRequestRef};
    use crate::modules::forges::{Draft, PullRequestState};
    use crate::tools::repo::Files;
    use crate::tools::scan::Finding;

    const BASE: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const PATCHED: &str = "sha256:7d3ac4c5b2a1e0f9d8c7b6a5948372615f4e3d2c1b0a99887766554433221100";
    const TARGET: &str = "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr:3.2.0-patched";
    const RUN_URL: &str = "https://github.com/example/infra/actions/runs/42";

    #[derive(Debug, PartialEq)]
    struct Dispatch {
        workflow: String,
        git_ref: String,
        inputs: BTreeMap<String, String>,
    }

    #[derive(Default)]
    struct FakeForge {
        runs: Vec<(String, WorkflowRun)>,
        refuse_dispatch: bool,
        dispatched: Mutex<Vec<Dispatch>>,
        lookups: Mutex<Vec<(String, String, DateTime<Utc>)>>,
    }

    #[async_trait]
    impl Forge for FakeForge {
        async fn head(&self) -> anyhow::Result<String> {
            anyhow::bail!("unused")
        }

        async fn snapshot(&self, _sha: &str) -> anyhow::Result<Files> {
            anyhow::bail!("unused")
        }

        async fn open_pull_requests(&self) -> anyhow::Result<u32> {
            anyhow::bail!("unused")
        }

        async fn propose(&self, _draft: &Draft) -> anyhow::Result<PullRequestRef> {
            anyhow::bail!("unused")
        }

        async fn pull_request(&self, _number: u64) -> anyhow::Result<PullRequestState> {
            anyhow::bail!("unused")
        }

        async fn ready(&self, _number: u64) -> anyhow::Result<()> {
            anyhow::bail!("unused")
        }

        async fn revert(&self, _number: u64, _title: &str, _body: &str) -> anyhow::Result<PullRequestRef> {
            anyhow::bail!("unused")
        }

        async fn dispatch(&self, workflow: &str, git_ref: &str, inputs: &BTreeMap<String, String>) -> anyhow::Result<()> {
            if self.refuse_dispatch {
                anyhow::bail!("workflow {workflow} was not found");
            }
            self.dispatched.lock().unwrap().push(Dispatch { workflow: workflow.to_string(), git_ref: git_ref.to_string(), inputs: inputs.clone() });
            Ok(())
        }

        async fn workflow_run(&self, workflow: &str, title: &str, since: DateTime<Utc>) -> anyhow::Result<Option<WorkflowRun>> {
            self.lookups.lock().unwrap().push((workflow.to_string(), title.to_string(), since));
            Ok(self.runs.iter().find(|(name, _)| name == title).map(|(_, run)| run.clone()))
        }
    }

    struct FakeImages {
        digest: Option<String>,
        reports: BTreeMap<String, Report>,
    }

    #[async_trait]
    impl Images for FakeImages {
        async fn digest(&self, _image: &ImageRef, _tag: &str) -> anyhow::Result<Option<String>> {
            Ok(self.digest.clone())
        }

        async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>> {
            self.reports.get(reference).cloned().map(Arc::new).ok_or_else(|| anyhow::anyhow!("{reference} was not scanned"))
        }
    }

    fn report(ids: &[&str]) -> Report {
        let finding = |id: &&str| Finding { id: id.to_string(), package: format!("pkg-{id}"), kind: "apk".into(), severity: "High".into(), fixable: true };
        Report { findings: ids.iter().map(finding).collect(), ..Report::default() }
    }

    fn images(patched: &[&str]) -> FakeImages {
        FakeImages {
            digest: Some(PATCHED.into()),
            reports: BTreeMap::from([
                (format!("ghcr.io/home-operations/prowlarr@{BASE}"), report(&["A", "B"])),
                (format!("ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr@{PATCHED}"), report(patched)),
            ]),
        }
    }

    fn base() -> ImageTarget {
        ImageTarget { name: "ghcr.io/home-operations/prowlarr".into(), tag: Some("3.2.0".into()), digest: Some(BASE.into()) }
    }

    fn patch(base: ImageTarget, status: Option<PatchStatus>) -> Patch {
        let mut patch = Patch::new("prowlarr-0a1b2c3d4e", PatchSpec { remediation: "prowlarr-0a1b2c3d4e".into(), base, target: TARGET.into() });
        patch.status = status;
        patch
    }

    fn at(minute: i64) -> DateTime<Utc> {
        parse_time("2026-12-10T10:00:00Z").unwrap() + TimeDelta::minutes(minute)
    }

    fn dispatched() -> Option<PatchStatus> {
        Some(PatchStatus { phase: PatchPhase::Dispatched, dispatched_at: Some(stamp(at(0))), ..PatchStatus::default() })
    }

    fn title() -> String {
        format!("Copa Patch ghcr.io/home-operations/prowlarr:3.2.0@{BASE}")
    }

    fn forge_with(completed: bool, conclusion: Option<&str>) -> FakeForge {
        let run = WorkflowRun { id: 42, url: RUN_URL.into(), completed, conclusion: conclusion.map(Into::into) };
        FakeForge { runs: vec![(title(), run)], ..FakeForge::default() }
    }

    async fn advance(forge: &FakeForge, images: &FakeImages, patch: &Patch, minute: i64) -> PatchStatus {
        let patching = PatchingSpec {
            registry_prefix: "ghcr.io/gucio1200/patched".into(),
            workflow: "copa-patch.yaml".into(),
            git_ref: "main".into(),
            ..PatchingSpec::default()
        };
        let workflow = Workflow { forge, images, patching: &patching, timeout: TimeDelta::minutes(60), now: at(minute) };
        workflow.advance(patch).await.unwrap()
    }

    #[tokio::test]
    async fn pending_patch_dispatches_the_workflow_with_the_pinned_base() {
        let forge = FakeForge::default();
        let status = advance(&forge, &images(&[]), &patch(base(), None), 0).await;
        assert_eq!(status.phase, PatchPhase::Dispatched);
        assert_eq!(status.dispatched_at.as_deref(), Some("2026-12-10T10:00:00Z"));
        let expected = Dispatch {
            workflow: "copa-patch.yaml".into(),
            git_ref: "main".into(),
            inputs: BTreeMap::from([("image".to_string(), format!("ghcr.io/home-operations/prowlarr:3.2.0@{BASE}"))]),
        };
        assert_eq!(*forge.dispatched.lock().unwrap(), [expected]);
    }

    #[tokio::test]
    async fn docker_hub_bases_are_dispatched_with_their_full_name() {
        let forge = FakeForge::default();
        let python = ImageTarget { name: "python".into(), tag: Some("3.15-alpine".into()), digest: Some(BASE.into()) };
        advance(&forge, &images(&[]), &patch(python, None), 0).await;
        let dispatched = forge.dispatched.lock().unwrap();
        assert_eq!(dispatched[0].inputs.get("image"), Some(&format!("docker.io/library/python:3.15-alpine@{BASE}")));
    }

    #[tokio::test]
    async fn base_without_digest_fails_without_dispatching() {
        let forge = FakeForge::default();
        let unpinned = ImageTarget { digest: None, ..base() };
        let status = advance(&forge, &images(&[]), &patch(unpinned, None), 0).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(status.message.unwrap().contains("needs a tag and a digest"));
        assert!(forge.dispatched.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refused_dispatch_fails_with_the_reason() {
        let forge = FakeForge { refuse_dispatch: true, ..FakeForge::default() };
        let status = advance(&forge, &images(&[]), &patch(base(), None), 0).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(status.message.unwrap().contains("copa-patch.yaml was not found"));
        assert!(status.completed_at.is_some());
    }

    #[tokio::test]
    async fn run_is_looked_up_by_its_title_from_shortly_before_the_dispatch() {
        let other = WorkflowRun { id: 7, url: RUN_URL.into(), completed: false, conclusion: None };
        let forge = FakeForge { runs: vec![(format!("Copa Patch ghcr.io/home-operations/sonarr:4.0.0@{BASE}"), other)], ..FakeForge::default() };
        let status = advance(&forge, &images(&[]), &patch(base(), dispatched()), 3).await;
        assert_eq!(status.phase, PatchPhase::Dispatched);
        assert_eq!(status.run_id, None);
        let lookups = forge.lookups.lock().unwrap();
        assert_eq!(lookups[0], ("copa-patch.yaml".to_string(), title(), at(-2)));
        assert_eq!(run_title(&ImageRef::parse(&base().to_string()).unwrap()), title());
    }

    #[tokio::test]
    async fn missing_run_fails_after_ten_minutes() {
        let forge = FakeForge::default();
        let waiting = advance(&forge, &images(&[]), &patch(base(), dispatched()), 9).await;
        assert_eq!(waiting.phase, PatchPhase::Dispatched);
        let failed = advance(&forge, &images(&[]), &patch(base(), dispatched()), 11).await;
        assert_eq!(failed.phase, PatchPhase::Failed);
        assert!(failed.message.unwrap().contains("workflow run not found"));
    }

    #[tokio::test]
    async fn found_run_is_recorded_while_it_runs() {
        let forge = forge_with(false, None);
        let status = advance(&forge, &images(&[]), &patch(base(), dispatched()), 4).await;
        assert_eq!(status.phase, PatchPhase::Running);
        assert_eq!(status.run_id, Some(42));
        assert_eq!(status.run_url.as_deref(), Some(RUN_URL));
        assert_eq!(status.completed_at, None);
    }

    #[tokio::test]
    async fn successful_run_with_fewer_serious_findings_succeeds() {
        let forge = forge_with(true, Some("success"));
        let running = Some(PatchStatus { phase: PatchPhase::Running, run_id: Some(42), ..dispatched().unwrap() });
        let status = advance(&forge, &images(&["A"]), &patch(base(), running), 12).await;
        assert_eq!(status.phase, PatchPhase::Succeeded);
        let patched = status.patched.unwrap();
        assert_eq!(patched.name, "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr");
        assert_eq!(patched.tag.as_deref(), Some("3.2.0-patched"));
        assert_eq!(patched.digest.as_deref(), Some(PATCHED));
        assert_eq!(status.scan.unwrap().serious, 1);
        assert_eq!(status.completed_at.as_deref(), Some("2026-12-10T10:12:00Z"));
    }

    #[tokio::test]
    async fn successful_run_without_fewer_serious_findings_has_nothing_to_patch() {
        let forge = forge_with(true, Some("success"));
        let same = advance(&forge, &images(&["A", "B"]), &patch(base(), dispatched()), 12).await;
        assert_eq!(same.phase, PatchPhase::NothingToPatch);
        assert_eq!(same.patched, None);
        let traded = advance(&forge, &images(&["Z"]), &patch(base(), dispatched()), 12).await;
        assert_eq!(traded.phase, PatchPhase::NothingToPatch);
    }

    #[tokio::test]
    async fn failed_run_fails_with_its_url() {
        let forge = forge_with(true, Some("failure"));
        let status = advance(&forge, &images(&[]), &patch(base(), dispatched()), 6).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        let message = status.message.unwrap();
        assert!(message.contains("failure") && message.contains(RUN_URL), "{message}");
    }

    #[tokio::test]
    async fn successful_run_without_the_patched_image_fails() {
        let forge = forge_with(true, Some("success"));
        let missing = FakeImages { digest: None, ..images(&[]) };
        let status = advance(&forge, &missing, &patch(base(), dispatched()), 12).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(status.message.unwrap().contains("is not in the registry"));
    }

    #[tokio::test]
    async fn slow_runs_time_out() {
        let forge = forge_with(false, None);
        let status = advance(&forge, &images(&[]), &patch(base(), dispatched()), 61).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(status.message.unwrap().contains("timed out after 60 minutes"));
        assert_eq!(status.run_url.as_deref(), Some(RUN_URL));
    }

    #[tokio::test]
    async fn scan_errors_are_retried_until_the_timeout() {
        let forge = forge_with(true, Some("success"));
        let unscanned = FakeImages { reports: BTreeMap::new(), ..images(&[]) };
        let patching = PatchingSpec { workflow: "copa-patch.yaml".into(), ..PatchingSpec::default() };
        let early = Workflow { forge: &forge, images: &unscanned, patching: &patching, timeout: TimeDelta::minutes(60), now: at(12) };
        assert!(early.advance(&patch(base(), dispatched())).await.is_err());
        let late = advance(&forge, &unscanned, &patch(base(), dispatched()), 61).await;
        assert_eq!(late.phase, PatchPhase::Failed);
        assert!(late.message.unwrap().contains("was not scanned"));
    }

    #[tokio::test]
    async fn finished_patches_are_left_alone() {
        let forge = FakeForge::default();
        let done = Some(PatchStatus { phase: PatchPhase::Succeeded, ..PatchStatus::default() });
        let status = advance(&forge, &images(&[]), &patch(base(), done.clone()), 0).await;
        assert_eq!(Some(status), done);
        assert!(forge.dispatched.lock().unwrap().is_empty());
        assert!(forge.lookups.lock().unwrap().is_empty());
    }
}
