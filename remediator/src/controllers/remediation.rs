use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use futures::StreamExt;
use kube::api::{DeleteParams, ListParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher;
use kube::ResourceExt;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::api::*;
use crate::context::{Context, Error, child_meta, current, now};
use crate::metrics::TransitionLabels;
use crate::modules::actions::{self, Input};
use crate::modules::notifiers::{self, Message};

const HISTORY: usize = 20;
const SOON: Duration = Duration::from_secs(5);
const FORGET_DAYS: i64 = 7;

pub async fn run(ctx: Arc<Context>) {
    let config = watcher::Config::default();
    Controller::new(ctx.api::<Remediation>(), config.clone())
        .owns(ctx.api::<Research>(), config.clone())
        .owns(ctx.api::<Analysis>(), config.clone())
        .owns(ctx.api::<Patch>(), config.clone())
        .owns(ctx.api::<Proposal>(), config.clone())
        .owns(ctx.api::<Verification>(), config.clone())
        .watches(ctx.api::<Finding>(), config, by_target)
        .run(reconcile, super::error_policy::<Remediation>, ctx)
        .for_each(|_| async {})
        .await;
}

fn by_target(finding: Finding) -> Option<ObjectRef<Remediation>> {
    let namespace = finding.namespace()?;
    let target = finding.labels().get(LABEL_TARGET)?.clone();
    Some(ObjectRef::new(&target).within(&namespace))
}

async fn reconcile(remediation: Arc<Remediation>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = Orchestrator::new(&ctx, &remediation).step().await;
    ctx.metrics.reconciled("remediation", result.is_ok());
    Ok(result?)
}

pub fn seed(findings: &[Finding], rejected: &[String]) -> String {
    let mut hasher = Sha256::new();
    for finding in findings {
        hasher.update(finding.name_any().as_bytes());
        hasher.update(serde_json::to_vec(&finding.spec).unwrap_or_default());
    }
    for option in rejected {
        hasher.update(option.as_bytes());
    }
    hex::encode(&hasher.finalize()[..8])
}

enum Choice {
    Analyst(Box<Decision>, Option<String>),
    Fallback(Option<String>),
}

struct Orchestrator<'a> {
    ctx: &'a Context,
    remediation: &'a Remediation,
    name: String,
    before: RemediationStatus,
    status: RemediationStatus,
    notice: Option<Message>,
}

impl<'a> Orchestrator<'a> {
    fn new(ctx: &'a Context, remediation: &'a Remediation) -> Orchestrator<'a> {
        let status = remediation.status.clone().unwrap_or_default();
        Orchestrator { ctx, remediation, name: remediation.name_any(), before: status.clone(), status, notice: None }
    }

    fn phase(&self) -> Phase {
        self.status.phase.unwrap_or_default()
    }

    async fn step(mut self) -> Result<Action> {
        if self.remediation.spec.suspend {
            return Ok(Action::await_change());
        }
        let active = self.phase().active();
        let Some(policy) = self.ctx.find_policy().await? else {
            if active {
                return Ok(Action::requeue(Duration::from_secs(600)));
            }
            self.transition(Phase::Failed, format!("RemediationPolicy {} is missing", self.ctx.settings.policy));
            return self.save(None, Some(Duration::from_secs(600))).await;
        };
        let findings = self.findings().await?;
        if findings.is_empty() && !active {
            return self.unobserved(&policy).await;
        }
        self.status.unobserved_since = None;
        let seed = seed(&findings, &self.status.rejected);
        let wait = match self.phase() {
            Phase::Pending => self.research(&findings, &seed).await?,
            Phase::Researching => self.researching(&policy, &findings, &seed).await?,
            Phase::Analyzing => self.analyzing(&policy, &findings).await?,
            Phase::Patching => self.patching(&policy, &findings).await?,
            Phase::Proposing | Phase::Proposed => self.proposing(&policy, &findings).await?,
            Phase::Verifying => self.verifying(&policy).await?,
            Phase::Reverting => self.reverting(&policy).await?,
            _ if self.status.seed.as_deref() != Some(seed.as_str()) || self.due() => self.research(&findings, &seed).await?,
            _ => None,
        };
        self.save(Some(&policy), wait).await
    }

    async fn unobserved(mut self, policy: &RemediationPolicy) -> Result<Action> {
        let since = self.status.unobserved_since.as_deref().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
        let Some(since) = since else {
            self.status.unobserved_since = Some(now());
            let note = format!("The target is no longer observed, the remediation is removed after {FORGET_DAYS} days unless it returns");
            self.ctx.event(self.remediation, false, "Unobserved", &note).await;
            return self.save(Some(policy), Some(Duration::from_secs(6 * 3600))).await;
        };
        let left = since.with_timezone(&Utc) + chrono::Duration::days(FORGET_DAYS) - Utc::now();
        if let Ok(left) = left.to_std()
            && !left.is_zero()
        {
            return Ok(Action::requeue(left.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600))));
        }
        info!(remediation = %self.name, "target is no longer observed");
        if policy.spec.mode(ActionKind::Exception) != Mode::Disabled
            && let Err(error) = actions::withdraw_exception(self.ctx, &self.name).await
        {
            warn!(remediation = %self.name, "{error:#}");
        }
        self.ctx.api::<Remediation>().delete(&self.name, &DeleteParams::default()).await?;
        Ok(Action::await_change())
    }

    async fn findings(&self) -> Result<Vec<Finding>> {
        let selector = format!("{LABEL_TARGET}={}", self.name);
        let mut findings = self.ctx.api::<Finding>().list(&ListParams::default().labels(&selector)).await?.items;
        findings.sort_by_key(|finding| finding.name_any());
        Ok(findings)
    }

    fn due(&self) -> bool {
        self.status
            .next_evaluation
            .as_deref()
            .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            .is_none_or(|at| at.with_timezone(&Utc) <= Utc::now())
    }

    fn transition(&mut self, phase: Phase, message: impl Into<String>) {
        let message = message.into();
        if self.status.phase != Some(phase) {
            self.status.history.push(Transition { at: now(), phase: format!("{phase:?}"), message: message.clone() });
            let excess = self.status.history.len().saturating_sub(HISTORY);
            self.status.history.drain(..excess);
        }
        self.status.phase = Some(phase);
        self.status.message = Some(message);
    }

    fn settle(&mut self, policy: &RemediationPolicy, phase: Phase, message: impl Into<String>) {
        let hours = match phase {
            Phase::Failed => 6,
            _ => policy.spec.limits.evaluation_interval_hours.max(1),
        };
        let next = Utc::now() + chrono::Duration::hours(i64::from(hours));
        self.status.next_evaluation = Some(next.to_rfc3339_opts(SecondsFormat::Secs, true));
        self.transition(phase, message);
    }

    fn reject(&mut self, option: &str) {
        if !option.is_empty() && !self.status.rejected.iter().any(|id| id == option) {
            self.status.rejected.push(option.to_string());
        }
    }

    fn chosen(&self) -> String {
        self.status.decision.as_ref().map(|decision| decision.option.clone()).unwrap_or_default()
    }

    fn announce(&mut self, title: String, lines: Vec<String>) {
        self.notice = Some(Message { title, lines, url: self.status.pull_request_url.clone() });
    }

    async fn restart(&mut self, message: String) -> Result<Option<Duration>> {
        self.transition(Phase::Pending, message);
        Ok(Some(SOON))
    }

    async fn research(&mut self, findings: &[Finding], seed: &str) -> Result<Option<Duration>> {
        let api = self.ctx.api::<Research>();
        if let Some(existing) = api.get_opt(&self.name).await? {
            let finished = existing.status.as_ref().is_some_and(|status| {
                matches!(status.phase, StepPhase::Completed | StepPhase::Failed) && current(&existing, status.observed_generation)
            });
            if finished && existing.spec.seed == seed {
                api.delete(&self.name, &DeleteParams::default()).await?;
            }
        }
        let research = Research {
            metadata: child_meta(self.remediation, &self.name),
            spec: ResearchSpec {
                remediation: self.name.clone(),
                target: self.remediation.spec.target.clone(),
                findings: findings.iter().map(|finding| finding.name_any()).collect(),
                seed: seed.to_string(),
                rejected: self.status.rejected.clone(),
            },
            status: None,
        };
        self.ctx.apply(&research).await?;
        self.status.seed = Some(seed.to_string());
        self.status.research = Some(self.name.clone());
        self.status.decision = None;
        self.status.pull_request = None;
        self.status.pull_request_url = None;
        self.transition(Phase::Researching, "Collecting evidence and remediation options");
        Ok(None)
    }

    async fn researching(&mut self, policy: &RemediationPolicy, findings: &[Finding], seed: &str) -> Result<Option<Duration>> {
        let Some(research) = self.ctx.api::<Research>().get_opt(&self.name).await? else {
            return self.research(findings, seed).await;
        };
        if research.spec.seed != seed {
            return self.research(findings, seed).await;
        }
        let Some(status) = research.status.clone().filter(|status| current(&research, status.observed_generation)) else {
            return Ok(None);
        };
        match status.phase {
            StepPhase::Completed if status.clean => self.settle(policy, Phase::Clean, "No serious findings remain"),
            StepPhase::Completed if status.locations.is_empty() => {
                self.settle(policy, Phase::Unmanaged, "The target was not found in the repository")
            }
            StepPhase::Completed => self.choose(policy, &research, findings).await?,
            StepPhase::Failed => self.settle(policy, Phase::Failed, status.message.unwrap_or_else(|| "Research failed".into())),
            StepPhase::Running => {
                if let Some(message) = status.message.filter(|message| !message.is_empty()) {
                    self.transition(Phase::Researching, message);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn choose(&mut self, policy: &RemediationPolicy, research: &Research, findings: &[Finding]) -> Result<()> {
        let status = research.status.clone().unwrap_or_default();
        let options: Vec<RemediationOption> = status.options.into_iter().filter(|option| !self.status.rejected.contains(&option.id)).collect();
        if options.is_empty() {
            self.settle(policy, Phase::Waiting, "No remediation option is available yet");
            return Ok(());
        }
        let actionable = options.iter().any(|option| !matches!(option.action, ActionKind::Wait | ActionKind::NoAction));
        if !actionable {
            let option = options.into_iter().next().unwrap_or_default();
            return self.act(policy, research, findings, option, Choice::Fallback(None)).await;
        }
        if !policy.spec.analysts.is_empty() {
            let api = self.ctx.api::<Analysis>();
            if let Some(existing) = api.get_opt(&self.name).await? {
                let failed = existing
                    .status
                    .as_ref()
                    .is_some_and(|status| status.phase == StepPhase::Failed && current(&existing, status.observed_generation));
                if failed {
                    api.delete(&self.name, &DeleteParams::default()).await?;
                }
            }
            let analysis = Analysis {
                metadata: child_meta(self.remediation, &self.name),
                spec: AnalysisSpec {
                    remediation: self.name.clone(),
                    research: self.name.clone(),
                    evidence_hash: status.evidence_hash.unwrap_or_default(),
                },
                status: None,
            };
            self.ctx.apply(&analysis).await?;
            self.status.analysis = Some(self.name.clone());
            self.transition(Phase::Analyzing, format!("Weighing {} options", options.len()));
            return Ok(());
        }
        let why = match options.iter().filter(|option| option.requires_analyst).count() {
            0 => None,
            1 => Some("1 option needs an analyst and the policy defines none".to_string()),
            count => Some(format!("{count} options need an analyst and the policy defines none")),
        };
        match options.into_iter().find(|option| !option.requires_analyst) {
            Some(option) => self.act(policy, research, findings, option, Choice::Fallback(why)).await,
            None => {
                self.settle(policy, Phase::Waiting, "The options need an analyst and none is configured");
                Ok(())
            }
        }
    }

    async fn analyzing(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let analysis = self.ctx.api::<Analysis>().get_opt(&self.name).await?;
        let (Some(research), Some(analysis)) = (research, analysis) else {
            return self.restart("Research or analysis disappeared, starting again".into()).await;
        };
        let Some(status) = analysis.status.clone().filter(|status| current(&analysis, status.observed_generation)) else {
            return Ok(None);
        };
        let options = research.status.clone().map(|status| status.options).unwrap_or_default();
        match (status.phase, status.decision) {
            (StepPhase::Completed, Some(decision)) => match options.iter().find(|option| option.id == decision.option).cloned() {
                Some(option) => self.act(policy, &research, findings, option, Choice::Analyst(Box::new(decision), status.analyst)).await?,
                None => self.settle(policy, Phase::Failed, format!("The analyst chose an unknown option {}", decision.option)),
            },
            (StepPhase::Completed, None) | (StepPhase::Failed, _) => {
                let fallback = options.into_iter().find(|option| !option.requires_analyst && !self.status.rejected.contains(&option.id));
                let why = format!("The analysis gave no decision: {}", status.message.as_deref().unwrap_or("no reason given"));
                match fallback {
                    Some(option) => self.act(policy, &research, findings, option, Choice::Fallback(Some(why))).await?,
                    None => self.settle(policy, Phase::Failed, status.message.unwrap_or_else(|| "Analysis failed".into())),
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn act(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        choice: Choice,
    ) -> Result<()> {
        let (decision, analyst, why) = match choice {
            Choice::Analyst(decision, analyst) => (Some(*decision), analyst, None),
            Choice::Fallback(why) => (None, None, why),
        };
        let action = option.action;
        self.status.decision = Some(DecisionSummary {
            action,
            option: option.id.clone(),
            risk: decision.as_ref().map(|decision| decision.risk).unwrap_or_default(),
            target: option.target.as_ref().map(ToString::to_string),
            analyst,
        });
        if matches!(action, ActionKind::Wait | ActionKind::NoAction) {
            let reason = decision.map(|decision| decision.summary).filter(|summary| !summary.is_empty()).or(why);
            self.settle(policy, Phase::Waiting, reason.unwrap_or_else(|| "Waiting for an upstream fix".into()));
            return Ok(());
        }
        let mode = policy.spec.mode(action);
        if mode == Mode::Disabled {
            self.settle(policy, Phase::Waiting, format!("{action:?} is disabled in the policy"));
            return Ok(());
        }
        if let Some(module) = actions::find(action).filter(|module| module.in_cluster()) {
            if mode == Mode::DryRun {
                self.settle(policy, Phase::DryRun, format!("Would apply {action:?} in the cluster"));
                return Ok(());
            }
            let snapshot = self.ctx.snapshot(policy).await?;
            let status = research.status.clone().unwrap_or_default();
            let input = Input {
                ctx: self.ctx,
                policy,
                name: &self.name,
                target: &self.remediation.spec.target,
                findings,
                snapshot: &snapshot,
                locations: &status.locations,
                evidence: &status.evidence,
                rejected: &self.status.rejected,
            };
            match module.apply(&input, &option, decision.as_ref()).await {
                Ok(message) => {
                    let phase = if action == ActionKind::Exception { Phase::Excepted } else { Phase::Verified };
                    self.settle(policy, phase, message);
                }
                Err(error) => {
                    self.reject(&option.id);
                    self.transition(Phase::Pending, format!("Option {} could not be applied: {error:#}", option.id));
                }
            }
            return Ok(());
        }
        if action == ActionKind::ImagePatch && mode == Mode::Propose {
            let (Some(base), Some(target)) = (option.base.clone(), option.target.clone()) else {
                self.reject(&option.id);
                self.transition(Phase::Pending, "The patch option has no base or target image");
                return Ok(());
            };
            let patch = Patch {
                metadata: child_meta(self.remediation, &self.name),
                spec: PatchSpec { remediation: self.name.clone(), base, target: target.to_string() },
                status: None,
            };
            self.ctx.apply(&patch).await?;
            self.status.patch = Some(self.name.clone());
            self.transition(Phase::Patching, format!("Building {target}"));
            return Ok(());
        }
        self.propose(policy, research, findings, option, decision, mode == Mode::DryRun).await
    }

    async fn propose(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        decision: Option<Decision>,
        dry_run: bool,
    ) -> Result<()> {
        let Some(module) = actions::find(option.action) else {
            self.settle(policy, Phase::Failed, format!("No module handles {:?}", option.action));
            return Ok(());
        };
        let snapshot = self.ctx.snapshot(policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let input = Input {
            ctx: self.ctx,
            policy,
            name: &self.name,
            target: &self.remediation.spec.target,
            findings,
            snapshot: &snapshot,
            locations: &status.locations,
            evidence: &status.evidence,
            rejected: &self.status.rejected,
        };
        let rendered = match module.render(&input, &option, decision.as_ref()).await {
            Ok(rendered) => rendered,
            Err(error) => {
                self.reject(&option.id);
                self.transition(Phase::Pending, format!("Option {} could not be rendered: {error:#}", option.id));
                return Ok(());
            }
        };
        let proposal = Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec {
                remediation: self.name.clone(),
                action: option.action,
                title: rendered.title,
                body: rendered.body,
                branch: format!("{}{}", policy.spec.repository.branch_prefix, self.name),
                replacements: rendered.replacements,
                changes: rendered.changes,
                files: rendered.files,
                labels: Vec::new(),
                revert_of: None,
                dry_run,
            },
            status: None,
        };
        self.clear_failed_proposal(&self.name).await?;
        self.ctx.apply(&proposal).await?;
        self.status.proposal = Some(self.name.clone());
        self.transition(Phase::Proposing, if dry_run { "Checking the change (dry run)" } else { "Checking the change before opening a pull request" });
        Ok(())
    }

    async fn patching(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let patch = self.ctx.api::<Patch>().get_opt(&self.name).await?;
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let (Some(patch), Some(research)) = (patch, research) else {
            return self.restart("Patch or research disappeared, starting again".into()).await;
        };
        let Some(status) = patch.status.clone().filter(|status| current(&patch, status.observed_generation)) else {
            return Ok(None);
        };
        match status.phase {
            PatchPhase::Succeeded => {
                let chosen = self.chosen();
                let option = research.status.clone().and_then(|status| status.options.into_iter().find(|option| option.id == chosen));
                let decision = self.ctx.api::<Analysis>().get_opt(&self.name).await?.and_then(|analysis| analysis.status).and_then(|status| status.decision);
                match (option, status.patched) {
                    (Some(mut option), Some(patched)) => {
                        option.target = Some(patched);
                        self.propose(policy, &research, findings, option, decision, false).await?;
                    }
                    _ => {
                        self.reject(&chosen);
                        return self.restart("The patched image is missing, trying another option".into()).await;
                    }
                }
            }
            PatchPhase::NothingToPatch | PatchPhase::Failed => {
                self.reject(&self.chosen());
                let reason = status.message.unwrap_or_else(|| format!("{:?}", status.phase));
                return self.restart(format!("Patching did not help: {reason}")).await;
            }
            _ => return Ok(Some(Duration::from_secs(300))),
        }
        Ok(None)
    }

    async fn proposing(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&self.name).await? else {
            return self.restart("The proposal disappeared, starting again".into()).await;
        };
        let Some(status) = proposal.status.clone().filter(|status| current(&proposal, status.observed_generation)) else {
            return Ok(None);
        };
        let number = status.pull_request.as_ref().map(|pull| pull.number);
        if let Some(pull) = &status.pull_request {
            self.status.pull_request = Some(pull.number);
            self.status.pull_request_url = Some(pull.url.clone());
        }
        let reason = status.message.clone().unwrap_or_default();
        match status.phase {
            ProposalPhase::Blocked => {
                self.reject(&self.chosen());
                return self.restart(format!("The change did not pass the checks: {reason}")).await;
            }
            ProposalPhase::DryRun => self.settle(policy, Phase::DryRun, format!("Would open: {}", proposal.spec.title)),
            ProposalPhase::Draft | ProposalPhase::Open => {
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                let state = if status.phase == ProposalPhase::Draft { "waits for checks" } else { "is ready for review" };
                if self.phase() != Phase::Proposed {
                    self.announce(format!("{pull} opened: {}", proposal.spec.title), vec![format!("Remediation {}", self.name)]);
                }
                self.transition(Phase::Proposed, format!("{pull} {state}"));
            }
            ProposalPhase::Merged => {
                let chosen = self.chosen();
                let planned = self
                    .ctx
                    .api::<Research>()
                    .get_opt(&self.name)
                    .await?
                    .and_then(|research| research.status)
                    .and_then(|status| status.options.into_iter().find(|option| option.id == chosen))
                    .and_then(|option| option.target);
                let patched = self
                    .ctx
                    .api::<Patch>()
                    .get_opt(&self.name)
                    .await?
                    .and_then(|patch| patch.status)
                    .filter(|status| status.phase == PatchPhase::Succeeded)
                    .and_then(|status| status.patched);
                let expected = match self.status.decision.as_ref().map(|decision| decision.action) {
                    Some(ActionKind::ImagePatch) => patched.or(planned),
                    _ => planned,
                }
                .into_iter()
                .collect();
                let verification = Verification {
                    metadata: child_meta(self.remediation, &self.name),
                    spec: VerificationSpec {
                        remediation: self.name.clone(),
                        proposal: self.name.clone(),
                        merged_sha: status.pull_request.as_ref().and_then(|pull| pull.merged_sha.clone()).unwrap_or_default(),
                        expected_images: expected,
                        workloads: findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect(),
                        deadline_minutes: policy.spec.limits.verification_minutes,
                    },
                    status: None,
                };
                self.ctx.apply(&verification).await?;
                self.status.verification = Some(self.name.clone());
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                self.transition(Phase::Verifying, format!("{pull} merged, checking the rollout"));
            }
            ProposalPhase::Closed => {
                let chosen = self.chosen();
                self.reject(&chosen);
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                self.settle(policy, Phase::Rejected, format!("{pull} was closed, option {chosen} will not be proposed again"));
            }
            ProposalPhase::Failed => self.settle(policy, Phase::Failed, if reason.is_empty() { "The pull request failed".into() } else { reason }),
            _ if !reason.is_empty() => self.transition(self.phase(), reason),
            _ => {}
        }
        Ok(None)
    }

    async fn clear_failed_proposal(&self, name: &str) -> Result<()> {
        let api = self.ctx.api::<Proposal>();
        if let Some(existing) = api.get_opt(name).await? {
            let failed = existing.status.as_ref().is_some_and(|status| status.phase == ProposalPhase::Failed && current(&existing, status.observed_generation));
            if failed {
                api.delete(name, &DeleteParams::default()).await?;
            }
        }
        Ok(())
    }

    async fn verifying(&mut self, policy: &RemediationPolicy) -> Result<Option<Duration>> {
        let Some(verification) = self.ctx.api::<Verification>().get_opt(&self.name).await? else {
            return self.restart("The verification disappeared, starting again".into()).await;
        };
        let Some(status) = verification.status.clone().filter(|status| current(&verification, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(120)));
        };
        match status.phase {
            VerificationPhase::Passed => {
                let excepted = self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::Exception);
                let phase = if excepted { Phase::Excepted } else { Phase::Verified };
                self.announce(format!("{} verified", self.name), vec!["The rollout is healthy".into()]);
                self.settle(policy, phase, "The rollout is healthy");
            }
            VerificationPhase::Failed => {
                let reason = status.message.unwrap_or_else(|| "rollout check failed".into());
                let title = self.ctx.api::<Proposal>().get_opt(&self.name).await?.map(|proposal| proposal.spec.title).unwrap_or_default();
                let revert = Proposal {
                    metadata: child_meta(self.remediation, &format!("{}-revert", self.name)),
                    spec: ProposalSpec {
                        remediation: self.name.clone(),
                        action: self.status.decision.as_ref().map(|decision| decision.action).unwrap_or_default(),
                        title: format!("Revert \"{title}\""),
                        body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
                        branch: format!("{}{}-revert", policy.spec.repository.branch_prefix, self.name),
                        revert_of: self.status.pull_request,
                        ..ProposalSpec::default()
                    },
                    status: None,
                };
                self.clear_failed_proposal(&format!("{}-revert", self.name)).await?;
                self.ctx.apply(&revert).await?;
                self.reject(&self.chosen());
                self.status.revert_pull_request = None;
                self.announce(format!("{} rollout failed", self.name), vec![reason.clone(), "A revert pull request is being opened".into()]);
                self.transition(Phase::Reverting, format!("Rollout failed ({reason}), opening a revert"));
            }
            _ => return Ok(Some(Duration::from_secs(120))),
        }
        Ok(None)
    }

    async fn reverting(&mut self, policy: &RemediationPolicy) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&format!("{}-revert", self.name)).await? else {
            self.settle(policy, Phase::Reverted, "The revert proposal disappeared, the change is still in place");
            return Ok(None);
        };
        let Some(status) = proposal.status.clone().filter(|status| current(&proposal, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(300)));
        };
        let pull = status.pull_request.as_ref().map(|pull| format!("Revert PR #{}", pull.number)).unwrap_or_else(|| "The revert".into());
        let reason = status.message.clone().unwrap_or_default();
        match status.phase {
            ProposalPhase::Draft | ProposalPhase::Open => {
                if let Some(opened) = status.pull_request.as_ref().filter(|opened| self.status.revert_pull_request != Some(opened.number)) {
                    self.status.revert_pull_request = Some(opened.number);
                    let lines = vec![format!("Remediation {}", self.name)];
                    self.notice = Some(Message { title: format!("{pull} opened: {}", proposal.spec.title), lines, url: Some(opened.url.clone()) });
                }
                let state = if status.phase == ProposalPhase::Draft { "waits for checks" } else { "is ready for review" };
                self.transition(Phase::Reverting, format!("{pull} {state}"));
            }
            ProposalPhase::Merged => self.settle(policy, Phase::Reverted, format!("{pull} merged")),
            ProposalPhase::Closed => self.settle(policy, Phase::Reverted, format!("{pull} was closed, the change stays")),
            ProposalPhase::DryRun => self.settle(policy, Phase::Reverted, format!("Would open: {}", proposal.spec.title)),
            ProposalPhase::Failed | ProposalPhase::Blocked => {
                let reason = if reason.is_empty() { "the pull request failed".to_string() } else { reason };
                let lines = vec![reason.clone(), "Revert the change by hand".into()];
                self.notice = Some(Message { title: format!("{} revert failed", self.name), lines, url: self.status.pull_request_url.clone() });
                self.settle(policy, Phase::Failed, format!("The revert failed: {reason}"));
            }
            _ => return Ok(Some(Duration::from_secs(300))),
        }
        Ok(None)
    }

    async fn save(mut self, policy: Option<&RemediationPolicy>, wait: Option<Duration>) -> Result<Action> {
        let phase = self.phase();
        if self.status != self.before {
            self.status.updated_at = Some(now());
            self.ctx.apply_status::<Remediation, _>(&self.name, &self.status).await?;
            if self.before.phase != Some(phase) {
                let warning = matches!(phase, Phase::Failed | Phase::Reverting | Phase::Reverted | Phase::Rejected);
                let message = self.status.message.clone().unwrap_or_default();
                self.ctx.event(self.remediation, warning, &format!("{phase:?}"), &message).await;
                let action = self.status.decision.as_ref().map(|decision| format!("{:?}", decision.action)).unwrap_or_default();
                self.ctx.metrics.transitions.get_or_create(&TransitionLabels { phase: format!("{phase:?}"), action }).inc();
            }
            if let (Some(policy), Some(notice)) = (policy, self.notice.as_ref()) {
                notifiers::notify(self.ctx, policy, notice).await;
            }
        }
        if let Some(wait) = wait {
            return Ok(Action::requeue(wait));
        }
        if phase.settled() {
            let until = self
                .status
                .next_evaluation
                .as_deref()
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                .map(|at| (at.with_timezone(&Utc) - Utc::now()).to_std().unwrap_or(Duration::from_secs(60)))
                .unwrap_or(Duration::from_secs(3600));
            return Ok(Action::requeue(until.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600))));
        }
        Ok(Action::requeue(Duration::from_secs(900)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(name: &str, critical: u32) -> Finding {
        let mut finding = Finding::new(name, FindingSpec { source: "kubescape".into(), severities: Severities { critical, ..Severities::default() }, ..FindingSpec::default() });
        finding.metadata.namespace = Some("remediator".into());
        finding
    }

    #[test]
    fn seed_follows_findings_and_rejections() {
        let first = seed(&[finding("a", 1)], &[]);
        assert_eq!(first, seed(&[finding("a", 1)], &[]));
        assert_ne!(first, seed(&[finding("a", 2)], &[]));
        assert_ne!(first, seed(&[finding("a", 1)], &["bump:1.2.3".into()]));
        assert_eq!(first.len(), 16);
    }

    #[test]
    fn findings_map_to_their_target() {
        let mut item = finding("a", 1);
        item.metadata.labels = Some([(LABEL_TARGET.to_string(), "prowlarr-0a1b2c3d4e".to_string())].into());
        let reference = by_target(item).expect("target");
        assert_eq!(reference.name, "prowlarr-0a1b2c3d4e");
        assert_eq!(reference.namespace.as_deref(), Some("remediator"));
    }

    #[test]
    fn target_slugs_are_readable_and_stable() {
        let image = Target::image("ghcr.io/home-operations/prowlarr");
        let slug = image.slug();
        assert!(slug.starts_with("prowlarr-"));
        assert_eq!(slug, Target::image("ghcr.io/home-operations/prowlarr").slug());
        assert_ne!(slug, Target::image("docker.io/home-operations/prowlarr").slug());
        let workload = Target::workload(WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "media".into(), name: "Sonarr_App".into(), container: Some("app".into()) });
        let slug = workload.slug();
        assert!(slug.starts_with("media-sonarr-app-"), "{slug}");
        assert!(slug.len() <= 63);
    }
}
