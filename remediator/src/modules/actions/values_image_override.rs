use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;

use super::image_bump::{disabled, image_of, release_notes, running_images, scan_candidates};
use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, ImageTarget, Location, LocationForm, ReleaseNote, RemediationOption, ValueChange};
use crate::tools::engine::{self, Candidate, Current};
use crate::tools::image::ImageRef;
use crate::tools::plan::{self, Scanned};
use crate::tools::version::Jump;

pub struct ValuesImageOverride;

#[async_trait]
impl ActionModule for ValuesImageOverride {
    fn kind(&self) -> ActionKind {
        ActionKind::ValuesImageOverride
    }

    async fn options(&self, input: &Input<'_>) -> Result<Vec<RemediationOption>> {
        if disabled(input.policy, self.kind()) {
            return Ok(Vec::new());
        }
        let Some(site) = chart_default(input.locations) else {
            return Ok(Vec::new());
        };
        let Some(image) = running_images(input.target, input.findings, None).into_iter().next() else {
            return Ok(Vec::new());
        };
        let current = Current::new(image, None);
        let baseline = input.ctx.scan(input.policy, &engine::reference(&current.image)).await?;
        let scanned = scan_candidates(input, &current, |candidate| worth_overriding(candidate, input.rejected)).await?;
        Ok(override_options(&site, &current, plan::preferred(&baseline, scanned, false)))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, _decision: Option<&Decision>) -> Result<Rendered> {
        let base = image_of(option.base.as_ref()).context("the option names no current image")?;
        let target = image_of(option.target.as_ref()).context("the option names no target image")?;
        if option.changes.is_empty() {
            bail!("the option carries no values change");
        }
        let (title, body) = override_text(&base, &target, &input.evidence.releases);
        Ok(Rendered { title, body, changes: option.changes.clone(), ..Rendered::default() })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Site {
    file: String,
    document: String,
    values_path: String,
}

fn chart_default(locations: &[Location]) -> Option<Site> {
    locations.iter().filter(|location| location.form == LocationForm::ChartDefault).find_map(|location| {
        let owner = location.owner.as_ref().filter(|owner| owner.kind == "HelmRelease")?;
        let values_path = location.values_path.as_deref().map(|path| path.trim_matches('.')).filter(|path| !path.is_empty())?;
        Some(Site { file: location.path.clone(), document: format!("HelmRelease/{}", owner.name), values_path: values_path.to_string() })
    })
}

fn override_id(tag: &str) -> String {
    format!("override:{tag}")
}

fn worth_overriding(candidate: &Candidate, rejected: &[String]) -> bool {
    candidate.jump != Jump::Rebuild && !rejected.contains(&override_id(&candidate.tag))
}

fn override_options(site: &Site, current: &Current, preferred: Vec<Scanned>) -> Vec<RemediationOption> {
    preferred
        .into_iter()
        .enumerate()
        .map(|(position, candidate)| {
            let target = ImageTarget { name: current.upstream.name(), tag: Some(candidate.tag.clone()), digest: Some(candidate.digest.clone()) };
            RemediationOption {
                id: override_id(&candidate.tag),
                action: ActionKind::ValuesImageOverride,
                base: Some(engine::image_target(&current.image)),
                changes: changes(site, &current.image, &target),
                target: Some(target),
                requires_analyst: candidate.jump == Jump::Major,
                scan: Some(candidate.report.summary()),
                notes: vec![candidate.jump.describe().to_string(), "overrides the chart default image".into()],
                rank: plan::rank(ActionKind::ValuesImageOverride, position),
                ..RemediationOption::default()
            }
        })
        .collect()
}

fn changes(site: &Site, current: &ImageRef, target: &ImageTarget) -> Vec<ValueChange> {
    let change = |field: &str, value: &str| ValueChange {
        file: site.file.clone(),
        document: Some(site.document.clone()),
        key: format!("spec.values.{}.{field}", site.values_path),
        value: value.to_string(),
        reason: String::new(),
    };
    let mut changes = vec![change("tag", target.tag.as_deref().unwrap_or_default())];
    if target.name != current.name() {
        changes.push(change("repository", &target.name));
    }
    changes
}

fn override_text(base: &ImageRef, target: &ImageRef, releases: &[ReleaseNote]) -> (String, String) {
    let old = base.tag.as_deref().unwrap_or_default();
    let new = target.tag.as_deref().unwrap_or_default();
    let title = format!("Override {} image to {new}", target.short());
    let mut body = format!(
        "Issue:\n- {} {old} from the chart defaults has a newer upstream build with fixes\n\nSolution:\n- Override {} from {old} to {new} in the HelmRelease values",
        base.short(),
        target.name()
    );
    if let Some(url) = release_notes(releases, new) {
        body.push_str(&format!("\n- Release notes: {url}"));
    }
    (title, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ObjectRef;
    use crate::modules::actions::image_bump::tests::{NEW, OLD, assert_public};
    use crate::tools::plan::tests::{report, scanned};

    fn location(form: LocationForm, kind: &str, values_path: Option<&str>) -> Location {
        Location {
            platform: "flux".into(),
            form,
            path: "k8s/apps/database/emqx/operator/helmrelease.yaml".into(),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: kind.into(), namespace: Some("database".into()), name: "emqx-operator".into() }),
            values_path: values_path.map(str::to_string),
            chart: None,
        }
    }

    fn current() -> Current {
        Current::new(ImageRef::parse(&format!("ghcr.io/emqx/emqx-operator:2.2.29@{OLD}")).unwrap(), None)
    }

    #[test]
    fn only_chart_defaults_of_helm_releases_are_overridden() {
        assert!(chart_default(&[location(LocationForm::ImageSplit, "HelmRelease", Some("image"))]).is_none());
        assert!(chart_default(&[location(LocationForm::ChartDefault, "Application", Some("image"))]).is_none());
        assert!(chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("."))]).is_none());
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("controller.image"))]).unwrap();
        assert_eq!(site.document, "HelmRelease/emqx-operator");
        assert_eq!(site.values_path, "controller.image");
    }

    #[test]
    fn options_set_the_tag_in_the_values() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))]).unwrap();
        let baseline = report(&[("A", "apk", true), ("B", "go-module", true)]);
        let candidates = vec![scanned("3.0.1", Jump::Major, report(&[])), scanned("2.2.30", Jump::Patch, report(&[("B", "go-module", true)]))];
        let options = override_options(&site, &current(), plan::preferred(&baseline, candidates, false));
        let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
        assert_eq!(ids, vec!["override:3.0.1", "override:2.2.30"]);
        assert!(options[0].requires_analyst);
        assert!(!options[1].requires_analyst);
        assert_eq!(options[1].rank, plan::rank(ActionKind::ValuesImageOverride, 1));
        assert_eq!(
            options[1].changes,
            vec![ValueChange {
                file: "k8s/apps/database/emqx/operator/helmrelease.yaml".into(),
                document: Some("HelmRelease/emqx-operator".into()),
                key: "spec.values.image.tag".into(),
                value: "2.2.30".into(),
                reason: String::new(),
            }]
        );
    }

    #[test]
    fn repository_changes_only_with_a_new_name() {
        let site = Site { file: "f.yaml".into(), document: "HelmRelease/app".into(), values_path: "image".into() };
        let same = ImageTarget { name: "ghcr.io/emqx/emqx-operator".into(), tag: Some("2.2.30".into()), digest: Some(NEW.into()) };
        assert_eq!(changes(&site, &current().image, &same).len(), 1);
        let renamed = ImageTarget { name: "ghcr.io/gucio1200/patched/ghcr.io/emqx/emqx-operator".into(), ..same };
        let keys: Vec<String> = changes(&site, &current().image, &renamed).into_iter().map(|change| change.key).collect();
        assert_eq!(keys, vec!["spec.values.image.tag", "spec.values.image.repository"]);
    }

    #[test]
    fn rebuilds_and_rejected_tags_are_skipped() {
        let candidate = |tag: &str, jump: Jump| Candidate { tag: tag.into(), digest: NEW.into(), jump };
        assert!(!worth_overriding(&candidate("2.2.29", Jump::Rebuild), &[]));
        assert!(!worth_overriding(&candidate("2.2.30", Jump::Patch), &["override:2.2.30".into()]));
        assert!(worth_overriding(&candidate("2.2.30", Jump::Patch), &["bump:2.2.30".into()]));
    }

    #[test]
    fn pull_request_text_is_public() {
        let base = current().image;
        let target = ImageRef::parse(&format!("ghcr.io/emqx/emqx-operator:2.2.30@{NEW}")).unwrap();
        let (title, body) = override_text(&base, &target, &[]);
        assert_eq!(title, "Override emqx-operator image to 2.2.30");
        assert_eq!(
            body,
            "Issue:\n- emqx-operator 2.2.29 from the chart defaults has a newer upstream build with fixes\n\nSolution:\n- Override ghcr.io/emqx/emqx-operator from 2.2.29 to 2.2.30 in the HelmRelease values"
        );
        assert_public(&title);
        assert_public(&body);
    }
}
