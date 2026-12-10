use anyhow::{Context as _, Result};
use async_trait::async_trait;

use super::image_bump::{disabled, image_of, patched_prefix, pinned_current, replacements};
use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, ImageTarget, RemediationOption};
use crate::tools::engine::{self, Current};
use crate::tools::image::ImageRef;
use crate::tools::plan;
use crate::tools::registry::Registry;
use crate::tools::scan::{Report, SERIOUS};
use crate::tools::version;

pub struct ImagePatch;

#[async_trait]
impl ActionModule for ImagePatch {
    fn kind(&self) -> ActionKind {
        ActionKind::ImagePatch
    }

    async fn options(&self, input: &Input<'_>) -> Result<Vec<RemediationOption>> {
        if disabled(input.policy, self.kind()) {
            return Ok(Vec::new());
        }
        let Some(prefix) = patched_prefix(input.policy) else {
            return Ok(Vec::new());
        };
        let Some((current, _)) = pinned_current(input.target, input.findings, &input.snapshot.files, Some(prefix))? else {
            return Ok(Vec::new());
        };
        let base = if current.patched { engine::newest_upstream(&Registry::new(), &current).await? } else { Some(current.image.clone()) };
        let Some(base) = base.filter(|base| !input.rejected.contains(&patch_id(base))) else {
            return Ok(Vec::new());
        };
        let report = input.ctx.scan(input.policy, &engine::reference(&base)).await?;
        Ok(patch_option(prefix, &current, &base, &report).into_iter().collect())
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, _decision: Option<&Decision>) -> Result<Rendered> {
        let base = image_of(option.base.as_ref()).context("the option names no base image")?;
        let target = image_of(option.target.as_ref()).context("the option names no patched image")?;
        let (current, occurrences) = pinned_current(input.target, input.findings, &input.snapshot.files, patched_prefix(input.policy))?
            .with_context(|| format!("{} is no longer pinned in the repository", base.name()))?;
        let replacements = replacements(&input.snapshot.files, &occurrences, &current.image, &target)?;
        let (title, body) = patch_text(&current, &base, &target);
        Ok(Rendered { title, body, replacements, ..Rendered::default() })
    }
}

fn patch_id(base: &ImageRef) -> String {
    format!("patch:{}", base.tag.as_deref().unwrap_or_default())
}

fn worth_patching(current: &Current, report: &Report) -> bool {
    if !current.patched {
        return report.serious_os_fixable() > 0;
    }
    let serious = report.findings.iter().filter(|finding| SERIOUS.contains(&finding.severity.as_str())).count();
    serious > 0 && serious == report.serious_os_fixable()
}

fn patch_option(prefix: &str, current: &Current, base: &ImageRef, report: &Report) -> Option<RemediationOption> {
    if !worth_patching(current, report) {
        return None;
    }
    let tag = base.tag.as_deref()?;
    let target = engine::patched_target(prefix, base)?;
    let mut notes = Vec::new();
    if current.patched {
        let from = current.upstream.tag.as_deref().unwrap_or_default();
        notes.push(version::jump(from, tag).describe().to_string());
    }
    notes.push("patches the OS packages of the base image; the scan shows the base image before patching".into());
    Some(RemediationOption {
        id: patch_id(base),
        action: ActionKind::ImagePatch,
        base: Some(engine::image_target(base)),
        target: Some(ImageTarget { digest: None, ..engine::image_target(&target) }),
        scan: Some(report.summary()),
        notes,
        rank: plan::rank(ActionKind::ImagePatch, 0),
        ..RemediationOption::default()
    })
}

fn patch_text(current: &Current, base: &ImageRef, target: &ImageRef) -> (String, String) {
    let tag = base.tag.as_deref().unwrap_or_default();
    let short = base.short();
    let issue = if current.patched {
        format!("{short} runs a patched build and upstream has released {tag}")
    } else {
        format!("{short} {tag} ships OS packages that have newer fixed versions")
    };
    let body = format!(
        "Issue:\n- {issue}\n\nSolution:\n- Move {} to {}, a build of {}:{tag} with patched OS packages",
        current.image.name(),
        pinned_name(target),
        base.name()
    );
    (format!("Patch {short} {tag} OS packages"), body)
}

fn pinned_name(target: &ImageRef) -> String {
    match &target.tag {
        Some(tag) => format!("{}:{tag}", target.name()),
        None => target.name(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Finding, Target};
    use crate::modules::actions::image_bump::tests::{NEW, OLD, PREFIX, assert_public, files, finding};
    use crate::tools::plan::tests::report;
    use crate::tools::repo::{self, Files};

    fn image(text: &str) -> ImageRef {
        ImageRef::parse(text).unwrap()
    }

    fn upstream() -> Current {
        Current::new(image(&format!("ghcr.io/home-operations/prowlarr:3.2.0.5840@{OLD}")), Some(PREFIX))
    }

    fn patched() -> Current {
        Current::new(image(&format!("{PREFIX}/ghcr.io/home-operations/prowlarr:3.2.0.5840-patched@{OLD}")), Some(PREFIX))
    }

    #[test]
    fn upstream_images_patch_into_the_patched_registry() {
        let current = upstream();
        let option = patch_option(PREFIX, &current, &current.image, &report(&[("A", "apk", true), ("B", "go-module", true)])).unwrap();
        assert_eq!(option.id, "patch:3.2.0.5840");
        assert_eq!(option.base.as_ref().unwrap().to_string(), format!("ghcr.io/home-operations/prowlarr:3.2.0.5840@{OLD}"));
        assert_eq!(option.target.as_ref().unwrap().to_string(), "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr:3.2.0.5840-patched");
        assert_eq!(option.rank, plan::rank(ActionKind::ImagePatch, 0));
        assert!(option.rank > plan::rank(ActionKind::ImageBump, 999));
        assert!(!option.requires_analyst);
        assert!(patch_option(PREFIX, &current, &current.image, &report(&[("B", "go-module", true), ("C", "apk", false)])).is_none());
    }

    #[test]
    fn patched_images_patch_the_newest_upstream_tag() {
        let base = image(&format!("ghcr.io/home-operations/prowlarr:3.3.0.6000@{NEW}"));
        let option = patch_option(PREFIX, &patched(), &base, &report(&[("A", "apk", true), ("B", "deb", true)])).unwrap();
        assert_eq!(option.id, "patch:3.3.0.6000");
        assert_eq!(option.id, patch_id(&base));
        assert_eq!(option.base.as_ref().unwrap().to_string(), format!("ghcr.io/home-operations/prowlarr:3.3.0.6000@{NEW}"));
        assert_eq!(option.target.as_ref().unwrap().to_string(), "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr:3.3.0.6000-patched");
        assert_eq!(option.notes[0], "minor update");
        assert!(!option.requires_analyst);
    }

    #[test]
    fn patched_images_need_an_upstream_tag_with_only_os_fixable_findings() {
        let base = image(&format!("ghcr.io/home-operations/prowlarr:3.3.0.6000@{NEW}"));
        assert!(patch_option(PREFIX, &patched(), &base, &report(&[("A", "apk", true), ("B", "go-module", true)])).is_none());
        assert!(patch_option(PREFIX, &patched(), &base, &report(&[("A", "apk", true), ("C", "apk", false)])).is_none());
        assert!(patch_option(PREFIX, &patched(), &base, &report(&[])).is_none());
    }

    #[test]
    fn untagged_or_unmappable_images_get_no_option() {
        let fixable = report(&[("A", "apk", true)]);
        let digest_only = image(&format!("ghcr.io/x/app@{OLD}"));
        assert!(patch_option(PREFIX, &Current::new(digest_only.clone(), Some(PREFIX)), &digest_only, &fixable).is_none());
        let with_port = image("registry.local:5000/tools/app:1.0");
        assert!(patch_option(PREFIX, &Current::new(with_port.clone(), Some(PREFIX)), &with_port, &fixable).is_none());
    }

    fn rendered(repo: &Files, findings: &[Finding], target_name: &str, option: &RemediationOption) -> (Files, String, String) {
        let target = Target::image(target_name);
        let (current, occurrences) = pinned_current(&target, findings, repo, Some(PREFIX)).unwrap().unwrap();
        let patched = image_of(option.target.as_ref()).unwrap();
        let found = replacements(repo, &occurrences, &current.image, &patched).unwrap();
        let mut changed = repo.clone();
        for replacement in &found {
            let text = changed.get_mut(&replacement.file).unwrap();
            assert_eq!(text.matches(replacement.find.as_str()).count(), replacement.count as usize);
            *text = text.replace(replacement.find.as_str(), &replacement.replace);
        }
        let (title, body) = patch_text(&current, &image_of(option.base.as_ref()).unwrap(), &patched);
        (changed, title, body)
    }

    #[test]
    fn dry_run_render_writes_the_patched_tag_without_digest() {
        let text = format!("image:\n  repository: ghcr.io/x/app\n  tag: 1.0.0\n  digest: {OLD}\nsidecar:\n  image: ghcr.io/x/app:1.0.0@{OLD}\n");
        let repo = files(&[("k8s/a/values.yaml", &text)]);
        let findings = vec![finding("a", &format!("ghcr.io/x/app:1.0.0@{OLD}"))];
        let current = Current::new(image(&format!("ghcr.io/x/app:1.0.0@{OLD}")), Some(PREFIX));
        let option = patch_option(PREFIX, &current, &current.image, &report(&[("A", "apk", true)])).unwrap();
        let (changed, title, body) = rendered(&repo, &findings, "ghcr.io/x/app", &option);
        assert_eq!(
            changed["k8s/a/values.yaml"],
            format!(
                "image:\n  repository: {PREFIX}/ghcr.io/x/app\n  tag: 1.0.0-patched\n  digest: \"\"\nsidecar:\n  image: {PREFIX}/ghcr.io/x/app:1.0.0-patched\n"
            )
        );
        assert_eq!(title, "Patch app 1.0.0 OS packages");
        assert_eq!(
            body,
            format!("Issue:\n- app 1.0.0 ships OS packages that have newer fixed versions\n\nSolution:\n- Move ghcr.io/x/app to {PREFIX}/ghcr.io/x/app:1.0.0-patched, a build of ghcr.io/x/app:1.0.0 with patched OS packages")
        );
        assert_public(&title);
        assert_public(&body);
    }

    #[test]
    fn built_patch_of_a_newer_tag_replaces_the_old_patch() {
        let text = format!("image: {PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}\n");
        let repo = files(&[("k8s/b.yaml", &text)]);
        let findings = vec![finding("a", &format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}"))];
        let current = Current::new(image(&format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}")), Some(PREFIX));
        let mut option = patch_option(PREFIX, &current, &image(&format!("ghcr.io/x/app:1.1.0@{OLD}")), &report(&[("A", "apk", true)])).unwrap();
        option.target = Some(ImageTarget { digest: Some(NEW.into()), ..option.target.clone().unwrap() });
        let (changed, title, body) = rendered(&repo, &findings, "ghcr.io/x/app", &option);
        assert_eq!(changed["k8s/b.yaml"], format!("image: {PREFIX}/ghcr.io/x/app:1.1.0-patched@{NEW}\n"));
        assert_eq!(title, "Patch app 1.1.0 OS packages");
        assert_eq!(
            body,
            format!("Issue:\n- app runs a patched build and upstream has released 1.1.0\n\nSolution:\n- Move {PREFIX}/ghcr.io/x/app to {PREFIX}/ghcr.io/x/app:1.1.0-patched, a build of ghcr.io/x/app:1.1.0 with patched OS packages")
        );
        assert_public(&title);
        assert_public(&body);
        assert_eq!(repo::locate(&changed, &image(&format!("{PREFIX}/ghcr.io/x/app:1.1.0-patched@{NEW}"))).len(), 1);
    }
}
