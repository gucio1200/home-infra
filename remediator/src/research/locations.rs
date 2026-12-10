use std::collections::HashSet;

use anyhow::{Context as _, Result};

use crate::api::{Location, LocationForm, RemediationPolicy, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::Snapshot;
use crate::modules::platforms;
use crate::tools::image::ImageRef;
use crate::tools::repo::{Form, Occurrence};

const REPOSITORY: &str = "repository";

pub async fn collect(
    ctx: &Context,
    policy: &RemediationPolicy,
    snapshot: &Snapshot,
    target: &Target,
    workloads: &[WorkloadRef],
    occurrences: &[(ImageRef, Vec<Occurrence>)],
) -> Result<Vec<Location>> {
    let mut found = Vec::new();
    for platform in platforms::select(ctx, policy).await {
        let located = platform.locate(ctx, snapshot, target, workloads).await.with_context(|| format!("{} could not locate the target", platform.name()))?;
        found.extend(located);
    }
    found.extend(occurrences.iter().flat_map(|(_, list)| list.iter().map(repository)));
    Ok(dedupe(found))
}

pub fn current(occurrences: &[(ImageRef, Vec<Occurrence>)]) -> Option<ImageRef> {
    let (image, found) = occurrences.iter().find(|(_, found)| !found.is_empty()).or_else(|| occurrences.first())?;
    let mut image = image.clone();
    if image.tag.is_none() {
        image.tag = found.iter().find_map(|occurrence| occurrence.tag.clone());
    }
    Some(image)
}

fn repository(occurrence: &Occurrence) -> Location {
    let form = match occurrence.form {
        Form::Inline { .. } => LocationForm::ImageInline,
        Form::Split { .. } => LocationForm::ImageSplit,
    };
    Location { platform: REPOSITORY.into(), form, path: occurrence.path.clone(), owner: None, values_path: None, chart: None }
}

fn dedupe(locations: Vec<Location>) -> Vec<Location> {
    let mut seen = HashSet::new();
    locations.into_iter().filter(|location| seen.insert((location.path.clone(), location.form, location.values_path.clone()))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ObjectRef;
    use crate::tools::repo::{self, Files};

    const OLD: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, text)| (path.to_string(), text.to_string())).collect()
    }

    #[test]
    fn repository_occurrences_become_locations() {
        let repo = files(&[
            ("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", "image:\n  repository: ghcr.io/home-operations/prowlarr\n  tag: 3.1.0.5799\n"),
            ("k8s/apps/downloads/prowlarr/app/job.yaml", &format!("image: ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}\nother: ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}\n")),
        ]);
        let image = ImageRef::parse(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}")).unwrap();
        let occurrences = repo::locate(&repo, &image);
        let flux = Location {
            platform: "flux".into(),
            form: LocationForm::ImageSplit,
            path: "k8s/apps/downloads/prowlarr/app/helmrelease.yaml".into(),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("downloads".into()), name: "prowlarr".into() }),
            values_path: None,
            chart: None,
        };
        let mut found = vec![flux.clone()];
        found.extend(occurrences.iter().map(repository));
        let located = dedupe(found);
        assert_eq!(located.len(), 2);
        assert_eq!(located[0], flux);
        assert_eq!(located[1].platform, "repository");
        assert_eq!(located[1].form, LocationForm::ImageInline);
        assert_eq!(located[1].path, "k8s/apps/downloads/prowlarr/app/job.yaml");
    }

    #[test]
    fn current_image_prefers_the_pinned_one() {
        let repo = files(&[("k8s/a.yaml", "image:\n  repository: ghcr.io/home-operations/prowlarr\n  tag: 3.2.0\n")]);
        let older = ImageRef::parse(&format!("ghcr.io/home-operations/prowlarr@{OLD}")).unwrap();
        let pinned = ImageRef::parse("ghcr.io/home-operations/prowlarr:3.2.0").unwrap();
        let occurrences = [(older.clone(), repo::locate(&repo, &older)), (pinned.clone(), repo::locate(&repo, &pinned))];
        assert_eq!(current(&occurrences), Some(pinned));
        assert_eq!(current(&[(older.clone(), Vec::new())]), Some(older));
        assert_eq!(current(&[]), None);
    }

    #[test]
    fn current_image_borrows_the_tag_from_the_repository() {
        let repo = files(&[("k8s/a.yaml", &format!("image: ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}\n"))]);
        let digest_only = ImageRef::parse(&format!("ghcr.io/home-operations/prowlarr@{OLD}")).unwrap();
        let found = repo::locate(&repo, &digest_only);
        let image = current(&[(digest_only, found)]).unwrap();
        assert_eq!(image.tag.as_deref(), Some("3.1.0.5799"));
        assert_eq!(image.digest.as_deref(), Some(OLD));
    }
}
