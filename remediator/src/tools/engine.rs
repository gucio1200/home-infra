use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Result, bail};
use tracing::{info, warn};

use crate::api::ImageTarget;
use crate::tools::image::ImageRef;
use crate::tools::plan::{self, Decision, Scanned};
use crate::tools::registry::Registry;
use crate::tools::repo::{self, Files, Occurrence};
use crate::tools::scan::{Report, Scanner};
use crate::tools::version::{self, Jump};

pub const PATCHED_SUFFIX: &str = "-patched";

pub struct Engine {
    pub registry: Registry,
    pub scanner: Scanner,
    pub patched_prefix: String,
    pub patching: bool,
}

pub struct Evaluation {
    pub current: ImageRef,
    pub occurrences: Vec<Occurrence>,
    pub baseline: Report,
    pub candidates: Vec<Scanned>,
    pub decision: Decision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub image: ImageRef,
    pub upstream: ImageRef,
    pub patched: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    pub image: ImageRef,
    pub occurrences: Vec<Occurrence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub tag: String,
    pub digest: String,
    pub jump: Jump,
}

impl Current {
    pub fn new(image: ImageRef, patched_prefix: Option<&str>) -> Current {
        match patched_prefix.and_then(|prefix| upstream_of(prefix, &image)) {
            Some(upstream) => Current { image, upstream, patched: true },
            None => Current { upstream: ImageRef { digest: None, ..image.clone() }, image, patched: false },
        }
    }
}

pub fn upstream_of(prefix: &str, image: &ImageRef) -> Option<ImageRef> {
    let prefix = format!("{}/", prefix.trim_end_matches('/'));
    let rest = image.name().strip_prefix(&prefix)?.to_string();
    let mut upstream = ImageRef::parse(&rest)?;
    upstream.tag = image.tag.as_ref().map(|tag| tag.strip_suffix(PATCHED_SUFFIX).unwrap_or(tag).to_string());
    upstream.digest = None;
    Some(upstream)
}

pub fn patched_target(prefix: &str, base: &ImageRef) -> Option<ImageRef> {
    let tag = base.tag.as_ref()?;
    ImageRef::parse(&format!("{}/{}:{tag}{PATCHED_SUFFIX}", prefix.trim_end_matches('/'), base.name()))
}

pub fn reference(image: &ImageRef) -> String {
    match &image.digest {
        Some(digest) => format!("{}@{digest}", image.name()),
        None => image.to_string(),
    }
}

pub fn image_target(image: &ImageRef) -> ImageTarget {
    ImageTarget { name: image.name(), tag: image.tag.clone(), digest: image.digest.clone() }
}

pub fn pinned(files: &Files, image: &ImageRef) -> Result<Option<Pinned>> {
    let occurrences = repo::locate(files, image);
    if occurrences.is_empty() {
        return Ok(None);
    }
    let tags: BTreeSet<String> = occurrences.iter().filter_map(|occurrence| occurrence.tag.clone()).collect();
    if tags.len() > 1 {
        bail!("{} is pinned with different tags: {}", image.name(), tags.into_iter().collect::<Vec<_>>().join(", "));
    }
    let image = ImageRef { tag: tags.into_iter().next().or_else(|| image.tag.clone()), ..image.clone() };
    Ok(Some(Pinned { image, occurrences }))
}

pub async fn candidates(registry: &Registry, current: &Current) -> Result<Vec<Candidate>> {
    let upstream = &current.upstream;
    let Some(tag) = &upstream.tag else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    if let Some(digest) = registry.digest(upstream, tag).await?
        && (current.patched || current.image.digest.as_ref() != Some(&digest))
    {
        found.push(Candidate { tag: tag.clone(), digest, jump: Jump::Rebuild });
    }
    let available = registry.tags(upstream).await?;
    for newer in version::candidates(tag, &available) {
        if let Some(digest) = registry.digest(upstream, &newer).await? {
            found.push(Candidate { jump: version::jump(tag, &newer), tag: newer, digest });
        }
    }
    Ok(found)
}

pub async fn newest_upstream(registry: &Registry, current: &Current) -> Result<Option<ImageRef>> {
    let upstream = &current.upstream;
    let Some(tag) = &upstream.tag else {
        return Ok(None);
    };
    let Some(newest) = version::newest(tag, &registry.tags(upstream).await?) else {
        return Ok(None);
    };
    Ok(registry.digest(upstream, &newest).await?.map(|digest| upstream.with(&newest, &digest)))
}

pub async fn scan_candidates<Scan, Pending>(registry: &Registry, current: &Current, wanted: impl Fn(&Candidate) -> bool, scan: Scan) -> Result<Vec<Scanned>>
where
    Scan: Fn(String) -> Pending,
    Pending: Future<Output = Result<Arc<Report>>>,
{
    let mut scanned = Vec::new();
    for candidate in candidates(registry, current).await? {
        if !wanted(&candidate) {
            continue;
        }
        let reference = format!("{}@{}", current.upstream.name(), candidate.digest);
        info!(image = %current.upstream.name(), tag = %candidate.tag, "scanning candidate");
        match scan(reference.clone()).await {
            Ok(report) => scanned.push(Scanned { tag: candidate.tag, digest: candidate.digest, jump: candidate.jump, report }),
            Err(error) => warn!(image = %reference, error = %format!("{error:#}"), "skipping a candidate that could not be scanned"),
        }
    }
    Ok(scanned)
}

impl Engine {
    pub fn reference(image: &ImageRef) -> String {
        reference(image)
    }

    pub async fn evaluate(&self, files: &Files, image: &ImageRef, rejected: &[String]) -> Result<Option<Evaluation>> {
        if image.digest.is_none() {
            bail!("image {image} has no digest");
        }
        let Some(found) = pinned(files, image)? else {
            return Ok(None);
        };
        let current = Current::new(found.image, Some(&self.patched_prefix));
        let baseline = self.scanner.scan(&reference(&current.image)).await?;
        let scanner = &self.scanner;
        let scanned = scan_candidates(&self.registry, &current, |_| true, |image| async move { scanner.scan(&image).await.map(Arc::new) }).await?;
        let decision = plan::decide(&baseline, &scanned, self.patching, rejected, current.patched);
        Ok(Some(Evaluation { current: current.image, occurrences: found.occurrences, baseline, candidates: scanned, decision }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "ghcr.io/gucio1200/patched";
    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    #[test]
    fn patched_names_round_trip() {
        let base = ImageRef::parse("ghcr.io/home-operations/prowlarr:3.2.0.5840").unwrap();
        let target = patched_target(PREFIX, &base).unwrap();
        assert_eq!(target.to_string(), "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr:3.2.0.5840-patched");
        let upstream = upstream_of(PREFIX, &target).unwrap();
        assert_eq!(upstream.to_string(), "ghcr.io/home-operations/prowlarr:3.2.0.5840");
        let python = ImageRef::parse("python:3.15-alpine").unwrap();
        let patched = patched_target(PREFIX, &python).unwrap();
        assert_eq!(patched.to_string(), "ghcr.io/gucio1200/patched/docker.io/library/python:3.15-alpine-patched");
        assert_eq!(upstream_of(PREFIX, &patched).unwrap(), ImageRef { tag: Some("3.15-alpine".into()), digest: None, ..python.clone() });
        assert!(upstream_of(PREFIX, &base).is_none());
        assert!(patched_target(PREFIX, &ImageRef::parse("registry.local:5000/tools/app:1.0").unwrap()).is_none());
        assert_eq!(patched_target(&format!("{PREFIX}/"), &base), Some(target.clone()));
        assert_eq!(upstream_of(&format!("{PREFIX}/"), &target).map(|image| image.to_string()), Some(upstream.to_string()));
    }

    #[test]
    fn current_knows_its_upstream() {
        let patched = ImageRef::parse(&format!("{PREFIX}/ghcr.io/home-operations/prowlarr:3.2.0.5840-patched@{DIGEST}")).unwrap();
        let current = Current::new(patched.clone(), Some(PREFIX));
        assert!(current.patched);
        assert_eq!(current.upstream.to_string(), "ghcr.io/home-operations/prowlarr:3.2.0.5840");
        let plain = Current::new(patched.clone(), None);
        assert!(!plain.patched);
        assert_eq!(plain.upstream, ImageRef { digest: None, ..patched });
    }

    #[test]
    fn pinned_takes_the_tag_from_the_repository() {
        let files: Files = [("k8s/a.yaml".to_string(), format!("image: ghcr.io/x/app:1.2.0@{DIGEST}\n"))].into();
        let running = ImageRef::parse(&format!("ghcr.io/x/app@{DIGEST}")).unwrap();
        let found = pinned(&files, &running).unwrap().unwrap();
        assert_eq!(found.image.tag.as_deref(), Some("1.2.0"));
        assert_eq!(found.occurrences.len(), 1);
        let split: Files = [("k8s/b.yaml".to_string(), format!("a: ghcr.io/x/app:1.2.0@{DIGEST}\nb: ghcr.io/x/app:1.2@{DIGEST}\n"))].into();
        assert!(pinned(&split, &running).is_err());
        assert!(pinned(&Files::new(), &running).unwrap().is_none());
    }

    #[test]
    fn references_prefer_digests() {
        let image = ImageRef::parse(&format!("ghcr.io/x/app:1.2.0@{DIGEST}")).unwrap();
        assert_eq!(reference(&image), format!("ghcr.io/x/app@{DIGEST}"));
        assert_eq!(reference(&ImageRef { digest: None, ..image.clone() }), "ghcr.io/x/app:1.2.0");
        assert_eq!(image_target(&image).to_string(), image.to_string());
    }
}
