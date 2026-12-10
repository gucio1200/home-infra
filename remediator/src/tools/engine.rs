use std::collections::BTreeSet;

use anyhow::{Result, bail};
use tracing::info;

use crate::tools::image::ImageRef;
use crate::tools::plan::{self, Decision, Scanned};
use crate::tools::registry::Registry;
use crate::tools::repo::{self, Files, Occurrence};
use crate::tools::scan::{Report, Scanner};
use crate::tools::version;

pub const PATCHED_SUFFIX: &str = "-patched";

pub struct Engine {
    pub registry: Registry,
    pub scanner: Scanner,
    pub patched_prefix: String,
    pub patching: bool,
}

pub struct Evaluation {
    pub current: ImageRef,
    pub upstream: ImageRef,
    pub patched: bool,
    pub occurrences: Vec<Occurrence>,
    pub baseline: Report,
    pub candidates: Vec<Scanned>,
    pub decision: Decision,
}

impl Engine {
    pub fn upstream_of(&self, image: &ImageRef) -> Option<ImageRef> {
        let prefix = format!("{}/", self.patched_prefix.trim_end_matches('/'));
        let rest = image.name().strip_prefix(&prefix)?.to_string();
        let mut upstream = ImageRef::parse(&rest)?;
        upstream.tag = image.tag.as_ref().map(|tag| tag.strip_suffix(PATCHED_SUFFIX).unwrap_or(tag).to_string());
        upstream.digest = None;
        Some(upstream)
    }

    pub fn patched_target(&self, base: &ImageRef) -> Option<ImageRef> {
        let tag = base.tag.as_ref()?;
        ImageRef::parse(&format!("{}/{}:{tag}{PATCHED_SUFFIX}", self.patched_prefix.trim_end_matches('/'), base.name()))
    }

    pub fn reference(image: &ImageRef) -> String {
        match &image.digest {
            Some(digest) => format!("{}@{digest}", image.name()),
            None => image.to_string(),
        }
    }

    pub async fn evaluate(&self, files: &Files, image: &ImageRef, rejected: &[String]) -> Result<Option<Evaluation>> {
        if image.digest.is_none() {
            bail!("image {image} has no digest");
        }
        let occurrences = repo::locate(files, image);
        if occurrences.is_empty() {
            return Ok(None);
        }
        let tags: BTreeSet<String> = occurrences.iter().filter_map(|o| o.tag.clone()).collect();
        if tags.len() > 1 {
            bail!("{} is pinned with different tags: {}", image.name(), tags.into_iter().collect::<Vec<_>>().join(", "));
        }
        let current = ImageRef { tag: tags.into_iter().next().or_else(|| image.tag.clone()), ..image.clone() };
        let (upstream, patched) = match self.upstream_of(&current) {
            Some(upstream) => (upstream, true),
            None => (ImageRef { digest: None, ..current.clone() }, false),
        };
        let baseline = self.scanner.scan(&Engine::reference(&current)).await?;
        let mut pairs: Vec<(String, String)> = Vec::new();
        if let Some(tag) = &upstream.tag {
            if let Some(digest) = self.registry.digest(&upstream, tag).await? {
                if patched || Some(&digest) != current.digest.as_ref() {
                    pairs.push((tag.clone(), digest));
                }
            }
            let available = self.registry.tags(&upstream).await?;
            for candidate in version::candidates(tag, &available) {
                if let Some(digest) = self.registry.digest(&upstream, &candidate).await? {
                    pairs.push((candidate, digest));
                }
            }
        }
        let mut candidates = Vec::new();
        for (tag, digest) in pairs {
            let reference = format!("{}@{digest}", upstream.name());
            info!(image = %upstream.name(), %tag, "scanning candidate");
            let report = self.scanner.scan(&reference).await?;
            candidates.push(Scanned { tag, digest, report });
        }
        let decision = plan::decide(&baseline, &candidates, self.patching, rejected, patched);
        Ok(Some(Evaluation { current, upstream, patched, occurrences, baseline, candidates, decision }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn engine() -> Engine {
        Engine {
            registry: Registry::new(),
            scanner: Scanner { binary: "grype".into(), timeout: Duration::from_secs(1) },
            patched_prefix: "ghcr.io/gucio1200/patched".into(),
            patching: true,
        }
    }

    #[test]
    fn patched_names_round_trip() {
        let engine = engine();
        let base = ImageRef::parse("ghcr.io/home-operations/prowlarr:3.2.0.5840").unwrap();
        let target = engine.patched_target(&base).unwrap();
        assert_eq!(target.to_string(), "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr:3.2.0.5840-patched");
        let upstream = engine.upstream_of(&target).unwrap();
        assert_eq!(upstream.to_string(), "ghcr.io/home-operations/prowlarr:3.2.0.5840");
        let python = ImageRef::parse("python:3.15-alpine").unwrap();
        let patched = engine.patched_target(&python).unwrap();
        assert_eq!(patched.to_string(), "ghcr.io/gucio1200/patched/docker.io/library/python:3.15-alpine-patched");
        assert_eq!(engine.upstream_of(&patched).unwrap(), ImageRef { tag: Some("3.15-alpine".into()), digest: None, ..python.clone() });
        assert!(engine.upstream_of(&base).is_none());
        assert!(engine.patched_target(&ImageRef::parse("registry.local:5000/tools/app:1.0").unwrap()).is_none());
    }
}
