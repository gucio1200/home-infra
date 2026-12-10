use super::shorten;
use crate::api::{ReleaseNote, RemediationPolicy};
use crate::context::Context;
use crate::modules::forges::Release;
use crate::tools::image::ImageRef;
use crate::tools::registry::Registry;
use crate::tools::version::Version;

const SOURCE_LABEL: &str = "org.opencontainers.image.source";
const RELEASES: usize = 5;
const EXCERPT: usize = 1200;

#[derive(Default)]
pub struct Upstream {
    pub repository: Option<String>,
    pub releases: Vec<ReleaseNote>,
}

pub async fn collect(ctx: &Context, policy: &RemediationPolicy, image: &ImageRef, notes: &mut Vec<String>) -> Upstream {
    let labels = match Registry::new().labels(image).await {
        Ok(labels) => labels,
        Err(error) => {
            notes.push(format!("Image labels are not readable: {error:#}"));
            return Upstream::default();
        }
    };
    let Some(source) = labels.get(SOURCE_LABEL).map(|value| value.trim().to_string()).filter(|value| !value.is_empty()) else {
        return Upstream::default();
    };
    let mut upstream = Upstream { repository: Some(source.clone()), releases: Vec::new() };
    let (Some(repository), Some(tag)) = (github_repository(&source), image.tag.as_deref()) else {
        return upstream;
    };
    let forge = match ctx.forge(policy).await {
        Ok(forge) => forge,
        Err(error) => {
            notes.push(format!("Release notes skipped: {error:#}"));
            return upstream;
        }
    };
    match forge.releases(&repository).await {
        Ok(releases) => upstream.releases = newer(tag, &image.short(), releases),
        Err(error) => notes.push(format!("Release notes skipped: {error:#}")),
    }
    upstream
}

pub fn github_repository(source: &str) -> Option<String> {
    let (host, path) = source.trim().split_once("github.com")?;
    if !(host.is_empty() || host.ends_with(['/', '@', '.'])) {
        return None;
    }
    let mut parts = path.trim_start_matches([':', '/']).split(['/', '#', '?']);
    let owner = parts.next()?;
    let name = parts.next()?.trim_end_matches(".git");
    let valid = |part: &str| !part.is_empty() && part.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'));
    (valid(owner) && valid(name)).then(|| format!("{owner}/{name}"))
}

fn release_version(tag: &str, image: &str) -> Option<Version> {
    let start = tag.find(|character: char| character.is_ascii_digit())?;
    let (prefix, version) = tag.split_at(start);
    let prefix = prefix.trim_end_matches(['v', 'V']).trim_end_matches(['-', '_', '/', '@', '.']);
    let own = prefix.is_empty() || prefix.eq_ignore_ascii_case("release") || prefix.eq_ignore_ascii_case(image);
    if own { Version::parse(version) } else { None }
}

pub fn newer(current: &str, image: &str, releases: Vec<Release>) -> Vec<ReleaseNote> {
    let Some(base) = Version::parse(current) else {
        return Vec::new();
    };
    let mut found: Vec<(Version, Release)> = releases
        .into_iter()
        .filter(|release| !release.draft && !release.prerelease)
        .filter_map(|release| release_version(&release.tag_name, image).map(|version| (version, release)))
        .filter(|(version, _)| *version > base)
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().take(RELEASES).map(|(_, release)| note(release)).collect()
}

fn note(release: Release) -> ReleaseNote {
    let body = release.body.unwrap_or_default().replace("\r\n", "\n");
    ReleaseNote { tag: release.tag_name, url: release.html_url, published_at: release.published_at, excerpt: shorten(body.trim(), EXCERPT) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str) -> Release {
        Release {
            tag_name: tag.into(),
            html_url: format!("https://github.com/Prowlarr/Prowlarr/releases/tag/{tag}"),
            published_at: Some("2026-12-01T10:00:00Z".into()),
            body: Some(format!("Changes in {tag}\r\n- fixes")),
            ..Release::default()
        }
    }

    #[test]
    fn keeps_only_newer_stable_releases() {
        let mut draft = release("v3.4.0.6000");
        draft.draft = true;
        let mut candidate = release("v3.5.0.6100");
        candidate.prerelease = true;
        let releases = vec![
            release("v3.0.0.4000"),
            release("v3.1.0.5799"),
            release("v3.2.0.5840"),
            draft,
            candidate,
            release("sonarr-v9.0.0"),
            release("prowlarr-v3.2.1.5900"),
            release("release-3.3.0.5950"),
            release("nightly"),
        ];
        let notes = newer("3.1.0.5799", "prowlarr", releases);
        let tags: Vec<&str> = notes.iter().map(|note| note.tag.as_str()).collect();
        assert_eq!(tags, vec!["release-3.3.0.5950", "prowlarr-v3.2.1.5900", "v3.2.0.5840"]);
        assert_eq!(notes[2].excerpt, "Changes in v3.2.0.5840\n- fixes");
        assert_eq!(notes[2].published_at.as_deref(), Some("2026-12-01T10:00:00Z"));
        assert!(notes[2].url.ends_with("/v3.2.0.5840"));
    }

    #[test]
    fn caps_the_count_and_the_excerpt() {
        let mut releases: Vec<Release> = (1..=8).map(|minor| release(&format!("v1.{minor}.0"))).collect();
        releases[7].body = Some("x".repeat(5000));
        let notes = newer("1.0.0", "app", releases);
        let tags: Vec<&str> = notes.iter().map(|note| note.tag.as_str()).collect();
        assert_eq!(tags, vec!["v1.8.0", "v1.7.0", "v1.6.0", "v1.5.0", "v1.4.0"]);
        assert_eq!(notes[0].excerpt.chars().count(), EXCERPT);
        assert!(newer("latest", "app", vec![release("v2.0.0")]).is_empty());
        assert!(newer("2.0.0", "app", vec![release("v2.0.0"), release("v1.9.9")]).is_empty());
    }

    #[test]
    fn suffixed_image_tags_compare_by_number() {
        let notes = newer("1.2.3-ls10", "app", vec![release("1.2.3"), release("v1.2.4")]);
        let tags: Vec<&str> = notes.iter().map(|note| note.tag.as_str()).collect();
        assert_eq!(tags, vec!["v1.2.4"]);
    }

    #[test]
    fn recognizes_github_sources() {
        assert_eq!(github_repository("https://github.com/Prowlarr/Prowlarr").as_deref(), Some("Prowlarr/Prowlarr"));
        assert_eq!(github_repository("https://github.com/home-operations/containers.git").as_deref(), Some("home-operations/containers"));
        assert_eq!(github_repository("https://github.com/home-operations/containers/tree/main/apps/prowlarr").as_deref(), Some("home-operations/containers"));
        assert_eq!(github_repository("git@github.com:owner/repo.git").as_deref(), Some("owner/repo"));
        assert_eq!(github_repository("github.com/owner/repo#readme").as_deref(), Some("owner/repo"));
        assert_eq!(github_repository("https://gitlab.com/owner/repo"), None);
        assert_eq!(github_repository("https://github.com/owner"), None);
        assert_eq!(github_repository("https://notgithub.com/owner/repo"), None);
    }
}
