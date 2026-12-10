use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use reqwest::StatusCode;
use reqwest::header::ACCEPT;
use serde::Deserialize;

use super::shorten;
use crate::api::{ReleaseNote, RemediationPolicy};
use crate::context::Context;
use crate::tools::image::ImageRef;
use crate::tools::registry::Registry;
use crate::tools::version::Version;

const SOURCE_LABEL: &str = "org.opencontainers.image.source";
const TOKEN_KEYS: [&str; 2] = ["read-token", "token"];
const RELEASES: usize = 5;
const EXCERPT: usize = 1200;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Upstream {
    pub repository: Option<String>,
    pub releases: Vec<ReleaseNote>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct GithubRelease {
    pub tag_name: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub body: Option<String>,
    pub draft: bool,
    pub prerelease: bool,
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
    let token = match token(ctx, policy).await {
        Ok(token) => token,
        Err(error) => {
            notes.push(format!("Release notes skipped: {error:#}"));
            return upstream;
        }
    };
    match fetch(&repository, token.as_deref()).await {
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

async fn token(ctx: &Context, policy: &RemediationPolicy) -> Result<Option<String>> {
    for key in TOKEN_KEYS {
        match ctx.secret_value(&policy.spec.repository.credentials_secret, key).await {
            Ok(value) if !value.trim().is_empty() => return Ok(Some(value.trim().to_string())),
            Ok(_) => {}
            Err(error) if absent(&error) => {}
            Err(error) => return Err(error.context("the GitHub token is not readable")),
        }
    }
    Ok(None)
}

fn absent(error: &anyhow::Error) -> bool {
    match error.downcast_ref::<kube::Error>() {
        Some(kube::Error::Api(status)) => status.is_not_found(),
        Some(_) => false,
        None => true,
    }
}

async fn fetch(repository: &str, token: Option<&str>) -> Result<Vec<GithubRelease>> {
    let client = reqwest::Client::builder().timeout(TIMEOUT).user_agent("remediator").build().context("prepare the GitHub client")?;
    let mut request = client
        .get(format!("https://api.github.com/repos/{repository}/releases?per_page=30"))
        .header(ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.context("GitHub is not reachable")?;
    let status = response.status();
    if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
        bail!("GitHub refused the request ({status}), probably a rate limit");
    }
    if !status.is_success() {
        bail!("GitHub answered {status} for {repository}");
    }
    response.json().await.context("GitHub releases are not readable")
}

fn release_version(tag: &str, image: &str) -> Option<Version> {
    let start = tag.find(|character: char| character.is_ascii_digit())?;
    let (prefix, version) = tag.split_at(start);
    let prefix = prefix.trim_end_matches(['v', 'V']).trim_end_matches(['-', '_', '/', '@', '.']);
    let own = prefix.is_empty() || prefix.eq_ignore_ascii_case("release") || prefix.eq_ignore_ascii_case(image);
    if own { Version::parse(version) } else { None }
}

pub fn newer(current: &str, image: &str, releases: Vec<GithubRelease>) -> Vec<ReleaseNote> {
    let Some(base) = Version::parse(current) else {
        return Vec::new();
    };
    let mut found: Vec<(Version, GithubRelease)> = releases
        .into_iter()
        .filter(|release| !release.draft && !release.prerelease)
        .filter_map(|release| release_version(&release.tag_name, image).map(|version| (version, release)))
        .filter(|(version, _)| *version > base)
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().take(RELEASES).map(|(_, release)| note(release)).collect()
}

fn note(release: GithubRelease) -> ReleaseNote {
    let body = release.body.unwrap_or_default().replace("\r\n", "\n");
    ReleaseNote { tag: release.tag_name, url: release.html_url, published_at: release.published_at, excerpt: shorten(body.trim(), EXCERPT) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str) -> GithubRelease {
        GithubRelease {
            tag_name: tag.into(),
            html_url: format!("https://github.com/Prowlarr/Prowlarr/releases/tag/{tag}"),
            published_at: Some("2026-12-01T10:00:00Z".into()),
            body: Some(format!("Changes in {tag}\r\n- fixes")),
            ..GithubRelease::default()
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
        let mut releases: Vec<GithubRelease> = (1..=8).map(|minor| release(&format!("v1.{minor}.0"))).collect();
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
    fn only_missing_credentials_allow_anonymous_requests() {
        let missing_key = anyhow::anyhow!("secret remediator-git has no key read-token");
        let missing_secret = anyhow::Error::from(kube::Error::Api(Box::new(kube::core::Status::failure("not found", "NotFound").with_code(404)))).context("secret remediator-git is not readable");
        let unavailable = anyhow::Error::from(kube::Error::Api(Box::new(kube::core::Status::failure("try later", "ServiceUnavailable").with_code(503)))).context("secret remediator-git is not readable");
        let denied = anyhow::Error::from(kube::Error::Api(Box::new(kube::core::Status::failure("denied", "Forbidden").with_code(403))));
        assert!(absent(&missing_key));
        assert!(absent(&missing_secret));
        assert!(!absent(&unavailable));
        assert!(!absent(&denied));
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
