use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;

pub const MAX_CANDIDATES: usize = 5;

static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([vV]?)(\d+(?:\.\d+){0,3})((?:[-+_.][0-9A-Za-z][0-9A-Za-z.+_-]*)?)$").unwrap());
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[0-9a-f]{7,40}").unwrap());
static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").unwrap());
static PRERELEASE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(alpha|beta|rc|dev|pre|preview|nightly|snapshot|test|canary|edge)").unwrap());

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Jump {
    Rebuild,
    Patch,
    Minor,
    Major,
}

impl Jump {
    pub fn describe(self) -> &'static str {
        match self {
            Jump::Rebuild => "rebuild of the same tag",
            Jump::Patch => "patch update",
            Jump::Minor => "minor update",
            Jump::Major => "major update",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    prefix: String,
    numbers: Vec<u64>,
    suffix: String,
}

impl Version {
    pub fn parse(tag: &str) -> Option<Version> {
        let captures = TAG.captures(tag)?;
        let numbers = captures[2].split('.').map(|part| part.parse().ok()).collect::<Option<Vec<u64>>>()?;
        Some(Version { prefix: captures[1].to_string(), numbers, suffix: captures[3].to_string() })
    }

    fn family(&self) -> (String, usize, String) {
        let hexless = HEX.replace_all(&self.suffix, "#h");
        (self.prefix.clone(), self.numbers.len(), DIGITS.replace_all(&hexless, "#").into_owned())
    }

    fn suffix_numbers(&self) -> Vec<u64> {
        if HEX.is_match(&self.suffix) {
            return Vec::new();
        }
        DIGITS.find_iter(&self.suffix).filter_map(|m| m.as_str().parse().ok()).collect()
    }

    fn prerelease(&self) -> bool {
        PRERELEASE.is_match(&self.suffix)
    }

    fn line(&self, parts: usize) -> &[u64] {
        &self.numbers[..parts.min(self.numbers.len())]
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Version) -> Ordering {
        self.numbers.cmp(&other.numbers).then_with(|| self.suffix_numbers().cmp(&other.suffix_numbers()))
    }
}

pub fn jump(current: &str, candidate: &str) -> Jump {
    if current == candidate {
        return Jump::Rebuild;
    }
    match (Version::parse(current), Version::parse(candidate)) {
        (Some(from), Some(to)) if from.line(1) != to.line(1) => Jump::Major,
        (Some(from), Some(to)) if from.line(2) != to.line(2) => Jump::Minor,
        (Some(_), Some(_)) => Jump::Patch,
        _ => Jump::Major,
    }
}

pub fn compare(left: &str, right: &str) -> Ordering {
    match (Version::parse(left), Version::parse(right)) {
        (Some(a), Some(b)) => a.cmp(&b).then_with(|| left.cmp(right)),
        _ => left.cmp(right),
    }
}

pub fn candidates(current: &str, tags: &[String]) -> Vec<String> {
    let Some(base) = Version::parse(current) else {
        return Vec::new();
    };
    if base.prerelease() {
        return Vec::new();
    }
    let family = base.family();
    let mut newer: Vec<(Version, &String)> = tags
        .iter()
        .filter_map(|tag| Version::parse(tag).map(|version| (version, tag)))
        .filter(|(version, _)| version.family() == family && !version.prerelease() && *version > base)
        .collect();
    newer.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let heads: Vec<usize> = (0..newer.len())
        .filter(|&index| newer.get(index + 1).is_none_or(|next| next.0.line(2) != newer[index].0.line(2)))
        .collect();
    let preferred = [
        heads.iter().rev().find(|&&index| newer[index].0.line(2) == base.line(2)),
        heads.iter().rev().find(|&&index| newer[index].0.line(1) == base.line(1)),
        heads.last(),
    ];
    let mut picked: Vec<usize> = Vec::new();
    for &index in preferred.into_iter().flatten().chain(&heads) {
        if picked.len() < MAX_CANDIDATES && !picked.contains(&index) {
            picked.push(index);
        }
    }
    picked.sort_unstable();
    picked.into_iter().map(|index| newer[index].1.clone()).collect()
}

pub fn newest(current: &str, tags: &[String]) -> Option<String> {
    candidates(current, tags).pop()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(list: &[&str]) -> Vec<String> {
        list.iter().map(|tag| tag.to_string()).collect()
    }

    #[test]
    fn four_part_versions() {
        let available = tags(&["3.0.9.5000", "3.1.0.5799", "3.1.0.5801", "3.2.0.5840", "4.0.0.1", "3.3.0.6000-develop", "latest"]);
        assert_eq!(candidates("3.1.0.5799", &available), vec!["3.1.0.5801", "3.2.0.5840", "4.0.0.1"]);
    }

    #[test]
    fn keeps_suffix_family() {
        let available = tags(&["3.15-alpine", "3.15-slim", "3.16-alpine", "3.16-alpine3.23", "4.0-alpine", "3.16.0a1-alpine"]);
        assert_eq!(candidates("3.15-alpine", &available), vec!["3.16-alpine", "4.0-alpine"]);
        let available = tags(&["1.2.3-alpine3.22", "1.2.4-alpine3.23", "1.2.4"]);
        assert_eq!(candidates("1.2.3-alpine3.22", &available), vec!["1.2.4-alpine3.23"]);
    }

    #[test]
    fn prefix_and_patch_first() {
        let available = tags(&["v1.10.0", "v1.10.1", "v1.11.0", "1.11.1", "v1.12.0-rc.1", "v2.0.0"]);
        assert_eq!(candidates("v1.10.0", &available), vec!["v1.10.1", "v1.11.0", "v2.0.0"]);
    }

    #[test]
    fn calendar_versions_with_commit_suffix() {
        let available = tags(&["2026.5.31-300695de5", "2026.6.2-a1b2c3d4e", "2026.12.9-0f0f0f0f1", "2027.1.1-aaaaaaa11"]);
        assert_eq!(candidates("2026.5.31-300695de5", &available), vec!["2026.6.2-a1b2c3d4e", "2026.12.9-0f0f0f0f1", "2027.1.1-aaaaaaa11"]);
    }

    #[test]
    fn no_version_or_prerelease() {
        assert!(candidates("latest", &tags(&["latest", "1.0.0"])).is_empty());
        assert!(candidates("1.0.0-rc.1", &tags(&["1.0.0-rc.2", "1.0.0"])).is_empty());
        assert!(candidates("busybox", &tags(&["busybox"])).is_empty());
    }

    #[test]
    fn suffix_build_numbers() {
        let available = tags(&["1.2.3-ls10", "1.2.3-ls12", "1.2.4-ls1"]);
        assert_eq!(candidates("1.2.3-ls10", &available), vec!["1.2.4-ls1"]);
        assert_eq!(candidates("1.2.4-ls1", &tags(&["1.2.4-ls1", "1.2.4-ls2"])), vec!["1.2.4-ls2"]);
    }

    #[test]
    fn at_most_five_with_newest_lines_kept() {
        let available = tags(&[
            "1.10.0", "1.10.3", "1.11.2", "1.12.4", "1.13.0", "1.14.1", "1.15.0", "1.16.2", "2.0.1", "2.1.0", "3.0.0", "3.0.1",
        ]);
        let found = candidates("1.10.0", &available);
        assert_eq!(found, vec!["1.10.3", "1.11.2", "1.12.4", "1.16.2", "3.0.1"]);
        assert_eq!(found.len(), MAX_CANDIDATES);
    }

    #[test]
    fn newest_is_the_latest_tag_of_the_same_family() {
        let available = tags(&["3.2.0.5840", "3.3.0.6000", "4.0.0.1", "5.0.0.1-develop", "3.15-alpine", "latest"]);
        assert_eq!(newest("3.2.0.5840", &available).as_deref(), Some("4.0.0.1"));
        assert_eq!(newest("4.0.0.1", &available), None);
        assert_eq!(newest("latest", &available), None);
    }

    #[test]
    fn jumps_between_versions() {
        assert_eq!(jump("3.1.0.5799", "3.1.0.5799"), Jump::Rebuild);
        assert_eq!(jump("3.1.0.5799", "3.1.0.5801"), Jump::Patch);
        assert_eq!(jump("1.2.3-ls10", "1.2.3-ls12"), Jump::Patch);
        assert_eq!(jump("3.15-alpine", "3.16-alpine"), Jump::Minor);
        assert_eq!(jump("v1.10.0", "v2.0.0"), Jump::Major);
        assert_eq!(jump("latest", "1.0.0"), Jump::Major);
        assert!(Jump::Rebuild < Jump::Patch && Jump::Patch < Jump::Minor && Jump::Minor < Jump::Major);
    }

    #[test]
    fn compares_by_version_then_text() {
        assert_eq!(compare("1.9.0", "1.10.0"), Ordering::Less);
        assert_eq!(compare("v2.0.0", "v1.99.0"), Ordering::Greater);
        assert_eq!(compare("latest", "edge"), Ordering::Greater);
    }
}
