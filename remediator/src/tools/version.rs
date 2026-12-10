use std::cmp::Ordering;
use std::sync::LazyLock;

use regex::Regex;

static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([vV]?)(\d+(?:\.\d+){0,3})((?:[-+_.][0-9A-Za-z][0-9A-Za-z.+_-]*)?)$").unwrap());
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[0-9a-f]{7,40}").unwrap());
static DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").unwrap());
static PRERELEASE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(alpha|beta|rc|dev|pre|preview|nightly|snapshot|test|canary|edge)").unwrap());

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
        .filter(|(version, _)| version.family() == family && !version.prerelease() && *version > base && version.numbers[0] == base.numbers[0])
        .collect();
    newer.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    let same_minor = newer
        .iter()
        .rev()
        .find(|(version, _)| base.numbers.len() < 2 || version.numbers[..2] == base.numbers[..2])
        .map(|(_, tag)| (*tag).clone());
    let same_major = newer.last().map(|(_, tag)| (*tag).clone());
    let mut found = Vec::new();
    for tag in [same_minor, same_major].into_iter().flatten() {
        if !found.contains(&tag) {
            found.push(tag);
        }
    }
    found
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
        assert_eq!(candidates("3.1.0.5799", &available), vec!["3.1.0.5801", "3.2.0.5840"]);
    }

    #[test]
    fn keeps_suffix_family() {
        let available = tags(&["3.15-alpine", "3.15-slim", "3.16-alpine", "3.16-alpine3.23", "4.0-alpine", "3.16.0a1-alpine"]);
        assert_eq!(candidates("3.15-alpine", &available), vec!["3.16-alpine"]);
        let available = tags(&["1.2.3-alpine3.22", "1.2.4-alpine3.23", "1.2.4"]);
        assert_eq!(candidates("1.2.3-alpine3.22", &available), vec!["1.2.4-alpine3.23"]);
    }

    #[test]
    fn prefix_and_patch_first() {
        let available = tags(&["v1.10.0", "v1.10.1", "v1.11.0", "1.11.1", "v1.12.0-rc.1", "v2.0.0"]);
        assert_eq!(candidates("v1.10.0", &available), vec!["v1.10.1", "v1.11.0"]);
    }

    #[test]
    fn calendar_versions_with_commit_suffix() {
        let available = tags(&["2026.5.31-300695de5", "2026.6.2-a1b2c3d4e", "2026.12.9-0f0f0f0f1", "2027.1.1-aaaaaaa11"]);
        assert_eq!(candidates("2026.5.31-300695de5", &available), vec!["2026.12.9-0f0f0f0f1"]);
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
}
