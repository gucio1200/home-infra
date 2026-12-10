use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Context, Result};
use regex::Regex;

use crate::tools::image::ImageRef;

pub type Files = BTreeMap<String, String>;

const MAX_FILE: u64 = 2 * 1024 * 1024;

static KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?P<lead>\s*(?:-\s+)?)(?P<key>registry|repository|tag|digest):\s*(?P<quote>["']?)(?P<value>[^"'\s#]+)["']?\s*(?:#.*)?$"#).unwrap()
});

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    Inline { line: usize, start: usize, end: usize },
    Split { repository: usize, registry: Option<usize>, tag: usize, digest: Option<usize> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Occurrence {
    pub path: String,
    pub form: Form,
    pub name: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

pub fn relevant(path: &str, prefix: &str) -> bool {
    path.starts_with(prefix) && (path.ends_with(".yaml") || path.ends_with(".yml"))
}

pub fn from_tarball(bytes: &[u8], prefix: &str) -> Result<Files> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut files = Files::new();
    for entry in archive.entries().context("read tarball")? {
        let mut entry = entry.context("read tarball entry")?;
        if !entry.header().entry_type().is_file() || entry.size() > MAX_FILE {
            continue;
        }
        let path = entry.path().context("tarball path")?.to_string_lossy().into_owned();
        let Some((_, inner)) = path.split_once('/') else { continue };
        if !relevant(inner, prefix) || inner.split('/').any(|part| part == "..") {
            continue;
        }
        let mut text = String::new();
        if entry.read_to_string(&mut text).is_ok() {
            files.insert(inner.to_string(), text);
        }
    }
    Ok(files)
}

pub fn from_directory(root: &Path, prefix: &str) -> Result<Files> {
    let mut files = Files::new();
    let mut pending = vec![root.join(prefix)];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).with_context(|| format!("read {}", directory.display()))? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() && entry.metadata()?.len() <= MAX_FILE {
                let relative = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
                if relevant(&relative, prefix)
                    && let Ok(text) = std::fs::read_to_string(&path)
                {
                    files.insert(relative, text);
                }
            }
        }
    }
    Ok(files)
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn split_value(value: &str) -> (Option<String>, Option<String>) {
    match value.split_once('@') {
        Some((tag, digest)) => ((!tag.is_empty()).then(|| tag.to_string()), Some(digest.to_string())),
        None if value.starts_with("sha256:") => (None, Some(value.to_string())),
        None => (Some(value.to_string()), None),
    }
}

fn matches(image: &ImageRef, tag: &Option<String>, digest: &Option<String>) -> bool {
    match (&image.tag, digest) {
        (_, Some(found)) if Some(found) != image.digest.as_ref() => false,
        (_, Some(_)) => true,
        (Some(wanted), None) => tag.as_ref() == Some(wanted),
        (None, None) => false,
    }
}

fn item_start(line: &str, key_column: usize) -> bool {
    line.trim_start().starts_with("- ") && indent(line) + 2 == key_column
}

fn bounds(lines: &[&str], index: usize, key_column: usize) -> (usize, usize) {
    let mut start = index;
    if !item_start(lines[index], key_column) {
        let mut cursor = index;
        while cursor > 0 {
            let line = lines[cursor - 1];
            let trimmed = line.trim_start();
            cursor -= 1;
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if item_start(line, key_column) {
                start = cursor;
                break;
            }
            if indent(line) < key_column {
                break;
            }
            start = cursor;
        }
    }
    let mut end = index;
    for (offset, line) in lines.iter().enumerate().skip(index + 1) {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if indent(line) < key_column {
            break;
        }
        end = offset;
    }
    (start, end)
}

fn siblings(lines: &[&str], index: usize, key_column: usize) -> BTreeMap<String, (usize, String)> {
    let (start, end) = bounds(lines, index, key_column);
    let mut found = BTreeMap::new();
    for (offset, line) in lines.iter().enumerate().take(end + 1).skip(start) {
        if let Some(captures) = KEY.captures(line)
            && captures.name("lead").map(|m| m.as_str().len()) == Some(key_column)
        {
            found.entry(captures["key"].to_string()).or_insert((offset, captures["value"].to_string()));
        }
    }
    found
}

fn inline_pattern(spelling: &str) -> Regex {
    Regex::new(&format!(
        r#"(?:^|[\s"'=\[,(])(?P<ref>{}(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{{0,127}}))?(?:@(?P<digest>sha256:[0-9a-f]{{64}}))?)(?:$|[\s"',\])}}])"#,
        regex::escape(spelling)
    ))
    .unwrap()
}

pub fn locate(files: &Files, image: &ImageRef) -> Vec<Occurrence> {
    let spellings = image.spellings();
    let patterns: Vec<Regex> = spellings.iter().map(|s| inline_pattern(s)).collect();
    let mut found = Vec::new();
    for (path, text) in files {
        let lines: Vec<&str> = text.lines().collect();
        for (number, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                continue;
            }
            if let Some(captures) = KEY.captures(line)
                && &captures["key"] == "repository"
            {
                let column = captures.name("lead").map(|m| m.as_str().len()).unwrap_or(0);
                let near = siblings(&lines, number, column);
                let value = captures["value"].to_string();
                let full = match near.get("registry") {
                    Some((_, registry)) => format!("{registry}/{value}"),
                    None => value.clone(),
                };
                let name_matches = ImageRef::parse(&full).is_some_and(|parsed| parsed.name() == image.name());
                if name_matches
                    && let Some((tag_line, tag_value)) = near.get("tag")
                {
                    let (tag, mut digest) = split_value(tag_value);
                    let digest_line = near.get("digest").map(|(line, value)| {
                        digest = Some(value.clone());
                        *line
                    });
                    if matches(image, &tag, &digest) {
                        found.push(Occurrence {
                            path: path.clone(),
                            form: Form::Split {
                                repository: number,
                                registry: near.get("registry").map(|(line, _)| *line),
                                tag: *tag_line,
                                digest: digest_line,
                            },
                            name: full,
                            tag,
                            digest,
                        });
                    }
                }
                continue;
            }
            for (pattern, spelling) in patterns.iter().zip(&spellings) {
                for captures in pattern.captures_iter(line) {
                    let whole = captures.name("ref").unwrap();
                    let tag = captures.name("tag").map(|m| m.as_str().to_string());
                    let digest = captures.name("digest").map(|m| m.as_str().to_string());
                    if matches(image, &tag, &digest) {
                        found.push(Occurrence {
                            path: path.clone(),
                            form: Form::Inline { line: number, start: whole.start(), end: whole.end() },
                            name: spelling.clone(),
                            tag,
                            digest,
                        });
                    }
                }
            }
        }
    }
    found.sort_by_key(|occurrence| (occurrence.path.clone(), format!("{:?}", occurrence.form)));
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const NEW: &str = "sha256:736df3c558c88ead5bcb132e7325855c58434ff3254a9dbc514a3501788a7a3c";

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, text)| (path.to_string(), text.to_string())).collect()
    }

    const APP_TEMPLATE: &str = "spec:\n  values:\n    controllers:\n      prowlarr:\n        containers:\n          app:\n            image:\n              repository: ghcr.io/home-operations/prowlarr\n              tag: 3.1.0.5799\n            env:\n              TZ: Europe/Warsaw\n";

    #[test]
    fn finds_split_app_template_images() {
        let repo = files(&[("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", APP_TEMPLATE)]);
        let image = ImageRef::parse(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}")).unwrap();
        let found = locate(&repo, &image);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].tag.as_deref(), Some("3.1.0.5799"));
        assert_eq!(found[0].path, "k8s/apps/downloads/prowlarr/app/helmrelease.yaml");
    }

    #[test]
    fn inline_digest_match_with_short_docker_name() {
        let text = format!("containers:\n  - name: app\n    image: \"python:3.15-alpine@{OLD}\"\n  - name: other\n    image: python:3.14-alpine\n");
        let repo = files(&[("k8s/x.yaml", &text)]);
        let image = ImageRef::parse(&format!("docker.io/library/python@{OLD}")).unwrap();
        let found = locate(&repo, &image);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].tag.as_deref(), Some("3.15-alpine"));
    }

    #[test]
    fn ignores_other_registries_and_mismatched_digests() {
        let text = format!("a: ghcr.io/mirror/library/python:3.15-alpine@{OLD}\nb: docker.io/library/python:3.15-alpine@{NEW}\n# image: python:3.15-alpine@{OLD}\n");
        let repo = files(&[("k8s/y.yaml", &text)]);
        let image = ImageRef::parse(&format!("docker.io/library/python:3.15-alpine@{OLD}")).unwrap();
        assert!(locate(&repo, &image).is_empty());
    }

    #[test]
    fn split_with_registry_and_digest_keys() {
        let text = "image:\n  registry: quay.io\n  repository: cilium/operator-generic\n  tag: v1.20.5\n  digest: sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd\n  pullPolicy: IfNotPresent\n";
        let repo = files(&[("k8s/cilium/values.yaml", text)]);
        let image = ImageRef::parse(&format!("quay.io/cilium/operator-generic:v1.20.5@{OLD}")).unwrap();
        let found = locate(&repo, &image);
        assert_eq!(found.len(), 1);
        assert!(matches!(found[0].form, Form::Split { registry: Some(_), digest: Some(_), .. }));
    }

    #[test]
    fn list_item_siblings_do_not_leak() {
        let text = "images:\n  - repository: ghcr.io/home-operations/prowlarr\n    tag: 3.1.0.5799\n  - repository: ghcr.io/home-operations/sonarr\n    tag: 4.0.0\n";
        let repo = files(&[("k8s/z.yaml", text)]);
        let image = ImageRef::parse("ghcr.io/home-operations/sonarr:3.1.0.5799").unwrap();
        assert!(locate(&repo, &image).is_empty());
        let image = ImageRef::parse("ghcr.io/home-operations/prowlarr:3.1.0.5799").unwrap();
        assert_eq!(locate(&repo, &image).len(), 1);
    }
}
