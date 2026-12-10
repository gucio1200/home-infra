use std::collections::BTreeMap;
use std::sync::LazyLock;

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use regex::Regex;

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, Finding, ImageTarget, Mode, ReleaseNote, RemediationOption, RemediationPolicy, Replacement, Target};
use crate::tools::engine::{self, Candidate, Current};
use crate::tools::image::ImageRef;
use crate::tools::plan::{self, Scanned};
use crate::tools::registry::Registry;
use crate::tools::repo::{self, Files, Form, Occurrence};

static KEY_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*(?:-\s+)?(?:registry|repository|tag|digest):\s*(?P<quote>["']?)(?P<value>[^"'\s#]+)"#).unwrap());
static ADVISORY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(cve-\d|ghsa-)").unwrap());

pub struct ImageBump;

#[async_trait]
impl ActionModule for ImageBump {
    fn kind(&self) -> ActionKind {
        ActionKind::ImageBump
    }

    async fn options(&self, input: &Input<'_>) -> Result<Vec<RemediationOption>> {
        if disabled(input.policy, self.kind()) {
            return Ok(Vec::new());
        }
        let Some((current, _)) = pinned_current(input.target, input.findings, &input.snapshot.files, patched_prefix(input.policy))? else {
            return Ok(Vec::new());
        };
        let baseline = input.ctx.scan(input.policy, &engine::reference(&current.image)).await?;
        let scanned = scan_candidates(input, &current, |candidate| !input.rejected.contains(&bump_id(&candidate.tag))).await?;
        Ok(bump_options(&current, plan::preferred(&baseline, scanned, current.patched)))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, _decision: Option<&Decision>) -> Result<Rendered> {
        let base = image_of(option.base.as_ref()).context("the option names no current image")?;
        let target = image_of(option.target.as_ref()).context("the option names no target image")?;
        target.tag.as_ref().context("the option names no target tag")?;
        let occurrences = repo::locate(&input.snapshot.files, &base);
        if occurrences.is_empty() {
            bail!("{base} is no longer pinned in the repository");
        }
        let replacements = replacements(&input.snapshot.files, &occurrences, &base, &target)?;
        let current = Current::new(base, patched_prefix(input.policy));
        let (title, body) = bump_text(&current, &target, &input.evidence.releases);
        Ok(Rendered { title, body, replacements, ..Rendered::default() })
    }
}

fn bump_id(tag: &str) -> String {
    format!("bump:{tag}")
}

fn bump_options(current: &Current, preferred: Vec<Scanned>) -> Vec<RemediationOption> {
    preferred
        .into_iter()
        .enumerate()
        .map(|(position, candidate)| RemediationOption {
            id: bump_id(&candidate.tag),
            action: ActionKind::ImageBump,
            base: Some(engine::image_target(&current.image)),
            target: Some(ImageTarget { name: current.upstream.name(), tag: Some(candidate.tag.clone()), digest: Some(candidate.digest.clone()) }),
            scan: Some(candidate.report.summary()),
            notes: notes(current, &candidate),
            rank: plan::rank(ActionKind::ImageBump, position),
            ..RemediationOption::default()
        })
        .collect()
}

pub(super) fn notes(current: &Current, candidate: &Scanned) -> Vec<String> {
    let mut notes = vec![candidate.jump.describe().to_string()];
    if current.patched {
        notes.push("returns from the patched image to upstream".into());
    }
    notes
}

fn bump_text(current: &Current, target: &ImageRef, releases: &[ReleaseNote]) -> (String, String) {
    let old = current.image.tag.as_deref().unwrap_or_default();
    let new = target.tag.as_deref().unwrap_or_default();
    let short = target.short();
    let (title, mut body) = if current.patched {
        let body = format!(
            "Issue:\n- {short} runs a patched build and upstream has caught up\n\nSolution:\n- Move {} back to the upstream image {new}",
            target.name()
        );
        (format!("Update {short} to {new}"), body)
    } else {
        let title = if old == new { format!("Rebuild {short} {new}") } else { format!("Update {short} to {new}") };
        (title, format!("Issue:\n- {short} {old} has a newer upstream build with fixes\n\nSolution:\n- Move {} from {old} to {new}", target.name()))
    };
    if current.upstream.tag.as_deref() != Some(new)
        && let Some(url) = release_notes(releases, new)
    {
        body.push_str(&format!("\n- Release notes: {url}"));
    }
    (title, body)
}

pub(super) fn release_notes<'a>(releases: &'a [ReleaseNote], tag: &str) -> Option<&'a str> {
    let version = version_part(tag);
    releases
        .iter()
        .find(|note| {
            let released = version_part(&note.tag);
            !released.is_empty() && version.strip_prefix(released).is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '+', '_']))
        })
        .map(|note| note.url.as_str())
        .filter(|url| url.starts_with("https://") && !url.contains(char::is_whitespace) && !ADVISORY.is_match(url))
}

fn version_part(tag: &str) -> &str {
    tag.find(|character: char| character.is_ascii_digit()).map_or("", |start| &tag[start..])
}

pub(super) fn disabled(policy: &RemediationPolicy, action: ActionKind) -> bool {
    policy.spec.mode(action) == Mode::Disabled
}

pub(super) fn patched_prefix(policy: &RemediationPolicy) -> Option<&str> {
    policy.spec.patching.as_ref().map(|patching| patching.registry_prefix.as_str()).filter(|prefix| !prefix.is_empty())
}

pub(super) fn image_of(target: Option<&ImageTarget>) -> Option<ImageRef> {
    target.and_then(|target| ImageRef::parse(&target.to_string()))
}

pub(super) fn running_images(target: &Target, findings: &[Finding], prefix: Option<&str>) -> Vec<ImageRef> {
    let Some(name) = target.image.as_ref().and_then(|image| ImageRef::parse(&image.name)).map(|image| image.name()) else {
        return Vec::new();
    };
    let follows = |image: &ImageRef| {
        image.name() == name || prefix.and_then(|prefix| engine::upstream_of(prefix, image)).is_some_and(|upstream| upstream.name() == name)
    };
    let mut images: Vec<ImageRef> = findings
        .iter()
        .filter_map(|finding| finding.spec.image.as_ref())
        .filter_map(|image| ImageRef::parse(&image.to_string()))
        .filter(|image| follows(image))
        .collect();
    images.sort_by_key(ToString::to_string);
    images.dedup();
    images
}

pub(super) fn pinned_current(target: &Target, findings: &[Finding], files: &Files, prefix: Option<&str>) -> Result<Option<(Current, Vec<Occurrence>)>> {
    for image in running_images(target, findings, prefix) {
        if let Some(found) = engine::pinned(files, &image)? {
            return Ok(Some((Current::new(found.image, prefix), found.occurrences)));
        }
    }
    Ok(None)
}

pub(super) async fn scan_candidates(input: &Input<'_>, current: &Current, wanted: impl Fn(&Candidate) -> bool) -> Result<Vec<Scanned>> {
    let scan = |reference: String| async move { input.ctx.scan(input.policy, &reference).await };
    engine::scan_candidates(&Registry::new(), current, wanted, scan).await
}

pub(super) fn replacements(files: &Files, occurrences: &[Occurrence], current: &ImageRef, target: &ImageRef) -> Result<Vec<Replacement>> {
    let mut by_path: BTreeMap<&str, Vec<&Occurrence>> = BTreeMap::new();
    for occurrence in occurrences {
        by_path.entry(occurrence.path.as_str()).or_default().push(occurrence);
    }
    let mut found = Vec::new();
    for (path, list) in by_path {
        let text = files.get(path).with_context(|| format!("{path} is missing from the repository snapshot"))?;
        found.extend(FileEdit::new(path, text, &list, current, target)?.replacements()?);
    }
    if found.is_empty() {
        bail!("the repository already pins {target}");
    }
    Ok(found)
}

fn pinned_text(name: &str, target: &ImageRef) -> String {
    let mut text = name.to_string();
    if let Some(tag) = &target.tag {
        text.push(':');
        text.push_str(tag);
    }
    if let Some(digest) = &target.digest {
        text.push('@');
        text.push_str(digest);
    }
    text
}

fn tag_text(target: &ImageRef) -> String {
    match (&target.tag, &target.digest) {
        (Some(tag), Some(digest)) => format!("{tag}@{digest}"),
        (Some(tag), None) => tag.clone(),
        (None, Some(digest)) => digest.clone(),
        (None, None) => String::new(),
    }
}

fn apply(text: &str, replacements: &[Replacement]) -> Option<String> {
    let mut content = text.to_string();
    for replacement in replacements {
        let count = usize::try_from(replacement.count).ok()?;
        if replacement.find.is_empty() || content.matches(replacement.find.as_str()).count() != count {
            return None;
        }
        content = content.replace(replacement.find.as_str(), &replacement.replace);
    }
    Some(content)
}

struct Line<'a> {
    start: usize,
    content: &'a str,
    end: usize,
}

fn lines_of(text: &str) -> Vec<Line<'_>> {
    let mut lines = Vec::new();
    let mut start = 0;
    for piece in text.split_inclusive('\n') {
        let content = match piece.strip_suffix('\n') {
            Some(rest) => rest.strip_suffix('\r').unwrap_or(rest),
            None => piece,
        };
        lines.push(Line { start, content, end: start + piece.len() });
        start += piece.len();
    }
    lines
}

struct FileEdit<'a> {
    path: &'a str,
    text: &'a str,
    lines: Vec<Line<'a>>,
    edited: Vec<String>,
    hunks: Vec<(usize, usize)>,
}

impl<'a> FileEdit<'a> {
    fn new(path: &'a str, text: &'a str, occurrences: &[&Occurrence], current: &ImageRef, target: &ImageRef) -> Result<FileEdit<'a>> {
        let lines = lines_of(text);
        let edited = lines.iter().map(|line| line.content.to_string()).collect();
        let mut edit = FileEdit { path, text, lines, edited, hunks: Vec::new() };
        let renamed = target.name() != current.name();
        let mut inline: BTreeMap<usize, Vec<(usize, usize, String)>> = BTreeMap::new();
        for occurrence in occurrences {
            match &occurrence.form {
                Form::Inline { line, start, end } => {
                    let name = if renamed { target.name() } else { occurrence.name.clone() };
                    inline.entry(*line).or_default().push((*start, *end, pinned_text(&name, target)));
                    edit.hunks.push((*line, *line));
                }
                Form::Split { repository, registry, tag, digest } => {
                    if renamed {
                        match registry {
                            Some(registry) => {
                                edit.set(*registry, &target.registry)?;
                                edit.set(*repository, &target.repository)?;
                            }
                            None => edit.set(*repository, &target.name())?,
                        }
                    }
                    match digest {
                        Some(digest) => {
                            edit.set(*tag, target.tag.as_deref().unwrap_or_default())?;
                            edit.set(*digest, target.digest.as_deref().unwrap_or_default())?;
                        }
                        None => edit.set(*tag, &tag_text(target))?,
                    }
                    let used: Vec<usize> = [Some(*repository), *registry, Some(*tag), *digest].into_iter().flatten().collect();
                    let first = used.iter().min().copied().unwrap_or(*repository);
                    let last = used.iter().max().copied().unwrap_or(*repository);
                    edit.hunks.push((first, last));
                }
            }
        }
        for (line, mut spans) in inline {
            spans.sort_by_key(|span| std::cmp::Reverse(span.0));
            let mut limit = usize::MAX;
            for (start, end, value) in spans {
                if end > limit {
                    bail!("{path} line {} holds overlapping image references", line + 1);
                }
                edit.splice(line, start, end, &value)?;
                limit = start;
            }
        }
        Ok(edit)
    }

    fn splice(&mut self, line: usize, start: usize, end: usize, value: &str) -> Result<()> {
        let path = self.path;
        let text = self.edited.get_mut(line).with_context(|| format!("{path} has no line {}", line + 1))?;
        if start > end || end > text.len() || !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            bail!("{path} line {} does not hold the located image", line + 1);
        }
        text.replace_range(start..end, value);
        Ok(())
    }

    fn set(&mut self, line: usize, value: &str) -> Result<()> {
        let path = self.path;
        let text = self.edited.get_mut(line).with_context(|| format!("{path} has no line {}", line + 1))?;
        let captures = KEY_VALUE.captures(text.as_str()).with_context(|| format!("{path} line {} holds no image key", line + 1))?;
        let span = captures.name("value").with_context(|| format!("{path} line {} holds no image value", line + 1))?;
        let quoted = captures.name("quote").is_some_and(|quote| !quote.as_str().is_empty());
        let value = if value.is_empty() && !quoted { "\"\"" } else { value };
        let updated = format!("{}{value}{}", &text[..span.start()], &text[span.end()..]);
        *text = updated;
        Ok(())
    }

    fn original(&self, first: usize, last: usize) -> &'a str {
        &self.text[self.lines[first].start..self.lines[last].start + self.lines[last].content.len()]
    }

    fn terminator(&self, index: usize) -> &'a str {
        let line = &self.lines[index];
        &self.text[line.start + line.content.len()..line.end]
    }

    fn rewritten(&self, first: usize, last: usize) -> String {
        let mut text = String::new();
        for index in first..=last {
            text.push_str(&self.edited[index]);
            if index < last {
                text.push_str(self.terminator(index));
            }
        }
        text
    }

    fn grouped(&self) -> Vec<Replacement> {
        let mut hunks = self.hunks.clone();
        hunks.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (first, last) in hunks {
            match merged.last_mut() {
                Some(previous) if first <= previous.1 => previous.1 = previous.1.max(last),
                _ => merged.push((first, last)),
            }
        }
        let mut found: Vec<Replacement> = Vec::new();
        for (first, last) in merged {
            let find = self.original(first, last);
            let replace = self.rewritten(first, last);
            if find == replace {
                continue;
            }
            match found.iter_mut().find(|existing| existing.find == find) {
                Some(existing) => existing.count += 1,
                None => found.push(Replacement { file: self.path.to_string(), find: find.to_string(), replace, count: 1 }),
            }
        }
        found
    }

    fn block(&self) -> Vec<Replacement> {
        let changed: Vec<usize> = (0..self.lines.len()).filter(|&index| self.edited[index] != self.lines[index].content).collect();
        let (Some(&first), Some(&last)) = (changed.first(), changed.last()) else {
            return Vec::new();
        };
        let (mut first, mut last) = (first, last);
        while self.text.matches(self.original(first, last)).count() > 1 && (first > 0 || last + 1 < self.lines.len()) {
            first = first.saturating_sub(1);
            last = (last + 1).min(self.lines.len() - 1);
        }
        vec![Replacement { file: self.path.to_string(), find: self.original(first, last).to_string(), replace: self.rewritten(first, last), count: 1 }]
    }

    fn replacements(&self) -> Result<Vec<Replacement>> {
        if self.lines.is_empty() {
            return Ok(Vec::new());
        }
        let mut expected = self.rewritten(0, self.lines.len() - 1);
        expected.push_str(self.terminator(self.lines.len() - 1));
        if expected == self.text {
            return Ok(Vec::new());
        }
        let grouped = self.grouped();
        if apply(self.text, &grouped).as_deref() == Some(expected.as_str()) {
            return Ok(grouped);
        }
        let block = self.block();
        if apply(self.text, &block).as_deref() == Some(expected.as_str()) {
            return Ok(block);
        }
        bail!("the image in {} cannot be changed with exact replacements", self.path)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::api::{FindingSpec, PatchingSpec, RemediationPolicySpec, RepositorySpec};
    use crate::tools::plan::tests::{report, scanned};
    use crate::tools::version::Jump;

    pub const OLD: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    pub const NEW: &str = "sha256:736df3c558c88ead5bcb132e7325855c58434ff3254a9dbc514a3501788a7a3c";
    pub const PREFIX: &str = "ghcr.io/gucio1200/patched";

    static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(cve-|ghsa-|\b(critical|high|medium|low|severity|vulnerabilit\w*|exploit\w*)\b|\d+\s+(serious|findings?|issues?|fix(es|able)?)\b)").unwrap()
    });

    pub fn assert_public(text: &str) {
        assert!(!PRIVATE.is_match(text), "pull request text leaks scan details: {text}");
    }

    pub fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, text)| (path.to_string(), text.to_string())).collect()
    }

    pub fn finding(name: &str, image: &str) -> Finding {
        let parsed = ImageRef::parse(image).unwrap();
        let spec = FindingSpec { source: "kubescape".into(), image: Some(engine::image_target(&parsed)), ..FindingSpec::default() };
        Finding::new(name, spec)
    }

    pub fn policy(patching: bool) -> RemediationPolicy {
        let spec = RemediationPolicySpec {
            repository: RepositorySpec { owner: "o".into(), name: "r".into(), credentials_secret: "s".into(), ..RepositorySpec::default() },
            patching: patching.then(|| PatchingSpec { registry_prefix: PREFIX.into(), workflow: "copa-patch.yaml".into(), ..PatchingSpec::default() }),
            ..RemediationPolicySpec::default()
        };
        RemediationPolicy::new("default", spec)
    }

    const APP_TEMPLATE: &str = "spec:\n  values:\n    controllers:\n      prowlarr:\n        containers:\n          app:\n            image:\n              repository: ghcr.io/home-operations/prowlarr\n              tag: 3.1.0.5799\n            env:\n              TZ: Europe/Warsaw\n";

    fn image(text: &str) -> ImageRef {
        ImageRef::parse(text).unwrap()
    }

    fn render(files: &Files, current: &ImageRef, target: &ImageRef) -> Result<(Vec<Replacement>, Files)> {
        let found = repo::locate(files, current);
        let replacements = replacements(files, &found, current, target)?;
        let mut changed = files.clone();
        for replacement in &replacements {
            let text = changed.get_mut(&replacement.file).unwrap();
            *text = apply(text, std::slice::from_ref(replacement)).expect("replacement applies exactly");
        }
        Ok((replacements, changed))
    }

    #[test]
    fn split_form_is_replaced_as_one_block() {
        let repo = files(&[("k8s/apps/downloads/prowlarr/app/helmrelease.yaml", APP_TEMPLATE)]);
        let current = image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}"));
        let target = image(&format!("ghcr.io/home-operations/prowlarr:3.2.0.5840@{NEW}"));
        let (replacements, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(
            replacements,
            vec![Replacement {
                file: "k8s/apps/downloads/prowlarr/app/helmrelease.yaml".into(),
                find: "              repository: ghcr.io/home-operations/prowlarr\n              tag: 3.1.0.5799".into(),
                replace: format!("              repository: ghcr.io/home-operations/prowlarr\n              tag: 3.2.0.5840@{NEW}"),
                count: 1,
            }]
        );
        assert_eq!(changed["k8s/apps/downloads/prowlarr/app/helmrelease.yaml"], APP_TEMPLATE.replace("tag: 3.1.0.5799", &format!("tag: 3.2.0.5840@{NEW}")));
    }

    #[test]
    fn inline_form_keeps_quotes_and_counts_repeats() {
        let text = format!(
            "containers:\n  - name: app\n    image: \"ghcr.io/x/app:1.0.0@{OLD}\"\n  - name: sidecar\n    image: \"ghcr.io/x/app:1.0.0@{OLD}\"\ninitContainers:\n  - image: 'ghcr.io/x/app:1.0.0@{OLD}' # pinned\n"
        );
        let repo = files(&[("k8s/x.yaml", &text)]);
        let current = image(&format!("ghcr.io/x/app:1.0.0@{OLD}"));
        let target = image(&format!("ghcr.io/x/app:1.1.0@{NEW}"));
        let (replacements, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(replacements.len(), 2);
        assert_eq!(replacements[0].find, format!("    image: \"ghcr.io/x/app:1.0.0@{OLD}\""));
        assert_eq!(replacements[0].replace, format!("    image: \"ghcr.io/x/app:1.1.0@{NEW}\""));
        assert_eq!(replacements[0].count, 2);
        assert_eq!(replacements[1].replace, format!("  - image: 'ghcr.io/x/app:1.1.0@{NEW}' # pinned"));
        assert_eq!(replacements[1].count, 1);
        assert_eq!(changed["k8s/x.yaml"], text.replace(&format!("1.0.0@{OLD}"), &format!("1.1.0@{NEW}")));
    }

    #[test]
    fn short_docker_names_stay_short() {
        let text = format!("image: python:3.15-alpine@{OLD}\nother: docker.io/library/python:3.15-alpine@{OLD}\n");
        let repo = files(&[("k8s/py.yaml", &text)]);
        let current = image(&format!("python:3.15-alpine@{OLD}"));
        let target = image(&format!("python:3.16-alpine@{NEW}"));
        let (_, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(changed["k8s/py.yaml"], format!("image: python:3.16-alpine@{NEW}\nother: docker.io/library/python:3.16-alpine@{NEW}\n"));
    }

    #[test]
    fn repeated_text_falls_back_to_a_unique_block() {
        let text = "a:\n  image: ghcr.io/x/app:1.0.0\nb:\n    image: ghcr.io/x/app:1.0.0\n";
        let repo = files(&[("k8s/y.yaml", text)]);
        let current = image(&format!("ghcr.io/x/app:1.0.0@{OLD}"));
        let target = image(&format!("ghcr.io/x/app:1.0.1@{NEW}"));
        let (replacements, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(replacements.len(), 1);
        assert_eq!(replacements[0].find, "  image: ghcr.io/x/app:1.0.0\nb:\n    image: ghcr.io/x/app:1.0.0");
        assert_eq!(changed["k8s/y.yaml"], text.replace("1.0.0", &format!("1.0.1@{NEW}")));
    }

    #[test]
    fn commented_copies_stay_untouched() {
        let text = format!("image: ghcr.io/x/app:1.0.0@{OLD}\n#image: ghcr.io/x/app:1.0.0@{OLD}\n");
        let repo = files(&[("k8s/z.yaml", &text)]);
        let current = image(&format!("ghcr.io/x/app:1.0.0@{OLD}"));
        let target = image(&format!("ghcr.io/x/app:1.0.1@{NEW}"));
        let (replacements, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(replacements.len(), 1);
        assert_eq!(changed["k8s/z.yaml"], format!("image: ghcr.io/x/app:1.0.1@{NEW}\n#image: ghcr.io/x/app:1.0.0@{OLD}\n"));
    }

    #[test]
    fn split_keys_with_registry_and_digest_lines() {
        let text = format!("image:\n  registry: quay.io\n  repository: cilium/operator-generic\n  tag: \"v1.20.5\"\n  digest: {OLD} # pinned\n  pullPolicy: IfNotPresent\n");
        let repo = files(&[("k8s/cilium/values.yaml", &text)]);
        let current = image(&format!("quay.io/cilium/operator-generic:v1.20.5@{OLD}"));
        let target = image(&format!("quay.io/cilium/operator-generic:v1.20.6@{NEW}"));
        let (replacements, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(replacements.len(), 1);
        assert!(replacements[0].find.starts_with("  registry: quay.io\n"));
        assert_eq!(
            changed["k8s/cilium/values.yaml"],
            format!("image:\n  registry: quay.io\n  repository: cilium/operator-generic\n  tag: \"v1.20.6\"\n  digest: {NEW} # pinned\n  pullPolicy: IfNotPresent\n")
        );
    }

    #[test]
    fn windows_line_endings_survive() {
        let text = "image:\r\n  repository: ghcr.io/x/app\r\n  tag: 1.0.0\r\n";
        let repo = files(&[("k8s/w.yaml", text)]);
        let current = image(&format!("ghcr.io/x/app:1.0.0@{OLD}"));
        let target = image(&format!("ghcr.io/x/app:1.1.0@{NEW}"));
        let (replacements, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(replacements[0].find, "  repository: ghcr.io/x/app\r\n  tag: 1.0.0");
        assert_eq!(changed["k8s/w.yaml"], format!("image:\r\n  repository: ghcr.io/x/app\r\n  tag: 1.1.0@{NEW}\r\n"));
    }

    #[test]
    fn nothing_to_change_is_an_error() {
        let text = format!("image: ghcr.io/x/app:1.0.0@{OLD}\n");
        let repo = files(&[("k8s/a.yaml", &text)]);
        let current = image(&format!("ghcr.io/x/app:1.0.0@{OLD}"));
        assert!(render(&repo, &current, &current).is_err());
    }

    #[test]
    fn running_images_follow_the_target() {
        let target = Target::image("ghcr.io/home-operations/prowlarr");
        let findings = vec![
            finding("b", &format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}")),
            finding("a", &format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}")),
            finding("c", &format!("ghcr.io/home-operations/sonarr:4.0.0@{OLD}")),
            finding("d", &format!("{PREFIX}/ghcr.io/home-operations/prowlarr:3.1.0.5799-patched@{NEW}")),
        ];
        let images = running_images(&target, &findings, None);
        assert_eq!(images, vec![image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}"))]);
        let with_patched = running_images(&target, &findings, Some(PREFIX));
        assert_eq!(
            with_patched,
            vec![
                image(&format!("{PREFIX}/ghcr.io/home-operations/prowlarr:3.1.0.5799-patched@{NEW}")),
                image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}")),
            ]
        );
        let workload = Target { image: None, ..target };
        assert!(running_images(&workload, &findings, Some(PREFIX)).is_empty());
    }

    #[test]
    fn pinned_current_maps_patched_images_to_upstream() {
        let text = format!("image: {PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}\n");
        let repo = files(&[("k8s/a.yaml", &text)]);
        let target = Target::image("ghcr.io/x/app");
        let findings = vec![finding("a", &format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}"))];
        let (current, occurrences) = pinned_current(&target, &findings, &repo, Some(PREFIX)).unwrap().unwrap();
        assert!(current.patched);
        assert_eq!(current.image.to_string(), format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}"));
        assert_eq!(current.upstream.to_string(), "ghcr.io/x/app:1.0.0");
        assert_eq!(occurrences.len(), 1);
        assert!(pinned_current(&target, &findings, &files(&[]), Some(PREFIX)).unwrap().is_none());
        assert!(pinned_current(&target, &findings, &repo, None).unwrap().is_none());
    }

    #[test]
    fn patched_images_move_back_to_upstream_in_every_form() {
        let text = format!("image: {PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}\nsidecar:\n  repository: {PREFIX}/ghcr.io/x/app\n  tag: 1.0.0-patched@{OLD}\n");
        let repo = files(&[("k8s/p.yaml", &text)]);
        let current = image(&format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}"));
        let target = image(&format!("ghcr.io/x/app:1.1.0@{NEW}"));
        let (_, changed) = render(&repo, &current, &target).unwrap();
        assert_eq!(changed["k8s/p.yaml"], format!("image: ghcr.io/x/app:1.1.0@{NEW}\nsidecar:\n  repository: ghcr.io/x/app\n  tag: 1.1.0@{NEW}\n"));
    }

    fn current() -> Current {
        Current::new(image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}")), None)
    }

    #[test]
    fn options_rank_fewest_findings_then_smallest_jump() {
        let baseline = report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)]);
        let candidates = vec![
            scanned("4.0.0.1", Jump::Major, report(&[])),
            scanned("3.1.0.5801", Jump::Patch, report(&[("C", "go-module", true)])),
            scanned("3.2.0.5840", Jump::Minor, report(&[])),
            scanned("3.1.0.5799", Jump::Rebuild, report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)])),
        ];
        let options = bump_options(&current(), plan::preferred(&baseline, candidates, false));
        let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
        assert_eq!(ids, vec!["bump:3.2.0.5840", "bump:4.0.0.1", "bump:3.1.0.5801"]);
        assert!(options.windows(2).all(|pair| pair[0].rank < pair[1].rank));
        assert!(options.iter().all(|option| option.action == ActionKind::ImageBump && !option.requires_analyst));
        assert_eq!(options[1].notes, vec!["major update"]);
        assert_eq!(options[2].notes, vec!["patch update"]);
        assert_eq!(options[0].base.as_ref().unwrap().to_string(), format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}"));
        assert_eq!(options[0].target.as_ref().unwrap().to_string(), "ghcr.io/home-operations/prowlarr:3.2.0.5840@sha256:3.2.0.5840");
        assert_eq!(options[2].scan.as_ref().map(|scan| scan.serious), Some(1));
    }

    #[test]
    fn option_ids_are_stable_across_runs() {
        let baseline = report(&[("A", "apk", true), ("B", "apk", true)]);
        let first = vec![scanned("3.1.0.5801", Jump::Patch, report(&[])), scanned("3.2.0.5840", Jump::Minor, report(&[]))];
        let mut second = first.clone();
        second.reverse();
        let ids = |list: Vec<Scanned>| -> Vec<(String, u32)> {
            bump_options(&current(), plan::preferred(&baseline, list, false)).into_iter().map(|option| (option.id, option.rank)).collect()
        };
        assert_eq!(ids(first.clone()), ids(second));
        assert_eq!(ids(first), vec![("bump:3.1.0.5801".to_string(), 1000), ("bump:3.2.0.5840".to_string(), 1001)]);
    }

    fn patched() -> Current {
        Current::new(image(&format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}")), Some(PREFIX))
    }

    #[test]
    fn patched_images_go_back_to_upstream_tags_at_or_after_their_base() {
        let baseline = report(&[("G", "go-module", false), ("H", "go-module", false)]);
        let candidates = vec![
            scanned("1.0.0", Jump::Rebuild, report(&[("G", "go-module", false), ("H", "go-module", false)])),
            scanned("1.0.1", Jump::Patch, report(&[("G", "go-module", false)])),
            scanned("1.1.0", Jump::Minor, report(&[("G", "go-module", false), ("A", "apk", true)])),
        ];
        let options = bump_options(&patched(), plan::preferred(&baseline, candidates, true));
        let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
        assert_eq!(ids, vec!["bump:1.0.1", "bump:1.0.0"]);
        assert_eq!(options[1].base.as_ref().unwrap().to_string(), format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}"));
        assert_eq!(options[1].target.as_ref().unwrap().to_string(), "ghcr.io/x/app:1.0.0@sha256:1.0.0");
        assert_eq!(options[1].notes, vec!["rebuild of the same tag", "returns from the patched image to upstream"]);
        assert!(options.iter().all(|option| option.rank < plan::rank(ActionKind::ImagePatch, 0)));
        let clean = bump_options(&patched(), plan::preferred(&report(&[]), vec![scanned("1.0.0", Jump::Rebuild, report(&[]))], true));
        assert_eq!(clean.len(), 1);
    }

    #[test]
    fn patched_images_say_upstream_has_caught_up() {
        let releases =
            vec![ReleaseNote { tag: "v1.1.0".into(), url: "https://github.com/x/app/releases/tag/v1.1.0".into(), ..ReleaseNote::default() }];
        let (title, body) = bump_text(&patched(), &image(&format!("ghcr.io/x/app:1.0.0@{NEW}")), &releases);
        assert_eq!(title, "Update app to 1.0.0");
        assert_eq!(body, "Issue:\n- app runs a patched build and upstream has caught up\n\nSolution:\n- Move ghcr.io/x/app back to the upstream image 1.0.0");
        let (title, body) = bump_text(&patched(), &image(&format!("ghcr.io/x/app:1.1.0@{NEW}")), &releases);
        assert_eq!(title, "Update app to 1.1.0");
        assert!(body.ends_with("back to the upstream image 1.1.0\n- Release notes: https://github.com/x/app/releases/tag/v1.1.0"));
        assert_public(&title);
        assert_public(&body);
    }

    #[test]
    fn release_notes_match_the_version_of_the_tag() {
        let note = |tag: &str| ReleaseNote { tag: tag.into(), url: format!("https://example.org/{tag}"), ..ReleaseNote::default() };
        let releases = vec![note("release-1.2"), note("v1.27.3"), note("app-2.0.0")];
        assert_eq!(release_notes(&releases, "1.27.3-alpine"), Some("https://example.org/v1.27.3"));
        assert_eq!(release_notes(&releases, "2.0.0"), Some("https://example.org/app-2.0.0"));
        assert_eq!(release_notes(&releases, "1.2"), Some("https://example.org/release-1.2"));
        assert_eq!(release_notes(&releases, "1.2.3"), None);
        assert_eq!(release_notes(&releases, "1.27.30"), None);
    }

    #[test]
    fn pull_request_text_is_short_and_public() {
        let base = image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5799@{OLD}"));
        let current = Current::new(base.clone(), Some(PREFIX));
        let target = image(&format!("ghcr.io/home-operations/prowlarr:3.2.0.5840@{NEW}"));
        let releases = vec![
            ReleaseNote { tag: "v3.2.0.5840".into(), url: "https://github.com/Prowlarr/Prowlarr/releases/tag/v3.2.0.5840".into(), ..ReleaseNote::default() },
            ReleaseNote { tag: "v3.1.0.5801".into(), url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc".into(), ..ReleaseNote::default() },
            ReleaseNote { tag: "v3.1.0.5799".into(), url: "https://github.com/Prowlarr/Prowlarr/releases/tag/v3.1.0.5799".into(), ..ReleaseNote::default() },
        ];
        let (title, body) = bump_text(&current, &target, &releases);
        assert_eq!(title, "Update prowlarr to 3.2.0.5840");
        assert_eq!(
            body,
            "Issue:\n- prowlarr 3.1.0.5799 has a newer upstream build with fixes\n\nSolution:\n- Move ghcr.io/home-operations/prowlarr from 3.1.0.5799 to 3.2.0.5840\n- Release notes: https://github.com/Prowlarr/Prowlarr/releases/tag/v3.2.0.5840"
        );
        assert_public(&title);
        assert_public(&body);
        let advisory = image(&format!("ghcr.io/home-operations/prowlarr:3.1.0.5801@{NEW}"));
        let (_, body) = bump_text(&current, &advisory, &releases);
        assert!(!body.contains("Release notes"));
        assert_public(&body);
        let (title, body) = bump_text(&current, &ImageRef { digest: Some(NEW.into()), ..base.clone() }, &releases);
        assert_eq!(title, "Rebuild prowlarr 3.1.0.5799");
        assert!(body.ends_with("from 3.1.0.5799 to 3.1.0.5799"));
    }

    #[test]
    fn disabled_actions_offer_nothing() {
        let mut policy = policy(false);
        assert!(!disabled(&policy, ActionKind::ImageBump));
        assert!(disabled(&policy, ActionKind::ImagePatch));
        policy.spec.actions.image_bump = Mode::Disabled;
        assert!(disabled(&policy, ActionKind::ImageBump));
        assert_eq!(patched_prefix(&self::policy(true)), Some(PREFIX));
        assert_eq!(patched_prefix(&policy), None);
    }
}
