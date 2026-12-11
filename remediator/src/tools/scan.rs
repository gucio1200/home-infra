use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::process::Command;

use crate::api::{Advisory, ScanSummary};

pub const SERIOUS: [&str; 2] = ["Critical", "High"];
const OS_PACKAGES: [&str; 5] = ["apk", "deb", "rpm", "alpm", "portage"];
const SEVERITY_ORDER: [&str; 5] = ["Critical", "High", "Medium", "Low", "Negligible"];
const SUMMARY_LENGTH: usize = 240;
const ERROR_LENGTH: usize = 600;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub id: String,
    pub package: String,
    pub kind: String,
    pub severity: String,
    pub fixable: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Detail {
    pub fixed_in: Vec<String>,
    pub kev: bool,
    pub epss: Option<f64>,
    pub risk: Option<f64>,
    pub description: String,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub findings: BTreeSet<Finding>,
    pub details: BTreeMap<(String, String), Detail>,
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    matches: Vec<Match>,
}

#[derive(Deserialize)]
struct Match {
    vulnerability: Vulnerability,
    artifact: Artifact,
    #[serde(default, rename = "relatedVulnerabilities")]
    related: Option<Vec<Related>>,
}

#[derive(Deserialize)]
struct Vulnerability {
    id: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    fix: Fix,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, rename = "knownExploited")]
    known_exploited: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    epss: Option<Vec<Epss>>,
    #[serde(default)]
    risk: Option<f64>,
}

#[derive(Deserialize)]
struct Related {
    #[serde(default)]
    description: Option<String>,
    #[serde(default, rename = "knownExploited")]
    known_exploited: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    epss: Option<Vec<Epss>>,
}

#[derive(Deserialize)]
struct Epss {
    #[serde(default)]
    epss: Option<f64>,
}

#[derive(Deserialize, Default)]
struct Fix {
    #[serde(default)]
    state: String,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct Artifact {
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
}

fn exploited(entries: &Option<Vec<serde_json::Value>>) -> bool {
    entries.as_ref().is_some_and(|entries| !entries.is_empty())
}

fn highest(scores: &Option<Vec<Epss>>) -> Option<f64> {
    scores.iter().flatten().filter_map(|score| score.epss).reduce(f64::max)
}

fn detail(found: &Match) -> Detail {
    let vulnerability = &found.vulnerability;
    let related = found.related.as_deref().unwrap_or_default();
    let descriptions = std::iter::once(&vulnerability.description).chain(related.iter().map(|item| &item.description));
    Detail {
        fixed_in: vulnerability.fix.versions.clone(),
        kev: exploited(&vulnerability.known_exploited) || related.iter().any(|item| exploited(&item.known_exploited)),
        epss: highest(&vulnerability.epss).or_else(|| related.iter().filter_map(|item| highest(&item.epss)).reduce(f64::max)),
        risk: vulnerability.risk,
        description: descriptions.flatten().map(|text| text.trim()).find(|text| !text.is_empty()).unwrap_or_default().to_string(),
    }
}

fn one_line(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= limit {
        return flat;
    }
    let mut short: String = flat.chars().take(limit.saturating_sub(1)).collect();
    short.push('…');
    short
}

fn severity_rank(severity: &str) -> usize {
    SEVERITY_ORDER.iter().position(|known| *known == severity).unwrap_or(SEVERITY_ORDER.len())
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

impl Report {
    pub fn from_json(text: &str) -> Result<Report> {
        let document: Document = serde_json::from_str(text).context("parse grype json")?;
        let mut report = Report::default();
        for found in document.matches {
            let detail = detail(&found);
            let vulnerability = found.vulnerability;
            report.details.entry((vulnerability.id.clone(), found.artifact.name.clone())).or_insert(detail);
            report.findings.insert(Finding {
                fixable: vulnerability.fix.state == "fixed" && !vulnerability.fix.versions.is_empty(),
                id: vulnerability.id,
                package: found.artifact.name,
                kind: found.artifact.kind,
                severity: vulnerability.severity,
            });
        }
        Ok(report)
    }

    pub fn serious(&self) -> BTreeSet<(String, String)> {
        self.findings
            .iter()
            .filter(|f| SERIOUS.contains(&f.severity.as_str()))
            .map(|f| (f.id.clone(), f.package.clone()))
            .collect()
    }

    pub fn serious_fixable(&self) -> usize {
        self.findings.iter().filter(|f| SERIOUS.contains(&f.severity.as_str()) && f.fixable).count()
    }

    pub fn serious_os_fixable(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| SERIOUS.contains(&f.severity.as_str()) && f.fixable && OS_PACKAGES.contains(&f.kind.as_str()))
            .count()
    }

    pub fn summary(&self) -> ScanSummary {
        let exploited: BTreeSet<&str> = self.details.iter().filter(|(_, detail)| detail.kev).map(|((id, _), _)| id.as_str()).collect();
        ScanSummary {
            serious: count(self.serious().len()),
            fixable: count(self.serious_fixable()),
            os_fixable: count(self.serious_os_fixable()),
            kev: count(exploited.len()),
            max_epss: self.details.values().filter_map(|detail| detail.epss).reduce(f64::max),
            max_risk: self.details.values().filter_map(|detail| detail.risk).reduce(f64::max),
        }
    }

    pub fn advisories(&self, limit: usize) -> Vec<Advisory> {
        let mut seen = BTreeSet::new();
        let mut ranked: Vec<(f64, usize, Advisory)> = Vec::new();
        for finding in &self.findings {
            let key = (finding.id.clone(), finding.package.clone());
            if !seen.insert(key.clone()) {
                continue;
            }
            let detail = self.details.get(&key).cloned().unwrap_or_default();
            let advisory = Advisory {
                id: finding.id.clone(),
                severity: finding.severity.clone(),
                package: finding.package.clone(),
                package_type: finding.kind.clone(),
                fixed_in: detail.fixed_in,
                kev: detail.kev,
                epss: detail.epss,
                summary: one_line(&detail.description, SUMMARY_LENGTH),
                workaround: None,
            };
            ranked.push((detail.risk.unwrap_or(0.0), severity_rank(&finding.severity), advisory));
        }
        ranked.sort_by(|a, b| {
            b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| (&a.2.id, &a.2.package).cmp(&(&b.2.id, &b.2.package)))
        });
        ranked.into_iter().take(limit).map(|(_, _, advisory)| advisory).collect()
    }
}

static SCANS: AtomicU64 = AtomicU64::new(0);
const DOWNLOAD_PREFIX: &str = "grype-db-download";
const DATABASE_FILE: &str = "vulnerability.db";

#[derive(Debug)]
pub struct Unavailable(pub String);

impl std::fmt::Display for Unavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Waiting for the vulnerability database: {}", self.0)
    }
}

impl std::error::Error for Unavailable {}

#[derive(Clone)]
pub struct Scanner {
    pub binary: PathBuf,
    pub timeout: Duration,
    pub scratch: PathBuf,
}

impl Scanner {
    pub async fn scan(&self, reference: &str) -> Result<Report> {
        let scratch = self.scratch.join(SCANS.fetch_add(1, Ordering::Relaxed).to_string());
        tokio::fs::create_dir_all(&scratch).await.with_context(|| format!("create {}", scratch.display()))?;
        let report = self.run(reference, &scratch).await;
        remove(&scratch).await;
        report
    }

    async fn run(&self, reference: &str, scratch: &Path) -> Result<Report> {
        let mut command = Command::new(&self.binary);
        command
            .arg(format!("registry:{reference}"))
            .args(["-o", "json"])
            .env("TMPDIR", scratch)
            .env("GRYPE_DB_AUTO_UPDATE", "false")
            .kill_on_drop(true);
        let output = tokio::time::timeout(self.timeout, command.output())
            .await
            .with_context(|| format!("grype timed out on {reference}"))?
            .with_context(|| format!("run grype on {reference}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("grype failed on {reference}: {}", one_line(&stderr, ERROR_LENGTH));
        }
        Report::from_json(&String::from_utf8_lossy(&output.stdout))
    }
}

#[derive(Clone)]
pub struct Database {
    pub binary: PathBuf,
    pub cache: Option<PathBuf>,
    pub timeout: Duration,
}

impl Database {
    pub async fn update(&self) -> Result<()> {
        let result = self.run().await;
        if result.is_err() {
            self.clean().await;
        }
        result
    }

    async fn run(&self) -> Result<()> {
        let mut command = Command::new(&self.binary);
        command.args(["db", "update"]).kill_on_drop(true);
        let output = tokio::time::timeout(self.timeout, command.output())
            .await
            .context("grype db update timed out")?
            .context("run grype db update")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("grype db update failed: {}", one_line(&stderr, ERROR_LENGTH));
        }
        Ok(())
    }

    pub async fn installed(&self) -> bool {
        let Some(cache) = &self.cache else {
            return true;
        };
        let Ok(mut entries) = tokio::fs::read_dir(cache).await else {
            return false;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            if tokio::fs::try_exists(entry.path().join(DATABASE_FILE)).await.unwrap_or(false) {
                return true;
            }
        }
        false
    }

    pub async fn clean(&self) {
        let Some(cache) = &self.cache else {
            return;
        };
        let Ok(mut entries) = tokio::fs::read_dir(cache).await else {
            return;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            if entry.file_name().to_string_lossy().starts_with(DOWNLOAD_PREFIX) {
                remove(&entry.path()).await;
            }
        }
    }
}

pub async fn remove(path: &Path) {
    if let Err(error) = tokio::fs::remove_dir_all(path).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %error, "could not remove scan files");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample(entries: &[(&str, &str, &str, &str, bool)]) -> String {
        let matches: Vec<String> = entries
            .iter()
            .map(|(id, package, kind, severity, fixed)| {
                let fix = if *fixed { r#"{"state":"fixed","versions":["9.9"]}"# } else { r#"{"state":"not-fixed","versions":[]}"# };
                format!(r#"{{"vulnerability":{{"id":"{id}","severity":"{severity}","fix":{fix}}},"artifact":{{"name":"{package}","version":"1","type":"{kind}"}}}}"#)
            })
            .collect();
        format!(r#"{{"matches":[{}],"distro":{{"name":"alpine"}}}}"#, matches.join(","))
    }

    const ENRICHED: &str = r#"{"matches":[
        {"vulnerability":{"id":"VULN-1","severity":"Critical","fix":{"state":"fixed","versions":["1.37.0-r32"]},
            "description":"Busybox   reads\nout of bounds","epss":[{"cve":"VULN-1","epss":0.00726,"percentile":0.55,"date":"2026-12-08"}],
            "risk":0.58,"knownExploited":[{"cve":"VULN-1","vendorProject":"BusyBox"}]},
         "artifact":{"name":"busybox","version":"1.37.0-r31","type":"apk"}},
        {"vulnerability":{"id":"VULN-1","severity":"Critical","fix":{"state":"fixed","versions":["1.37.0-r32"]},"risk":0.58},
         "artifact":{"name":"busybox","version":"1.37.0-r31","type":"apk"}},
        {"vulnerability":{"id":"ALIAS-1","severity":"Medium","fix":{"state":"fixed","versions":["1.0.1"]},"epss":[],"risk":60.375},
         "relatedVulnerabilities":[{"id":"VULN-2","description":"Starlette host header bypass","epss":[{"epss":0.74037}],"knownExploited":[{"cve":"VULN-2"}]}],
         "artifact":{"name":"starlette","version":"0.40.0","type":"python"}},
        {"vulnerability":{"id":"VULN-3","severity":"High","fix":{"state":"not-fixed","versions":[]},"epss":null,"risk":null},
         "artifact":{"name":"openssl","type":"apk"}},
        {"vulnerability":{"id":"VULN-4","severity":"High"},"artifact":{"name":"zlib"}}
    ]}"#;

    #[test]
    fn counts_serious_and_fixable() {
        let report = Report::from_json(&sample(&[
            ("CVE-1", "busybox", "apk", "Critical", true),
            ("CVE-1", "busybox-binsh", "apk", "Critical", true),
            ("CVE-2", "openssl", "apk", "High", false),
            ("GHSA-x", "golang.org/x/net", "go-module", "High", true),
            ("CVE-3", "zlib", "apk", "Medium", true),
        ]))
        .unwrap();
        assert_eq!(report.serious().len(), 4);
        assert_eq!(report.serious_fixable(), 3);
        assert_eq!(report.serious_os_fixable(), 2);
    }

    #[test]
    fn empty_document() {
        let report = Report::from_json(r#"{"matches":[]}"#).unwrap();
        assert!(report.serious().is_empty());
        assert!(Report::from_json("not json").is_err());
    }

    #[test]
    fn reads_exploitation_scores_and_descriptions() {
        let report = Report::from_json(ENRICHED).unwrap();
        let busybox = &report.details[&("VULN-1".to_string(), "busybox".to_string())];
        assert!(busybox.kev);
        assert_eq!(busybox.epss, Some(0.00726));
        assert_eq!(busybox.risk, Some(0.58));
        assert_eq!(busybox.fixed_in, vec!["1.37.0-r32"]);
        let starlette = &report.details[&("ALIAS-1".to_string(), "starlette".to_string())];
        assert!(starlette.kev);
        assert_eq!(starlette.epss, Some(0.74037));
        assert_eq!(starlette.description, "Starlette host header bypass");
        let zlib = &report.details[&("VULN-4".to_string(), "zlib".to_string())];
        assert_eq!(zlib, &Detail::default());
    }

    #[test]
    fn summarizes_the_report() {
        let summary = Report::from_json(ENRICHED).unwrap().summary();
        assert_eq!(summary.serious, 3);
        assert_eq!(summary.fixable, 1);
        assert_eq!(summary.os_fixable, 1);
        assert_eq!(summary.kev, 2);
        assert_eq!(summary.max_epss, Some(0.74037));
        assert_eq!(summary.max_risk, Some(60.375));
        let empty = Report::from_json(r#"{"matches":[]}"#).unwrap().summary();
        assert_eq!(empty, ScanSummary::default());
    }

    #[test]
    fn advisories_follow_risk_then_severity() {
        let report = Report::from_json(ENRICHED).unwrap();
        let advisories = report.advisories(25);
        let order: Vec<&str> = advisories.iter().map(|advisory| advisory.id.as_str()).collect();
        assert_eq!(order, vec!["ALIAS-1", "VULN-1", "VULN-3", "VULN-4"]);
        assert_eq!(advisories[0].package_type, "python");
        assert_eq!(advisories[0].summary, "Starlette host header bypass");
        assert_eq!(advisories[1].summary, "Busybox reads out of bounds");
        assert_eq!(advisories[1].fixed_in, vec!["1.37.0-r32"]);
        assert!(advisories[1].kev);
        assert_eq!(advisories[3].package_type, "");
        assert_eq!(report.advisories(2).len(), 2);
    }

    #[test]
    fn long_descriptions_are_shortened() {
        let long = "word ".repeat(200);
        let text = format!(r#"{{"matches":[{{"vulnerability":{{"id":"VULN-9","severity":"High","description":"{long}"}},"artifact":{{"name":"x","type":"deb"}}}}]}}"#);
        let advisories = Report::from_json(&text).unwrap().advisories(1);
        assert_eq!(advisories[0].summary.chars().count(), SUMMARY_LENGTH);
        assert!(advisories[0].summary.ends_with('…'));
    }

    fn tool(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("grype");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn used(root: &Path) -> PathBuf {
        PathBuf::from(std::fs::read_to_string(root.join("used")).unwrap().trim())
    }

    #[tokio::test]
    async fn scans_use_their_own_scratch_directory_and_skip_database_updates() {
        let root = tempfile::tempdir().unwrap();
        let binary = tool(
            root.path(),
            r#"[ "$GRYPE_DB_AUTO_UPDATE" = false ] || exit 3
touch "$TMPDIR/layer"
echo "$TMPDIR" > "$(dirname "$0")/used"
echo '{"matches":[]}'"#,
        );
        let scanner = Scanner { binary, timeout: Duration::from_secs(10), scratch: root.path().join("scans") };
        let report = scanner.scan("docker.io/library/alpine:3").await.unwrap();
        assert!(report.findings.is_empty());
        let scratch = used(root.path());
        assert!(scratch.starts_with(root.path().join("scans")));
        assert!(!scratch.exists());
    }

    #[tokio::test]
    async fn failed_scans_report_the_grype_error() {
        let root = tempfile::tempdir().unwrap();
        let binary = tool(
            root.path(),
            r#"for arg in "$@"; do [ "$arg" = --quiet ] && exit 3; done
printf '[0002] ERROR failed to catalog:\n  - oci-registry: UNAUTHORIZED: authentication required\n' >&2
exit 1"#,
        );
        let scanner = Scanner { binary, timeout: Duration::from_secs(10), scratch: root.path().join("scans") };
        let error = scanner.scan("ghcr.io/example/private:1").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "grype failed on ghcr.io/example/private:1: [0002] ERROR failed to catalog: - oci-registry: UNAUTHORIZED: authentication required"
        );
    }

    #[tokio::test]
    async fn killed_scans_leave_no_files_behind() {
        let root = tempfile::tempdir().unwrap();
        let binary = tool(root.path(), r#"touch "$TMPDIR/layer"; echo "$TMPDIR" > "$(dirname "$0")/used"; exec sleep 5"#);
        let scanner = Scanner { binary, timeout: Duration::from_secs(1), scratch: root.path().join("scans") };
        let error = scanner.scan("docker.io/library/alpine:3").await.unwrap_err();
        assert!(error.chain().any(|cause| cause.is::<tokio::time::error::Elapsed>()));
        assert!(!used(root.path()).exists());
    }

    #[tokio::test]
    async fn failed_database_updates_remove_partial_downloads() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        std::fs::create_dir_all(cache.join("6")).unwrap();
        std::fs::create_dir_all(cache.join("grype-db-download123")).unwrap();
        let binary = tool(
            root.path(),
            r#"[ "$1 $2" = "db update" ] || exit 3
mkdir "$(dirname "$0")/cache/grype-db-download456"
echo "network down" >&2
exit 1"#,
        );
        let database = Database { binary, cache: Some(cache.clone()), timeout: Duration::from_secs(10) };
        let error = database.update().await.unwrap_err();
        assert_eq!(error.to_string(), "grype db update failed: network down");
        assert!(!database.installed().await);
        std::fs::write(cache.join("6").join(DATABASE_FILE), b"").unwrap();
        assert!(database.installed().await);
        assert!(Database { cache: None, ..database.clone() }.installed().await);
        let left: Vec<String> = std::fs::read_dir(&cache).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(left, vec!["6".to_string()]);
    }
}
