use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::process::Command;

use crate::api::{Advisory, ScanSummary};

pub const SERIOUS: [&str; 2] = ["Critical", "High"];
const OS_PACKAGES: [&str; 5] = ["apk", "deb", "rpm", "alpm", "portage"];
const SEVERITY_ORDER: [&str; 5] = ["Critical", "High", "Medium", "Low", "Negligible"];
const SUMMARY_LENGTH: usize = 240;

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

#[derive(Clone)]
pub struct Scanner {
    pub binary: PathBuf,
    pub timeout: Duration,
}

impl Scanner {
    pub async fn scan(&self, reference: &str) -> Result<Report> {
        let mut command = Command::new(&self.binary);
        command.arg(format!("registry:{reference}")).args(["-o", "json", "--quiet"]).kill_on_drop(true);
        let output = tokio::time::timeout(self.timeout, command.output())
            .await
            .with_context(|| format!("grype timed out on {reference}"))?
            .with_context(|| format!("run grype on {reference}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("grype failed on {reference}: {}", stderr.chars().take(400).collect::<String>());
        }
        Report::from_json(&String::from_utf8_lossy(&output.stdout))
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
}
