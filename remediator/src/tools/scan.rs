use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use tokio::process::Command;

pub const SERIOUS: [&str; 2] = ["Critical", "High"];
const OS_PACKAGES: [&str; 5] = ["apk", "deb", "rpm", "alpm", "portage"];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub id: String,
    pub package: String,
    pub kind: String,
    pub severity: String,
    pub fixable: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub findings: BTreeSet<Finding>,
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
}

#[derive(Deserialize)]
struct Vulnerability {
    id: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    fix: Fix,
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

impl Report {
    pub fn from_json(text: &str) -> Result<Report> {
        let document: Document = serde_json::from_str(text).context("parse grype json")?;
        let findings = document
            .matches
            .into_iter()
            .map(|m| Finding {
                fixable: m.vulnerability.fix.state == "fixed" && !m.vulnerability.fix.versions.is_empty(),
                id: m.vulnerability.id,
                package: m.artifact.name,
                kind: m.artifact.kind,
                severity: m.vulnerability.severity,
            })
            .collect();
        Ok(Report { findings })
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
}
