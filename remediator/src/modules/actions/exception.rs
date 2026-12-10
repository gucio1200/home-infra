use std::collections::BTreeSet;

use anyhow::{Context as _, anyhow, bail};
use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use kube::api::{Api, ApiResource, DeleteParams, DynamicObject, GroupVersionKind, Patch, PatchParams};
use serde_json::{Value, json};

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Advisory, Decision, Evidence, Finding, FindingType, LABEL_REMEDIATION, MANAGER, RemediationOption};
use crate::context::Context;
use crate::tools::image::ImageRef;

const GROUP: &str = "kubescape.io";
const VERSION: &str = "v1beta1";
const KIND: &str = "ClusterSecurityException";
const PLURAL: &str = "clustersecurityexceptions";
const VEX_JUSTIFICATIONS: [&str; 5] = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
];
const NOT_LOADED: &str = "vulnerable_code_not_in_execute_path";

pub struct Exception;

#[async_trait]
impl ActionModule for Exception {
    fn kind(&self) -> ActionKind {
        ActionKind::Exception
    }

    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        let Some(image) = input.target.image.as_ref() else {
            return Ok(Vec::new());
        };
        if !eligible(input.findings, input.evidence) {
            return Ok(Vec::new());
        }
        Ok(vec![option(&image.name, &serious(input.evidence))])
    }

    async fn render(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        bail!("exceptions are applied in the cluster, not through a pull request")
    }

    fn in_cluster(&self) -> bool {
        true
    }

    async fn apply(&self, input: &Input<'_>, _option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<String> {
        let image = input.target.image.as_ref().ok_or_else(|| anyhow!("the remediation has no image target"))?;
        let decision = decision.ok_or_else(|| anyhow!("an exception needs an analyst decision"))?;
        let days = exception_days(decision, input.policy.spec.limits.exception_max_days)?;
        let expires = Utc::now() + Duration::days(i64::from(days));
        let object = exception_object(input.name, &image.name, &serious(input.evidence), decision, expires)?;
        let name = exception_name(input.name);
        let resource = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, KIND), PLURAL);
        let api: Api<DynamicObject> = Api::all_with(input.ctx.client.clone(), &resource);
        api.patch(&name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&object))
            .await
            .with_context(|| format!("applying {KIND} {name}"))?;
        Ok(format!("Exception until {} for {}", expires.format("%Y-%m-%d"), short_name(&image.name)))
    }
}

pub async fn withdraw(ctx: &Context, remediation: &str) -> anyhow::Result<()> {
    let name = exception_name(remediation);
    let resource = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, KIND), PLURAL);
    let api: Api<DynamicObject> = Api::all_with(ctx.client.clone(), &resource);
    match api.delete(&name, &DeleteParams::default()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.is_not_found() => Ok(()),
        Err(error) => Err(anyhow::Error::from(error).context(format!("deleting {KIND} {name}"))),
    }
}

fn option(image: &str, advisories: &[&Advisory]) -> RemediationOption {
    let packages: BTreeSet<&str> = advisories.iter().map(|advisory| advisory.package.as_str()).collect();
    RemediationOption {
        id: format!("exception:{image}"),
        action: ActionKind::Exception,
        requires_analyst: true,
        notes: vec![
            format!("{} serious advisories have no fix: {}", advisories.len(), advisory_ids(advisories)),
            format!("The runtime profile is complete and never loaded {}", packages.into_iter().collect::<Vec<_>>().join(", ")),
            format!("Applies a {KIND} in the cluster that expires and ends once a fix exists"),
        ],
        rank: 90,
        ..RemediationOption::default()
    }
}

fn advisory_ids(advisories: &[&Advisory]) -> String {
    advisories.iter().map(|advisory| advisory.id.as_str()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ")
}

fn serious(evidence: &Evidence) -> Vec<&Advisory> {
    evidence.advisories.iter().filter(|advisory| matches!(advisory.severity.to_ascii_lowercase().as_str(), "critical" | "high")).collect()
}

fn eligible(findings: &[Finding], evidence: &Evidence) -> bool {
    let serious = serious(evidence);
    !serious.is_empty()
        && serious.iter().all(|advisory| advisory.fixed_in.is_empty())
        && evidence.baseline.as_ref().is_none_or(|baseline| baseline.fixable == 0)
        && not_relevant(findings)
        && not_loaded(evidence, &serious)
}

fn not_relevant(findings: &[Finding]) -> bool {
    let vulnerabilities: Vec<&Finding> = findings.iter().filter(|finding| finding.spec.kind == FindingType::Vulnerability).collect();
    !vulnerabilities.is_empty()
        && vulnerabilities.iter().all(|finding| finding.spec.severities.relevant_critical == 0 && finding.spec.severities.relevant_high == 0)
}

fn not_loaded(evidence: &Evidence, serious: &[&Advisory]) -> bool {
    let Some(runtime) = evidence.runtime.as_ref().filter(|runtime| runtime.profile_complete) else {
        return false;
    };
    serious.iter().all(|advisory| !loaded(&advisory.package, &runtime.loaded_packages))
}

fn loaded(package: &str, libraries: &[String]) -> bool {
    let package = package.trim().to_ascii_lowercase();
    let stem = library_stem(&package);
    libraries.iter().map(|library| library.to_ascii_lowercase()).any(|library| {
        (!package.is_empty() && library.contains(&package)) || (stem.len() >= 3 && library_stem(&library) == stem)
    })
}

fn library_stem(name: &str) -> String {
    let file = name.rsplit('/').next().unwrap_or(name);
    let base = file.split(".so").next().unwrap_or(file);
    let base = base.strip_prefix("lib").unwrap_or(base);
    base.trim_end_matches(|character: char| character.is_ascii_digit() || matches!(character, '.' | '-' | '_')).to_string()
}

fn exception_days(decision: &Decision, max_days: u32) -> anyhow::Result<u32> {
    if max_days == 0 {
        bail!("exceptions are turned off because exceptionMaxDays is 0");
    }
    let days = decision.exception_days.unwrap_or(max_days).min(max_days);
    if days == 0 {
        bail!("the analyst asked for an exception of 0 days");
    }
    Ok(days)
}

fn exception_object(remediation: &str, image: &str, advisories: &[&Advisory], decision: &Decision, expires: DateTime<Utc>) -> anyhow::Result<Value> {
    let justification = decision
        .justification
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| anyhow!("the analyst gave no justification for the exception"))?;
    if advisories.is_empty() {
        bail!("no serious advisory without a fix is left to except");
    }
    let expires_at = expires.to_rfc3339_opts(SecondsFormat::Secs, true);
    let vulnerabilities: Vec<Value> = advisories
        .iter()
        .map(|advisory| advisory.id.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|id| {
            json!({
                "vulnerability": {"id": id},
                "status": "not_affected",
                "justification": vex_justification(justification),
                "impactStatement": justification,
                "expiredOnFix": true,
            })
        })
        .collect();
    Ok(json!({
        "apiVersion": format!("{GROUP}/{VERSION}"),
        "kind": KIND,
        "metadata": {
            "name": exception_name(remediation),
            "labels": {
                LABEL_REMEDIATION: remediation,
                "app.kubernetes.io/managed-by": MANAGER,
            },
        },
        "spec": {
            "author": MANAGER,
            "reason": justification,
            "expiresAt": expires_at,
            "match": {"images": [image_pattern(image)]},
            "vulnerabilities": vulnerabilities,
        },
    }))
}

fn vex_justification(text: &str) -> &'static str {
    let normalized = text.trim().to_ascii_lowercase().replace([' ', '-'], "_");
    VEX_JUSTIFICATIONS.into_iter().find(|known| *known == normalized).unwrap_or(NOT_LOADED)
}

fn exception_name(remediation: &str) -> String {
    format!("{MANAGER}-{remediation}")
}

fn image_pattern(image: &str) -> String {
    ImageRef::parse(image).map_or_else(|| image.to_string(), |reference| reference.name())
}

fn short_name(image: &str) -> String {
    ImageRef::parse(image).map_or_else(|| image.rsplit('/').next().unwrap_or(image).to_string(), |reference| reference.short())
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;
    use crate::api::{FindingSpec, RuntimeFacts, ScanSummary, Severities};

    const IMAGE: &str = "ghcr.io/home-operations/prowlarr";

    fn advisory(id: &str, severity: &str, package: &str, fixed: &[&str]) -> Advisory {
        Advisory {
            id: id.into(),
            severity: severity.into(),
            package: package.into(),
            fixed_in: fixed.iter().map(|version| version.to_string()).collect(),
            ..Advisory::default()
        }
    }

    fn evidence(advisories: Vec<Advisory>, loaded: &[&str]) -> Evidence {
        Evidence {
            advisories,
            baseline: Some(ScanSummary { serious: 2, fixable: 0, ..ScanSummary::default() }),
            runtime: Some(RuntimeFacts {
                profile_complete: true,
                loaded_packages: loaded.iter().map(|entry| entry.to_string()).collect(),
                ..RuntimeFacts::default()
            }),
            ..Evidence::default()
        }
    }

    fn finding(relevant_high: u32) -> Finding {
        Finding::new(
            "scan",
            FindingSpec {
                source: "kubescape".into(),
                kind: FindingType::Vulnerability,
                severities: Severities { high: 2, relevant_high, ..Severities::default() },
                ..FindingSpec::default()
            },
        )
    }

    fn decision(days: Option<u32>, justification: Option<&str>) -> Decision {
        Decision {
            option: format!("exception:{IMAGE}"),
            action: ActionKind::Exception,
            exception_days: days,
            justification: justification.map(str::to_string),
            rationale: "The vulnerable library is never loaded".into(),
            ..Decision::default()
        }
    }

    #[test]
    fn offered_only_without_fixes_and_without_loaded_packages() {
        let unfixed = vec![advisory("TEST-1", "Critical", "libfoo", &[]), advisory("TEST-2", "Medium", "libbar", &["1.2"])];
        assert!(eligible(&[finding(0)], &evidence(unfixed.clone(), &["libother.so.1"])));
        assert!(!eligible(&[finding(1)], &evidence(unfixed.clone(), &[])));
        assert!(!eligible(&[finding(0)], &evidence(unfixed.clone(), &["libfoo.so.2"])));
        assert!(!eligible(&[], &evidence(unfixed.clone(), &[])));
        let fixed = vec![advisory("TEST-1", "High", "libfoo", &["2.2"])];
        assert!(!eligible(&[finding(0)], &evidence(fixed, &[])));
        let mut incomplete = evidence(unfixed.clone(), &[]);
        incomplete.runtime = Some(RuntimeFacts::default());
        assert!(!eligible(&[finding(0)], &incomplete));
        let mut fixable = evidence(unfixed, &[]);
        fixable.baseline = Some(ScanSummary { fixable: 1, ..ScanSummary::default() });
        assert!(!eligible(&[finding(0)], &fixable));
        assert!(!eligible(&[finding(0)], &evidence(vec![advisory("TEST-3", "Low", "libbaz", &[])], &[])));
    }

    #[test]
    fn option_needs_an_analyst_and_has_a_stable_id() {
        let evidence = evidence(vec![advisory("TEST-1", "Critical", "libfoo", &[])], &[]);
        let option = option(IMAGE, &serious(&evidence));
        assert_eq!(option.id, format!("exception:{IMAGE}"));
        assert_eq!(option.action, ActionKind::Exception);
        assert!(option.requires_analyst);
        assert!(option.changes.is_empty());
        assert!(option.notes[0].contains("TEST-1"));
    }

    #[test]
    fn expiry_is_clamped_to_the_policy() {
        assert_eq!(exception_days(&decision(Some(90), Some("x")), 30).unwrap(), 30);
        assert_eq!(exception_days(&decision(Some(7), Some("x")), 30).unwrap(), 7);
        assert_eq!(exception_days(&decision(None, Some("x")), 30).unwrap(), 30);
        assert!(exception_days(&decision(Some(0), Some("x")), 30).is_err());
        assert!(exception_days(&decision(Some(7), Some("x")), 0).is_err());
    }

    #[test]
    fn builds_a_cluster_security_exception() {
        let advisories = [advisory("TEST-2", "High", "libfoo", &[]), advisory("TEST-1", "Critical", "libfoo", &[])];
        let advisories: Vec<&Advisory> = advisories.iter().collect();
        let expires = Utc.with_ymd_and_hms(2027, 1, 9, 12, 0, 0).unwrap();
        let object = exception_object("prowlarr-0a1b2c3d4e", IMAGE, &advisories, &decision(Some(30), Some("Vulnerable code not in execute path")), expires).unwrap();
        assert_eq!(object["apiVersion"], "kubescape.io/v1beta1");
        assert_eq!(object["kind"], "ClusterSecurityException");
        assert_eq!(object["metadata"]["name"], "remediator-prowlarr-0a1b2c3d4e");
        assert_eq!(object["metadata"]["labels"][LABEL_REMEDIATION], "prowlarr-0a1b2c3d4e");
        assert!(object["metadata"].get("ownerReferences").is_none());
        assert_eq!(object["spec"]["expiresAt"], "2027-01-09T12:00:00Z");
        assert_eq!(object["spec"]["match"]["images"], json!([IMAGE]));
        assert_eq!(object["spec"]["reason"], "Vulnerable code not in execute path");
        let entries = object["spec"]["vulnerabilities"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["vulnerability"]["id"], "TEST-1");
        assert_eq!(entries[0]["status"], "not_affected");
        assert_eq!(entries[0]["justification"], "vulnerable_code_not_in_execute_path");
        assert_eq!(entries[0]["expiredOnFix"], true);
    }

    #[test]
    fn exception_needs_a_justification_and_advisories() {
        let advisories = [advisory("TEST-1", "Critical", "libfoo", &[])];
        let advisories: Vec<&Advisory> = advisories.iter().collect();
        let expires = Utc.with_ymd_and_hms(2027, 1, 9, 0, 0, 0).unwrap();
        assert!(exception_object("x", IMAGE, &advisories, &decision(Some(7), None), expires).is_err());
        assert!(exception_object("x", IMAGE, &advisories, &decision(Some(7), Some("  ")), expires).is_err());
        assert!(exception_object("x", IMAGE, &[], &decision(Some(7), Some("not loaded")), expires).is_err());
    }

    #[test]
    fn justification_maps_to_vex_values() {
        assert_eq!(vex_justification("component_not_present"), "component_not_present");
        assert_eq!(vex_justification("Inline mitigations already exist"), "inline_mitigations_already_exist");
        assert_eq!(vex_justification("The package is never loaded"), NOT_LOADED);
    }

    #[test]
    fn images_match_by_repository() {
        assert_eq!(image_pattern("python"), "docker.io/library/python");
        assert_eq!(image_pattern(IMAGE), IMAGE);
        assert_eq!(short_name(IMAGE), "prowlarr");
    }

    #[test]
    fn loaded_libraries_match_their_packages() {
        let libraries = vec!["libssl.so.3".to_string(), "libsqlite3.so".to_string()];
        assert!(loaded("libssl3", &libraries));
        assert!(loaded("sqlite", &libraries));
        assert!(loaded("SQLite", &libraries));
        assert!(!loaded("libxml2", &libraries));
        assert!(!loaded("", &libraries));
    }
}
