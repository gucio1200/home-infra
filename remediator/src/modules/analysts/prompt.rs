use std::collections::BTreeSet;
use std::sync::LazyLock;

use anyhow::{Context as _, bail, ensure};
use regex::Regex;
use serde_json::{Value, json};

use super::Request;
use crate::api::{ActionKind, Advisory, Decision, Evidence, Location, RemediationOption, RemediationPolicy, Research, Risk, RuntimeFacts, ValueChange};
use crate::tools::sanitize;

pub const PROMPT_LIMIT: usize = 24_000;
pub const MAX_CHANGES: usize = 10;
pub const MAX_VALUE: usize = 500;
const SUMMARY_LIMIT: usize = 200;
const NAME_LIMIT: usize = 80;
const HARDENING_KEYS: [&str; 11] = [
    "securityContext",
    "allowPrivilegeEscalation",
    "readOnlyRootFilesystem",
    "runAsNonRoot",
    "runAsUser",
    "runAsGroup",
    "capabilities",
    "seccompProfile",
    "automountServiceAccountToken",
    "privileged",
    "persistence",
];

static KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+|\[[0-9]+\]|\[[A-Za-z0-9_-]+=[^\[\]]+\])*(?:\[\+\])?$").unwrap()
});
static SELECTOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[[^\[\]]*\]").unwrap());

struct Budget {
    advisories: usize,
    releases: usize,
    excerpt: usize,
    items: usize,
    text: usize,
}

const BUDGETS: [Budget; 4] = [
    Budget { advisories: 25, releases: 6, excerpt: 3000, items: 40, text: 500 },
    Budget { advisories: 15, releases: 4, excerpt: 1500, items: 20, text: 300 },
    Budget { advisories: 8, releases: 3, excerpt: 600, items: 10, text: 200 },
    Budget { advisories: 4, releases: 1, excerpt: 250, items: 5, text: 120 },
];

pub fn request(research: &Research, policy: &RemediationPolicy) -> Request {
    let options = options(research);
    Request { system: system(policy), prompt: prompt(research, &options), schema: schema(&options) }
}

pub fn options(research: &Research) -> Vec<&RemediationOption> {
    let mut options: Vec<&RemediationOption> = research
        .status
        .iter()
        .flat_map(|status| &status.options)
        .filter(|option| !research.spec.rejected.contains(&option.id))
        .collect();
    options.sort_by_key(|option| option.rank);
    options
}

pub fn validate(mut decision: Decision, research: &Research, policy: &RemediationPolicy) -> anyhow::Result<Decision> {
    let options = options(research);
    let Some(option) = options.iter().find(|option| option.id == decision.option) else {
        bail!("the answer chose {}, which is not one of the options", clip(&decision.option, NAME_LIMIT));
    };
    ensure!(
        decision.action == option.action,
        "the answer gives action {:?} for option {}, which is {:?}",
        decision.action,
        option.id,
        option.action
    );
    check_changes(&decision, option, research)?;
    let limit = policy.spec.limits.exception_max_days;
    if let Some(days) = decision.exception_days {
        ensure!(days <= limit, "the answer asks for an exception of {days} days, the policy allows at most {limit}");
    }
    decision.summary = clip(&decision.summary.split_whitespace().collect::<Vec<_>>().join(" "), SUMMARY_LIMIT);
    Ok(decision)
}

fn check_changes(decision: &Decision, option: &RemediationOption, research: &Research) -> anyhow::Result<()> {
    if decision.changes.is_empty() {
        return Ok(());
    }
    ensure!(option.requires_analyst, "option {} takes no changes from the analyst", option.id);
    ensure!(decision.changes.len() <= MAX_CHANGES, "the answer proposes {} changes, at most {MAX_CHANGES} are allowed", decision.changes.len());
    let files: BTreeSet<&str> = research.status.iter().flat_map(|status| &status.locations).map(|location| location.path.as_str()).collect();
    for change in &decision.changes {
        let key = clip(&change.key, NAME_LIMIT);
        ensure!(files.contains(change.file.as_str()), "the change of {key} edits {}, which is not a location of the target", clip(&change.file, NAME_LIMIT));
        ensure!(KEY.is_match(&change.key), "{key} is not a valid YAML path");
        ensure!(change.value.chars().count() <= MAX_VALUE, "the value for {key} is longer than {MAX_VALUE} characters");
        if option.changes.is_empty() {
            ensure!(hardening_key(&change.key), "{key} is not a security context or persistence setting");
        } else {
            ensure!(offered(change, option), "{key} in {} is not one of the changes option {} offers", clip(&change.file, NAME_LIMIT), option.id);
        }
        let found = sanitize::public_text(&change.value);
        ensure!(found.is_empty(), "the value for {key} is not safe to publish: it has {}", found.join(", "));
    }
    Ok(())
}

fn offered(change: &ValueChange, option: &RemediationOption) -> bool {
    option.changes.iter().any(|own| own.file == change.file && own.document == change.document && own.key == change.key)
}

fn hardening_key(key: &str) -> bool {
    let plain = SELECTOR.replace_all(key, "");
    let names: Vec<&str> = plain.split('.').collect();
    let below_persistence = names.iter().position(|name| *name == "persistence").is_some_and(|at| names.len() > at + 2);
    let leaf = match names.as_slice() {
        [.., parent, last] => (Some(*parent), *last),
        [last] => (None, *last),
        [] => return false,
    };
    below_persistence
        || match leaf {
            (_, last) if HARDENING_KEYS.contains(&last) => true,
            (Some("capabilities"), "drop" | "add") => true,
            (Some("seccompProfile"), "type") => true,
            _ => false,
        }
}

pub fn parse(text: &str) -> anyhow::Result<Decision> {
    let text = text.trim();
    ensure!(!text.is_empty(), "the analyst returned an empty answer");
    if let Ok(decision) = serde_json::from_str(text) {
        return Ok(decision);
    }
    let object = json_object(unfence(text)).context("the analyst answer holds no JSON object")?;
    serde_json::from_str(object).context("the analyst answer is not a valid decision")
}

pub fn unfence(text: &str) -> &str {
    let text = text.trim();
    let Some(start) = text.find("```") else {
        return text;
    };
    let rest = &text[start + 3..];
    let line_end = rest.find('\n').unwrap_or(rest.len());
    let language = rest[..line_end].trim().chars().all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_');
    let body = if language { &rest[line_end..] } else { rest };
    body.rfind("```").map_or(body, |end| &body[..end]).trim()
}

fn json_object(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    (start < end).then(|| &text[start..=end])
}

pub fn clip(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut clipped: String = text.chars().take(limit.saturating_sub(3)).collect();
    clipped.push_str("...");
    clipped
}

fn system(policy: &RemediationPolicy) -> String {
    let days = policy.spec.limits.exception_max_days;
    [
        "You are a platform security engineer for a GitOps homelab. Workloads run on Kubernetes and are deployed from a Git repository, so every change becomes a pull request.".to_string(),
        "The user message is JSON: the target image or workload, the remediation options the research found, ordered by the research ranking with the best first, the repository locations of the target and the evidence.".to_string(),
        "Choose the option to apply now. Rules:".to_string(),
        "- Choose exactly one option id from the options list and copy that option's action.".to_string(),
        "- Never invent versions, image tags, keys or files; use only what the input shows.".to_string(),
        "- Prefer the smallest change that removes the most serious findings.".to_string(),
        "- Weigh release notes and breaking changes, runtime facts, exposure and statefulness.".to_string(),
        "- Choose Wait when the fix is not released yet or the change is too risky now.".to_string(),
        format!("- Choose Exception only when no fix exists and runtime evidence shows the vulnerable packages are not loaded; then set exceptionDays to at most {days} and write a justification."),
        format!("- Only an option with requiresAnalyst takes changes: propose concrete changes limited to that option's files, which must be location paths, at most {MAX_CHANGES} of them. key is a dot path such as spec.values.securityContext.runAsNonRoot, with [N] for a list item by position, [name=x] for the list item named x and a trailing [+] to append to a list. value is the new YAML value as text, at most {MAX_VALUE} characters. document is null unless the option's own changes name one. Every other option gets an empty changes list."),
        "- When the chosen option lists its own changes, use only their file, document and key; you may choose other values. Otherwise change only securityContext settings (allowPrivilegeEscalation, readOnlyRootFilesystem, runAsNonRoot, runAsUser, runAsGroup, privileged, capabilities.drop, capabilities.add, seccompProfile.type), automountServiceAccountToken and persistence entries.".to_string(),
        "- risk is how likely the change is to break the workload: Low, Medium or High.".to_string(),
        "- breakingChanges lists the breaking changes from the release notes that affect this target.".to_string(),
        "- summary is one short English sentence for a status column.".to_string(),
        "- upgradeNotes are short operator notes.".to_string(),
        "- rationale explains the choice in a few sentences; evidence lists the facts it relies on.".to_string(),
        "- summary, upgradeNotes, breakingChanges and every change value can appear in a public pull request: never put the words vulnerability, vulnerable or exploit, advisory ids, counts of findings, IP addresses or internal hostnames in them.".to_string(),
        "- exceptionDays and justification are null unless the action is Exception.".to_string(),
        "- Answer with a single JSON object that matches the schema and nothing else.".to_string(),
    ]
    .join("\n")
}

fn schema(options: &[&RemediationOption]) -> Value {
    let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
    let change = strict(json!({
        "file": {"type": "string"},
        "document": {"type": ["string", "null"]},
        "key": {"type": "string"},
        "value": {"type": "string"},
        "reason": {"type": "string"},
    }));
    strict(json!({
        "option": {"type": "string", "enum": ids},
        "action": {"type": "string", "enum": variants::<ActionKind>()},
        "risk": {"type": "string", "enum": variants::<Risk>()},
        "breakingChanges": strings(),
        "changes": {"type": "array", "items": change},
        "exceptionDays": {"type": ["integer", "null"]},
        "justification": {"type": ["string", "null"]},
        "rationale": {"type": "string"},
        "summary": {"type": "string"},
        "upgradeNotes": strings(),
        "evidence": strings(),
    }))
}

fn strict(properties: Value) -> Value {
    let required: Vec<String> = properties.as_object().map(|map| map.keys().cloned().collect()).unwrap_or_default();
    json!({"type": "object", "properties": properties, "required": required, "additionalProperties": false})
}

fn strings() -> Value {
    json!({"type": "array", "items": {"type": "string"}})
}

fn variants<T: schemars::JsonSchema>() -> Vec<Value> {
    schemars::schema_for!(T).get("enum").and_then(Value::as_array).cloned().unwrap_or_default()
}

fn prompt(research: &Research, options: &[&RemediationOption]) -> String {
    let mut text = String::new();
    for budget in &BUDGETS {
        text = facts(research, options, budget).to_string();
        if text.chars().count() <= PROMPT_LIMIT {
            break;
        }
    }
    text
}

fn facts(research: &Research, options: &[&RemediationOption], budget: &Budget) -> Value {
    let status = research.status.as_ref();
    let locations = status.map(|status| status.locations.as_slice()).unwrap_or_default();
    compact(json!({
        "target": research.spec.target,
        "options": options.iter().map(|option| option_facts(option, budget)).collect::<Vec<_>>(),
        "locations": locations.iter().take(budget.items).map(location_facts).collect::<Vec<_>>(),
        "evidence": status.map(|status| evidence_facts(&status.evidence, budget)),
    }))
}

fn option_facts(option: &RemediationOption, budget: &Budget) -> Value {
    json!({
        "id": option.id,
        "action": option.action,
        "requiresAnalyst": option.requires_analyst,
        "target": option.target.as_ref().map(ToString::to_string),
        "base": option.base.as_ref().map(ToString::to_string),
        "chartVersion": option.chart_version,
        "scan": option.scan,
        "notes": texts(&option.notes, budget),
        "changes": option.changes.iter().take(budget.items).map(|change| json!({
            "file": change.file,
            "document": change.document,
            "key": change.key,
            "value": clip(&change.value, budget.text),
            "reason": clip(&change.reason, budget.text),
        })).collect::<Vec<_>>(),
    })
}

fn location_facts(location: &Location) -> Value {
    json!({
        "path": location.path,
        "form": location.form,
        "platform": location.platform,
        "owner": location.owner.as_ref().map(|owner| format!("{}/{}", owner.kind, owner.name)),
        "valuesPath": location.values_path,
        "chart": location.chart.as_ref().map(|chart| format!("{} {}", chart.name, chart.version)),
    })
}

fn evidence_facts(evidence: &Evidence, budget: &Budget) -> Value {
    let advisories = top(&evidence.advisories, budget.advisories);
    let omitted = evidence.advisories.len() - advisories.len();
    json!({
        "baseline": evidence.baseline,
        "advisories": advisories.iter().map(|advisory| advisory_facts(advisory, budget)).collect::<Vec<_>>(),
        "omittedAdvisories": (omitted > 0).then_some(omitted),
        "releases": evidence.releases.iter().take(budget.releases).map(|release| json!({
            "tag": release.tag,
            "publishedAt": release.published_at,
            "excerpt": clip(&release.excerpt, budget.excerpt),
        })).collect::<Vec<_>>(),
        "upstreamIssues": evidence.upstream_issues.iter().take(budget.items).map(|issue| json!({
            "title": clip(&issue.title, budget.text),
            "state": issue.state,
            "url": issue.url,
        })).collect::<Vec<_>>(),
        "runtime": evidence.runtime.as_ref().map(|runtime| runtime_facts(runtime, &evidence.advisories, budget)),
        "exposure": texts(&evidence.exposure, budget),
        "workload": evidence.workload,
        "sourceRepository": evidence.source_repository,
    })
}

fn advisory_facts(advisory: &Advisory, budget: &Budget) -> Value {
    json!({
        "id": advisory.id,
        "severity": advisory.severity,
        "package": advisory.package,
        "packageType": advisory.package_type,
        "fixedIn": texts(&advisory.fixed_in, budget),
        "kev": advisory.kev.then_some(true),
        "epss": advisory.epss,
        "summary": clip(&advisory.summary, budget.text),
        "workaround": advisory.workaround.as_deref().map(|workaround| clip(workaround, budget.text)),
    })
}

fn runtime_facts(runtime: &RuntimeFacts, advisories: &[Advisory], budget: &Budget) -> Value {
    json!({
        "profileComplete": runtime.profile_complete,
        "loadedPackages": texts(&vulnerable_first(&runtime.loaded_packages, advisories), budget),
        "capabilities": texts(&runtime.capabilities, budget),
        "execs": texts(&runtime.execs, budget),
        "writes": texts(&runtime.writes, budget),
        "ingress": texts(&runtime.ingress, budget),
        "egress": texts(&runtime.egress, budget),
    })
}

fn top(advisories: &[Advisory], count: usize) -> Vec<&Advisory> {
    let mut sorted: Vec<&Advisory> = advisories.iter().collect();
    sorted.sort_by(|left, right| {
        right
            .kev
            .cmp(&left.kev)
            .then_with(|| severity(&right.severity).cmp(&severity(&left.severity)))
            .then_with(|| right.epss.unwrap_or(0.0).total_cmp(&left.epss.unwrap_or(0.0)))
    });
    sorted.truncate(count);
    sorted
}

fn severity(text: &str) -> u8 {
    match text.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn vulnerable_first<'a>(packages: &'a [String], advisories: &[Advisory]) -> Vec<&'a String> {
    let names: Vec<String> = advisories.iter().map(|advisory| advisory.package.to_ascii_lowercase()).filter(|name| !name.is_empty()).collect();
    let (mut vulnerable, others): (Vec<&String>, Vec<&String>) = packages.iter().partition(|package| {
        let package = package.to_ascii_lowercase();
        names.iter().any(|name| package.contains(name.as_str()))
    });
    vulnerable.extend(others);
    vulnerable
}

fn texts<S: AsRef<str>>(items: &[S], budget: &Budget) -> Vec<String> {
    let mut texts: Vec<String> = items.iter().take(budget.items).map(|item| clip(item.as_ref(), budget.text)).collect();
    if items.len() > budget.items {
        texts.push(format!("and {} more", items.len() - budget.items));
    }
    texts
}

fn compact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(map.into_iter().map(|(key, value)| (key, compact(value))).filter(|(_, value)| !blank(value)).collect()),
        Value::Array(items) => Value::Array(items.into_iter().map(compact).collect()),
        other => other,
    }
}

fn blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{
        ImageTarget, LocationForm, ReleaseNote, RemediationPolicySpec, ResearchSpec, ResearchStatus, ScanSummary, StepPhase, Target, ValueChange,
    };

    const VALUES: &str = "k8s/apps/media/prowlarr/app/helmrelease.yaml";

    fn option(id: &str, action: ActionKind, requires_analyst: bool, rank: u32) -> RemediationOption {
        RemediationOption { id: id.into(), action, requires_analyst, rank, ..RemediationOption::default() }
    }

    fn research(options: Vec<RemediationOption>) -> Research {
        let spec = ResearchSpec {
            remediation: "prowlarr-0a1b2c3d4e".into(),
            target: Target::image("ghcr.io/home-operations/prowlarr"),
            seed: "seed".into(),
            rejected: vec!["bump-1.1.0".into()],
            ..ResearchSpec::default()
        };
        let mut research = Research::new("prowlarr-0a1b2c3d4e", spec);
        research.status = Some(ResearchStatus {
            phase: StepPhase::Completed,
            locations: vec![Location { platform: "flux".into(), form: LocationForm::HelmValues, path: VALUES.into(), ..Location::default() }],
            options,
            ..ResearchStatus::default()
        });
        research
    }

    fn standard() -> Research {
        let mut bump = option("bump-1.2.3", ActionKind::ImageBump, false, 0);
        bump.target = Some(ImageTarget { name: "ghcr.io/home-operations/prowlarr".into(), tag: Some("1.2.3".into()), digest: None });
        bump.notes = vec!["Minor update".into()];
        bump.scan = Some(ScanSummary { serious: 0, ..ScanSummary::default() });
        research(vec![
            option("wait", ActionKind::Wait, false, u32::MAX),
            option("hardening", ActionKind::Hardening, true, 2),
            option("bump-1.1.0", ActionKind::ImageBump, false, 1),
            bump,
            option("exception", ActionKind::Exception, false, 3),
        ])
    }

    fn policy() -> RemediationPolicy {
        RemediationPolicy::new("default", RemediationPolicySpec::default())
    }

    fn decision(option: &str, action: ActionKind) -> Decision {
        Decision { option: option.into(), action, rationale: "Smallest fix".into(), summary: "Bump to 1.2.3".into(), ..Decision::default() }
    }

    fn change(key: &str) -> ValueChange {
        ValueChange { file: VALUES.into(), key: key.into(), value: "true".into(), ..ValueChange::default() }
    }

    fn objects(value: &Value, found: &mut Vec<Value>) {
        match value {
            Value::Object(map) => {
                if map.contains_key("properties") {
                    found.push(value.clone());
                }
                map.values().for_each(|child| objects(child, found));
            }
            Value::Array(items) => items.iter().for_each(|child| objects(child, found)),
            _ => {}
        }
    }

    fn keys(value: &Value) -> BTreeSet<String> {
        value.as_object().map(|map| map.keys().cloned().collect()).unwrap_or_default()
    }

    #[test]
    fn schema_is_strict() {
        let request = request(&standard(), &policy());
        let mut found = Vec::new();
        objects(&request.schema, &mut found);
        assert_eq!(found.len(), 2);
        for object in &found {
            assert_eq!(object["type"], "object");
            assert_eq!(object["additionalProperties"], false);
            let required: BTreeSet<String> = object["required"].as_array().unwrap().iter().map(|key| key.as_str().unwrap().to_string()).collect();
            assert_eq!(required, keys(&object["properties"]));
        }
        let properties = &request.schema["properties"];
        assert_eq!(properties["option"]["enum"], json!(["bump-1.2.3", "hardening", "exception", "wait"]));
        assert_eq!(properties["risk"]["enum"], json!(["Low", "Medium", "High"]));
        assert_eq!(properties["exceptionDays"]["type"], json!(["integer", "null"]));
        assert_eq!(properties["justification"]["type"], json!(["string", "null"]));
        assert_eq!(properties["changes"]["items"]["properties"]["document"]["type"], json!(["string", "null"]));
        let actions = properties["action"]["enum"].as_array().unwrap();
        assert_eq!(actions.len(), 9);
        for action in actions {
            serde_json::from_value::<ActionKind>(action.clone()).unwrap();
        }
        assert!(actions.contains(&json!("ValuesImageOverride")));
    }

    #[test]
    fn schema_matches_the_decision_fields() {
        let schema = request(&standard(), &policy()).schema;
        let full = Decision {
            changes: vec![ValueChange { document: Some("HelmRelease/prowlarr".into()), reason: "drop root".into(), ..change("a.b") }],
            exception_days: Some(7),
            justification: Some("not loaded".into()),
            ..decision("hardening", ActionKind::Hardening)
        };
        let value = serde_json::to_value(&full).unwrap();
        assert_eq!(keys(&value), keys(&schema["properties"]));
        assert_eq!(keys(&value["changes"][0]), keys(&schema["properties"]["changes"]["items"]["properties"]));
        let answer = json!({
            "option": "wait", "action": "Wait", "risk": "Low", "breakingChanges": [], "changes": [],
            "exceptionDays": null, "justification": null, "rationale": "No fix yet", "summary": "Waiting for a fix",
            "upgradeNotes": [], "evidence": ["no fixed version"],
        });
        let parsed: Decision = serde_json::from_value(answer).unwrap();
        assert_eq!(parsed.action, ActionKind::Wait);
        assert_eq!(parsed.exception_days, None);
    }

    #[test]
    fn prompt_lists_ranked_options_and_evidence() {
        let mut research = standard();
        let status = research.status.as_mut().unwrap();
        status.evidence.advisories = vec![
            Advisory { id: "A-1".into(), severity: "Medium".into(), package: "zlib".into(), ..Advisory::default() },
            Advisory { id: "A-2".into(), severity: "Critical".into(), package: "openssl".into(), ..Advisory::default() },
            Advisory { id: "A-3".into(), severity: "Low".into(), package: "curl".into(), kev: true, ..Advisory::default() },
        ];
        status.evidence.releases = vec![ReleaseNote { tag: "1.2.3".into(), excerpt: "Fixes a crash".into(), ..ReleaseNote::default() }];
        let request = request(&research, &policy());
        let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
        let ids: Vec<&str> = prompt["options"].as_array().unwrap().iter().map(|option| option["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["bump-1.2.3", "hardening", "exception", "wait"]);
        assert_eq!(prompt["options"][0]["target"], "ghcr.io/home-operations/prowlarr:1.2.3");
        assert_eq!(prompt["options"][1]["requiresAnalyst"], true);
        assert_eq!(prompt["locations"][0]["path"], VALUES);
        assert_eq!(prompt["target"]["image"]["name"], "ghcr.io/home-operations/prowlarr");
        let advisories: Vec<&str> = prompt["evidence"]["advisories"].as_array().unwrap().iter().map(|advisory| advisory["id"].as_str().unwrap()).collect();
        assert_eq!(advisories, ["A-3", "A-2", "A-1"]);
        assert_eq!(prompt["evidence"]["releases"][0]["excerpt"], "Fixes a crash");
        assert!(prompt["options"][0].get("changes").is_none());
        assert!(request.system.contains("at most 30"));
        assert!(request.system.contains("platform security engineer"));
        assert!(request.system.contains("every change value can appear in a public pull request: never put the words vulnerability, vulnerable or exploit"));
    }

    #[test]
    fn prompt_is_capped() {
        let mut research = standard();
        let status = research.status.as_mut().unwrap();
        status.evidence.advisories = (0..300)
            .map(|index| Advisory {
                id: format!("A-{index}"),
                severity: "High".into(),
                package: format!("package-{index}"),
                fixed_in: vec!["1.0.0".into(); 20],
                summary: "x".repeat(2000),
                workaround: Some("y".repeat(2000)),
                ..Advisory::default()
            })
            .collect();
        status.evidence.releases = (0..30).map(|index| ReleaseNote { tag: format!("1.{index}.0"), excerpt: "z".repeat(20_000), ..ReleaseNote::default() }).collect();
        status.evidence.exposure = vec!["w".repeat(1000); 100];
        status.evidence.runtime = Some(RuntimeFacts {
            profile_complete: true,
            loaded_packages: (0..1000).map(|index| format!("package-{index}")).collect(),
            execs: vec!["/bin/sh".repeat(50); 200],
            ..RuntimeFacts::default()
        });
        for option in &mut status.options {
            option.notes = vec!["n".repeat(3000); 30];
        }
        let request = request(&research, &policy());
        assert!(request.prompt.chars().count() <= PROMPT_LIMIT, "{}", request.prompt.chars().count());
        let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
        assert_eq!(prompt["options"].as_array().unwrap().len(), 4);
        assert!(prompt["evidence"]["omittedAdvisories"].as_u64().unwrap() > 200);
        assert!(prompt["evidence"]["runtime"]["loadedPackages"].as_array().unwrap().last().unwrap().as_str().unwrap().ends_with("more"));
    }

    #[test]
    fn loaded_vulnerable_packages_come_first() {
        let advisories = vec![Advisory { package: "OpenSSL".into(), ..Advisory::default() }];
        let packages = vec!["busybox".to_string(), "libopenssl3".to_string(), "zlib".to_string()];
        assert_eq!(vulnerable_first(&packages, &advisories), ["libopenssl3", "busybox", "zlib"]);
    }

    #[test]
    fn valid_decisions_pass() {
        let research = standard();
        let accepted = validate(decision("bump-1.2.3", ActionKind::ImageBump), &research, &policy()).unwrap();
        assert_eq!(accepted.option, "bump-1.2.3");
        let mut hardening = decision("hardening", ActionKind::Hardening);
        hardening.changes = vec![
            change("spec.values.controllers.app.containers.app.securityContext.readOnlyRootFilesystem"),
            change("spec.values.controllers.app.containers[name=app].securityContext.capabilities.drop[+]"),
            change("spec.values.persistence.tmp.globalMounts[0].readOnly"),
        ];
        assert_eq!(validate(hardening, &research, &policy()).unwrap().changes.len(), 3);
        let mut exception = decision("exception", ActionKind::Exception);
        exception.exception_days = Some(30);
        exception.summary = "Line one\n  line   two".into();
        assert_eq!(validate(exception, &research, &policy()).unwrap().summary, "Line one line two");
    }

    #[test]
    fn invalid_decisions_are_rejected() {
        let research = standard();
        let policy = policy();
        let error = |decision: Decision| format!("{:#}", validate(decision, &research, &policy).unwrap_err());
        assert!(error(decision("bump-9.9.9", ActionKind::ImageBump)).contains("not one of the options"));
        assert!(error(decision("bump-1.1.0", ActionKind::ImageBump)).contains("not one of the options"));
        assert!(error(decision("bump-1.2.3", ActionKind::Wait)).contains("gives action Wait"));
        let mut extra = decision("bump-1.2.3", ActionKind::ImageBump);
        extra.changes = vec![change("a.b")];
        assert!(error(extra).contains("takes no changes"));
        let mut many = decision("hardening", ActionKind::Hardening);
        many.changes = vec![change("a.b"); MAX_CHANGES + 1];
        assert!(error(many).contains("at most 10"));
        let mut elsewhere = decision("hardening", ActionKind::Hardening);
        elsewhere.changes = vec![ValueChange { file: "k8s/apps/other/app/helmrelease.yaml".into(), ..change("a.b") }];
        assert!(error(elsewhere).contains("not a location"));
        let mut long = decision("hardening", ActionKind::Hardening);
        long.changes = vec![ValueChange { value: "v".repeat(MAX_VALUE + 1), ..change("a.b") }];
        assert!(error(long).contains("longer than 500"));
        let mut days = decision("exception", ActionKind::Exception);
        days.exception_days = Some(31);
        assert!(error(days).contains("at most 30"));
        for key in ["", ".a", "a.", "a..b", "a[+].b", "a[x]", "[0]", "a[name=]", "a b", "a[0", "a[+][+]"] {
            let mut bad = decision("hardening", ActionKind::Hardening);
            bad.changes = vec![change(key)];
            assert!(error(bad).contains("not a valid YAML path"), "{key}");
        }
    }

    #[test]
    fn analyst_changes_keep_to_the_keys_the_option_offers() {
        let key = "spec.values.controllers.app.containers.app.securityContext.readOnlyRootFilesystem";
        let mut offering = option("harden:C-0017", ActionKind::Hardening, true, 2);
        offering.changes = vec![ValueChange { document: Some("HelmRelease/prowlarr".into()), ..change(key) }];
        let research = research(vec![offering]);
        let policy = policy();
        let answer = |changes: Vec<ValueChange>| Decision { changes, ..decision("harden:C-0017", ActionKind::Hardening) };
        let other_value = ValueChange { document: Some("HelmRelease/prowlarr".into()), value: "false".into(), ..change(key) };
        assert_eq!(validate(answer(vec![other_value]), &research, &policy).unwrap().changes[0].value, "false");
        let other_key = ValueChange { document: Some("HelmRelease/prowlarr".into()), ..change("spec.values.controllers.app.pod.securityContext.runAsUser") };
        let error = format!("{:#}", validate(answer(vec![other_key]), &research, &policy).unwrap_err());
        assert!(error.contains("is not one of the changes option harden:C-0017 offers"), "{error}");
        let no_document = format!("{:#}", validate(answer(vec![change(key)]), &research, &policy).unwrap_err());
        assert!(no_document.contains("is not one of the changes"), "{no_document}");
    }

    #[test]
    fn free_analyst_changes_are_limited_to_hardening_settings() {
        let research = standard();
        let policy = policy();
        let error = |change: ValueChange| {
            let mut answer = decision("hardening", ActionKind::Hardening);
            answer.changes = vec![change];
            validate(answer, &research, &policy).err().map(|error| format!("{error:#}"))
        };
        for key in [
            "spec.values.persistence",
            "spec.values.persistence.config.globalMounts[0].path",
            "spec.values.defaultPodOptions.securityContext.seccompProfile.type",
            "spec.values.defaultPodOptions.automountServiceAccountToken",
            "spec.template.spec.containers[name=app].securityContext.capabilities.add[+]",
            "spec.values.controllers.app.containers.app.securityContext.privileged",
        ] {
            assert_eq!(error(change(key)), None, "{key}");
        }
        for key in [
            "spec.values.service.app.type",
            "spec.values.persistence.tmp",
            "spec.values.controllers.app.containers.app.args[+]",
            "spec.values.controllers.app.containers.app.image.tag",
            "spec.values.ingress.app.annotations.add",
        ] {
            assert!(error(change(key)).is_some_and(|text| text.contains("is not a security context or persistence setting")), "{key}");
        }
        let unsafe_value = ValueChange { value: "[\"CVE-2024-12345\"]".into(), ..change("spec.values.securityContext.capabilities.drop") };
        assert!(error(unsafe_value).is_some_and(|text| text.contains("is not safe to publish: it has CVE id CVE-2024-12345")));
        let address = ValueChange { value: "192.0.2.10".into(), ..change("spec.values.securityContext.runAsUser") };
        assert!(error(address).is_some_and(|text| text.contains("the IP address 192.0.2.10")));
    }

    #[test]
    fn fences_are_stripped() {
        let body = r#"{"option":"wait","action":"Wait","risk":"Low","rationale":"No fix"}"#;
        assert_eq!(unfence(&format!("```json\n{body}\n```")), body);
        assert_eq!(unfence(&format!("```\n{body}\n```")), body);
        assert_eq!(unfence(&format!("Here it is:\n```json\n{body}\n```\nDone.")), body);
        assert_eq!(unfence(&format!("```{body}```")), body);
        assert_eq!(unfence(body), body);
        for text in [body.to_string(), format!("```json\n{body}\n```"), format!("Answer: {body} as asked"), format!("```json {body}```")] {
            assert_eq!(parse(&text).unwrap().option, "wait", "{text}");
        }
        let inner = r#"{"option":"wait","action":"Wait","risk":"Low","rationale":"Use ```yaml``` blocks"}"#;
        assert_eq!(parse(inner).unwrap().rationale, "Use ```yaml``` blocks");
        assert!(format!("{:#}", parse("  ").unwrap_err()).contains("empty answer"));
        assert!(format!("{:#}", parse("no json here").unwrap_err()).contains("no JSON object"));
        assert!(format!("{:#}", parse(r#"{"option":"wait"}"#).unwrap_err()).contains("not a valid decision"));
    }

    #[test]
    fn clip_marks_cut_text() {
        assert_eq!(clip("short", 10), "short");
        assert_eq!(clip("abcdefghijkl", 8), "abcde...");
        assert_eq!(clip("zażółćgęśl", 6).chars().count(), 6);
    }
}
