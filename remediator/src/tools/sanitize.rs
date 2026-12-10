use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;

const SEVERITIES: &str = "critical|high|medium|moderate|low|negligible|serious";
const COUNTED: &str = "CVEs?|vulnerabilit(?:y|ies)";
const NUMBER_WORDS: &str = "one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty";
const DASHES: [char; 10] = ['\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}', '\u{FE58}', '\u{FE63}', '\u{FF0D}'];

static CVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:^|[^A-Za-z0-9])(CVE-\d{4}-\d{4,})").unwrap());
static GHSA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:^|[^A-Za-z0-9])(GHSA(?:-[0-9a-z]{4}){3})").unwrap());
static WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b\w*(?:vulnerab|exploit)\w*").unwrap());
static COUNT_FIRST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)(?:^|[^\w.-])((?:\d+|{NUMBER_WORDS})\s*(?:x\s*)?(?:{SEVERITIES}|{COUNTED})\b)")).unwrap()
});
static WORD_FIRST: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i)\b((?:{SEVERITIES})\s*[:=]?\s*\(?\d+)")).unwrap());
static IPV4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").unwrap());
static HOSTNAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.(?:svc|cluster\.local|local|lan|internal|home\.arpa)\b").unwrap()
});
static TOKENS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}").unwrap(), "a GitHub token"),
        (Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}").unwrap(), "a GitHub token"),
        (Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}").unwrap(), "an API key"),
        (Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(), "an AWS access key"),
        (Regex::new(r"-----BEGIN").unwrap(), "a PEM block"),
        (Regex::new(r"\bxox[abposr]-[A-Za-z0-9-]{10,}").unwrap(), "a Slack token"),
    ]
});
static CREDENTIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:password|passwd|token|api[_-]?key)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_.-]{16,})"#).unwrap());

pub fn public_text(text: &str) -> Vec<String> {
    let text = undashed(text);
    let text = text.as_str();
    let mut found = Vec::new();
    found.extend(CVE.captures_iter(text).map(|captures| format!("CVE id {}", &captures[1])));
    found.extend(GHSA.captures_iter(text).map(|captures| format!("GHSA id {}", &captures[1])));
    found.extend(WORDS.find_iter(text).map(|item| format!("the word \"{}\"", item.as_str())));
    found.extend(severity_counts(text));
    found.extend(ipv4(text));
    found.extend(ipv6(text));
    found.extend(hostnames(text));
    found.extend(secrets(text));
    unique(found)
}

pub fn secrets(text: &str) -> Vec<String> {
    let mut found: Vec<String> =
        TOKENS.iter().filter(|(pattern, _)| pattern.is_match(text)).map(|(_, kind)| kind.to_string()).collect();
    if CREDENTIAL.captures_iter(text).any(|captures| random_looking(&captures[1])) {
        found.push("a credential after password or token".into());
    }
    unique(found)
}

fn undashed(text: &str) -> String {
    text.chars().map(|character| if DASHES.contains(&character) { '-' } else { character }).collect()
}

fn severity_counts(text: &str) -> Vec<String> {
    COUNT_FIRST
        .captures_iter(text)
        .chain(WORD_FIRST.captures_iter(text))
        .map(|captures| format!("the severity count \"{}\"", &captures[1]))
        .collect()
}

fn ipv4(text: &str) -> Vec<String> {
    IPV4.find_iter(text)
        .filter(|item| !text[..item.start()].ends_with('.') && !continues_with_number(&text[item.end()..]))
        .filter(|item| item.as_str().parse::<Ipv4Addr>().is_ok())
        .map(|item| format!("the IP address {}", item.as_str()))
        .collect()
}

fn continues_with_number(rest: &str) -> bool {
    rest.strip_prefix('.').and_then(|tail| tail.chars().next()).is_some_and(|next| next.is_ascii_digit())
}

fn ipv6(text: &str) -> Vec<String> {
    text.split(|character: char| !(character.is_ascii_hexdigit() || character == ':'))
        .filter(|token| token.matches(':').count() >= 2 && token.split(':').filter(|group| !group.is_empty()).count() >= 2)
        .filter(|token| token.parse::<Ipv6Addr>().is_ok())
        .map(|token| format!("the IP address {token}"))
        .collect()
}

fn hostnames(text: &str) -> Vec<String> {
    HOSTNAME
        .find_iter(text)
        .filter(|item| !continues_as_name(&text[item.end()..]))
        .map(|item| format!("the internal hostname {}", item.as_str()))
        .collect()
}

fn continues_as_name(rest: &str) -> bool {
    let mut characters = rest.chars();
    match characters.next() {
        Some('-') => true,
        Some('.') => characters.next().is_some_and(|next| next.is_ascii_alphanumeric()),
        _ => false,
    }
}

fn random_looking(value: &str) -> bool {
    value.chars().any(|character| character.is_ascii_digit()) && value.chars().any(|character| character.is_ascii_alphabetic())
}

fn unique(items: Vec<String>) -> Vec<String> {
    let mut seen = Vec::new();
    for item in items {
        if !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_pull_request_text_passes() {
        let text = "Bump prowlarr from 3.1.0.5799 to 3.2.0.5840\n\nIssue:\n- The image is out of date\n\nSolution:\n- Use the newer release with a digest pin\n";
        assert!(public_text(text).is_empty(), "{:?}", public_text(text));
        assert!(public_text("remediation/prowlarr-0a1b2c3d4e").is_empty());
        assert!(public_text("Update values.local.yaml and the localhost probe").is_empty());
        assert!(public_text("Pin ghcr.io/home-operations/sonarr:4.0.11@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd").is_empty());
        assert!(public_text("Raise the timeout to 12:30:45 and keep v1.2.3.4 or 1.2.3.4.5").is_empty());
        assert!(public_text("Keep the highly available setup with 3 replicas").is_empty());
    }

    #[test]
    fn advisory_ids_and_words_are_found() {
        assert_eq!(public_text("Fixes CVE-2024-12345"), vec!["CVE id CVE-2024-12345"]);
        assert_eq!(public_text("see ghsa-abcd-2345-wxyz"), vec!["GHSA id ghsa-abcd-2345-wxyz"]);
        assert_eq!(public_text("Removes known vulnerabilities"), vec!["the word \"vulnerabilities\""]);
        assert_eq!(public_text("Not exploitable"), vec!["the word \"exploitable\""]);
    }

    #[test]
    fn advisory_ids_are_found_behind_any_separator_and_dash() {
        assert_eq!(public_text("fix_CVE-2024-12345_now"), vec!["CVE id CVE-2024-12345"]);
        assert_eq!(public_text("(cve-2024-1234),CVE-2025-56789"), vec!["CVE id cve-2024-1234", "CVE id CVE-2025-56789"]);
        assert_eq!(public_text("see/GHSA-abcd-2345-wxyz"), vec!["GHSA id GHSA-abcd-2345-wxyz"]);
        for dash in ['\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}', '\u{FE58}', '\u{FE63}', '\u{FF0D}'] {
            assert_eq!(public_text(&format!("Fixes CVE{dash}2024{dash}12345")), vec!["CVE id CVE-2024-12345"], "{dash:?}");
            assert_eq!(public_text(&format!("ghsa{dash}abcd{dash}2345{dash}wxyz")), vec!["GHSA id ghsa-abcd-2345-wxyz"], "{dash:?}");
        }
        assert!(public_text("XCVE-2024-12345 and aGHSA-abcd-2345-wxyz").is_empty());
    }

    #[test]
    fn severity_words_next_to_numbers_are_found() {
        assert_eq!(public_text("Removes 3 critical findings"), vec!["the severity count \"3 critical\""]);
        assert_eq!(public_text("high: 4"), vec!["the severity count \"high: 4\""]);
        assert_eq!(public_text("Critical=2"), vec!["the severity count \"Critical=2\""]);
        assert!(public_text("A high risk change").is_empty());
    }

    #[test]
    fn serious_findings_advisories_and_number_words_are_counted() {
        assert_eq!(public_text("Removes 2 serious findings"), vec!["the severity count \"2 serious\""]);
        assert_eq!(public_text("serious: 5"), vec!["the severity count \"serious: 5\""]);
        assert_eq!(public_text("Fixes 3 CVEs"), vec!["the severity count \"3 CVEs\""]);
        assert_eq!(public_text("Fixes 1 cve"), vec!["the severity count \"1 cve\""]);
        assert!(public_text("Fixes 4 vulnerabilities").contains(&"the severity count \"4 vulnerabilities\"".to_string()));
        assert_eq!(public_text("Removes two critical findings"), vec!["the severity count \"two critical\""]);
        assert_eq!(public_text("Seventeen High and twenty low"), vec!["the severity count \"Seventeen High\"", "the severity count \"twenty low\""]);
        assert_eq!(public_text("Eleven CVEs"), vec!["the severity count \"Eleven CVEs\""]);
        assert!(public_text("Someone critical, often high and a highly available pair").is_empty());
        assert!(public_text("Update prowlarr to 3.1.0.5799 and sonarr to 4.0.11.2680").is_empty());
    }

    #[test]
    fn addresses_and_internal_hostnames_are_found() {
        assert_eq!(public_text("Reach 192.0.2.10 now"), vec!["the IP address 192.0.2.10"]);
        assert_eq!(public_text("Reach [fd00::1]:8080"), vec!["the IP address fd00::1"]);
        assert_eq!(public_text("fe80::1ff:fe23:4567:890a is local"), vec!["the IP address fe80::1ff:fe23:4567:890a"]);
        assert_eq!(public_text("http://grafana.monitoring.svc.cluster.local:3000/"), vec!["the internal hostname grafana.monitoring.svc.cluster.local"]);
        assert_eq!(public_text("Use nas.lan."), vec!["the internal hostname nas.lan"]);
        assert_eq!(public_text("router.home.arpa"), vec!["the internal hostname router.home.arpa"]);
        assert_eq!(public_text("api.corp.internal"), vec!["the internal hostname api.corp.internal"]);
        assert!(public_text("999.1.1.1 and std::net").is_empty());
    }

    #[test]
    fn secrets_are_named_without_their_value() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let found = secrets(&format!("auth: {token}"));
        assert_eq!(found, vec!["a GitHub token"]);
        assert!(!found.concat().contains(&token));
        assert_eq!(secrets(&format!("github_pat_{}", "x9".repeat(15))), vec!["a GitHub token"]);
        assert_eq!(secrets(&format!("key: sk-proj-{}", "Ab3".repeat(8))), vec!["an API key"]);
        assert_eq!(secrets("AKIAABCDEFGHIJKLMNOP"), vec!["an AWS access key"]);
        assert_eq!(secrets("-----BEGIN OPENSSH PRIVATE KEY-----"), vec!["a PEM block"]);
        assert_eq!(secrets("xoxb-1234567890-abcdef"), vec!["a Slack token"]);
        assert_eq!(secrets("password: hunter2hunter2hunter2"), vec!["a credential after password or token"]);
        assert_eq!(secrets("\"accessToken\": \"eyJhbGciOiJIUzI1NiJ9abc\""), vec!["a credential after password or token"]);
        assert_eq!(public_text(&format!("title {token}")), vec!["a GitHub token"]);
    }

    #[test]
    fn references_and_plain_names_are_not_secrets() {
        assert!(secrets("password: ${SECRET_PASSWORD_VALUE}").is_empty());
        assert!(secrets("token: \"{{ .Values.githubToken }}\"").is_empty());
        assert!(secrets("existingSecret: grafana-admin-credentials").is_empty());
        assert!(secrets("automountServiceAccountToken: false").is_empty());
        assert!(secrets("tokenSecretRef:\n  name: onepassword-connect-token").is_empty());
        assert!(secrets("a ghp_ token and task-runner-with-a-long-name").is_empty());
    }
}
