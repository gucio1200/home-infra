use crate::tools::scan::Report;

#[derive(Clone, Debug)]
pub struct Scanned {
    pub tag: String,
    pub digest: String,
    pub report: Report,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Clean,
    Bump { index: usize },
    Patch { base: Option<usize> },
    NoFix,
}

pub fn acceptable(current: &Report, candidate: &Report, upstream: bool) -> bool {
    let before = current.serious();
    let after = candidate.serious();
    after.is_subset(&before) && (after.len() < before.len() || upstream)
}

pub fn decide(current: &Report, candidates: &[Scanned], patching: bool, rejected: &[String], upstream: bool) -> Decision {
    let before = current.serious().len();
    if before == 0 && !upstream {
        return Decision::Clean;
    }
    let best = candidates
        .iter()
        .enumerate()
        .filter(|(_, candidate)| !rejected.contains(&candidate.tag) && acceptable(current, &candidate.report, upstream))
        .min_by_key(|(index, candidate)| (candidate.report.serious().len(), *index))
        .map(|(index, _)| index);
    match best {
        Some(index) if candidates[index].report.serious().is_empty() => Decision::Bump { index },
        Some(index) if patching && candidates[index].report.serious_os_fixable() > 0 => Decision::Patch { base: Some(index) },
        Some(index) => Decision::Bump { index },
        None if before == 0 => Decision::Clean,
        None if patching && current.serious_os_fixable() > 0 => Decision::Patch { base: None },
        None => Decision::NoFix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(entries: &[(&str, &str, bool)]) -> Report {
        let json: Vec<String> = entries
            .iter()
            .map(|(id, kind, fixed)| {
                let fix = if *fixed { r#"{"state":"fixed","versions":["2"]}"# } else { r#"{"state":"not-fixed","versions":[]}"# };
                format!(r#"{{"vulnerability":{{"id":"{id}","severity":"High","fix":{fix}}},"artifact":{{"name":"p-{id}","type":"{kind}"}}}}"#)
            })
            .collect();
        Report::from_json(&format!(r#"{{"matches":[{}]}}"#, json.join(","))).unwrap()
    }

    fn scanned(tag: &str, report: Report) -> Scanned {
        Scanned { tag: tag.to_string(), digest: format!("sha256:{tag}"), report }
    }

    #[test]
    fn clean_bump_wins() {
        let current = report(&[("A", "apk", true), ("B", "go-module", true)]);
        let candidates = vec![scanned("1.0.1", report(&[("A", "apk", true)])), scanned("1.1.0", report(&[]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Bump { index: 1 });
    }

    #[test]
    fn partial_bump_then_patch() {
        let current = report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)]);
        let candidates = vec![scanned("3.2.0", report(&[("A", "apk", true)]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Patch { base: Some(0) });
        assert_eq!(decide(&current, &candidates, false, &[], false), Decision::Bump { index: 0 });
    }

    #[test]
    fn regressions_are_rejected() {
        let current = report(&[("A", "apk", true)]);
        let candidates = vec![scanned("2.0.0", report(&[("Z", "go-module", false)]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Patch { base: None });
        let current = report(&[("A", "go-module", false)]);
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::NoFix);
    }

    #[test]
    fn rejected_targets_are_skipped() {
        let current = report(&[("A", "apk", true)]);
        let candidates = vec![scanned("1.0.1", report(&[]))];
        assert_eq!(decide(&current, &candidates, false, &["1.0.1".to_string()], false), Decision::NoFix);
        assert_eq!(decide(&report(&[]), &candidates, true, &[], false), Decision::Clean);
    }

    #[test]
    fn patched_image_returns_to_equal_upstream() {
        let patched = report(&[("G", "go-module", false)]);
        let candidates = vec![scanned("3.3.0", report(&[("G", "go-module", false)])), scanned("3.4.0", report(&[("Z", "apk", true)]))];
        assert_eq!(decide(&patched, &candidates, true, &[], true), Decision::Bump { index: 0 });
        let clean = report(&[]);
        assert_eq!(decide(&clean, &candidates, true, &[], true), Decision::Clean);
        assert_eq!(decide(&clean, &[scanned("3.5.0", report(&[]))], true, &[], true), Decision::Bump { index: 0 });
    }
}
