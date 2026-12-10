use std::sync::Arc;

use crate::api::ActionKind;
use crate::tools::scan::Report;
use crate::tools::version::{self, Jump};

#[derive(Clone, Debug)]
pub struct Scanned {
    pub tag: String,
    pub digest: String,
    pub jump: Jump,
    pub report: Arc<Report>,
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

pub fn preferred(current: &Report, mut candidates: Vec<Scanned>, upstream: bool) -> Vec<Scanned> {
    candidates.retain(|candidate| acceptable(current, &candidate.report, upstream));
    sort_by_preference(&mut candidates, |candidate| (candidate.report.as_ref(), candidate.jump, candidate.tag.as_str()));
    candidates
}

pub fn sort_by_preference<T>(items: &mut [T], key: impl Fn(&T) -> (&Report, Jump, &str)) {
    items.sort_by(|a, b| {
        let (left, right) = (key(a), key(b));
        left.0
            .serious()
            .len()
            .cmp(&right.0.serious().len())
            .then(left.1.cmp(&right.1))
            .then_with(|| version::compare(left.2, right.2))
    });
}

pub fn rank(action: ActionKind, position: usize) -> u32 {
    let base = match action {
        ActionKind::ImageBump => 1000,
        ActionKind::ImagePatch => 2000,
        ActionKind::ValuesImageOverride => 3000,
        ActionKind::ChartBump => 4000,
        _ => 5000,
    };
    base + u32::try_from(position.min(999)).unwrap_or(999)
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
pub mod tests {
    use super::*;

    pub fn report(entries: &[(&str, &str, bool)]) -> Report {
        let json: Vec<String> = entries
            .iter()
            .map(|(id, kind, fixed)| {
                let fix = if *fixed { r#"{"state":"fixed","versions":["2"]}"# } else { r#"{"state":"not-fixed","versions":[]}"# };
                format!(r#"{{"vulnerability":{{"id":"{id}","severity":"High","fix":{fix}}},"artifact":{{"name":"p-{id}","type":"{kind}"}}}}"#)
            })
            .collect();
        Report::from_json(&format!(r#"{{"matches":[{}]}}"#, json.join(","))).unwrap()
    }

    pub fn scanned(tag: &str, jump: Jump, report: Report) -> Scanned {
        Scanned { tag: tag.to_string(), digest: format!("sha256:{tag}"), jump, report: Arc::new(report) }
    }

    fn candidate(tag: &str, report: Report) -> Scanned {
        scanned(tag, Jump::Minor, report)
    }

    #[test]
    fn clean_bump_wins() {
        let current = report(&[("A", "apk", true), ("B", "go-module", true)]);
        let candidates = vec![candidate("1.0.1", report(&[("A", "apk", true)])), candidate("1.1.0", report(&[]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Bump { index: 1 });
    }

    #[test]
    fn partial_bump_then_patch() {
        let current = report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)]);
        let candidates = vec![candidate("3.2.0", report(&[("A", "apk", true)]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Patch { base: Some(0) });
        assert_eq!(decide(&current, &candidates, false, &[], false), Decision::Bump { index: 0 });
    }

    #[test]
    fn regressions_are_rejected() {
        let current = report(&[("A", "apk", true)]);
        let candidates = vec![candidate("2.0.0", report(&[("Z", "go-module", false)]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Patch { base: None });
        let current = report(&[("A", "go-module", false)]);
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::NoFix);
    }

    #[test]
    fn rejected_targets_are_skipped() {
        let current = report(&[("A", "apk", true)]);
        let candidates = vec![candidate("1.0.1", report(&[]))];
        assert_eq!(decide(&current, &candidates, false, &["1.0.1".to_string()], false), Decision::NoFix);
        assert_eq!(decide(&report(&[]), &candidates, true, &[], false), Decision::Clean);
    }

    #[test]
    fn patched_image_returns_to_equal_upstream() {
        let patched = report(&[("G", "go-module", false)]);
        let candidates = vec![candidate("3.3.0", report(&[("G", "go-module", false)])), candidate("3.4.0", report(&[("Z", "apk", true)]))];
        assert_eq!(decide(&patched, &candidates, true, &[], true), Decision::Bump { index: 0 });
        let clean = report(&[]);
        assert_eq!(decide(&clean, &candidates, true, &[], true), Decision::Clean);
        assert_eq!(decide(&clean, &[candidate("3.5.0", report(&[]))], true, &[], true), Decision::Bump { index: 0 });
    }

    #[test]
    fn preferred_orders_by_fewest_serious_then_smallest_jump() {
        let current = report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)]);
        let candidates = vec![
            scanned("4.0.0", Jump::Major, report(&[])),
            scanned("3.1.4", Jump::Patch, report(&[("C", "go-module", true)])),
            scanned("3.2.1", Jump::Minor, report(&[])),
            scanned("3.3.0", Jump::Minor, report(&[])),
            scanned("3.1.0", Jump::Rebuild, report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)])),
            scanned("3.4.0", Jump::Minor, report(&[("Z", "apk", true)])),
        ];
        let tags: Vec<String> = preferred(&current, candidates, false).into_iter().map(|candidate| candidate.tag).collect();
        assert_eq!(tags, vec!["3.2.1", "3.3.0", "4.0.0", "3.1.4"]);
    }

    #[test]
    fn preferred_allows_equal_findings_only_back_to_upstream() {
        let current = report(&[("G", "go-module", false)]);
        let candidates = vec![scanned("3.2.0", Jump::Rebuild, report(&[("G", "go-module", false)]))];
        assert!(preferred(&current, candidates.clone(), false).is_empty());
        assert_eq!(preferred(&current, candidates, true).len(), 1);
    }

    #[test]
    fn ranks_put_bumps_before_patch_override_and_chart() {
        let order = [
            rank(ActionKind::ImageBump, 3),
            rank(ActionKind::ImagePatch, 0),
            rank(ActionKind::ValuesImageOverride, 0),
            rank(ActionKind::ChartBump, 0),
        ];
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(rank(ActionKind::ImageBump, 0) < rank(ActionKind::ImageBump, 1));
        assert!(rank(ActionKind::ImageBump, 5000) < rank(ActionKind::ImagePatch, 0));
        assert!(rank(ActionKind::ImagePatch, usize::MAX) < u32::MAX);
    }
}
