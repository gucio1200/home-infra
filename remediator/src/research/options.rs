use std::collections::HashSet;

use crate::api::{ActionKind, Mode, RemediationOption};
use crate::modules::actions::{self, Input};

pub async fn collect(input: &Input<'_>, notes: &mut Vec<String>) -> Vec<RemediationOption> {
    let mut found = Vec::new();
    for (order, module) in actions::all().into_iter().enumerate() {
        let kind = module.kind();
        if kind != ActionKind::Wait && input.policy.spec.mode(kind) == Mode::Disabled {
            continue;
        }
        match module.options(input).await {
            Ok(options) => found.extend(options.into_iter().map(|option| (order, option))),
            Err(error) => notes.push(format!("{kind:?} options failed: {error:#}")),
        }
    }
    rank(found, input.rejected)
}

pub fn rank(found: Vec<(usize, RemediationOption)>, rejected: &[String]) -> Vec<RemediationOption> {
    let mut kept: Vec<(usize, RemediationOption)> = found.into_iter().filter(|(_, option)| !rejected.contains(&option.id)).collect();
    kept.sort_by_key(|(order, option)| (option.rank, *order));
    let mut seen = HashSet::new();
    kept.into_iter().map(|(_, option)| option).filter(|option| seen.insert(option.id.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn option(id: &str, action: ActionKind, rank: u32) -> RemediationOption {
        RemediationOption { id: id.into(), action, rank, ..RemediationOption::default() }
    }

    fn ids(options: &[RemediationOption]) -> Vec<&str> {
        options.iter().map(|option| option.id.as_str()).collect()
    }

    #[test]
    fn ranks_by_rank_then_module_order() {
        let found = vec![
            (7, option("wait", ActionKind::Wait, u32::MAX)),
            (0, option("bump:3.2.0", ActionKind::ImageBump, 2)),
            (0, option("bump:3.1.1", ActionKind::ImageBump, 1)),
            (1, option("patch:3.1.0", ActionKind::ImagePatch, 1)),
            (6, option("exception:30d", ActionKind::Exception, 5)),
            (2, option("chart:2.0.0", ActionKind::ChartBump, 2)),
        ];
        assert_eq!(ids(&rank(found, &[])), vec!["bump:3.1.1", "patch:3.1.0", "bump:3.2.0", "chart:2.0.0", "exception:30d", "wait"]);
    }

    #[test]
    fn keeps_module_order_for_equal_ranks() {
        let found = vec![(3, option("values:b", ActionKind::ValuesImageOverride, 1)), (3, option("values:a", ActionKind::ValuesImageOverride, 1)), (0, option("bump:1", ActionKind::ImageBump, 1))];
        assert_eq!(ids(&rank(found, &[])), vec!["bump:1", "values:b", "values:a"]);
    }

    #[test]
    fn drops_rejected_and_duplicate_options() {
        let found = vec![
            (0, option("bump:3.1.1", ActionKind::ImageBump, 1)),
            (0, option("bump:3.2.0", ActionKind::ImageBump, 2)),
            (1, option("bump:3.2.0", ActionKind::ImagePatch, 3)),
            (7, option("wait", ActionKind::Wait, u32::MAX)),
        ];
        let ranked = rank(found, &["bump:3.1.1".to_string()]);
        assert_eq!(ids(&ranked), vec!["bump:3.2.0", "wait"]);
        assert_eq!(ranked[0].action, ActionKind::ImageBump);
        assert!(rank(Vec::new(), &[]).is_empty());
    }
}
