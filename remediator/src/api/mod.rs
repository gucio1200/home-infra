mod analysis;
mod common;
mod finding;
mod patch;
mod policy;
mod proposal;
mod remediation;
mod research;
mod verification;

pub use analysis::*;
pub use common::*;
pub use finding::*;
pub use patch::*;
pub use policy::*;
pub use proposal::*;
pub use remediation::*;
pub use research::*;
pub use verification::*;

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::CustomResourceExt;

pub const GROUP: &str = "remediation.gucio1200.github.io";
pub const MANAGER: &str = "remediator";
pub const LABEL_REMEDIATION: &str = "remediation.gucio1200.github.io/remediation";
pub const LABEL_TARGET: &str = "remediation.gucio1200.github.io/target";
pub const LABEL_SOURCE: &str = "remediation.gucio1200.github.io/source";

pub fn crds() -> Vec<CustomResourceDefinition> {
    vec![
        RemediationPolicy::crd(),
        Finding::crd(),
        Remediation::crd(),
        Research::crd(),
        Analysis::crd(),
        Patch::crd(),
        Proposal::crd(),
        Verification::crd(),
    ]
    .into_iter()
    .map(portable)
    .collect()
}

fn portable(crd: CustomResourceDefinition) -> CustomResourceDefinition {
    let Ok(mut value) = serde_json::to_value(&crd) else {
        return crd;
    };
    strip_unsigned_formats(&mut value);
    serde_json::from_value(value).unwrap_or(crd)
}

fn strip_unsigned_formats(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("format").and_then(|format| format.as_str()).is_some_and(|format| format.starts_with("uint")) {
                map.remove("format");
            }
            map.values_mut().for_each(strip_unsigned_formats);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(strip_unsigned_formats),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crds_have_no_unsigned_formats() {
        let text = serde_json::to_string(&crds()).unwrap();
        assert!(!text.contains("\"uint"));
        assert_eq!(crds().len(), 8);
        assert!(crds().iter().all(|crd| crd.spec.group == GROUP));
    }
}
