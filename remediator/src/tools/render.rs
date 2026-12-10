use std::path::Path;

use crate::api::ChartRef;

pub async fn helm_template(_chart: &ChartRef, _values: &str, _release: &str, _namespace: &str) -> anyhow::Result<String> {
    anyhow::bail!("helm rendering is not implemented")
}

pub async fn helm_default_values(_chart: &ChartRef) -> anyhow::Result<String> {
    anyhow::bail!("helm default values are not implemented")
}

pub async fn kustomize_build(_root: &Path, _path: &str) -> anyhow::Result<String> {
    anyhow::bail!("kustomize rendering is not implemented")
}

pub fn images(_manifests: &str) -> Vec<String> {
    Vec::new()
}
