use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use serde_json::Value;
use tokio::process::Command;

use crate::api::ChartRef;
use crate::tools::image::ImageRef;
use crate::tools::yamledit;

const HELM_TIMEOUT: Duration = Duration::from_secs(180);
const KUSTOMIZE_TIMEOUT: Duration = Duration::from_secs(120);
const ERROR_LINES: usize = 3;
const ERROR_CHARS: usize = 400;

pub async fn helm_template(chart: &ChartRef, values: &str, release: &str, namespace: &str) -> Result<String> {
    let release = option_value(release, "release name")?;
    let namespace = option_value(namespace, "namespace")?;
    if release.is_empty() || namespace.is_empty() {
        bail!("helm template needs a release name and a namespace");
    }
    let home = tempfile::tempdir().context("creating a temporary directory for helm")?;
    let values_file = home.path().join("values.yaml");
    tokio::fs::write(&values_file, values).await.context("writing the values file for helm")?;
    let values_file = values_file.to_string_lossy();
    let args = helm_args(&["template", &release], chart, &["--namespace", &namespace, "--values", &values_file, "--skip-tests"])?;
    run(&binary("HELM_PATH", "helm"), &args, &helm_env(home.path()), HELM_TIMEOUT, "helm template").await
}

pub async fn helm_default_values(chart: &ChartRef) -> Result<String> {
    let home = tempfile::tempdir().context("creating a temporary directory for helm")?;
    let args = helm_args(&["show", "values"], chart, &[])?;
    run(&binary("HELM_PATH", "helm"), &args, &helm_env(home.path()), HELM_TIMEOUT, "helm show values").await
}

pub async fn kustomize_build(root: &Path, path: &str) -> Result<String> {
    let directory = root.join(inside_repository(path)?);
    let home = tempfile::tempdir().context("creating a temporary directory for kustomize")?;
    let env = vec![("HOME", home.path().to_path_buf()), ("XDG_CONFIG_HOME", home.path().to_path_buf())];
    run(&binary("KUSTOMIZE_PATH", "kustomize"), &kustomize_args(&directory), &env, KUSTOMIZE_TIMEOUT, "kustomize build").await
}

pub fn images(manifests: &str) -> Vec<String> {
    let documents: Vec<Value> = match serde_saphyr::from_multiple::<Value>(manifests) {
        Ok(documents) => documents,
        Err(_) => yamledit::documents(manifests).into_iter().filter_map(|document| serde_saphyr::from_str(document).ok()).collect(),
    };
    let mut found = BTreeSet::new();
    let mut pending: Vec<&Value> = documents.iter().collect();
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    if matches!(key.as_str(), "containers" | "initContainers")
                        && let Value::Array(items) = child
                    {
                        let images = items.iter().filter_map(|item| item.get("image")?.as_str()).map(str::trim).filter(|image| !image.is_empty());
                        found.extend(images.map(String::from));
                    }
                    pending.push(child);
                }
            }
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    found.into_iter().collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValuesPath {
    pub pointer: String,
    pub key: String,
}

pub fn image_paths(values: &Value, image: &ImageRef) -> Vec<ValuesPath> {
    let mut found = Vec::new();
    search(values, &mut Vec::new(), image, &mut found);
    found
}

#[derive(Clone)]
enum Step {
    Key(String),
    Item(usize, Option<String>),
}

fn search(value: &Value, steps: &mut Vec<Step>, image: &ImageRef, found: &mut Vec<ValuesPath>) {
    match value {
        Value::Object(map) => {
            if names_image(map, image) {
                found.extend(values_path(steps));
                return;
            }
            for (key, child) in map {
                steps.push(Step::Key(key.clone()));
                if image_key(key) && child.as_str().is_some_and(|text| same_image(text, image)) {
                    found.extend(values_path(steps));
                } else {
                    search(child, steps, image, found);
                }
                steps.pop();
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let name = item.get("name").and_then(Value::as_str).filter(|name| plain_selector(name)).map(String::from);
                steps.push(Step::Item(index, name));
                search(item, steps, image, found);
                steps.pop();
            }
        }
        _ => {}
    }
}

fn names_image(map: &serde_json::Map<String, Value>, image: &ImageRef) -> bool {
    let Some(repository) = map.get("repository").and_then(Value::as_str) else {
        return false;
    };
    let registry = map.get("registry").and_then(Value::as_str).map(|registry| registry.trim().trim_end_matches('/')).unwrap_or_default();
    let full = if registry.is_empty() || repository.starts_with(&format!("{registry}/")) { repository.to_string() } else { format!("{registry}/{repository}") };
    same_image(&full, image)
}

fn image_key(key: &str) -> bool {
    key == "image" || key.ends_with("Image")
}

fn same_image(text: &str, image: &ImageRef) -> bool {
    ImageRef::parse(text).is_some_and(|parsed| parsed.name() == image.name())
}

fn plain_selector(text: &str) -> bool {
    !text.is_empty() && !text.contains(['[', ']'])
}

fn plain_key(key: &str) -> bool {
    !key.is_empty() && key.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
}

fn values_path(steps: &[Step]) -> Option<ValuesPath> {
    let mut pointer = String::new();
    let mut key = String::new();
    for step in steps {
        match step {
            Step::Key(name) => {
                pointer.push('/');
                pointer.push_str(&name.replace('~', "~0").replace('/', "~1"));
                if !key.is_empty() {
                    key.push('.');
                }
                if plain_key(name) {
                    key.push_str(name);
                } else if name.contains('"') {
                    return None;
                } else {
                    key.push_str(&format!("\"{name}\""));
                }
            }
            Step::Item(index, name) => {
                pointer.push_str(&format!("/{index}"));
                match name {
                    Some(name) => key.push_str(&format!("[name={name}]")),
                    None => key.push_str(&format!("[{index}]")),
                }
            }
        }
    }
    (!key.is_empty()).then_some(ValuesPath { pointer, key })
}

fn binary(variable: &str, default: &str) -> PathBuf {
    std::env::var_os(variable).filter(|value| !value.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(default))
}

fn helm_env(home: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("HOME", home.to_path_buf()),
        ("HELM_CACHE_HOME", home.join("cache")),
        ("HELM_CONFIG_HOME", home.join("config")),
        ("HELM_DATA_HOME", home.join("data")),
    ]
}

fn option_value(value: &str, what: &str) -> Result<String> {
    let value = value.trim();
    if value.starts_with('-') {
        bail!("{what} {value} is not valid");
    }
    Ok(value.to_string())
}

fn chart_args(chart: &ChartRef) -> Result<Vec<String>> {
    let name = option_value(&chart.name, "chart name")?;
    let repository = option_value(&chart.repository, "chart repository")?.trim_end_matches('/').to_string();
    let version = option_value(&chart.version, "chart version")?;
    if name.is_empty() {
        bail!("the chart has no name");
    }
    let mut args = if repository.starts_with("oci://") {
        let mut reference = if repository.rsplit('/').next() == Some(name.as_str()) { repository } else { format!("{repository}/{name}") };
        if version.starts_with("sha256:") {
            reference.push('@');
            reference.push_str(&version);
            return Ok(vec![reference]);
        }
        vec![reference]
    } else if repository.starts_with("https://") || repository.starts_with("http://") {
        vec![name, "--repo".into(), repository]
    } else {
        bail!("chart {name} has no oci:// or https:// repository");
    };
    if !version.is_empty() {
        args.extend(["--version".to_string(), version]);
    }
    Ok(args)
}

fn helm_args(command: &[&str], chart: &ChartRef, options: &[&str]) -> Result<Vec<String>> {
    let mut args: Vec<String> = command.iter().map(|arg| arg.to_string()).collect();
    args.extend(chart_args(chart)?);
    args.extend(options.iter().map(|arg| arg.to_string()));
    Ok(args)
}

fn kustomize_args(directory: &Path) -> Vec<String> {
    vec!["build".into(), "--load-restrictor=LoadRestrictionsNone".into(), directory.to_string_lossy().into_owned()]
}

fn inside_repository(path: &str) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in Path::new(path.trim()).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            _ => bail!("kustomize path {path} must be relative and stay inside the repository"),
        }
    }
    Ok(clean)
}

async fn run(binary: &Path, args: &[String], env: &[(&str, PathBuf)], timeout: Duration, what: &str) -> Result<String> {
    let mut command = Command::new(binary);
    command.args(args).stdin(Stdio::null()).kill_on_drop(true);
    for (name, value) in env {
        command.env(name, value);
    }
    let output = match tokio::time::timeout(timeout, command.output()).await {
        Ok(output) => output.with_context(|| format!("could not run {}", binary.display()))?,
        Err(elapsed) => return Err(anyhow::Error::new(elapsed).context(format!("{what} timed out after {}s", timeout.as_secs()))),
    };
    if let Some(signal) = output.status.signal() {
        return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, format!("{what} was stopped by signal {signal}")).into());
    }
    if !output.status.success() {
        bail!("{what} failed: {}", error_tail(&String::from_utf8_lossy(&output.stderr), output.status));
    }
    String::from_utf8(output.stdout).with_context(|| format!("{what} printed text that is not UTF-8"))
}

fn error_tail(stderr: &str, status: ExitStatus) -> String {
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    if lines.is_empty() {
        return status.to_string();
    }
    let tail = lines[lines.len().saturating_sub(ERROR_LINES)..].join("; ");
    let count = tail.chars().count();
    if count <= ERROR_CHARS {
        return tail;
    }
    format!("...{}", tail.chars().skip(count - ERROR_CHARS).collect::<String>())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn chart(name: &str, version: &str, repository: &str) -> ChartRef {
        ChartRef { name: name.into(), version: version.into(), repository: repository.into(), source_path: None }
    }

    fn shell(script: &str) -> Vec<String> {
        vec!["-c".into(), script.into()]
    }

    #[tokio::test]
    async fn killed_and_slow_tools_keep_their_cause() {
        let killed = run(Path::new("/bin/sh"), &shell("kill -9 $$"), &[], Duration::from_secs(10), "kustomize build").await.unwrap_err();
        let cause = killed.downcast_ref::<std::io::Error>().expect("an io error");
        assert_eq!(cause.kind(), std::io::ErrorKind::Interrupted);
        assert_eq!(killed.to_string(), "kustomize build was stopped by signal 9");
        let slow = run(Path::new("/bin/sh"), &shell("sleep 5"), &[], Duration::from_millis(100), "kustomize build").await.unwrap_err();
        assert!(slow.chain().any(|cause| cause.is::<tokio::time::error::Elapsed>()));
        assert_eq!(slow.to_string(), "kustomize build timed out after 0s");
        let failed = run(Path::new("/bin/sh"), &shell("echo broken >&2; exit 1"), &[], Duration::from_secs(10), "kustomize build").await.unwrap_err();
        assert!(failed.chain().all(|cause| !cause.is::<std::io::Error>() && !cause.is::<tokio::time::error::Elapsed>()));
        assert_eq!(failed.to_string(), "kustomize build failed: broken");
    }

    #[test]
    fn collects_images_of_every_workload_kind() {
        let manifests = "---
# Source: demo/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      initContainers:
        - name: init
          image: docker.io/library/busybox:1.37
      containers:
        - name: app
          image: ghcr.io/example/app:1.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
        - name: sidecar
          image: ghcr.io/example/sidecar:2.0
---
apiVersion: batch/v1
kind: CronJob
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: job
              image: ghcr.io/example/sidecar:2.0
---
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: pod
      image: quay.io/example/pod:3
---
apiVersion: v1
kind: ConfigMap
data:
  containers: \"image: not/this:one\"
---
# only a comment
";
        assert_eq!(
            images(manifests),
            vec![
                "docker.io/library/busybox:1.37",
                "ghcr.io/example/app:1.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc",
                "ghcr.io/example/sidecar:2.0",
                "quay.io/example/pod:3",
            ]
        );
        assert!(images("").is_empty());
        assert_eq!(images("kind: Pod\nspec:\n  containers:\n    - image: a:1\n---\nbroken: [1, 2\n"), vec!["a:1"]);
    }

    #[test]
    fn builds_helm_arguments() {
        let show = |chart: &ChartRef| helm_args(&["show", "values"], chart, &[]);
        let oci = chart("app-template", "5.3.0", "oci://ghcr.io/bjw-s-labs/helm/app-template");
        assert_eq!(
            helm_args(&["template", "kodi-mcp"], &oci, &["--namespace", "ai", "--values", "/tmp/values.yaml", "--skip-tests"]).unwrap(),
            [
                "template",
                "kodi-mcp",
                "oci://ghcr.io/bjw-s-labs/helm/app-template",
                "--version",
                "5.3.0",
                "--namespace",
                "ai",
                "--values",
                "/tmp/values.yaml",
                "--skip-tests"
            ]
        );
        let oci_repository = chart("emqx-operator", "2.2.29", "oci://ghcr.io/example/charts/");
        assert_eq!(show(&oci_repository).unwrap(), ["show", "values", "oci://ghcr.io/example/charts/emqx-operator", "--version", "2.2.29"]);
        let http = chart("kube-cleanup-operator", "1.0.4", "https://charts.lwolf.org");
        assert_eq!(show(&http).unwrap(), ["show", "values", "kube-cleanup-operator", "--repo", "https://charts.lwolf.org", "--version", "1.0.4"]);
        let digest = chart("app", "sha256:abc", "oci://ghcr.io/example/app");
        assert_eq!(show(&digest).unwrap(), ["show", "values", "oci://ghcr.io/example/app@sha256:abc"]);
        assert_eq!(show(&chart("app", "", "oci://ghcr.io/example/app")).unwrap(), ["show", "values", "oci://ghcr.io/example/app"]);
        assert!(show(&chart("app", "1.0", "./charts/app")).is_err());
        assert!(show(&chart("app", "--set=x", "oci://ghcr.io/example")).is_err());
        assert!(show(&chart("--debug", "1.0", "oci://ghcr.io/example")).is_err());
    }

    #[tokio::test]
    async fn helm_template_needs_a_release_and_namespace() {
        let oci = chart("app-template", "5.3.0", "oci://ghcr.io/bjw-s-labs/helm/app-template");
        for (release, namespace) in [("", "ai"), ("kodi-mcp", " "), ("--debug", "ai")] {
            assert!(helm_template(&oci, "", release, namespace).await.is_err(), "{release} {namespace}");
        }
    }

    #[test]
    fn builds_kustomize_arguments_inside_the_repository() {
        assert_eq!(inside_repository("./k8s/apps/ai/kodi-mcp/app").unwrap(), PathBuf::from("k8s/apps/ai/kodi-mcp/app"));
        assert_eq!(inside_repository("").unwrap(), PathBuf::new());
        assert!(inside_repository("../outside").is_err());
        assert!(inside_repository("/etc").is_err());
        assert!(inside_repository("k8s/../../etc").is_err());
        let directory = Path::new("/work/repo").join(inside_repository("./k8s/apps").unwrap());
        assert_eq!(kustomize_args(&directory), ["build", "--load-restrictor=LoadRestrictionsNone", "/work/repo/k8s/apps"]);
    }

    #[test]
    fn keeps_the_end_of_error_output() {
        let status = ExitStatus::from_raw(256);
        assert_eq!(error_tail("", status), status.to_string());
        assert_eq!(error_tail("Pulled: x\n\nError: chart not found\n", status), "Pulled: x; Error: chart not found");
        assert_eq!(error_tail("a\nb\nc\nd\n", status), "b; c; d");
        let long = format!("Error: {}", "x".repeat(600));
        let tail = error_tail(&long, status);
        assert!(tail.starts_with("...") && tail.chars().count() == ERROR_CHARS + 3);
    }

    #[test]
    fn finds_where_values_set_an_image() {
        let image = ImageRef::parse("ghcr.io/example/app").unwrap();
        let values = json!({
            "image": {"repository": "ghcr.io/example/app", "tag": "1.0"},
            "controller": {"image": {"registry": "ghcr.io", "repository": "example/app", "tag": "1.0"}},
            "sidecars": [{"name": "helper", "image": "ghcr.io/example/app:2.0"}, {"image": "ghcr.io/example/app:3.0"}],
            "other": {"image": {"repository": "ghcr.io/example/other"}},
            "jobImage": "ghcr.io/example/app:4.0",
            "app.kubernetes.io/part": {"image": {"repository": "ghcr.io/example/app"}},
            "note": "ghcr.io/example/app:5.0"
        });
        let keys: Vec<String> = image_paths(&values, &image).into_iter().map(|path| path.key).collect();
        assert_eq!(keys, ["\"app.kubernetes.io/part\".image", "controller.image", "image", "jobImage", "sidecars[name=helper].image", "sidecars[1].image"]);
        let pointers: Vec<String> = image_paths(&values, &image).into_iter().map(|path| path.pointer).collect();
        assert_eq!(pointers[0], "/app.kubernetes.io~1part/image");
        assert_eq!(pointers[4], "/sidecars/0/image");
        let docker = ImageRef::parse("docker.io/bitnami/redis").unwrap();
        let bitnami = json!({"image": {"registry": "docker.io", "repository": "bitnami/redis", "tag": "7"}});
        assert_eq!(image_paths(&bitnami, &docker), vec![ValuesPath { pointer: "/image".into(), key: "image".into() }]);
        assert!(image_paths(&json!({"image": "{{ .Values.x }}"}), &image).is_empty());
    }
}
