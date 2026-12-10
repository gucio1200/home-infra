# remediator

A Kubernetes operator that turns Kubescape findings into reviewed GitOps pull requests.
It researches every fix (newer upstream build, Copa-patched image, values or pod change), lets an LLM pick among the researched options, opens the pull request and checks the rollout after you merge it.
Every step is a custom resource, so `kubectl get` shows what it does and why.

## Flow

```text
Finding -> Remediation -> Research -> Analysis -> Patch -> Proposal -> Verification
```

| Step | What happens |
|------|--------------|
| Finding | A source module reports vulnerable images or failed posture controls, with the workloads that run them. |
| Remediation | One per image repository or workload. It drives the steps below and keeps the phase history. |
| Research | Evidence (scans, locations in the repository) and ranked options from the action modules. |
| Analysis | Optional. An LLM analyst picks one researched option; without analysts the best-ranked option that needs no judgment is used. |
| Patch | Only for an image patch: the patcher builds and pushes a patched image. |
| Proposal | The gate re-applies the change on the latest base branch, checks it and opens the pull request (in dry run it only stores the diff). |
| Verification | After the merge it waits for Flux or Argo CD to roll out the change and opens a revert pull request if the rollout fails. |

Child resources share the Remediation's name, so `kubectl get research,analysis,proposal <name>` shows one target end to end.

## Quick start

Needs the Kubescape operator (vulnerability and configuration scans) and Flux or Argo CD.

1. Install the chart. Helm creates the CRDs on the first install.

   ```sh
   helm install remediator oci://ghcr.io/gucio1200/charts/remediator \
     --namespace remediator --create-namespace \
     --set 'secrets={remediator-github}'
   ```

2. Give the operator access to the GitOps repository. A GitHub App is recommended: Contents, Pull requests and Actions read and write; Checks, Commit statuses and Metadata read; no Workflows permission, because the operator never writes `.github/`. Install it on the repository and store its credentials.

   ```sh
   kubectl -n remediator create secret generic remediator-github \
     --from-literal=app-id=<app id> \
     --from-literal=installation-id=<installation id> \
     --from-file=private-key=<app>.private-key.pem
   ```

   A token with the same permissions works too, stored under the key `token`. The same credentials read upstream release notes. Without `credentialsSecret` the operator reads a public repository anonymously, which works only in dry run.

3. Apply a policy. It starts in dry run: the operator researches and gates every fix and stores the diff, but opens no pull request until you set `dryRun: false`.

   ```sh
   kubectl -n remediator apply -f examples/policy-minimal.yaml
   ```

`examples/policy-full.yaml` shows every module: LiteLLM and kagent analysts with routing, Copa patching, Discord notifications and limits. The operator pulls and scans images without registry credentials, so the packages under `patching.registryPrefix` (for example `ghcr.io/<owner>/patched/...`) must be public; scans of private ones fail. With the policy in Helm values (`--set-file` or a values file with `policy:`) the chart renders it and grants the Secrets it names, so `secrets` is only for a policy kept outside the chart.

## Reading the status

| Command | Shows |
|---------|-------|
| `kubectl get remediator -A` | Every remediator resource (they share the `remediator` category). |
| `kubectl get rpol` | The policy: ready, dry run, targets, open pull requests, waiting, failed and a message naming what is missing. |
| `kubectl get rem` | One line per target: phase, chosen action, pull request number and a plain-English message. `-o wide` adds risk and the next evaluation. |
| `kubectl describe rem <name>` | The event timeline and the last 20 phase changes in `status.history`. |
| `kubectl get proposal <name> -o yaml` | The gate results (`status.gate`), the diff (`status.diff`) and the pull request. |
| `kubectl get fnd,rsch,anl,rpatch,rver` | Findings, research, analyses, patches and verifications. |

Metrics on `:8080/metrics` (OpenMetrics):

| Metric | Labels |
|--------|--------|
| `remediator_remediations` | `phase` |
| `remediator_open_pull_requests` | |
| `remediator_findings` | `source`, `kind`, `severity` |
| `remediator_transitions_total` | `phase`, `action` |
| `remediator_reconciles_total` | `controller`, `result` |

`metrics.serviceMonitor.enabled=true` adds a ServiceMonitor; `dashboard.enabled=true` adds a Grafana dashboard ConfigMap labelled `grafana_dashboard: "1"` for the Grafana sidecar.

## Modules

Every capability sits behind a trait in `src/modules/<kind>/mod.rs`.

| Kind | Modules | Trait | Registered in |
|------|---------|-------|---------------|
| Sources | Kubescape | `Source` | `sources/mod.rs` `all()` |
| Platforms | Flux, Argo CD | `Platform` | `platforms/mod.rs` `all()`; `select()` picks by `platform` |
| Actions | image bump, image patch, values override, chart bump, hardening, network policy, exception, wait | `ActionModule` | `actions/mod.rs` `all()` |
| Analysts | OpenAI-compatible, kagent A2A | `Analyst` | `analysts/mod.rs` `build()` |
| Forges | GitHub | `Forge` | `forges/mod.rs` `build()` |
| Patchers | Copa workflow | `Patcher` | `patchers/mod.rs` `select()` |
| Notifiers | Discord | `Notifier` | `notifiers/mod.rs` `notify()` |

To add a module:

1. Implement the kind's trait in a new file next to the existing modules, with unit tests.
2. Register it in that kind's `mod.rs`: add it to `all()`, or to the `match` in `build()`, `select()` or `notify()`.
3. If the policy selects it by `type`, `provider` or `platform`, add the variant in `src/api/policy.rs` and regenerate the CRDs: `cargo run -- crds > chart/crds/remediation.yaml`. CI fails when that file drifts from the code.

## Policy reference

One `RemediationPolicy` per operator, named by the `POLICY` setting (chart value `policyName`, default `default`), in the operator's namespace.

| Field | Default | Meaning |
|-------|---------|---------|
| `dryRun` | `true` | Gate and store diffs, open no pull requests. |
| `repository.provider` | `github` | Forge module. |
| `repository.owner`, `repository.name` | required | The GitOps repository. |
| `repository.baseBranch` | `main` | Branch the pull requests target. |
| `repository.pathPrefix` | `""` | Only files under this path are read and changed. |
| `repository.branchPrefix` | `remediation/` | Prefix of the pull request branches. |
| `repository.credentialsSecret` | `""` | Secret with `token`, or `app-id`, `installation-id` and `private-key` of a GitHub App. Empty reads a public repository anonymously, which works only with `dryRun: true`. |
| `platform` | `Auto` | `Auto`, `Flux` or `ArgoCD`; `Auto` uses every platform it detects. |
| `sources.kubescape.enabled` | `true` | Read Kubescape results. |
| `sources.kubescape.vulnerabilities` | `true` | Image vulnerability findings. |
| `sources.kubescape.posture` | `true` | Failed posture controls. |
| `sources.kubescape.postureMinimumSeverity` | `Medium` | Lowest control severity that counts. |
| `sources.excludeNamespaces` | `[]` | Workloads in these namespaces are ignored. |
| `actions.imageBump`, `imagePatch`, `chartBump`, `valuesImageOverride`, `hardening`, `networkPolicy`, `exception` | `Propose` | `Disabled`, `DryRun` or `Propose`. `dryRun: true` turns every `Propose` into `DryRun`; `imagePatch` stays off without `patching`. |
| `patching.type` | `CopaWorkflow` | Patcher module. |
| `patching.registryPrefix` | required | Registry path the patched images are pushed to; the packages must be public, because scans pull without credentials. |
| `patching.workflow` | required | Workflow file the forge dispatches. |
| `patching.gitRef` | `main` | Ref the workflow runs on. |
| `analysts[].name`, `endpoint` | required | Analyst name and URL. |
| `analysts[].type` | `OpenAI` | `OpenAI` (chat completions, e.g. LiteLLM) or `Kagent` (A2A agent URL). |
| `analysts[].model` | none | Model name for OpenAI-compatible endpoints. |
| `analysts[].credentials` | none | `name` and `key` of a Secret holding the API key. |
| `analysts[].timeoutSeconds` | `300` | Time limit of one analysis. |
| `routing.defaultAnalyst` | first analyst | Analyst for ordinary decisions. |
| `routing.deepAnalyst` | `defaultAnalyst` | Analyst for options that need judgment, such as major updates or pod changes. |
| `limits.maxOpenPullRequests` | `5` | Open pull requests at once. |
| `limits.evaluationIntervalHours` | `24` | Re-evaluation of settled targets. |
| `limits.scanTimeoutSeconds` | `900` | One Grype scan. |
| `limits.verificationMinutes` | `30` | Rollout wait after a merge. |
| `limits.exceptionMaxDays` | `30` | Longest exception expiry. |
| `limits.patchTimeoutMinutes` | `60` | One patch build. |
| `notifications[]` | `[]` | `type: Discord` with `secret.name` and `secret.key` of the webhook URL. |

The Copa workflow lives in the GitOps repository; the operator only dispatches it. It gets the input `image` (the base image with its digest), must set `run-name: Copa Patch ${{ inputs.image }}` so the operator finds its run, and pushes `<registryPrefix>/<registry>/<repository>:<tag>-patched`, for example `ghcr.io/example/patched/docker.io/library/python:3.15-alpine-patched`.

Operator settings are environment variables; the chart sets `POLICY`, `CONTROLLERS` and `METRICS_PORT`, and `extraEnv` sets the rest: `POLICY` (`default`), `CONTROLLERS` (comma-separated subset of `sources,policy,remediation,research,analysis,patch,proposal,verification`; empty runs all), `RESYNC_SECONDS` (`900`), `METRICS_PORT` (`8080`), `GRYPE_PATH` (`grype`), `HELM_PATH` (`helm`), `KUSTOMIZE_PATH` (`kustomize`), `WORK_DIR` (`/tmp/remediator`).

## Safety

- Dry run by default: nothing reaches the repository until `dryRun: false`.
- Gate checks: every proposal is re-applied on the latest base branch and each check lands in `status.gate`; a failed check blocks the pull request.
- Public repositories: pull request titles, bodies and branch names go through a text sanitizer, so vulnerability ids, counts, IP addresses and internal hostnames stay in the in-cluster status.
- Nothing merges by itself: the operator opens pull requests and a person merges them; a failed rollout gets a revert pull request, which also waits for review.
- Exceptions stay in the cluster: the exception action applies a Kubescape `ClusterSecurityException` labelled `remediation.gucio1200.github.io/remediation=<name>`, with an expiry of at most `limits.exceptionMaxDays`, and never commits it. The chart grants that only with `exceptions.enabled=true`.
- Least privilege: read-only access to workloads, network objects, GitOps objects and Kubescape results; writes only to its own resources and events in its namespace; Secrets only by name.
- No registry credentials: images, including patched ones, are pulled anonymously, so patched images must live in public packages.

## Chart

| Value | Default | Meaning |
|-------|---------|---------|
| `image.repository`, `image.tag`, `image.digest` | `ghcr.io/gucio1200/remediator`, appVersion, none | Image; published charts pin the digest. |
| `policyName` | `default` | Policy the operator reads. |
| `policy` | `{}` | Policy spec rendered as a RemediationPolicy. |
| `secrets` | `[]` | Extra Secret names the operator may read. |
| `controllers` | `[]` | Subset of controllers to run; empty runs all. |
| `logLevel` | `info` | `RUST_LOG` filter. |
| `exceptions.enabled` | `false` | Allow ClusterSecurityException writes. |
| `resources` | 100m and 1Gi requested, 6Gi limit | A Grype scan peaked at 2.6 GiB for a 2 GiB compressed image and at 5.1 GiB for a 7 GiB one. The operator runs two scans at once, and running out of memory restarts the whole container. |
| `storage.tmpSizeLimit` | `16Gi` | emptyDir for the unpacked layers of the images being scanned, two at a time: 5.9 GiB for a 2 GiB compressed image, 18.6 GiB for a 7 GiB one. Going over evicts the pod. |
| `storage.cacheSizeLimit` | `16Gi` | emptyDir for the Grype database (3.5 GiB). An update keeps the old copy until the new one is in place, and two scans updating at once peaked at 10.6 GiB. |
| `metrics.serviceMonitor.enabled` | `false` | ServiceMonitor for the Prometheus Operator. |
| `dashboard.enabled` | `false` | Grafana dashboard ConfigMap. |

Helm does not upgrade CRDs; after an upgrade run `kubectl apply --server-side -f chart/crds/remediation.yaml`, or let Flux do it with `install.crds` and `upgrade.crds` set to `CreateReplace`.

## Build and release

```sh
docker build -t remediator remediator
docker run --rm remediator crds
docker run --rm -v "$PWD:/repo:ro" remediator plan --image ghcr.io/example/app:1.0.0@sha256:<digest> --repo /repo
```

`.github/workflows/remediator.yaml` runs `cargo test` and the CRD drift check on pull requests. Pushes to `main` publish `ghcr.io/<owner>/remediator:<short sha>` and `:main`, signed keyless with cosign, and the chart to `oci://ghcr.io/<owner>/charts/remediator` with the image digest pinned. Each build publishes the chart as `Chart.yaml`'s major and minor plus the workflow run number, so every version is new and Renovate can follow it.

```sh
cosign verify ghcr.io/gucio1200/remediator:main \
  --certificate-identity https://github.com/gucio1200/home-infra/.github/workflows/remediator.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
