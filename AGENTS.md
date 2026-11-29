# home-infra

GitOps repo for a Talos Linux Kubernetes homelab. Flux reconciles `k8s/` from `main`; everything outside `k8s/` is ignored by the cluster.

## Layout

- `k8s/flux/`: Flux entry point, synced by the FluxInstance in `k8s/apps/flux-system/flux-operator`, which also creates the `flux-system` GitRepository, the root Kustomization and the controllers; `apps.yaml` is the `apps` Kustomization for `k8s/apps` and patches SOPS decryption into every child Kustomization.
- `k8s/apps/<namespace>/kustomization.yaml`: lists `namespace.yaml` and each `<app>/ks.yaml`.
- `k8s/apps/<namespace>/<app>/ks.yaml`: Flux Kustomization in `flux-system` with `targetNamespace: <namespace>`, `path: ./k8s/apps/<namespace>/<app>/app` and `sourceRef` ExternalArtifact `<namespace>-<app>`, which the `apps` ArtifactGenerator in `k8s/apps/flux-system` builds from the app directory and `k8s/components`, so an app reconciles only when its own files change.
- `k8s/apps/<namespace>/<app>/app/`: `kustomization.yaml`, `helmrelease.yaml`, `ocirepository.yaml`, `externalsecret.yaml`, extra files in `resources/`.
- `k8s/components/`: Kustomize Components (`volsync`, `dragonfly`, `keda/*`, `mcp-auth`).
- `k8s/bootstrap/`: Talos config for talhelper (`talos/talconfig.yaml`; generated `clusterconfig/` is gitignored), the SOPS age key secret and `helmfile.yaml`, which installs the base charts and Flux on a new cluster with the chart, version and values read from each app's `ocirepository.yaml` and `values.yaml`.
- `k8s/tools/`: one-off maintenance manifests and scripts; Flux does not apply them.
- `.github/`: Renovate config (`renovate.json5`, `renovate/*.json5`) and the flate CI workflow (`flate test`, plus the rendered diff as a PR comment).

## Conventions

- New app: copy the shape of an existing one (e.g. `k8s/apps/ai/kodi-mcp`), add `./<app>/ks.yaml` to the namespace `kustomization.yaml` and every new file to `app/kustomization.yaml`.
- Charts: HelmRelease `chartRef` to a per-app `OCIRepository`, mostly `oci://ghcr.io/bjw-s-labs/helm/app-template`. Only when a chart has no OCI artifact, add a HelmRepository next to its HelmRelease, as `k8s/apps/database/crunchy-postgres-operator/userinit-controller` does.
- Images: pin as `tag@sha256:<digest>`; Renovate bumps them. For versions Renovate cannot detect, add a `# renovate: datasource=... depName=...` annotation.
- Secrets: `ExternalSecret` from the `onepassword-connect` ClusterSecretStore. Never commit plain secrets. SOPS (`*.sops.yaml`, age) is only for bootstrap.
- Components: attach through `spec.components` in `ks.yaml` and parametrise with `postBuild.substitute` (`APP`, `VOLSYNC_CLAIM`, `VOLSYNC_CAPACITY`, ...). Never point `spec.path` at a Component directory. Before adding `postBuild.substitute`, check the app's manifests contain no literal `${`.
- Dependencies: `dependsOn` the providers an app needs, e.g. `external-secrets`, `cluster-apps-rook-ceph-cluster`, `cluster-apps-volsync-app`.
- Scheduling: only nodes labelled `feature.node.kubernetes.io/cpu-cpuid.AVX2: "true"` have AVX2; pin images that need it with that node affinity. Some nodes start Python apps about twice as slowly, so give such apps a startupProbe rather than relying on liveness delays.
- New files carry no comments and no `yaml-language-server` modeline; existing files keep theirs. `# renovate:` annotations are fine.

## Validation

- One directory: `kustomize build <dir> --load-restrictor=LoadRestrictionsNone`.
- Whole repo, as CI does: `FLATE_SOURCE_ROOT=flux-system/flux-system=. flate test`.
- Rendered diff against `main`, as in the PR comment: `FLATE_SOURCE_ROOT=flux-system/flux-system=. flate diff --base origin/main`; it covers what the app Kustomizations render, not the root layer.
- Against the live cluster: build the manifests and diff them with the flux MCP `diff_kubernetes_manifest`.

## Cluster access

- `talosctl` works directly. `kubectl` needs a kubeconfig from `talosctl kubeconfig -n <one node>`; always pass `--request-timeout`.
- Live Talos and Kubernetes versions can be newer than `talconfig.yaml`; read them from the cluster before touching `k8s/bootstrap/talos`.

## Workflow

- Branch from a fresh `origin/main` and open a PR with `gh`; the owner merges. Never push to `main`.
- Commit message and PR body: a short title, then `Issue:` and `Solution:` with 1-3 one-line bullets each.
- Merging deploys. Afterwards run `flux reconcile source git flux-system -n flux-system` and `flux reconcile ks <app> -n flux-system`, then check `flux get hr -A`, the pods and Warning events.
- Never `kubectl apply`, `edit` or `patch` resources Flux manages; change git instead.
