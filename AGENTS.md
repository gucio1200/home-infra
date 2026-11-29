# home-infra

GitOps repo for a Talos Linux Kubernetes homelab. Flux reconciles `k8s/` from `main`; everything outside `k8s/` is ignored by the cluster.

## Layout

- Flux entry point: the FluxInstance in `k8s/apps/flux-system/flux-operator` syncs `k8s/apps` and creates the controllers, the `flux-system` GitRepository and the root Kustomization, which prunes and has no Orphan policy, so deleting it deletes every app. Roll back a change of the sync path by turning off `prune` on the root first, never by a plain revert.
- `k8s/apps/<namespace>/kustomization.yaml`: lists `namespace.yaml` and each `<app>/ks.yaml`; kube-system and networking also apply a few app directories directly.
- `k8s/apps/<namespace>/<app>/ks.yaml`: Flux Kustomization in `flux-system` with `targetNamespace: <namespace>`, `path: ./k8s/apps/<namespace>/<app>/app` and `sourceRef` ExternalArtifact `<namespace>-<app>`, which the `apps` ArtifactGenerator in `k8s/apps/flux-system` builds from the app directory and `k8s/components`, so an app reconciles only when its directory or `k8s/components` changes; flux-operator and flux-instance read the GitRepository directly.
- `k8s/apps/<namespace>/<app>/app/`: `kustomization.yaml`, `helmrelease.yaml`, `ocirepository.yaml`, `externalsecret.yaml`, extra files in `resources/`.
- `k8s/components/`: Kustomize Components (`volsync`, `dragonfly`, `keda/*`, `mcp-auth`).
- `k8s/bootstrap/`: Talos config for talhelper (`talos/talconfig.yaml`; generated `clusterconfig/` is gitignored), the SOPS age key secret and `helmfile.yaml`, which installs the base charts and Flux on a new cluster with the chart, version and values read from each app's `ocirepository.yaml` and `values.yaml`.
- `k8s/tools/`: one-off maintenance manifests and scripts; Flux does not apply them.
- `.github/`: Renovate repo config (`renovate.json5`, `renovate/*.json5`), the self-hosted global config the Renovate workflow passes (`renovate-global.json5`, global-only options) and the flate CI workflow (`flate test`, plus the rendered diff as a PR comment).

## Conventions

- New app: copy the shape of an existing one (e.g. `k8s/apps/ai/kodi-mcp`), add `./<app>/ks.yaml` to the namespace `kustomization.yaml` and every new file to `app/kustomization.yaml`.
- Charts: HelmRelease `chartRef` to a per-app `OCIRepository`, mostly `oci://ghcr.io/bjw-s-labs/helm/app-template`. Only when a chart has no OCI artifact, add a HelmRepository next to its HelmRelease, as `k8s/apps/database/crunchy-postgres-operator/userinit-controller` does.
- Images: pin as `tag@sha256:<digest>`; Renovate bumps them. For versions Renovate cannot detect, add a `# renovate: depName=... datasource=...` annotation; the shared regex needs `depName` first.
- Secrets: `ExternalSecret` from the `onepassword-connect` ClusterSecretStore. Never commit plain secrets. SOPS (`*.sops.yaml`, age) is only for bootstrap and the 1Password Connect credentials; a Kustomization that renders a `*.sops.yaml` sets its own `decryption` (only `onepassword-connect` today).
- Components: attach through `spec.components` in `ks.yaml` and parametrise with `postBuild.substitute` (`APP`, `VOLSYNC_CLAIM`, `VOLSYNC_CAPACITY`, ...). Never point `spec.path` at a Component directory. Before adding `postBuild.substitute`, check the app's manifests contain no literal `${`.
- Dependencies: `dependsOn` the providers an app needs, e.g. `external-secrets`, `cluster-apps-rook-ceph-cluster`, `cluster-apps-volsync-app`.
- Scheduling: only nodes labelled `feature.node.kubernetes.io/cpu-cpuid.AVX2: "true"` have AVX2; pin images that need it with that node affinity. Some nodes start Python apps about twice as slowly, so give such apps a startupProbe rather than relying on liveness delays.
- New files carry no comments and no `yaml-language-server` modeline; existing files keep theirs. `# renovate:` annotations are fine.

## Validation

- One directory: `kustomize build <dir> --load-restrictor=LoadRestrictionsNone`.
- Whole repo, as CI does: `flate test`.
- Rendered diff against `main`, as in the PR comment: `flate diff --path-orig <main checkout>`; CI skips the diff when `k8s/` is unchanged.
- Against the live cluster: build the manifests and diff them with the flux MCP `diff_kubernetes_manifest`.

## Cluster access

- `talosctl` works directly. `kubectl` needs a kubeconfig from `talosctl kubeconfig -n <one node>`; always pass `--request-timeout`.
- Live Talos and Kubernetes versions can be newer than `talconfig.yaml`; read them from the cluster before touching `k8s/bootstrap/talos`.

## Workflow

- Branch from a fresh `origin/main` and open a PR with `gh`; the owner merges. Never push to `main`.
- Commit message and PR body: a short title, then `Issue:` and `Solution:` with 1-3 one-line bullets each.
- Merging deploys. Afterwards run `flux reconcile source git flux-system -n flux-system` and `flux reconcile ks <app> -n flux-system`, then check `flux get hr -A`, the pods and Warning events.
- Never `kubectl apply`, `edit` or `patch` resources Flux manages; change git instead.
