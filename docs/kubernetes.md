# Kubernetes operator

`arniko operator` watches `ArnikoScan` resources in one namespace. It scans on the schedule each resource names and records the result in the resource's status.

## Install

```bash
kubectl apply -f deploy/operator/crd.yaml
kubectl apply -f deploy/operator/rbac.yaml
kubectl apply -f deploy/operator/deployment.yaml
kubectl apply -f deploy/operator/networkpolicy.yaml
kubectl apply -f deploy/operator/example-scan.yaml
```

The Role grants read on `arnikoscans` and patch on `arnikoscans/status` in one namespace. It is not a ClusterRole. An operator that can read every namespace needs a reason, and this one has none.

The Deployment runs one replica on purpose. Two operators would both see the same resource as due and scan it twice. Leader election is not written, so the manifest does not ask for it.

The pod runs hardened. It drops every capability, cannot escalate privilege, and mounts its root filesystem read-only. Seccomp is `RuntimeDefault`, CPU is capped at two cores, and memory is capped at 2Gi. The image is pinned by digest, and the manifest sets `automountServiceAccountToken: false`.

The operator still reads the API through a projected service account token with an hourly expiry. `deploy/operator/networkpolicy.yaml` selects the operator pods, accepts no ingress, and allows egress only to DNS and HTTPS. HTTPS covers the Kubernetes API and a container registry when a resource scans an image.

The image reference is `dirgha/arniko:0.4.1@sha256:0a22b9ac44e9a28b88bd6b715a2da1a614af11457c49391023adbe8c769268f7`. The digest is the manifest digest of the image built from this tree, recorded in `dist-pkg/image-digest.txt` by `scripts/verify-install.sh container`. The release runbook updates it when the release image is pushed.

## A resource

```yaml
apiVersion: arniko.dirgha.ai/v1alpha1
kind: ArnikoScan
metadata:
  name: payments-api
  namespace: security
spec:
  target: /srv/sources/payments-api
  schedule: "0 3 * * *"
  tools: [opengrep, trivy, betterleaks]
```

`target` is a path inside the operator's read-only `/srv/sources` mount, or a container image reference. `schedule` is five-field cron in UTC. Leave `schedule` out for a single run: the resource runs once per spec generation, and editing the spec runs it again.

`tools` is optional and defaults to five scanners. `suspend: true` stops scheduling and leaves the recorded status alone.

## What the status says

```bash
kubectl get ascan -n security
```

```
NAME           PHASE       ANALYSED   FINDINGS   NEXT
payments-api   Succeeded   true       14         2026-11-25T03:00:00Z
legacy-api     Failed      false                 2026-11-25T03:00:00Z
```

`ANALYSED` is the column that matters. `false` means no scanner completed, so the run examined nothing. `FINDINGS` is empty in that case, and `status.lastRun.findings` is null. It is never zero.

The full status carries three things.

- `phase`: `Pending`, `Running`, `Succeeded` or `Failed`.
- `lastRun`: the scan id, timing, per-scanner counts, findings by severity, and the error when there is one.
- `conditions`: `ScanSucceeded` and `Ready`, each with a reason. The reasons are `ScanRunning`, `ScanCompleted`, `ScanFailed`, `NothingAnalysed`, `InvalidSpec` and `Interrupted`.

## Failures

| Situation | Phase | Reason |
|---|---|---|
| Every scanner ran and none found anything | `Succeeded` | `ScanCompleted` |
| A scanner failed and none completed | `Failed` | `NothingAnalysed` |
| A run failed after some scanners reported | `Failed` | `ScanFailed` |
| The spec names no target, a target this container cannot see, or a schedule that never fires | `Failed` | `InvalidSpec` |
| A run is in progress, so the condition answers Unknown | `Running` | `ScanRunning` |
| A previous operator process stopped mid-run | `Failed` | `Interrupted` |

A resource the operator cannot read is refused with the reason on the resource. It is never skipped silently, because a skipped resource looks like a healthy one.

## Verify on a cluster

Nothing in this repository has applied these manifests to a real cluster. The CRD's structural schema, the RBAC grants and the `json-patch+json` status write are tested against fakes and compared with the code. Whether an API server accepts them is unverified, so check it before you rely on it.

```bash
kubectl apply -f deploy/operator/crd.yaml
kubectl apply -f deploy/operator/rbac.yaml
kubectl apply -f deploy/operator/example-scan.yaml
kubectl get ascan -n security -w
```

A correct result is a row whose `PHASE` moves from `Running` to `Succeeded` or `Failed`, and whose `ANALYSED` column says `true` or `false`. If the CRD is rejected, the error names the field and that is a defect in `deploy/operator/crd.yaml`, not in your cluster.

To see the second half of the rule, point a resource at a path that does not exist:

```bash
kubectl patch ascan payments-api -n security --type merge -p '{"spec":{"target":"/srv/sources/not-here"}}'
kubectl get ascan payments-api -n security -o jsonpath='{.status.phase}{"\n"}{.status.conditions[0].reason}{"\n"}'
```

The correct answer is `Failed` and `InvalidSpec`. An `InvalidSpec` here means the operator refused the path instead of scanning an empty tree.

## Running a pass by hand

```bash
arniko operator --namespace security --once
```

One reconcile pass, then exit. The exit code is 1 when the pass could not be completed, which covers an unreachable API server and a refused status patch. A CronJob that runs this pass will surface a broken operator instead of hiding it.

The operator asks the API who it is before its first pass. A deployment with a bad token, an untrusted CA or a missing permission exits 1 with the address that refused it, rather than looping over a namespace it cannot read.

The liveness and readiness probes run `arniko operator --namespace security --check`. The command makes the startup identity call and exits without running a scan. A pod is ready only when its credential, CA and permission answer. An unreachable API marks the pod not ready, and no status is written while it stays unreachable.

## Configuration

| Variable | Meaning |
|---|---|
| `ARNIKO_KUBERNETES_API_URL` | Overrides the in-cluster address. |
| `ARNIKO_KUBERNETES_TOKEN` | Overrides the mounted service account token. |
| `ARNIKO_KUBERNETES_CA_FILE` | Overrides the mounted cluster CA. |
| `ARNIKO_KUBERNETES_CA=insecure` | Skips certificate verification. Only for a test cluster, and only when typed out. |
| `ARNIKO_SCAN_CONCURRENCY` | Scanner fan-out inside one scan. Defaults to 1. The operator reconciles one resource at a time, so this does not run two scans at once. |

In a cluster, the token and CA are read from `/var/run/secrets/kubernetes.io/serviceaccount/`. A missing token stops the operator rather than letting it call the API anonymously.
