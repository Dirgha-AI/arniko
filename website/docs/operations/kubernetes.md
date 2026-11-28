# Kubernetes

Arniko runs in two shapes on a cluster. A server that accepts scans over HTTP, and an operator that scans on a schedule and writes the result into custom resources.

Both share one rule. A scan that could not run is reported as failed. It is never reported as a scan that found nothing.

## The server

The server accepts scan requests, keeps a history and serves the contract document over HTTP.

```bash
ARNIKO_API_KEYS="$ARNIKO_API_KEY" arniko dashboard --port 3010
```

`GET /health` reports where the history lives and whether a restart would lose it. Without a database the history is in memory, and `durable` is false. See [server mode](../reference/http-api.md) for the routes.

A pod that serves scans should set `ARNIKO_DATABASE_URL` so that history outlives the pod. Without it, a rolling update silently discards every scan the pod recorded.

## The operator

The operator watches `ArnikoScan` resources and runs the schedule each one names.

```bash
kubectl apply -f deploy/operator/crd.yaml
kubectl apply -f deploy/operator/rbac.yaml
kubectl apply -f deploy/operator/deployment.yaml
```

```yaml
apiVersion: arniko.dirgha.ai/v1alpha1
kind: ArnikoScan
metadata:
  name: payments-api
  namespace: security
spec:
  target: /srv/sources/payments-api
  schedule: "0 3 * * *"
```

```bash
kubectl get ascan -n security
NAME           PHASE       ANALYSED   FINDINGS   NEXT
payments-api   Failed      false                 2026-11-25T03:00:00Z
```

`ANALYSED` false means no scanner completed, so the run examined nothing. `FINDINGS` is empty rather than zero, and the condition carries the reason.

The operator writes one of six reasons: `ScanRunning`, `ScanCompleted`, `ScanFailed`, `NothingAnalysed`, `InvalidSpec`, `Interrupted`.

No manifest in this repository has been applied to a real cluster. The CRD schema, the RBAC grants and the status write are tested against fakes, so an API server's acceptance of them is unverified. `docs/kubernetes.md` has the commands to check it in a minute.

## What the operator needs

| Resource | Why |
|---|---|
| Read on `arnikoscans` | To see the schedules |
| Patch on `arnikoscans/status` | To record the result |
| A read-only volume holding the sources | `spec.target` is a path on that volume |

The Role in `deploy/operator/rbac.yaml` is namespaced. The operator has no reason to read a namespace it does not scan.

## Failure behaviour

An unreachable API server fails the reconcile pass and logs the address. The operator retries on the next interval and writes nothing while it cannot reach the cluster. A status on a resource is always a status some process was able to record.

A resource left `Running` by a process that stopped is marked `Failed` with reason `Interrupted` on the next pass. It is not left as a scan in progress forever.
