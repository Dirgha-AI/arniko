# Deployment context

`arniko context` answers one question about a finding: **is the code it lives in
reachable from the internet, from the cluster, or from nowhere?** The answer is
measured from files in the repository — Kubernetes manifests, docker-compose
files and Dockerfiles — so it needs no cloud credentials and no cluster access.

```bash
arniko context --target .
arniko context --target . --format json
arniko context --target . --findings results.json
```

## The factor

The exposure factor is the one the scoring contract defines
(`plans/ARNIKO-BUSINESS.md` §2):

| Value | Meaning | Measured from |
|---|---|---|
| 1.0 | internet-facing | `LoadBalancer` or `NodePort` Service, Ingress on a public controller, `hostNetwork`, `hostPort`, or a published container port |
| 0.7 | internal, authenticated | ClusterIP or compose-internal, with an authentication gate on the route |
| 0.4 | internal, no auth boundary | reachable inside the cluster only, no gate found |
| 0.1 | deployed, reachable from nowhere | the workload exists and no manifest publishes it |
| 0.5 | unknown | nothing was measured, or no service claims the file |

Two consequences worth knowing:

- **Unknown is 0.5, never 0.** A file no manifest claims scores 0.5 rather than 0.1. From inside the tree, "no
  deployment found here" and "deployed outside this repository" look the same, and
  a low number would read as safety.
- **An authentication gate is evidence, not absolution.** A public Ingress with an
  auth annotation is still 1.0. The strength of the gate (`user`, `policy`,
  `transport`) is recorded next to the factor, so a reader can judge it. A service
  mesh's mTLS counts as transport authentication only, because it authenticates the
  calling workload and not the person behind it.
- **A mesh sidecar is not an authentication boundary.** Injection is reported
  under `mesh:` and changes no factor, because an Istio sidecar in the default
  PERMISSIVE mode accepts plaintext. Only a PeerAuthentication in STRICT mode
  that selects the workload — or an AuthorizationPolicy that selects it — counts,
  and a workload-scoped policy overrides the namespace default for the workloads
  it selects.

Every conclusion carries the `manifest:line` it came from, in the printed report
and in the JSON.

## What is read

| Source | Read | Not read |
|---|---|---|
| Kubernetes | Service type and external IPs, Ingress class/hosts/paths/default backend/annotations, `hostNetwork`, `hostPort`, securityContext, host namespaces, hostPath volumes, capabilities, env from Secrets, NetworkPolicy, PeerAuthentication, AuthorizationPolicy | Helm and Kustomize templates before rendering (reported as not analysed), live cluster state |
| compose | `ports` (short and long syntax), `expose`, `network_mode`, `networks`, `privileged`, `cap_add`, `user`, `pid`/`ipc`, volumes, `environment`, `env_file`, YAML anchors and merge keys | `.env` files (reported, not read) |
| Dockerfile | final-stage `USER`, `EXPOSE`, `ENV`, `ARG` in every stage | the image itself, layer contents |

A Helm chart source that has not been rendered is reported under "Not analysed";
`helm template` it into the tree first.

## Mapping services to code

A factor only reaches a finding once a service is joined to a directory. Three
joins are tried, strongest first:

1. `arniko-context.json` at the analysed root:

   ```json
   {
     "serviceMap": {
       "shop/web": "apps/storefront",
       "postgres": ["services/db", "db"],
       "monorepo": "."
     }
   }
   ```

   A list names every directory the service's code lives in; findings are matched
   against all of them, and the deepest match wins. `.` is the repository root.

2. The compose `build:` context, when a service is built from the repository.
3. The image repository against package names and directory names
   (`ghcr.io/acme/orders-api:2.0` → `orders-api`).
4. The service name against directory names (`api` → `src/api`).

When none applies the service's code is **unknown** and its findings stay at 0.5.
A guessed join would attribute one service's exposure to another service's code.

## Using the code graph (optional)

`buildTopology(root, { entryPoints })` accepts the entry points from `arniko
graph` (`Graph.entries`). They are a hint, not a dependency — nothing here
imports `src/graph`:

- a tie between two directories with the same name goes to the one that serves
  traffic (`services/api` over `lib/api`);
- the report shows which file answers a route (`entry points: services/api/src/server.ts`);
- an internet-facing service mapped to code with no HTTP entry point gets a
  warning, because the mapping may name the library rather than the handler.

Without hints the mapping falls back to paths alone and claims nothing about
entry points.

## Wiring into scoring

`src/context/scoring-adapter.ts` states the interface the scoring engine needs
(`ExposureProvider.resolve({ path }) → { factor, label, measured, provenance }`)
and implements it today. When `src/scoring` lands, register the provider and the
exposure factor stops being assumed:

```ts
const providers = [new AssumedExposureProvider(), await ManifestExposureProvider.load(root)];
```

## Limits

- Manifests describe intent. A Service of type `LoadBalancer` may be given an
  internal address by an annotation or cloud policy this analysis cannot see; a
  node may have no public address. Where the manifest cannot settle the question,
  the note on the evidence says so and the basis is marked `inferred`.
- `EXPOSE` in a Dockerfile publishes nothing. It is reported as documentation.
- A credential is reported by field and length only. A substituted value is
  redacted in full, default included, because `${PASSWORD:-hunter2}` carries a
  working password.
- Reachability is per workload, not per route: the report names every route it
  found, and the strongest one decides the factor.
