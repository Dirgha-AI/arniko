# Docker

Arniko builds two images, and they do different jobs.

| Image | Built from | Contains | For |
| --- | --- | --- | --- |
| `arniko` | `./Dockerfile` | Arniko only, no scanner binaries | deployment: a customer runs this with the tools they provide |
| `arniko-testbed` | `Dockerfile.testbed` | Arniko with its native VEX addon, every redistributable scanner, and the vulnerability databases baked | CI and an engineer: the end-to-end suite drives the real tools |

The product image stays lean on purpose. It detects which scanners exist at
runtime and reports each absent one as `skipped` with the reason. It therefore
never claims a clean result for a tool that did not run. The testbed exists so the
same product code is exercised against real binaries, where "the secrets scanner
found the key" is a fact rather than a fixture.

## Pinned tags and digests

A release publishes one image under three tags and a digest that names the exact
manifest. The tags are pushed by the release runbook, which lives outside this
repository. No workflow here publishes them, so nothing in this tree can be read
as proof that they exist.

| Tag | Moves | Pin it when |
| --- | --- | --- |
| `:0.2.4` | never | a release is all you need to name |
| `:0.2` | with each 0.2.x patch | you want fixes without a new tag to track |
| `:latest` | with each release | you are trying the tool |

A tag can be moved. A digest cannot. A pipeline that must run the same bytes
twice pins the digest:

```bash
docker run --rm -p 3010:3010 \
  ghcr.io/dirgha-ai/arniko:0.2.4@sha256:<digest>
```

The digest is written when the image is pushed. It is therefore recorded at the
same moment and cannot be known before. The `scripts/verify-install.sh container`
command builds this image and pushes it to a local registry. It reads the digest
that push produced, then pulls the image back by that digest before running a scan
inside it.

The value it read is written to `dist-pkg/image-digest.txt`.

A rebuild of unchanged source produces a new digest, because the build layers
carry their own timestamps. Treat the digest as the identity of one build, not of
one release.

# Running Arniko in Docker

The image carries the API and the CLI. It installs no scanner binaries, so add
the ones you want in a layer of your own:

```dockerfile
FROM arniko:local
RUN apk add --no-cache python3 && pip install --break-system-packages bandit
COPY ./bin/betterleaks /usr/local/bin/betterleaks
```

```bash
docker build -t arniko .
docker run --rm -p 3010:3010 arniko
```

`GET /health` reports which scanners this container can actually run.
`GET /coverage` lists every registered adapter with its licence and whether this
deployment may run it.

## With opengrep and trivy

`docker/scanners/Containerfile` is that layer for the two scanners that cover
the most ground. It installs opengrep and trivy at the versions and SHA-256 sums
in `docker/testbed/versions.env`, so the pins live in one file. It also bakes
the trivy vulnerability database. The base image is Alpine, and opengrep is a
glibc build, so the layer adds `gcompat` for it.

```bash
docker build -t arniko:local .
docker build -t arniko:scanners --build-arg ARNIKO_IMAGE=arniko:local \
  -f docker/scanners/Containerfile .
docker run --rm -v "$PWD:/src:ro" arniko:scanners \
  node dist/cli.js scan --target /src --tools opengrep,trivy
```

The database is most of the image: about 1.9 GB of the 2.9 GB measured on
2026-12-03. Build with `--build-arg WITH_TRIVY_DB=0` to leave it out. trivy then
fetches it on the first scan, which needs the network.

A baked database ages. Set `TRIVY_SKIP_DB_UPDATE=true` to keep a scan offline. Findings from a stale
database are labelled stale, and an empty result from one is refused.

### Podman

The same files build with Podman. Pass `--format docker` to `podman build`.
Podman's default OCI format drops the `HEALTHCHECK`, and the container then
never reports healthy:

```bash
podman build --format docker -t arniko:local .
podman build --format docker -t arniko:scanners -f docker/scanners/Containerfile .
```

The base reference defaults to `localhost/arniko:local`, which is where Podman
tags a local build. Under Docker, pass `--build-arg ARNIKO_IMAGE=arniko:local`.

## Environment

| Variable | Default | Meaning |
|---|---|---|
| `ARNIKO_PORT` | `3010` | Listening port |
| `ARNIKO_DEPLOYMENT` | `self-hosted` | `self-hosted` or `hosted`; see below |
| `ARNIKO_DATABASE_URL` | — | Postgres DSN. Without it the API keeps scans in memory and `/ready` says so |
| `ARNIKO_API_KEYS` | — | Comma-separated bearer keys; without it the API is unauthenticated |
| `ARNIKO_SCAN_CONCURRENCY` | `3` | Scanners running at once |
| `ARNIKO_POLICY_RULES` | — | Post-scan policy rules file |
| `ARNIKO_SHUTDOWN_TIMEOUT_MS` | `30000` | Drain budget on SIGTERM |
| `ARNIKO_GRAPH_INDEX` | `/var/lib/arniko/graph` in this image | Where the reachability index lives. Both images set it to a directory the runtime user owns and back it with a volume, because the default (`<target>/.arniko`) is inside the scanned tree and a scan of a read-only mount cannot write there. A scan whose index cannot be opened reports `unknown` with the failure in `coverage.analysis.graph`, never a finding state derived from an analysis that did not run |

## Licences reach the deployment

A few scanners carry terms that forbid offering the software to third parties as
a hosted or managed service. Bearer CLI is Elastic License 2.0. CodeQL's terms
forbid making it "available ... as a hosted solution".

Arniko therefore sets **`ARNIKO_DEPLOYMENT=hosted`** to declare that it runs
scanners on its own infrastructure for customers. In that mode it does not run
those scanners. Each one is reported `skipped`, with its licence and the position
written for it in the reason. `/coverage` marks it `runsInThisDeployment: false`.

An adapter with no licence recorded is not run either. A missing record is not
permission.

Self-hosted, the default and how Arniko is sold today, runs everything: the
customer installs the CLI and nothing is served to a third party. Running
`pnpm start` in a customer's own cluster is still self-hosted even though it is a
server. The flag describes who the scanner serves, not where the process runs.

To add the next service-restricted tool, put `licence: { spdx, hostable: false }`
on its entry in [src/scanners/index.ts](../src/scanners/index.ts). The gate reads
that field; there is no list of names to update.

`arniko scan --all` skips any scanner marked opt-in and prints which ones and why.
That flag means everything this deployment can run. CodeQL is opt-in, since its
terms depend on the codebase's licence and on a GitHub Advanced Security plan.

An unrecognised `ARNIKO_DEPLOYMENT` value fails at startup rather than falling
back to `self-hosted`. A typo that silently chose the permissive branch is the
failure that matters.

# The testbed image

```
./scripts/e2e.sh                             # build the testbed, run the suite
docker build -f Dockerfile.testbed -t arniko-testbed .
```

## What it carries

Every version lives in one file, [`docker/testbed/versions.env`](../docker/testbed/versions.env).
The Dockerfile installs exactly those versions, and the image records them in
`/etc/arniko/testbed.json`. `tests/e2e/toolchain.test.ts` runs each binary and
compares what it reports with the pin.

A version bump is a change to that file.
Drift fails the suite instead of quietly changing what the tests mean.

| Scanner | Version | Installed as | Licence |
| --- | --- | --- | --- |
| opengrep | 2.0.0 | release binary | LGPL-2.1 |
| betterleaks | 1.10.1 | release binary | MIT |
| bearer | 2.1.3 | release binary | Elastic-2.0 |
| bandit | 1.9.4 | pip | Apache-2.0 |
| checkov | 3.4.7 | pip | Apache-2.0 |
| trivy | 0.76.2 | release binary | Apache-2.0 |
| grype | 0.122.1 | release binary | Apache-2.0 |
| trufflehog | 3.100.1 | release binary | AGPL-3.0 |
| owasp-dependency-check | 13.0.0 | release zip + JRE 21 | Apache-2.0 |
| garak | 0.17.1 | pip | Apache-2.0 |
| deepteam | 1.0.10 | pip | Apache-2.0 |
| llm-guard | 0.3.16 | pip (library) | MIT |
| promptfoo | 0.126.0 | npm | MIT |

Semgrep and Gitleaks are not in the image: the adapters moved to Opengrep and
Betterleaks, and the superseded binaries buy nothing.

The release binaries are checked against a SHA-256 pin before they are unpacked.
Since opengrep publishes cosign signatures rather than a checksum file, its pin
is the hash of the published asset. The `dependency-check` tool gets a JRE,
because without a JRE the CLI cannot start at all. The JRE is Java 21: the Debian
13 base no longer ships 17, and Dependency Check 13 runs on 21.

Each pip group gets its own virtualenv: opengrep's Python siblings (bandit,
checkov) share one, garak and deepteam another, llm-guard a third. Their
dependency trees conflict (llm-guard pins `transformers==4.51.3`, garak needs
`transformers>=5.14`) and one resolver for all of them gives up. Torch comes from
the CPU-only index, which is around 200 MB instead of the CUDA build's gigabyte.
deepteam imports `sentry_sdk` without declaring it, so `sentry-sdk` is pinned
alongside it.

The base is Debian 13 (trixie) rather than 12. The tree-sitter parser ships
prebuilt and needs `GLIBCXX_3.4.31`, and bookworm's libstdc++ has only `3.4.30`.
On a bookworm base every file fails to parse, the reachability graph answers
`no_functions_indexed`, and each finding stays `present` instead of `reachable`.
The shipped Alpine image is unaffected: its tree-sitter build loads, which
`arniko graph build` against the fixture tree confirms.

## Vulnerability databases

Two images, two rules. The testbed image bakes a database because a test that
reaches the network is a test that fails for the weather. The released image
ships none and reads the operator's. trivy-db aggregates advisories from
more than thirty feeds and does not republish their terms, so Arniko may not
redistribute it (`NOTICE`).

An air-gapped install warms its own cache with
`trivy image --download-db-only` and sets `TRIVY_CACHE_DIR`. A scan reports the
database it used, and refuses to call an empty result clean against one that is
expired. The rest of this section describes the testbed.

- The image bakes the **trivy** and **grype** databases at build time. The date
  each was built is recorded in `/etc/arniko/testbed.json`, beside the date the
  image was built.
- The image sets `TRIVY_SKIP_DB_UPDATE=true`, `TRIVY_SKIP_JAVA_DB_UPDATE=true` and
  `GRYPE_DB_AUTO_UPDATE=false`, so a scan reads the baked data and never reaches
  for the network.
- The same layout lives in the `arniko-testbed-db` volume. Docker seeds the
  volume from the image on first use, and `scripts/testbed-refresh-dbs.sh`
  updates it in place. It writes `/var/lib/arniko/db/testbed.json` inside the
  volume with the new dates. The image manifest at `/etc/arniko/testbed.json`
  records what is installed (tools, pins, build switches), and the volume manifest
  records the data. So a refreshed volume never claims a different image:

  ```
  ./scripts/e2e.sh --refresh-dbs
  ```

- `tests/e2e/toolchain.test.ts` fails when a database has no recorded date or was
  built more than `ARNIKO_TESTBED_MAX_DB_AGE_DAYS` (120 by default) before the
  image. Stale data is a test that passes for the wrong reason.

OWASP Dependency Check's NVD data is the exception. It needs an NVD API key for a
sync that finishes in reasonable time, and the NVD does not permit redistributing
a prepared copy. The image installs the tool and its JRE and documents the
refresh (`NVD_API_KEY=… scripts/testbed-refresh-dbs.sh`). It does not bake data it
cannot legitimately ship.

## Excluded, and why

| Tool | Reason |
| --- | --- |
| CodeQL | The CLI is proprietary and not redistributable; it is also opt-in under `--all` because its terms depend on the codebase's licence. |
| Snyk | Commercial service; every scan needs an account and an API token. |
| Socket | Commercial service; the adapter talks to their API. |
| Falco | A daemon that needs kernel instrumentation (eBPF or a module). A container cannot honestly provide that, so a "Falco scan" in a container would be theatre. |

The adapters do not fail on absence: each returns `skipped` with the reason, which
is what `tests/e2e/scanners-real.test.ts` asserts. Three installed scanners cannot
produce a finding in an offline testbed: `garak`, `deepteam` and `llm-guard`. They
need a model endpoint under test, and an API key to judge responses. The suite
asserts they are installed at their pins and says plainly why a real run is out of
scope here.

## Running it

```
./scripts/e2e.sh                 # build, compose up, suite, verify proof, teardown
./scripts/e2e.sh --no-build      # reuse the image
./scripts/e2e.sh --refresh-dbs   # refresh the baked databases first
./scripts/e2e.sh --keep          # leave the stack up for debugging
./scripts/e2e.sh --no-verify     # skip the docker-sandbox proof
./scripts/e2e.sh --slim          # drop the model-backed scanners and baked databases
```

The script builds `arniko-testbed:local` and starts `docker-compose.testbed.yml`
(Arniko plus `postgres:15-alpine`, the version the shipped compose uses). It runs
`tests/e2e` inside the image and the `arniko verify` proof in the `verify`
profile, then tears everything down. It exits non-zero on any failure. CI runs this
exact command.

`./scripts/e2e.sh --benchmark` scores `benchmark/corpus` after the suite with the
same image and writes `benchmark/results.json` and `docs/benchmark-report.md`. The
nightly runs it with `--benchmark-baseline`, so a case the published run caught
and this one does not fails the run. See `benchmark/README.md`.

CI picks the build from what changed. Some pull requests get the full image with
the database-backed cases. That means a change to `src/scanners/`, the
orchestrator's tool wiring, `Dockerfile.testbed`, `docker/testbed/`, `tests/e2e/`,
the testbed compose file or the lockfile. Everything else runs `--slim`.

Once a day the full image runs again with `--refresh-dbs` in its own
`Testbed nightly` workflow. That is the only run that notices a scanner or a database
drifting underneath code that did not change. It is kept separate so a red nightly
means exactly that, rather than one of six scheduled jobs failing. The split is
trigger logic in the workflow; the script is the same one.

A shell inside the running container, for debugging:

```
docker compose -f docker-compose.testbed.yml exec arniko bash
```

The compose file has three profiles: the default (`arniko` + `postgres`), `e2e`
(the suite, with the docker socket mounted) and `verify` (the proof, with the
checkout mounted at `/app`). The `verify` profile mounts the checkout because
`arniko verify` runs its check in a container on the host daemon. The daemon
resolves host paths, not the suite container's.

`tests/e2e` covers, with real binaries:

| File | What it proves |
| --- | --- |
| `toolchain.test.ts` | every pinned scanner reports its pin; the databases are baked and dated; the four excluded tools are absent |
| `secrets.test.ts` | betterleaks finds the planted AWS secret at its line, and trufflehog reports the planted Slack token unverified instead of missing it |
| `scanners-real.test.ts` | opengrep, bandit, trivy, grype, checkov and bearer each produce their own findings on planted trees |
| `graph.test.ts` | the planted command injection is `reachable` with the route it walks, and `present` with no index when the graph is off |
| `verify.test.ts` | a verifier with no sandbox says `inconclusive`; the sandboxed proof lands in the verify profile |
| `sbom.test.ts` | the SBOM validates against the published CycloneDX 1.5 schema, and a corrupted copy is rejected |
| `context.test.ts` | the manifest's published port is reported internet-facing, from the line it was read from |
| `mcp.test.ts` | a real MCP handshake, the tool list, and a scan tool call that returns the planted secret |
| `api.test.ts` | the running server answers 401 without a credential and returns the real finding by scan id with one |

## Size and build time

| Build | Size | Cold | Warm, layers cached |
| --- | --- | --- | --- |
| default (every scanner, databases baked) | 14.5 GB | 7m37s on a runner, 9m35s on a laptop | 65s |
| `--slim` (no model-backed scanners, no databases) | 3.6 GB | 2m12s | 66s |

"Cold" is an empty builder. "Warm" is the same tree again with the layers already
in the local cache. 23 of them are reused, so what is left is unpacking the image
back into the daemon. That is about a minute whatever the image weighs.

CI builds through `docker/build-push-action` with `type=gha` cache scopes, so the
reusable layers come back from the Actions cache instead of being downloaded and
installed again. Those reusable layers are the pinned toolchain and the baked
databases. The build action supplies the builder and the runtime token that
backend needs, which a `docker build` in a shell step does not have. A restore over
the network costs more than the local 65 seconds; treat it as a minute or two, and
never as a rebuild.

The full job end to end measured 12m50s on a warmed runner and 19m51s under
load, which is why its `timeout-minutes` is 40 rather than the 20-minute default.
The cap is headroom for the slow case, not a target to tune the suite against.
The build prints its own elapsed time (`== build took Ns`) so the number in a CI
log is measured rather than inferred.

The vulnerability databases dominate: trivy 1.7 GB and grype 3.4 GB. The
model-backed scanners are next at 3.6 GB: garak and deepteam 2.1 GB, llm-guard
1.5 GB. Then come the two node module trees (1.1 GB) and the Python virtualenv
(0.6 GB). The release binaries and the docker client are 0.9 GB, the JRE 0.2 GB
and the Dependency Check distribution 32 MB.

Passing `--build-arg WITH_DATABASES=0` removes the databases, and passing
`--build-arg WITH_LLM_SCANNERS=0` removes the model-backed scanners. The manifest
records which switches were used, and the suite checks itself against that rather
than a hardcoded list.

## Adding a scanner

1. Add the version (and checksum, for a release binary) to
   `docker/testbed/versions.env`.
2. Add the install line to the matching stage in `Dockerfile.testbed`.
3. Add the tool to `scripts/testbed-manifest.mjs` so it is recorded and checked.
4. Add a case to `tests/e2e/scanners-real.test.ts` that names the finding it
   expects, not the shape of the output.
