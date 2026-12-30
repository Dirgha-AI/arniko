# Installing Arniko v0.4.1 with no network

Three artifacts, three different situations. Read the one that matches yours, and
read the caveats in its section: they are the difference between an install that
works and one that only looks like it did.

For a regulated install that needs signed rules and databases, `arniko bundle`
is the signed path: one verified archive for the rule packs, credential pack,
feeds, advisory database and SBOM. Its runbook is `docs/enterprise-bundle.md`.

Everything below was run on the built artifacts, not on the tree. The commands are
the ones that produced the output quoted. Rebuild the artifacts from the tagged
tree with `scripts/package.sh`.

## What is in each artifact

| Artifact | Needs | Report stamps | Scans |
| --- | --- | --- | --- |
| `arniko-v0.4.1-image.tar.gz` | Docker, nothing else | `arniko.command-injection.python` | Yes — engine, rule pack and syntax engine are all inside |
| `arniko-0.4.1-offline.tar.gz` | Node 22.13+ | the same | Yes, and the scanners it can reach on the host `PATH` |
| `dirgha-arniko-0.4.1.tgz` | a registry or a warm npm cache | the same | the same, once its dependencies resolve |

## Option A — the container image (nothing reaches the network)

Self-contained: the built CLI, the first-party rule pack at `/app/rules/first-party`,
the opengrep binary that pack is written for, the schema and the wasm gate.

```sh
sha256sum -c SHA256SUMS
docker load -i arniko-v0.4.1-image.tar.gz
docker run -d --name arniko \
  -e ARNIKO_API_KEYS="$(openssl rand -hex 24)" \
  -e ARNIKO_GRAPH_INDEX=/var/lib/arniko/graph \
  -v arniko-graph:/var/lib/arniko \
  -p 3010:3010 \
  arniko:v0.4.1
curl -fsS http://127.0.0.1:3010/health
```

`ARNIKO_GRAPH_INDEX` matters: without it a scan tries to write its graph index
inside the tree it is reading, which fails on a read-only mount and turns every
reachability answer into `unknown`. A volume behind it keeps the index warm across
restarts.

Scan a mounted tree with the rule pack and engine that are in the image. `/work/src`
exists in the image for exactly this, and nothing is there until you mount it:

```sh
docker run --rm --network none \
  -v "$PWD/src:/work/src:ro" \
  arniko:v0.4.1 node dist/cli.js scan --target /work/src --format table
```

With no network and no mount, that command scans an empty `/work/src` and says so.
The image test in `scripts/verify-image.sh` runs the same command shape against a
fixture in the repository and asserts that the shipped pack produces the finding, so
the claim in this section is checked by the build rather than asserted by this file.

`/health` reports which scanners exist. In this image `opengrep` is available and the
rest of the CLI scanners are not, on purpose: `trivy`, `bandit`, `betterleaks`,
`bearer` and the rest need their own binaries on `PATH`. A scan reports each missing
one as `skipped` with a reason, never as a scanner that ran and found nothing. Add
them by extending the image.

### What the image does not carry, and what that costs

- **The native VEX addon is absent** (`Dockerfile` builds the image without a Rust
  toolchain). `/health` says so: `rust_vex.available: false` with the reason and the
  command that would build it. The cost is the CSAF ed25519 attestations, which are
  produced by that addon: a scan in this image cannot sign a CSAF document. Every
  other output format works. Rebuild the image with a Rust stage if a container has
  to attest.
- **No database.** `ARNIKO_DATABASE_URL` is unset by default; set it to persist scans.
- **Recall is below the state of the art** and the number is published in
  `RELEASE-NOTES-v0.4.1.md`. Do not read a clean scan as coverage.

## Option B — the offline bundle (the CLI with its dependency tree)

```sh
tar -xzf arniko-0.4.1-offline.tar.gz -C /opt/arniko
cd /opt/arniko && node dist/cli.js --version      # 0.4.1
node dist/cli.js scan --target /srv/app --format table
```

This is the artifact that installs with nothing but Node 22.13 or newer: the whole
production dependency tree is resolved into the archive by
`pnpm deploy --prod`, so no registry, cache or mirror is consulted. Unpacked it is
about 139 MB, mostly `node_modules`.

It carries the rule pack and the schema, but **not** the opengrep binary: install
opengrep 2.0.0 on the host `PATH` (pinned in the `Dockerfile` with its digest) if the
first-party pack is to run, and `arniko scan` will report `opengrep skipped` until it
is there. Every other scanner behaves the same way it does in the image.

## Option C — the npm tarball (needs the dependency tree)

```sh
npm install -g ./dirgha-arniko-0.4.1.tgz
arniko --version
```

**This one does not install offline.** It carries the package and not its
dependencies, so the install stops at the first package it has to resolve. Measured
with nothing cached and no network:

```
npm error code EAI_AGAIN
npm error request to https://registry.npmjs.org/@hono%2fnode-server failed, reason: getaddrinfo EAI_AGAIN registry.npmjs.org
```

On a machine with `--offline` and a partial cache the same failure arrives as
`ENOTCACHED` instead. Either way the first dependency is where it stops. It is for a machine that has a registry, a mirror,
or a warm npm cache (`npm install --offline`), and the release notes say the same
thing in one line.

## Checking the artifacts

```sh
sha256sum -c SHA256SUMS
docker run --rm arniko:v0.4.1 sh -c 'ls /app/rules/first-party && opengrep --version && node /app/dist/cli.js --version'
```

That should list `java.yml`, `javascript.yml`, `python.yml`, print `2.0.0` for the
engine and `0.4.1` for the CLI. If the rule pack or the engine is missing, the
artifact was built from a tree before v0.3.0's `Dockerfile` carried them, and every
scan will skip the default rule source.
