# Local CI

`.github/workflows/ci-fast.yml` is the blocking pull-request gate.
`.github/workflows/ci-heavy.yml` is the post-merge heavy suite. This page is about running those checks on a machine. The inner loop does
not wait on a runner, and a merge decision does not depend on GitHub Actions
being billable or reachable.

That second job moved: the merge gate is `scripts/local-gate.sh` and it posts
what it found to the local forge, which refuses a merge without it. The forge,
the protection rule and the review rule are in [`local-forge.md`](local-forge.md).
This page is the check list itself.

Two tools, deliberately different in character:

| Tool | What it is | Use it when |
| --- | --- | --- |
| `./scripts/local-gate.sh` | The checks re-stated as shell steps, on your host, posting their verdict to the forge | Every change, before you ask for a review or a merge |
| `./scripts/act-ci.sh` | The workflow YAML itself, executed by nektos/act in Docker | The gate passed but you want the YAML's own verdict, or you changed the workflow |

## The gate

```
./scripts/local-gate.sh
```

It exits 0 when every check passed, and 1 when one failed or the verdict did not
post. It ends with a table naming each check, its status, its duration and,
for a skip, the reason. That table is what a merge rests on, not a green tick.
The run posts `pending` before the first check and `success` or `failure`
after the last, in the `local-gate` context, and `main` requires a `success`
there.

See `local-forge.md` for the protection rule and the merge call.

For the inner loop, and for the machine without docker:

```
./scripts/local-gate.sh --fast        # install, lint, typechecks, build, test
./scripts/local-gate.sh --no-docker   # everything except the image and its health check
```

Neither is a merge gate. A merge ask whose table has a SKIP row for rust, the
native addon or docker has not been gated, and the reviewer should say so.

Three checks are opt-in, because they cost minutes or gigabytes rather than a
second. `--testbed` runs the testbed image and `tests/e2e`. `--matrix` runs the
node 22 and 22 legs through nvm. `--docker` is on by default; it is off on a
machine without a daemon, where the row says so.

## Which local check is which CI job

| Check in `local-gate.sh` | `ci-heavy.yml` job and step | What it proves |
| --- | --- | --- |
| `install (pnpm install --frozen-lockfile)` | node — `Install` | The lockfile matches `package.json` |
| `lint (pnpm lint)` | node — `Lint` | biome lint over the tree |
| `typecheck (pnpm typecheck)` | node — `Typecheck src` | `tsc --noEmit` over `src` |
| `typecheck:tests (pnpm typecheck:tests)` | node — `Typecheck tests` | `tsc -p tsconfig.tests.json`; the tests are typechecked too |
| `build (pnpm build)` | node — `Build` | The TypeScript build with the native addon skipped, exactly as the node job does it |
| `test suite (pnpm test)` | node — `Test` | The whole `tests/` tree |
| `rust tests (cargo test --workspace --locked)` | rust — `Test` | The workspace tests against the locked dependency set |
| `native binding (addon built, VEX suite required)` | native — `Build (TypeScript + native addon)`, `The addon landed where the loader looks for it`, `TypeScript suite with the native engine required`, `Prove the VEX tests ran and none were skipped` | `pnpm build` with the addon landing at `native/arniko-vex.linux-x64-gnu.node`, then the suite with `ARNIKO_REQUIRE_VEX_NATIVE=1` and the same report check CI runs: 3 VEX files, at least 16 tests, none skipped |
| `docker build (arniko:gate)` | docker — `Build image` | `docker build` from the shipped `Dockerfile` |
| `docker health check (/health, 401, 200)` | docker — `Health check` | `/health` answers, an unauthenticated request to `/api/arniko/scans/coverage` gets 401, the same request with the bearer key gets 200 |

The `rust tests` step appears in two CI jobs (`rust` and `native`). The gate runs
`cargo test --workspace --locked` once, because the second run is the same test
with the same inputs.

Four CI checks are **not** in the default gate, on purpose:

- **`testbed`** builds a 3.6 GB (slim) or 14.5 GB (full) image and drives real
  scanner binaries in it. That is `./scripts/e2e.sh`, which is the same script CI
  calls. Run it with `--testbed` when a change touches `src/scanners/`, the
  orchestrator's tool wiring, `Dockerfile.testbed`, `docker/testbed/`,
  `tests/e2e/`, the testbed compose file or `pnpm-lock.yaml`. That is the same path
  list the `testbed-scope` job uses.
- **the node 22 and 24 legs** are `--matrix`. The gate runs the machine's node
  (24.x here, the top leg of the matrix). The older legs exist to catch a version
  dependency, and they cost two more full runs of the suite.
- **`node 22 coverage floor`**: `pnpm test:coverage` against the thresholds in
  `vitest.config.ts`. Run it by hand when the change adds branches to
  `src/scanners`, `src/orchestrator.ts`, `src/contract`, `src/judge` or
  `src/context`.
- **`node 22 pack`** (`npm pack`, install into a temp directory, run from a
  foreign cwd) and the named `node 22 integration` files run the same cases as
  `pnpm test`. The gate sees those cases. The separate steps exist so a wiring
  regression is a named failure in the workflow log.

None of them is silently dropped: this section is the record, and every one that
does not run is a SKIP row with its reason.

## What can go wrong, and what the gate says

The failure mode this gate exists to abolish is a check that did not run reading
as a pass. The rules it follows:

- **A missing tool is a FAIL.** If `cargo`, `docker`, `pnpm` or the docker daemon
  is absent, the step that needs it fails with the reason. It never passes.
- **A verdict that cannot post is a FAIL.** If the forge does not accept the
  status, the gate exits 1 even when every check passed: the merge is blocked
  either way, and the gate says why.
- **Every row carries its duration**, so a check that passed in 0s because it
  found nothing to do is visible as such.
- **The exit code is only 0 for a real pass**, and the closing line distinguishes
  `GATE: PASSED` from `GATE: PASSED WITH SKIPS`.

## act: the workflow YAML itself

```
./scripts/act-ci.sh                     # every job act can run here
./scripts/act-ci.sh node --matrix node:22
./scripts/act-ci.sh rust
```

act (nektos/act, MIT) parses `.github/workflows/ci-heavy.yml` and executes it in a
container. `.actrc` holds the image mapping, which is the one thing act cannot
know. `ubuntu-24.04` and `ubuntu-latest` are GitHub's hosted labels, and each
resolves here to a `catthehacker/ubuntu:act-*` image that carries a runner's
toolchain.

```
-P ubuntu-24.04=catthehacker/ubuntu:act-24.04
-P ubuntu-latest=catthehacker/ubuntu:act-latest
-P ubuntu-22.04=catthehacker/ubuntu:act-22.04
```

`scripts/act-ci.sh` also has to work around two things on this machine:

1. **act fetches actions with its own git client**, and this machine's git proxy
   answers that client with an auth challenge it cannot satisfy. Every
   third-party action (`pnpm/action-setup`, `actions/setup-node`, …) fails to
   clone. The host `git` can reach them, so the script clones each `uses:` in the
   workflow into `~/.cache/act/<owner>-<repo>@<ref>` — the cache act reads — and
   runs act with `--action-offline-mode`. Same action contents, one fetcher that
   works. Re-run it after a workflow change; a new `uses:` is prefetched
   automatically and a missing one prints that it failed to fetch.
2. **`tests/verify/verifier.e2e.test.ts` hands a directory to the host docker
   daemon by absolute path.** act mounts this machine's docker socket into the
   job container, so `docker version` succeeds inside it and the file runs. A
   `/tmp/arniko-verify-*` created in the container does not exist on the host the
   daemon reads. The script adds `--container-options "-v /tmp:/tmp"` so the two
   see one `/tmp`, which is what a hosted runner has. Without it, sixteen verify
   cases fail on a mount error that has nothing to do with the code under test.

### What act covers here, and what it cannot

| Job | Under act | Why |
| --- | --- | --- |
| `node` (all three legs) | Runs | Needs only Node, pnpm and a checkout |
| `rust` | Runs | `dtolnay/rust-toolchain` installs the toolchain in the container; `Swatinem/rust-cache` logs that it cannot reach the Actions cache and the job proceeds without it |
| `native` | Runs | Same, plus `cargo` for the addon |
| `testbed-scope` | Runs | Shell and `git diff` only; `github.base_ref` is empty under act so it takes the `github.event.before..HEAD` branch |
| `docker` | **Skipped, loudly** | The job runs `docker build`, then `docker run -p 3010:3010` and `curl localhost:3010`. With the socket mounted the build can work, but the published port lands on the host while act runs the job with `network=host` from a container whose `localhost` is not the daemon's, so the health step is not faithful to a runner. `local-gate.sh` runs both steps against this machine's daemon unmodified, which is faithful |
| `testbed` | **Skipped, loudly** | `docker/build-push-action` with `cache-from: type=gha` needs the Actions cache service and an `ACTIONS_RUNTIME_TOKEN` that act does not mint, and the image is 14.5 GB. Covered by `./scripts/e2e.sh` |

Skipping is loud in both directions. Running `./scripts/act-ci.sh docker` prints
the paragraph above and exits 3 rather than doing nothing. The no-argument run
prints a `SKIP` row per job in its summary.

### Things act cannot tell you

- A step's `continue-on-error` and `if:` conditions are honoured, but **the
  Actions cache is not**: `actions/setup-node` with `cache: pnpm` and
  `Swatinem/rust-cache` both log a warning and carry on. A slow first run is the
  cost; nothing a merge decision turns on.
- **Wall-clock and parallelism differ from a hosted runner**, so a timing margin
  that only just fits in CI is not proven here.
- Secrets are whatever you pass with `-s`; nothing is inherited.


## Run times on this machine

Measured on this machine (4 vCPU, amd64, Ubuntu 24.04, warm pnpm store and warm
cargo and docker caches), full gate, clean tree:

| Check | Time |
| --- | --- |
| install (frozen lockfile) | ~1s warm |
| lint | ~1s |
| typecheck | ~4s |
| typecheck:tests | ~4s |
| build | ~5s |
| test suite | ~1m |
| rust tests | ~7s warm, minutes cold |
| native binding (addon + VEX suite) | ~30s warm, minutes cold |
| docker build | ~22s with the layer cache |
| docker health check | ~3s |

So the full gate is about two and a half minutes warm, and `--fast` is about
eighty seconds. Under act, one job container costs about a minute of start-up and
action fetching before the steps run.

## Before you ask for a merge

```
./scripts/local-gate.sh
```

Every row `PASS`, or a `SKIP` whose reason the reviewer accepts. The status is
what the forge reads; the table is what the reviewer reads. Then open the pull
request, get the approval, and merge as `docs/local-forge.md` describes — the
merge is refused until both the status and the approval are there.
