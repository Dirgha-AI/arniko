# Competitive dry run — 2026-12-05

Evidence for arniko-M15-readiness-ux. Every command ran on
`dirgha-server` (`srv1215542`). Transcripts live in
`/root/secaudit/factory/arniko-m15/results/` on that host. Nothing was
installed from the network by hand. Absent tools are named absent.

Base tree: `mlai/arniko-M15-readiness-ux` at `d13b086`
(`mlai/arniko-M13-gate-green`). The brief named
`mlai/arniko-M14-release-024` first. That tip is `17acffc`, a wip
preliminary tree marked "amend before final". M14 had not landed. So
the base used is M13 `d13b086`, and this page says so.

Turnstile: held live by other lanes on arrival. Acquired legitimately
at 10:38 IST after `dirgha-M19-a2a-compat` released. No holder was
terminated. Released after the gate.

Server disk was at 100% for most of the run. Several docker operations
failed with `No space left on device`. Each such failure is named where
it happened. Regenerable state removed, each item checked for a live
holder first: prior lanes' `/tmp` trees (Dec 1–4), the Playwright browser
cache, two finished lanes' `node_modules` copies, Docker builder cache.
Sources were preserved in every case.

## Host ambient state

From `results/ambient.log`, 2026-12-05T05:10Z:

| Tool | State |
|---|---|
| Node | v22.23.5 |
| pnpm | 12.11.2 (corepack pin inside the tree) |
| Docker | 29.10.1 |
| opengrep | present, `2.0.0` at `/usr/local/bin/opengrep` |
| gitleaks | present, `8.21.2` |
| trivy | ABSENT |
| semgrep | ABSENT |
| betterleaks | ABSENT |
| trufflehog | ABSENT |

No absent tool was installed. Installing one from the network would
have been recorded as a finding. It was not needed for the verdict.

## Verbatim quickstart

The README Install block and Run-a-scan block were executed exactly as
written. The `git clone` line ran verbatim first:

```bash
git clone https://github.com/Dirgha-AI/arniko.git
# rc=0, wall=1.99s
```

The clone works. The remaining steps then ran against an archive of
this branch in a clean directory. That substitution is recorded here.
The archive is the tree a clone of this branch would deliver.

Baseline (pre-fix tree, `results/quickstart.log` and
`results/qs2-baseline.log`):

| Step | Result |
|---|---|
| `pnpm install --frozen-lockfile` | rc=0, 26.8s, 439 packages from store |
| `pnpm build` | rc=0, 24.6s, native VEX skipped and named |
| `pnpm link --global` | **FAIL rc=2**: `error: unexpected argument '--global' found` |
| `arniko --version` | **FAIL rc=127**: command not found |
| every Run-a-scan line | **FAIL rc=127**: `arniko` never reached `PATH` |

So the verbatim path took a new user to a dead end in about 52 seconds.
pnpm removed `link --global` in v10. The README still prescribed it.
An independent lane measured the same failure the same morning
(`docs/install-lab-2026-12.md` in the install-lab worktree).

Post-fix rerun (`results/quickstart-rerun.log`), same clean method:

| Step | Result |
|---|---|
| `pnpm install --frozen-lockfile` | rc=0, 16.8s (store warm) |
| `pnpm build` | rc=0, 14.6s |
| `npm link` | rc=0, 13.5s, `/usr/bin/arniko` on `PATH` |
| `arniko --version` | rc=0, 0.32s, prints `0.2.3` |
| `arniko doctor` | rc=1 by design: 4 checks fail on this host, each with its fix |
| `arniko scan --target . --tools opengrep,betterleaks` | rc=0, 30.9s on this tree |
| `arniko scan --format sarif --output out.sarif` | rc=1 (gate tripped on this tree), 10.5 MB SARIF written |
| `arniko scan --image alpine:3.19` | rc=1, trivy absent, named with install URL |

One more failure sat under the link fix. `tsc` writes `dist/cli.js`
mode 0644. `npm link` succeeded but every invocation exited 126 with
`Permission denied`. Fixed in the build: `pnpm build` now ends with
`scripts/chmod-cli.mjs`. The Docker build stage copies the same script.

## Three-fixture shootout

Known-answer keys:

- `ts/src/app.ts:5` — `exec(req.query.cmd)`, a taint sink.
- `ts/src/app.ts:9` — a planted `ghp_` credential.
- `py/app.py:8` — `subprocess.run(request.args.get("cmd"), shell=True)`.
- `alpine:3.19` — the image fixture.

| Tool and fixture | Wall | Exit | Found vs key | Missed |
|---|---|---|---|---|
| Arniko TS (`opengrep,betterleaks`, SARIF) | 1.12s | 0 | CWE-78 at `app.ts:5`; credential rule at `app.ts:8` | betterleaks skipped (absent, named) |
| Arniko TS (table) | 1.37s | 0 | both findings, state `unknown` | no path: graph found 0 entry points |
| Arniko PY (`opengrep`, SARIF) | 1.69s | 0 | CWE-78 at `app.py:8` | state `unknown`, no recorded path |
| Arniko image `alpine:3.19` | 0.71s | 1 | nothing to find: trivy absent | whole axis, named, gate not judged |
| opengrep direct TS (first-party pack) | 0.32s | 0 | 2 findings in 1 file | — |
| opengrep direct PY (first-party pack) | 0.39s | 0 | 1 finding | — |
| gitleaks direct TS | 0.06s | 1 | credential at `app.ts:9`, twice (generic + github-pat) | taint sink (not its job) |
| semgrep | — | — | ABSENT on host | not installed |
| trivy direct image | — | — | ABSENT on host | not installed |

Skipped-engine honesty: every absent engine was named in Arniko's
per-scanner status with the check that failed and an install URL. A
run where no scanner completed printed no findings table. It exited 1
and said the gate was not judged. That matches the README promise.

Stdout purity: `--format sarif` wrote 9,817 bytes to stdout. That is
the SARIF document and nothing else. Progress and summaries went to
stderr. Pinned by `tests/contract/cli-streams.test.ts`.

First-time-user readability: the table named scanners, states and
coverage in plain words. Two defects showed. Piped table output
contained escape bytes on 9 lines. `NO_COLOR=1` changed nothing. Both
are fixed by the colour predicate in `src/cli.ts`. Post-fix piped
scans contain zero escape bytes, with and without `NO_COLOR`.

State honesty note: both taint findings landed as `unknown`, not
`reachable`. The graph found 0 entry points in each one-file fixture.
`unknown` with a named reason is the honest answer there. A competitor
prints the alert with no state at all. Arniko's extra words cost one
line of graph summary. That trade is the product's claim.

## `src/api` and `src/operator` smoke

Both surfaces exist. Neither was expanded. Smoke results:

- `arniko operator --help` prints usage: a Kubernetes controller
  (`--namespace` required, `--once`, `--interval`, `--api-url`, `--token`).
  It watches a namespace and reconciles scan resources.
- `arniko dashboard --port 3099` boots the HTTP API. `GET /health`
  returned 200 with scanner availability per adapter. `GET /api/scans`
  without a token returned 401. Shutdown was clean on SIGTERM.
- One stale fact observed: `/health` reports version `0.2.1` while
  `package.json` is `0.2.3`. The same stale pin class M13 recorded in
  `action.yml`. Not fixed here. It is outside this milestone's paths
  and belongs to the release lane.

## Fixes the dry run proved necessary

Each fix names its evidence above.

1. README prescribed `pnpm link --global` (rc=2 on pnpm 12). Replaced
   with `npm link`. Verbatim path now works end to end.
2. Built `dist/cli.js` was mode 0644, so a linked bin exited 126.
   `pnpm build` and `prepare` now run `scripts/chmod-cli.mjs`.
3. The Docker build stage did not copy that script, so `pnpm build`
   failed inside the image with `MODULE_NOT_FOUND`. The `Dockerfile`
   now copies it next to `build-native.mjs`.
4. Colour was unconditional and `NO_COLOR` was ignored. One predicate
   in `src/cli.ts`: colour only on a TTY, never with `NO_COLOR` or
   `TERM=dumb`. Piped output went from 9 escape lines to 0.
5. No environment preflight existed. Added `arniko doctor`
   (`src/cli/doctor.ts`), reusing `spawnTool` and `planRuleSources`.
   On this host it correctly reported 4 failures with fix commands.
6. The Homebrew formula pin predated this tree's tarball. Regenerated
   with `scripts/package.sh pins` (sha256 `8b89ec0e…`). The `pins`
   verify-install case passes again.

## verify-install.sh

Run on `dirgha-server` against this tree. Final per-case results:

| Case | Result |
|---|---|
| pins | PASS |
| npm | PASS |
| deb | PASS |
| rpm | PASS |
| brew | PASS |
| action | PASS |
| container | FAIL — environment: docker build hit `No space left on device` |

The container case failed three times on server disk (100% used
throughout). The image build stage itself succeeded, including
`pnpm build` with the chmod script. Runtime layer extraction ran out
of space. That is an environment failure, not a Dockerfile defect.
It is recorded here rather than retried into a pass. The case needs
a rerun on a host with several GB free.

Two honesty defects the passing cases exposed:

- The `.deb` declares `nodejs (>= 20)` and the `.rpm` declares
  `nodejs >= 20`. The CLI requires Node `>=22.13.0`. A node-20 machine
  installs the package and cannot start the graph. Listed as a
  release blocker in [`distribution-readiness.md`](distribution-readiness.md).
- `action.yml` still pins the 0.2.1 asset. Recorded by M13, still
  open. The action case passes because it runs `scripts/action-run.sh`
  from the tree, not the pinned asset.

## Verdict input

The go/no-go recommendation lives in
[`distribution-readiness.md`](distribution-readiness.md). It is NO-GO.
The verbatim install path works after this milestone. The published
channels still do not exist, and two package metadata defects remain.
