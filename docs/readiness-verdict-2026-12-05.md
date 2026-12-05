# Readiness verdict — 0.2.4 tag and publish, 2026-12-05

Work item `arniko-M15b-readiness-recover` on branch
`mlai/arniko-M15-readiness-ux`, based on M13 `d13b086`. Every command below
ran on `dirgha-server` (`srv1215542`). The host ran Node v22.23.5, Docker
29.10.1, and pnpm 12.11.2 from the repo's corepack pin. This page is the deliverable the M15 run died
before writing. Nothing here was pushed, tagged or published.

## Verdict

**NO-GO** for the 0.2.4 tag and the Path-A publish (npm trusted publishing).
The git + build path works end to end. Every packaged channel is built and
passes its install probe. None is published, and three metadata defects
would ship a package that cannot run. The blockers carry a file and line at
the end.

The distinction that matters: a channel that installs and starts is not the
same as a channel a new user can reach. Today only `git clone` plus a build
is reachable. Everything else needs one publication step outside this
milestone.

## 1. Verbatim quickstart

Transcript: `results/quickstart-rerun.log` on the host. The README install
block ran from a clean `git archive` of the committed tree, not a fresh
`git clone`. The commit is local and unpushed, so a clone of the public
repository would deliver different bytes. That substitution is stated here.

The `npm link` step used a private npm prefix. That keeps the run from
touching another lane's global `/usr/bin/arniko`. The command itself is the
one the README now prints.

| Step | Exit | Wall |
|---|---|---|
| clean archive of `HEAD` | 0 | 0.34s |
| `pnpm install --frozen-lockfile` | 0 | 16.1s |
| `pnpm build` | 0 | 13.9s |
| `npm link` | 0 | 14.0s |
| `arniko --version` | 0 | 0.36s |
| `arniko doctor` | 1 by design | 0.70s |
| `arniko scan --target . --no-graph` | 1 | 47.6s |
| `arniko scan --format sarif --output out.sarif` | 1 | 25.8s |
| `arniko scan --image alpine:3.19` | 1 | 0.53s |

The path works. `arniko --version` prints `0.2.3`. The doctor reports four
failures on this host: trufflehog, trivy and betterleaks are absent, and
the advisory database does not exist. Each line carries the command that
fixes it, and the exit is 1.

The two source scans exit 1 because the gate failed on the scanned tree, not
because a command broke. The repository carries benchmark and test fixtures
with deliberate vulnerabilities. Five of seven scanners completed and
reported 5731 `present` findings. The number is correct; the README's
default target is a poor first example. A new user reads 5731 findings on
the first run.

The image scan exits 1 because trivy is absent. It prints `Scan did not run`
and the trivy install URL. It does not print an empty findings table.

## 2. Competitive shootout

Same fixtures as M15, kept at `/root/secaudit/factory/arniko-m15/fixtures`.
Known answers: a taint sink at `ts/src/app.ts:5`, a `ghp_` credential at
`ts/src/app.ts:9`, and a shell injection at `py/app.py:8`. The image fixture
is `alpine:3.19`. Transcript: `results/shootout-rerun.log` and the `sho-*`
files beside it.

| Run | Wall | Exit | Found against the key | Missed |
|---|---|---|---|---|
| Arniko TS, opengrep + SARIF | 0.94s | 0 | CWE-78 at `app.ts:5`; credential rule at `app.ts:8` | betterleaks absent, named |
| Arniko TS, table | 0.98s | 0 | both findings, state `unknown` | no path: graph found 0 entry points |
| Arniko PY, opengrep + SARIF | 1.18s | 0 | CWE-78 at `app.py:8` | state `unknown`, no recorded path |
| Arniko image `alpine:3.19` | 0.54s | 1 | nothing to find: trivy absent | whole axis, named; gate not judged |
| opengrep direct TS | 0.28s | 0 | 2 findings at `app.ts:5` and `app.ts:8` | — |
| opengrep direct PY | 0.26s | 0 | 1 finding at `app.py:8` | — |
| gitleaks direct TS | 0.04s | 1 | credential at `app.ts:9`, twice | taint sink, not its job |
| trivy direct image | — | 127 | absent on the host | not installed |
| semgrep direct TS | — | 127 | absent on the host | not installed |

Arniko matches opengrep on the taint sink and on the credential rule. The
credential line differs by one: Arniko and opengrep report the enclosing
object at line 8, gitleaks reports the secret at line 9. Arniko adds a state
word to each finding. Both taint findings land as `unknown`, because the
graph found no entry point in a one-file fixture. `unknown` with a reason is
the honest answer there.

Stdout purity held. The SARIF run wrote 0 bytes to stdout and the document
to the named file. The table run wrote the table and nothing else. The image
run wrote the failure sentence, not an empty table.

## 3. Install-channel truth table

| Channel | State | Evidence or remaining step |
|---|---|---|
| npm registry | Missing | `@dirgha/arniko` is not created; trusted publishing cannot create it |
| npm local tarball | Works | `verify-install.sh npm` passes in `node:22-alpine` |
| git + build | Works today | Timed quickstart above |
| Homebrew | Built, unpublished | `verify-install.sh brew` passes against the local tarball; release URL absent |
| `.deb` | Built, unpublished | `verify-install.sh deb` passes; declares the wrong Node floor |
| `.rpm` | Built, unpublished | `verify-install.sh rpm` passes; declares the wrong Node floor |
| container, local build | Works | `verify-install.sh container` passes; digest recorded in `dist-pkg/image-digest.txt` |
| container, published | Missing | No registry name or push credential is configured |
| GitHub Action | Built, unpublished | `action.yml` still defaults to 0.2.1; the probe runs the tree script, not the pinned asset |

There is no gitea or ghcr publish path either. The drafted workflow is
`.github/workflows/publish.yml.draft`, and it is inactive by design.

## 4. Install suite evidence

The full suite ran once as `./scripts/verify-install.sh` on the committed
tree. Its per-case result:

| Case | Full run | Isolated rerun |
|---|---|---|
| pins | PASS | — |
| npm | PASS | — |
| deb | PASS | — |
| rpm | PASS | — |
| brew | FAIL | PASS |
| container | FAIL | PASS |
| action | FAIL | PASS |

Two different causes sat under the failures.

The brew failure was not the formula. A `python3 -m http.server` from the
M15 run still held `127.0.0.1:18081` and served a deleted `dist-pkg` with
the old tarball. The new server could not bind, and Homebrew downloaded the
old bytes. The case compared `8b89ec0e…` against the then-committed
`c726c691…` and failed honestly. After the stale server was stopped, the
same case passed.

The server leaked because the case starts it in a subshell and kills the
subshell, not the `python3` child. Every brew case leaves one behind. This
run left its own on the port after the rerun.

The container and action failures were disk. The host reached 100% used and
the image export and a container snapshot both failed with
`No space left on device`. After freeing space the container case passed in
14s and the action case in 77s.

So every case has a passing run on the committed tree. No single run passed
all seven. That distinction is recorded rather than smoothed.

A pin taken before a docs commit goes stale, because `docs/` is inside the
tarball. The gate does not run the pins case. This milestone re-pinned twice
for that reason, and the final pin is taken from the tree this page lands
in.

Disk work stayed inside this lane and is disclosed. It removed the M15
lane's `work/node_modules` (about 769 MiB), Docker build cache (about
3.1 GiB), two `arniko-verify` images from the failed attempts, and
`dist-pkg` staging directories. No other lane's checkout was touched.
Server disk began at 352 MiB free and ended near 3 GiB free.

## 5. Blockers

1. **The system packages declare Node 20, and the CLI needs 22.13.**
   `packaging/debian/control.in:6` says `Depends: nodejs (>= 20)` and
   `packaging/rpm/arniko.spec:17` says `Requires: nodejs >= 20`. A Debian 13
   machine with the distribution Node 20 installs the package and cannot
   start the graph. Raise both to 22.13 and rerun the two cases.

2. **The install suite asserts the wrong floor.** `scripts/verify-install.sh:86`
   and `:116` require the package to declare `nodejs (>= 20)`. The `deb` and
   `rpm` cases pass because they check for the defect. Fix the assertion with
   the package floor, or the green case proves nothing.

3. **The npm package does not exist.** `package.json:2` names
   `@dirgha/arniko`, and npm has no such package. Trusted publishing cannot
   create it. The one-time manual publish and the trusted-publisher setting
   are a person's step, documented in `docs/distribution-readiness.md:29-39`.

4. **The GitHub Action pins 0.2.1.** `action.yml:12` defaults to `0.2.1` and
   `src/ci/github-action.ts:39` sets `RELEASE_VERSION = '0.2.1'`. Re-pin both
   to the 0.2.4 asset, or stop advertising the action.

5. **`/health` reports a stale version.** `src/app.ts:195` and
   `src/api/routes.ts:562` hard-code `0.2.1`, and `src/app.ts:103` does the
   same for the TypeScript engine. A readiness surface that reports the wrong
   version is a claim with no provenance.

6. **No release artifact is published.** `packaging/homebrew/arniko.rb:4`
   fetches a GitHub release that does not exist. No apt or dnf repository
   serves the `.deb` or `.rpm`. No container registry is configured. The
   publish workflow is a draft.

7. **The brew case can validate a stale artifact.** `scripts/verify-install.sh:196`
   starts a server in a subshell on a fixed port and `:237` kills the
   subshell, so the `python3` child survives. Nothing refuses a port already
   held. This run saw both: a leaked server from M15 broke brew, and the rerun
   leaked its own. Start it with `exec`, kill the process group, and refuse a
   taken port before the release milestone relies on it.

The tag decision belongs to the auditor. This page recommends against the
0.2.4 tag and the Path-A publish until items 1 through 6 close. Item 7 should
close in the same release, because a gate that can pass against yesterday's
artifact is not a gate.

---

## M18 — the five code-closable blockers, 2026-12-05

Work item `arniko-M18-blocker-fixes` on the same branch, past M15b `d7311b3`.
Every command ran on `dirgha-server` (`srv1215542`), Node v22.23.5, pnpm
12.11.2 from the corepack pin, against a `git archive` of the named tree. No
tag, push, deploy, publish or npm credential use.

The single version source in **this** tree is `package.json:3` = `0.2.3`.
`scripts/package.sh:30` derives every asset name from it, and
`scripts/verify-install.sh:31` reads the same field. The 0.2.4 candidate is a
sibling branch, not this tree: `mlai/arniko-M14-release-024` (`e757551`), whose
preserved asset is `dirgha-arniko-0.2.4.tgz`, sha256 `b9245a2f…7324d`. Pinning
this tree to 0.2.4 would name an asset this tree never built. The action and
the runtime surfaces therefore name 0.2.3, the exact string the release code
here defines, and a test holds them there.

### Blocker by blocker

| # | Before | After | Evidence |
|---|---|---|---|
| 1 | `packaging/debian/control.in:6` `nodejs (>= 20)`; `packaging/rpm/arniko.spec:17` `nodejs >= 20` | both `22.13` | `dpkg-deb -f dist-pkg/arniko_0.2.3-1_amd64.deb Version Depends` printed `Version: 0.2.3-1` and `Depends: nodejs (>= 22.13)`; the rpm case printed `the .rpm declares version 0.2.3, requires nodejs >= 22.13` |
| 2 | `scripts/verify-install.sh:86,116` asserted `>= 20` | assert `22.13`; the deb case installs Node 22.13+ before apt so it can pass honestly | deb case on `v22.23.5` PASS; rpm case on `v22.21.1` PASS; `tests/packaging/artifacts.test.ts` reads the floor from `engines.node` |
| 4 | `action.yml:12` `0.2.1`; `src/ci/github-action.ts:39` `RELEASE_VERSION = '0.2.1'` | `0.2.3` default; template calls `releaseVersion()`; the default is guarded against `package.json` | targeted tests 42/42; generated workflow names `dirgha-arniko-0.2.3.tgz` |
| 5 | `src/app.ts:103,195`, `src/api/routes.ts:562` hard-coded `0.2.1` | one reader in `src/version/release.ts`; the CLI, `/health`, the TS engine detail and the SARIF driver call it | `arniko --version` printed `0.2.3`; `/health` printed `"version":"0.2.3"` and `"typescript":"0.2.3"`; `tests/version/release.test.ts` 3/3 |
| 7 | `scripts/verify-install.sh:196` started a subshell server and `:237` killed the subshell; no port refusal | `exec` the server so `$!` is its pid, kill and reap on every exit path, refuse a held port before any download | a deliberate occupier produced `refusing to run: 127.0.0.1:18081 is already held; stop the process on it and rerun`; after the all-seven run, `/dev/tcp` and `ss` both found no listener on 18081 |

`src/version/doctor.ts` no longer reads the compiled `/health` payload as an
independent literal claim: that payload now derives the value from
`package.json` at runtime, so a static read would report a correct payload as
unread. The entry-point header and a packed `dist/package.json` remain
inspectable claims. This is a consequence of closing blocker 5, not a
loosened check.

### Verification

- `pnpm gate` on the code tree: exit 0, **277 passed | 6 skipped (283) files;
  4511 passed | 44 skipped (4555) tests**, 909.93s. The 44 skips are the same
  named environment conditions M14 recorded (no native addon, no testbed
  image, no zizmor/neovim, absent scanners, root-only permission cases).
- Targeted `tests/version/release.test.ts`, `tests/version/doctor.test.ts`,
  `tests/packaging/artifacts.test.ts`, `tests/ci/github-action.test.ts`: 42
  passed.
- `./scripts/verify-install.sh`, one run, all seven cases: **PASS pins, npm,
  deb, rpm, brew, container, action**. No per-case isolated pass is being
  presented as a full run.
- Port 18081 is free after the run (`ss` and a `/dev/tcp` probe both found no
  listener), and a pre-held port is a named refusal before any download.

The final pin is taken from the tree this page lands in. The acceptance run
above is repeated on the pinned tree; if it differs, the pin repeats and the
loop is reported rather than smoothed.

### Remaining steps, and why this is still a NO-GO for 0.2.4

The five code-closable blockers are closed. Three things still stand between
this branch and a 0.2.4 publish, and none of them is a code fix in this
milestone:

1. **Blocker 3 — the npm package does not exist.** `@dirgha/arniko` must be
   created once by a person, then named as a trusted publisher
   (`docs/distribution-readiness.md:29-39`). No agent can create it.
2. **Blocker 6 — no release artifact or registry is published.** The formula
   fetches a GitHub release that does not exist, no apt/dnf repository serves
   the packages, no container registry is configured, and the publish workflow
   is a draft.
3. **The 0.2.4 tree is not this tree.** This branch's `package.json` is
   `0.2.3`; the 0.2.4 candidate and the preserved `dirgha-arniko-0.2.4.tgz`
   are on `mlai/arniko-M14-release-024`. Before a 0.2.4 tag, the auditor must
   land M14's 0.2.4 bump on these fixes (or these fixes on M14), rebuild and
   re-pin from that tree, and rerun the gate and the install suite. Tagging
   this branch `v0.2.4` would put a 0.2.4 tag on a package that says 0.2.3,
   which the publish workflow refuses.

**Recommendation: NO-GO for the 0.2.4 tag and the Path-A publish from this
tree.** The code blockers are closed and guarded; the tag is blocked by the
version/branch reconciliation and by Salik's two publish steps. A GO for 0.2.4
requires the reconciled 0.2.4 tree, a green gate and one all-seven-PASS install
run on it, then the package creation and the published release artifact. This
is an honest NO-GO that survives the fixes, not a padded GO.
