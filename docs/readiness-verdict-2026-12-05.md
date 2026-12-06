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

---

## M19 — the 0.2.4 candidate on the M18 fixes, final pin, GO/NO-GO, 2026-12-05

Work item `arniko-M19-final-candidate` on branch `mlai/arniko-M19-final-candidate`,
forked from `mlai/arniko-M15-readiness-ux` tip `ced25e8` (the M18 final-pin
tree). Every command below ran on `dirgha-server` (`srv1215542`, Node v22.23.5,
pnpm 12.11.2 from the corepack pin) against a checkout of this branch, under the
turnstile lease owned by `arniko-M19-final-candidate`. No tag, push, deploy,
publish or npm credential use.

### Reconciliation map

M14 is one commit, `e757551` on `mlai/arniko-M14-release-024`, common base
`d13b086`. Its tree is `591b3d14…`; the server's M14 worktree commit `c2dedbd`
has the same tree (`git rev-parse c2dedbd^{tree}` equals
`git rev-parse e757551^{tree}`), so the itemisation below is the whole delta.

| File | M14 change | Resolution in the merge |
| --- | --- | --- |
| `package.json` | 0.2.3 → 0.2.4 | kept; the single version source |
| `docs/distribution.md` | every artifact name and tag 0.2.3 → 0.2.4 | kept; the Debian paragraph corrected from `>= 20` to `>= 22.13`, the floor M18's `control.in` already declares |
| `action.yml` | version default 0.2.1 → 0.2.4 | kept |
| `src/ci/github-action.ts` | `RELEASE_VERSION` 0.2.1 → 0.2.4; `RELEASE_SHA256` → the built asset's hash | version kept through `releaseVersion()`; the hash constant is gone (below) |
| `CHANGELOG.md`, `src/ci/AGENTS.md` | 0.2.4 entry; version-and-hash invariant | kept, corrected to the design this tree actually has |
| `packaging/homebrew/arniko.rb` | 0.2.4 URL and hash | URL kept; hash re-pinned from this tree in `[final-pin]` |
| `packaging/homebrew/dirgha-arniko-0.2.{3,4}.tgz.sha256` | 0.2.3 sidecar deleted, 0.2.4 added | kept; one versioned sidecar |
| `tests/ci/github-action.test.ts`, `tests/packaging/artifacts.test.ts` | version and hash assertions; a cross-file anti-stale guard | kept, adapted |

The `RELEASE_SHA256` conflict is not a style choice. A constant inside the
tarball cannot name that tarball's hash: any value written into it changes the
bytes, so a correct value would have to satisfy `H = sha256(tree containing H)`,
which cannot be constructed. M14 wrote `b9245a2f…` (the asset from its
preliminary tree `17acffc`) into a file that ships inside the asset, so the
rebuilt asset could never verify against it. The merge keeps M14's intent — a
hash is checked before npm sees the file — by taking it from
`vars.ARNIKO_TARBALL_SHA256` on GitHub and a CI variable on GitLab. The step
refuses to run unset, the form `action.yml` already requires for its `sha256`
input. The formula and sidecar remain the authoritative pin; neither is packed.

This also removes a contradiction the 0.2.4 candidate would have shipped:
`action.yml` and the generated workflow named 0.2.4 with a hash from a different
tree. Version strings outside the readers still named 0.2.1: `src/index.ts`'s
entry-point header, `docs/docker.md`, `docs/ci.md`, `INSTALL-OFFLINE.md`,
`docs/distribution.md` and the two website install pages. They now name 0.2.4
so `arniko doctor` does not report the shipped tree as drifted. Historical
records (`CHANGELOG.md` entries, this page's M15 and M18 sections, `HANDOFF.md`)
are untouched.

### Preserved tarball: the rebuild governs

The preserved asset is
`/root/secaudit/factory/arniko-M14-release-024/dist-pkg/dirgha-arniko-0.2.4.tgz`,
2,178,164 bytes, sha256
`b9245a2fd06480b7596920dee80a28f02f45a592be7fd6a419488406f1d7324d`. The
independent `sha256sum` matches the sidecar beside it. It was built from M14's
preliminary tree `17acffc` (tree `4e0c9ef9…`), not from the M14 release commit:
`git diff --name-status 17acffc c2dedbd` lists seven files, including the packed
`src/ci/github-action.ts`.

M14's tree is not this tree. `git diff --stat c2dedbd c84cbdb` is 42 files and
1,742 insertions (the M15–M18 fixes and this reconciliation); the merged tree id
is `bb619803…`. A rebuild from this tree therefore cannot be `b9245a2f…`. The
hash in `[final-pin]` is that rebuild, and the sha256 and size are recorded in
that commit and in `packaging/homebrew/dirgha-arniko-0.2.4.tgz.sha256`, which is
not packed. A file inside the tarball cannot carry the hash of the tarball that
contains it, so this page deliberately does not transcribe a value that would
change the moment it was written.

Path-A "publish the preserved bytes unchanged" is superseded. M17's
reproducibility study found a rebuild of a 0.2.4 tree diverges by +3 bytes from
a same-tree build. That is why the pin is taken from the built asset itself and
never hand-edited, and why the exact published bytes are named by hash in the
pin commit.

### Gate

`pnpm gate` on `c84cbdb` (the reconciliation commit; this page adds only
`docs/`): exit 0, **277 passed | 6 skipped (283) test files; 4512 passed | 44
skipped (4556) tests**, 777.17 s. Against M18's 4,511 passed and 44 skipped the
delta is +1 test: M14's cross-file release-pin guard, kept and adapted in
`tests/packaging/artifacts.test.ts`. The six fully skipped files are the same
named environment conditions: `vex-native` (no cargo or addon),
`e2e/toolchain` (no testbed image), `e2e/api`, `e2e/image-scan`, `e2e/secrets`
(missing scanner binaries) and `lsp/neovim`. The suites also print the in-file
skips for CAP_DAC_OVERRIDE (`rules verdict` 2, `ci tree` 1) and the absent
scanner binaries. A missing scanner is a named skip, never a clean run.

### Version surfaces

On the same tree, built here:

- `arniko --version` prints `0.2.4`.
- `GET /health` prints `"version":"0.2.4"` and
  `"engine_detail":{"typescript":"0.2.4",...}`.
- The SARIF driver names `arniko` `0.2.4`, with three results and zero bytes on
  stdout for the `--format sarif --output` run.
- `action.yml` defaults to `0.2.4`, and the generated workflow installs
  `dirgha-arniko-0.2.4.tgz`.
- `/health` reports `rust_vex.available:false` with the named reason (no addon
  on this host) and 3 of 26 scanners available — the environment limits the M18
  section already records.

The deb and rpm metadata is read from the built packages by
`scripts/verify-install.sh` `meta_check_*`. Both derive `@VERSION@` from
`package.json`, and `tests/packaging/artifacts.test.ts` (part of the gate) holds
both to the `engines.node` floor, `22.13`.

### Install suite

Not run when this page is committed. Its `pins` case compares the formula's
sha256 with the tarball the tree just built, so it cannot pass before the
`[final-pin]` commit exists. Running it earlier would either fail on the pin or
validate different bytes. The suite is the next step of this milestone, on the
pinned tree, and its result is recorded in the `[final-pin]` commit message and
the M19 report. This page does not claim a suite result it has not run.

### Verdict

**GO** for the Path-A publish of `dirgha-arniko-0.2.4.tgz` from this tree, once
the pinned-tree acceptance run of this milestone is green and Salik performs the
two publish steps below. Relative to M18 the code blockers are closed. One
version source covers every surface, the action default and template read 0.2.4,
the formula and sidecar are pinned to the rebuilt asset, the deb/rpm floor is
test-backed, and the impossible "pinned hash" removed rather than papered over.

The remaining steps are a person's, in this order:

1. Create `@dirgha/arniko` once in the npm account, because a first publish is
   not something trusted publishing can do. Use a short-lived granular token.
   npm's live banner at the time of writing says bypass-2FA tokens are being
   restricted and direct-publishing rules change in January 2027, so confirm the
   token's scope and expiry at the account, not from this page. Keep the token
   out of prompts and logs.
2. Publish the release artifact the formula fetches: attach
   `dirgha-arniko-0.2.4.tgz` (sha256 and size in the `[final-pin]` commit) and
   `packaging/homebrew/dirgha-arniko-0.2.4.tgz.sha256` to a `v0.2.4` release,
   and cut that tag at this tree.
3. Switch the package to trusted publishing for later versions, and set
   `ARNIKO_TARBALL_URL` and `ARNIKO_TARBALL_SHA256` wherever the generated
   workflow runs. The template refuses to install without both.

Not done, and out of this milestone: no tag, push, publish or credential use.
No npm registry, apt or dnf repository, or container registry is configured.

Disk stayed inside `/root/secaudit/factory/arniko-M19-final-candidate`; a fresh
checkout and its build live under `work/`, artifacts under `work/dist-pkg/`.
The host showed 3.8 GiB free at the first probe and 9.2 GiB before the gate;
other lanes released space in between, and this lane removed nothing outside
its own directory.
