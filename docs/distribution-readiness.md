# Distribution readiness — 2026-12-05

This page states, per install channel, whether a user can install Arniko
today. Each row names the exact command, or the exact remaining step. The
evidence is the dry run in
[`competitive-dryrun-2026-12.md`](competitive-dryrun-2026-12.md) and the
clean-container install check in `scripts/verify-install.sh`. Nothing here
is published by this milestone. No tag, push or registry upload was made.

## Summary

| Channel | State | Command or remaining step |
|---|---|---|
| git + build | Works today | `pnpm install --frozen-lockfile && pnpm build && npm link` |
| container (local build) | Built; full run blocked in this dry run | `docker build -t arniko .` — build stage passed, runtime layer hit ENOSPC on a 100%-full host |
| container (published) | Built, unpublished | Push `arniko` image to a registry; no registry name is configured |
| npm tarball (local file) | Works today | `npm install -g ./dirgha-arniko-<version>.tgz` from `scripts/package.sh` |
| npm registry | Missing | One manual package creation, then enable the draft publish workflow |
| Homebrew | Built, unpublished | Tap and formula exist; the release URL they fetch from is not published |
| .deb / .rpm | Built, unpublished | `scripts/package.sh` builds them; no apt/dnf repository serves them |
| GitHub Action | Built, unpublished | `action.yml` exists; it pins a release asset that is not published |

## npm

The package is `@dirgha/arniko`. It is not on the npm registry. A user
cannot run `npm install -g @dirgha/arniko` today. The local tarball path
works and is what `verify-install.sh` checks in the `npm` case.

The publishing path is drafted, not enabled. The draft is
`.github/workflows/publish.yml.draft`. It mirrors the Dirgha publish
workflow. It uses npm trusted publishing over OIDC. It attaches provenance.
It refuses a tag that does not match `package.json`. It runs `pnpm gate`
and the packaged-install smoke test before publishing.

One credential step remains, and it belongs to a person. On npmjs.com,
create the `@dirgha/arniko` package once with a manual publish. Then add
this repository and the `publish.yml` workflow as its trusted publisher.
Trusted publishing cannot create a package that does not exist yet. After
that step, renaming the draft to `publish.yml` enables the path.

## Homebrew

The formula is `packaging/homebrew/arniko.rb`. It is pinned by sha256 to
the tarball `scripts/package.sh pins` builds. The formula fetches the
tarball from a GitHub release URL. That release is not published. So
`brew install arniko` cannot succeed for a user today. The `brew` case in
`verify-install.sh` serves the same tarball locally and rewrites only the
URL. The sha256 pin is checked exactly. That proves the formula installs
the artifact it names. It does not prove the published URL works.

## Debian and RPM packages

`scripts/package.sh` builds `arniko_<version>-1_amd64.deb` and an RPM. The
`deb` and `rpm` cases in `verify-install.sh` install each into a clean
container and scan there. No apt or dnf repository serves these files. A
user installs them from a downloaded file only.

One honesty defect was found here. Both packages declare
`nodejs (>= 20)`. The CLI requires Node `>=22.13.0`. A Debian 13 machine
with the distribution Node 20 would install the package and then fail to
start the graph. The dry-run doc records the container result. Raising the
package floor to 22 is a packaging change for the release milestone. It is
listed as a blocker in the go/no-go below, not hidden.

## Container image

`docker build -t arniko .` is the local path. The image carries the API
server and the CLI. It installs no scanner binaries. A scan inside it
reports every CLI adapter skipped, with the reason named. In the
2026-12-05 dry run the build stage succeeded, including `pnpm build`.
The runtime layer then failed with `No space left on device`. The host
disk was 100% full. The `container` case in `verify-install.sh` therefore
failed as an environment failure. It builds the image, pushes it to a
local registry, and pulls it back by digest. That case needs a rerun on
a host with several GB free before the container channel is called
verified. No public registry path is configured. Publishing needs a
registry name and push credentials, both outside this milestone.

## GitHub Action

`action.yml` and `scripts/action-run.sh` implement the action. The
`action` case in `verify-install.sh` runs the script in a container
against a pull-request fixture. It fails a commit that adds a credential
and writes a summary and SARIF. The action file still pins an older
release asset. M13 recorded that pin as outside its allowed paths. It
remains outside this milestone too. It must be re-pinned by the release
milestone before the action is advertised.

## git + build

This is the one path a user can complete today without any publication.
The README install block is the contract. The dry run executed it verbatim
in a clean directory. The transcript, timings and every failure point are
in [`competitive-dryrun-2026-12.md`](competitive-dryrun-2026-12.md).

## Windows and macOS

Windows support is WSL2 or a Linux container. macOS is best-effort. No CI
covers either platform. This milestone attempted the container path. The
image build stage passed. The full image did not complete on a full
disk. No new platform claim is added. The README now points Windows
readers at the container docs with that caveat stated where they will
see it.

## Go / no-go for the 0.2.4 tag and npm publish

**NO-GO.** The readiness surface is not yet competitive with a one-command
install. Four fixes are named, in order.

1. Raise the `.deb` and `.rpm` Node floor from 20 to 22.13, then rerun
   `verify-install.sh`. A package that installs and cannot start is worse
   than no package. Both cases passed in this dry run with the wrong
   floor declared. Passing is not the same as correct.
2. Complete the one-time npm step: create `@dirgha/arniko` on npmjs.com
   and configure the trusted publisher. Then enable the drafted workflow
   and dry-run it with `--dry-run` before the real publish.
3. Re-pin `action.yml` to the 0.2.4 release asset, or stop advertising
   the action until the release milestone does.
4. Rerun the `container` verify-install case on a host with several GB
   free. It failed here on disk space, with the build stage passing. An
   unverified container channel should not ship as verified.

The dry-run doc records what already works. The tag decision belongs to
the auditor. This page recommends against tagging until the four items
above close.
