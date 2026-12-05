# Distribution

Arniko installs five ways: Homebrew, a Debian package, an RPM, an npm tarball,
and a container image. Each one is checked by installing it into a clean
container and running a scan there. `scripts/verify-install.sh` is that check.

## What ships

| Artifact | Built by | Contains | Installs with |
| --- | --- | --- | --- |
| `dirgha-arniko-0.2.4.tgz` | `npm pack` | the package and its declared files | `npm install -g` |
| `arniko_0.2.4-1_amd64.deb` | `dpkg-deb` | the package, production `node_modules`, completions | `apt install ./…deb` |
| `arniko-0.2.4-1.fc41.x86_64.rpm` | `rpmbuild` | the same tree under `/usr/lib/arniko` | `dnf install ./…rpm` |
| `packaging/homebrew/arniko.rb` | hand-written | the formula, pinned by sha256 | `brew install` |
| `ghcr.io/dirgha-ai/arniko:0.2.4` | `Dockerfile` | the API server and the CLI, no scanner binaries | `docker run` |

`./scripts/package.sh` builds the first three and rewrites the formula's pin.

None of them install a scanner. Arniko detects which scanners exist and reports
each absent one as `skipped`, with the reason. A run never claims a clean result
for a tool that did not run.

## Homebrew

```bash
brew tap dirgha-ai/arniko
brew install arniko
```

The formula lives at `packaging/homebrew/arniko.rb`. It installs the package with
`std_npm_args`, links `bin/arniko`, and generates the three completion files from
the installed binary.

The formula pins a sha256 for the tarball. Homebrew checks it before unpacking,
so a tarball that differs from the pin stops the install.
`scripts/package.sh pins` is the only supported way to change it, because it
reads the hash of the artifact it just built.

The formula's `test do` block is part of the distribution check. It plants a
credential and runs `arniko scan` on it, so a formula that installs a CLI which
starts and finds nothing fails Homebrew's own test.

## Debian

```bash
sudo apt install ./arniko_0.2.4-1_amd64.deb
```

The package declares `Depends: nodejs (>= 22.13)`, the floor `package.json`'s
`engines.node` names. Debian 13 ships node 20.19, which is below it, so the
install refuses rather than installing a CLI whose graph cannot start; install a
Node 22.13 or newer first. Ubuntu 24.04 ships node 18 and refuses for the same
reason.

Files:

| Path | What it is |
| --- | --- |
| `/usr/bin/arniko` | launcher, `exec node /usr/lib/arniko/node_modules/@dirgha/arniko/dist/cli.js` |
| `/usr/lib/arniko` | the package and its production dependencies |
| `/usr/share/bash-completion/completions/arniko` | bash completion |
| `/usr/share/zsh/site-functions/_arniko` | zsh completion |
| `/usr/share/fish/vendor_completions.d/arniko.fish` | fish completion |

`ARNIKO_NODE` names a different interpreter when node is not on the default PATH.

## RPM

```bash
sudo dnf install ./arniko-0.2.4-1.fc41.x86_64.rpm
```

The spec is `packaging/rpm/arniko.spec`. It carries the same payload and the same
completion paths. It requires `nodejs >= 20`. Fedora 41 ships node 22.

Building needs `rpmbuild`. When it is not on the machine, `scripts/package.sh rpm`
builds inside a Fedora container, because the RPM payload is the Fedora tree and
nothing else can seal it.

## npm

```bash
npm install -g ./dirgha-arniko-0.2.4.tgz
```

The tarball is built from the commit. `scripts/package.sh` packs
`git archive HEAD` plus the built `dist/` and `native/` with `pnpm pack`, which
normalises the mtimes, the modes and the published `package.json`. `npm pack`
writes a different `package.json` and so a different sha256, which is why the
release and this script both use pnpm.

A release publishes its own digest and the formula follows it. The committed pin
for 0.2.4 is the sha256 of the tarball built on `dirgha-server` with
`./scripts/package.sh tgz` from a tree carrying this file and version 0.2.4.
`scripts/package.sh pins` wrote the formula and
`packaging/homebrew/dirgha-arniko-0.2.4.tgz.sha256` from that asset.

A rebuild of a later `main` does not reproduce it, because that is a different
tree. Re-pin from the published release asset before the tag is announced. That
asset is the file a user downloads.

The tarball also carries `native/arniko-vex.linux-x64-gnu.node`, a compiled Rust
addon. Its bytes came out identical here across the release and two local builds,
so nothing in this file claims it varies; a different rustc on another machine is
untested. Pin from the published asset either way: that is the file a user
downloads, and no local build can overrule it.

## Container

```bash
docker run --rm -p 3010:3010 ghcr.io/dirgha-ai/arniko:0.2.4@sha256:<digest>
```

The tag scheme is `:0.2.4` for an exact release, `:0.2` for the newest patch in
that minor line, and `:latest` for the newest release. Nothing in this repository
pushes those tags: the release runbook does it, out of tree. A pipeline that must
not change under it pins the digest, not the tag.

A digest is the hash of the image manifest. It is recorded when the image is
pushed, and it changes if any layer changes, including a rebuild of unchanged
source. `scripts/verify-install.sh container` builds the image, pushes it to a
local registry, reads the digest the push produced, and then pulls that digest
back and runs the probe inside it. The value it records is written to
`dist-pkg/image-digest.txt`.

`docs/docker.md` describes what the image contains and the environment it reads.

## GitHub Action

```yaml
- uses: Dirgha-AI/arniko@v0.2.4
  with:
    tarball-url: ${{ vars.ARNIKO_TARBALL_URL }}
    sha256: ${{ vars.ARNIKO_TARBALL_SHA256 }}
    fail-on: reachable:critical
```

The job needs two commits of history, because the default base is the parent.
Check out with `fetch-depth: 0`, or name `base` yourself. Without either the step
deepens a shallow clone by one first, and it fails loudly when it cannot.

The action installs the pinned tarball, checks its sha256 before npm sees it, and
runs `arniko ci` on the change. It has no default for `tarball-url`: a default
that points at nothing is how an install step reports success without installing
Arniko.

Inputs are listed in `action.yml`. The gate step is `scripts/action-run.sh`,
which is a file rather than inline YAML so the same lines run in a container
under `scripts/verify-install.sh action`.

The step fails the job in four cases, and prints which one:

| Exit | Meaning |
| --- | --- |
| 1 | a finding in scope matched the policy |
| 2 | the command could not run, or it wrote no summary |
| 3 | it ran and the answer is not trustworthy |
| 0 | no finding in scope matched the policy |

Exit 0 with no summary file is treated as exit 2. A run that judged nothing must
not report a pass.

To send results to GitHub code scanning, set `upload-sarif: true` and grant the
job `security-events: write`.

## pre-commit

```yaml
repos:
  - repo: https://github.com/Dirgha-AI/arniko
    rev: v0.2.4
    hooks:
      - id: arniko
```

`.pre-commit-hooks.yaml` declares two hooks. `arniko` fails a commit that
introduces a high or critical finding in any state. `arniko-secrets` runs only
the credential scanner and fails on a critical one.

Both use `language: system`, so install Arniko first with Homebrew, the package
or npm. Both set `pass_filenames: false`: pre-commit would otherwise hand the hook
a subset of changed files, and the scan would be smaller than the commit.

The hook judges the staged index against HEAD. It builds a commit object from
`git write-tree` and compares it, so an edit that is not staged cannot pass and a
staged one cannot be missed. No ref points at the commit it builds.

The default policy is a severity, not a state. A committed credential is a
`present` or `unknown` finding, and the pull request default of
`reachable:critical` would let it through.

## Shell completion

```bash
arniko completion bash   # source <(arniko completion bash)
arniko completion zsh    # arniko completion zsh > "${fpath[1]}/_arniko"
arniko completion fish   # arniko completion fish > ~/.config/fish/completions/arniko.fish
```

The three scripts are rendered from one table in `src/cli/completion.ts`, and the
rendered copies are committed under `packaging/completions/` for the packages to
install. `tests/packaging/completion.test.ts` runs every flag in that table
through the real parser, so a flag the CLI refuses cannot stay in the completion.

`feeds`, `pool` and `energy` accept a flag they do not know, so the completion
offers their names only. A completion cannot vouch for a flag its command will
not refuse.

## Checksums

| Artifact | Value | Recorded in | Verify with |
| --- | --- | --- | --- |
| release tarball | sha256 | `packaging/homebrew/dirgha-arniko-0.2.4.tgz.sha256`, `packaging/homebrew/arniko.rb` | `sha256sum -c dirgha-arniko-0.2.4.tgz.sha256` |
| container image | manifest digest | `dist-pkg/image-digest.txt` after a push | `docker pull ghcr.io/dirgha-ai/arniko@sha256:<digest>` |
| `.deb`, `.rpm` | no separate checksum | — | they are installed from a local file the user downloaded |

The tarball's sha256 is a property of the artifact. Adding a byte to any file the
tarball carries changes it, this file among them. The committed record is the
`sha256` line in the formula and the versioned `.sha256` file beside it.

`scripts/package.sh pins` rewrites both from the artifact it built.
`tests/packaging/artifacts.test.ts` fails if the two disagree. The last build of
this tree produced the value in both.

## Verifying a release

```bash
./scripts/verify-install.sh            # every install path, in clean containers
./scripts/verify-install.sh deb rpm    # two of them
```

Each case starts from an image with nothing of ours on it and installs the
artifact the way the section above says. Then it runs
`packaging/verify/probe.sh`, which checks seven things:

1. `arniko --version` prints a version.
2. A scan names a planted credential at `leak.js:1`.
3. That finding is `critical`.
4. The scan exits 1.
5. A clean tree scans clean and exits 0.
6. `arniko pre-commit` refuses the staged credential and exits 1.
7. The bash, zsh and fish completion scripts parse. Every case installs all three
   shells, and a case that finds none fails.

A case that prints no evidence fails. So does a case whose scan finds nothing:
that is the false-clean the probe exists to catch.

## At release time

1. **Gate the exact commit.** `pnpm gate` must pass on the commit that will be
   tagged. A red gate blocks the tag: fix the failure or record it in
   `docs/defects.md` with an owner, then re-run the gate. A skip does not count
   as a pass. The gate prints every skip and its reason; the release notes say
   which ones remain.
2. `./scripts/package.sh --no-build` builds all three artifacts from the tree as
   it stands.
3. `./scripts/package.sh pins` writes the tarball's sha256 into the formula.
4. `./scripts/verify-install.sh` runs every case against those artifacts.
5. Publish the `.tgz`, `.deb` and `.rpm`, and the image, then record the image
   digest beside the tag.

Step 3 is what keeps the formula honest. A pin left from an earlier tree fails
the Homebrew case at step 4, because Homebrew checks the hash before it unpacks.

### When a scanner binary is missing

Arniko installs no scanner binaries. A missing `opengrep`, `betterleaks`,
`trivy`, `trufflehog` or other adapter binary is a skip, never a clean run:

- the adapter returns `skipped` with the binary name and the install hint;
- a test that needs that binary skips with the same named requirement, and the
  gate's output records it;
- the release notes name the scanners that did not run.

Install the binary and re-run the gate when it is part of the claim being
released. Do not delete the test, do not remove the scanner from the requested
set, and do not let a skip read as "no findings".
