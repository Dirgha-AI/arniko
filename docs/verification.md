# What verifies this repository, and what does not

Short version: a script on a machine, and nothing hosted. This page exists so that
nobody reads the absence of a red X on a pull request as a green tick.

## The gate of record

`scripts/local-gate.sh` is what verifies a change. It runs the checks that
`.github/workflows/ci.yml` defines. It prints one table with a row per check: its
status, its time, and for anything that did not run, the reason. It exits non-zero
if any check failed or its verdict could not be recorded.

```bash
./scripts/local-gate.sh                     # every check; this is the merge gate
./scripts/local-gate.sh --fast              # the inner loop: no rust, no addon, no image
./scripts/local-gate.sh --report gate.txt   # also write the table to a file
```

It must be run **on the head being merged**, not on a branch it was run against
earlier. It refuses to post a verdict for a working tree that differs from the commit it
would post to, and that case is a `tree clean` FAIL row. A failed run keeps its
step logs and the VEX JSON report under
`~/.capy/work/gate-diagnostics/<sha>-<time>/`, so the evidence survives the
table.

The verdict goes to the local forge as a commit status in the `local-gate`
context, and `main` refuses a merge without it plus one approval. The forge, the
protection rule and the exact merge call are in [local-forge.md](local-forge.md);
the check list and the mapping to each `ci.yml` job are in [local-ci.md](local-ci.md).

**Keep the table.** The status is what the forge reads; the table is what a
reviewer reads, and it is the only place a skip and its reason are written down.

## GitHub Actions

Actions is billing-blocked on this repository. Every job fails at zero steps with:

```
The job was not started because recent account payments have failed or your
spending limit needs to be increased.
```

The repository is private, and minutes on a private repository are billed. Three
consequences worth stating plainly:

- **A green hosted-CI result cannot be produced here right now.** A pull request
  that says "waiting on CI" is waiting on nothing. Say what the local gate printed
  instead, and if the gate has not been run, say that.
- **Actions is free on public repositories.** That is the cheapest real fix for
  hosted CI: make the repository public, or move it to an organisation with a paid
  plan. Neither is a decision this file makes.
- **A self-hosted runner is the other route.** The same workflow would run on a
  machine this project controls, with the toolchain the gate already needs.

Until one of those happens, the gate is the gate. That is a statement about this
repository's verification, not a claim that the checks are worse. The table above
runs the same steps on the same tree, and it refuses to report a skip as a
pass.

## What this means when you review

- A pull request without a `local-gate` success is **unverified**, not clean.
- A `local-gate` success is a claim about one commit. A later push is unverified
  again, and protection asks for a fresh status.
- A table with a SKIP row is a table with a gap. The row says why; the reviewer
  decides whether the reason is acceptable for that change.
- `--fast` is not the merge gate. A merge ask whose table skipped rust, the native
  addon or the image has not been gated.
