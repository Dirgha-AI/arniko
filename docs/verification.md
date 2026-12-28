# What verifies this repository, and what does not

Short version: GitHub Actions runs on the public repository, and `scripts/local-gate.sh` runs the same checks on a local machine.

## Hosted CI

`.github/workflows/ci-fast.yml` runs on every pull request.
`.github/workflows/ci-heavy.yml` runs on every push to `main`.
It runs lint, docs style, typecheck, build, the test suite, the Rust workspace and the packaging checks.
A pull request is ready to merge when the required checks are green on its head commit.

## The local gate

`scripts/local-gate.sh` runs the checks that `.github/workflows/ci-heavy.yml` defines.
It prints one table with a row per check: its status, its time, and for anything that did not run, the reason.
It exits non-zero if any check failed or its verdict could not be recorded.

```bash
./scripts/local-gate.sh                     # every check
./scripts/local-gate.sh --fast              # the inner loop: no rust, no addon, no image
./scripts/local-gate.sh --report gate.txt   # also write the table to a file
```

Run it on the head being merged, not on a branch it was run against earlier.
A failed run keeps its step logs and the VEX JSON report under
`~/.capy/work/gate-diagnostics/<sha>-<time>/`, so the evidence survives the table.

**Keep the table.** The table is what a reviewer reads, and it is the only place a skip and its reason are written down.

## What this means when you review

- A pull request without green checks on its head is **unverified**, not clean.
- A green check is a claim about one commit. A later push is unverified again.
- A table with a SKIP row is a table with a gap. The row says why; the reviewer decides whether the reason is acceptable for that change.
- `--fast` is not the merge gate. A merge ask whose table skipped rust, the native addon or the image has not been gated.
