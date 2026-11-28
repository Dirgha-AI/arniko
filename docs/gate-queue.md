# The gate queue

One machine runs the merge gate for every branch. Threads submit a commit, read a
verdict file, and never run the gate themselves.

## Why

The gate is ten to twelve minutes of CPU. It installs, lints, runs two typechecks, a
build, the whole suite, the Rust workspace, the native addon, a Docker image and a
health check. Eight threads running that at once compete for one memory pool and
finish later than a queue does.

The queue keeps warm state on its one machine: the installed packages, the Rust
target directory, the pnpm store and the Docker layer cache. A warm run reuses all
four. ARNI-104 reports what that is worth; the two full suite runs are most of what
is left, and no cache touches them.

## Submitting a commit

```
node scripts/gate-queue.mjs enqueue --sha <commit> --branch <name> --requester <thread>
```

The commit must be pushed to the remote the queue reads. A branch name is refused,
because a branch moves and a verdict does not.

The request lands in `handoffs/gate-queue/requests/` on the captain drive. Any
thread on any machine can submit, and none of them needs access to the gate
machine's disk.

`enqueue` is idempotent. A commit that already has a verdict, or already sits in the
queue, is not queued twice.

## Waiting for the verdict

```
node scripts/gate-queue.mjs wait --sha <commit> --timeout 3600
```

`wait` polls `handoffs/gate-queue/<commit>.json` on the captain drive. The thread
holds no machine while it waits, and it can stop at any time without the gate
noticing.

Exit codes: 0 when no check failed, 1 when a check failed, 2 when no verdict arrived
before the timeout, and 3 for a partial run under `--strict`.

Exit 0 covers `pass_with_skips`, because the gate itself treats named skips as
mergeable. A caller that will not act on a run where a check did not execute passes
`--strict` and gets 3 instead.

A thread that prefers to poll the file itself reads the same document:

```json
{
  "verdict": "pass",
  "line": "every check ran and passed",
  "checks": [{ "name": "lint (pnpm lint)", "status": "pass", "seconds": 1, "note": "" }],
  "failed": [],
  "not_run": []
}
```

## Reading a verdict

| Verdict | Meaning |
| --- | --- |
| `pass` | Every check ran and passed. |
| `pass_with_skips` | No check failed. Some did not run, and `not_run` names each one with its reason. |
| `fail` | A check failed. `failed` names it and its `output` carries the last lines it wrote. |
| `fail`, line starts with `incomplete` | The gate stopped before it wrote a result. Nothing is known about the checks, so nothing passes. |

The fourth row is the one to read carefully. An interrupted run, a killed run and a
run that could not write its document all land there. A missing verdict is never a
pass.

## The mirror it reads

The queue fetches from the bare mirror on the captain drive. That mirror loses its
`refs/` directory whenever the drive syncs without empty directories, and git then
reports "does not appear to be a git repository".

`scripts/mirror-guard.sh <path>` repairs it. It recreates the directories, packs the
refs so the next sync keeps them, and exits 1 rather than claiming success when the
repository holds no refs at all.

```
scripts/mirror-guard.sh $HOME/.capy/drive/captain-arniko/repo/arniko-v5.git
```

Run it after pushing a branch. A branch pushed since the last pack lives in
`refs/heads` as its own file, and packing it is what makes it survive the directory
being dropped. `enqueue` refuses with this command in the message when the mirror
does not answer git, so a thread sees what to run instead of a fetch error.

## Working the queue

The gate machine runs one of these:

```
node scripts/gate-queue.mjs run --drain          # gate what is queued, then stop
node scripts/gate-queue.mjs run --serve          # keep working as requests arrive
node scripts/gate-queue.mjs status               # queue depth and recent verdicts
```

Two workers cannot run at once. A worker takes a lock, and the lock is stale after a
machine restart, so the next run recovers on its own.

A worker exits when the queue is empty and the machine goes to sleep. Whoever holds
the gate machine starts it again. `enqueue` prints the command.

## What the gate checks are

The queue changes where and when the gate runs. It does not change what the gate
checks. It checks the commit out detached in one long-lived tree and runs the
`scripts/local-gate.sh` from that commit, which is what CI does with the workflow a
pull request carries.

The verdict records the blob sha of the gate script that ran, so a reader can tell
which gate produced the answer.

A commit older than the `--json` flag carries a gate that rejects it. The queue runs
that commit's gate again asking for its summary table and reads the table, and the
verdict records `gate.format: "table"`. The checks are the same ones. The per-check
output on a failure is not, because that gate never wrote it.

The queue does not rebase, retry, fix or merge. It reports a verdict and stops.

A queue verdict is not posted to the forge. The gate has no flag for it, and the
queue runs the gate with `--no-post`, so branch protection does not see a queue run.
The verdict file says so in its `forge.state` field: `not_requested`. Posting the
status from the verdict is the next step, and it needs the forge token on the gate
machine.

## Cold and warm

The queue owns two caches: the Rust target directory, inside its checkout, and the
calibration scanner binaries, beside it. Deleting the state directory makes both
cold.

The pnpm store is not the queue's. pnpm reads `store-dir` from `.npmrc` or
`--store-dir` and ignores `npm_config_store_dir`, so the store is the machine's and
every run on that machine shares it.

A cold run:

```
rm -rf ~/.capy/work/gate-queue
docker builder prune -af && docker image prune -af
pnpm store prune
```

Two workers cannot run at once. The lock is taken with `O_EXCL`, so the claim and the
check are one operation rather than two.

## Why a verdict file is never half written

A verdict is written to a temporary file in the same directory and renamed over the target. A reader sees the previous document or the new one, never a partial one. That claim was measured on the captain drive rather than assumed. A second process parsed a 60 KB document 5,595 times while 1,322 replacements landed, with no parse failure.

The same writer without the rename gave 74 torn reads in 36,300.

Configuration lives in the header of `scripts/gate-queue.mjs`.
