# The local forge

GitHub Actions is billing-blocked and the platform review credits are spent, so
merges and file history moved to a Forgejo instance on this machine. Nothing
pushes to github.com. The GitHub remote stays configured as `origin` for history
and reading; every push goes to `forge`.

Forgejo is GPLv3, a community fork of Gitea, and speaks the GitHub API closely
enough that the same pull request, status, review and merge concepts work.

## Running it

```
docker compose -f docker-compose.forgejo.yml up -d      # start
docker compose -f docker-compose.forgejo.yml ps         # health
docker compose -f docker-compose.forgejo.yml down       # stop, data kept
docker compose -f docker-compose.forgejo.yml logs -f    # the server log
```

- **URL**: <http://localhost:3030/> — bound to `127.0.0.1`, reachable from this
  machine only.
- **Repository**: `arniko/arniko-v5` at <http://localhost:3030/arniko/arniko-v5>.
- **Data**: `~/.capy/work/forgejo/data` (sqlite at `data/gitea/forgejo.db`, git
  repositories under `data/git/repositories`). Set `FORGEJO_DATA_DIR` to move it.
  The directory survives `docker compose down`, machine restarts and container
  recreation.
- **Health**: `curl -fsS http://127.0.0.1:3030/api/healthz` answers
  `{"status":"pass"}`. The container's own healthcheck runs the same call.
- **Restart policy**: `restart: unless-stopped`, so a docker daemon restart
  brings it back without a compose command. The database is sqlite in a file
  beside the repositories, so a restart loses nothing that was pushed.

Verify a restart the boring way:

```
docker compose -f docker-compose.forgejo.yml restart forgejo
curl -fsS http://127.0.0.1:3030/api/healthz
git -C /workspace/arniko-v5 ls-remote forge main    # the branch is still there
```

## Accounts

Two accounts, and the split is deliberate: one can approve, the other can merge,
and neither can do both jobs alone.

| Account | Role | Password | Token |
| --- | --- | --- | --- |
| `arniko` | admin, repository owner. Configures protection, approves reviews, runs the gate (its token posts the status). | `~/.capy/work/forgejo/admin-password` | `~/.capy/work/forgejo/token` |
| `ci-gate` | non-admin collaborator with write access. Pushes branches and performs merges. | `~/.capy/work/forgejo/ci-gate-password` | `~/.capy/work/forgejo/token-ci-gate` |

Both files are mode 0600 and outside the repository. `git` on this machine is
pointed at the forge through a credential store at
`~/.capy/work/forgejo/git-credentials`. That store is configured as a local (not
committed) `credential.helper` in `.git/config`, so branch pushes need no token
in the URL.

Protection has `apply_to_admins: true`, so the admin is bound by the same rules:
`arniko` cannot merge past a red gate either, and cannot merge without an
approval from somebody else. Reset a password with

```
docker exec -u git arniko-forgejo forgejo admin user change-password --username arniko --password '<new>'
```

## The gate

`scripts/local-gate.sh` runs the checks `.github/workflows/ci-heavy.yml` runs, on this
machine, and posts the verdict to the forge as a commit status in the
`local-gate` context.

```
./scripts/local-gate.sh                     # the merge gate: every check
./scripts/local-gate.sh --fast              # install, lint, typechecks, build, test
./scripts/local-gate.sh --no-docker         # no image build, no health check
./scripts/local-gate.sh --testbed           # also the testbed image and tests/e2e
./scripts/local-gate.sh --matrix            # also the node 22 and 24 legs
./scripts/local-gate.sh --sha <sha>         # post the status on another commit
./scripts/local-gate.sh --report gate.txt   # also write the summary table to a file
```

The table at the end of every run says what the gate runs and what a full run
looks like. Each check gets one row with PASS, FAIL or SKIP, the time, and the
reason the check did not run. A skip is never silent, and a skip with no reason
is a bug in the script.

The gate first checks that the tree is the commit it will post to. An
uncommitted edit is a FAILED `tree clean` row, because a `success` on a commit
that the tree does not match is a green tick nobody earned. `--allow-dirty` is
there for a run you know is throwaway, and it says so in the table.

The status it posts:

- `pending` before the first check, so a reviewer can see a gate is running
  rather than absence;
- `success` when every check that ran passed, with the count of skips and their
  names in the description;
- `failure` when any check failed;
- and if the status *cannot be posted*, the gate itself exits 1. A verdict the
  forge never received is the same as no gate at all, and protection reads it
  that way.

```
curl -fsS -H "Authorization: token $(cat ~/.capy/work/forgejo/token)" \
  http://localhost:3030/api/v1/repos/arniko/arniko-v5/commits/<sha>/statuses
```

`--fast` is for the inner loop. It is not a merge gate. A merge ask whose table
has a SKIP row for rust, the native addon or docker has not been gated, and the
reviewer should say so. The gate that counts is the default one.

### What it does not do

There is no Actions runner on this machine. The gate is the check, not a
workflow executor. It runs on the host where the toolchain and the docker
daemon already are instead of re-installing them inside a container. That means
**the gate has to be run**.

Protection blocks a merge until a `success` exists in the `local-gate` context
for the head commit, so a gate nobody ran blocks the merge instead of passing
it. It cannot be run for you, and it cannot be skipped quietly.

`scripts/act-ci.sh` and `.actrc` are the older, alternative path: nektos/act
executes the workflow YAML itself in Docker. It is not installed here. Use it
when you have changed `ci-heavy.yml` and want the YAML's own verdict.

### When the mirror stops answering git

The bare repository lives on a drive that does not sync empty directories, and a bare
repository needs `refs/`, `refs/heads/` and `refs/tags/` to exist. Without them git
says "does not appear to be a git repository" for every clone and fetch.

```
scripts/mirror-guard.sh $HOME/.capy/drive/captain-arniko/repo/arniko-v5.git
```

It recreates the directories and packs the refs, which is what keeps a branch across
the next sync. Run it after a push. A branch pushed since the last pack lives in
`refs/heads` as its own file and does not survive the directory going away.

### One gate at a time

Every thread running this gate on its own machine repeats ten to twelve minutes of
CPU and competes for the same memory. `scripts/gate-queue.mjs` runs it serially on
one machine and keeps the Rust target directory, the pnpm store and the Docker
layers between runs. A thread submits a commit, waits on a verdict file, and holds
no machine.

`docs/gate-queue.md` has the commands. The queue runs this script; it does not
replace it, and a verdict carries the blob sha of the gate that produced it.

## Protection on `main`

One rule, `main`, created through
`POST /api/v1/repos/arniko/arniko-v5/branch_protections`:

| Setting | Value | Why |
| --- | --- | --- |
| push | disabled, `arniko` whitelisted | History on `main` comes from merges only. |
| status checks | `local-gate` required | A red or missing gate blocks the merge. |
| required approvals | 1 | Somebody who is not the author reads the diff. |
| dismiss stale approvals | on | A push after approval needs a fresh approval. |
| block on rejected reviews | on | A change request blocks until it is dismissed or resolved. |
| block on outdated branch | on | The head must contain the base it merges into. |
| apply to admins | on | The owner does not bypass this. |

Read the rule back:

```
curl -fsS -H "Authorization: token $(cat ~/.capy/work/forgejo/token)" \
  http://localhost:3030/api/v1/repos/arniko/arniko-v5/branch_protections
```

## The review rule

The platform reviewer has no credits. The reviewer is another crew thread that
did not write the change, and it reads the diff in the order
`skills/adversarial-review/SKILL.md` sets out. A subagent on a machine of its
own works as a reviewer too. A branch that was "reviewed" by its author has had
no review.

**Requesting review.** Open the pull request in Forgejo against `main` and say in
the body what the change does, which command proves it, and what is not covered:

```
curl -fsS -H "Authorization: token $(cat ~/.capy/work/forgejo/token-ci-gate)" \
  -H 'Content-Type: application/json' \
  -X POST http://localhost:3030/api/v1/repos/arniko/arniko-v5/pulls \
  -d '{"head":"capy/my-branch","base":"main",
       "title":"short title",
       "body":"what changed, the command that proves it, what is not covered"}'
```

Then run the gate on the tree the merge will produce and let it post:

```
git checkout capy/my-branch && git merge origin/main   # bring the base in first
./scripts/local-gate.sh                                # posts local-gate on HEAD
```

**Who reviews.** A different thread or subagent from the one that wrote the
branch. It records what it found on the pull request: severity, file and line,
how it was confirmed. Then one of two things happens.

The findings are fixed, or each is rebutted with a reason in the pull request.
Nothing is dropped silently. Its verdict is a review, not a comment:

```
curl -fsS -H "Authorization: token $(cat ~/.capy/work/forgejo/token)" \
  -H 'Content-Type: application/json' \
  -X POST http://localhost:3030/api/v1/repos/arniko/arniko-v5/pulls/<index>/reviews \
  -d '{"event":"APPROVED","body":"reviewed the diff; findings above, all fixed or rebutted"}'
```

`event` is `APPROVED`, `REQUEST_CHANGES` or `COMMENT`. A `REQUEST_CHANGES` review
blocks the merge on its own.

The approver must be `arniko`, not the author's own account. Forgejo does not
count an author's approval toward `required_approvals`, and the account split
above means the merging identity cannot approve its own change.

**Merging.** The merge is performed by `ci-gate`, which is subject to protection,
and only after the checks and the approval are both present:

```
curl -fsS -H "Authorization: token $(cat ~/.capy/work/forgejo/token-ci-gate)" \
  -H 'Content-Type: application/json' \
  -X POST http://localhost:3030/api/v1/repos/arniko/arniko-v5/pulls/<index>/merge \
  -d '{"Do":"merge","MergeTitleField":"Merge pull request #<index>: <title>",
       "head_commit_id":"<head sha>","delete_branch_after_merge":false}'
```

The API answers 200 on a merge and 405 with the reason when protection refuses
it. The field `head_commit_id` pins the merge to the commit the gate checked, so
a push between the status and the merge cannot slip through. `Do` is `merge` — a
merge commit, never a rebase or a squash, because these branches carry other
threads' commits and their history stays intact.

Anything that is not a mechanical conflict stops here rather than being resolved
by choosing a side. A conflict in a semantic change is a code change nobody
reviewed, so it goes back for review as its own commit on the branch.

### Checking a merge by hand

```
curl -fsS -H "Authorization: token $(cat ~/.capy/work/forgejo/token)" \
  http://localhost:3030/api/v1/repos/arniko/arniko-v5/commits/main/status \
  | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const r=JSON.parse(s);console.log(r.state, r.statuses.map(x=>x.context+"="+x.status).join(" "))})'
```

A `main` that shows `local-gate=success` for its head commit is a `main` whose
last change went through this.
