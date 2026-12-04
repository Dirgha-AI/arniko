# `src/adapters/` - external agent adapters behind a port

## Purpose

Run an installed coding-agent CLI over a workspace and capture what it said. The
module owns the port, the allowlist, the sandbox, the runner, the scan wiring and
the refusals. It does not produce findings: `src/scanners/` owns that evidence.

## Invariants

- **A request is data.** `AgentRequest` carries an agent id, an absolute
  workspace, a prompt, a timeout and a dry-run flag. `readRequest` refuses any
  other key by name, so `command`, `args`, `argv`, `shell`, `env`, `cwd` and
  `binary` cannot arrive through a workflow file and reach a process.
- **The allowlist owns the process.** `registry.ts` is the closed list of
  adapters. Each entry owns its executable, version probe, fixed argv and output
  reader. A planned adapter has none of those, so a request for one is
  `skipped`; no flag is guessed.
- **The prompt travels on stdin.** It is never an argv entry and never a shell
  string. A prompt with a newline, a quote or `$(...)` is the same bytes to the
  child. There is no `shell: true` anywhere in this module.
- **The workspace is confined.** The workspace resolves inside the run root.
  A relative path, a missing directory or a symlink that leaves the root is
  refused before any process starts.
- **A dry run starts nothing.** It reports the plan derived from the allowlist,
  carries the prompt's digest and creates no directory. It does not probe the
  binary either, because a probe is a process.
- **`ran` needs the adapter's own terminal event.** A zero exit with no output,
  with unparseable output, or without `turn.completed` is `failed`. A
  `turn.failed` or `error` event is the agent's own failure and wins over a zero
  exit. There is no "clean" value.
- **A run that did not start is `skipped`.** A missing or refused binary is
  `binary_missing`, with the probe command in the reason. A planned adapter is
  `policy_excluded`, with the gap named. Neither has a scratch directory.
- **Every process run leaves a record.** `stdout.log`, `stderr.log` and
  `run.json` are written under a per-run scratch directory with owner-only
  permissions. The record carries the argv, the prompt digest, the version, the
  clock, the exit and the failure kind. It carries no findings.
- **The clock and the output are bounded.** A timeout outside the configured
  range is refused, not clamped. A stream past the output cap stops the run and
  is `failed`; the cap is not a truncation of a report that then reads whole.
- **An adapter run is a sandboxed run.** `sandbox.ts` wraps bubblewrap
  (`bwrap`) as a separate process: `--unshare-all` (the network namespace is
  removed; `--share-net` only for `network: egress`), a fresh root with the
  runtime directories read-only, a fresh `/tmp`, and one writable directory — a
  copy of the target at `/work`, the child's cwd. The probe runs in it too. The copy is deleted on success,
  failure and timeout. `RLIMIT_CPU`/`RLIMIT_AS` come from `prlimit` when present;
  the record carries `null` for a limit the platform could not set.
- **A sandbox failure is `adapter_error`.** A missing backend, an unusable
  namespace, a copy that cannot be made or removed and bubblewrap's own setup
  error are `failed`/`adapter_error`, `executed: false` when nothing started.
  Never a finding, a skip, `binary_missing` or a clean scan. It is this module's
  vocabulary, not a member of the scanner `failureKind` contract.
- **The network is off by default.** `adapters.network` is `none` or `egress`,
  and a typo is refused. The host stays readable, so a target with credentials
  can expose them to the agent and, under `egress`, to its provider (ADR-0030).
- **A scan calls the port only when its config says so.** `wiring.ts` runs after
  the deterministic scanners and only for `adapters.enabled: true`; a default
  scan starts no process. Its config is a closed shape (`agents`, `timeoutMs`,
  `scratchRoot`, `network`), and an unknown field is refused by name first.
- **An advisory is not a finding.** Every answer is an `AdapterAdvisory` stored
  beside the scan's findings with the run that supports it, and its provenance
  says `contributesFindings: false`. The findings array, the scanner reports,
  the risk score and the scan status are never changed by an advisory. A failed
  or refused agent says so in its own status instead of failing the scan.

## Tests

The five conditions a module must meet to count as tested are in
`docs/testing.md`; the floor, where one exists, is in `vitest.config.ts`.

```bash
pnpm vitest run tests/adapters
```

`codex.test.ts` reads the reference adapter's JSON Lines stream. It covers the
last message, a failed turn, an error event, a missing terminal event, an empty
stream, a non-JSON line and a malformed item. `registry.test.ts` pins the closed
allowlist and the planned entries. `run.test.ts` drives a fake `codex` binary
through the run paths with a test sandbox double. It covers a dry run, a
completed run, a missing binary, a refused probe, a non-zero exit, a failed
turn, a timeout, the output cap, every refused request field and the sandbox
failure paths. The scratch files are read back and compared with the record.
`sandbox.test.ts` pins the bubblewrap argv and the copy caps on any platform.
`sandbox.linux.test.ts` proves the enforcement against real bubblewrap — no
network beyond loopback, no host writes, a removed copy — and skips with a
printed reason where namespaces are unavailable. `wiring.test.ts` drives the fake
through a scan; its run cases need the real sandbox.

## Owner

Department 1 — Scanners and adapters. Its failure mode is a tool that breaks
quietly and reads as a clean result.

## Never

- Never add a request field that names an executable, an argument, a shell, an
  environment, a network mode or a working directory outside the root.
- Never expose an adapter by a name that is not in `registry.ts`, and never run
  a planned adapter against a guessed argv.
- Never put the prompt in the argv or pass it through a shell.
- Never call a run `ran` because the exit code was zero. The adapter's terminal
  event is the only answer.
- Never run an adapter, or its version probe, on the host because the sandbox is
  missing or could not start. That answer is `failed`/`adapter_error`.
- Never add `network`, `sandbox`, `command` or a binary to `AgentRequest` or to
  a scan's `adapters` config. The only network value an operator may set is
  `adapters.network`, and it is a closed pair.
- Never keep the copy of the target after a run, and never let a copy that
  survived the run read as `ran`.
- Never turn an agent's message into a finding. Findings come from a scanner
  with a parser, a rule id and evidence.
- Never let an advisory change the findings array, a scanner report, the risk
  score or the scan status. It is a record of a run, not a verdict on the code.
- Never delete a scratch directory here. The caller owns the evidence.
- Never treat a missing binary, a refused probe or a planned adapter as a run
  with nothing found.
- Never add a model call to this module. It runs a binary the operator already
  installed.
