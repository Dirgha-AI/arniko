# `src/adapters/` - external agent adapters behind a port

## Purpose

Run an installed coding-agent CLI over a workspace and capture what it said. The
module owns the port, the allowlist, the runner, the scratch record, the scan
wiring and the refusals. It does not produce findings: an agent's sentence is a
claim, and `src/scanners/` owns the evidence a finding needs.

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
- **Read-only is not an isolation claim.** The reference adapter passes
  `--sandbox read-only`, which stops the agent writing to the workspace. The
  port does not claim the agent is safe against network use or prompt
  injection. The operator's CLI configuration and sandbox own that boundary.
- **A scan calls the port only when its config says so.** `wiring.ts` runs after
  the deterministic scanners and only for `adapters.enabled: true`; a default
  scan starts no process. Its config is a closed shape (`agents`, `timeoutMs`,
  `scratchRoot`), and an unknown field is refused by name before anything runs.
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
through the run paths. It covers a dry run, a completed run, a missing binary, a
refused probe, a non-zero exit, a failed turn, a timeout, the output cap and
every refused request field. The scratch files are read back and compared with
the record. `wiring.test.ts` drives that fake through a scan: off by default, the
enabled path with the deterministic finding intact, a failed agent that does not
change the scan, an unknown id and a named command refused, a planned adapter
skipped, a non-repository target skipped, and a timeout that fails the advisory
alone.

## Owner

Department 1 — Scanners and adapters. Its failure mode is a tool that breaks
quietly and reads as a clean result.

## Never

- Never add a request field that names an executable, an argument, a shell, an
  environment or a working directory outside the root.
- Never expose an adapter by a name that is not in `registry.ts`, and never run
  a planned adapter against a guessed argv.
- Never put the prompt in the argv or pass it through a shell.
- Never call a run `ran` because the exit code was zero. The adapter's terminal
  event is the only answer.
- Never turn an agent's message into a finding. Findings come from a scanner
  with a parser, a rule id and evidence.
- Never let an advisory change the findings array, a scanner report, the risk
  score or the scan status. It is a record of a run, not a verdict on the code.
- Never delete a scratch directory here. The caller owns the evidence.
- Never treat a missing binary, a refused probe or a planned adapter as a run
  with nothing found.
- Never add a model call to this module. It runs a binary the operator already
  installed.
