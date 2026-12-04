# 0030. An agent advisory sits beside a scan's findings, never among them

- **Status:** Accepted
- **Date:** 2026-12-05
- **Governs:** `src/adapters/`, `src/orchestrator.ts`, `tests/adapters/`
- **Decision owner:** Department 1 - Scanners and adapters

## Context

ADR-0028 added the port and one reference adapter. Nothing in a scan called it.
Wiring it raises a question the port left open: what does a scan do with an
agent's message?

The deterministic scanners are the product's claim. A finding needs a rule id, a
location and evidence. An agent CLI writes prose. If that prose entered
`findings`, a scan could gain a row with no rule and no support.

That is the fabrication this repository exists to prevent. A failed agent could
also turn a good scan red.

The process boundary is the second hazard. The port's request is data and refuses
a command. A scan config is another place a workflow layer could name a binary.
The wiring has to keep that refusal rather than assume it.

## Decision

`src/adapters/wiring.ts` calls the port after the deterministic scanners finish.
It runs only when `adapters.enabled` is exactly `true`. A scan without that value
never reaches the wiring. The default path starts no process.

The wiring config is closed: `enabled`, `agents`, `timeoutMs`, `scratchRoot`.
Any other field is refused by name before a process is considered. An id outside
the registry's allowlist is `refused`. A planned adapter is `skipped` by the port.

A non-repository target or a missing workspace is `skipped` with the cause named.
No config text becomes a prompt: the prompt is the module's constant, sent on
stdin.

Every answer is an `AdapterAdvisory` stored in the scan's `advisories`. It lives
in memory and in `scans.metadata`. Its provenance says
`contributesFindings: false` and cites the run id, binary, fixed argv, version,
prompt digest and scratch directory.

The findings array, scanner reports, risk score and scan status are not touched. A
`ran` advisory proves a process ran. A `failed` advisory records its own failure.

Neither is a statement about the code. A scan that enabled an agent and got none
still reports what its scanners did.

`getScanDetails` exposes the advisories beside `findings`, under a distinct key.
A reader cannot mistake one for the other.

## Consequences

- A scan can carry a second opinion without its verdict moving.
- An operator can prove what an agent was told and what it ran. The advisory
  cites the run record, and the record is on disk.
- An agent run costs up to the configured timeout (two minutes by default). A
  scan waits for it after the scanners finish.
- Advisories are evidence of a run, not of a defect. A consumer that turns one
  into a ticket applies its own policy, not this repository's.
- A failing or unavailable agent is visible as `failed`, `skipped` or `refused`.
  It is never a clean scan and never a failed deterministic one.

## What would reverse this

An agent CLI that publishes stable structured findings could feed a parser rather
than an advisory. That would need its own decision and a verification story. It
would still not make a sentence evidence.

An operator requirement that an agent's failure must block a release would make
this a policy decision. That belongs in `src/detectors/`, not in what the scan
records.
