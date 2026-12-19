# DAST attack packs

A pack declares an attack class and the probes that test for it. Each probe
names the oracle that decides it. The oracle types are frozen in
`src/oracle/types.ts`. A model may propose a probe. Only an oracle can prove
one.

The loader in `src/dast/` reads these packs. It runs no probe and judges no
response. `src/oracle/` owns judgement. `src/scope/` owns permission. A pack
loads, or it is refused with a named reason.

## Layout

One directory per pack, holding one pack file and its fixtures:

```
open-redirect/
  pack.yaml
  fixtures/
    vulnerable/   the defect is present
    hardened/     the same surface, weakness removed
    absence/      no such surface at all
```

The pack file may be named `pack.yaml` or `pack.yml`, never both. Fixture
paths are declared inside the pack. They must stay inside the pack directory.

## Fields

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Pack id, cited by anything the pack produces |
| `version` | yes | `major.minor.patch`; change it when a probe changes |
| `class` | yes | Attack class, e.g. `open-redirect` |
| `cwe` | yes | CWE identifier, e.g. `CWE-601` |
| `probes` | yes | One or more probes, each below |
| `fixtures` | yes | Paths for `vulnerable`, `hardened`, `absence` |
| `name` | no | Human-readable title |
| `owasp` | no | OWASP classification, when one applies |
| `description` | no | Why the class matters, in prose |

A probe carries `id`, `oracle`, and `request`. A differential probe also
carries `comparison`, the same request against a benign value. A timing
probe also carries `timingThresholdMs`. `expect` is optional. It states the
discriminating observation in words, so a reviewer can check the oracle fits
before anything runs.

## Oracles

The oracle list is closed. It comes from `OracleKind` in
`src/oracle/types.ts`, and the loader mirrors it member for member:

| Oracle | Proof looks like |
| --- | --- |
| `differential` | Same request, two known-different states, different answers |
| `timing` | A measured delay the baseline does not show |
| `out-of-band` | A callback only server-side execution could cause |
| `canary` | A planted value returns from somewhere unreachable |
| `state-diff` | A stored fact changes, seen by a second identity |

There is deliberately no `model` member. A language model is not evidence.

## Refusals

A pack with no oracle never loads. The loader refuses it under a named
reason, never a bare schema error. The reasons are:

| Code | Meaning |
| --- | --- |
| `pack-without-oracle` | No probes, or a probe with no `oracle` |
| `unknown-oracle-kind` | An `oracle` outside the closed list |
| `missing-fixture` | A fixture kind undeclared, absent, or empty |
| `duplicate-probe-id` | Two probes share an id |
| `duplicate-pack-id` | Two packs share an id |
| `invalid-pack` | Anything structural: bad version, bad CWE, unreadable YAML |

`pack-without-oracle` is also an `OracleReason` in `src/oracle/types.ts`.
It is the same refusal, seen from the loader instead of from a step.

## Fixtures

All three kinds are required. A missing kind refuses the pack.

`vulnerable` is the defect present. The oracle must prove the class here.
`hardened` is the same surface with the weakness removed. The oracle must
stay silent here. Without the twin, an oracle that fires on everything
looks correct. `absence` is code with no such surface at all. Silence here
keeps "the endpoint is not there" from reading as "the endpoint is safe".

A fixture directory with no non-empty file counts as missing. An empty
file satisfies every assertion written against it and tests nothing.

## An example

```yaml
id: arniko-dast-open-redirect
version: "1.0.0"
class: open-redirect
cwe: CWE-601
probes:
  - id: external-next
    oracle: differential
    request:
      method: GET
      path: /redirect?next=https%3A%2F%2Fattacker.invalid%2Fphish
    comparison:
      method: GET
      path: /redirect?next=%2Fdashboard
fixtures:
  vulnerable: fixtures/vulnerable
  hardened: fixtures/hardened
  absence: fixtures/absence
```

`schema.json` beside this file is the pack contract in JSON Schema. The
loader mirrors it, then adds the refusals above. A test compiles the schema
and holds the two in step.

## What a pack is not

A pack is not an Opengrep ruleset. It carries no `# pack:` header comment
and no top-level `rules:` list. That is why `arniko rules test` leaves
these files alone. SAST packs flag code patterns. DAST packs declare live
probes and the oracle that judges them. The two formats answer different
questions, so they do not share a shape.
