# Declarative workflows

A workflow is one YAML or JSON file that chains scan and verify steps. It is
data: a version, an id, and a list of named steps. Arniko reads it, checks it,
plans an order, and hands each step to a registered handler.

The format has no command string, no shell and no expression language. A file
may ask for `scan` or `verify`, and nothing else. Adding a step type is a product
change, not a configuration change.

## A workflow

```yaml
version: 1
id: nightly-baseline
description: scan the service, then try to prove the SQL injection
maxSteps: 8
steps:
  - id: scan-app
    type: scan
    with:
      target: src
      tools: [opengrep]
  - id: verify-sqli
    type: verify
    needs: [scan-app]
    with:
      finding:
        file: src/app.py
        line: 42
        cwe: CWE-89
```

JSON is accepted because YAML 1.2 is a superset of it. The parser is the `yaml`
package through `src/safety/input-limits.ts`, and the argument schema is `zod`.
Both are already product dependencies, pinned in `pnpm-lock.yaml`.

## Document fields

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | Must be `1`. A different number is refused, never guessed. |
| `id` | yes | Lowercase letters, digits, dot, underscore or dash. |
| `description` | no | Up to 500 characters. |
| `maxSteps` | no | An integer from 1 to 32. The default is 24. |
| `steps` | yes | At least one step, and no more than `maxSteps`. |

## Step fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Unique in the document. Two steps with one id are refused. |
| `type` | yes | `scan` or `verify`. Anything else is refused by name. |
| `needs` | no | Step ids that must complete before this step runs. |
| `with` | yes | The arguments for the step type. Unknown keys are refused. |

A path argument (`target`, `finding.file`, `projectRoot`) must be relative and
use forward slashes. An absolute path, a drive letter, `..`, a backslash, a
tilde or an interpolation marker is refused with `unsafe_path`.

## `scan`

| Argument | Required | Meaning |
|---|---|---|
| `target` | yes | Directory or file to scan, relative to the working root. |
| `tools` | no | Scanner ids. The scanner registry decides which exist. |

## `verify`

| Argument | Required | Meaning |
|---|---|---|
| `finding.file` | yes | Path relative to the project root. |
| `finding.line` | yes | A positive integer. |
| `finding.cwe` | no | A CWE id such as `CWE-89`. |
| `finding.rule`, `finding.scanner`, `finding.title`, `finding.symbol`, `finding.id` | no | The finding hints `src/verify` already accepts. |
| `projectRoot` | no | Relative directory under test. |
| `timeoutMs` | no | A multiple of one millisecond from 1000 to 600000. |
| `memoryMb` | no | An integer from 128 to 8192. |

## Order and dependencies

Steps run in a topological order over `needs`. A step runs after every step it
names. When several steps are ready at once, the one declared first goes first,
so two readers of one file plan the same run.

A cycle is refused before anything runs. A self-dependency is a one-step cycle.
The refusal names the cycle, as in `steps form a dependency cycle: a -> b -> a`.

## Refusal codes

| Code | Meaning |
|---|---|
| `unreadable` | The file could not be read. |
| `unsupported_format` | The text did not parse, or is not a mapping. |
| `invalid_document` | A field has the wrong type, shape or value. |
| `reserved_field` | A field names an operation (`command`, `shell`, `script` and the rest). |
| `unsupported_step_type` | `type` is outside the allowlist. |
| `duplicate_step_id` | Two steps share one id. |
| `unknown_dependency` | `needs` names a step the document does not declare. |
| `cycle` | `needs` forms a cycle. |
| `unsafe_path` | A path is absolute, escapes its root or uses a backslash. |
| `too_many_steps` | The document has more steps than its limit. |

Every issue names a path such as `steps.1.needs` and a sentence. All issues are
collected, so one file reports all of its faults.

## Dry run

`dryRunWorkflow(document)` returns the resolved order, each step's arguments, the
allowlist and the limits. Its `executed` field is always `0`. When handlers are
passed, each step is marked `registered` or `missing`; without them the mark is
`not_checked`. No handler is called.

`renderDryRun(report)` returns canonical JSON, so two revisions of a file can be
compared byte for byte.

## Running

`runWorkflow(document, { handlers })` calls the one handler registered for each
step type. A step ends in one of three states:

| State | Meaning |
|---|---|
| `completed` | The handler ran and answered `completed`. |
| `failed` | The handler ran and answered `failed`, threw, or broke its contract. |
| `skipped` | The step did not run, with a named cause. |

The skip causes are `handler_not_registered`, `dependency_not_completed: <id>`
and `max_steps_exceeded`. A handler that throws becomes
`handler_threw: <message>`. A handler that returns anything but an outcome
becomes `handler_contract_violation: <detail>`.

The run status is `completed` when every step completed, `failed` when any step
failed, and `partial` otherwise. A skipped step is never counted as a completed
one. The report has no "clean" value, because a run that examined nothing has
not examined anything.

## The security boundary

Workflow files may come from a repository under review, so the reader treats
them as hostile input.

- The input cap is 256 KiB, the depth cap is 32, and the YAML alias cap is the
  product default. A file past a cap is refused, not truncated.
- No string in the document is interpolated, expanded or evaluated.
- Unknown fields are refused rather than ignored, at every level.
- The only executable names the document can reach are `scan` and `verify`.
- A handler runs in the caller's process. The document cannot name a binary.
